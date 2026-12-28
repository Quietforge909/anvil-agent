#![cfg(unix)]

use local_ai_core::Sha256Digest;
use local_ai_model::{
    LaunchSpec, LlamaCppLaunchChildShutdown, LlamaCppSocketCleanup, LlamaCppSupervisor,
    LlamaCppSupervisorError, LlamaCppSupervisorLimits, RuntimeMappedObjectKind,
};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn private_directory() -> (TempDir, PathBuf) {
    let temp = TempDir::new().expect("temporary private runtime directory");
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700))
        .expect("private directory permissions");
    let socket = temp.path().join("inference.sock");
    (temp, socket)
}

fn create_kernel_observed_stale_socket(path: &Path) {
    let stale = UnixListener::bind(path).expect("create stale socket fixture");
    drop(stale);
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        match UnixStream::connect(path) {
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => break,
            Ok(stream) => drop(stream),
            Err(error) => panic!("unexpected stale-socket probe failure: {error}"),
        }
        assert!(
            Instant::now() < deadline,
            "kernel did not expose the closed listener as stale"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

fn launch(mode: &str, socket: &Path) -> LaunchSpec {
    let script =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake-llama-server.py");
    let mut environment = BTreeMap::new();
    environment.insert(OsString::from("FAKE_LLAMA_MODE"), OsString::from(mode));
    environment.insert(
        OsString::from("FAKE_LLAMA_SOCKET"),
        socket.as_os_str().to_owned(),
    );
    environment.insert(OsString::from("LC_ALL"), OsString::from("C"));
    environment.insert(OsString::from("PYTHONUNBUFFERED"), OsString::from("1"));
    LaunchSpec {
        program: PathBuf::from("/usr/bin/python3"),
        arguments: vec![script.into_os_string()],
        environment,
        clear_environment: true,
        current_directory: Some(PathBuf::from("/usr")),
    }
}

fn limits() -> LlamaCppSupervisorLimits {
    LlamaCppSupervisorLimits {
        startup_timeout: Duration::from_secs(2),
        health_request_timeout: Duration::from_millis(200),
        poll_interval: Duration::from_millis(10),
        shutdown_grace: Duration::from_millis(500),
        max_stdout_bytes: 4096,
        max_stderr_bytes: 4096,
    }
}

fn spawn_error(
    spec: &LaunchSpec,
    socket: &Path,
    limits: LlamaCppSupervisorLimits,
) -> LlamaCppSupervisorError {
    match LlamaCppSupervisor::spawn(spec, socket, limits) {
        Ok(mut supervisor) => {
            let _ = supervisor.stop_with_receipt();
            panic!("supervisor unexpectedly started");
        }
        Err(error) => error,
    }
}

#[test]
fn exact_stale_socket_is_removed_then_clean_restart_succeeds() {
    let (_temp, socket) = private_directory();
    create_kernel_observed_stale_socket(&socket);
    assert!(socket.exists());

    let spec = launch("normal", &socket);
    let mut first = LlamaCppSupervisor::spawn(&spec, &socket, limits()).expect("first startup");
    assert!(first.startup_stale_socket_removed());
    assert!(first.is_running().expect("running state"));
    let stderr = String::from_utf8(first.stderr_snapshot().bytes).expect("UTF-8 fixture log");
    assert!(stderr.contains("health=503"));
    assert!(stderr.contains("health=200"));
    let receipt = first.stop_with_receipt();
    assert!(receipt.launch_child_graceful());
    assert_eq!(receipt.exit_code, Some(0));
    assert_eq!(receipt.socket_cleanup, LlamaCppSocketCleanup::Removed);
    assert!(!socket.exists());
    assert_eq!(first.stop_with_receipt(), receipt);

    let mut second = LlamaCppSupervisor::spawn(&spec, &socket, limits()).expect("clean restart");
    assert!(!second.startup_stale_socket_removed());
    assert!(second.stop_with_receipt().launch_child_graceful());
}

#[test]
fn live_runtime_mappings_are_sorted_hash_bound_and_captured_before_shutdown() {
    let (_temp, socket) = private_directory();
    let spec = launch("normal", &socket);
    let mut supervisor =
        LlamaCppSupervisor::spawn(&spec, &socket, limits()).expect("fixture startup");

    let snapshot = supervisor
        .mapped_objects_snapshot()
        .expect("mapped runtime identity");
    assert_eq!(snapshot.process_id, supervisor.process_id());
    assert!(!snapshot.objects.is_empty());
    assert!(snapshot.regular_file_bytes_hashed > 0);
    assert!(
        snapshot
            .objects
            .windows(2)
            .all(|pair| pair[0].path < pair[1].path)
    );
    assert!(
        snapshot
            .objects
            .iter()
            .all(|object| object.path.is_absolute())
    );
    assert!(snapshot.objects.iter().all(|object| match object.kind {
        RuntimeMappedObjectKind::RegularFile =>
            object.sha256.is_some()
                && object.special_device_major.is_none()
                && object.special_device_minor.is_none(),
        RuntimeMappedObjectKind::CharacterDevice =>
            object.sha256.is_none()
                && object.special_device_major.is_some()
                && object.special_device_minor.is_some(),
    }));
    assert_eq!(
        snapshot.manifest_sha256,
        Sha256Digest::hash(&serde_json::to_vec(&snapshot.objects).expect("serialize manifest"))
    );
    let python = fs::canonicalize("/usr/bin/python3").expect("canonical Python fixture");
    let python_object = snapshot
        .objects
        .iter()
        .find(|object| object.path == python)
        .expect("mapped Python executable");
    assert_eq!(
        python_object.sha256,
        Some(Sha256Digest::hash(
            &fs::read(&python).expect("read Python executable")
        ))
    );

    assert!(supervisor.stop_with_receipt().launch_child_graceful());
}

#[test]
fn shared_anonymous_memory_does_not_reject_the_runtime_file_attestation() {
    let (_temp, socket) = private_directory();
    let spec = launch("shared_anonymous", &socket);
    let mut supervisor = LlamaCppSupervisor::spawn(&spec, &socket, limits())
        .expect("shared anonymous runtime startup");
    let maps = fs::read_to_string(format!("/proc/{}/maps", supervisor.process_id()))
        .expect("live kernel mappings");
    assert!(
        maps.lines()
            .any(|line| line.ends_with("/dev/zero (deleted)"))
    );
    let snapshot = supervisor
        .mapped_objects_snapshot()
        .expect("runtime file attestation");
    let python = fs::canonicalize("/usr/bin/python3").expect("Python executable");
    let object = snapshot
        .objects
        .iter()
        .find(|object| object.path == python)
        .expect("executable still attested");
    assert_eq!(
        object.sha256,
        Some(Sha256Digest::hash(&fs::read(python).unwrap()))
    );
    assert!(supervisor.stop_with_receipt().launch_child_graceful());
}

#[test]
fn active_listener_and_second_supervisor_are_never_unlinked() {
    let (_active_temp, active_socket) = private_directory();
    let listener = UnixListener::bind(&active_socket).expect("active listener");
    let error = spawn_error(&launch("normal", &active_socket), &active_socket, limits());
    assert!(matches!(error, LlamaCppSupervisorError::ActiveSocket));
    assert!(active_socket.exists());
    drop(listener);

    let (_locked_temp, locked_socket) = private_directory();
    let spec = launch("normal", &locked_socket);
    let mut owner = LlamaCppSupervisor::spawn(&spec, &locked_socket, limits()).expect("owner");
    let error = spawn_error(&spec, &locked_socket, limits());
    assert!(matches!(
        error,
        LlamaCppSupervisorError::SupervisorAlreadyActive
    ));
    assert!(locked_socket.exists());
    let _ = owner.stop_with_receipt();
}

#[test]
fn regular_file_symlink_and_open_directory_are_rejected_without_removal() {
    let (_regular_temp, regular_socket) = private_directory();
    fs::write(&regular_socket, b"owner data").expect("regular fixture");
    let error = spawn_error(
        &launch("normal", &regular_socket),
        &regular_socket,
        limits(),
    );
    assert!(matches!(
        error,
        LlamaCppSupervisorError::UnexpectedSocketObject
    ));
    assert_eq!(
        fs::read(&regular_socket).expect("regular file preserved"),
        b"owner data"
    );

    let (symlink_temp, symlink_socket) = private_directory();
    let target = symlink_temp.path().join("target");
    fs::write(&target, b"target data").expect("target fixture");
    symlink(&target, &symlink_socket).expect("symlink fixture");
    let error = spawn_error(
        &launch("normal", &symlink_socket),
        &symlink_socket,
        limits(),
    );
    assert!(matches!(
        error,
        LlamaCppSupervisorError::UnexpectedSocketObject
    ));
    assert_eq!(fs::read(&target).expect("target preserved"), b"target data");

    let (open_temp, open_socket) = private_directory();
    fs::set_permissions(open_temp.path(), fs::Permissions::from_mode(0o755))
        .expect("open directory fixture");
    let error = spawn_error(&launch("normal", &open_socket), &open_socket, limits());
    assert!(matches!(
        error,
        LlamaCppSupervisorError::UnsafeSocketDirectory(_)
    ));
}

#[test]
fn loading_timeout_stops_process_and_cleans_socket() {
    let (_temp, socket) = private_directory();
    let spec = launch("never_ready", &socket);
    let short = LlamaCppSupervisorLimits {
        startup_timeout: Duration::from_millis(250),
        health_request_timeout: Duration::from_millis(50),
        poll_interval: Duration::from_millis(10),
        shutdown_grace: Duration::from_millis(200),
        ..limits()
    };
    let error = spawn_error(&spec, &socket, short);
    let (cause, stdout, stderr, shutdown) = error
        .startup_failure_evidence()
        .expect("startup failure evidence");
    assert!(matches!(cause, LlamaCppSupervisorError::StartupTimeout));
    assert_eq!(stdout.bytes, b"fixture-listening\n");
    assert_eq!(
        stdout.total_bytes,
        u64::try_from(stdout.bytes.len()).unwrap()
    );
    assert!(!stdout.truncated);
    assert!(
        String::from_utf8_lossy(&stderr.bytes).contains("health=503"),
        "bounded startup stderr is retained"
    );
    assert!(!stderr.truncated);
    assert_eq!(
        shutdown.launch_child_shutdown,
        LlamaCppLaunchChildShutdown::Graceful
    );
    assert!(!error.to_string().contains("health=503"));
    assert!(!socket.exists());
}

#[test]
fn crash_is_not_restarted_or_replayed_but_explicit_restart_succeeds() {
    let (_temp, socket) = private_directory();
    let crashing = launch("crash_after_ready", &socket);
    let mut first = LlamaCppSupervisor::spawn(&crashing, &socket, limits()).expect("ready first");
    thread::sleep(Duration::from_millis(150));
    assert!(!first.is_running().expect("crashed state"));
    let receipt = first.stop_with_receipt();
    assert_eq!(
        receipt.launch_child_shutdown,
        LlamaCppLaunchChildShutdown::Unsuccessful
    );
    assert_eq!(receipt.exit_code, Some(73));
    assert_eq!(receipt.socket_cleanup, LlamaCppSocketCleanup::Removed);

    let normal = launch("normal", &socket);
    let mut second = LlamaCppSupervisor::spawn(&normal, &socket, limits())
        .expect("explicit owner-directed restart");
    assert!(second.is_running().expect("second running"));
    assert!(second.stop_with_receipt().launch_child_graceful());
}

#[test]
fn unresponsive_process_group_is_forced_and_reaped() {
    let (_temp, socket) = private_directory();
    let spec = launch("ignore_term", &socket);
    let short = LlamaCppSupervisorLimits {
        shutdown_grace: Duration::from_millis(100),
        ..limits()
    };
    let mut supervisor = LlamaCppSupervisor::spawn(&spec, &socket, short).expect("ready fixture");
    let receipt = supervisor.stop_with_receipt();
    assert!(receipt.term_signal_delivered);
    assert!(receipt.forced_termination());
    assert_eq!(receipt.exit_signal, Some(9));
    assert_eq!(receipt.socket_cleanup, LlamaCppSocketCleanup::Removed);
    assert!(!supervisor.is_running().expect("reaped state"));
}

#[test]
#[ignore = "explicit 1,000-process supervised stale-socket restart stress"]
fn thousand_supervised_restart_lifecycles_leave_no_socket_or_process() {
    let (_temp, socket) = private_directory();
    let spec = launch("ready", &socket);
    let stress_limits = LlamaCppSupervisorLimits {
        startup_timeout: Duration::from_secs(1),
        health_request_timeout: Duration::from_millis(100),
        poll_interval: Duration::from_millis(2),
        shutdown_grace: Duration::from_millis(200),
        max_stdout_bytes: 128,
        max_stderr_bytes: 128,
    };
    for cycle in 0..1000_u16 {
        create_kernel_observed_stale_socket(&socket);
        let mut supervisor = LlamaCppSupervisor::spawn(&spec, &socket, stress_limits)
            .unwrap_or_else(|error| panic!("cycle {cycle} failed startup: {error}"));
        assert!(supervisor.startup_stale_socket_removed(), "cycle {cycle}");
        let receipt = supervisor.stop_with_receipt();
        assert!(
            receipt.launch_child_graceful(),
            "cycle {cycle}: {receipt:?}"
        );
        assert!(
            matches!(
                receipt.socket_cleanup,
                LlamaCppSocketCleanup::Removed | LlamaCppSocketCleanup::Absent
            ),
            "cycle {cycle}: {receipt:?}"
        );
        assert!(!socket.exists(), "cycle {cycle} left a socket");
        assert!(!supervisor.is_running().expect("reaped state"));
    }
}
