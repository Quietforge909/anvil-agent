#![cfg(windows)]

use local_ai_isolation::{
    BoundedChild, BoundedCommandError, BoundedCommandSpec, BoundedCommandTermination,
};
use std::os::windows::process::CommandExt as _;
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{self, File},
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};

fn spec(root: &Path, mode: &str) -> BoundedCommandSpec {
    BoundedCommandSpec {
        program: PathBuf::from(env!("CARGO_BIN_EXE_local-ai-bounded-windows-fixture"))
            .canonicalize()
            .unwrap(),
        arguments: vec![mode.into()],
        environment: BTreeMap::new(),
        current_directory: root.canonicalize().unwrap(),
        timeout: Duration::from_secs(10),
        terminate_grace: Duration::from_secs(3),
        readiness_timeout: Duration::from_secs(5),
        readiness_prefix: None,
        max_stdout_bytes: 1024,
        max_stderr_bytes: 1024,
    }
}
fn tree(root: &Path, mode: &str) -> (BoundedChild, PathBuf) {
    let marker = root.join("descendant.pid");
    let mut command = spec(root, mode);
    command.arguments.push(marker.as_os_str().to_owned());
    command.readiness_prefix = Some(b"LOCAL_READY\n".to_vec());
    let mut child = BoundedChild::spawn(&command).unwrap();
    child.wait_for_readiness().unwrap();
    (child, marker)
}
fn assert_descendant_exited(marker: &Path) {
    let id = fs::read_to_string(marker).unwrap();
    let program =
        PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32/tasklist.exe");
    let output = Command::new(program)
        .args(["/FI", &format!("PID eq {id}"), "/FO", "CSV", "/NH"])
        .creation_flags(0x0800_0000)
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        !text.contains(&format!("\",\"{id}\",")),
        "descendant {id} still active: {text}"
    );
}
#[test]
fn bounded_capture_keeps_exact_head_tail_and_drains_both_pipes() {
    let root = tempfile::tempdir().unwrap();
    let mut command = spec(root.path(), "capture");
    command.max_stdout_bytes = 100;
    command.max_stderr_bytes = 5;
    let receipt = BoundedChild::spawn(&command)
        .unwrap()
        .wait(&mut || false)
        .unwrap();
    assert!(receipt.passed());
    assert_eq!(receipt.exit_signal, None);
    assert_eq!(receipt.stdout.total_bytes, 5004);
    assert_eq!(receipt.stdout.head, vec![b'x'; 50]);
    assert!(receipt.stdout.tail.ends_with(b"TAIL"));
    assert!(receipt.stdout.truncated);
    assert_eq!(receipt.stderr.retained_bytes(), b"errnd");
}
#[test]
fn readiness_release_and_live_mirrors_precede_completion() {
    let root = tempfile::tempdir().unwrap();
    let mut command = spec(root.path(), "gate");
    command.readiness_prefix = Some(b"LOCAL_READY\n".to_vec());
    let stdout = root.path().join("stdout.log");
    let stderr = root.path().join("stderr.log");
    let mut child = BoundedChild::spawn_with_live_output(
        &command,
        File::create(&stdout).unwrap(),
        File::create(&stderr).unwrap(),
    )
    .unwrap();
    child.wait_for_readiness().unwrap();
    assert!(child.is_running().unwrap());
    let deadline = Instant::now() + Duration::from_secs(2);
    while fs::read(&stderr).unwrap() != b"diagnostic\n" && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(fs::read(&stderr).unwrap(), b"diagnostic\n");
    assert_eq!(fs::read(&stdout).unwrap(), b"LOCAL_READY\n");
    child.release(b"GO\n").unwrap();
    let receipt = child.wait(&mut || false).unwrap();
    assert!(receipt.passed());
    assert_eq!(receipt.stdout.retained_bytes(), b"LOCAL_READY\nreleased\n");
}
#[test]
fn unicode_cwd_environment_and_arguments_reach_the_real_child() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("shared project Ω");
    fs::create_dir(&root).unwrap();
    let mut command = spec(&root, "context");
    command.environment.insert(
        OsString::from("LOCAL_AI_BOUNDED_VALUE"),
        OsString::from("hello 🌟"),
    );
    command.arguments.push("argument Ω".into());
    assert!(
        BoundedChild::spawn(&command)
            .unwrap()
            .wait(&mut || false)
            .unwrap()
            .passed()
    );
    let text = fs::read_to_string(root.join("native-context.txt")).unwrap();
    let (observed_directory, payload) = text.split_once('\n').unwrap();
    assert_eq!(
        Path::new(observed_directory).canonicalize().unwrap(),
        root.canonicalize().unwrap()
    );
    assert_eq!(payload, "hello 🌟\nargument Ω");
}
#[test]
fn timeout_cleans_descendants_and_inherited_capture_pipes() {
    let root = tempfile::tempdir().unwrap();
    let marker = root.path().join("descendant.pid");
    let mut command = spec(root.path(), "tree");
    command.arguments.push(marker.as_os_str().to_owned());
    command.readiness_prefix = Some(b"LOCAL_READY\n".to_vec());
    command.timeout = Duration::from_secs(2);
    let mut child = BoundedChild::spawn(&command).unwrap();
    child.wait_for_readiness().unwrap();
    let receipt = child.wait(&mut || false).unwrap();
    assert_eq!(receipt.termination, BoundedCommandTermination::TimedOut);
    assert!(receipt.forced_kill);
    assert!(receipt.process_group_kill_delivered);
    assert!(receipt.process_group_kill_error.is_none());
    assert_descendant_exited(&marker);
}
#[test]
fn cancellation_is_distinct_from_timeout_and_cleans_the_tree() {
    let root = tempfile::tempdir().unwrap();
    let (child, marker) = tree(root.path(), "tree");
    let receipt = child.terminate().unwrap();
    assert_eq!(receipt.termination, BoundedCommandTermination::Cancelled);
    assert!(receipt.forced_kill);
    assert_descendant_exited(&marker);
}
#[test]
fn normal_parent_exit_and_drop_both_close_descendant_pipes() {
    for mode in ["tree-exit", "tree"] {
        let root = tempfile::tempdir().unwrap();
        let (child, marker) = tree(root.path(), mode);
        if mode == "tree-exit" {
            let receipt = child.wait(&mut || false).unwrap();
            assert!(receipt.passed());
            assert!(!receipt.forced_kill);
            assert!(receipt.process_group_kill_delivered);
        } else {
            drop(child);
        }
        assert_descendant_exited(&marker);
    }
}
#[test]
fn readiness_mismatch_retains_its_original_error() {
    let root = tempfile::tempdir().unwrap();
    let mut command = spec(root.path(), "capture");
    command.readiness_prefix = Some(b"EXPECTED\n".to_vec());
    let mut child = BoundedChild::spawn(&command).unwrap();
    assert!(matches!(
        child.wait_for_readiness(),
        Err(BoundedCommandError::ReadinessMismatch)
    ));
    assert!(child.wait(&mut || false).unwrap().passed());
}

#[test]
fn readiness_timeout_drops_only_the_owned_child() {
    let root = tempfile::tempdir().unwrap();
    let mut command = spec(root.path(), "sleep");
    command.readiness_prefix = Some(b"EXPECTED\n".to_vec());
    command.readiness_timeout = Duration::from_millis(100);
    let mut child = BoundedChild::spawn(&command).unwrap();
    assert!(matches!(
        child.wait_for_readiness(),
        Err(BoundedCommandError::ReadinessTimeout)
    ));
    drop(child);
}

#[test]
fn nonzero_exit_is_retained_without_becoming_a_transport_error() {
    let root = tempfile::tempdir().unwrap();
    let receipt = BoundedChild::spawn(&spec(root.path(), "unknown-mode"))
        .unwrap()
        .wait(&mut || false)
        .unwrap();
    assert_eq!(receipt.termination, BoundedCommandTermination::Completed);
    assert_eq!(receipt.exit_code, Some(2));
    assert!(!receipt.passed());
}
