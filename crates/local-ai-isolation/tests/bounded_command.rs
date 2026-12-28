#![cfg(target_os = "linux")]

use local_ai_isolation::{
    BoundedChild, BoundedCommandError, BoundedCommandSpec, BoundedCommandTermination,
};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

fn spec(script: &str) -> BoundedCommandSpec {
    BoundedCommandSpec {
        program: PathBuf::from("/usr/bin/bash"),
        arguments: vec![OsString::from("-c"), OsString::from(script)],
        environment: BTreeMap::from([(OsString::from("LC_ALL"), OsString::from("C"))]),
        current_directory: PathBuf::from("/tmp"),
        timeout: Duration::from_secs(5),
        terminate_grace: Duration::from_millis(100),
        readiness_timeout: Duration::from_secs(2),
        readiness_prefix: None,
        max_stdout_bytes: 1024,
        max_stderr_bytes: 1024,
    }
}

#[test]
fn readiness_gate_precedes_controller_release() {
    let mut spec = spec(
        "printf 'LOCAL_READY\\n'; IFS= read -r gate; test \"$gate\" = GO; printf 'released\\n'",
    );
    spec.readiness_prefix = Some(b"LOCAL_READY\n".to_vec());
    let mut child = BoundedChild::spawn(&spec).expect("spawn readiness fixture");
    assert!(child.process_id() > 1);
    child.wait_for_readiness().expect("observe exact readiness");
    child.release(b"GO\n").expect("release child");
    let receipt = child.wait(&mut || false).expect("wait for child");

    assert!(receipt.passed());
    assert_eq!(receipt.termination, BoundedCommandTermination::Completed);
    assert_eq!(receipt.stdout.retained_bytes(), b"LOCAL_READY\nreleased\n");
    assert_eq!(receipt.stdout.total_bytes, 21);
    assert!(!receipt.stdout.truncated);
}

#[test]
fn timeout_reaps_process_group_and_inherited_pipes() {
    let mut spec = spec("/usr/bin/sleep 30 & printf '%s\\n' \"$!\"; wait");
    spec.timeout = Duration::from_millis(100);
    spec.terminate_grace = Duration::from_millis(50);
    let started = Instant::now();
    let receipt = BoundedChild::spawn(&spec)
        .expect("spawn timeout fixture")
        .wait(&mut || false)
        .expect("bounded timeout receipt");

    assert_eq!(receipt.termination, BoundedCommandTermination::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(3));
    let output = String::from_utf8(receipt.stdout.retained_bytes()).expect("numeric child PID");
    let descendant = output.trim().parse::<u32>().expect("parse child PID");
    assert!(!PathBuf::from(format!("/proc/{descendant}")).exists());
}

#[test]
fn cancellation_is_distinct_from_timeout() {
    let mut spec = spec("/usr/bin/sleep 30");
    spec.timeout = Duration::from_secs(10);
    let mut polls = 0_u8;
    let receipt = BoundedChild::spawn(&spec)
        .expect("spawn cancellation fixture")
        .wait(&mut || {
            polls = polls.saturating_add(1);
            polls >= 2
        })
        .expect("bounded cancellation receipt");
    assert_eq!(receipt.termination, BoundedCommandTermination::Cancelled);
}

#[test]
fn output_capture_retains_bounded_head_and_tail_while_draining() {
    let mut spec =
        spec("for ((i=0; i<5000; i++)); do printf x; done; printf 'TAIL'; printf 'error-end' >&2");
    spec.max_stdout_bytes = 100;
    spec.max_stderr_bytes = 5;
    let receipt = BoundedChild::spawn(&spec)
        .expect("spawn output fixture")
        .wait(&mut || false)
        .expect("bounded output receipt");

    assert!(receipt.passed());
    assert_eq!(receipt.stdout.total_bytes, 5_004);
    assert_eq!(receipt.stdout.head, vec![b'x'; 50]);
    assert_eq!(receipt.stdout.tail.len(), 50);
    assert!(receipt.stdout.tail.ends_with(b"TAIL"));
    assert!(receipt.stdout.truncated);
    assert_eq!(receipt.stderr.total_bytes, 9);
    assert_eq!(receipt.stderr.retained_bytes(), b"errnd");
    assert!(receipt.stderr.truncated);
}

#[test]
fn live_output_files_are_updated_before_process_completion() {
    let temporary = tempfile::tempdir().expect("temporary live-output directory");
    let stdout_path = temporary.path().join("stdout.live.log");
    let stderr_path = temporary.path().join("stderr.live.log");
    let stdout_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&stdout_path)
        .expect("create stdout live file");
    let stderr_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&stderr_path)
        .expect("create stderr live file");
    let mut command = spec(
        "printf 'ready\\n'; printf 'diagnostic\\n' >&2; IFS= read -r gate; printf 'finished\\n'",
    );
    command.readiness_prefix = Some(b"ready\n".to_vec());

    let mut child = BoundedChild::spawn_with_live_output(&command, stdout_file, stderr_file)
        .expect("spawn live-output fixture");
    child.wait_for_readiness().expect("observe live prefix");
    for _ in 0..100 {
        if fs::read(&stderr_path).is_ok_and(|bytes| bytes == b"diagnostic\n") {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }

    assert_eq!(
        fs::read(&stdout_path).expect("read live stdout"),
        b"ready\n"
    );
    assert_eq!(
        fs::read(&stderr_path).expect("read live stderr"),
        b"diagnostic\n"
    );

    child.release(b"continue\n").expect("release live fixture");
    let receipt = child.wait(&mut || false).expect("finish live fixture");
    assert!(receipt.passed());
    assert_eq!(
        fs::read(&stdout_path).expect("read completed live stdout"),
        b"ready\nfinished\n"
    );
}

#[test]
fn invalid_specs_and_release_sequences_fail_before_unsafe_behavior() {
    let mut invalid = spec("true");
    invalid.program = PathBuf::from("/bin/sh");
    assert!(matches!(
        BoundedChild::spawn(&invalid),
        Err(BoundedCommandError::InvalidSpec(_))
    ));

    let mut no_readiness = BoundedChild::spawn(&spec("IFS= read -r gate; test \"$gate\" = GO"))
        .expect("spawn no-readiness fixture");
    assert!(matches!(
        no_readiness.wait_for_readiness(),
        Err(BoundedCommandError::ReadinessNotConfigured)
    ));
    no_readiness.release(b"GO\n").expect("first release");
    assert!(matches!(
        no_readiness.release(b"GO\n"),
        Err(BoundedCommandError::StdinClosed)
    ));
    let receipt = no_readiness.wait(&mut || false).expect("reap fixture");
    assert!(receipt.passed());
}
