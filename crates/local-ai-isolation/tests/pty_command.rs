#![cfg(target_os = "linux")]

use local_ai_isolation::{BoundedPtyChild, BoundedPtySpec, BoundedPtyTermination};
use std::ffi::OsString;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

fn spec(script: impl Into<OsString>) -> BoundedPtySpec {
    BoundedPtySpec {
        pty_launcher: PathBuf::from(env!("CARGO_BIN_EXE_local-ai-sandbox"))
            .canonicalize()
            .expect("canonical PTY launcher"),
        program: PathBuf::from("/usr/bin/bash"),
        arguments: vec![OsString::from("-c"), script.into()],
        current_directory: PathBuf::from("/tmp"),
        timeout: Duration::from_secs(5),
        terminate_grace: Duration::from_millis(100),
        rows: 24,
        columns: 80,
        max_output_bytes: 16 * 1024,
        max_input_bytes: 4 * 1024,
    }
}

#[test]
fn controlling_terminal_supports_live_observation_input_and_resize() {
    let script = "test -t 0 && test -t 1 && test -t 2; \
                  printf 'SIZE1:%s\\n' \"$(/usr/bin/stty size)\"; \
                  printf 'READY\\n'; \
                  IFS= read -r line; \
                  printf 'SIZE2:%s\\n' \"$(/usr/bin/stty size)\"; \
                  printf 'GOT:%s\\n' \"$line\"";
    let mut child = BoundedPtyChild::spawn(&spec(script)).expect("spawn interactive PTY fixture");

    let ready = wait_for_output(&mut child, b"READY", Duration::from_secs(2));
    assert!(ready.running);
    child.resize(40, 120).expect("resize controlling terminal");
    child
        .write_input(b"hello terminal\n")
        .expect("write terminal input");
    wait_until_settled(&mut child, Duration::from_secs(2));

    let receipt = child.final_receipt().expect("terminal receipt");
    assert_eq!(receipt.termination, BoundedPtyTermination::Completed);
    assert_eq!(receipt.exit_code, Some(0));
    assert_eq!(receipt.input_bytes, 15);
    let output = receipt.output.retained_bytes();
    assert_contains(&output, b"SIZE1:24 80");
    assert_contains(&output, b"SIZE2:40 120");
    assert_contains(&output, b"GOT:hello terminal");
}

#[test]
fn timeout_reaps_the_terminal_process_group_and_descendant() {
    let temporary = tempfile::tempdir().expect("temporary PTY timeout fixture");
    let marker = temporary.path().join("descendant-survived");
    let script = format!(
        "(/usr/bin/sleep 0.4; /usr/bin/printf survived > '{}') & wait",
        marker.display()
    );
    let mut bounded = spec(script);
    bounded.timeout = Duration::from_millis(100);
    bounded.terminate_grace = Duration::from_millis(50);
    let mut child = BoundedPtyChild::spawn(&bounded).expect("spawn timed PTY fixture");

    wait_until_settled(&mut child, Duration::from_secs(2));
    let receipt = child.final_receipt().expect("timeout receipt");
    assert_eq!(receipt.termination, BoundedPtyTermination::TimedOut);
    thread::sleep(Duration::from_millis(500));
    assert!(
        !marker.exists(),
        "terminal descendant escaped process-group cleanup"
    );
}

#[test]
fn timeout_is_enforced_without_owner_polling() {
    let temporary = tempfile::tempdir().expect("temporary autonomous PTY timeout fixture");
    let marker = temporary.path().join("unsupervised-descendant-survived");
    let script = format!(
        "(/usr/bin/sleep 0.4; /usr/bin/printf survived > '{}') & wait",
        marker.display()
    );
    let mut bounded = spec(script);
    bounded.timeout = Duration::from_millis(100);
    bounded.terminate_grace = Duration::from_millis(50);
    let mut child = BoundedPtyChild::spawn(&bounded).expect("spawn autonomous PTY fixture");

    thread::sleep(Duration::from_millis(600));
    assert!(
        !marker.exists(),
        "terminal descendant escaped while its owner made no poll calls"
    );
    assert!(
        !child.is_running(),
        "supervisor still reports a live process after the autonomous deadline"
    );
    let snapshot = child.poll().expect("collect autonomous timeout");
    assert!(!snapshot.running);
    let receipt = child.final_receipt().expect("autonomous timeout receipt");
    assert_eq!(receipt.termination, BoundedPtyTermination::TimedOut);
    assert!(
        receipt.elapsed_ms < 500,
        "settlement duration must be captured by the supervisor, not inflated by delayed owner collection: {receipt:?}"
    );
}

#[test]
fn cancellation_settles_a_term_ignoring_terminal_process_group() {
    let mut bounded = spec("trap '' TERM; /usr/bin/sleep 30 & wait");
    bounded.terminate_grace = Duration::from_millis(100);
    let mut child = BoundedPtyChild::spawn(&bounded).expect("spawn cancellation PTY fixture");
    assert!(child.poll().expect("initial cancellation poll").running);
    let started = Instant::now();
    let receipt = child.cancel().expect("cancel terminal process group");
    assert_eq!(receipt.termination, BoundedPtyTermination::Cancelled);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "terminal cancellation did not settle promptly: {receipt:?}"
    );
}

fn wait_for_output(
    child: &mut BoundedPtyChild,
    needle: &[u8],
    timeout: Duration,
) -> local_ai_isolation::BoundedPtySnapshot {
    let deadline = Instant::now() + timeout;
    loop {
        let snapshot = child.poll().expect("poll terminal");
        if snapshot
            .output
            .retained_bytes()
            .windows(needle.len())
            .any(|window| window == needle)
        {
            return snapshot;
        }
        assert!(snapshot.running, "terminal exited before expected output");
        assert!(
            Instant::now() < deadline,
            "terminal output deadline expired"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn wait_until_settled(child: &mut BoundedPtyChild, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        if !child.poll().expect("poll terminal").running {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "terminal settlement deadline expired"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn assert_contains(haystack: &[u8], needle: &[u8]) {
    assert!(
        haystack
            .windows(needle.len())
            .any(|window| window == needle),
        "missing {:?} in {:?}",
        String::from_utf8_lossy(needle),
        String::from_utf8_lossy(haystack)
    );
}
