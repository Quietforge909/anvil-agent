#![cfg(windows)]

use local_ai_isolation::{BoundedPtyChild, BoundedPtyError, BoundedPtySpec, BoundedPtyTermination};
use std::{
    collections::BTreeMap,
    path::Path,
    thread,
    time::{Duration, Instant},
};

fn spec(root: &Path, mode: &str) -> BoundedPtySpec {
    BoundedPtySpec {
        program: Path::new(env!("CARGO_BIN_EXE_local-ai-pty-windows-fixture"))
            .canonicalize()
            .unwrap(),
        arguments: vec![mode.into()],
        environment: BTreeMap::new(),
        initializer: None,
        current_directory: root.canonicalize().unwrap(),
        timeout: Duration::from_secs(5),
        terminate_grace: Duration::from_millis(250),
        rows: 24,
        columns: 80,
        max_output_bytes: 16 * 1024,
        max_input_bytes: 4096,
    }
}
fn wait_for_output(child: &mut BoundedPtyChild, needle: &[u8]) {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let current = child.poll().unwrap();
        if current
            .output
            .retained_bytes()
            .windows(needle.len())
            .any(|v| v == needle)
        {
            return;
        }
        assert!(
            current.running,
            "terminal exited before output: {current:?}"
        );
        assert!(Instant::now() < deadline, "terminal output deadline");
        thread::sleep(Duration::from_millis(10));
    }
}
fn settle(child: &mut BoundedPtyChild) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while child.poll().unwrap().running {
        assert!(Instant::now() < deadline, "terminal settlement deadline");
        thread::sleep(Duration::from_millis(10));
    }
}
fn contains(bytes: &[u8], text: &str) {
    assert!(
        bytes.windows(text.len()).any(|v| v == text.as_bytes()),
        "missing {text} in {}",
        String::from_utf8_lossy(bytes)
    );
}

#[test]
fn controlling_terminal_supports_live_observation_input_unicode_and_resize() {
    let root = tempfile::tempdir().unwrap();
    let mut child = BoundedPtyChild::spawn(&spec(root.path(), "interactive")).unwrap();
    wait_for_output(&mut child, b"READY");
    assert!(matches!(
        child.resize(0, 80),
        Err(BoundedPtyError::InvalidDimensions)
    ));
    child.resize(40, 120).unwrap();
    let input = "hello Ω 🌟\r\n";
    child.write_input(input.as_bytes()).unwrap();
    settle(&mut child);
    let receipt = child.final_receipt().unwrap();
    assert_eq!(receipt.termination, BoundedPtyTermination::Completed);
    assert_eq!(receipt.exit_code, Some(0));
    assert_eq!(receipt.exit_signal, None);
    assert_eq!(receipt.input_bytes, input.len() as u64);
    let bytes = receipt.output.retained_bytes();
    contains(&bytes, "TTY:true:true:true");
    contains(&bytes, "SIZE1:24 80");
    contains(&bytes, "SIZE2:40 120");
    contains(&bytes, "GOT:hello Ω 🌟");
    contains(&bytes, "ERR-MERGED");
    assert!(matches!(
        child.write_input(b"late"),
        Err(BoundedPtyError::SessionClosed)
    ));
}
#[test]
fn timeout_reaps_terminal_and_descendant_without_owner_polling() {
    let root = tempfile::tempdir().unwrap();
    let marker = root.path().join("descendant-survived");
    let mut bounded = spec(root.path(), "tree");
    bounded.arguments.push(marker.as_os_str().to_owned());
    bounded.timeout = Duration::from_millis(200);
    let mut child = BoundedPtyChild::spawn(&bounded).unwrap();
    thread::sleep(Duration::from_millis(1200));
    assert!(!marker.exists());
    assert!(!child.is_running());
    let snapshot = child.poll().unwrap();
    assert!(!snapshot.running);
    let receipt = child.final_receipt().unwrap();
    assert_eq!(receipt.termination, BoundedPtyTermination::TimedOut);
    assert!(
        receipt.elapsed_ms < 1000,
        "owner collection inflated elapsed: {receipt:?}"
    );
    assert!(receipt.forced_kill);
}
#[test]
fn cancellation_and_drop_clean_up_the_exact_terminal_job() {
    let root = tempfile::tempdir().unwrap();
    let marker = root.path().join("cancel-descendant");
    let mut bounded = spec(root.path(), "tree");
    bounded.arguments.push(marker.as_os_str().to_owned());
    let mut child = BoundedPtyChild::spawn(&bounded).unwrap();
    wait_for_output(&mut child, b"READY");
    let started = Instant::now();
    let receipt = child.cancel().unwrap();
    assert!(started.elapsed() < Duration::from_secs(3));
    assert_eq!(receipt.termination, BoundedPtyTermination::Cancelled);
    assert!(receipt.forced_kill);
    assert_eq!(child.cancel().unwrap(), receipt);
    let dropped = root.path().join("drop-descendant");
    bounded.arguments[1] = dropped.as_os_str().to_owned();
    let mut child = BoundedPtyChild::spawn(&bounded).unwrap();
    wait_for_output(&mut child, b"READY");
    drop(child);
    thread::sleep(Duration::from_millis(1100));
    assert!(!marker.exists());
    assert!(!dropped.exists());
}
#[test]
fn capture_is_bounded_and_input_budget_is_enforced() {
    let root = tempfile::tempdir().unwrap();
    let mut bounded = spec(root.path(), "capture");
    bounded.max_output_bytes = 100;
    let mut child = BoundedPtyChild::spawn(&bounded).unwrap();
    settle(&mut child);
    let output = &child.final_receipt().unwrap().output;
    assert!(output.truncated);
    assert_eq!(output.retained_bytes().len(), 100);
    assert!(output.total_bytes > 8000);
    contains(&output.tail, "TAIL-MARKER");
    let mut bounded = spec(root.path(), "interactive");
    bounded.max_input_bytes = 4;
    let mut child = BoundedPtyChild::spawn(&bounded).unwrap();
    wait_for_output(&mut child, b"READY");
    assert!(matches!(
        child.write_input(b"12345"),
        Err(BoundedPtyError::InputLimit)
    ));
    assert!(matches!(
        child.write_input(b""),
        Err(BoundedPtyError::InvalidInput)
    ));
    child.write_input(b"hi\r\n").unwrap();
    settle(&mut child);
    assert_eq!(child.final_receipt().unwrap().input_bytes, 4);
}

#[test]
fn blocked_input_write_cannot_prevent_autonomous_timeout() {
    let root = tempfile::tempdir().unwrap();
    let mut bounded = spec(root.path(), "hold");
    bounded.timeout = Duration::from_millis(500);
    bounded.max_input_bytes = 1024 * 1024;
    let mut child = BoundedPtyChild::spawn(&bounded).unwrap();
    wait_for_output(&mut child, b"READY");
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    let writer = thread::spawn(move || {
        let write = child.write_input(&vec![b'x'; 1024 * 1024]);
        settle(&mut child);
        let snapshot = child.poll();
        let timed_out = child
            .final_receipt()
            .is_some_and(|receipt| receipt.termination == BoundedPtyTermination::TimedOut);
        let _ = sender.send((write.is_err(), snapshot.is_ok(), timed_out));
    });
    let result = receiver
        .recv_timeout(Duration::from_secs(4))
        .expect("blocked input prevented autonomous job cleanup");
    writer.join().unwrap();
    assert!(result.1);
    assert!(result.2); // Some pipe implementations may buffer all input; either write result is valid.
}

#[test]
fn explicit_large_timeout_is_accepted_without_a_short_hidden_limit() {
    let root = tempfile::tempdir().unwrap();
    let mut request = spec(root.path(), "capture");
    request.timeout = Duration::from_millis(local_ai_core::process_timeout::MAX_PROCESS_TIMEOUT_MS);
    let mut child = BoundedPtyChild::spawn(&request).unwrap();
    settle(&mut child);
    let receipt = child.final_receipt().unwrap();
    assert_eq!(receipt.termination, BoundedPtyTermination::Completed);
    assert_eq!(receipt.exit_code, Some(0));
}

#[test]
#[ignore = "explicit native terminal raw-effect evidence; no inference"]
fn native_pty_effects_evidence() {
    let Some(parent) = std::env::var_os("LOCAL_AI_NATIVE_PTY_EVIDENCE_ROOT") else {
        return;
    };
    let root = std::path::PathBuf::from(parent).join(format!("native-pty-{}", std::process::id()));
    local_ai_host::private_fs::create_directory(&root).unwrap();
    let mut request = spec(&root, "interactive");
    request.timeout = Duration::from_secs(3600);
    let mut child = BoundedPtyChild::spawn(&request).unwrap();
    wait_for_output(&mut child, b"READY");
    let initial = child.snapshot().unwrap();
    child.resize(40, 120).unwrap();
    child.write_input("archive 🌟\r".as_bytes()).unwrap();
    settle(&mut child);
    let receipt = child.final_receipt().unwrap();
    assert_eq!(receipt.termination, BoundedPtyTermination::Completed);
    let output = receipt.output.retained_bytes();
    std::fs::write(root.join("output.bin"), &output).unwrap();
    std::fs::write(
        root.join("initial.json"),
        serde_json::to_vec(&initial).unwrap(),
    )
    .unwrap();
    std::fs::write(
        root.join("receipt.json"),
        serde_json::to_vec(&receipt).unwrap(),
    )
    .unwrap();
    std::fs::write(
        root.join("readback.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "scope":"native terminal component; not durable broker or UI/model qualification",
            "requested_timeout_ms":3600000,"final_state":"completed",
            "output_sha256":local_ai_core::Sha256Digest::hash(&output),
            "model_or_inference_started":false,"installed_state_changed":false
        }))
        .unwrap(),
    )
    .unwrap();
    println!("Native PTY evidence: {}", root.display());
}

#[test]
fn optional_initializer_preserves_actual_target_identity_and_arguments() {
    let root = tempfile::tempdir().unwrap();
    let mut request = spec(root.path(), "identity");
    request.initializer = Some((request.program.clone(), Duration::from_secs(2)));
    request.timeout = Duration::from_secs(1);
    let mut child = BoundedPtyChild::spawn(&request).unwrap();
    let target_id = child.process_id();
    settle(&mut child);
    let receipt = child.final_receipt().unwrap();
    assert_eq!(receipt.termination, BoundedPtyTermination::Completed);
    assert_eq!(receipt.exit_code, Some(0));
    contains(
        &receipt.output.retained_bytes(),
        &format!("PID:{target_id}"),
    );
    contains(&receipt.output.retained_bytes(), "ARGS:[\"identity\"]");
    request.initializer = Some((request.program.clone(), Duration::ZERO));
    assert!(matches!(
        BoundedPtyChild::spawn(&request),
        Err(BoundedPtyError::InvalidSpec)
    ));
    request.initializer = Some((request.program.clone(), Duration::from_secs(61)));
    let mut child = BoundedPtyChild::spawn(&request).unwrap();
    settle(&mut child);
    assert_eq!(
        child.final_receipt().unwrap().termination,
        BoundedPtyTermination::Completed
    );
    request.initializer = Some((
        std::path::PathBuf::from("relative-helper.exe"),
        Duration::from_secs(1),
    ));
    assert!(BoundedPtyChild::spawn(&request).is_err());
}
