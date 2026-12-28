#![cfg(unix)]

use local_ai_core::SamplingParameters;
use local_ai_model::{AdapterError, AdapterLimits, ColibriProcess, LaunchSpec};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::time::{Duration, Instant};

fn fixture(mode: &str, mut limits: AdapterLimits) -> (LaunchSpec, AdapterLimits) {
    limits.startup_timeout = Duration::from_millis(250);
    limits.request_timeout = Duration::from_millis(250);
    limits.cancel_grace = Duration::from_millis(100);
    limits.shutdown_grace = Duration::from_millis(100);
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake-colibri.sh");
    let mut environment = BTreeMap::new();
    environment.insert(OsString::from("FAKE_MODE"), OsString::from(mode));
    environment.insert(OsString::from("LC_ALL"), OsString::from("C"));
    (
        LaunchSpec {
            program: PathBuf::from("/bin/bash"),
            arguments: vec![script.into_os_string()],
            environment,
            clear_environment: true,
            current_directory: None,
        },
        limits,
    )
}

#[test]
fn persistent_process_round_trips_split_utf8_and_multiple_requests() {
    let (spec, limits) = fixture("normal", AdapterLimits::default());
    let mut process = ColibriProcess::spawn(&spec, limits).unwrap();
    for id in ["one", "two"] {
        let result = process.generate(id, b"hello", 8, || false).unwrap();
        assert_eq!(result.text, "hello 🌍");
        assert_eq!(result.accepted_prompt_tokens, 2);
        assert_eq!(result.stats.completion_tokens, 2);
        assert!(!result.cancelled);
    }
    assert!(process.is_running().unwrap());
}

#[test]
fn graceful_shutdown_receipt_is_observed_and_idempotent() {
    let (spec, limits) = fixture("normal", AdapterLimits::default());
    let mut process = ColibriProcess::spawn(&spec, limits).unwrap();
    let process_id = process.process_id();
    let receipt = process.stop_with_receipt();
    assert_eq!(receipt.process_id, process_id);
    assert!(receipt.launch_child_graceful());
    assert!(!receipt.forced_termination());
    assert!(receipt.exit_status_observed());
    assert_eq!(receipt.exit_code, Some(0));
    assert_eq!(receipt.exit_signal, None);
    assert_eq!(process.stop_with_receipt(), receipt);
    assert!(!process.is_running().unwrap());
}

#[test]
fn fixed_point_sampling_reaches_the_exact_wire_fields() {
    let (spec, limits) = fixture("sampling_check", AdapterLimits::default());
    let mut process = ColibriProcess::spawn(&spec, limits).unwrap();
    let outcome = process
        .generate_with_sampling(
            "sampled",
            b"hello",
            8,
            SamplingParameters {
                temperature_milli: 1_000,
                top_p_milli: 950,
            },
            || false,
        )
        .unwrap();
    assert_eq!(outcome.stats.completion_tokens, 0);
}

#[test]
fn cancellation_is_sent_and_cleanly_settled() {
    let (spec, limits) = fixture("cancellable", AdapterLimits::default());
    let mut process = ColibriProcess::spawn(&spec, limits).unwrap();
    let result = process.generate("cancel-me", b"hello", 8, || true).unwrap();
    assert!(result.cancelled);
    assert_eq!(result.stats.completion_tokens, 0);
}

#[test]
fn startup_and_request_timeouts_are_bounded() {
    let (spec, limits) = fixture("startup_hang", AdapterLimits::default());
    let started = Instant::now();
    assert!(matches!(
        ColibriProcess::spawn(&spec, limits),
        Err(AdapterError::StartupTimeout)
    ));
    assert!(started.elapsed() < Duration::from_secs(2));

    let (spec, limits) = fixture("request_hang", AdapterLimits::default());
    let mut process = ColibriProcess::spawn(&spec, limits).unwrap();
    let started = Instant::now();
    assert!(matches!(
        process.generate("timeout", b"hello", 8, || false),
        Err(AdapterError::RequestTimeout { forced_kill: true })
    ));
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(!process.is_running().unwrap());
    let receipt = process.stop_with_receipt();
    assert!(receipt.forced_termination());
    assert!(!receipt.launch_child_graceful());
    assert!(receipt.exit_status_observed());
    assert_eq!(receipt.exit_signal, Some(9));
}

#[test]
fn crash_and_protocol_faults_are_not_retried() {
    for mode in [
        "crash",
        "unknown",
        "wrong_id",
        "data_before_accept",
        "duplicate_accept",
        "bad_terminator",
    ] {
        let (spec, limits) = fixture(mode, AdapterLimits::default());
        let mut process = ColibriProcess::spawn(&spec, limits).unwrap();
        let result = process.generate("fault", b"hello", 8, || false);
        assert!(result.is_err(), "mode {mode} unexpectedly passed");
    }
}

#[test]
fn stderr_is_drained_concurrently_and_retained_as_a_bounded_tail() {
    let limits = AdapterLimits {
        max_stderr_bytes: 128,
        ..AdapterLimits::default()
    };
    let (spec, limits) = fixture("stderr_flood", limits);
    let mut process = ColibriProcess::spawn(&spec, limits).unwrap();
    process.generate("stderr", b"hello", 8, || false).unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    let snapshot = loop {
        let snapshot = process.stderr_snapshot();
        if snapshot.total_bytes == 16_000 || Instant::now() >= deadline {
            break snapshot;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(snapshot.bytes.len(), 128);
    assert_eq!(snapshot.total_bytes, 16_000);
    assert!(snapshot.truncated);
}

#[test]
fn request_validation_happens_before_wire_submission() {
    let (spec, limits) = fixture("normal", AdapterLimits::default());
    let mut process = ColibriProcess::spawn(&spec, limits).unwrap();
    assert!(matches!(
        process.generate("bad id", b"hello", 8, || false),
        Err(AdapterError::InvalidRequest(_))
    ));
    assert!(matches!(
        process.generate("nul", b"a\0b", 8, || false),
        Err(AdapterError::InvalidRequest(_))
    ));
    assert!(matches!(
        process.generate("zero", b"hello", 0, || false),
        Err(AdapterError::InvalidRequest(_))
    ));
    assert!(matches!(
        process.generate_with_sampling(
            "invalid-sampling",
            b"hello",
            8,
            SamplingParameters {
                temperature_milli: 2_001,
                top_p_milli: 1_000,
            },
            || false
        ),
        Err(AdapterError::InvalidRequest(_))
    ));
    let valid = process
        .generate("still-alive", b"hello", 8, || false)
        .unwrap();
    assert_eq!(valid.text, "hello 🌍");
}

#[test]
fn response_bounds_and_utf8_fail_closed() {
    let limits = AdapterLimits {
        max_response_bytes: 7,
        ..AdapterLimits::default()
    };
    let (spec, limits) = fixture("oversize_response", limits);
    let mut process = ColibriProcess::spawn(&spec, limits).unwrap();
    assert!(matches!(
        process.generate("large", b"hello", 8, || false),
        Err(AdapterError::ResponseTooLarge { limit: 7 })
    ));
    assert!(!process.is_running().unwrap());

    let (spec, limits) = fixture("invalid_utf8", AdapterLimits::default());
    let mut process = ColibriProcess::spawn(&spec, limits).unwrap();
    assert!(matches!(
        process.generate("utf8", b"hello", 8, || false),
        Err(AdapterError::NonUtf8Response)
    ));
    assert!(!process.is_running().unwrap());
}

#[test]
fn remote_request_error_does_not_poison_a_healthy_runtime() {
    let (spec, limits) = fixture("recoverable_error", AdapterLimits::default());
    let mut process = ColibriProcess::spawn(&spec, limits).unwrap();
    assert!(matches!(
        process.generate("too-long", b"hello", 8, || false),
        Err(AdapterError::Remote(message)) if message == "CONTEXT_EXCEEDED 9 8"
    ));
    let result = process
        .generate("next-request", b"hello", 8, || false)
        .unwrap();
    assert_eq!(result.stats.completion_tokens, 0);
    assert!(process.is_running().unwrap());
}

#[test]
fn timeout_can_cancel_cleanly_without_poisoning_runtime() {
    let (spec, limits) = fixture("cancellable", AdapterLimits::default());
    let mut process = ColibriProcess::spawn(&spec, limits).unwrap();
    assert!(matches!(
        process.generate("timeout-clean", b"hello", 8, || false),
        Err(AdapterError::RequestTimeout { forced_kill: false })
    ));
    assert!(process.is_running().unwrap());
}

#[test]
fn launch_clears_parent_environment() {
    assert!(std::env::var_os("HOME").is_some());
    let (spec, limits) = fixture("env_check", AdapterLimits::default());
    let mut process = ColibriProcess::spawn(&spec, limits).unwrap();
    process.generate("env", b"hello", 8, || false).unwrap();
}

#[test]
fn ten_thousand_turn_persistent_session_stress() {
    let limits = AdapterLimits {
        request_timeout: Duration::from_secs(2),
        ..AdapterLimits::default()
    };
    let (spec, limits) = fixture("normal", limits);
    let mut process = ColibriProcess::spawn(&spec, limits).unwrap();
    for index in 0..10_000 {
        let id = format!("stress-{index}");
        let result = process.generate(&id, b"hello", 8, || false).unwrap();
        assert_eq!(result.text, "hello 🌍");
    }
    assert!(process.is_running().unwrap());
}
