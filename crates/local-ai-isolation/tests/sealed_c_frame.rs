#![cfg(target_os = "linux")]

use local_ai_controller::{CandidateVerifier, SealedRepositoryFile};
use local_ai_isolation::{
    SEALED_C_FRAME_EXPECTED_FINAL, SealedCFrameError, SealedCFrameVerifier,
    SealedCFrameVerifierConfig, sealed_c_frame_scenario_v1,
};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tempfile::{Builder as TempBuilder, TempDir};

const TASK: &str = include_str!("fixtures/sealed-c-frame/repository/README.md");
const HEADER: &str = include_str!("fixtures/sealed-c-frame/repository/include/frame.h");
const BASE: &str = include_str!("fixtures/sealed-c-frame/repository/src/frame.c");
const PUBLIC_CASES: &str = include_str!("fixtures/sealed-c-frame/repository/tests/public_cases.md");
const ORACLE: &str = include_str!("fixtures/sealed-c-frame/oracle/frame.c");

fn files(implementation: &str) -> Vec<SealedRepositoryFile> {
    vec![
        SealedRepositoryFile {
            path: "README.md".to_owned(),
            content: TASK.to_owned(),
            writable: false,
        },
        SealedRepositoryFile {
            path: "include/frame.h".to_owned(),
            content: HEADER.to_owned(),
            writable: false,
        },
        SealedRepositoryFile {
            path: "src/frame.c".to_owned(),
            content: implementation.to_owned(),
            writable: true,
        },
        SealedRepositoryFile {
            path: "tests/public_cases.md".to_owned(),
            content: PUBLIC_CASES.to_owned(),
            writable: false,
        },
    ]
}

fn config() -> (TempDir, SealedCFrameVerifierConfig) {
    // Cargo hard-links binary targets into `target/debug`, while production
    // identities require a unique regular file to close that mutation alias.
    let mut builder = TempBuilder::new();
    builder
        .prefix("local-ai-sealed-test-inputs-")
        .permissions(std::fs::Permissions::from_mode(0o700));
    let pinned = builder
        .tempdir_in("/tmp")
        .expect("private pinned-input directory");
    let sandbox_helper = pinned.path().join("local-ai-sandbox");
    std::fs::copy(env!("CARGO_BIN_EXE_local-ai-sandbox"), &sandbox_helper)
        .expect("copy uniquely pinned sandbox helper");
    std::fs::set_permissions(&sandbox_helper, std::fs::Permissions::from_mode(0o500))
        .expect("make pinned sandbox helper immutable to the verifier process");
    let sandbox_helper = sandbox_helper
        .canonicalize()
        .expect("canonical sandbox helper");
    let systemd_run = PathBuf::from("/usr/bin/systemd-run");
    let bash = PathBuf::from("/usr/bin/bash");
    let gcc = PathBuf::from("/usr/bin/x86_64-linux-gnu-gcc-11");
    let hidden_tests = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/sealed-c-frame/verifier/frame_tests.c")
        .canonicalize()
        .expect("canonical hidden tests");
    let config = SealedCFrameVerifierConfig {
        sandbox_helper_sha256: hash_file(&sandbox_helper),
        sandbox_helper,
        systemd_run_sha256: hash_file(&systemd_run),
        systemd_run,
        bash_sha256: hash_file(&bash),
        bash,
        gcc_sha256: hash_file(&gcc),
        gcc,
        hidden_tests_sha256: hash_file(&hidden_tests),
        hidden_tests,
        compile_timeout: Duration::from_secs(30),
        test_timeout: Duration::from_secs(10),
    };
    (pinned, config)
}

#[test]
fn exact_identity_mismatch_fails_before_candidate_materialization() {
    let scenario = sealed_c_frame_scenario_v1();
    assert_eq!(scenario.expected_final_text, SEALED_C_FRAME_EXPECTED_FINAL);
    assert_eq!(scenario.max_model_turns, 12);
    assert_eq!(scenario.max_tool_calls, 10);
    let (_pinned, mut config) = config();
    config.gcc_sha256 = "0".repeat(64);
    let error = SealedCFrameVerifier::new(config)
        .err()
        .expect("corrupt identity must be rejected");
    assert!(
        matches!(error, SealedCFrameError::DigestMismatch { name: "gcc" }),
        "unexpected preflight error: {error:?}"
    );
}

#[test]
#[ignore = "explicit host cgroup, Landlock, seccomp, GCC, sanitizer, oracle, and mutation qualification"]
fn base_oracle_and_mutations_qualify_the_hidden_verifier() {
    let (_pinned, config) = config();
    let mut verifier = SealedCFrameVerifier::new(config).expect("qualified exact inputs");

    let base = verifier
        .verify(&files(BASE), &mut || false)
        .expect("base run is a trustworthy failed test");
    assert!(!base.passed);

    let oracle = verifier
        .verify(&files(ORACLE), &mut || false)
        .expect("oracle run");
    assert!(
        oracle.passed,
        "oracle summary: {}; evidence: {}",
        oracle.summary, oracle.evidence
    );

    let accepts_trailing = ORACLE.replace(
        "input_len != 3U + declared_len",
        "input_len < 3U + declared_len",
    );
    assert_ne!(accepts_trailing, ORACLE);
    let result = verifier
        .verify(&files(&accepts_trailing), &mut || false)
        .expect("trailing-data mutation run");
    assert!(!result.passed);

    let accepts_bad_type =
        ORACLE.replace("decoded_type < 1U || decoded_type > 3U ||\n        ", "");
    assert_ne!(accepts_bad_type, ORACLE);
    let result = verifier
        .verify(&files(&accepts_bad_type), &mut || false)
        .expect("bad-type mutation run");
    assert!(!result.passed);

    let accepts_oversize = ORACLE.replace("declared_len > FRAME_MAX_PAYLOAD ||\n        ", "");
    assert_ne!(accepts_oversize, ORACLE);
    let result = verifier
        .verify(&files(&accepts_oversize), &mut || false)
        .expect("oversize mutation run");
    assert!(!result.passed);

    assert_eq!(verifier.attempts().len(), 5);
    assert!(
        verifier
            .attempts()
            .iter()
            .all(|attempt| attempt.cleanup_passed)
    );
}

fn hash_file(path: &Path) -> String {
    let mut file = File::open(path).expect("open identity input");
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 8 * 1024];
    loop {
        let count = file.read(&mut buffer).expect("hash identity input");
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    lower_hex(&hasher.finalize())
}

fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}
