#![cfg(target_os = "linux")]

use local_ai_controller::{
    CandidateVerifier, CodingQualificationEnvironment, REPOSITORY_EDIT_BATCH_TOOL,
    SealedRepositoryFile,
};
use local_ai_isolation::{
    SEALED_AEGIS_RULE_EXPECTED_FINAL, SEALED_RESUME_GRAPH_EXPECTED_FINAL,
    SEALED_ROUTE_LEDGER_EXPECTED_FINAL, SEALED_WINDOW_FORGE_EXPECTED_FINAL, SealedAegisRuleError,
    SealedAegisRuleVerifier, SealedAegisRuleVerifierConfig, sealed_aegis_rule_resume_scenario_v1,
    sealed_aegis_rule_scenario_v2, sealed_aegis_rule_unattended_scenario_v1,
    sealed_resume_graph_environment, sealed_resume_graph_unattended_scenario_v1,
    sealed_route_ledger_environment, sealed_route_ledger_unattended_scenario_v1,
    sealed_window_forge_environment, sealed_window_forge_unattended_scenario_v1,
};
use sha2::{Digest as _, Sha256};
use std::fs::File;
use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tempfile::{Builder as TempBuilder, TempDir};

const TASK: &str = include_str!("fixtures/sealed-aegis-rule/repository/README.md");
const BASE: &str = include_str!("fixtures/sealed-aegis-rule/repository/src/main.rs");
const PUBLIC_CASES: &str =
    include_str!("fixtures/sealed-aegis-rule/repository/tests/public_cases.md");
const ORACLE: &str = include_str!("fixtures/sealed-aegis-rule/oracle/main.rs");
const RESUME_TASK: &str = include_str!("fixtures/sealed-resume-graph/repository/README.md");
const RESUME_BASE: &str = include_str!("fixtures/sealed-resume-graph/repository/src/main.rs");
const RESUME_PUBLIC_CASES: &str =
    include_str!("fixtures/sealed-resume-graph/repository/tests/public_cases.md");
const RESUME_ORACLE: &str = include_str!("fixtures/sealed-resume-graph/oracle/main.rs");
const ROUTE_TASK: &str = include_str!("fixtures/sealed-route-ledger/repository/README.md");
const ROUTE_BASE: &str = include_str!("fixtures/sealed-route-ledger/repository/src/main.rs");
const ROUTE_PUBLIC_CASES: &str =
    include_str!("fixtures/sealed-route-ledger/repository/tests/public_cases.md");
const ROUTE_ORACLE: &str = include_str!("fixtures/sealed-route-ledger/oracle/main.rs");
const WINDOW_TASK: &str = include_str!("fixtures/sealed-window-forge/repository/README.md");
const WINDOW_BASE: &str = include_str!("fixtures/sealed-window-forge/repository/src/main.rs");
const WINDOW_PUBLIC_CASES: &str =
    include_str!("fixtures/sealed-window-forge/repository/tests/public_cases.md");
const WINDOW_ORACLE: &str = include_str!("fixtures/sealed-window-forge/oracle/main.rs");

fn files(implementation: &str) -> Vec<SealedRepositoryFile> {
    vec![
        SealedRepositoryFile {
            path: "README.md".to_owned(),
            content: TASK.to_owned(),
            writable: false,
        },
        SealedRepositoryFile {
            path: "src/main.rs".to_owned(),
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

fn config() -> (TempDir, SealedAegisRuleVerifierConfig) {
    let mut builder = TempBuilder::new();
    builder
        .prefix("local-ai-aegis-test-inputs-")
        .permissions(std::fs::Permissions::from_mode(0o700));
    let pinned = builder
        .tempdir_in("/tmp")
        .expect("private pinned-input directory");
    let sandbox_helper = pinned.path().join("local-ai-sandbox");
    std::fs::copy(env!("CARGO_BIN_EXE_local-ai-sandbox"), &sandbox_helper)
        .expect("copy uniquely pinned sandbox helper");
    std::fs::set_permissions(&sandbox_helper, std::fs::Permissions::from_mode(0o500))
        .expect("make pinned sandbox helper immutable to verifier process");
    let sandbox_helper = sandbox_helper
        .canonicalize()
        .expect("canonical sandbox helper");
    let systemd_run = PathBuf::from("/usr/bin/systemd-run");
    let bash = PathBuf::from("/usr/bin/bash");
    let rustc_sysroot =
        PathBuf::from("/home/user/.rustup/toolchains/1.97.1-x86_64-unknown-linux-gnu");
    let rustc = rustc_sysroot.join("bin/rustc");
    let linker = PathBuf::from("/usr/bin/x86_64-linux-gnu-gcc-11");
    let hidden_tests = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/sealed-aegis-rule/verifier/aegis_rule_tests.rs")
        .canonicalize()
        .expect("canonical hidden tests");
    let config = SealedAegisRuleVerifierConfig {
        sandbox_helper_sha256: hash_file(&sandbox_helper),
        sandbox_helper,
        systemd_run_sha256: hash_file(&systemd_run),
        systemd_run,
        bash_sha256: hash_file(&bash),
        bash,
        rustc_sha256: hash_file(&rustc),
        rustc,
        rustc_sysroot,
        linker_sha256: hash_file(&linker),
        linker,
        hidden_tests_sha256: hash_file(&hidden_tests),
        hidden_tests,
        compile_timeout: Duration::from_mins(1),
        test_timeout: Duration::from_secs(15),
    };
    (pinned, config)
}

fn resume_files(implementation: &str) -> Vec<SealedRepositoryFile> {
    vec![
        SealedRepositoryFile {
            path: "README.md".to_owned(),
            content: RESUME_TASK.to_owned(),
            writable: false,
        },
        SealedRepositoryFile {
            path: "src/main.rs".to_owned(),
            content: implementation.to_owned(),
            writable: true,
        },
        SealedRepositoryFile {
            path: "tests/public_cases.md".to_owned(),
            content: RESUME_PUBLIC_CASES.to_owned(),
            writable: false,
        },
    ]
}

fn resume_config() -> (TempDir, SealedAegisRuleVerifierConfig) {
    let (pinned, mut exact) = config();
    let hidden_tests = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/sealed-resume-graph/verifier/resume_graph_tests.rs")
        .canonicalize()
        .expect("canonical ResumeGraph hidden tests");
    exact.hidden_tests_sha256 = hash_file(&hidden_tests);
    exact.hidden_tests = hidden_tests;
    (pinned, exact)
}

fn route_files(implementation: &str) -> Vec<SealedRepositoryFile> {
    vec![
        SealedRepositoryFile {
            path: "README.md".to_owned(),
            content: ROUTE_TASK.to_owned(),
            writable: false,
        },
        SealedRepositoryFile {
            path: "src/main.rs".to_owned(),
            content: implementation.to_owned(),
            writable: true,
        },
        SealedRepositoryFile {
            path: "tests/public_cases.md".to_owned(),
            content: ROUTE_PUBLIC_CASES.to_owned(),
            writable: false,
        },
    ]
}

fn route_config() -> (TempDir, SealedAegisRuleVerifierConfig) {
    let (pinned, mut exact) = config();
    let hidden_tests = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/sealed-route-ledger/verifier/route_ledger_tests.rs")
        .canonicalize()
        .expect("canonical RouteLedger hidden tests");
    exact.hidden_tests_sha256 = hash_file(&hidden_tests);
    exact.hidden_tests = hidden_tests;
    (pinned, exact)
}

fn window_files(implementation: &str) -> Vec<SealedRepositoryFile> {
    vec![
        SealedRepositoryFile {
            path: "README.md".to_owned(),
            content: WINDOW_TASK.to_owned(),
            writable: false,
        },
        SealedRepositoryFile {
            path: "src/main.rs".to_owned(),
            content: implementation.to_owned(),
            writable: true,
        },
        SealedRepositoryFile {
            path: "tests/public_cases.md".to_owned(),
            content: WINDOW_PUBLIC_CASES.to_owned(),
            writable: false,
        },
    ]
}

fn window_config() -> (TempDir, SealedAegisRuleVerifierConfig) {
    let (pinned, mut exact) = config();
    let hidden_tests = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/sealed-window-forge/verifier/window_forge_tests.rs")
        .canonicalize()
        .expect("canonical WindowForge hidden tests");
    exact.hidden_tests_sha256 = hash_file(&hidden_tests);
    exact.hidden_tests = hidden_tests;
    (pinned, exact)
}

#[test]
fn scenario_and_identity_are_fixed_before_model_use() {
    let scenario = sealed_aegis_rule_scenario_v2();
    assert_eq!(
        scenario.expected_final_text,
        SEALED_AEGIS_RULE_EXPECTED_FINAL
    );
    assert_eq!(scenario.max_model_turns, 16);
    assert_eq!(scenario.max_tool_calls, 16);
    assert_eq!(scenario.max_output_tokens_per_turn, 20_480);
    assert_eq!(scenario.context_budget_tokens, 32_768);

    let unattended = sealed_aegis_rule_unattended_scenario_v1();
    assert_eq!(unattended.name, "sealed-aegis-rule-unattended-v1");
    assert!(unattended.system_prompt.is_none());
    assert_eq!(unattended.max_model_turns, 128);
    assert_eq!(unattended.max_tool_calls, 128);
    assert_eq!(unattended.max_output_tokens_per_turn, 20_480);
    assert_eq!(unattended.context_budget_tokens, 32_768);
    assert_eq!(unattended.context_checkpoint_trigger_tokens, Some(12_000));

    let receipt_sha256 = "a".repeat(64);
    let resumed = sealed_aegis_rule_resume_scenario_v1(&receipt_sha256);
    assert_eq!(resumed.name, "sealed-aegis-rule-resume-v1");
    assert!(resumed.user_prompt.contains(&receipt_sha256));
    assert!(resumed.user_prompt.contains("previously compiled"));
    assert_eq!(resumed.max_model_turns, 16);
    assert_eq!(resumed.max_tool_calls, 16);
    assert_eq!(resumed.context_budget_tokens, 32_768);

    let (_pinned, mut exact) = config();
    exact.rustc_sha256 = "0".repeat(64);
    let error = SealedAegisRuleVerifier::new(exact)
        .err()
        .expect("corrupt compiler identity must fail");
    assert!(matches!(
        error,
        SealedAegisRuleError::DigestMismatch { name: "rustc" }
    ));

    let (_pinned, mut raw_linker) = config();
    raw_linker.linker = PathBuf::from("/usr/bin/x86_64-linux-gnu-ld.bfd");
    raw_linker.linker_sha256 = hash_file(&raw_linker.linker);
    let error = SealedAegisRuleVerifier::new(raw_linker)
        .err()
        .expect("raw ld must be rejected before model work");
    assert!(matches!(
        error,
        SealedAegisRuleError::InvalidConfig(
            "linker must be an exact GCC-compatible compiler driver, not raw ld"
        )
    ));

    let (_pinned, exact) = config();
    let environment = local_ai_isolation::sealed_aegis_rule_environment(exact)
        .expect("qualified sealed environment");
    let batch_edit = environment
        .tool_definitions()
        .iter()
        .find(|definition| definition.name == REPOSITORY_EDIT_BATCH_TOOL)
        .expect("sealed qualifier exposes atomic batch repair");
    assert_eq!(
        batch_edit.input_schema["properties"]["edits"]["maxItems"],
        8
    );
}

#[test]
fn resume_graph_scenario_is_distinct_and_bounded() {
    let scenario = sealed_resume_graph_unattended_scenario_v1();
    assert_eq!(scenario.name, "sealed-resume-graph-unattended-v1");
    assert_eq!(
        scenario.expected_final_text,
        SEALED_RESUME_GRAPH_EXPECTED_FINAL
    );
    assert_eq!(scenario.max_model_turns, 128);
    assert_eq!(scenario.max_tool_calls, 128);
    assert_eq!(scenario.max_output_tokens_per_turn, 20_480);
    assert_eq!(scenario.context_budget_tokens, 32_768);
    assert_eq!(scenario.max_audit_reasoning_tokens_per_turn, Some(1_024));
}

#[test]
fn window_forge_scenario_is_distinct_bounded_and_batch_capable() {
    let scenario = sealed_window_forge_unattended_scenario_v1();
    assert_eq!(scenario.name, "sealed-window-forge-unattended-v1");
    assert_eq!(
        scenario.expected_final_text,
        SEALED_WINDOW_FORGE_EXPECTED_FINAL
    );
    assert_eq!(scenario.max_model_turns, 128);
    assert_eq!(scenario.max_tool_calls, 128);
    assert_eq!(scenario.max_output_tokens_per_turn, 20_480);
    assert_eq!(scenario.context_budget_tokens, 32_768);
    assert_eq!(scenario.max_audit_reasoning_tokens_per_turn, Some(1_024));

    let (_pinned, exact) = window_config();
    let environment =
        sealed_window_forge_environment(exact).expect("qualified WindowForge environment");
    assert!(
        environment
            .tool_definitions()
            .iter()
            .any(|definition| definition.name == REPOSITORY_EDIT_BATCH_TOOL)
    );
}

#[test]
fn route_ledger_scenario_is_distinct_bounded_and_batch_capable() {
    let scenario = sealed_route_ledger_unattended_scenario_v1();
    assert_eq!(scenario.name, "sealed-route-ledger-unattended-v1");
    assert_eq!(
        scenario.expected_final_text,
        SEALED_ROUTE_LEDGER_EXPECTED_FINAL
    );
    assert_eq!(scenario.max_model_turns, 128);
    assert_eq!(scenario.max_tool_calls, 128);
    assert_eq!(scenario.max_output_tokens_per_turn, 20_480);
    assert_eq!(scenario.context_budget_tokens, 32_768);
    assert_eq!(scenario.max_audit_reasoning_tokens_per_turn, Some(1_024));

    let (_pinned, exact) = route_config();
    let environment =
        sealed_route_ledger_environment(exact).expect("qualified RouteLedger environment");
    assert!(
        environment
            .tool_definitions()
            .iter()
            .any(|definition| definition.name == REPOSITORY_EDIT_BATCH_TOOL)
    );
}

#[test]
#[ignore = "explicit host cgroup, Landlock, seccomp, Rust compiler, RouteLedger oracle, and mutation qualification"]
fn route_ledger_oracle_and_semantic_mutation_qualify_the_hidden_verifier() {
    let (_pinned, exact) = route_config();
    let mut environment =
        sealed_route_ledger_environment(exact).expect("qualified RouteLedger inputs");
    let preflight = environment
        .verifier_mut()
        .preflight(&mut || false)
        .expect("isolated compiler/linker preflight");
    assert!(preflight.passed, "preflight evidence: {preflight:?}");

    let base = environment
        .verifier_mut()
        .verify(&route_files(ROUTE_BASE), &mut || false)
        .expect("stub produces a trustworthy line-gate failure");
    assert!(!base.passed);
    assert!(base.summary.contains("physical"));

    let oracle = environment
        .verifier_mut()
        .verify(&route_files(ROUTE_ORACLE), &mut || false)
        .expect("RouteLedger oracle run");
    assert!(
        oracle.passed,
        "oracle summary: {}; evidence: {}",
        oracle.summary, oracle.evidence
    );

    let mutation = ROUTE_ORACLE.replacen(
        "self.capacity >= minimum_capacity",
        "self.capacity > minimum_capacity",
        1,
    );
    assert_ne!(mutation, ROUTE_ORACLE, "semantic mutation anchor changed");
    let rejected = environment
        .verifier_mut()
        .verify(&route_files(&mutation), &mut || false)
        .expect("semantic mutation produces trustworthy failure");
    assert!(
        !rejected.passed,
        "minimum-capacity boundary mutation escaped hidden verifier"
    );
}

#[test]
#[ignore = "explicit host cgroup, Landlock, seccomp, Rust compiler, WindowForge oracle, and mutation qualification"]
fn window_forge_oracle_and_semantic_mutation_qualify_the_hidden_verifier() {
    let (_pinned, exact) = window_config();
    let mut environment =
        sealed_window_forge_environment(exact).expect("qualified WindowForge inputs");
    let preflight = environment
        .verifier_mut()
        .preflight(&mut || false)
        .expect("isolated compiler/linker preflight");
    assert!(preflight.passed, "preflight evidence: {preflight:?}");

    let base = environment
        .verifier_mut()
        .verify(&window_files(WINDOW_BASE), &mut || false)
        .expect("stub produces a trustworthy line-gate failure");
    assert!(!base.passed);
    assert!(base.summary.contains("physical"));

    let oracle = environment
        .verifier_mut()
        .verify(&window_files(WINDOW_ORACLE), &mut || false)
        .expect("WindowForge oracle run");
    assert!(
        oracle.passed,
        "oracle summary: {}; evidence: {}",
        oracle.summary, oracle.evidence
    );

    let mutation = WINDOW_ORACLE.replacen(
        "let complete = window.is_complete(schema)?;",
        "let complete = !window.is_complete(schema)?;",
        1,
    );
    assert_ne!(mutation, WINDOW_ORACLE, "semantic mutation anchor changed");
    let rejected = environment
        .verifier_mut()
        .verify(&window_files(&mutation), &mut || false)
        .expect("semantic mutation produces trustworthy failure");
    assert!(
        !rejected.passed,
        "semantic mutation escaped hidden verifier"
    );
}

#[test]
#[ignore = "explicit host cgroup, Landlock, seccomp, Rust compiler, ResumeGraph oracle, and mutation qualification"]
fn resume_graph_oracle_and_semantic_mutation_qualify_the_hidden_verifier() {
    let (_pinned, exact) = resume_config();
    let mut environment =
        sealed_resume_graph_environment(exact).expect("qualified ResumeGraph inputs");
    let preflight = environment
        .verifier_mut()
        .preflight(&mut || false)
        .expect("isolated compiler/linker preflight");
    assert!(preflight.passed, "preflight evidence: {preflight:?}");

    let base = environment
        .verifier_mut()
        .verify(&resume_files(RESUME_BASE), &mut || false)
        .expect("stub produces a trustworthy line-gate failure");
    assert!(!base.passed);
    assert!(base.summary.contains("physical"));

    let oracle = environment
        .verifier_mut()
        .verify(&resume_files(RESUME_ORACLE), &mut || false)
        .expect("ResumeGraph oracle run");
    assert!(
        oracle.passed,
        "oracle summary: {}; evidence: {}",
        oracle.summary, oracle.evidence
    );

    let weak_blocking = RESUME_ORACLE.replace(
        "OwnState::Exhausted | OwnState::Cancelled",
        "OwnState::Cancelled",
    );
    assert_ne!(weak_blocking, RESUME_ORACLE);
    let mutation = environment
        .verifier_mut()
        .verify(&resume_files(&weak_blocking), &mut || false)
        .expect("ResumeGraph semantic mutation run");
    assert!(
        !mutation.passed,
        "exhausted dependency must block descendants"
    );
    assert_eq!(environment.verifier().attempts().len(), 3);
}

#[test]
#[ignore = "explicit host cgroup, Landlock, seccomp, Rust compiler, oracle, and mutation qualification"]
fn base_oracle_and_semantic_mutation_qualify_the_hidden_verifier() {
    let (_pinned, exact) = config();
    let mut verifier = SealedAegisRuleVerifier::new(exact).expect("qualified exact inputs");
    let preflight = verifier
        .preflight(&mut || false)
        .expect("isolated compiler/linker preflight");
    assert!(preflight.passed, "preflight evidence: {preflight:?}");

    let base = verifier
        .verify(&files(BASE), &mut || false)
        .expect("stub produces a trustworthy line-gate failure");
    assert!(!base.passed);
    assert!(base.summary.contains("physical"));

    let broken = format!("{ORACLE}\ncompile_error!(\"intentional candidate failure\");\n");
    let compile_failure = verifier
        .verify(&files(&broken), &mut || false)
        .expect("candidate compile failure with passing infrastructure canary");
    assert!(!compile_failure.passed);
    assert!(compile_failure.summary.contains("did not compile"));

    let oracle = verifier
        .verify(&files(ORACLE), &mut || false)
        .expect("oracle run");
    assert!(
        oracle.passed,
        "oracle summary: {}; evidence: {}",
        oracle.summary, oracle.evidence
    );
    let oracle_test = oracle.evidence["test"]
        .as_object()
        .expect("passing oracle retains the hidden-test receipt");
    assert_eq!(
        oracle_test["cgroup"]["memory_high_bytes"],
        serde_json::json!(192 * 1024 * 1024_u64)
    );
    assert_eq!(
        oracle_test["cgroup"]["memory_max_bytes"],
        serde_json::json!(192 * 1024 * 1024_u64)
    );
    assert_eq!(
        oracle_test["scope_runtime_max_seconds"],
        serde_json::json!(20_u64)
    );

    let weak_and = ORACLE.replace(
        "Self::And(left, right) => left.evaluate(packet) && right.evaluate(packet)",
        "Self::And(left, right) => left.evaluate(packet) || right.evaluate(packet)",
    );
    assert_ne!(weak_and, ORACLE);
    let mutation = verifier
        .verify(&files(&weak_and), &mut || false)
        .expect("semantic mutation run");
    assert!(!mutation.passed, "weakened boolean semantics must fail");

    assert_eq!(verifier.attempts().len(), 4);
    assert_eq!(verifier.preflight_receipts().len(), 2);
    assert!(
        verifier
            .attempts()
            .iter()
            .all(|attempt| attempt.cleanup_passed)
    );
}

#[test]
#[ignore = "explicit host cgroup and sandbox verifier-infrastructure rejection"]
fn gcc_named_non_driver_fails_isolated_preflight_before_candidate_work() {
    let (pinned, mut exact) = config();
    let fake_driver = pinned.path().join("fake-gcc");
    std::fs::copy("/usr/bin/false", &fake_driver).expect("copy fake exact driver");
    std::fs::set_permissions(&fake_driver, std::fs::Permissions::from_mode(0o500))
        .expect("make fake exact driver immutable to verifier process");
    exact.linker = fake_driver
        .canonicalize()
        .expect("canonical fake exact driver");
    exact.linker_sha256 = hash_file(&exact.linker);

    let mut verifier =
        SealedAegisRuleVerifier::new(exact).expect("identity admission precedes capability probe");
    let preflight = verifier
        .preflight(&mut || false)
        .expect("failed compile is retained evidence rather than an internal error");
    assert!(!preflight.passed);
    assert!(!preflight.compile.command.passed());
    assert!(preflight.execute.is_none());
    assert!(verifier.attempts().is_empty());
}

#[test]
#[ignore = "explicit exact retained-snapshot requalification under the host verifier"]
fn retained_snapshot_candidate_qualifies_without_model_reentry() {
    let snapshot = PathBuf::from(
        std::env::var_os("LOCAL_AI_AEGIS_RETAINED_SNAPSHOT")
            .expect("LOCAL_AI_AEGIS_RETAINED_SNAPSHOT"),
    );
    let expected_snapshot_sha256 = std::env::var("LOCAL_AI_AEGIS_RETAINED_SNAPSHOT_SHA256")
        .expect("LOCAL_AI_AEGIS_RETAINED_SNAPSHOT_SHA256");
    let expected_candidate_sha256 = std::env::var("LOCAL_AI_AEGIS_RETAINED_CANDIDATE_SHA256")
        .expect("LOCAL_AI_AEGIS_RETAINED_CANDIDATE_SHA256");
    let expected_source_sha256 = std::env::var("LOCAL_AI_AEGIS_RETAINED_SOURCE_SHA256")
        .expect("LOCAL_AI_AEGIS_RETAINED_SOURCE_SHA256");
    assert_eq!(hash_file(&snapshot), expected_snapshot_sha256);

    let snapshot: serde_json::Value =
        serde_json::from_slice(&std::fs::read(snapshot).expect("read exact retained snapshot"))
            .expect("parse exact retained snapshot");
    assert_eq!(
        snapshot["kind"],
        serde_json::json!("sealed_repository_qualification_evidence_v1")
    );
    assert_eq!(
        snapshot["candidate_sha256"],
        serde_json::json!(expected_candidate_sha256.as_str())
    );
    let source = snapshot["repository_files"]
        .as_array()
        .expect("repository_files array")
        .iter()
        .find(|file| file["path"] == "src/main.rs" && file["writable"] == true)
        .and_then(|file| file["content"].as_str())
        .expect("retained writable source");
    assert_eq!(
        lower_hex(&Sha256::digest(source.as_bytes())),
        expected_source_sha256
    );

    let (_pinned, exact) = config();
    let mut verifier = SealedAegisRuleVerifier::new(exact).expect("qualified exact inputs");
    let preflight = verifier
        .preflight(&mut || false)
        .expect("isolated compiler/linker preflight");
    assert!(preflight.passed, "preflight evidence: {preflight:?}");
    let verification = verifier
        .verify(&files(source), &mut || false)
        .expect("retained candidate verification");
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "candidate_sha256": expected_candidate_sha256.as_str(),
            "source_sha256": expected_source_sha256.as_str(),
            "passed": verification.passed,
            "summary": verification.summary.as_str(),
            "evidence": &verification.evidence,
            "preflights": verifier.preflight_receipts(),
        }))
        .expect("serialize retained qualification")
    );
    assert!(
        verification.passed,
        "retained candidate failed: {}",
        verification.summary
    );
}

fn hash_file(path: &Path) -> String {
    let mut file = File::open(path).expect("open exact input");
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 8 * 1024];
    loop {
        let count = file.read(&mut buffer).expect("hash exact input");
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
