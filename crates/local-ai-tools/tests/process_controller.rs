#![cfg(target_os = "linux")]

use local_ai_controller::{ActionProposal, ActionStatus, Controller};
use local_ai_core::{
    ActionId, CapabilityGrant, CapabilityName, CapabilitySet, CorrelationId, EgressPolicy,
    GrantBudget, IdempotencyKey, Locality, ProducerIdentity, ResourceId, ResourceScope,
    RetrySafety, SessionId, Sha256Digest, ToolSchemaLimits,
};
use local_ai_isolation::{LandlockAbi, SeccompProfile};
use local_ai_store::{EvidenceStore, Ledger};
use local_ai_tools::{
    LinuxProcessRunner, PROCESS_RUN_TOOL, PinnedExecutable, ProcessRunRequest, ProcessRunnerError,
    ProcessSandboxProfile, ProcessToolExecutor, ProcessToolIdentity, QualificationState,
    ToolCatalog, ToolHealth, ToolHealthState, ToolName, ToolVersion, process_tool_registration,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

fn executable(name: &str, path: &Path) -> PinnedExecutable {
    let path = path.canonicalize().expect("canonical executable");
    PinnedExecutable {
        name: name.to_owned(),
        sha256: Sha256Digest::hash(&fs::read(&path).expect("read executable")),
        path,
    }
}

fn test_profile(workspace: &Path) -> ProcessSandboxProfile {
    let helper = std::env::var_os("LOCAL_AI_TEST_SANDBOX_HELPER")
        .expect("LOCAL_AI_TEST_SANDBOX_HELPER must identify the freshly built helper");
    let bubblewrap =
        std::env::var_os("LOCAL_AI_TEST_BUBBLEWRAP").unwrap_or_else(|| "/usr/bin/bwrap".into());
    let bash = PathBuf::from("/usr/bin/bash");
    let mut programs = BTreeMap::new();
    programs.insert("bash".to_owned(), executable("bash", &bash));
    let mut root_symlinks = BTreeMap::new();
    for path in ["/bin", "/sbin", "/lib", "/lib64"] {
        let destination = PathBuf::from(path);
        if let Ok(target) = fs::read_link(&destination) {
            root_symlinks.insert(destination, target);
        }
    }
    ProcessSandboxProfile {
        version: 1,
        bubblewrap: executable("bubblewrap", Path::new(&bubblewrap)),
        sandbox_helper: executable("local-ai-sandbox", Path::new(&helper)),
        programs,
        pinned_runtime_trees: Vec::new(),
        workspace_root: workspace.canonicalize().expect("canonical workspace"),
        read_only_roots: vec![
            PathBuf::from("/usr"),
            PathBuf::from("/etc/ld.so.cache"),
            PathBuf::from("/proc"),
            PathBuf::from("/dev/null"),
            PathBuf::from("/dev/urandom"),
        ],
        additional_writable_roots: Vec::new(),
        root_symlinks,
        fixed_environment: BTreeMap::from([
            ("HOME".to_owned(), "/tmp/home".to_owned()),
            ("LC_ALL".to_owned(), "C".to_owned()),
            ("PATH".to_owned(), "/usr/bin".to_owned()),
            ("TMPDIR".to_owned(), "/tmp".to_owned()),
        ]),
        landlock_abi: LandlockAbi::V4,
        seccomp_profile: SeccompProfile::InferenceOfflineV1,
        maximum_timeout_ms: 10_000,
        terminate_grace_ms: 250,
        maximum_stdout_bytes: 16 * 1024,
        maximum_stderr_bytes: 16 * 1024,
    }
}

fn grant() -> CapabilityGrant {
    CapabilityGrant {
        name: CapabilityName::parse("process.run").expect("capability"),
        scope: ResourceScope::Exact(
            ResourceId::parse("workspace:process-fixture").expect("resource"),
        ),
        budget: GrantBudget {
            max_calls: Some(1),
            max_bytes: Some(64 * 1024),
            expires_at_ms: Some(10_000),
        },
    }
}

fn identity(runner: &LinuxProcessRunner<'_>) -> ProcessToolIdentity {
    ProcessToolIdentity {
        version: ToolVersion::parse("1.0.0").expect("version"),
        adapter_revision: "linux-bwrap-landlock-process-v1".into(),
        adapter_sha256: Sha256Digest::hash(b"process adapter fixture"),
        qualification: QualificationState::Qualified,
        qualification_evidence_sha256: Some(Sha256Digest::hash(b"process qualification")),
        health: ToolHealth {
            state: ToolHealthState::Available,
            checked_at_ms: 100,
            detail: format!("fixture bubblewrap {}", runner.profile().bubblewrap.sha256),
        },
    }
}

fn proposal(
    action_id: ActionId,
    input: serde_json::Value,
    grant: CapabilityGrant,
) -> ActionProposal {
    ActionProposal {
        action_id,
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        retry_safety: RetrySafety::RequiresReconciliation,
        action_kind: PROCESS_RUN_TOOL.into(),
        required_grant: grant,
        input,
    }
}

fn controller(state: &Path, grant: CapabilityGrant) -> Controller {
    Controller::new(
        Ledger::open(state.join("ledger.db"), 1).expect("ledger"),
        CapabilitySet::new([grant]),
        ProducerIdentity {
            adapter: "process-controller-fixture".into(),
            implementation_version: "1".into(),
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::Offline,
        },
    )
}

fn pin(
    catalog: &ToolCatalog,
    runner: &LinuxProcessRunner<'_>,
    action_id: ActionId,
    input: &serde_json::Value,
    grant: CapabilityGrant,
) -> local_ai_tools::PinnedToolAttempt {
    let search = catalog
        .search(&local_ai_tools::ToolSearchRequest {
            query: "run terminal test command".into(),
            required_capabilities: vec![grant.name.clone()],
            max_results: 5,
        })
        .expect("search process tool");
    catalog
        .pin_attempt(
            search.catalog_revision,
            &ToolName::parse(PROCESS_RUN_TOOL).expect("tool name"),
            action_id,
            input,
            vec![grant],
            runner.configuration_sha256(),
            runner.isolation_profile_sha256(),
        )
        .expect("pin process attempt")
}

#[test]
#[ignore = "requires exact Bubblewrap and freshly built local-ai-sandbox paths"]
fn registration_exposes_exclusive_command_and_argument_vector_forms() {
    let workspace = tempfile::tempdir().expect("workspace");
    let state = tempfile::tempdir().expect("state");
    let profile = test_profile(workspace.path());
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let runner = LinuxProcessRunner::new(profile, &evidence).expect("runner");
    let registration =
        process_tool_registration(&identity(&runner), &runner).expect("registration");
    assert!(registration.input_schema["properties"]["arguments"].is_object());
    assert_eq!(
        registration.input_schema["required"],
        serde_json::json!([
            "working_directory",
            "environment",
            "timeout_ms"
        ])
    );
    assert!(
        registration.input_schema["properties"]
            .get("command")
            .is_some()
    );
    assert_eq!(
        registration.input_schema["properties"]["program"]["enum"][0],
        "bash"
    );
    assert!(
        registration
            .descriptor
            .summary
            .contains("pinned executable")
            && registration.descriptor.summary.contains("new process")
    );
    assert!(
        registration.input_schema["properties"]["arguments"]["description"]
            .as_str()
            .is_some_and(|description| {
                description.contains("Actual array")
                    && description.contains("[\"-c\",\"SCRIPT\"]")
                    && description.contains("treats SCRIPT as a filename")
                    && !description.contains("lease_ledger")
            })
    );
}

#[test]
#[ignore = "requires exact Bubblewrap and freshly built local-ai-sandbox paths"]
fn isolated_process_runs_through_controller_and_retains_output() {
    let workspace = tempfile::tempdir().expect("workspace");
    let state = tempfile::tempdir().expect("state");
    let profile = test_profile(workspace.path());
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let runner = LinuxProcessRunner::new(profile, &evidence).expect("runner");
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    catalog
        .register(process_tool_registration(&identity(&runner), &runner).expect("registration"))
        .expect("catalog registration");
    let required_grant = grant();
    let input = serde_json::json!({
        "program": "bash",
        "arguments": [
            "-c",
            "set -eu; printf 'candidate-ok\\n' > result.txt; if (exec 3<>/dev/tcp/1.1.1.1/53) 2>network.err; then exit 44; fi; test ! -e /home/user/.ssh; printf 'process-ok\\n'"
        ],
        "working_directory": ".",
        "timeout_ms": 5000
    });
    let action_id = ActionId::new();
    let attempt = pin(&catalog, &runner, action_id, &input, required_grant.clone());
    let action = proposal(action_id, input, required_grant.clone());
    let mut never_cancelled = || false;
    let mut executor =
        ProcessToolExecutor::new(&runner, &evidence, &catalog, attempt, &mut never_cancelled);
    let mut controller = controller(state.path(), required_grant);
    let settled = controller
        .run(&action, &mut executor, 200)
        .expect("settled process");
    assert_eq!(settled.observation.status, ActionStatus::Passed);
    assert_eq!(settled.observation.output["exit_code"], 0);
    assert_eq!(
        settled.observation.output["stdout"]["head_text"],
        "process-ok\n"
    );
    assert_eq!(
        fs::read_to_string(workspace.path().join("result.txt")).expect("candidate output"),
        "candidate-ok\n"
    );
    evidence
        .verify(
            settled
                .observation
                .evidence_sha256
                .expect("observation evidence"),
        )
        .expect("retained observation");
}

#[test]
#[ignore = "requires exact Bubblewrap and freshly built local-ai-sandbox paths"]
fn command_shortcut_runs_through_controller_with_same_isolation() {
    let workspace = tempfile::tempdir().expect("workspace");
    let state = tempfile::tempdir().expect("state");
    let profile = test_profile(workspace.path());
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let runner = LinuxProcessRunner::new(profile, &evidence).expect("runner");
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    catalog
        .register(process_tool_registration(&identity(&runner), &runner).expect("registration"))
        .expect("catalog registration");
    let required_grant = grant();
    let input = serde_json::json!({
        "command": "set -eu; printf 'candidate-ok\\n' > result.txt; if (exec 3<>/dev/tcp/1.1.1.1/53) 2>network.err; then exit 44; fi; test ! -e /home/user/.ssh; printf 'process-ok\\n'",
        "working_directory": ".",
        "environment": {},
        "timeout_ms": 5000
    });
    let action_id = ActionId::new();
    let attempt = pin(&catalog, &runner, action_id, &input, required_grant.clone());
    let action = proposal(action_id, input, required_grant.clone());
    let mut never_cancelled = || false;
    let mut executor =
        ProcessToolExecutor::new(&runner, &evidence, &catalog, attempt, &mut never_cancelled);
    let mut controller = controller(state.path(), required_grant);
    let settled = controller
        .run(&action, &mut executor, 200)
        .expect("settled process");
    assert_eq!(settled.observation.status, ActionStatus::Passed);
    assert_eq!(settled.observation.output["exit_code"], 0);
    assert_eq!(
        settled.observation.output["stdout"]["head_text"],
        "process-ok\n"
    );
    assert_eq!(
        fs::read_to_string(workspace.path().join("result.txt")).expect("candidate output"),
        "candidate-ok\n"
    );
    evidence
        .verify(
            settled
                .observation
                .evidence_sha256
                .expect("observation evidence"),
        )
        .expect("retained observation");
}

#[test]
#[ignore = "requires exact Bubblewrap and freshly built local-ai-sandbox paths"]
fn timeout_removes_pid_namespace_descendants_before_settlement() {
    let workspace = tempfile::tempdir().expect("workspace");
    let state = tempfile::tempdir().expect("state");
    let profile = test_profile(workspace.path());
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let runner = LinuxProcessRunner::new(profile, &evidence).expect("runner");
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    catalog
        .register(process_tool_registration(&identity(&runner), &runner).expect("registration"))
        .expect("catalog registration");
    let required_grant = grant();
    let input = serde_json::json!({
        "program": "bash",
        "arguments": ["-c", "(sleep 1; printf 'survived' > survivor.txt) & wait"],
        "working_directory": ".",
        "environment": {},
        "timeout_ms": 100
    });
    let action_id = ActionId::new();
    let attempt = pin(&catalog, &runner, action_id, &input, required_grant.clone());
    let action = proposal(action_id, input, required_grant.clone());
    let mut never_cancelled = || false;
    let mut executor =
        ProcessToolExecutor::new(&runner, &evidence, &catalog, attempt, &mut never_cancelled);
    let mut controller = controller(state.path(), required_grant);
    let settled = controller
        .run(&action, &mut executor, 200)
        .expect("settled timeout");
    assert_eq!(settled.observation.status, ActionStatus::Failed);
    assert_eq!(settled.observation.output["termination"], "timed_out");
    thread::sleep(Duration::from_millis(1_300));
    assert!(!workspace.path().join("survivor.txt").exists());
}

#[test]
#[ignore = "requires exact Bubblewrap and freshly built local-ai-sandbox paths"]
fn cancellation_before_launch_never_starts_pid_namespace_descendants() {
    let workspace = tempfile::tempdir().expect("workspace");
    let state = tempfile::tempdir().expect("state");
    let profile = test_profile(workspace.path());
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let runner = LinuxProcessRunner::new(profile, &evidence).expect("runner");
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    catalog
        .register(process_tool_registration(&identity(&runner), &runner).expect("registration"))
        .expect("catalog registration");
    let required_grant = grant();
    let input = serde_json::json!({
        "program": "bash",
        "arguments": ["-c", "(sleep 1; printf 'survived' > survivor.txt) & wait"],
        "working_directory": ".",
        "environment": {},
        "timeout_ms": 5_000
    });
    let action_id = ActionId::new();
    let attempt = pin(&catalog, &runner, action_id, &input, required_grant.clone());
    let action = proposal(action_id, input, required_grant.clone());
    let mut cancel_now = || true;
    let mut executor =
        ProcessToolExecutor::new(&runner, &evidence, &catalog, attempt, &mut cancel_now);
    let mut controller = controller(state.path(), required_grant);
    let settled = controller
        .run(&action, &mut executor, 200)
        .expect("settled cancellation");
    assert_eq!(settled.observation.status, ActionStatus::Failed);
    assert_eq!(settled.observation.output["termination"], "cancelled");
    assert_eq!(settled.observation.output["elapsed_ms"], 0);
    thread::sleep(Duration::from_millis(1_300));
    assert!(!workspace.path().join("survivor.txt").exists());
}

#[test]
#[ignore = "requires exact Bubblewrap and freshly built local-ai-sandbox paths"]
fn executable_drift_is_rejected_before_a_process_starts() {
    let workspace = tempfile::tempdir().expect("workspace");
    let state = tempfile::tempdir().expect("state");
    let runtime = tempfile::tempdir().expect("runtime");
    let copied_program = runtime.path().join("bash");
    fs::copy("/usr/bin/bash", &copied_program).expect("copy program");
    let mut profile = test_profile(workspace.path());
    profile.programs = BTreeMap::from([("bash".to_owned(), executable("bash", &copied_program))]);
    profile.read_only_roots.push(runtime.path().to_path_buf());
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let runner = LinuxProcessRunner::new(profile, &evidence).expect("runner");
    fs::write(&copied_program, b"changed after pinning").expect("change program");
    let request = ProcessRunRequest {
        program: "bash".to_owned(),
        arguments: Vec::new(),
        working_directory: None,
        environment: BTreeMap::new(),
        timeout_ms: 1_000,
    };
    let mut never_cancelled = || false;
    assert!(matches!(
        runner.run(&request, &mut never_cancelled),
        Err(ProcessRunnerError::ExecutableIdentityChanged(name)) if name == "bash"
    ));
}
