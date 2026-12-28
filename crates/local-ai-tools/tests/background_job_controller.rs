#![cfg(target_os = "linux")]

use local_ai_controller::{ActionProposal, ActionStatus, Controller, SettledAction};
use local_ai_core::{
    ActionId, CapabilityGrant, CapabilityName, CapabilitySet, CorrelationId, EgressPolicy,
    GrantBudget, IdempotencyKey, JobId, Locality, ProducerIdentity, ResourceId, ResourceScope,
    RetrySafety, SessionId, Sha256Digest, ToolSchemaLimits,
};
use local_ai_isolation::{LandlockAbi, SeccompProfile};
use local_ai_store::{EvidenceStore, Ledger};
use local_ai_tools::{
    LinuxBackgroundJobManager, LinuxProcessRunner, PROCESS_JOB_CANCEL_TOOL, PROCESS_JOB_START_TOOL,
    PROCESS_JOB_STATUS_TOOL, PinnedExecutable, ProcessJobToolExecutor, ProcessSandboxProfile,
    ProcessToolIdentity, QualificationState, ToolCatalog, ToolHealth, ToolHealthState, ToolName,
    ToolVersion, process_job_tool_registrations,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

fn executable(name: &str, path: &Path) -> PinnedExecutable {
    let path = path.canonicalize().expect("canonical executable");
    PinnedExecutable {
        name: name.to_owned(),
        sha256: Sha256Digest::hash(&fs::read(&path).expect("read executable")),
        path,
    }
}

fn process_profile(workspace: &Path) -> ProcessSandboxProfile {
    let helper =
        std::env::var_os("LOCAL_AI_TEST_SANDBOX_HELPER").expect("LOCAL_AI_TEST_SANDBOX_HELPER");
    let bubblewrap =
        std::env::var_os("LOCAL_AI_TEST_BUBBLEWRAP").unwrap_or_else(|| "/usr/bin/bwrap".into());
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
        programs: BTreeMap::from([(
            "bash".into(),
            executable("bash", Path::new("/usr/bin/bash")),
        )]),
        pinned_runtime_trees: Vec::new(),
        workspace_root: workspace.canonicalize().expect("workspace"),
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
            ("HOME".into(), "/tmp/home".into()),
            ("LC_ALL".into(), "C".into()),
            ("PATH".into(), "/usr/bin".into()),
            ("TMPDIR".into(), "/tmp".into()),
        ]),
        landlock_abi: LandlockAbi::V4,
        seccomp_profile: SeccompProfile::InferenceOfflineV1,
        maximum_timeout_ms: 10_000,
        terminate_grace_ms: 100,
        maximum_stdout_bytes: 16 * 1024,
        maximum_stderr_bytes: 16 * 1024,
    }
}

fn identity(runner: &LinuxProcessRunner<'_>) -> ProcessToolIdentity {
    ProcessToolIdentity {
        version: ToolVersion::parse("1.0.0").expect("version"),
        adapter_revision: "linux-background-job-v1".into(),
        adapter_sha256: Sha256Digest::hash(b"background job adapter fixture"),
        qualification: QualificationState::Qualified,
        qualification_evidence_sha256: Some(Sha256Digest::hash(b"qualification")),
        health: ToolHealth {
            state: ToolHealthState::Available,
            checked_at_ms: 100,
            detail: format!("fixture bubblewrap {}", runner.profile().bubblewrap.sha256),
        },
    }
}

fn grant(name: &str) -> CapabilityGrant {
    CapabilityGrant {
        name: CapabilityName::parse(name).expect("capability"),
        scope: ResourceScope::Exact(
            ResourceId::parse("workspace:background-job-fixture").expect("resource"),
        ),
        budget: GrantBudget {
            max_calls: Some(100),
            max_bytes: Some(1024 * 1024),
            expires_at_ms: Some(100_000),
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn run_operation(
    controller: &mut Controller,
    manager: &mut LinuxBackgroundJobManager,
    evidence: &EvidenceStore,
    catalog: &ToolCatalog,
    tool: &str,
    input: Value,
    observed_at_ms: i64,
) -> SettledAction {
    let required_grant = grant(tool);
    let action_id = ActionId::new();
    let search = catalog
        .search(&local_ai_tools::ToolSearchRequest {
            query: tool.into(),
            required_capabilities: vec![required_grant.name.clone()],
            max_results: 5,
        })
        .expect("search");
    let attempt = catalog
        .pin_attempt(
            search.catalog_revision,
            &ToolName::parse(tool).expect("tool name"),
            action_id,
            &input,
            vec![required_grant.clone()],
            manager.configuration_sha256(),
            manager.isolation_profile_sha256(),
        )
        .expect("pin attempt");
    let isolation_profile_sha256 = manager.isolation_profile_sha256();
    let proposal = ActionProposal {
        action_id,
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        retry_safety: if tool == PROCESS_JOB_STATUS_TOOL {
            RetrySafety::Idempotent
        } else {
            RetrySafety::RequiresReconciliation
        },
        action_kind: tool.into(),
        required_grant,
        input,
    };
    let mut executor = ProcessJobToolExecutor::new(
        manager,
        evidence,
        catalog,
        attempt,
        isolation_profile_sha256,
        observed_at_ms,
    );
    controller
        .run(&proposal, &mut executor, observed_at_ms)
        .expect("settled job operation")
}

#[test]
#[ignore = "requires exact Bubblewrap and freshly built local-ai-sandbox paths"]
#[allow(clippy::too_many_lines)]
fn background_jobs_return_immediately_finish_and_cancel_without_descendants() {
    let workspace = tempfile::tempdir().expect("workspace");
    let state = tempfile::tempdir().expect("state");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let runner = LinuxProcessRunner::new(process_profile(workspace.path()), &evidence)
        .expect("process runner");
    let mut jobs = LinuxBackgroundJobManager::new(&runner, 4).expect("job manager");
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    for registration in
        process_job_tool_registrations(&identity(&runner), &jobs).expect("registrations")
    {
        catalog.register(registration).expect("register");
    }
    let grants = [
        grant(PROCESS_JOB_START_TOOL),
        grant(PROCESS_JOB_STATUS_TOOL),
        grant(PROCESS_JOB_CANCEL_TOOL),
    ];
    let mut controller = Controller::new(
        Ledger::open(state.path().join("ledger.db"), 1).expect("ledger"),
        CapabilitySet::new(grants),
        ProducerIdentity {
            adapter: "background-job-controller-fixture".into(),
            implementation_version: "1".into(),
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::Offline,
        },
    );

    let completed_job = JobId::new();
    let start_clock = Instant::now();
    let started = run_operation(
        &mut controller,
        &mut jobs,
        &evidence,
        &catalog,
        PROCESS_JOB_START_TOOL,
        json!({
            "job_id": completed_job,
            "process": {
                "program": "bash",
                "arguments": ["-c", "sleep 0.3; printf 'finished\\n' > finished.txt; printf 'job-ok\\n'"],
                "working_directory": ".",
                "environment": {},
                "timeout_ms": 5000
            }
        }),
        200,
    );
    assert_eq!(started.observation.status, ActionStatus::Passed);
    assert_eq!(started.observation.output["state"], "running");
    assert!(start_clock.elapsed() < Duration::from_secs(1));

    let deadline = Instant::now() + Duration::from_secs(5);
    let finished = loop {
        let status = run_operation(
            &mut controller,
            &mut jobs,
            &evidence,
            &catalog,
            PROCESS_JOB_STATUS_TOOL,
            json!({"job_id": completed_job}),
            300,
        );
        if status.observation.output["state"] == "finished" {
            break status;
        }
        assert!(Instant::now() < deadline, "background job did not finish");
        thread::sleep(Duration::from_millis(25));
    };
    assert_eq!(
        finished.observation.output["result"]["stdout"]["head_text"],
        "job-ok\n"
    );
    assert_eq!(
        fs::read_to_string(workspace.path().join("finished.txt")).expect("job output"),
        "finished\n"
    );
    evidence
        .verify(
            finished
                .observation
                .evidence_sha256
                .expect("status evidence"),
        )
        .expect("retained status");

    let cancelled_job = JobId::new();
    run_operation(
        &mut controller,
        &mut jobs,
        &evidence,
        &catalog,
        PROCESS_JOB_START_TOOL,
        json!({
            "job_id": cancelled_job,
            "process": {
                "program": "bash",
                "arguments": ["-c", "(sleep 1; printf escaped > escaped.txt) & wait"],
                "working_directory": ".",
                "environment": {},
                "timeout_ms": 5000
            }
        }),
        400,
    );
    let cancellation = run_operation(
        &mut controller,
        &mut jobs,
        &evidence,
        &catalog,
        PROCESS_JOB_CANCEL_TOOL,
        json!({"job_id": cancelled_job}),
        410,
    );
    assert!(matches!(
        cancellation.observation.output["state"].as_str(),
        Some("cancellation_requested" | "finished")
    ));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let status = run_operation(
            &mut controller,
            &mut jobs,
            &evidence,
            &catalog,
            PROCESS_JOB_STATUS_TOOL,
            json!({"job_id": cancelled_job}),
            500,
        );
        if status.observation.output["state"] == "finished" {
            assert_eq!(
                status.observation.output["result"]["termination"],
                "cancelled"
            );
            break;
        }
        assert!(Instant::now() < deadline, "cancelled job did not settle");
        thread::sleep(Duration::from_millis(25));
    }
    thread::sleep(Duration::from_millis(1_200));
    assert!(!workspace.path().join("escaped.txt").exists());
}
