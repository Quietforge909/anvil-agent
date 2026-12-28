#![cfg(target_os = "linux")]

use local_ai_controller::{ActionProposal, ActionStatus, Controller, SettledAction};
use local_ai_core::{
    ActionId, CapabilityGrant, CapabilityName, CapabilitySet, CorrelationId, EgressPolicy,
    GrantBudget, IdempotencyKey, Locality, ProducerIdentity, ResourceId, ResourceScope,
    RetrySafety, SessionId, Sha256Digest, TerminalSessionId, ToolSchemaLimits,
};
use local_ai_isolation::{LandlockAbi, SeccompProfile};
use local_ai_store::{EvidenceStore, Ledger};
use local_ai_tools::{
    LinuxProcessRunner, LinuxTerminalSessionManager, PinnedExecutable, ProcessSandboxProfile,
    ProcessToolIdentity, QualificationState, TERMINAL_SESSION_CANCEL_TOOL,
    TERMINAL_SESSION_OBSERVE_TOOL, TERMINAL_SESSION_RESIZE_TOOL, TERMINAL_SESSION_START_TOOL,
    TERMINAL_SESSION_WRITE_TOOL, TerminalSessionToolExecutor, ToolCatalog, ToolHealth,
    ToolHealthState, ToolName, ToolVersion, terminal_session_tool_registrations,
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
        maximum_stdout_bytes: 32 * 1024,
        maximum_stderr_bytes: 32 * 1024,
    }
}

fn identity(runner: &LinuxProcessRunner<'_>) -> ProcessToolIdentity {
    ProcessToolIdentity {
        version: ToolVersion::parse("1.0.0").expect("version"),
        adapter_revision: "linux-bwrap-landlock-pty-v1".into(),
        adapter_sha256: Sha256Digest::hash(b"terminal adapter fixture"),
        qualification: QualificationState::Qualified,
        qualification_evidence_sha256: Some(Sha256Digest::hash(b"terminal qualification")),
        health: ToolHealth {
            state: ToolHealthState::Available,
            checked_at_ms: 100,
            detail: format!(
                "fixture PTY helper {}",
                runner.profile().sandbox_helper.sha256
            ),
        },
    }
}

fn grant(name: &str) -> CapabilityGrant {
    CapabilityGrant {
        name: CapabilityName::parse(name).expect("capability"),
        scope: ResourceScope::Exact(
            ResourceId::parse("workspace:terminal-fixture").expect("resource"),
        ),
        budget: GrantBudget {
            max_calls: Some(100),
            max_bytes: Some(4 * 1024 * 1024),
            expires_at_ms: Some(100_000),
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn run_operation(
    controller: &mut Controller,
    manager: &mut LinuxTerminalSessionManager,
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
        .expect("search terminal tool");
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
        .expect("pin terminal attempt");
    let proposal = ActionProposal {
        action_id,
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        retry_safety: if tool == TERMINAL_SESSION_OBSERVE_TOOL {
            RetrySafety::Idempotent
        } else {
            RetrySafety::RequiresReconciliation
        },
        action_kind: tool.into(),
        required_grant,
        input,
    };
    let isolation_profile_sha256 = manager.isolation_profile_sha256();
    let mut executor = TerminalSessionToolExecutor::new(
        manager,
        evidence,
        catalog,
        attempt,
        isolation_profile_sha256,
        observed_at_ms,
    );
    controller
        .run(&proposal, &mut executor, observed_at_ms)
        .expect("settled terminal operation")
}

#[test]
#[ignore = "requires exact Bubblewrap and freshly built local-ai-sandbox paths"]
#[allow(clippy::too_many_lines)]
fn terminal_tools_interact_resize_write_workspace_and_cancel_descendants() {
    let workspace = tempfile::tempdir().expect("workspace");
    let state = tempfile::tempdir().expect("state");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let runner = LinuxProcessRunner::new(process_profile(workspace.path()), &evidence)
        .expect("process runner");
    let mut terminals = LinuxTerminalSessionManager::new(&runner, 4).expect("terminal manager");
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    for registration in
        terminal_session_tool_registrations(&identity(&runner), &terminals).expect("registrations")
    {
        catalog.register(registration).expect("register");
    }
    let grants = [
        grant(TERMINAL_SESSION_START_TOOL),
        grant(TERMINAL_SESSION_OBSERVE_TOOL),
        grant(TERMINAL_SESSION_WRITE_TOOL),
        grant(TERMINAL_SESSION_RESIZE_TOOL),
        grant(TERMINAL_SESSION_CANCEL_TOOL),
    ];
    let mut controller = Controller::new(
        Ledger::open(state.path().join("ledger.db"), 1).expect("ledger"),
        CapabilitySet::new(grants),
        ProducerIdentity {
            adapter: "terminal-controller-fixture".into(),
            implementation_version: "1".into(),
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::Offline,
        },
    );

    let terminal = TerminalSessionId::new();
    let started = run_operation(
        &mut controller,
        &mut terminals,
        &evidence,
        &catalog,
        TERMINAL_SESSION_START_TOOL,
        json!({
            "terminal_session_id": terminal,
            "process": {
                "program": "bash",
                "arguments": ["-c", "test -t 0 && test -t 1 && test -t 2; printf 'SIZE1:%s\\n' \"$(stty size)\"; printf 'READY\\n'; IFS= read -r line; printf 'SIZE2:%s\\n' \"$(stty size)\"; printf 'GOT:%s\\n' \"$line\"; printf '%s\\n' \"$line\" > terminal-result.txt"],
                "working_directory": ".",
                "environment": {},
                "timeout_ms": 5000
            },
            "rows": 24,
            "columns": 80
        }),
        200,
    );
    assert_eq!(started.observation.status, ActionStatus::Passed);
    assert_eq!(started.observation.output["state"], "running");

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let observed = run_operation(
            &mut controller,
            &mut terminals,
            &evidence,
            &catalog,
            TERMINAL_SESSION_OBSERVE_TOOL,
            json!({"terminal_session_id": terminal}),
            300,
        );
        if observed.observation.output["output"]["head_text"]
            .as_str()
            .is_some_and(|text| text.contains("READY"))
        {
            break;
        }
        assert!(Instant::now() < deadline, "terminal readiness deadline");
        thread::sleep(Duration::from_millis(20));
    }

    let resized = run_operation(
        &mut controller,
        &mut terminals,
        &evidence,
        &catalog,
        TERMINAL_SESSION_RESIZE_TOOL,
        json!({"terminal_session_id": terminal, "rows": 40, "columns": 120}),
        400,
    );
    assert_eq!(resized.observation.status, ActionStatus::Passed);
    let written = run_operation(
        &mut controller,
        &mut terminals,
        &evidence,
        &catalog,
        TERMINAL_SESSION_WRITE_TOOL,
        json!({
            "terminal_session_id": terminal,
            "input": "hello controller",
            "submit": true
        }),
        500,
    );
    assert_eq!(written.observation.status, ActionStatus::Passed);

    let deadline = Instant::now() + Duration::from_secs(3);
    let finished = loop {
        let observed = run_operation(
            &mut controller,
            &mut terminals,
            &evidence,
            &catalog,
            TERMINAL_SESSION_OBSERVE_TOOL,
            json!({"terminal_session_id": terminal}),
            600,
        );
        if observed.observation.output["state"] == "completed" {
            break observed;
        }
        assert!(Instant::now() < deadline, "terminal completion deadline");
        thread::sleep(Duration::from_millis(20));
    };
    let output = finished.observation.output["output"]["head_text"]
        .as_str()
        .expect("terminal output");
    assert!(output.contains("SIZE1:24 80"), "{output:?}");
    assert!(output.contains("SIZE2:40 120"), "{output:?}");
    assert!(output.contains("GOT:hello controller"), "{output:?}");
    assert_eq!(
        fs::read_to_string(workspace.path().join("terminal-result.txt")).expect("workspace result"),
        "hello controller\n"
    );
    evidence
        .verify(
            finished
                .observation
                .evidence_sha256
                .expect("terminal observation evidence"),
        )
        .expect("verified evidence");

    let cancelled = TerminalSessionId::new();
    run_operation(
        &mut controller,
        &mut terminals,
        &evidence,
        &catalog,
        TERMINAL_SESSION_START_TOOL,
        json!({
            "terminal_session_id": cancelled,
            "process": {
                "program": "bash",
                "arguments": ["-c", "(sleep 0.5; printf escaped > terminal-escaped.txt) & wait"],
                "working_directory": ".",
                "environment": {},
                "timeout_ms": 5000
            },
            "rows": 24,
            "columns": 80
        }),
        700,
    );
    let cancellation = run_operation(
        &mut controller,
        &mut terminals,
        &evidence,
        &catalog,
        TERMINAL_SESSION_CANCEL_TOOL,
        json!({"terminal_session_id": cancelled}),
        800,
    );
    assert_eq!(cancellation.observation.output["state"], "cancelled");
    thread::sleep(Duration::from_millis(700));
    assert!(!workspace.path().join("terminal-escaped.txt").exists());
}
