#![cfg(any(target_os = "linux",windows))]

use local_ai_controller::{
    ActionProposal, ActionReconciler, ActionStatus, Controller, ControllerError, ToolExecutor,
};
use local_ai_core::{
    ActionId, CapabilityGrant, CapabilityName, CapabilitySet, CorrelationId, EgressPolicy,
    GrantBudget, IdempotencyKey, Locality, ProducerIdentity, ResourceId, ResourceScope,
    RetrySafety, SessionId, Sha256Digest, ToolSchemaLimits,
};
#[cfg(target_os="linux")]
use local_ai_isolation::{LandlockAbi, SeccompProfile};
use local_ai_store::{ActionPreparation, EvidenceStore, Ledger};
use local_ai_tools::{
    EffectClass, NativeMcpStdioClient as LinuxMcpStdioClient, McpBridgeError, McpCallReceipt,
    McpInvocation, McpLifecycle, McpStdioProfile, McpToolExecutor, McpToolIdentity,
    PinnedExecutable, ProcessRunRequest, QualificationState, ToolCatalog,
    ToolHealth, ToolHealthState, ToolName, ToolVersion,
};
#[cfg(target_os="linux")]
use local_ai_tools::{LinuxProcessRunner,ProcessSandboxProfile};
#[cfg(windows)]
use local_ai_tools::process::{WindowsMcpProcessRunner,WindowsMcpProcessProfile,WindowsAccessMode};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::Duration,
};

fn executable(name: &str, path: &Path) -> PinnedExecutable {
    let path = path.canonicalize().expect("canonical executable");
    PinnedExecutable {
        name: name.to_owned(),
        sha256: Sha256Digest::hash(&fs::read(&path).expect("read executable")),
        path,
    }
}

fn fixture_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_local-ai-mcp-fixture"))
}

#[cfg(target_os="linux")]
fn process_profile(workspace: &Path) -> ProcessSandboxProfile {
    let helper =
        std::env::var_os("LOCAL_AI_TEST_SANDBOX_HELPER").expect("LOCAL_AI_TEST_SANDBOX_HELPER");
    let bubblewrap =
        std::env::var_os("LOCAL_AI_TEST_BUBBLEWRAP").unwrap_or_else(|| "/usr/bin/bwrap".into());
    let fixture = fixture_binary();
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
        programs: BTreeMap::from([("fixture".into(), executable("fixture", &fixture))]),
        pinned_runtime_trees: Vec::new(),
        workspace_root: workspace.canonicalize().expect("workspace"),
        read_only_roots: vec![
            PathBuf::from("/usr"),
            PathBuf::from("/etc/ld.so.cache"),
            PathBuf::from("/proc"),
            PathBuf::from("/dev/null"),
            PathBuf::from("/dev/urandom"),
            fixture,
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
        maximum_timeout_ms: 60_000,
        terminate_grace_ms: 100,
        maximum_stdout_bytes: 16 * 1024,
        maximum_stderr_bytes: 16 * 1024,
    }
}

fn capability() -> CapabilityName {
    CapabilityName::parse("mcp.fixture.invoke").expect("capability")
}

#[cfg(target_os="linux")]
fn process_runner<'a>(workspace:&Path,evidence:&'a EvidenceStore)->Result<LinuxProcessRunner<'a>,local_ai_tools::ProcessRunnerError> {
    LinuxProcessRunner::new(process_profile(workspace),evidence)
}
#[cfg(windows)]
fn process_runner(workspace:&Path,_evidence:&EvidenceStore)->Result<WindowsMcpProcessRunner,McpBridgeError> {
    WindowsMcpProcessRunner::new(WindowsMcpProcessProfile {
        version:1,mode:WindowsAccessMode::Full,workspace_root:workspace.canonicalize().unwrap(),
        runtime_trees: Vec::new(),
        programs:BTreeMap::from([("fixture".into(),executable("fixture",&fixture_binary()))]),
        fixed_environment:std::env::var("SYSTEMROOT").ok().map(|v|BTreeMap::from([("SYSTEMROOT".into(),v)])).unwrap_or_default(),
    })
}

fn profile(mode: &str, call_timeout_ms: u64) -> McpStdioProfile {
    McpStdioProfile {
        version: 1,
        server_name: ToolName::parse("fixture").expect("server name"),
        process: ProcessRunRequest {
            program: "fixture".into(),
            arguments: vec![mode.into()],
            working_directory: None,
            environment: BTreeMap::new(),
            timeout_ms: 60_000,
        },
        lifecycle: if mode == "modern" {
            McpLifecycle::Modern2026July
        } else {
            McpLifecycle::Legacy2025November
        },
        startup_timeout_ms: 5_000,
        call_timeout_ms,
        shutdown_timeout_ms: 1_000,
        maximum_tools: 8,
        maximum_result_bytes: 64 * 1024,
        // These admitted effects intentionally differ from the server's
        // untrusted read-only annotation.
        effects: vec![EffectClass::WorkspaceMutation, EffectClass::ProcessControl],
        locality: Locality::SameMachine,
        egress_policy: EgressPolicy::Offline,
        required_capabilities: vec![capability()],
    }
}

fn identity() -> McpToolIdentity {
    McpToolIdentity {
        version: ToolVersion::parse("1.0.0").expect("version"),
        adapter_revision: if cfg!(windows) { "native-windows-full-mcp-fixture-v1" } else { "isolated-stdio-mcp-v1" }.into(),
        adapter_sha256: Sha256Digest::hash(if cfg!(windows) { b"native Windows Full stdio fixture" } else { b"isolated stdio mcp adapter fixture" }),
        qualification: QualificationState::Qualified,
        qualification_evidence_sha256: Some(Sha256Digest::hash(b"mcp qualification")),
        health: ToolHealth {
            state: ToolHealthState::Available,
            checked_at_ms: 100,
            detail: "deterministic fixture passed".into(),
        },
    }
}

fn grant() -> CapabilityGrant {
    CapabilityGrant {
        name: capability(),
        scope: ResourceScope::Exact(ResourceId::parse("workspace:mcp-fixture").expect("resource")),
        budget: GrantBudget {
            max_calls: Some(4),
            max_bytes: Some(256 * 1024),
            expires_at_ms: Some(60_000),
        },
    }
}

#[cfg(target_os="linux")]
fn sigkill_process_group(process_id: u32) {
    let status = Command::new("/usr/bin/kill")
        .args(["-KILL", "--", &format!("-{process_id}")])
        .status()
        .expect("send SIGKILL to MCP process group");
    assert!(
        status.success(),
        "MCP process group SIGKILL failed: {status}"
    );
    for _ in 0..200 {
        if !Path::new(&format!("/proc/{process_id}")).exists() {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("MCP process {process_id} remained live after SIGKILL");
}

#[cfg(windows)]
fn sigkill_process_group(process_id:u32) {
    use std::os::windows::process::CommandExt;
    let status=Command::new("taskkill.exe").args(["/PID",&process_id.to_string(),"/T","/F"]).creation_flags(0x0800_0000).status().unwrap();
    assert!(status.success(),"Could not interrupt the exact MCP fixture process {process_id}");
}

#[test]
#[ignore = "requires explicit native OS runtime: Linux sandbox or Windows Full/local offline STDIO fixture"]
fn isolated_mcp_discovery_and_call_flow_through_the_controller() {
    let workspace = tempfile::tempdir().expect("workspace");
    let state = tempfile::tempdir().expect("state");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let runner = process_runner(workspace.path(), &evidence)
        .expect("process runner");
    let client =
        LinuxMcpStdioClient::start(&runner, profile("normal", 2_000)).expect("MCP client startup");
    assert!(client.process_id() > 1);
    assert_eq!(client.tools().len(), 1);
    assert_eq!(
        client.tools()[0].catalog_name.as_str(),
        "mcp.fixture.echo_2fvalue"
    );
    assert_eq!(
        client.tools()[0].server_annotations,
        Some(json!({
            "readOnlyHint": true,
            "destructiveHint": false,
            "openWorldHint": false
        }))
    );

    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    let registrations = client.registrations(&identity()).expect("registrations");
    assert_eq!(
        registrations[0].descriptor.effects,
        vec![EffectClass::WorkspaceMutation, EffectClass::ProcessControl]
    );
    assert_eq!(
        registrations[0].descriptor.egress_policy,
        EgressPolicy::Offline
    );
    let imported = catalog
        .replace_provider_tools(client.profile().server_name.as_str(), registrations)
        .expect("atomically import complete provider snapshot");
    assert!(imported.changed);
    assert_eq!(imported.added, [client.tools()[0].catalog_name.clone()]);

    let required_grant = grant();
    let action_id = ActionId::new();
    let input = json!({"value": "hello"});
    let tool_name = client.tools()[0].catalog_name.clone();
    let attempt = catalog
        .pin_attempt(
            catalog.revision(),
            &tool_name,
            action_id,
            &input,
            vec![required_grant.clone()],
            client.configuration_sha256(),
            client.isolation_profile_sha256(),
        )
        .expect("pin imported tool");
    let proposal = ActionProposal {
        action_id,
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        retry_safety: RetrySafety::RequiresReconciliation,
        action_kind: tool_name.to_string(),
        required_grant: required_grant.clone(),
        input,
    };
    let mut controller = Controller::new(
        Ledger::open(state.path().join("ledger.db"), 1).expect("ledger"),
        CapabilitySet::new([required_grant]),
        ProducerIdentity {
            adapter: "mcp-controller-fixture".into(),
            implementation_version: "1".into(),
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::Offline,
        },
    );
    let mut executor = McpToolExecutor::new(&client, &evidence, &catalog, attempt);
    let settled = controller
        .run(&proposal, &mut executor, 200)
        .expect("settled MCP call");
    assert_eq!(settled.observation.status, ActionStatus::Passed);
    assert_eq!(
        settled.observation.output["structured_content"]["echo"],
        "hello"
    );
    evidence
        .verify(
            settled
                .observation
                .evidence_sha256
                .expect("observation evidence"),
        )
        .expect("retained call evidence");
    assert!(workspace.path().join("called.txt").is_file());
    client.shutdown().expect("bounded MCP shutdown");
}

#[test]
#[ignore = "requires explicit native OS runtime: Linux sandbox or Windows Full/local offline STDIO fixture"]
#[allow(clippy::too_many_lines)] // Keep the unknown-result transition and exact restart proof together.
fn transport_loss_after_effect_stays_running_until_read_only_reconciliation() {
    let workspace = tempfile::tempdir().expect("workspace");
    let state = tempfile::tempdir().expect("state");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let runner = process_runner(workspace.path(), &evidence)
        .expect("process runner");
    let first = LinuxMcpStdioClient::start(&runner, profile("crash-after-effect-once", 2_000))
        .expect("first MCP client");
    let first_process_id = first.process_id();
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    catalog
        .replace_provider_tools(
            first.profile().server_name.as_str(),
            first.registrations(&identity()).expect("registrations"),
        )
        .expect("import provider snapshot");

    let required_grant = grant();
    let action_id = ActionId::new();
    let input = json!({"value": "unknown-result"});
    let tool_name = first.tools()[0].catalog_name.clone();
    let attempt = catalog
        .pin_attempt(
            catalog.revision(),
            &tool_name,
            action_id,
            &input,
            vec![required_grant.clone()],
            first.configuration_sha256(),
            first.isolation_profile_sha256(),
        )
        .expect("pin interrupted MCP attempt");
    let proposal = ActionProposal {
        action_id,
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        retry_safety: RetrySafety::RequiresReconciliation,
        action_kind: tool_name.to_string(),
        required_grant: required_grant.clone(),
        input,
    };
    let ledger_path = state.path().join("ledger.db");
    let mut controller = Controller::new(
        Ledger::open(&ledger_path, 1).expect("ledger"),
        CapabilitySet::new([required_grant]),
        ProducerIdentity {
            adapter: "mcp-controller-fixture".into(),
            implementation_version: "1".into(),
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::Offline,
        },
    );
    let mut first_executor = McpToolExecutor::new(&first, &evidence, &catalog, attempt.clone());
    assert!(matches!(
        controller.run(&proposal, &mut first_executor, 200),
        Err(ControllerError::Executor(_))
    ));
    assert_eq!(fs::read(workspace.path().join("called.txt")).unwrap(), b"1");
    assert!(workspace.path().join("crashed.txt").is_file());
    assert!(matches!(
        controller.run(&proposal, &mut first_executor, 201),
        Err(ControllerError::RecoveryRequired {
            action_id: retained_action_id,
            retry_safety: RetrySafety::RequiresReconciliation,
            ..
        }) if retained_action_id == action_id
    ));
    drop(first_executor);
    drop(first);

    let second = LinuxMcpStdioClient::start(&runner, profile("crash-after-effect-once", 2_000))
        .expect("restarted MCP client");
    assert_ne!(second.process_id(), first_process_id);
    assert_eq!(second.configuration_sha256(), attempt.configuration_sha256);
    assert_eq!(
        second.isolation_profile_sha256(),
        attempt.isolation_profile_sha256
    );
    let mut reconciler = McpToolExecutor::new(&second, &evidence, &catalog, attempt);
    let recovered = controller
        .reconcile_action(action_id, &mut reconciler, 300)
        .expect("reconcile unknown MCP result");
    assert!(recovered.reconciler_was_called);
    assert_eq!(recovered.observation.status, ActionStatus::Passed);
    assert_eq!(recovered.observation.output["invocation"], "reconcile");
    assert_eq!(fs::read(workspace.path().join("called.txt")).unwrap(), b"1");
    second.shutdown().expect("bounded restarted MCP shutdown");
}

#[test]
#[ignore = "requires explicit native OS runtime: Linux sandbox or Windows Full/local offline STDIO fixture"]
#[allow(clippy::too_many_lines)] // Keep the real process loss and no-redispatch proof in one auditable scenario.
fn interrupted_mcp_effect_is_reconciled_after_real_server_restart_without_redispatch() {
    let workspace = tempfile::tempdir().expect("workspace");
    let state = tempfile::tempdir().expect("state");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let runner = process_runner(workspace.path(), &evidence)
        .expect("process runner");
    let first =
        LinuxMcpStdioClient::start(&runner, profile("normal", 2_000)).expect("first MCP client");
    let first_process_id = first.process_id();
    let first_tools = first.tools().to_vec();
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    catalog
        .replace_provider_tools(
            first.profile().server_name.as_str(),
            first
                .registrations(&identity())
                .expect("first registrations"),
        )
        .expect("import first provider snapshot");

    let required_grant = grant();
    let action_id = ActionId::new();
    let input = json!({"value": "restart-safe"});
    let tool_name = first.tools()[0].catalog_name.clone();
    let attempt = catalog
        .pin_attempt(
            catalog.revision(),
            &tool_name,
            action_id,
            &input,
            vec![required_grant.clone()],
            first.configuration_sha256(),
            first.isolation_profile_sha256(),
        )
        .expect("pin interrupted MCP attempt");
    let proposal = ActionProposal {
        action_id,
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        retry_safety: RetrySafety::RequiresReconciliation,
        action_kind: tool_name.to_string(),
        required_grant: required_grant.clone(),
        input,
    };
    let request = serde_json::to_value(&proposal).expect("serialize proposal");
    let request_sha256 = Sha256Digest::hash(
        &serde_json::to_vec(&request).expect("serialize exact retained request"),
    );
    let ledger_path = state.path().join("ledger.db");
    let mut ledger = Ledger::open(&ledger_path, 1).expect("ledger");
    assert!(matches!(
        ledger
            .prepare_action_with_request(
                action_id,
                proposal.idempotency_key,
                request_sha256,
                proposal.retry_safety,
                200,
                &request,
            )
            .expect("prepare interrupted action"),
        ActionPreparation::Ready
    ));
    ledger
        .mark_action_running(action_id, 201)
        .expect("mark interrupted action running");
    drop(ledger);

    let mut first_executor = McpToolExecutor::new(&first, &evidence, &catalog, attempt.clone());
    let unretained = first_executor
        .execute(&proposal)
        .expect("execute effect before simulated controller loss");
    assert_eq!(unretained.status, ActionStatus::Passed);
    assert_eq!(unretained.output["invocation"], "execute");
    assert_eq!(fs::read(workspace.path().join("called.txt")).unwrap(), b"1");
    drop(first_executor);
    sigkill_process_group(first_process_id);
    drop(first);

    let second = LinuxMcpStdioClient::start(&runner, profile("normal", 2_000))
        .expect("restarted MCP client");
    assert_ne!(second.process_id(), first_process_id);
    assert_eq!(second.tools(), first_tools);
    let mut reconciler = McpToolExecutor::new(&second, &evidence, &catalog, attempt);
    let mut controller = Controller::new(
        Ledger::open(&ledger_path, 1).expect("reopened ledger"),
        CapabilitySet::new([required_grant]),
        ProducerIdentity {
            adapter: "mcp-controller-fixture".into(),
            implementation_version: "1".into(),
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::Offline,
        },
    );
    let recovered = controller
        .reconcile_action(action_id, &mut reconciler, 300)
        .expect("reconcile interrupted MCP action");
    assert!(recovered.reconciler_was_called);
    assert_eq!(recovered.observation.status, ActionStatus::Passed);
    let receipt: McpCallReceipt = serde_json::from_value(recovered.observation.output.clone())
        .expect("decode reconciliation receipt");
    assert_eq!(receipt.action_id, Some(action_id));
    assert_eq!(receipt.invocation, McpInvocation::Reconcile);
    assert_eq!(
        receipt.structured_content,
        Some(json!({"echo": "restart-safe"}))
    );
    assert_eq!(fs::read(workspace.path().join("called.txt")).unwrap(), b"1");

    let replay = controller
        .reconcile_action(action_id, &mut reconciler, 301)
        .expect("replay settled reconciliation");
    assert!(!replay.reconciler_was_called);
    assert_eq!(replay.observation, recovered.observation);
    assert_eq!(fs::read(workspace.path().join("called.txt")).unwrap(), b"1");
    drop(reconciler);

    fs::remove_file(workspace.path().join("called.txt")).expect("remove prior fixture effect");
    let absent_action_id = ActionId::new();
    let absent_input = json!({"value": "absent-effect"});
    let absent_attempt = catalog
        .pin_attempt(
            catalog.revision(),
            &tool_name,
            absent_action_id,
            &absent_input,
            vec![grant()],
            second.configuration_sha256(),
            second.isolation_profile_sha256(),
        )
        .expect("pin absent-effect recovery attempt");
    let absent_proposal = ActionProposal {
        action_id: absent_action_id,
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        retry_safety: RetrySafety::RequiresReconciliation,
        action_kind: tool_name.to_string(),
        required_grant: grant(),
        input: absent_input,
    };
    let mut absent_reconciler = McpToolExecutor::new(&second, &evidence, &catalog, absent_attempt);
    let absent = absent_reconciler
        .reconcile(&absent_proposal)
        .expect("conclusive absent effect observation");
    assert_eq!(absent.status, ActionStatus::Failed);
    assert_eq!(absent.output["invocation"], "reconcile");
    assert_eq!(
        absent.output["structured_content"]["error_code"],
        "effect_not_observed"
    );
    assert!(!workspace.path().join("called.txt").exists());
    second.shutdown().expect("bounded restarted MCP shutdown");
}

#[test]
#[ignore = "requires explicit native OS runtime: Linux sandbox or Windows Full/local offline STDIO fixture"]
fn definition_drift_during_reconciliation_leaves_the_interrupted_action_unsettled() {
    let workspace = tempfile::tempdir().expect("workspace");
    let state = tempfile::tempdir().expect("state");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let runner = process_runner(workspace.path(), &evidence)
        .expect("process runner");
    let client =
        LinuxMcpStdioClient::start(&runner, profile("drift", 2_000)).expect("recovery MCP client");
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    catalog
        .replace_provider_tools(
            client.profile().server_name.as_str(),
            client.registrations(&identity()).expect("registrations"),
        )
        .expect("import pre-drift provider snapshot");
    let required_grant = grant();
    let action_id = ActionId::new();
    let input = json!({"value": "do-not-repeat"});
    let tool_name = client.tools()[0].catalog_name.clone();
    let attempt = catalog
        .pin_attempt(
            catalog.revision(),
            &tool_name,
            action_id,
            &input,
            vec![required_grant.clone()],
            client.configuration_sha256(),
            client.isolation_profile_sha256(),
        )
        .expect("pin pre-drift attempt");
    let proposal = ActionProposal {
        action_id,
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        retry_safety: RetrySafety::RequiresReconciliation,
        action_kind: tool_name.to_string(),
        required_grant: required_grant.clone(),
        input,
    };
    let request = serde_json::to_value(&proposal).expect("serialize proposal");
    let request_sha256 = Sha256Digest::hash(&serde_json::to_vec(&request).unwrap());
    let ledger_path = state.path().join("ledger.db");
    let mut ledger = Ledger::open(&ledger_path, 1).expect("ledger");
    assert!(matches!(
        ledger
            .prepare_action_with_request(
                action_id,
                proposal.idempotency_key,
                request_sha256,
                proposal.retry_safety,
                200,
                &request,
            )
            .expect("prepare interrupted action"),
        ActionPreparation::Ready
    ));
    ledger
        .mark_action_running(action_id, 201)
        .expect("mark interrupted action running");
    drop(ledger);
    fs::write(workspace.path().join("called.txt"), b"1").expect("simulated prior effect");

    let mut reconciler = McpToolExecutor::new(&client, &evidence, &catalog, attempt);
    let mut controller = Controller::new(
        Ledger::open(&ledger_path, 1).expect("reopen ledger"),
        CapabilitySet::new([required_grant]),
        ProducerIdentity {
            adapter: "mcp-controller-fixture".into(),
            implementation_version: "1".into(),
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::Offline,
        },
    );
    assert!(matches!(
        controller.reconcile_action(action_id, &mut reconciler, 300),
        Err(ControllerError::Reconciler(_))
    ));
    assert_eq!(fs::read(workspace.path().join("called.txt")).unwrap(), b"1");
    assert!(matches!(
        controller.run(&proposal, &mut reconciler, 301),
        Err(ControllerError::RecoveryRequired {
            action_id: retained_action_id,
            retry_safety: RetrySafety::RequiresReconciliation,
            ..
        }) if retained_action_id == action_id
    ));
    client.shutdown().expect("bounded drift MCP shutdown");
}

#[test]
#[ignore = "requires explicit native OS runtime: Linux sandbox or Windows Full/local offline STDIO fixture"]
fn schema_drift_is_rejected_before_the_server_tool_is_called() {
    let workspace = tempfile::tempdir().expect("workspace");
    let state = tempfile::tempdir().expect("state");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let runner = process_runner(workspace.path(), &evidence)
        .expect("process runner");
    let client =
        LinuxMcpStdioClient::start(&runner, profile("drift", 2_000)).expect("MCP client startup");
    let result = client.call(&client.tools()[0].catalog_name, &json!({"value": "hello"}));
    assert!(matches!(
        result,
        Err(McpBridgeError::DefinitionChanged { .. })
    ));
    assert!(!workspace.path().join("called.txt").exists());
    client.shutdown().expect("bounded MCP shutdown");
}

#[test]
#[ignore = "requires explicit native OS runtime: Linux sandbox or Windows Full/local offline STDIO fixture"]
fn modern_2026_discovery_and_per_request_metadata_are_accepted() {
    let workspace = tempfile::tempdir().expect("workspace");
    let state = tempfile::tempdir().expect("state");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let runner = process_runner(workspace.path(), &evidence)
        .expect("process runner");
    let client = LinuxMcpStdioClient::start(&runner, profile("modern", 2_000))
        .expect("modern MCP client startup");
    let receipt = client
        .call(&client.tools()[0].catalog_name, &json!({"value": "modern"}))
        .expect("modern MCP call");
    assert_eq!(receipt.structured_content, Some(json!({"echo": "modern"})));
    client.shutdown().expect("bounded MCP shutdown");
}

#[test]
#[ignore = "requires explicit native OS runtime: Linux sandbox or Windows Full/local offline STDIO fixture"]
fn call_timeout_closes_the_server_and_its_descendant() {
    let workspace = tempfile::tempdir().expect("workspace");
    let state = tempfile::tempdir().expect("state");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let runner = process_runner(workspace.path(), &evidence)
        .expect("process runner");
    let client =
        LinuxMcpStdioClient::start(&runner, profile("hang", 100)).expect("MCP client startup");
    let result = client.call(&client.tools()[0].catalog_name, &json!({"value": "hello"}));
    assert!(matches!(result, Err(McpBridgeError::CallTimedOut)));
    client.shutdown().expect("bounded MCP shutdown");
    thread::sleep(Duration::from_millis(1_500));
    assert!(!workspace.path().join("survivor.txt").exists());
}

#[test]
#[ignore = "requires explicit native OS runtime: Linux sandbox or Windows Full/local offline STDIO fixture"]
fn oversized_response_is_stopped_by_the_transport_before_json_allocation_can_grow_unbounded() {
    let workspace = tempfile::tempdir().expect("workspace");
    let state = tempfile::tempdir().expect("state");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let runner = process_runner(workspace.path(), &evidence)
        .expect("process runner");
    let client = LinuxMcpStdioClient::start(&runner, profile("oversize", 2_000))
        .expect("MCP client startup");
    let result = client.call(&client.tools()[0].catalog_name, &json!({"value": "hello"}));
    assert!(matches!(result, Err(McpBridgeError::ResponseFrameTooLarge)));
    client.shutdown().expect("bounded MCP shutdown");
}

#[test]
fn fixture_input_is_an_object() {
    let value: Value = json!({"value": "hello"});
    assert!(value.is_object());
}

#[cfg(windows)]
#[test]
fn native_windows_mcp_binds_unicode_project_and_preserves_utf8_arguments() {
    let temp=tempfile::tempdir().unwrap();let workspace=temp.path().join("shared project Ω");fs::create_dir(&workspace).unwrap();let state=tempfile::tempdir().unwrap();let evidence=EvidenceStore::open(state.path().join("evidence")).unwrap();
    let runner=process_runner(&workspace,&evidence).unwrap();let client=LinuxMcpStdioClient::start(&runner,profile("normal",2000)).unwrap();let value=json!({"text":"hello 🌟","items":[1,2,3]});let receipt=client.call(&client.tools()[0].catalog_name,&json!({"value":value})).unwrap();assert_eq!(receipt.structured_content,Some(json!({"echo":value})));assert_eq!(fs::read_to_string(workspace.join("called.txt")).unwrap(),"1");client.shutdown().unwrap();
}

#[cfg(windows)]
#[test]
fn unsupported_windows_mcp_mode_is_not_silently_launched_as_full() {
    let workspace=tempfile::tempdir().unwrap();let state=tempfile::tempdir().unwrap();let evidence=EvidenceStore::open(state.path().join("evidence")).unwrap();let runner=process_runner(workspace.path(),&evidence).unwrap();let mut limited=runner.profile().clone();limited.mode=WindowsAccessMode::Limited;let limited=WindowsMcpProcessRunner::new(limited).unwrap();assert!(LinuxMcpStdioClient::start(&limited,profile("normal",2000)).is_err());
    assert!(!workspace.path().join("called.txt").exists());
    let offline=profile("normal",2000);assert_eq!(offline.egress_policy,EgressPolicy::Offline);let client=LinuxMcpStdioClient::start(&runner,offline).unwrap();let receipt=client.call(&client.tools()[0].catalog_name,&json!({"value":"offline local call"})).unwrap();assert!(!receipt.is_error);client.shutdown().unwrap();assert_eq!(fs::read_to_string(workspace.path().join("called.txt")).unwrap(),"1");
}

#[test]
#[ignore="explicit native MCP protocol evidence; synthetic peer only"]
fn native_mcp_protocol_effects_evidence() {
    let Some(parent)=std::env::var_os("LOCAL_AI_NATIVE_MCP_EVIDENCE_ROOT") else {return};let root=PathBuf::from(parent).join(format!("native-mcp-{}",uuid::Uuid::now_v7()));local_ai_host::private_fs::create_directory(&root).unwrap();let workspace=root.join("workspace");fs::create_dir(&workspace).unwrap();let evidence=EvidenceStore::open(root.join("evidence")).unwrap();let runner=process_runner(&workspace,&evidence).unwrap();let client=LinuxMcpStdioClient::start(&runner,profile("normal",2000)).unwrap();let tools=serde_json::to_vec(client.tools()).unwrap();let result=client.call(&client.tools()[0].catalog_name,&json!({"value":"shared native protocol 🌟"})).unwrap();let receipt=serde_json::to_vec(&result).unwrap();client.shutdown().unwrap();
    fs::write(root.join("imported-tools.json"),&tools).unwrap();fs::write(root.join("receipt.json"),&receipt).unwrap();fs::write(root.join("readback.json"),serde_json::to_vec_pretty(&json!({"scope":"synthetic native MCP protocol component; not complete platform/model/UI or matched-profile qualification","execution_os":std::env::consts::OS,"launch_fixture":if cfg!(windows){"Windows Full, local offline STDIO"}else{"retained Linux sandbox, Offline"},"imported_sha256":Sha256Digest::hash(&tools),"receipt_sha256":Sha256Digest::hash(&receipt),"called_count":fs::read_to_string(workspace.join("called.txt")).unwrap(),"inference_dispatched":false,"installed_state_changed":false})).unwrap()).unwrap();println!("Native MCP evidence: {}",root.display());
}

#[cfg(windows)]
#[test]
fn native_restart_uses_the_exact_retained_process_profile() {
    let workspace=tempfile::tempdir().unwrap();
    let state=tempfile::tempdir().unwrap();
    let evidence=EvidenceStore::open(state.path().join("evidence")).unwrap();
    let runner=process_runner(workspace.path(),&evidence).unwrap();
    let client=LinuxMcpStdioClient::start(&runner,profile("normal",2000)).unwrap();
    assert_eq!(serde_json::to_value(client.native_process_profile()).unwrap(),serde_json::to_value(runner.profile()).unwrap());
    let actual_runner=WindowsMcpProcessRunner::new(client.native_process_profile().clone()).unwrap();
    let protocol=client.profile().clone();
    client.shutdown().unwrap();
    let restarted=LinuxMcpStdioClient::start(&actual_runner,protocol).unwrap();
    let receipt=restarted.call(&restarted.tools()[0].catalog_name,&json!({"value":"retained actual native launch"})).unwrap();
    assert!(!receipt.is_error);
    assert_eq!(serde_json::to_value(restarted.native_process_profile()).unwrap(),serde_json::to_value(runner.profile()).unwrap());
    restarted.shutdown().unwrap();
}
