//! Presentation corruption must not become execution authority.
use super::*;
use local_ai_controller::{ActionProposal, ActionStatus, ToolExecutor};
use local_ai_core::{
    CapabilityGrant, CapabilityName, CorrelationId, GrantBudget, IdempotencyKey, ResourceId,
    ResourceScope, RetrySafety, SessionId, ToolSchemaLimits,
};
use local_ai_tools::process::{
    PinnedExecutable, ProcessToolIdentity, WindowsAccessMode,
    native_windows::{
        WindowsProcessManager,
        tools::{NativeProcessToolExecutor, registrations},
    },
};
use local_ai_tools::{
    QualificationState, ToolCatalog, ToolHealth, ToolHealthState, ToolName, ToolVersion,
};
#[test]
#[ignore = "Actual pinned native worker CPU fixtures; no GPU or model"]
fn presentation_failure_cannot_veto_real_process_run_or_background_job_receipts() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("chat");
    let work = temp.path().join("work");
    for p in [&root, &work] {
        local_ai_host::private_fs::create_directory(p).unwrap();
    }
    let evidence = EvidenceStore::open(root.join("evidence")).unwrap();
    let scope = ActivityScope {
        host_id: "non-gating-cpu".into(),
        agent_id: "D1".into(),
        conversation_id: ConversationId::new(),
        session_id: SessionId::new(),
        task_id: TaskId::new(),
        workbench_id: WorkbenchId::new(),
    };
    let store = Arc::new(NativeActivityStore::open(&root, scope.clone(), &evidence).unwrap());
    let _scope = store.enter();
    let pin = |name: &str, key: &str| {
        let path =
            PathBuf::from(std::env::var_os(key).expect("Explicit current native executable"));
        PinnedExecutable {
            name: name.into(),
            sha256: Sha256Digest::hash(&std::fs::read(&path).unwrap()),
            path,
        }
    };
    let manager = WindowsProcessManager::new(WindowsProcessProfile {
        version: 1,
        chat_id: scope.conversation_id,
        mode: WindowsAccessMode::Full,
        workspace_root: Some(work.clone()),
        state_root: root.join("process"),
        evidence_root: evidence.root().into(),
        worker: pin("worker", "LOCAL_AI_NATIVE_WINDOWS_WORKER"),
        supervisor: pin("supervisor", "LOCAL_AI_NATIVE_PROCESS_SUPERVISOR"),
        shells: vec![],
        project_access: None,
        maximum_timeout_ms: 60000,
    })
    .unwrap();
    let proof = evidence
        .put_bytes(b"Actual CPU component identity only; not model qualification")
        .unwrap();
    let identity = ProcessToolIdentity {
        version: ToolVersion::parse("1.0.0").unwrap(),
        adapter_revision: "actual-cpu-non-gating".into(),
        adapter_sha256: proof.sha256,
        qualification: QualificationState::Qualified,
        qualification_evidence_sha256: Some(proof.sha256),
        health: ToolHealth {
            state: ToolHealthState::Available,
            checked_at_ms: observed_now_ms(),
            detail: "actual owned CPU component".into(),
        },
    };
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    for registration in registrations(&identity, &manager).unwrap() {
        catalog.register(registration).unwrap();
    }
    // Existing index remains valid; only the optional presentation pointer table is broken.
    store
        .connect()
        .unwrap()
        .execute_batch(
            "DROP TABLE process_observations; CREATE TABLE process_observations(broken TEXT)",
        )
        .unwrap();
    for background in [false, true] {
        let name = if background {
            "process.job"
        } else {
            "process.run"
        };
        let filename = if background {
            "job-effect.txt"
        } else {
            "run-effect.txt"
        };
        let process = json!({"shell":"powershell","command":format!("[System.IO.File]::WriteAllText((Join-Path (Get-Location) '{filename}'),'real-effect');[Console]::WriteLine('REAL-RECEIPT')"),"working_directory":".","timeout_ms":15000});
        let input = if background {
            json!({"action":"start","process":process,"wait_ms":0})
        } else {
            process
        };
        let call = ToolCallProposal {
            call_id: MessageId::new(),
            name: name.into(),
            arguments: input.clone(),
        };
        let _call = store.track_call(&call, None);
        let action = ActionId::new();
        let attempt = ActionAttemptId::new();
        let grant = CapabilityGrant {
            name: CapabilityName::parse(name).unwrap(),
            scope: ResourceScope::Exact(ResourceId::parse("workspace:non-gating-cpu").unwrap()),
            budget: GrantBudget {
                max_calls: Some(1),
                max_bytes: Some(1024 * 1024),
                expires_at_ms: None,
            },
        };
        let pinned = catalog
            .pin_attempt(
                catalog.revision(),
                &ToolName::parse(name).unwrap(),
                action,
                &input,
                vec![grant.clone()],
                manager.configuration_sha256().unwrap(),
                manager.isolation_sha256().unwrap(),
            )
            .unwrap();
        // Same unconditionally non-gating hook called by actual immediate/job-start bridges.
        notify_process_binding(attempt, action, manager.profile().clone(), None, None);
        assert!(
            store
                .last_error
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|e| e.contains("Process observation unavailable"))
        );
        let proposal = ActionProposal {
            action_id: action,
            session_id: scope.session_id,
            correlation_id: CorrelationId::new(),
            idempotency_key: IdempotencyKey::new(),
            retry_safety: RetrySafety::RequiresReconciliation,
            action_kind: name.into(),
            required_grant: grant,
            input,
        };
        let mut cancelled = || false;
        let observed = NativeProcessToolExecutor {
            manager: &manager,
            evidence: &evidence,
            catalog: &catalog,
            attempt: pinned,
            action_attempt_id: attempt,
            prepared_at_ms: observed_now_ms(),
            cancelled: &mut cancelled,
            execution_workspace_root: None,
            draft_overlay_sha256: None,
        }
        .execute(&proposal)
        .unwrap();
        assert_eq!(observed.status, ActionStatus::Passed, "{observed:?}");
        let start = std::time::Instant::now();
        let terminal = loop {
            let observed = manager.observe(attempt).unwrap();
            if observed.output.is_some() {
                break observed;
            }
            assert!(start.elapsed() < Duration::from_secs(20));
            std::thread::sleep(Duration::from_millis(30));
        };
        assert_eq!(std::fs::read(work.join(filename)).unwrap(), b"real-effect");
        let output = terminal.output.unwrap();
        assert_eq!(output["termination"], "completed");
        assert_eq!(output["exit_code"], 0);
        assert!(
            output["stdout"]["head_text"]
                .as_str()
                .unwrap()
                .contains("REAL-RECEIPT")
        );
        let verified = observe_live_process(
            manager.profile(),
            attempt,
            Some(terminal.request_sha256),
            None,
            None,
        )
        .unwrap()
        .unwrap();
        assert!(verified.finished);
        assert_eq!(verified.output, output);
    }
    let result = json!({"scope":"Actual isolated Windows native process.run+process.job tool executors despite broken presentation pointer; CPU component only","commands_executed":2,"effects_verified":2,"terminal_receipts_verified":2,"presentation_diagnostic":store.last_error.lock().unwrap().clone(),"no_model_invoked":true});
    let out = PathBuf::from(
        std::env::var_os("LOCAL_AI_NATIVE_NON_GATING_EVIDENCE_DIR")
            .expect("Explicit evidence directory"),
    );
    assert!(out.is_dir());
    // Retain only this exact disposable fixture; no links or external traversal.
    fn retain(source: &Path, target: &Path, count: &mut usize, bytes: &mut u64) {
        use std::os::windows::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(source).unwrap();
        assert_eq!(meta.file_attributes() & 0x400, 0, "No reparse fixture evidence");
        assert!(meta.is_dir());
        local_ai_host::private_fs::create_directory(target).unwrap();
        for entry in std::fs::read_dir(source).unwrap() {
            let entry = entry.unwrap();
            let meta = std::fs::symlink_metadata(entry.path()).unwrap();
            assert_eq!(meta.file_attributes() & 0x400, 0, "No reparse fixture evidence");
            *count += 1;
            assert!(*count <= 4096, "Bounded fixture evidence entries");
            let dest = target.join(entry.file_name());
            if meta.is_dir() { retain(&entry.path(), &dest, count, bytes); }
            else {
                assert!(meta.is_file());
                assert!(meta.len() <= 32 * 1024 * 1024);
                *bytes += meta.len();
                assert!(*bytes <= 128 * 1024 * 1024);
                let raw = std::fs::read(entry.path()).unwrap();
                let mut output = local_ai_host::private_fs::create_file(&dest, false).unwrap();
                std::io::Write::write_all(&mut output, &raw).unwrap();
                output.sync_all().unwrap();
                assert_eq!(std::fs::read(&dest).unwrap(), raw);
            }
        }
    }
    let retained = out.join("non-gating-owned-fixture");
    let mut entries = 0usize;
    let mut retained_bytes = 0u64;
    retain(temp.path(), &retained, &mut entries, &mut retained_bytes);
    let mut result = result;
    result["original_fixture_root"] = json!(temp.path());
    result["retained_fixture"] = json!(retained);
    result["exact_process_profile"] = json!(manager.profile());
    result["retained_entries"] = json!(entries);
    result["retained_bytes"] = json!(retained_bytes);
    result["retained_identity_is_inactive_evidence"] = json!(true);
    std::fs::write(
        out.join("non-gating-result.json"),
        serde_json::to_vec_pretty(&result).unwrap(),
    )
    .unwrap();
}
