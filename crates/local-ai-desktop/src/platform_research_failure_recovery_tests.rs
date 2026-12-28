//! Component-only checks over an immutable diagnostic copy of the actual
//! pre-recovery Core. No production root is opened or changed by these tests.
use super::*;
use crate::cumulative_agent_session::{CumulativeAgentSessionRecord, CumulativeAgentSessionStore};
use crate::owner_ui_registry::*;
use local_ai_host::private_fs;
use serde_json::json;
use std::fs;

struct Fixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    memory: MemoryStore,
    evidence: EvidenceStore,
    sessions: CumulativeAgentSessionStore,
    request: CumulativeModelResearchFailureRecovery,
    attempt: local_ai_memory::ActionAttempt,
    original: CumulativeAgentSessionRecord,
    step: CumulativeAgentSessionStep,
}
fn copy_tree(from: &Path, to: &Path) {
    private_fs::create_directory(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        assert!(!kind.is_symlink());
        let destination = to.join(entry.file_name());
        if kind.is_dir() {
            copy_tree(&entry.path(), &destination);
        } else {
            assert!(kind.is_file());
            fs::copy(entry.path(), &destination).unwrap();
            private_fs::restrict(&destination).unwrap();
        }
    }
}
impl Fixture {
    fn new() -> Self {
        let source = PathBuf::from(
            std::env::var_os("LOCAL_AI_RESEARCH_RECOVERY_COMPONENT_FIXTURE")
                .expect("immutable diagnostic copy required"),
        );
        assert!(source.is_absolute() && private_fs::is_owner_private(&source).unwrap());
        let temp = tempfile::tempdir().unwrap();
        private_fs::restrict(temp.path()).unwrap();
        let root = temp.path().join("copied-core");
        copy_tree(&source, &root);
        let request: CumulativeModelResearchFailureRecovery =
            serde_json::from_slice(&fs::read(root.join("recovery-request.json")).unwrap()).unwrap();
        let evidence = EvidenceStore::open(root.join("evidence")).unwrap();
        let memory = MemoryStore::open(root.join("memory.db"), request.occurred_at_ms).unwrap();
        let sessions = CumulativeAgentSessionStore::open(root.join("workflow/agent-sessions"))
            .unwrap()
            .with_owner_monitoring(true);
        let attempt = memory.action_attempt(request.attempt_id).unwrap();
        assert_eq!(
            memory.action_attempt_head(attempt.attempt_id).unwrap(),
            request.expected_action_head
        );
        let original: CumulativeAgentSessionRecord =
            read_evidence_json(&evidence, request.session_evidence_sha256).unwrap();
        assert_eq!(
            sessions
                .load(&evidence, &original.scope)
                .unwrap()
                .unwrap()
                .evidence_sha256,
            request.session_evidence_sha256
        );
        let origin = attempt.model_origin.unwrap();
        let step = CumulativeAgentSessionStep::ToolSettled {
            model_turn_id: origin.model_turn_id,
            call_id: origin.call_id,
            tool: ToolName::parse("research.select").unwrap(),
            action_attempt_id: attempt.attempt_id,
            after_success_plan_transition: None,
            progress_redirect: None,
            completion_report: None,
        };
        Self {
            _temp: temp,
            root,
            memory,
            evidence,
            sessions,
            request,
            attempt,
            original,
            step,
        }
    }
    fn finish(&mut self) -> Result<Value, CumulativePlatformError> {
        finish_recovery_projection(
            &mut self.memory,
            &self.evidence,
            &self.sessions,
            &self.request,
            &self.attempt,
            &self.original.scope,
            &self.original,
            &self.step,
            8,
        )
    }
    fn counts(&self) -> (i64, i64, i64) {
        let db = rusqlite::Connection::open_with_flags(
            self.root.join("memory.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        (db.query_row("SELECT count(*) FROM model_turn_requests",[],|r|r.get(0)).unwrap(),
         db.query_row("SELECT count(*) FROM messages WHERE role='user'",[],|r|r.get(0)).unwrap(),
         db.query_row("SELECT count(*) FROM messages WHERE json_valid(content) AND json_extract(content,'$.action_attempt_id')=?1 AND json_extract(content,'$.kind')='model_action_outcome'",[self.attempt.attempt_id.to_string()],|r|r.get(0)).unwrap())
    }
    fn evidence_count(&self) -> usize {
        fs::read_dir(self.root.join("evidence/sha256"))
            .unwrap()
            .map(|e| fs::read_dir(e.unwrap().path()).unwrap().count())
            .sum()
    }
    fn context(&self) -> DesktopExecutionContext {
        let target = self.root.join("test-only-project");
        if !target.exists() {
            private_fs::create_directory(&target).unwrap();
        }
        let failure: crate::native_chat_worker::NativeWorkerStatus =
            read_evidence_json(&self.evidence, self.request.native_failure_evidence_sha256)
                .unwrap();
        DesktopExecutionContext::new(
            failure.host_id,
            failure.agent_id,
            failure.conversation_id,
            self.original.scope.clone(),
            DesktopProjectTarget::General {
                index_id: ProjectId::new(),
                working_directory: target,
            },
            &self.root,
        )
        .unwrap()
    }
    fn command(&self) -> NativeResearchFailureRecoveryCommand {
        let scope = self.original.scope.clone();
        let conversation = self
            .memory
            .active_goal_plan(scope.task_id)
            .unwrap()
            .goal
            .conversation_id;
        let target = self.root.join("test-only-project");
        if !target.exists() {
            private_fs::create_directory(&target).unwrap();
        }
        let config = PlatformConfig {
            format_version: 1,
            operation: local_ai_core::OperationConfig {
                offline_by_default: true,
                automatic_cloud_fallback: false,
            },
            state: local_ai_core::StateConfig {
                directory: self.root.clone(),
            },
            controller: local_ai_core::ControllerConfig {
                sqlite_busy_timeout_ms: 5000,
                max_event_json_bytes: 1048576,
                max_evidence_bytes: 1073741824,
            },
        };
        NativeResearchFailureRecoveryCommand {
            version: 1,
            desktop_state_root: self.root.clone(),
            platform_config: config,
            chat: ChatRecord {
                id: uuid::Uuid::new_v4().to_string(),
                short_id: "T1".into(),
                name: "Component fixture".into(),
                host_id: "H1".into(),
                agent_id: "D1".into(),
                conversation_id: conversation,
                target: ChatTarget::General {
                    working_directory: target,
                    index_id: ProjectId::new(),
                },
                model: None,
                preferences: None,
                core_binding: Some(CoreBinding {
                    conversation_id: conversation,
                    source_project_id: None,
                    session: Some(scope),
                }),
                created_ms: self.request.occurred_at_ms,
                last_user_send_ms: None,
                last_user_send_sequence: None,
                revision: 0,
                state: RecordState::Active,
            },
            recovery: self.request.clone(),
        }
    }
}

#[test]
#[ignore = "requires immutable retained research45 diagnostic-copy fixture; projection component, not full API admission"]
fn exact_failed_read_projection_is_once_only_and_preserves_goal_and_pending_identity() {
    let mut f = Fixture::new();
    let before = f.counts();
    assert_eq!(before.2, 0);
    let goal = f.memory.active_goal_plan(f.attempt.task_id).unwrap();
    let worker = f
        .memory
        .worker_lease_head(f.attempt.task_id, f.attempt.lane)
        .unwrap();
    let discovery = f
        .evidence
        .verify(f.request.discovery_evidence_sha256)
        .unwrap();
    let proof: Value =
        read_evidence_json(&f.evidence, f.request.discovery_evidence_sha256).unwrap();
    assert_eq!(proof["candidates"].as_array().unwrap().len(), 8);
    let first = f.finish().unwrap();
    assert_eq!(first["status"], "failed");
    assert_eq!(first["result_complete"], false);
    assert_eq!(first["search_reexecuted"], false);
    assert_eq!(first["model_reexecuted"], false);
    assert_eq!(
        f.memory
            .action_attempt_head(f.attempt.attempt_id)
            .unwrap()
            .state,
        ActionAttemptState::Failed
    );
    assert_eq!(f.counts(), (before.0, before.1, 1));
    assert_eq!(f.memory.active_goal_plan(f.attempt.task_id).unwrap(), goal);
    assert_eq!(
        f.memory
            .worker_lease_head(f.attempt.task_id, f.attempt.lane)
            .unwrap(),
        worker
    );
    let settled = f
        .sessions
        .load(&f.evidence, &f.original.scope)
        .unwrap()
        .unwrap();
    assert!(settled.record.pending_turn.is_none());
    assert_eq!(
        settled.record.settled_turn_idempotency_key,
        Some(f.request.pending.idempotency_key)
    );
    assert_eq!(settled.record.last_step.as_ref(), Some(&f.step));
    let second = f.finish().unwrap();
    assert_eq!(first, second);
    assert_eq!(f.counts(), (before.0, before.1, 1));
    assert_eq!(
        f.evidence
            .verify(f.request.discovery_evidence_sha256)
            .unwrap(),
        discovery
    );
    f.memory.logical_integrity_report(&f.evidence).unwrap();
    f.sessions.integrity_check(&f.evidence).unwrap();
}

#[test]
#[ignore = "requires immutable retained research45 diagnostic-copy fixture; historical source admission"]
fn later_workspace_snapshot_keeps_exact_original_research_source_and_rejects_foreign_scope() {
    let f=Fixture::new();
    let runtime:Value=read_evidence_json(&f.evidence,f.attempt.runtime_profile_evidence_sha256.unwrap()).unwrap();
    let failure:crate::native_chat_worker::NativeWorkerStatus=read_evidence_json(&f.evidence,f.request.native_failure_evidence_sha256).unwrap();
    let context=DesktopExecutionContext::new(failure.host_id,failure.agent_id,failure.conversation_id,
        f.original.scope.clone(),DesktopProjectTarget::Project {
            project_id:serde_json::from_value(runtime["project_id"].clone()).unwrap(),
            root:serde_json::from_value(runtime["source_root"].clone()).unwrap(),
        },&f.root).unwrap();
    // Exact snapshots independently observed in the retained FieldLab dispatch
    // and failed action. This diagnostic fixture deliberately omits dispatch
    // files; do not read or change the live owner's workflow from this replay.
    let initial:Sha256Digest="498f6263e770decb70767479fafe38345d99d7be8fbeec588dbec821dff1f052".parse().unwrap();
    let later:Sha256Digest="41cc8554b0150c192a4ebe6dda58f4629642a03c4873b4b1b53434c68eea61a6".parse().unwrap();
    assert_eq!(f.attempt.workspace_state_sha256,later);
    assert_ne!(initial,later);
    assert!(historical_research_source_matches(&runtime,&context,&f.attempt));
    for key in ["task_id","workbench_id","project_id","source_root","workspace_root"] {
        let mut changed=runtime.clone();changed[key]=json!("foreign");
        assert!(!historical_research_source_matches(&changed,&context,&f.attempt),"{key}");
    }
    for key in ["host_id","conversation_id","kind"] {
        let mut changed=runtime.clone();changed["execution_target"][key]=json!("foreign");
        assert!(!historical_research_source_matches(&changed,&context,&f.attempt),"{key}");
    }
}

#[test]
#[ignore = "requires immutable retained research45 diagnostic-copy fixture; projection component, not full API admission"]
fn interrupted_after_failed_history_transaction_reopens_and_finishes_original_pending_without_replay()
 {
    let mut f = Fixture::new();
    let before = f.counts();
    let plan = recovery_evidence(&f.request, &f.attempt, 8).unwrap();
    project_action_failure(
        &mut f.memory,
        &f.evidence,
        &f.request,
        &f.attempt,
        true,
        &plan,
    )
    .unwrap();
    assert_eq!(f.counts(), (before.0, before.1, 1));
    assert_eq!(
        f.sessions
            .load(&f.evidence, &f.original.scope)
            .unwrap()
            .unwrap()
            .record
            .pending_turn,
        Some(f.request.pending)
    );
    drop(f.memory);
    drop(f.sessions);
    f.memory = MemoryStore::open(f.root.join("memory.db"), f.request.occurred_at_ms + 1).unwrap();
    f.sessions = CumulativeAgentSessionStore::open(f.root.join("workflow/agent-sessions"))
        .unwrap()
        .with_owner_monitoring(true);
    let finished = f.finish().unwrap();
    assert_eq!(finished["pending_model_settled"], true);
    assert_eq!(f.counts(), (before.0, before.1, 1));
    assert_eq!(f.finish().unwrap(), finished);
    f.memory.logical_integrity_report(&f.evidence).unwrap();
    f.sessions.integrity_check(&f.evidence).unwrap();
}

#[test]
#[ignore = "requires immutable retained research45 diagnostic-copy fixture; projection component, not full API admission"]
fn changed_session_head_or_action_cas_is_rejected_without_history_or_evidence_writes() {
    let mut f = Fixture::new();
    let before = f.counts();
    let evidence = f.evidence_count();
    let original = f.request.clone();
    f.request.session_evidence_sha256 = Sha256Digest::hash(b"not the current immutable session");
    assert!(f.finish().is_err());
    assert_eq!(f.counts(), before);
    assert_eq!(f.evidence_count(), evidence);
    f.request = original.clone();
    f.request.expected_action_head.event_count += 1;
    assert!(f.finish().is_err());
    assert_eq!(f.counts(), before);
    assert_eq!(f.evidence_count(), evidence);
    f.request = original;
    let plan = recovery_evidence(&f.request, &f.attempt, 8).unwrap();
    assert!(
        project_action_failure(
            &mut f.memory,
            &f.evidence,
            &f.request,
            &f.attempt,
            false,
            &plan
        )
        .is_err()
    );
    assert_eq!(f.counts(), before);
    assert_eq!(f.evidence_count(), evidence);
}

#[test]
#[ignore = "requires immutable retained research45 diagnostic-copy fixture; provenance component only"]
fn changed_worker_checkpoint_and_mutating_operation_scope_are_rejected() {
    let f = Fixture::new();
    let cp = f
        .memory
        .worker_checkpoint_record(f.request.source_checkpoint_id)
        .unwrap();
    let worker = f
        .memory
        .worker_lease_head(f.attempt.task_id, f.attempt.lane)
        .unwrap();
    validate_action_checkpoint_worker(&f.request, &f.attempt, &cp, &worker).unwrap();
    let mut request = f.request.clone();
    request.expected_worker_head_sha256 = Sha256Digest::hash(b"other worker");
    assert!(validate_action_checkpoint_worker(&request, &f.attempt, &cp, &worker).is_err());
    let mut changed = cp.clone();
    changed.current_action_attempt_id = Some(ActionAttemptId::new());
    assert!(validate_action_checkpoint_worker(&f.request, &f.attempt, &changed, &worker).is_err());
    let mut attempt = f.attempt.clone();
    attempt.tool_name = "file.write".into();
    assert!(validate_action_checkpoint_worker(&f.request, &attempt, &cp, &worker).is_err());
    attempt = f.attempt.clone();
    attempt.model_origin = None;
    assert!(validate_action_checkpoint_worker(&f.request, &attempt, &cp, &worker).is_err());
}

#[test]
#[ignore = "requires immutable retained research45 diagnostic-copy fixture; provenance component only"]
fn discovery_and_failure_must_match_the_original_direct_search_and_chat() {
    let f = Fixture::new();
    let context = f.context();
    let cp = f
        .memory
        .worker_checkpoint_record(f.request.source_checkpoint_id)
        .unwrap();
    let failure: crate::native_chat_worker::NativeWorkerStatus =
        read_evidence_json(&f.evidence, f.request.native_failure_evidence_sha256).unwrap();
    let launch: Value = read_evidence_json(&f.evidence, f.request.launch_evidence_sha256).unwrap();
    let args = launch["proposal"]["input"].clone();
    let discovery: Value =
        read_evidence_json(&f.evidence, f.request.discovery_evidence_sha256).unwrap();
    assert_eq!(
        validate_failure_provenance(
            &context, &f.request, &f.attempt, &cp, &args, &launch, &failure, &discovery
        )
        .unwrap(),
        8
    );
    let published = failure.checkpoint.as_ref().unwrap();
    assert_eq!(
        cp.previous_checkpoint_id,
        Some(published.checkpoint.checkpoint_id)
    );
    assert_eq!(
        cp.previous_checkpoint_sha256,
        Some(published.checkpoint.integrity_sha256)
    );
    assert_eq!(
        f.memory
            .worker_checkpoint_record(published.checkpoint.checkpoint_id)
            .unwrap(),
        published.checkpoint
    );
    let mut stale = published.checkpoint.clone();
    stale.checkpoint_id = CheckpointId::new();
    assert!(!failure_checkpoint_matches(&cp, &stale));
    stale = published.checkpoint.clone();
    stale.worker_id = local_ai_core::WorkerId::new();
    assert!(!failure_checkpoint_matches(&cp, &stale));
    let mut foreign = failure.clone();
    foreign.conversation_id = ConversationId::new();
    assert!(
        validate_failure_provenance(
            &context, &f.request, &f.attempt, &cp, &args, &launch, &foreign, &discovery
        )
        .is_err()
    );
    foreign = failure.clone();
    foreign.error = Some("some other failure".into());
    assert!(
        validate_failure_provenance(
            &context, &f.request, &f.attempt, &cp, &args, &launch, &foreign, &discovery
        )
        .is_err()
    );
    for (pointer, value) in [
        ("/query/query", json!("another search")),
        ("/query/purpose", json!("nested")),
        ("/retrieved_at_unix_ms", json!(0)),
        ("/schema", json!("unknown")),
    ] {
        let mut changed = discovery.clone();
        *changed.pointer_mut(pointer).unwrap() = value;
        assert!(
            validate_failure_provenance(
                &context, &f.request, &f.attempt, &cp, &args, &launch, &failure, &changed
            )
            .is_err()
        );
    }
}

#[test]
#[ignore = "requires immutable retained research45 diagnostic-copy fixture; owner-command custody component only"]
fn owner_private_command_checks_digest_links_size_and_absent_or_foreign_core_before_open() {
    let f = Fixture::new();
    let command = f.command();
    let path = f.root.join("owner-command.json");
    let bytes = serde_json::to_vec(&command).unwrap();
    fs::write(&path, &bytes).unwrap();
    private_fs::restrict(&path).unwrap();
    let sha = Sha256Digest::hash(&bytes);
    assert_eq!(
        read_recovery_command(&path, sha).unwrap().recovery,
        command.recovery
    );
    assert!(read_recovery_command(&path, Sha256Digest::hash(b"wrong pin")).is_err());
    let link = f.root.join("same-command-hardlink.json");
    fs::hard_link(&path, &link).unwrap();
    assert!(read_recovery_command(&path, sha).is_err());
    fs::remove_file(link).unwrap();
    let oversized = f.root.join("oversized-command.json");
    let bytes = vec![b' '; MAX_IDENTITY_BYTES as usize + 1];
    fs::write(&oversized, &bytes).unwrap();
    private_fs::restrict(&oversized).unwrap();
    assert!(read_recovery_command(&oversized, Sha256Digest::hash(&bytes)).is_err());
    assert!(validate_command_roots(&command).is_err());
    let expected = command
        .desktop_state_root
        .join("tool-runtime/chats")
        .join(command.chat.conversation_id.to_string())
        .join("core");
    assert!(
        !expected.exists(),
        "Custody preflight never creates a missing chat/Core"
    );
    let mut changed = command.clone();
    changed.chat.state = RecordState::Deleted;
    assert!(validate_command_roots(&changed).is_err());
    changed = command;
    changed.platform_config.state.directory = f.root.join("foreign-core");
    assert!(validate_command_roots(&changed).is_err());
    assert!(!changed.platform_config.state.directory.exists());
}
