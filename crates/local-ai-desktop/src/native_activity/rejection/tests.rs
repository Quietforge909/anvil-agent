use super::*;
use local_ai_core::{
    EgressPolicy, FinishReason, InferenceMode, Locality, ModelIdentity, ModelMessage,
    ModelResponse, ModelRole, TokenUsage,
};

fn fixture() -> (tempfile::TempDir, Arc<NativeActivityStore>, EvidenceStore) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("activity");
    local_ai_host::private_fs::create_directory(&root).unwrap();
    let evidence = EvidenceStore::open(temp.path().join("evidence")).unwrap();
    let scope = ActivityScope {
        host_id: "host".into(),
        agent_id: "D1".into(),
        conversation_id: ConversationId::new(),
        session_id: SessionId::new(),
        task_id: TaskId::new(),
        workbench_id: WorkbenchId::new(),
    };
    let store = Arc::new(NativeActivityStore::open(&root, scope, &evidence).unwrap());
    (temp, store, evidence)
}

fn proof(
    store: &NativeActivityStore,
    evidence: &EvidenceStore,
    call: &ToolCallProposal,
    turn: ModelTurnId,
    reason: &str,
) -> RejectionProof {
    let request_id = MessageId::new();
    let response = ModelResponse {
        request_id,
        model: ModelIdentity {
            model: "synthetic/rejection-projection".into(),
            model_revision: "fixture".into(),
            artifact_sha256: Sha256Digest::hash(b"no inference"),
            quantization: "synthetic".into(),
            runtime: "fixture".into(),
            runtime_revision: "fixture".into(),
            hardware_profile: "CPU component".into(),
            inference_mode: InferenceMode::Resident,
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline,
            multimodal_enabled: false,
        },
        message: ModelMessage {
            role: ModelRole::Assistant,
            content: vec![],
            reasoning_content: None,
            tool_calls: vec![call.clone()],
        },
        usage: TokenUsage {
            input_tokens: 1,
            output_tokens: 1,
        },
        finish_reason: FinishReason::Stop,
        incomplete_tool_calls: vec![],
        retained_reasoning_sha256: None,
    };
    let response_sha256 = evidence
        .put_bytes(&serde_json::to_vec(&response).unwrap())
        .unwrap()
        .sha256;
    let session = json!({"version":1,"pending_turn":null,
        "scope":{"task_id":store.scope.task_id,"workbench_id":store.scope.workbench_id},
        "last_step":{"kind":"continue_required","model_turn_id":turn,"feedback":reason}});
    let session_sha256 = evidence
        .put_bytes(&serde_json::to_vec(&session).unwrap())
        .unwrap()
        .sha256;
    RejectionProof {
        session_sha256,
        response_sha256,
        request_id,
    }
}

#[test]
fn schema_rejection_projects_original_arguments_and_explicit_non_execution_once() {
    let (_temp, store, evidence) = fixture();
    // Actual rejected FieldLab wire shape: grouped browser omitted its session.
    let call = ToolCallProposal {
        call_id: MessageId::new(),
        name: "browser".into(),
        arguments: json!({"action":"navigate","url":"http://127.0.0.1:8731/dashboard.html"}),
    };
    let turn = ModelTurnId::new();
    let original = serde_json::to_vec(&call).unwrap();
    let p = proof(
        &store,
        &evidence,
        &call,
        turn,
        "browser did not run. No action was executed. Missing browser_session_id.",
    );
    let ordinal = store.record_rejection(&call, turn, p.clone(), 10).unwrap();
    assert_eq!(
        store.record_rejection(&call, turn, p.clone(), 11).unwrap(),
        ordinal
    );
    // Reopen/resume presentation is idempotent on the original call identity.
    let reopened =
        NativeActivityStore::open(store.chat_root(), store.scope.clone(), &evidence).unwrap();
    assert_eq!(
        reopened.record_rejection(&call, turn, p, 12).unwrap(),
        ordinal
    );
    let page = reopened.history(None, 10).unwrap();
    assert_eq!(page.events.len(), 1);
    assert_eq!(page.events[0].status, "failed");
    assert_eq!(page.events[0].call_id, Some(call.call_id));
    assert_eq!(page.events[0].model_turn_id, Some(turn));
    let record = reopened.record(ordinal).unwrap();
    assert!(record.sources.observation.is_none());
    assert!(record.sources.exchange.is_none());
    assert_eq!(reopened.source(&record).unwrap().1, call.arguments);
    let detail = reopened.detail(ordinal).unwrap();
    assert!(
        detail["fields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["label"] == "Execution" && v["value"] == "not_executed")
    );
    assert!(
        detail["excerpts"]
            .to_string()
            .contains("Missing browser_session_id")
    );
    assert_eq!(serde_json::to_vec(&call).unwrap(), original);
}

#[test]
fn rejected_receipt_refuses_foreign_turn_scope_call_or_changed_original_arguments() {
    let (_temp, store, evidence) = fixture();
    let call = ToolCallProposal {
        call_id: MessageId::new(),
        name: "file".into(),
        arguments: json!({"action":"read","path":"a.txt","start_line":"13"}),
    };
    let turn = ModelTurnId::new();
    let p = proof(
        &store,
        &evidence,
        &call,
        turn,
        "file did not run. No action was executed.",
    );
    let mut wrong = call.clone();
    wrong.arguments["start_line"] = json!(13);
    assert!(store.record_rejection(&wrong, turn, p.clone(), 1).is_err());
    wrong = call.clone();
    wrong.call_id = MessageId::new();
    assert!(store.record_rejection(&wrong, turn, p.clone(), 1).is_err());
    assert!(
        store
            .record_rejection(&call, ModelTurnId::new(), p.clone(), 1)
            .is_err()
    );
    let mut session = store.read_json(p.session_sha256).unwrap();
    session["scope"]["task_id"] = json!(TaskId::new());
    let mut foreign = p.clone();
    foreign.session_sha256 = evidence
        .put_bytes(&serde_json::to_vec(&session).unwrap())
        .unwrap()
        .sha256;
    assert!(store.record_rejection(&call, turn, foreign, 1).is_err());
    session["scope"]["task_id"] = json!(store.scope.task_id);
    session["pending_turn"] = json!({"unresolved":true});
    let mut pending = p.clone();
    pending.session_sha256 = evidence
        .put_bytes(&serde_json::to_vec(&session).unwrap())
        .unwrap()
        .sha256;
    assert!(store.record_rejection(&call, turn, pending, 1).is_err());
    assert!(store.history(None, 10).unwrap().events.is_empty());
}

#[test]
fn rejection_does_not_overwrite_controller_or_executed_result_and_is_non_gating() {
    let (_temp, store, evidence) = fixture();
    let call = ToolCallProposal {
        call_id: MessageId::new(),
        name: "catalog.explore".into(),
        arguments: json!({"name":"browser"}),
    };
    let turn = ModelTurnId::new();
    let exchange=evidence.put_bytes(&serde_json::to_vec(&json!({"version":1,"model_proposal":call,
        "model_turn_id":turn,"disposition":{"kind":"controller_result","result":{"status":"passed"}}})).unwrap()).unwrap().sha256;
    let ordinal = store
        .controller_exchange(&call, Some(turn), exchange, 1)
        .unwrap();
    let p = proof(&store, &evidence, &call, turn, "Rejected component fixture");
    assert!(store.record_rejection(&call, turn, p, 2).is_err());
    assert_eq!(store.history(None, 10).unwrap().events[0].status, "passed");
    assert_eq!(
        store.detail(ordinal).unwrap()["source_sha256"],
        json!(exchange)
    );
    // Missing authoritative proof is only an observer diagnostic, never a veto.
    let memory = MemoryStore::open(store.chat_root().join("empty-memory.db"), 0).unwrap();
    store.notify_rejected_call(&memory, &call, turn, Sha256Digest::hash(b"missing"), 3);
    assert!(store.last_error().is_some());
    assert_eq!(store.history(None, 10).unwrap().events.len(), 1);
}

/// Reads immutable actual FieldLab proof and a consistent isolated DB backup.
/// Does not invoke inference, tools, model lifecycle, or live-state writes.
#[test]
#[ignore = "requires explicitly pinned retained actual rejection fixture"]
fn actual_retained_bind_rejection_projects_through_verified_memory_without_replay() {
    let fixture = std::env::var("LOCAL_AI_NATIVE_REJECTION_FIXTURE").unwrap();
    let config: Value = serde_json::from_slice(&std::fs::read(fixture).unwrap()).unwrap();
    let original = std::fs::read(config["memory_snapshot"].as_str().unwrap()).unwrap();
    assert_eq!(
        Sha256Digest::hash(&original).to_string(),
        config["memory_snapshot_sha256"].as_str().unwrap()
    );
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("isolated-activity");
    local_ai_host::private_fs::create_directory(&root).unwrap();
    let db = root.join("isolated-memory.db");
    std::fs::write(&db, original).unwrap();
    let memory = MemoryStore::open(&db, 0).unwrap();
    let evidence =
        EvidenceStore::open_existing(config["evidence_root"].as_str().unwrap(), MAX_RECEIPT)
            .unwrap();
    let scope: ActivityScope = serde_json::from_value(config["scope"].clone()).unwrap();
    let store = NativeActivityStore::open(&root, scope.clone(), &evidence).unwrap();
    let response_sha: Sha256Digest = config["response_sha256"].as_str().unwrap().parse().unwrap();
    let response: ModelResponse =
        serde_json::from_value(store.read_json(response_sha).unwrap()).unwrap();
    let call = response.message.tool_calls[0].clone();
    assert_eq!(
        call.call_id.to_string(),
        config["call_id"].as_str().unwrap()
    );
    let turn: ModelTurnId = serde_json::from_value(config["model_turn_id"].clone()).unwrap();
    let session: Sha256Digest = config["session_sha256"].as_str().unwrap().parse().unwrap();
    let original_call = serde_json::to_vec(&call).unwrap();
    store.notify_rejected_call(&memory, &call, turn, session, 1);
    assert!(store.last_error().is_none(), "{:?}", store.last_error());
    store.notify_rejected_call(&memory, &call, turn, session, 2);
    let history = store.history(None, 10).unwrap();
    assert_eq!(history.events.len(), 1);
    assert_eq!(history.events[0].status, "failed");
    let ordinal = history.events[0].ordinal;
    let detail = store.detail(ordinal).unwrap();
    let record = store.record(ordinal).unwrap();
    assert_eq!(store.source(&record).unwrap().1, call.arguments);
    assert!(record.sources.observation.is_none() && record.sources.exchange.is_none());
    assert_eq!(serde_json::to_vec(&call).unwrap(), original_call);
    // The same genuine proof cannot populate another chat's activity.
    let other_root = temp.path().join("foreign-activity");
    local_ai_host::private_fs::create_directory(&other_root).unwrap();
    let mut other_scope = scope;
    other_scope.conversation_id = ConversationId::new();
    let foreign = NativeActivityStore::open(&other_root, other_scope, &evidence).unwrap();
    foreign.notify_rejected_call(&memory, &call, turn, session, 3);
    assert!(foreign.last_error().is_some());
    assert!(foreign.history(None, 10).unwrap().events.is_empty());
    let compaction_sha: Sha256Digest = config["actual_compaction_sha256"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let actual_compaction = store.read_json(compaction_sha).unwrap();
    let receipt = crate::platform::CumulativeCpuMemoryMaintenanceReceipt {
        version: serde_json::from_value(actual_compaction["version"].clone()).unwrap(),
        job_id: serde_json::from_value(actual_compaction["job_id"].clone()).unwrap(),
        task_id: serde_json::from_value(actual_compaction["task_id"].clone()).unwrap(),
        source_model_turn_id: serde_json::from_value(
            actual_compaction["source_model_turn_id"].clone(),
        )
        .unwrap(),
        observed_at_ms: serde_json::from_value(actual_compaction["observed_at_ms"].clone())
            .unwrap(),
        low_priority_applied: serde_json::from_value(
            actual_compaction["low_priority_applied"].clone(),
        )
        .unwrap(),
        cpu_elapsed_ms: serde_json::from_value(actual_compaction["cpu_elapsed_ms"].clone())
            .unwrap(),
        outcome: serde_json::from_value(actual_compaction["outcome"].clone()).unwrap(),
        evidence_sha256: Some(compaction_sha),
    };
    let compaction_ordinal = store.compaction(&receipt, 4).unwrap().unwrap();
    let compaction_row = store
        .row(&store.record(compaction_ordinal).unwrap())
        .unwrap();
    assert_eq!(compaction_row.status, "semantic_published");
    assert_eq!(compaction_row.source_sha256, Some(compaction_sha));
    let compaction_detail = store.detail(compaction_ordinal).unwrap();
    let output = std::env::var("LOCAL_AI_NATIVE_REJECTION_RESULT").unwrap();
    std::fs::write(
        output,
        serde_json::to_vec_pretty(&json!({
            "scope":"Actual retained Core DB/receipt projection, no inference or tool replay",
            "original_call_unchanged":true,"no_external_observation_fabricated":true,
            "foreign_chat_rejected":true,"history":history,"detail":detail,
            "session_sha256":session,"response_sha256":response_sha,
            "actual_compaction":compaction_row,"actual_compaction_detail":compaction_detail
        }))
        .unwrap(),
    )
    .unwrap();
}
