//! Native journal/checklist effects and retained bytes. Synthetic turn data;
//! this is neither a model run nor an actual frontend qualification.
use local_ai_core::{IdempotencyKey, MessageId, ModelTurnId, Sha256Digest};
use local_ai_desktop::{
    cumulative_agent_session::{
        CumulativeAgentSessionPendingTurn, CumulativeAgentSessionRecord,
        CumulativeAgentSessionStep, CumulativeAgentSessionStore,
    },
    cumulative_checklist::{ChecklistOrigin, ChecklistRequest, ChecklistStore},
    session_scope::CumulativeTacticalPlanScope,
};
use local_ai_store::EvidenceStore;
use serde_json::json;
use std::{
    io::Write,
    path::{Path, PathBuf},
};

fn private_write(path: &Path, bytes: &[u8]) {
    let mut file = local_ai_host::private_fs::create_file(path, false).unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)] // One retained fixture spans the crash/reopen boundaries.
fn native_pending_settlement_and_checklist_reopen_with_exact_retained_evidence() {
    let temporary = tempfile::tempdir().unwrap();
    let parent = std::env::var_os("LOCAL_AI_NATIVE_SESSION_EVIDENCE_ROOT")
        .map_or_else(|| temporary.path().to_path_buf(), PathBuf::from);
    let root = parent.join(format!("native-session-{}", uuid::Uuid::now_v7()));
    local_ai_host::private_fs::create_directory(&root).unwrap();
    let evidence = EvidenceStore::open(root.join("evidence")).unwrap();
    let retained: CumulativeAgentSessionRecord = serde_json::from_slice(include_bytes!(
        "../src/fixtures/rx7900xt-pending-session-r1.json"
    ))
    .unwrap();
    let scope = retained.scope;
    let surface = retained.surface;
    let journal_path = root.join("journal");
    let store = CumulativeAgentSessionStore::open(&journal_path)
        .unwrap()
        .with_owner_monitoring(true);
    let intent = evidence
        .put_bytes(b"Synthetic native transport fixture, no inference dispatched")
        .unwrap();
    let key = IdempotencyKey::new();
    let pending = CumulativeAgentSessionPendingTurn {
        idempotency_key: key,
        intent_evidence_sha256: intent.sha256,
        recovery_event_id: None,
    };
    let staged = store
        .stage_turn(&evidence, &scope, surface.clone(), pending, 10)
        .unwrap();
    let repeated = store
        .stage_turn(&evidence, &scope, surface.clone(), pending, 10)
        .unwrap();
    assert_eq!(staged.evidence_sha256, repeated.evidence_sha256);
    drop(store);
    let store = CumulativeAgentSessionStore::open(&journal_path)
        .unwrap()
        .with_owner_monitoring(true);
    let reopened = store.load(&evidence, &scope).unwrap().unwrap();
    assert_eq!(reopened.record.pending_turn, Some(pending));
    assert_eq!(reopened.record.surface, surface);
    // A synthetic proposal tests durable settlement. It is not a completed
    // owner goal, an actual model response, or evidence of successful tools.
    let turn = ModelTurnId::new();
    let settled = store
        .settle_turn(
            &evidence,
            &scope,
            surface,
            Some(key),
            CumulativeAgentSessionStep::CompletionProposed {
                model_turn_id: turn,
                text: "Synthetic proposal for native journal readback only".into(),
            },
            20,
        )
        .unwrap();
    assert_eq!(settled.record.revision, 2);
    assert_eq!(
        settled.record.previous_record_sha256,
        Some(staged.evidence_sha256)
    );
    assert!(settled.record.pending_turn.is_none());
    drop(store);
    let store = CumulativeAgentSessionStore::open(&journal_path).unwrap();
    let head = store.load(&evidence, &scope).unwrap().unwrap();
    assert_eq!(head.record, settled.record);
    assert_eq!(store.integrity_check(&evidence).unwrap(), 1);
    let pointer_path = std::fs::read_dir(&journal_path)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert!(local_ai_host::private_fs::is_owner_private(&pointer_path).unwrap());
    let pointer = std::fs::read(&pointer_path).unwrap();
    let outside_link = root.join("same-head-linked.json");
    std::fs::hard_link(&pointer_path, &outside_link).unwrap();
    assert!(store.load(&evidence, &scope).is_err());
    std::fs::remove_file(outside_link).unwrap();
    assert!(store.load(&evidence, &scope).unwrap().is_some());
    // Corruption never gets accepted or resets the immutable evidence history.
    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&pointer_path)
            .unwrap();
        file.write_all(br#"{"version":1,"unknown":true}"#).unwrap();
        file.sync_all().unwrap();
    }
    assert!(store.load(&evidence, &scope).is_err());
    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&pointer_path)
            .unwrap();
        file.write_all(&pointer).unwrap();
        file.sync_all().unwrap();
    }
    assert_eq!(
        store.load(&evidence, &scope).unwrap().unwrap().record,
        settled.record
    );

    let checklist_scope = CumulativeTacticalPlanScope {
        workbench_id: scope.workbench_id,
        task_id: scope.task_id,
        plan_id: scope.plan_id,
        plan_revision: scope.plan_revision,
        plan_integrity_sha256: scope.plan_integrity_sha256,
        node_id: scope.node_id,
        task_sha256: Sha256Digest::hash(b"Synthetic native checklist fixture"),
    };
    let checklists = ChecklistStore::open(root.join("checklists")).unwrap();
    checklists.ensure(&evidence, &checklist_scope, 30).unwrap();
    let request = ChecklistRequest::Add {
        items: vec![
            "Inspect native journal".into(),
            "Verify restart evidence".into(),
        ],
    };
    let origin = ChecklistOrigin {
        call_id: MessageId::new(),
        model_turn_id: Some(turn),
        arguments_sha256: Sha256Digest::hash(&serde_json::to_vec(&request).unwrap()),
    };
    let checklist = checklists
        .update(&evidence, &checklist_scope, &request, origin.clone(), 40)
        .unwrap();
    let replay = checklists
        .update(&evidence, &checklist_scope, &request, origin, 40)
        .unwrap();
    assert_eq!(replay.sha256, checklist.sha256);
    assert_eq!(checklist.record.state.items.len(), 3);
    drop(checklists);
    let checklists = ChecklistStore::open(root.join("checklists")).unwrap();
    assert_eq!(
        checklists
            .load(&evidence, &checklist_scope)
            .unwrap()
            .unwrap()
            .record,
        checklist.record
    );
    checklists.integrity_check(&evidence).unwrap();

    let staged_bytes = evidence
        .read_verified(staged.evidence_sha256, staged.evidence_bytes, 262_144)
        .unwrap();
    let settled_bytes = evidence
        .read_verified(settled.evidence_sha256, settled.evidence_bytes, 262_144)
        .unwrap();
    let checklist_receipt = evidence.verify(checklist.sha256).unwrap();
    let checklist_bytes = evidence
        .read_verified(checklist.sha256, checklist_receipt.bytes, 262_144)
        .unwrap();
    private_write(&root.join("staged-record.json"), &staged_bytes);
    private_write(&root.join("settled-record.json"), &settled_bytes);
    private_write(&root.join("checklist-record.json"), &checklist_bytes);
    private_write(&root.join("readback.json"), &serde_json::to_vec_pretty(&json!({
        "scope":"native journal/checklist component only; synthetic turn, no inference or actual frontend",
        "execution_os":std::env::consts::OS,
        "staged_record_sha256":staged.evidence_sha256,
        "settled_record_sha256":settled.evidence_sha256,
        "checklist_record_sha256":checklist.sha256,
        "pending_reopened":true,"settled_reopened":true,"checklist_reopened":true,
        "duplicate_ids_preserved":true,"linked_head_rejected":true,
        "corrupted_head_rejected_without_erasing_history":true,
        "model_work_started":false,"installed_runtime_replaced":false
    })).unwrap());
    if std::env::var_os("LOCAL_AI_NATIVE_SESSION_EVIDENCE_ROOT").is_some() {
        println!("Native session evidence: {}", root.display());
    }
}
