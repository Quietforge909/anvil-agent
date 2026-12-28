//! Native project checkpoint/attachment effects. Synthetic settled evidence,
//! not a model task, chat takeover admission or installed-state migration.
use local_ai_core::{
    CheckpointId, ConversationId, IdempotencyKey, MessageId, OwnerId, PlanId, PlanNodeId,
    ProjectId, Sha256Digest, TaskId, WorkbenchId,
};
use local_ai_desktop::cumulative_project_resume::{
    CumulativeProjectResumeAttachmentRequest as Attach,
    CumulativeProjectResumeCheckpointDraft as Draft, CumulativeProjectResumeStore as Store,
};
use local_ai_host::private_fs;
use local_ai_store::EvidenceStore;
use serde_json::{Value, json};
use std::{
    io::Write,
    path::{Path, PathBuf},
};

fn digest(label: &str) -> Sha256Digest {
    Sha256Digest::hash(label.as_bytes())
}
fn draft(evidence: &EvidenceStore) -> Draft {
    let agent = evidence.put_bytes(b"synthetic-settled-agent-v1").unwrap();
    let working = evidence.put_bytes(b"synthetic-working-set-v1").unwrap();
    Draft {
        owner_id: OwnerId::new(),
        project_id: ProjectId::new(),
        workbench_id: WorkbenchId::new(),
        task_id: TaskId::new(),
        source_conversation_id: ConversationId::new(),
        source_message_id: MessageId::new(),
        plan_id: PlanId::new(),
        plan_revision: 1,
        plan_integrity_sha256: digest("synthetic-plan"),
        node_id: PlanNodeId::new(),
        node_attempt_count: 1,
        workspace_revision: "workspace-v1".into(),
        workspace_state_sha256: digest("workspace-state-v1"),
        project_snapshot_sha256: digest("project-snapshot-v1"),
        project_workspace_revision: digest("project-workspace-v1"),
        agent_session_evidence_sha256: agent.sha256,
        agent_session_revision: 1,
        worker_checkpoint_id: CheckpointId::new(),
        worker_checkpoint_integrity_sha256: digest("worker-checkpoint"),
        current_action_attempt_id: None,
        working_set_evidence_sha256: Some(working.sha256),
        working_set_evidence_bytes: Some(working.bytes),
        created_at_ms: 1000,
    }
}
fn retained(path: &Path, bytes: &[u8]) {
    let mut f = private_fs::create_file(path, false).unwrap();
    f.write_all(bytes).unwrap();
    f.sync_all().unwrap();
}

fn exercise(root: &Path, export: bool) -> Value {
    let evidence = EvidenceStore::open(root.join("evidence")).unwrap();
    let store = Store::open(root.join("resume")).unwrap();
    let mut draft = draft(&evidence);
    let first = store.commit_checkpoint(&evidence, &draft).unwrap();
    let chat = ConversationId::new();
    let first_request = Attach {
        owner_id: draft.owner_id,
        idempotency_key: IdempotencyKey::new(),
        conversation_id: chat,
        checkpoint_id: first.checkpoint.checkpoint_id,
        expected_checkpoint_evidence_sha256: first.evidence_sha256,
        attached_at_ms: 1100,
    };
    let first_attachment = store.attach(&evidence, &first_request).unwrap();
    draft.agent_session_evidence_sha256 = evidence
        .put_bytes(b"synthetic-settled-agent-v2")
        .unwrap()
        .sha256;
    draft.agent_session_revision = 2;
    draft.workspace_revision = "workspace-v2".into();
    draft.workspace_state_sha256 = digest("workspace-state-v2");
    draft.created_at_ms = 2000;
    let second = store.commit_checkpoint(&evidence, &draft).unwrap();
    let second_request = Attach {
        owner_id: draft.owner_id,
        idempotency_key: IdempotencyKey::new(),
        conversation_id: chat,
        checkpoint_id: second.checkpoint.checkpoint_id,
        expected_checkpoint_evidence_sha256: second.evidence_sha256,
        attached_at_ms: 2100,
    };
    let second_attachment = store.attach(&evidence, &second_request).unwrap();
    drop(store);
    let reopened = Store::open(root.join("resume")).unwrap();
    assert!(
        reopened
            .commit_checkpoint(&evidence, &draft)
            .unwrap()
            .replayed
    );
    assert!(
        reopened
            .attach(&evidence, &second_request)
            .unwrap()
            .replayed
    );
    // An old exact request returns its retained result without rolling back the
    // newest chat attachment or repeating any model/tool side effect.
    let old_replay = reopened.attach(&evidence, &first_request).unwrap();
    assert!(old_replay.replayed);
    assert_eq!(old_replay.attachment, first_attachment.attachment);
    assert_eq!(
        reopened
            .current_attachment(&evidence, chat)
            .unwrap()
            .unwrap()
            .attachment,
        second_attachment.attachment
    );
    let mut conflict = second_request.clone();
    conflict.checkpoint_id = first.checkpoint.checkpoint_id;
    assert!(reopened.attach(&evidence, &conflict).is_err());
    let mut foreign = second_request.clone();
    foreign.idempotency_key = IdempotencyKey::new();
    foreign.owner_id = OwnerId::new();
    assert!(reopened.attach(&evidence, &foreign).is_err());
    let integrity = reopened.verify_all(&evidence, draft.owner_id).unwrap();
    assert_eq!(integrity.checkpoints, 2);
    assert_eq!(integrity.attachments, 2);
    assert_eq!(integrity.checkpoint_heads, 1);
    assert_eq!(integrity.attachment_heads, 1);
    let report = json!({"scope":"synthetic native project recovery component; not model/UI takeover qualification","execution_os":std::env::consts::OS,"checkpoint_first_sha256":first.evidence_sha256,"checkpoint_second_sha256":second.evidence_sha256,"attachment_first_sha256":first_attachment.evidence_sha256,"attachment_second_sha256":second_attachment.evidence_sha256,"checkpoints":integrity.checkpoints,"attachments":integrity.attachments,"reopened":true,"old_replay_preserves_current_head":true,"conflicting_request_rejected":true,"other_owner_rejected":true,"inference_dispatched":false,"installed_state_changed":false});
    if export {
        for (name, bytes) in [
            (
                "checkpoint-first.json",
                serde_json::to_vec(&first.checkpoint).unwrap(),
            ),
            (
                "checkpoint-second.json",
                serde_json::to_vec(&second.checkpoint).unwrap(),
            ),
            (
                "attachment-first.json",
                serde_json::to_vec(&first_attachment.attachment).unwrap(),
            ),
            (
                "attachment-second.json",
                serde_json::to_vec(&second_attachment.attachment).unwrap(),
            ),
            ("readback.json", serde_json::to_vec_pretty(&report).unwrap()),
        ] {
            retained(&root.join(name), &bytes);
        }
    }
    report
}

#[test]
fn native_checkpoint_and_attachment_replays_keep_newest_head_and_owner_scope() {
    let tmp = tempfile::tempdir().unwrap();
    exercise(tmp.path(), false);
}

#[test]
fn corrupt_head_and_linked_record_are_rejected_without_reset() {
    let tmp = tempfile::tempdir().unwrap();
    let e = EvidenceStore::open(tmp.path().join("evidence")).unwrap();
    let s = Store::open(tmp.path().join("resume")).unwrap();
    let d = draft(&e);
    let receipt = s.commit_checkpoint(&e, &d).unwrap();
    let head = s.root().join(format!("checkpoint-head-{}.json", d.task_id));
    let original = std::fs::read(&head).unwrap();
    std::fs::write(&head, b"broken").unwrap();
    assert!(s.current_checkpoint(&e, d.task_id).is_err());
    assert!(s.commit_checkpoint(&e, &d).is_err());
    assert_eq!(std::fs::read(&head).unwrap(), b"broken");
    std::fs::write(&head, original).unwrap();
    let record = s.root().join(format!(
        "checkpoint-{}.json",
        receipt.checkpoint.checkpoint_id
    ));
    let link = tmp.path().join("external-link");
    std::fs::hard_link(&record, &link).unwrap();
    assert!(s.checkpoint(&e, receipt.checkpoint.checkpoint_id).is_err());
    std::fs::remove_file(link).unwrap();
    assert_eq!(
        s.checkpoint(&e, receipt.checkpoint.checkpoint_id)
            .unwrap()
            .checkpoint,
        receipt.checkpoint
    );
}

#[cfg(windows)]
#[test]
fn windows_project_recovery_rejects_junction_roots() {
    use std::os::windows::process::CommandExt;
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("resume");
    let s = Store::open(&real).unwrap();
    let junction = tmp.path().join("junction");
    let result = std::process::Command::new("cmd.exe")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&real)
        .creation_flags(0x0800_0000)
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    assert!(Store::open(&junction).is_err());
    drop(s);
    // Remove only the generated junction entry; preserve its target.
    std::fs::remove_dir(junction).unwrap();
}

#[test]
fn native_project_recovery_effects_evidence() {
    let Some(parent) = std::env::var_os("LOCAL_AI_NATIVE_PROJECT_RECOVERY_EVIDENCE_ROOT") else {
        return;
    };
    let root =
        PathBuf::from(parent).join(format!("native-project-recovery-{}", uuid::Uuid::now_v7()));
    private_fs::create_directory(&root).unwrap();
    exercise(&root, true);
    println!("Native project recovery evidence: {}", root.display());
}
