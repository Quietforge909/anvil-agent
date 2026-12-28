use local_ai_core::{
    BranchId, CapsuleId, ConversationId, DispositionId, GoalId, InboxEntryId, MessageId, OwnerId,
    PlanId, ProfileId, ProjectId, Sha256Digest, TaskId,
};
use local_ai_memory::{
    ActiveTaskState, CapsuleDraft, CapsuleHead, ContextCompiler, ContextItem, ContextItemClass,
    ContextPackRequest, ContextScope, ConversationCreate, Disposition, DispositionKind,
    EvidenceReference, ExactTokenCounter, MemoryStore, MessageRecord, MessageRole, NewMessage,
    RevisionBoundFile,
};
use local_ai_store::{EvidenceReceipt, EvidenceStore};
use serde_json::json;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::time::Instant;
use tempfile::TempDir;

const OWNER_TURNS: usize = 320;
const RESTART_INTERVAL: usize = 80;
const CAPSULE_INTERVAL: usize = 20;

struct ByteCounter;

impl ExactTokenCounter for ByteCounter {
    type Error = Infallible;

    fn count_tokens(&self, text: &str) -> Result<u32, Self::Error> {
        Ok(u32::try_from(text.len()).unwrap_or(u32::MAX))
    }
}

struct ContinuityFixture {
    _root: TempDir,
    database: std::path::PathBuf,
    evidence: EvidenceStore,
    evidence_receipt: EvidenceReceipt,
    scope: ContextScope,
    branch: BranchId,
    task_id: TaskId,
    goal_id: GoalId,
    plan_id: PlanId,
}

impl ContinuityFixture {
    fn new() -> (Self, MemoryStore) {
        let root = TempDir::new().expect("temporary continuity root");
        let database = root.path().join("memory.sqlite3");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
        let evidence_receipt = evidence
            .put_bytes(b"continuity verifier evidence")
            .expect("continuity evidence");
        let conversation = ConversationId::new();
        let branch = BranchId::new();
        let scope = ContextScope {
            owner_id: OwnerId::new(),
            profile_id: Some(ProfileId::new()),
            project_id: Some(ProjectId::new()),
            conversation_id: Some(conversation),
        };
        let mut store = MemoryStore::open(&database, 1).expect("store");
        store
            .create_conversation(&ConversationCreate {
                conversation_id: conversation,
                initial_branch_id: branch,
                scope: scope.clone(),
                temporary: false,
                contribution_enabled: true,
                created_at_ms: 1_800_000_000_000,
            })
            .expect("conversation");
        (
            Self {
                _root: root,
                database,
                evidence,
                evidence_receipt,
                scope,
                branch,
                task_id: TaskId::new(),
                goal_id: GoalId::new(),
                plan_id: PlanId::new(),
            },
            store,
        )
    }
}

fn append_turn(
    store: &mut MemoryStore,
    fixture: &ContinuityFixture,
    index: usize,
    parent: Option<MessageId>,
) -> (MessageRecord, MessageRecord) {
    let occurred_at_ms = 1_800_000_060_000 + i64::try_from(index).expect("turn index") * 60_000;
    let owner = NewMessage {
        message_id: MessageId::new(),
        conversation_id: fixture.scope.conversation_id.expect("conversation"),
        branch_id: fixture.branch,
        role: MessageRole::Owner,
        content: format!("Owner turn {index:04}: continue the revision-changing task."),
        occurred_at_ms,
        parent_message_id: parent,
        retry_of_message_id: None,
        edit_of_message_id: None,
    };
    let (owner_record, inbox, _) = store
        .enqueue_owner_message(
            &owner,
            InboxEntryId::new(),
            "America/Phoenix",
            1_800_000_000_000,
        )
        .expect("owner turn");
    store
        .commit_disposition(
            &Disposition {
                disposition_id: DispositionId::new(),
                inbox_entry_id: inbox.inbox_entry_id,
                kind: if index.is_multiple_of(40) {
                    DispositionKind::RetainLater
                } else {
                    DispositionKind::AnswerOnly
                },
                goal_id: None,
                plan_id: None,
                plan_revision: None,
                occurred_at_ms: occurred_at_ms + 1,
                rationale: "foreground chat classification".into(),
            },
            &fixture.scope,
        )
        .expect("turn disposition");
    let assistant = store
        .append_message(&NewMessage {
            message_id: MessageId::new(),
            conversation_id: owner.conversation_id,
            branch_id: fixture.branch,
            role: MessageRole::Assistant,
            content: format!("Assistant response {index:04}, advisory until verified."),
            occurred_at_ms: occurred_at_ms + 2,
            parent_message_id: Some(owner.message_id),
            retry_of_message_id: None,
            edit_of_message_id: None,
        })
        .expect("assistant turn");
    (owner_record, assistant)
}

fn capsule_draft(
    fixture: &ContinuityFixture,
    checkpoint: usize,
    previous: Option<&CapsuleHead>,
) -> CapsuleDraft {
    let workspace_revision = format!("workspace-revision-{checkpoint:03}");
    CapsuleDraft {
        capsule_id: CapsuleId::new(),
        scope: fixture.scope.clone(),
        conversation_id: fixture.scope.conversation_id.expect("conversation"),
        task_state: ActiveTaskState {
            task_id: fixture.task_id,
            goal_id: fixture.goal_id,
            immutable_goal: "Complete the long revision-changing qualification.".into(),
            active_plan_id: fixture.plan_id,
            plan_revision: u64::try_from(checkpoint + 1).expect("plan revision"),
            accepted_steps: vec![format!("accepted-through-{checkpoint:03}")],
            pending_steps: vec!["independent hidden verifier".into()],
            workspace_revision: workspace_revision.clone(),
            important_files: vec![RevisionBoundFile {
                relative_path: "src/lib.rs".into(),
                workspace_revision: workspace_revision.clone(),
                sha256: Sha256Digest::hash(workspace_revision.as_bytes()),
            }],
            evidence: vec![EvidenceReference {
                evidence_id: "continuity-verifier".into(),
                sha256: fixture.evidence_receipt.sha256,
                bytes: fixture.evidence_receipt.bytes,
            }],
            failed_checks: vec!["hidden verifier not yet run".into()],
            unresolved_actions: vec!["finish remaining task steps".into()],
            open_drafts: vec![format!("draft-{checkpoint:03}")],
            background_processes: vec![format!("job-{checkpoint:03}")],
            remaining_budgets: BTreeMap::from([(
                "turns".into(),
                u64::try_from(OWNER_TURNS.saturating_sub(checkpoint)).expect("remaining turns"),
            )]),
        },
        expected_previous_capsule: previous.map(|head| head.capsule_id),
        expected_previous_workspace_revision: previous
            .map(|head| head.task_state.workspace_revision.clone()),
        created_at_ms: 1_800_100_000_000 + i64::try_from(checkpoint).expect("checkpoint timestamp"),
    }
}

fn page_all_messages(store: &MemoryStore, fixture: &ContinuityFixture) -> Vec<MessageRecord> {
    let mut cursor = None;
    let mut messages = Vec::new();
    loop {
        let page = store
            .message_page(
                fixture.scope.conversation_id.expect("conversation"),
                fixture.branch,
                cursor,
                37,
            )
            .expect("history page");
        messages.extend(page.messages);
        let Some(next) = page.next_after_seq else {
            break;
        };
        cursor = Some(next);
    }
    messages
}

fn count_later_work(store: &MemoryStore, fixture: &ContinuityFixture) -> usize {
    let mut cursor = None;
    let mut count = 0_usize;
    loop {
        let page = store
            .later_work(&fixture.scope, cursor, 3)
            .expect("later-work page");
        count += page.items.len();
        let Some(next) = page.next_after_seq else {
            break;
        };
        cursor = Some(next);
    }
    count
}

fn compile_bounded_context(messages: &[MessageRecord], final_owner: &MessageRecord) -> usize {
    let mut items = vec![
        ContextItem::new(
            "controller-boundary",
            ContextItemClass::ControllerBoundary,
            "Only controller evidence can certify completion.",
            vec!["policy:stage5".into()],
        ),
        ContextItem::new(
            "trusted-time",
            ContextItemClass::TrustedTime,
            "Controller-observed America/Phoenix time is authoritative.",
            vec![final_owner.message_id.to_string()],
        ),
        ContextItem::new(
            "active-goal",
            ContextItemClass::ActiveGoal,
            "Complete the immutable long-session qualification goal.",
            vec!["goal:immutable".into()],
        ),
        ContextItem::new(
            "current-owner-message",
            ContextItemClass::CurrentOwnerMessage,
            final_owner.content.clone(),
            vec![final_owner.message_id.to_string()],
        ),
        ContextItem::new(
            "active-step-input",
            ContextItemClass::ActiveStepInput,
            "Do not drop the hidden verifier input.",
            vec!["step:active".into()],
        ),
        ContextItem::new(
            "owner-correction",
            ContextItemClass::OwnerCorrection,
            "The current workspace revision supersedes the stale revision.",
            vec!["correction:current".into()],
        ),
        ContextItem::new(
            "unresolved-failure",
            ContextItemClass::UnresolvedFailure,
            "The hidden verifier remains unresolved and cannot be claimed passed.",
            vec!["failure:hidden-verifier".into()],
        ),
    ];
    items.extend(messages.iter().map(|message| {
        ContextItem::new(
            format!("message-{}", message.message_id),
            ContextItemClass::Conversation,
            message.content.clone(),
            vec![message.message_id.to_string()],
        )
    }));
    let compiled = ContextCompiler::new(ByteCounter)
        .compile(ContextPackRequest {
            context_window_tokens: 32_000,
            reserved_output_tokens: 4_096,
            items,
        })
        .expect("bounded exact context");
    assert!(compiled.exact_input_tokens <= compiled.maximum_input_tokens);
    assert_eq!(compiled.maximum_input_tokens, 27_904);
    assert!(compiled.exact_count_calls <= 32);
    for required in [
        "controller-boundary",
        "trusted-time",
        "active-goal",
        "current-owner-message",
        "active-step-input",
        "owner-correction",
        "unresolved-failure",
    ] {
        assert!(
            compiled
                .packed
                .iter()
                .any(|item| item.stable_id == required)
        );
    }
    assert!(!compiled.omitted_item_ids.is_empty());
    compiled.packed.len()
}

#[test]
fn long_history_repeated_capsules_restarts_paging_and_context_remain_exact() {
    let started = Instant::now();
    let (fixture, mut store) = ContinuityFixture::new();
    let mut last_message = None;
    let mut last_owner = None;
    let mut capsule = None;
    for index in 0..OWNER_TURNS {
        let (owner, assistant) = append_turn(&mut store, &fixture, index, last_message);
        last_owner = Some(owner);
        last_message = Some(assistant.message_id);
        if (index + 1).is_multiple_of(CAPSULE_INTERVAL) {
            capsule = Some(
                store
                    .save_capsule(
                        &capsule_draft(&fixture, index + 1, capsule.as_ref()),
                        &fixture.evidence,
                    )
                    .expect("continuation capsule"),
            );
        }
        if (index + 1).is_multiple_of(RESTART_INTERVAL) {
            let before = store
                .logical_integrity_report(&fixture.evidence)
                .expect("pre-restart integrity");
            drop(store);
            store = MemoryStore::open(
                &fixture.database,
                2 + i64::try_from(index).expect("restart time"),
            )
            .expect("controller restart");
            let after = store
                .logical_integrity_report(&fixture.evidence)
                .expect("post-restart integrity");
            assert_eq!(before, after);
        }
    }

    let messages = page_all_messages(&store, &fixture);
    assert_eq!(messages.len(), OWNER_TURNS * 2);
    assert_eq!(count_later_work(&store, &fixture), OWNER_TURNS.div_ceil(40));
    assert!(
        store
            .pending_inbox(&fixture.scope, 500)
            .expect("classified inbox")
            .is_empty()
    );
    let final_owner = last_owner.expect("last owner turn");
    let trusted_time = store
        .time_context(final_owner.message_id)
        .expect("restart-safe trusted time");
    assert_eq!(trusted_time.owner_iana_zone, "America/Phoenix");
    assert_eq!(
        trusted_time.previous_owner_interaction_at_ms,
        Some(final_owner.occurred_at_ms - 60_000)
    );
    let packed_items = compile_bounded_context(&messages, &final_owner);
    let capsule = capsule.expect("latest capsule");
    let loaded = store
        .load_capsule(
            fixture.task_id,
            &fixture.scope,
            &capsule.task_state.workspace_revision,
            &fixture.evidence,
        )
        .expect("resumed latest capsule");
    assert_eq!(loaded, capsule);
    assert_eq!(
        loaded.version,
        u64::try_from(OWNER_TURNS / CAPSULE_INTERVAL).unwrap()
    );
    let report = store
        .logical_integrity_report(&fixture.evidence)
        .expect("final logical integrity");
    println!(
        "{}",
        json!({
            "suite": "stage5_continuity",
            "owner_turns": OWNER_TURNS,
            "messages": messages.len(),
            "controller_restarts": OWNER_TURNS / RESTART_INTERVAL,
            "capsules": OWNER_TURNS / CAPSULE_INTERVAL,
            "later_work_items": count_later_work(&store, &fixture),
            "packed_context_items": packed_items,
            "logical_state_sha256": report.logical_state_sha256,
            "wall_ms": started.elapsed().as_millis(),
        })
    );
}
