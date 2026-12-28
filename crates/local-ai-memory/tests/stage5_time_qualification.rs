use jiff::Timestamp;
use local_ai_core::{
    BranchId, ConversationId, DispositionId, InboxEntryId, MessageId, OwnerId, ProfileId, ProjectId,
};
use local_ai_memory::{
    ContextScope, ConversationCreate, Disposition, DispositionKind, MemoryStore, MessageRecord,
    MessageRole, MonotonicTimer, NewMessage, RelativeDate, resolve_relative_date,
};
use serde_json::json;
use std::time::Duration;
use tempfile::TempDir;

fn millis(value: &str) -> i64 {
    value
        .parse::<Timestamp>()
        .expect("timestamp")
        .as_millisecond()
}

fn append_owner(
    store: &mut MemoryStore,
    scope: &ContextScope,
    branch: BranchId,
    zone: &str,
    session_started_at_ms: i64,
    occurred_at_ms: i64,
    parent: Option<MessageId>,
) -> MessageRecord {
    let message = NewMessage {
        message_id: MessageId::new(),
        conversation_id: scope.conversation_id.expect("conversation"),
        branch_id: branch,
        role: MessageRole::Owner,
        content: "What is the current controller time and elapsed chat gap?".into(),
        occurred_at_ms,
        parent_message_id: parent,
        retry_of_message_id: None,
        edit_of_message_id: None,
    };
    let (record, inbox, _) = store
        .enqueue_owner_message(&message, InboxEntryId::new(), zone, session_started_at_ms)
        .expect("owner time message");
    store
        .commit_disposition(
            &Disposition {
                disposition_id: DispositionId::new(),
                inbox_entry_id: inbox.inbox_entry_id,
                kind: DispositionKind::AnswerOnly,
                goal_id: None,
                plan_id: None,
                plan_revision: None,
                occurred_at_ms: occurred_at_ms + 1,
                rationale: "time question without task mutation".into(),
            },
            scope,
        )
        .expect("time disposition");
    record
}

fn create_conversation(
    store: &mut MemoryStore,
    owner: OwnerId,
    profile: ProfileId,
    project: ProjectId,
    created_at_ms: i64,
) -> (ContextScope, BranchId) {
    let scope = ContextScope {
        owner_id: owner,
        profile_id: Some(profile),
        project_id: Some(project),
        conversation_id: Some(ConversationId::new()),
    };
    let branch = BranchId::new();
    store
        .create_conversation(&ConversationCreate {
            conversation_id: scope.conversation_id.expect("conversation"),
            initial_branch_id: branch,
            scope: scope.clone(),
            temporary: false,
            contribution_enabled: true,
            created_at_ms,
        })
        .expect("time conversation");
    (scope, branch)
}

#[test]
fn retained_time_survives_week_gap_dst_wall_rollback_and_restart() {
    let root = TempDir::new().expect("temporary time root");
    let database = root.path().join("memory.sqlite3");
    let owner = OwnerId::new();
    let profile = ProfileId::new();
    let project = ProjectId::new();
    let mut store = MemoryStore::open(&database, 1).expect("store");
    let session_start = millis("2024-03-01T00:00:00Z");
    let (scope, branch) = create_conversation(&mut store, owner, profile, project, session_start);
    let before = append_owner(
        &mut store,
        &scope,
        branch,
        "America/New_York",
        session_start,
        millis("2024-03-06T18:00:00Z"),
        None,
    );
    let before_context = store.time_context(before.message_id).expect("pre-DST time");
    assert_eq!(before_context.owner_utc_offset_seconds, -18_000);
    drop(store);

    let mut reopened = MemoryStore::open(&database, 2).expect("restart across week gap");
    assert_eq!(
        reopened
            .time_context(before.message_id)
            .expect("retained time"),
        before_context
    );
    let after = append_owner(
        &mut reopened,
        &scope,
        branch,
        "America/New_York",
        session_start,
        millis("2024-03-13T18:00:00Z"),
        Some(before.message_id),
    );
    let after_context = reopened
        .time_context(after.message_id)
        .expect("post-DST time");
    assert_eq!(after_context.owner_utc_offset_seconds, -14_400);
    assert_eq!(after_context.previous_owner_gap.as_deref(), Some("1 week"));
    assert!(
        after_context
            .owner_local_civil
            .starts_with("2024-03-13T14:00:00")
    );

    let last_week = resolve_relative_date(
        RelativeDate::LastWeek,
        after.occurred_at_ms,
        "America/New_York",
    )
    .expect("source-bound last week");
    assert_eq!(last_week.local_start_date, "2024-03-04");
    assert_eq!(last_week.local_end_date_exclusive, "2024-03-11");
    assert_eq!(
        last_week.end_utc_ms - last_week.start_utc_ms,
        167 * 60 * 60 * 1000
    );

    let rollback = append_owner(
        &mut reopened,
        &scope,
        branch,
        "America/New_York",
        session_start,
        millis("2024-03-13T16:59:00Z"),
        Some(after.message_id),
    );
    let rollback_context = reopened
        .time_context(rollback.message_id)
        .expect("wall rollback context");
    assert_eq!(
        rollback_context.previous_owner_gap.as_deref(),
        Some("wall clock moved backward by 1 hour")
    );
    drop(reopened);
    let final_store = MemoryStore::open(&database, 3).expect("final time restart");
    assert_eq!(
        final_store
            .time_context(rollback.message_id)
            .expect("rollback survives restart"),
        rollback_context
    );

    let timer = MonotonicTimer::start();
    assert!(timer.has_elapsed(Duration::ZERO));
    assert!(!timer.has_elapsed(Duration::from_hours(1)));
    println!(
        "{}",
        json!({
            "suite": "stage5_time_awareness",
            "week_gap": after_context.previous_owner_gap,
            "pre_dst_offset_seconds": before_context.owner_utc_offset_seconds,
            "post_dst_offset_seconds": after_context.owner_utc_offset_seconds,
            "last_week_utc_hours": (last_week.end_utc_ms - last_week.start_utc_ms) / 3_600_000,
            "wall_rollback": rollback_context.previous_owner_gap,
            "restart_preserved": true,
        })
    );
}

#[test]
fn arizona_offset_remains_constant_across_summer() {
    let winter = local_ai_memory::build_time_context(&local_ai_memory::TimeContextInput {
        observed_utc_ms: millis("2026-01-15T19:00:00Z"),
        owner_iana_zone: "America/Phoenix".into(),
        session_started_at_ms: millis("2026-01-01T00:00:00Z"),
        previous_owner_interaction_at_ms: None,
    })
    .expect("Arizona winter");
    let summer = local_ai_memory::build_time_context(&local_ai_memory::TimeContextInput {
        observed_utc_ms: millis("2026-08-23T19:00:00Z"),
        owner_iana_zone: "America/Phoenix".into(),
        session_started_at_ms: millis("2026-01-01T00:00:00Z"),
        previous_owner_interaction_at_ms: Some(winter.observed_utc_ms),
    })
    .expect("Arizona summer");
    assert_eq!(winter.owner_utc_offset_seconds, -25_200);
    assert_eq!(summer.owner_utc_offset_seconds, -25_200);
    assert!(winter.owner_local_civil.ends_with("-07:00"));
    assert!(summer.owner_local_civil.ends_with("-07:00"));
}
