use super::*;
use local_ai_core::CurationLeaseId;
use local_ai_memory::{CurationPolicy, ExternalContextKind};

struct HistoryFixture {
    fixture: Fixture,
    store: MemoryStore,
    preparation: ActionAttemptPreparation,
    observation: ActionObservation,
}

impl HistoryFixture {
    fn new(tool: &str, output: serde_json::Value, version: Option<u8>) -> Self {
        let (fixture, mut store) = Fixture::new();
        let worker_id = WorkerId::new();
        let lease_id = WorkerLeaseId::new();
        Fixture::register(&mut store, worker_id, "tool-history-worker", BASE_MS + 10);
        store
            .claim_worker_lease(
                &fixture.claim(worker_id, lease_id, 0, BASE_MS + 100),
                &fixture.evidence,
            )
            .unwrap();
        fixture.start_plan_node(&mut store, BASE_MS + 200);
        let call = ToolCallProposal {
            call_id: MessageId::new(),
            name: tool.into(),
            arguments: serde_json::json!({}),
        };
        let (mut origin, settlement) = prepare_terminal_call(&fixture, &mut store, &call);
        origin.conversation_history_version = version;
        store
            .settle_model_turn_terminal_result(&settlement, &fixture.evidence)
            .unwrap();
        let attempt_id = ActionAttemptId::new();
        fixture.commit_attempt_checkpoint(
            &mut store,
            worker_id,
            lease_id,
            attempt_id,
            BASE_MS + 400,
            "unit:tool-history",
        );
        let mut preparation = fixture.attempt_preparation(
            &store,
            attempt_id,
            ActionId::from_uuid(call.call_id.as_uuid()),
            BASE_MS + 450,
        );
        preparation.attempt.model_origin = Some(origin);
        preparation.attempt.tool_name = tool.into();
        preparation.attempt.catalog_revision = 42;
        preparation.attempt.arguments_sha256 =
            Sha256Digest::hash(&serde_json::to_vec(&call.arguments).unwrap());
        store
            .prepare_action_attempt_with_evidence(&preparation, &fixture.evidence)
            .unwrap();
        store
            .transition_action_attempt(
                &ActionAttemptTransition {
                    event_id: EventId::new(),
                    attempt_id,
                    expected_state: ActionAttemptState::Prepared,
                    expected_event_count: 1,
                    state: ActionAttemptState::Launched,
                    occurred_at_ms: BASE_MS + 451,
                    result_sha256: None,
                    evidence_sha256: fixture.checkpoint_evidence.sha256,
                    rationale: "synthetic tool launch for durable history qualification".into(),
                },
                &fixture.evidence,
            )
            .unwrap();
        let observation = ActionObservation {
            action_id: preparation.attempt.controller_action_id,
            status: ActionStatus::Passed,
            summary: "synthetic tool result".into(),
            output,
            evidence_sha256: Some(fixture.checkpoint_evidence.sha256),
        };
        Self {
            fixture,
            store,
            preparation,
            observation,
        }
    }

    fn transition(&self, state: ActionAttemptState) -> ActionAttemptTransition {
        ActionAttemptTransition {
            event_id: EventId::new(),
            attempt_id: self.preparation.attempt.attempt_id,
            expected_state: ActionAttemptState::Launched,
            expected_event_count: 2,
            state,
            occurred_at_ms: BASE_MS + 452,
            result_sha256: Some(put_json(&self.fixture.evidence, &self.observation)),
            evidence_sha256: self.fixture.checkpoint_evidence.sha256,
            rationale: "retain the exact synthetic tool observation".into(),
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn tool_history_and_browser_exposure_are_atomic_and_cancel_curation_after_restart() {
    let mut case = HistoryFixture::new(
        "browser.navigate",
        serde_json::json!({"snapshot": {"text": "untrusted external text"}}),
        Some(1),
    );
    let conversation_id = case.fixture.start.goal.conversation_id;
    let owner_id = case.fixture.start.goal.owner_id;
    case.store
        .enqueue_owner_message(
            &NewMessage {
                message_id: MessageId::new(),
                conversation_id,
                branch_id: case.fixture.branch_id,
                role: MessageRole::Owner,
                content: "Please prefer concise replies.".into(),
                occurred_at_ms: BASE_MS + 410,
                parent_message_id: Some(case.fixture.start.goal.source_message_id),
                retry_of_message_id: None,
                edit_of_message_id: None,
            },
            InboxEntryId::new(),
            "America/Phoenix",
            BASE_MS + 410,
        )
        .unwrap();
    let policy = CurationPolicy {
        idle_interval_ms: 1,
        ..CurationPolicy::default()
    };
    let lease = case
        .store
        .claim_curation(
            CurationLeaseId::new(),
            EventId::new(),
            BASE_MS + 451,
            policy,
        )
        .unwrap()
        .unwrap();
    let observed = case.transition(ActionAttemptState::Observed);
    let message_id = MessageId::from_uuid(observed.event_id.as_uuid());
    drop(case.store);
    let collision_path = case
        .fixture
        .database
        .with_file_name("tool-message-collision.sqlite3");
    std::fs::copy(&case.fixture.database, &collision_path).unwrap();
    let mut collision = MemoryStore::open(&collision_path, BASE_MS + 500).unwrap();
    let occupied = collision
        .append_message(&NewMessage {
            message_id,
            conversation_id,
            branch_id: case.fixture.branch_id,
            role: MessageRole::Controller,
            content: "Preserve this existing record on collision.".into(),
            occurred_at_ms: BASE_MS + 452,
            parent_message_id: Some(case.fixture.start.goal.source_message_id),
            retry_of_message_id: None,
            edit_of_message_id: None,
        })
        .unwrap();
    assert!(
        collision
            .transition_action_attempt(&observed, &case.fixture.evidence)
            .is_err()
    );
    assert_eq!(
        collision
            .action_attempt_head(observed.attempt_id)
            .unwrap()
            .state,
        ActionAttemptState::Launched
    );
    assert_eq!(collision.message(message_id).unwrap(), occupied);
    assert!(
        collision
            .external_context_exposures(owner_id, conversation_id)
            .unwrap()
            .is_empty()
    );
    let raw = Connection::open(&collision_path).unwrap();
    let retained_lease: Option<String> = raw
        .query_row(
            "SELECT lease_id FROM curation_states WHERE conversation_id = ?1",
            [conversation_id.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        retained_lease,
        Some(lease.lease_id.to_string()),
        "failed publication must not cancel curation or commit exposure separately"
    );
    drop(raw);
    drop(collision);

    case.store = MemoryStore::open(&case.fixture.database, BASE_MS + 500).unwrap();
    let receipt = case
        .store
        .transition_action_attempt(&observed, &case.fixture.evidence)
        .unwrap();
    let message = case.store.message(message_id).unwrap();
    assert_eq!(message.role, MessageRole::Tool);
    assert_eq!(message.branch_id, case.fixture.branch_id);
    assert_eq!(
        message.parent_message_id,
        Some(MessageId::from_uuid(
            case.preparation
                .attempt
                .model_origin
                .unwrap()
                .model_turn_id
                .as_uuid()
        ))
    );
    let content: serde_json::Value = serde_json::from_str(&message.content).unwrap();
    assert_eq!(
        content["result_sha256"],
        observed.result_sha256.unwrap().to_string()
    );
    assert_eq!(
        content["observation"]["output_json"],
        serde_json::to_string(&case.observation.output).unwrap()
    );
    let exposures = case
        .store
        .external_context_exposures(owner_id, conversation_id)
        .unwrap();
    assert_eq!(exposures.len(), 1);
    assert_eq!(exposures[0].context_kind, ExternalContextKind::Browser);
    assert_eq!(exposures[0].source_sha256, observed.result_sha256.unwrap());
    let raw = Connection::open(&case.fixture.database).unwrap();
    let active_lease: Option<String> = raw
        .query_row(
            "SELECT lease_id FROM curation_states WHERE conversation_id = ?1",
            [conversation_id.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(active_lease, None);
    drop(raw);
    drop(case.store);
    case.store = MemoryStore::open(&case.fixture.database, BASE_MS + 600).unwrap();
    assert_eq!(
        case.store
            .transition_action_attempt(&observed, &case.fixture.evidence)
            .unwrap(),
        receipt
    );
    assert_eq!(case.store.message(message_id).unwrap(), message);
    assert_eq!(
        case.store
            .external_context_exposures(owner_id, conversation_id)
            .unwrap(),
        exposures
    );
    assert!(
        case.store
            .claim_curation(
                CurationLeaseId::new(),
                EventId::new(),
                BASE_MS + 600,
                policy
            )
            .unwrap()
            .is_none()
    );
    assert_eq!(
        case.store
            .logical_integrity_report(&case.fixture.evidence)
            .unwrap()
            .external_context_exposures,
        1
    );
}

#[test]
fn oversized_tool_history_keeps_complete_evidence_and_records_later_uncertainty() {
    let mut case = HistoryFixture::new(
        "research_web",
        serde_json::json!({"text": "🙂\0".repeat(80_000)}),
        Some(1),
    );
    case.observation.summary = "🙂\0".repeat(4_000);
    let observed = case.transition(ActionAttemptState::Observed);
    case.store
        .transition_action_attempt(&observed, &case.fixture.evidence)
        .unwrap();
    let message = case
        .store
        .message(MessageId::from_uuid(observed.event_id.as_uuid()))
        .unwrap();
    assert!(message.content.len() < 1024 * 1024);
    let content: serde_json::Value = serde_json::from_str(&message.content).unwrap();
    let preview = &content["observation"];
    assert_eq!(preview["output_truncated"], true);
    assert_eq!(preview["summary_truncated"], true);
    assert!(
        serde_json::to_string(&case.observation.output)
            .unwrap()
            .starts_with(preview["output_json"].as_str().unwrap())
    );
    let digest = observed.result_sha256.unwrap();
    let retained: ActionObservation = serde_json::from_slice(
        &case
            .fixture
            .evidence
            .read_verified(
                digest,
                case.fixture.evidence.verify(digest).unwrap().bytes,
                16 * 1024 * 1024,
            )
            .unwrap(),
    )
    .unwrap();
    assert_eq!(retained, case.observation);
    let uncertain = ActionAttemptTransition {
        event_id: EventId::new(),
        expected_state: ActionAttemptState::Observed,
        expected_event_count: 3,
        state: ActionAttemptState::Quarantined,
        occurred_at_ms: BASE_MS + 453,
        result_sha256: None,
        rationale: "controller lost proof of process identity; completion remains unproven".into(),
        ..observed
    };
    let first = case
        .store
        .transition_action_attempt(&uncertain, &case.fixture.evidence)
        .unwrap();
    assert_eq!(
        case.store
            .transition_action_attempt(&uncertain, &case.fixture.evidence)
            .unwrap(),
        first
    );
    let failure = case
        .store
        .message(MessageId::from_uuid(uncertain.event_id.as_uuid()))
        .unwrap();
    assert_eq!(failure.role, MessageRole::Controller);
    let content: serde_json::Value = serde_json::from_str(&failure.content).unwrap();
    assert_eq!(content["state"], "quarantined");
    assert_eq!(content["observation"], serde_json::Value::Null);
    assert_eq!(content["result_sha256"], serde_json::Value::Null);
    assert_eq!(
        case.store
            .external_context_exposures(
                case.fixture.start.goal.owner_id,
                case.fixture.start.goal.conversation_id
            )
            .unwrap()[0]
            .context_kind,
        ExternalContextKind::Web
    );
    case.store
        .logical_integrity_report(&case.fixture.evidence)
        .unwrap();
}

#[test]
fn denied_model_action_retains_failure_and_a_mismatched_result_cannot_commit() {
    let mut case = HistoryFixture::new(
        "process.job.start",
        serde_json::json!({"reason": "expired capability"}),
        Some(1),
    );
    let action_id = case.observation.action_id;
    case.observation.action_id = ActionId::new();
    let wrong = case.transition(ActionAttemptState::Observed);
    assert!(matches!(
        case.store
            .transition_action_attempt(&wrong, &case.fixture.evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    assert_eq!(
        case.store
            .action_attempt_head(wrong.attempt_id)
            .unwrap()
            .state,
        ActionAttemptState::Launched
    );
    assert!(matches!(
        case.store
            .message(MessageId::from_uuid(wrong.event_id.as_uuid())),
        Err(MemoryStoreError::NotFound)
    ));
    case.observation.action_id = action_id;
    case.observation.status = ActionStatus::Denied;
    let denied = case.transition(ActionAttemptState::Failed);
    case.store
        .transition_action_attempt(&denied, &case.fixture.evidence)
        .unwrap();
    let message = case
        .store
        .message(MessageId::from_uuid(denied.event_id.as_uuid()))
        .unwrap();
    assert_eq!(message.role, MessageRole::Tool);
    let content: serde_json::Value = serde_json::from_str(&message.content).unwrap();
    assert_eq!(content["observation"]["status"], "denied");
    assert_eq!(
        case.store
            .recent_background_model_actions(
                case.fixture.task_id,
                case.fixture.start.plan.nodes[0].node_id,
                case.fixture.start.goal.source_message_id,
                BASE_MS + 500,
                &case.fixture.evidence
            )
            .unwrap()
            .len(),
        1
    );
    case.store
        .logical_integrity_report(&case.fixture.evidence)
        .unwrap();
}

#[test]
fn earlier_model_origins_keep_their_serialization_and_replay_contract() {
    let mut case = HistoryFixture::new(
        "process.job.start",
        serde_json::json!({"exit_code": 0}),
        None,
    );
    let origin = case.preparation.attempt.model_origin.unwrap();
    let json = serde_json::to_value(origin).unwrap();
    assert!(json.get("conversation_history_version").is_none());
    assert_eq!(
        serde_json::from_value::<ActionAttemptModelOrigin>(json).unwrap(),
        origin
    );
    let observed = case.transition(ActionAttemptState::Observed);
    let receipt = case
        .store
        .transition_action_attempt(&observed, &case.fixture.evidence)
        .unwrap();
    drop(case.store);
    case.store = MemoryStore::open(&case.fixture.database, BASE_MS + 500).unwrap();
    assert_eq!(
        case.store
            .transition_action_attempt(&observed, &case.fixture.evidence)
            .unwrap(),
        receipt
    );
    assert!(matches!(
        case.store
            .message(MessageId::from_uuid(observed.event_id.as_uuid())),
        Err(MemoryStoreError::NotFound)
    ));
    assert_eq!(
        case.store
            .recent_background_model_actions(
                case.fixture.task_id,
                case.fixture.start.plan.nodes[0].node_id,
                case.fixture.start.goal.source_message_id,
                BASE_MS + 500,
                &case.fixture.evidence
            )
            .unwrap()
            .len(),
        1
    );
    case.store
        .logical_integrity_report(&case.fixture.evidence)
        .unwrap();
}
