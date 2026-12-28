use super::*;
use local_ai_memory::ModelActionLeaseHandoff;

#[test]
fn completed_call_crosses_lease_only_with_exact_response_checkpoint_and_capsule_proof() {
    let (fixture, mut store) = Fixture::new();
    let worker = WorkerId::new();
    let first = WorkerLeaseId::new();
    Fixture::register(&mut store, worker, "completed-handoff", BASE_MS + 10);
    store
        .claim_worker_lease(
            &fixture.claim(worker, first, 0, BASE_MS + 100),
            &fixture.evidence,
        )
        .unwrap();
    fixture.start_plan_node(&mut store, BASE_MS + 200);
    let head = store
        .worker_lease_head(fixture.task_id, WorkerLane::Background)
        .unwrap();
    let mut checkpoint = fixture.checkpoint(
        worker,
        first,
        head.transition_count,
        BASE_MS + 250,
        "unused",
    );
    checkpoint.checkpoint.open_external_handles.clear();
    checkpoint.checkpoint.current_action_attempt_id = None;
    store
        .commit_worker_checkpoint(&checkpoint, &fixture.evidence)
        .unwrap();
    let call = ToolCallProposal {
        call_id: MessageId::new(),
        name: "process.job.start".into(),
        arguments: serde_json::json!({"argv":["true"],"environment":{"a":1,"z":2}}),
    };
    let (origin, settlement) = prepare_terminal_call(&fixture, &mut store, &call);
    store
        .settle_model_turn_terminal_result(&settlement, &fixture.evidence)
        .unwrap();
    let request = store.model_turn_request(origin.model_turn_id).unwrap();
    let bound = store
        .bound_model_turn_by_id(origin.model_turn_id, &fixture.evidence)
        .unwrap()
        .unwrap();
    let dispatch = store
        .bound_model_dispatch(origin.model_turn_id, &fixture.evidence)
        .unwrap()
        .unwrap();
    let terminal = store
        .model_turn_terminal_result(dispatch.execution_id, &fixture.evidence)
        .unwrap()
        .unwrap();
    let head = store
        .worker_lease_head(fixture.task_id, WorkerLane::Background)
        .unwrap();
    store
        .release_worker_lease(
            &WorkerLeaseRelease {
                event_id: EventId::new(),
                lease_id: first,
                worker_id: worker,
                task_id: fixture.task_id,
                lane: WorkerLane::Background,
                generation: head.generation,
                expected_transition_count: head.transition_count,
                occurred_at_ms: BASE_MS + 400,
                reconciliation: vec![],
                rationale: "restart after model completion before action preparation".into(),
            },
            &fixture.evidence,
        )
        .unwrap();
    let second = WorkerLeaseId::new();
    store
        .claim_worker_lease(
            &fixture.claim(worker, second, 1, BASE_MS + 450),
            &fixture.evidence,
        )
        .unwrap();
    let head = store
        .worker_lease_head(fixture.task_id, WorkerLane::Background)
        .unwrap();
    let attempt = ActionAttemptId::new();
    let mut checkpoint = fixture.checkpoint(
        worker,
        second,
        head.transition_count,
        BASE_MS + 500,
        "unit:handoff",
    );
    checkpoint.checkpoint.generation = head.generation;
    checkpoint.checkpoint.current_action_attempt_id = Some(attempt);
    let target = store
        .commit_worker_checkpoint(&checkpoint, &fixture.evidence)
        .unwrap()
        .checkpoint;
    let mut preparation = fixture.attempt_preparation(
        &store,
        attempt,
        ActionId::from_uuid(call.call_id.as_uuid()),
        BASE_MS + 550,
    );
    preparation.attempt.model_origin = Some(origin);
    preparation.attempt.catalog_revision = 42;
    preparation.attempt.arguments_sha256 =
        Sha256Digest::hash(&serde_json::to_vec(&call.arguments).unwrap());
    assert!(matches!(
        store.prepare_action_attempt_with_evidence(&preparation, &fixture.evidence),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    let proof = ModelActionLeaseHandoff {
        version: 1,
        model_turn_id: origin.model_turn_id,
        call_id: origin.call_id,
        from_lease_id: first,
        from_generation: request.lease_generation,
        to_lease_id: second,
        to_generation: head.generation,
        target_checkpoint_id: target.checkpoint_id,
        source_checkpoint_sha256: request.checkpoint_sha256.unwrap(),
        model_request_sha256: bound.binding.model_request_sha256,
        model_response_sha256: terminal.response_evidence_sha256.unwrap(),
    };
    for field in 0..8 {
        let mut wrong = proof;
        match field {
            0 => wrong.from_lease_id = WorkerLeaseId::new(),
            1 => wrong.to_generation += 1,
            2 => wrong.target_checkpoint_id = CheckpointId::new(),
            3 => wrong.source_checkpoint_sha256 = Sha256Digest::hash(b"wrong capsule checkpoint"),
            4 => wrong.model_request_sha256 = Sha256Digest::hash(b"different request"),
            5 => wrong.model_response_sha256 = Sha256Digest::hash(b"different response"),
            6 => wrong.call_id = MessageId::new(),
            _ => wrong.model_turn_id = ModelTurnId::new(),
        }
        let mut rejected = preparation.clone();
        rejected
            .attempt
            .model_origin
            .as_mut()
            .unwrap()
            .lease_handoff_evidence_sha256 = Some(put_json(&fixture.evidence, &wrong));
        assert!(
            matches!(
                store.prepare_action_attempt_with_evidence(&rejected, &fixture.evidence),
                Err(MemoryStoreError::IntegrityMismatch)
            ),
            "tampered handoff field {field}"
        );
    }
    preparation
        .attempt
        .model_origin
        .as_mut()
        .unwrap()
        .lease_handoff_evidence_sha256 = Some(put_json(&fixture.evidence, &proof));
    let accepted = store
        .prepare_action_attempt_with_evidence(&preparation, &fixture.evidence)
        .unwrap();
    assert_eq!(accepted.head.state, ActionAttemptState::Prepared);
    assert_eq!(
        store.model_turn_request(origin.model_turn_id).unwrap(),
        request,
        "original request/lease is immutable"
    );
    drop(store);
    let mut reopened = MemoryStore::open(&fixture.database, BASE_MS + 600).unwrap();
    assert_eq!(
        reopened
            .prepare_action_attempt_with_evidence(&preparation, &fixture.evidence)
            .unwrap(),
        accepted,
        "replay cannot create a second action"
    );
}
