use super::*;

#[test]
fn scoped_claim_precedes_candidate_limit_and_rejects_foreign_replay_after_restart() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).unwrap();
    fixture.create(&mut store, false, true);
    let mut other_scope = None;
    for _ in 0..129 {
        let conversation = ConversationId::new();
        let branch = BranchId::new();
        create_additional_conversation(&mut store, &fixture, conversation, branch, 100);
        owner_message_in(
            &mut store,
            conversation,
            branch,
            "older unrelated preference",
            110,
        );
        owner_message_in(
            &mut store,
            conversation,
            branch,
            "older unrelated question",
            120,
        );
        other_scope.get_or_insert_with(|| conversation_scope(&fixture, conversation));
    }
    let (first, _) = owner_message(&mut store, &fixture, "current conversation preference", 500);
    let (second, _) = owner_message(&mut store, &fixture, "current conversation question", 510);
    let scope = fixture.scope();
    let lease_id = CurationLeaseId::new();
    let event_id = EventId::new();
    let mut wrong = scope.clone();
    wrong.owner_id = OwnerId::new();
    assert!(
        store
            .claim_conversation_curation(&wrong, lease_id, event_id, 1_000, policy())
            .is_err()
    );
    wrong = scope.clone();
    wrong.conversation_id = None;
    assert!(
        store
            .claim_conversation_curation(&wrong, lease_id, event_id, 1_000, policy())
            .is_err()
    );
    let lease = store
        .claim_conversation_curation(&scope, lease_id, event_id, 1_000, policy())
        .unwrap()
        .expect("older eligible conversations must not starve the requested scope");
    assert_eq!(lease.messages, vec![first, second]);
    assert_eq!(lease.scope, scope);
    assert!(
        store
            .claim_conversation_curation(&other_scope.unwrap(), lease_id, event_id, 1_001, policy())
            .is_err()
    );
    drop(store);
    let mut reopened = MemoryStore::open(&fixture.path, 1_002).unwrap();
    assert_eq!(
        reopened
            .claim_conversation_curation(&scope, lease_id, event_id, 1_002, policy())
            .unwrap(),
        Some(lease)
    );
    let raw = Connection::open(&fixture.path).unwrap();
    let active: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM curation_states WHERE lease_id IS NOT NULL",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(active, 1);
    let evidence = EvidenceStore::open(fixture.root.path().join("evidence")).unwrap();
    reopened.logical_integrity_report(&evidence).unwrap();
}

#[test]
#[allow(clippy::too_many_lines)] // Keep lease expiry, branch coverage and restart in one lifecycle.
fn scoped_claim_preserves_other_leases_and_all_branches_of_its_watermark() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).unwrap();
    fixture.create(&mut store, false, true);
    let (first, _) = owner_message(&mut store, &fixture, "first preference", 110);
    owner_message(&mut store, &fixture, "second preference", 120);
    let branch = BranchId::new();
    store
        .fork_branch(
            fixture.conversation,
            branch,
            fixture.branch,
            first.message_id,
            130,
        )
        .unwrap();
    let (sibling, _) = owner_message_in(
        &mut store,
        fixture.conversation,
        branch,
        "sibling preference",
        140,
    );
    let foreign_conversation = ConversationId::new();
    let foreign_branch = BranchId::new();
    create_additional_conversation(
        &mut store,
        &fixture,
        foreign_conversation,
        foreign_branch,
        100,
    );
    owner_message_in(
        &mut store,
        foreign_conversation,
        foreign_branch,
        "foreign first",
        110,
    );
    owner_message_in(
        &mut store,
        foreign_conversation,
        foreign_branch,
        "foreign second",
        120,
    );
    let foreign = store
        .claim_conversation_curation(
            &conversation_scope(&fixture, foreign_conversation),
            CurationLeaseId::new(),
            EventId::new(),
            200,
            policy(),
        )
        .unwrap()
        .unwrap();
    let scope = fixture.scope();
    let lease = store
        .claim_conversation_curation(
            &scope,
            CurationLeaseId::new(),
            EventId::new(),
            300,
            policy(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(lease.messages.len(), 3);
    assert_eq!(lease.messages.last().unwrap(), &sibling);
    assert!(
        lease
            .messages
            .iter()
            .any(|message| message.branch_id == fixture.branch)
    );
    assert!(
        lease
            .messages
            .iter()
            .any(|message| message.branch_id == branch)
    );
    let raw = Connection::open(&fixture.path).unwrap();
    let retained: Option<String> = raw
        .query_row(
            "SELECT lease_id FROM curation_states WHERE conversation_id = ?1",
            [foreign_conversation.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        retained,
        Some(foreign.lease_id.to_string()),
        "scoped expiry must not mutate another conversation"
    );
    drop(raw);
    let (later_main, _) = owner_message(&mut store, &fixture, "later main preference", 310);
    let (later_sibling, _) = owner_message_in(
        &mut store,
        fixture.conversation,
        branch,
        "later sibling preference",
        311,
    );
    store
        .settle_curation(
            lease.lease_id,
            EventId::new(),
            &[],
            &ClaimApplicability::default(),
            320,
            policy(),
        )
        .unwrap();
    drop(store);
    let mut reopened = MemoryStore::open(&fixture.path, 330).unwrap();
    let next = reopened
        .claim_conversation_curation(
            &scope,
            CurationLeaseId::new(),
            EventId::new(),
            330,
            policy(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(next.after_seq, lease.through_seq);
    assert_eq!(next.messages, vec![later_main, later_sibling]);
    let evidence = EvidenceStore::open(fixture.root.path().join("evidence")).unwrap();
    reopened.logical_integrity_report(&evidence).unwrap();
}
