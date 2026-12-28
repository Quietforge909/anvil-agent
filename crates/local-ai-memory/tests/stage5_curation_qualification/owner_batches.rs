use super::*;
use local_ai_memory::CurationSourceSelection;

fn background_message(store: &mut MemoryStore, fixture: &Fixture, at: i64) -> MessageRecord {
    store
        .append_message(&NewMessage {
            message_id: MessageId::new(),
            conversation_id: fixture.conversation,
            branch_id: fixture.branch,
            role: if at % 2 == 0 {
                MessageRole::Assistant
            } else {
                MessageRole::Tool
            },
            content: "Background work observation, not an owner preference.".into(),
            occurred_at_ms: at,
            parent_message_id: None,
            retry_of_message_id: None,
            edit_of_message_id: None,
        })
        .unwrap()
}

#[test]
fn automatic_owner_curation_progresses_through_long_gaps_across_all_branches() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).unwrap();
    fixture.create(&mut store, false, true);
    let (first, _) = owner_message(&mut store, &fixture, "I prefer concise answers.", 110);
    let sibling_branch = BranchId::new();
    store
        .fork_branch(
            fixture.conversation,
            sibling_branch,
            fixture.branch,
            first.message_id,
            111,
        )
        .unwrap();
    for at in 120..620 {
        background_message(&mut store, &fixture, at);
    }
    let (second, _) = owner_message_in(
        &mut store,
        fixture.conversation,
        sibling_branch,
        "Use short explanations.",
        620,
    );
    let (third, _) = owner_message(&mut store, &fixture, "Preserve source references.", 630);
    let (fourth, _) = owner_message_in(
        &mut store,
        fixture.conversation,
        sibling_branch,
        "Keep my pending ideas recoverable.",
        640,
    );
    let (fifth, _) = owner_message(&mut store, &fixture, "Keep project logs brief.", 650);
    let lease = store
        .claim_conversation_owner_curation(
            &fixture.scope(),
            CurationLeaseId::new(),
            EventId::new(),
            1_000,
            policy(),
        )
        .unwrap()
        .expect("eligible owner messages must not be starved by the bounded all-role prefix");
    assert_eq!(lease.messages, vec![first, second, third, fourth]);
    assert_eq!(
        lease.source_selection,
        CurationSourceSelection::OwnerMessages
    );
    assert_eq!(
        lease.messages.len(),
        usize::try_from(policy().maximum_messages_per_batch).unwrap()
    );
    assert_eq!(lease.through_seq, lease.messages.last().unwrap().seq);
    let (sixth, _) = owner_message_in(
        &mut store,
        fixture.conversation,
        sibling_branch,
        "Keep tested improvements enabled.",
        1_010,
    );
    store
        .settle_curation(
            lease.lease_id,
            EventId::new(),
            &[],
            &ClaimApplicability::default(),
            1_020,
            policy(),
        )
        .unwrap();
    drop(store);
    let mut store = MemoryStore::open(&fixture.path, 1_021).unwrap();
    let next = store
        .claim_conversation_owner_curation(
            &fixture.scope(),
            CurationLeaseId::new(),
            EventId::new(),
            1_030,
            policy(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(next.after_seq, lease.through_seq);
    assert_eq!(next.messages, vec![fifth, sixth]);
    let raw = Connection::open(&fixture.path).unwrap();
    let count: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM messages WHERE conversation_id = ?1",
            [fixture.conversation.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        count, 506,
        "curation must not delete or rewrite background history"
    );
    let evidence = EvidenceStore::open(fixture.root.path().join("evidence")).unwrap();
    store.logical_integrity_report(&evidence).unwrap();
}

#[test]
fn automatic_owner_curation_uses_owner_idle_time_while_background_work_continues() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).unwrap();
    fixture.create(&mut store, false, true);
    let (first, _) = owner_message(&mut store, &fixture, "I prefer concise answers.", 110);
    let (second, _) = owner_message(&mut store, &fixture, "Use short explanations.", 120);
    background_message(&mut store, &fixture, 209);
    let lease = store
        .claim_conversation_owner_curation(
            &fixture.scope(),
            CurationLeaseId::new(),
            EventId::new(),
            210,
            policy(),
        )
        .unwrap()
        .expect("background activity must not reset the owner's idle interval");
    assert_eq!(lease.messages, vec![first, second]);
    store
        .release_curation(lease.lease_id, EventId::new(), 211)
        .unwrap();
    owner_message(
        &mut store,
        &fixture,
        "A fresh owner correction should defer new curation.",
        212,
    );
    assert!(
        store
            .claim_conversation_owner_curation(
                &fixture.scope(),
                CurationLeaseId::new(),
                EventId::new(),
                215,
                policy()
            )
            .unwrap()
            .is_none()
    );
}

#[test]
fn legacy_claims_keep_their_original_bytes_and_sources_when_recovered_by_the_owner_curator() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).unwrap();
    fixture.create(&mut store, false, true);
    let (first, _) = owner_message(&mut store, &fixture, "First owner preference.", 110);
    let background = background_message(&mut store, &fixture, 115);
    let (second, _) = owner_message(&mut store, &fixture, "Second owner preference.", 120);
    let event_id = EventId::new();
    let lease = store
        .claim_conversation_curation(
            &fixture.scope(),
            CurationLeaseId::new(),
            event_id,
            200,
            policy(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(lease.messages, vec![first, background, second]);
    assert_eq!(lease.source_selection, CurationSourceSelection::AllMessages);
    let original = serde_json::to_vec(&lease).unwrap();
    assert!(
        !String::from_utf8(original.clone())
            .unwrap()
            .contains("source_selection")
    );
    let raw = Connection::open(&fixture.path).unwrap();
    let event_before: String = raw
        .query_row(
            "SELECT payload_json FROM curation_events WHERE event_id = ?1",
            [event_id.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    assert!(!event_before.contains("source_selection"));
    drop(store);
    let mut store = MemoryStore::open(&fixture.path, 201).unwrap();
    let recovered = store
        .claim_conversation_owner_curation(
            &fixture.scope(),
            lease.lease_id,
            event_id,
            201,
            policy(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(serde_json::to_vec(&recovered).unwrap(), original);
    assert_eq!(
        store
            .active_conversation_curation(&fixture.scope())
            .unwrap()
            .unwrap()
            .lease,
        lease
    );
    store
        .settle_curation(
            lease.lease_id,
            EventId::new(),
            &[],
            &ClaimApplicability::default(),
            202,
            policy(),
        )
        .unwrap();
    assert_eq!(
        store
            .inspect_conversation_curation(&fixture.scope(), lease.lease_id)
            .unwrap()
            .lease,
        lease
    );
    let event_after: String = raw
        .query_row(
            "SELECT payload_json FROM curation_events WHERE event_id = ?1",
            [event_id.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(event_after, event_before);
    let evidence = EvidenceStore::open(fixture.root.path().join("evidence")).unwrap();
    store.logical_integrity_report(&evidence).unwrap();
}

#[test]
fn changing_an_owner_claims_source_selection_cannot_silently_change_its_batch() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).unwrap();
    fixture.create(&mut store, false, true);
    owner_message(&mut store, &fixture, "First owner preference.", 110);
    background_message(&mut store, &fixture, 115);
    owner_message(&mut store, &fixture, "Second owner preference.", 120);
    let event_id = EventId::new();
    let lease = store
        .claim_conversation_owner_curation(
            &fixture.scope(),
            CurationLeaseId::new(),
            event_id,
            200,
            policy(),
        )
        .unwrap()
        .unwrap();
    drop(store);
    let raw = Connection::open(&fixture.path).unwrap();
    raw.execute_batch("DROP TRIGGER curation_events_no_update")
        .unwrap();
    raw.execute("UPDATE curation_events SET payload_json = json_set(payload_json, '$.source_selection', 'all_messages') WHERE event_id = ?1", [event_id.to_string()]).unwrap();
    let mut store = MemoryStore::open(&fixture.path, 201).unwrap();
    assert!(
        store
            .active_conversation_curation(&fixture.scope())
            .is_err()
    );
    assert!(
        store
            .claim_conversation_owner_curation(
                &fixture.scope(),
                lease.lease_id,
                event_id,
                201,
                policy()
            )
            .is_err()
    );
    let evidence = EvidenceStore::open(fixture.root.path().join("evidence")).unwrap();
    assert!(store.logical_integrity_report(&evidence).is_err());
}
