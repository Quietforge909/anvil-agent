use super::*;
use local_ai_memory::{CurationLeaseInspection, CurationLeaseTerminal, CurationLeaseTerminalKind};

#[test]
fn disabling_proposals_during_a_claim_prevents_settlement_without_losing_its_sources() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).unwrap();
    fixture.create(&mut store, false, true);
    owner_message(&mut store, &fixture, "First preference.", 110);
    owner_message(&mut store, &fixture, "Second preference.", 120);
    let lease = store
        .claim_conversation_curation(
            &fixture.scope(),
            CurationLeaseId::new(),
            EventId::new(),
            200,
            policy(),
        )
        .unwrap()
        .unwrap();
    let controls = store
        .memory_controls(fixture.owner, Some(fixture.profile))
        .unwrap();
    set_controls(&mut store, &fixture, &controls, true, false, 205);
    let event_id = EventId::new();
    assert!(matches!(
        store.settle_curation(
            lease.lease_id,
            event_id,
            &[],
            &ClaimApplicability::default(),
            210,
            policy()
        ),
        Err(MemoryStoreError::ContributionDisabled)
    ));
    assert_eq!(
        store
            .active_conversation_curation(&fixture.scope())
            .unwrap()
            .unwrap()
            .lease,
        lease
    );
    let controls = store
        .memory_controls(fixture.owner, Some(fixture.profile))
        .unwrap();
    set_controls(&mut store, &fixture, &controls, true, true, 215);
    store
        .settle_curation(
            lease.lease_id,
            event_id,
            &[],
            &ClaimApplicability::default(),
            220,
            policy(),
        )
        .unwrap();
    let controls = store
        .memory_controls(fixture.owner, Some(fixture.profile))
        .unwrap();
    set_controls(&mut store, &fixture, &controls, true, false, 225);
    assert!(
        store
            .settle_curation(
                lease.lease_id,
                event_id,
                &[],
                &ClaimApplicability::default(),
                230,
                policy()
            )
            .unwrap()
            .is_empty()
    );
    let evidence = EvidenceStore::open(fixture.root.path().join("evidence")).unwrap();
    store.logical_integrity_report(&evidence).unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn restart_recovers_exact_unqueued_claim_and_all_terminal_kinds_without_mutation() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).unwrap();
    fixture.create(&mut store, false, true);
    let scope = fixture.scope();
    assert_eq!(store.active_conversation_curation(&scope).unwrap(), None);
    owner_message(&mut store, &fixture, "I prefer concise answers.", 110);
    owner_message(&mut store, &fixture, "Keep explanations short.", 120);
    let claimed_event_id = EventId::new();
    let lease = store
        .claim_conversation_curation(
            &scope,
            CurationLeaseId::new(),
            claimed_event_id,
            200,
            policy(),
        )
        .unwrap()
        .unwrap();
    let expected = CurationLeaseInspection {
        lease: lease.clone(),
        claimed_event_id,
        terminal: None,
    };
    // Simulate the crash window after claiming and before any model work was queued.
    drop(store);
    let mut store = MemoryStore::open(&fixture.path, 201).unwrap();
    assert_eq!(
        store.active_conversation_curation(&scope).unwrap(),
        Some(expected.clone())
    );
    owner_message(
        &mut store,
        &fixture,
        "A later message must remain for the next batch.",
        202,
    );
    assert_eq!(
        store
            .inspect_conversation_curation(&scope, lease.lease_id)
            .unwrap(),
        expected
    );
    let released_event_id = EventId::new();
    store
        .release_curation(lease.lease_id, released_event_id, 203)
        .unwrap();
    let released = store
        .inspect_conversation_curation(&scope, lease.lease_id)
        .unwrap();
    assert_eq!(released.lease, lease);
    assert_eq!(
        released.terminal,
        Some(CurationLeaseTerminal {
            event_id: released_event_id,
            kind: CurationLeaseTerminalKind::Released,
            occurred_at_ms: 203,
        })
    );
    assert_eq!(store.active_conversation_curation(&scope).unwrap(), None);
    let next = store
        .claim_conversation_curation(
            &scope,
            CurationLeaseId::new(),
            EventId::new(),
            220,
            policy(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(&next.messages[..2], lease.messages.as_slice());
    let settled_event_id = EventId::new();
    store
        .settle_curation(
            next.lease_id,
            settled_event_id,
            &[],
            &ClaimApplicability::default(),
            221,
            policy(),
        )
        .unwrap();
    assert_eq!(
        store
            .inspect_conversation_curation(&scope, next.lease_id)
            .unwrap()
            .terminal,
        Some(CurationLeaseTerminal {
            event_id: settled_event_id,
            kind: CurationLeaseTerminalKind::Settled,
            occurred_at_ms: 221,
        })
    );
    owner_message(&mut store, &fixture, "A new eligible preference.", 230);
    owner_message(&mut store, &fixture, "A second new message.", 231);
    let expired = store
        .claim_conversation_curation(
            &scope,
            CurationLeaseId::new(),
            EventId::new(),
            250,
            policy(),
        )
        .unwrap()
        .unwrap();
    drop(store);
    let mut store = MemoryStore::open(&fixture.path, 301).unwrap();
    // Inspection reports the retained claim, including its elapsed deadline;
    // it must not manufacture an expiry event or advance its watermark.
    let elapsed = store.active_conversation_curation(&scope).unwrap().unwrap();
    assert_eq!(elapsed.lease, expired);
    assert!(elapsed.terminal.is_none());
    let replacement = store
        .claim_conversation_curation(
            &scope,
            CurationLeaseId::new(),
            EventId::new(),
            301,
            policy(),
        )
        .unwrap()
        .unwrap();
    let expired_inspection = store
        .inspect_conversation_curation(&scope, expired.lease_id)
        .unwrap();
    assert_eq!(expired_inspection.lease, expired);
    assert_eq!(
        expired_inspection.terminal.as_ref().unwrap().kind,
        CurationLeaseTerminalKind::Expired
    );
    assert_eq!(replacement.messages, expired.messages);
    assert_eq!(
        store
            .inspect_conversation_curation(&scope, lease.lease_id)
            .unwrap(),
        released
    );
    let evidence = EvidenceStore::open(fixture.root.path().join("evidence")).unwrap();
    let before = store.logical_integrity_report(&evidence).unwrap();
    for _ in 0..3 {
        assert_eq!(
            store
                .active_conversation_curation(&scope)
                .unwrap()
                .unwrap()
                .lease,
            replacement
        );
        assert_eq!(
            store
                .inspect_conversation_curation(&scope, expired.lease_id)
                .unwrap(),
            expired_inspection
        );
    }
    let after = store.logical_integrity_report(&evidence).unwrap();
    assert_eq!(before.curation_events, after.curation_events);
    assert_eq!(before.messages, after.messages);
}

#[test]
fn curation_recovery_rejects_wrong_scope_and_foreign_claims() {
    let fixture = Fixture::new();
    let mut store = MemoryStore::open(&fixture.path, 1).unwrap();
    fixture.create(&mut store, false, true);
    owner_message(&mut store, &fixture, "First preference.", 110);
    owner_message(&mut store, &fixture, "Second preference.", 120);
    let lease = store
        .claim_conversation_curation(
            &fixture.scope(),
            CurationLeaseId::new(),
            EventId::new(),
            200,
            policy(),
        )
        .unwrap()
        .unwrap();
    let mut scopes = Vec::new();
    let mut wrong = fixture.scope();
    wrong.owner_id = OwnerId::new();
    scopes.push(wrong);
    let mut wrong = fixture.scope();
    wrong.profile_id = Some(ProfileId::new());
    scopes.push(wrong);
    let mut wrong = fixture.scope();
    wrong.project_id = Some(ProjectId::new());
    scopes.push(wrong);
    let mut wrong = fixture.scope();
    wrong.conversation_id = None;
    scopes.push(wrong);
    for wrong in scopes {
        assert!(store.active_conversation_curation(&wrong).is_err());
        assert!(
            store
                .inspect_conversation_curation(&wrong, lease.lease_id)
                .is_err()
        );
    }
    let other = ConversationId::new();
    create_additional_conversation(&mut store, &fixture, other, BranchId::new(), 100);
    let other_scope = conversation_scope(&fixture, other);
    assert_eq!(
        store.active_conversation_curation(&other_scope).unwrap(),
        None
    );
    assert!(
        store
            .inspect_conversation_curation(&other_scope, lease.lease_id)
            .is_err()
    );
    assert!(matches!(
        store.inspect_conversation_curation(&fixture.scope(), CurationLeaseId::new()),
        Err(MemoryStoreError::NotFound)
    ));
    assert_eq!(
        store
            .active_conversation_curation(&fixture.scope())
            .unwrap()
            .unwrap()
            .lease,
        lease
    );
}

#[test]
fn curation_recovery_rejects_claim_source_and_projection_corruption() {
    for corruption in [
        "UPDATE curation_states SET lease_claimed_at_ms = lease_claimed_at_ms + 1",
        "UPDATE curation_states SET lease_id = NULL, lease_claimed_at_ms = NULL, lease_expires_at_ms = NULL, lease_through_seq = NULL",
        "DROP TRIGGER curation_events_no_update; UPDATE curation_events SET payload_json = json_set(payload_json, '$.sources[0].integrity_sha256', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')",
        "DROP TRIGGER curation_events_no_update; UPDATE curation_events SET occurred_at_ms = occurred_at_ms + 1",
    ] {
        let fixture = Fixture::new();
        let mut store = MemoryStore::open(&fixture.path, 1).unwrap();
        fixture.create(&mut store, false, true);
        owner_message(&mut store, &fixture, "First preference.", 110);
        owner_message(&mut store, &fixture, "Second preference.", 120);
        let lease = store
            .claim_conversation_curation(
                &fixture.scope(),
                CurationLeaseId::new(),
                EventId::new(),
                200,
                policy(),
            )
            .unwrap()
            .unwrap();
        drop(store);
        Connection::open(&fixture.path)
            .unwrap()
            .execute_batch(corruption)
            .unwrap();
        let store = MemoryStore::open(&fixture.path, 201).unwrap();
        assert!(
            store
                .active_conversation_curation(&fixture.scope())
                .is_err(),
            "{corruption}"
        );
        assert!(
            store
                .inspect_conversation_curation(&fixture.scope(), lease.lease_id)
                .is_err(),
            "{corruption}"
        );
    }
}
