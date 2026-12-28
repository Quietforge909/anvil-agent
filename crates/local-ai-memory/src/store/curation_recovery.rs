//! Recover claimed work without claiming another batch or changing watermarks.

use super::*;
use crate::{CurationLeaseInspection, CurationLeaseTerminal, CurationLeaseTerminalKind};

impl MemoryStore {
    /// Inspect the current claim for an authenticated conversation in one read
    /// snapshot. This also returns an expired-but-not-yet-cleared claim; the
    /// caller must compare its deadline before starting new work.
    ///
    /// # Errors
    /// Rejects missing or mismatched scope, corrupt claim events, source changes,
    /// and disagreement between the active projection and its event history.
    pub fn active_conversation_curation(
        &self,
        scope: &ContextScope,
    ) -> Result<Option<CurationLeaseInspection>, MemoryStoreError> {
        let transaction = self.connection.unchecked_transaction()?;
        let conversation_id = checked_scope(&transaction, scope)?;
        let lease_text: Option<String> = transaction.query_row(
            "SELECT lease_id FROM curation_states WHERE conversation_id = ?1",
            [conversation_id.to_string()],
            |row| row.get(0),
        )?;
        let latest: Option<String> = transaction
            .query_row(
                "SELECT lease_id FROM curation_events WHERE conversation_id = ?1
             ORDER BY event_seq DESC LIMIT 1",
                [conversation_id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        if lease_text
            .as_ref()
            .is_some_and(|id| Some(id) != latest.as_ref())
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        let inspection = latest
            .map(|text| inspect_claim(&transaction, scope, parse_curation_lease_id(&text)?))
            .transpose()?;
        if inspection
            .as_ref()
            .is_some_and(|value| value.terminal.is_none())
            != lease_text.is_some()
        {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        transaction.commit()?;
        Ok(inspection.filter(|value| value.terminal.is_none()))
    }

    /// Recover an original claim by identity, including after settlement,
    /// release, expiry, or a newer claim. Inspection never reclaims work.
    ///
    /// # Errors
    /// Rejects invalid identity or scope, absent claims, changed source records,
    /// and an inconsistent active/terminal event chain.
    pub fn inspect_conversation_curation(
        &self,
        scope: &ContextScope,
        lease_id: CurationLeaseId,
    ) -> Result<CurationLeaseInspection, MemoryStoreError> {
        let transaction = self.connection.unchecked_transaction()?;
        checked_scope(&transaction, scope)?;
        if !lease_id.is_v7() {
            return Err(MemoryStoreError::InvalidInput("curation lease identity"));
        }
        let inspection = inspect_claim(&transaction, scope, lease_id)?;
        transaction.commit()?;
        Ok(inspection)
    }
}

fn checked_scope(
    connection: &Connection,
    scope: &ContextScope,
) -> Result<ConversationId, MemoryStoreError> {
    validate_query_scope(scope)?;
    let conversation_id =
        scope
            .conversation_id
            .filter(|id| id.is_v7())
            .ok_or(MemoryStoreError::InvalidInput(
                "curation conversation scope",
            ))?;
    ensure_conversation_scope(connection, conversation_id, scope)?;
    Ok(conversation_id)
}

fn inspect_claim(
    connection: &Connection,
    scope: &ContextScope,
    lease_id: CurationLeaseId,
) -> Result<CurationLeaseInspection, MemoryStoreError> {
    let mut statement = connection.prepare(
        "SELECT event_id, conversation_id, lease_id, event_kind,
                occurred_at_ms, payload_json
         FROM curation_events WHERE lease_id = ?1 ORDER BY event_seq LIMIT 3",
    )?;
    let events = statement
        .query_map([lease_id.to_string()], stored_curation_event_from_row)?
        .collect::<Result<Vec<_>, _>>()?;
    let first = events.first().ok_or(MemoryStoreError::NotFound)?;
    if events.len() > 2
        || Some(parse_conversation_id(&first.conversation_id)?) != scope.conversation_id
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    let group = events
        .iter()
        .map(|event| {
            let (_, payload) = audit_curation_event(connection, event)?;
            Ok((event.event_kind.clone(), event.occurred_at_ms, payload))
        })
        .collect::<Result<CurationEventGroup, MemoryStoreError>>()?;
    let mut active = BTreeMap::new();
    if let Some(lease) = load_active_curation_lease(connection, lease_id)? {
        if &lease.scope != scope {
            return Err(MemoryStoreError::IntegrityMismatch);
        }
        active.insert(lease_id, curation_event_payload(&lease));
    }
    audit_curation_event_group(&mut active, lease_id, &group)?;
    let payload = &group[0].2;
    let messages = load_curation_message_range(
        connection,
        payload.conversation_id,
        u64_to_i64(payload.after_seq)?,
        u64_to_i64(payload.through_seq)?,
        payload.source_selection,
    )?;
    let terminal = events
        .get(1)
        .map(|event| {
            Ok(CurationLeaseTerminal {
                event_id: parse_event_id(&event.event_id)?,
                kind: match event.event_kind.as_str() {
                    "released" => CurationLeaseTerminalKind::Released,
                    "settled" => CurationLeaseTerminalKind::Settled,
                    "expired" => CurationLeaseTerminalKind::Expired,
                    _ => return Err(MemoryStoreError::IntegrityMismatch),
                },
                occurred_at_ms: event.occurred_at_ms,
            })
        })
        .transpose()?;
    Ok(CurationLeaseInspection {
        lease: CurationLease {
            lease_id,
            conversation_id: payload.conversation_id,
            scope: scope.clone(),
            after_seq: payload.after_seq,
            through_seq: payload.through_seq,
            source_selection: payload.source_selection,
            claimed_at_ms: payload.claimed_at_ms,
            expires_at_ms: payload.expires_at_ms,
            messages,
        },
        claimed_event_id: parse_event_id(&first.event_id)?,
        terminal,
    })
}

pub(super) fn claimed_payload(
    connection: &Connection,
    lease_id: CurationLeaseId,
) -> Result<CurationEventPayload, MemoryStoreError> {
    let mut statement = connection.prepare(
        "SELECT event_id, conversation_id, lease_id, event_kind, occurred_at_ms, payload_json
         FROM curation_events WHERE lease_id = ?1 AND event_kind = 'claimed' ORDER BY event_seq LIMIT 2",
    )?;
    let events = statement
        .query_map([lease_id.to_string()], stored_curation_event_from_row)?
        .collect::<Result<Vec<_>, _>>()?;
    let [event] = events.as_slice() else {
        return Err(MemoryStoreError::IntegrityMismatch);
    };
    let (_, payload) = audit_curation_event(connection, event)?;
    if event.occurred_at_ms != payload.claimed_at_ms {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    Ok(payload)
}
