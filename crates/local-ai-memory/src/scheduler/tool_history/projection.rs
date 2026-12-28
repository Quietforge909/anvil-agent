use super::super::{ModelTurnConversationBinding, conversation, read_bound_json};
use crate::{
    ActionAttempt, ActionAttemptEvent, ActionAttemptState, ExternalContextExposureCreate,
    ExternalContextKind, MemoryStoreError, MessageRole, NewMessage,
    coordination::{load_goal_for_update, load_plan_revision},
    store::{
        insert_message, record_external_context_exposure_in_transaction, validate_message,
        verify_external_context_exposure,
    },
};
use local_ai_controller::{ActionObservation, ActionStatus};
use local_ai_core::MessageId;
use local_ai_store::EvidenceStore;
use rusqlite::{Connection, Transaction};

const MAX_OUTPUT_PREVIEW_BYTES: usize = 128 * 1024;
const MAX_SUMMARY_PREVIEW_BYTES: usize = 8 * 1024;

struct Projection {
    message: NewMessage,
    exposure: Option<ExternalContextExposureCreate>,
}

pub(crate) fn settle_history(
    transaction: &Transaction<'_>,
    attempt: &ActionAttempt,
    event: &ActionAttemptEvent,
    scope: Option<ModelTurnConversationBinding>,
    evidence: &EvidenceStore,
) -> Result<(), MemoryStoreError> {
    let Some(projection) = expected_projection(transaction, attempt, event, scope, evidence)?
    else {
        return Ok(());
    };
    insert_message(transaction, &projection.message)?;
    if let Some(exposure) = &projection.exposure {
        record_external_context_exposure_in_transaction(transaction, exposure)?;
    }
    Ok(())
}

pub(crate) fn verify_history(
    connection: &Connection,
    attempt: &ActionAttempt,
    event: &ActionAttemptEvent,
    scope: Option<ModelTurnConversationBinding>,
    evidence: &EvidenceStore,
) -> Result<(), MemoryStoreError> {
    let Some(projection) = expected_projection(connection, attempt, event, scope, evidence)? else {
        return Ok(());
    };
    conversation::verify_message_projection(connection, &projection.message)?;
    if let Some(exposure) = &projection.exposure {
        verify_external_context_exposure(connection, exposure)?;
    }
    Ok(())
}

fn expected_projection(
    connection: &Connection,
    attempt: &ActionAttempt,
    event: &ActionAttemptEvent,
    scope: Option<ModelTurnConversationBinding>,
    evidence: &EvidenceStore,
) -> Result<Option<Projection>, MemoryStoreError> {
    let Some(origin) = attempt.model_origin else {
        return Ok(None);
    };
    match origin.conversation_history_version {
        None => return Ok(None),
        Some(1) => {}
        Some(_) => return Err(MemoryStoreError::IntegrityMismatch),
    }
    if matches!(
        event.state,
        ActionAttemptState::Prepared
            | ActionAttemptState::Launched
            | ActionAttemptState::Verified
            | ActionAttemptState::Settled
    ) {
        return Ok(None);
    }
    let scope = scope.ok_or(MemoryStoreError::IntegrityMismatch)?;
    let observation = observed_result(attempt, event, evidence)?;
    let preview = observation.as_ref().map(|observation| {
        let (summary, summary_truncated) = bounded_preview(observation.summary.clone(), MAX_SUMMARY_PREVIEW_BYTES);
        let (output_json, output_truncated) = bounded_preview(serde_json::to_string(&observation.output)?, MAX_OUTPUT_PREVIEW_BYTES);
        Ok::<_, MemoryStoreError>(serde_json::json!({
            "status": observation.status, "summary": summary, "summary_truncated": summary_truncated,
            "output_json": output_json, "output_truncated": output_truncated,
            "evidence_sha256": observation.evidence_sha256,
        }))
    }).transpose()?;
    let message = NewMessage {
        message_id: MessageId::from_uuid(event.event_id.as_uuid()),
        conversation_id: scope.conversation_id,
        branch_id: scope.branch_id,
        role: if observation.is_some() {
            MessageRole::Tool
        } else {
            MessageRole::Controller
        },
        content: serde_json::to_string(&serde_json::json!({
            "kind": "model_action_outcome", "model_turn_id": origin.model_turn_id,
            "call_id": origin.call_id, "tool_name": attempt.tool_name,
            "action_attempt_id": attempt.attempt_id, "action_event_id": event.event_id,
            "action_event_sha256": event.integrity_sha256, "state": event.state,
            "result_sha256": event.result_sha256, "evidence_sha256": event.evidence_sha256,
            "rationale": event.rationale, "observation": preview,
        }))?,
        occurred_at_ms: event.occurred_at_ms,
        parent_message_id: Some(MessageId::from_uuid(origin.model_turn_id.as_uuid())),
        retry_of_message_id: None,
        edit_of_message_id: None,
    };
    validate_message(&message)?;
    let exposure = if let Some(context_kind) = observation
        .as_ref()
        .and_then(|result| external_context_kind(&attempt.tool_name, &result.output))
    {
        let plan = load_plan_revision(connection, attempt.plan_id, attempt.plan_revision)?;
        let goal = load_goal_for_update(connection, plan.goal_id)?;
        Some(ExternalContextExposureCreate {
            exposure_id: event.event_id,
            authorizing_owner_id: goal.owner_id,
            conversation_id: scope.conversation_id,
            branch_id: scope.branch_id,
            context_kind,
            source_id: origin.call_id.to_string(),
            source_sha256: event
                .result_sha256
                .ok_or(MemoryStoreError::IntegrityMismatch)?,
            observed_at_ms: event.occurred_at_ms,
            recorded_at_ms: event.occurred_at_ms,
        })
    } else {
        None
    };
    Ok(Some(Projection { message, exposure }))
}

fn observed_result(
    attempt: &ActionAttempt,
    event: &ActionAttemptEvent,
    evidence: &EvidenceStore,
) -> Result<Option<ActionObservation>, MemoryStoreError> {
    let direct_failure = event.state == ActionAttemptState::Failed
        && matches!(
            event.prior_state,
            Some(ActionAttemptState::Prepared | ActionAttemptState::Launched)
        );
    if event.state != ActionAttemptState::Observed
        && !(direct_failure && event.result_sha256.is_some())
    {
        return Ok(None);
    }
    let result: ActionObservation = read_bound_json(
        evidence,
        event
            .result_sha256
            .ok_or(MemoryStoreError::IntegrityMismatch)?,
    )?;
    if result.action_id != attempt.controller_action_id
        || (event.state == ActionAttemptState::Observed && result.status != ActionStatus::Passed)
        || (direct_failure && !matches!(result.status, ActionStatus::Failed | ActionStatus::Denied))
    {
        return Err(MemoryStoreError::IntegrityMismatch);
    }
    evidence.verify(
        result
            .evidence_sha256
            .ok_or(MemoryStoreError::IntegrityMismatch)?,
    )?;
    Ok(Some(result))
}

fn bounded_preview(mut text: String, maximum: usize) -> (String, bool) {
    let truncated = text.len() > maximum;
    if truncated {
        let mut end = maximum;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    (text, truncated)
}

fn external_context_kind(name: &str, output: &serde_json::Value) -> Option<ExternalContextKind> {
    if (matches!(name, "research.select" | "research_web") && !output.is_null())
        || (name == "research_fetch"
            && output
                .get("body")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|body| !body.is_empty()))
    {
        Some(ExternalContextKind::Web)
    } else if name.starts_with("browser.")
        && ["snapshot", "initial_snapshot"]
            .iter()
            .any(|key| output.get(key).is_some_and(serde_json::Value::is_object))
    {
        Some(ExternalContextKind::Browser)
    } else {
        None
    }
}
