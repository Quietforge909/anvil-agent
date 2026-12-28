//! Typed argument decoding is a recoverable tool result, not a session failure.
use local_ai_controller::{ActionObservation, ActionProposal, ActionStatus};
use local_ai_store::{EvidenceError, EvidenceStore};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::error::Error;
use thiserror::Error;

#[derive(Debug, Error)]
#[error("invalid tool arguments: {0}")]
pub struct ToolArgumentError(#[from] serde_json::Error);

pub(crate) fn decode_tool_arguments<T: DeserializeOwned>(
    input: Value,
) -> Result<T, ToolArgumentError> {
    serde_json::from_value(input).map_err(ToolArgumentError::from)
}

/// Only a marked input decode error is converted. Output decoding, authority,
/// evidence and host failures retain their original error and recovery path.
pub(crate) fn recover_tool_argument_result<E>(
    evidence: &EvidenceStore,
    proposal: &ActionProposal,
    result: Result<ActionObservation, E>,
) -> Result<ActionObservation, E>
where
    E: Error + 'static + From<EvidenceError> + From<serde_json::Error>,
{
    let Err(error) = result else { return result };
    let mut current: Option<&(dyn Error + 'static)> = Some(&error);
    let mut argument = None;
    for _ in 0..32 {
        let Some(source) = current else { break };
        if let Some(found) = source.downcast_ref::<ToolArgumentError>() {
            argument = Some(found);
            break;
        }
        current = source.source();
    }
    let Some(argument) = argument else {
        return Err(error);
    };
    let message: String = argument.to_string().chars().take(1024).collect();
    let output = json!({"error_code":"invalid_tool_arguments","message":message,
        "recoverable":true,"failure_stage":"argument_decode","operation_started":false});
    let retained = evidence.put_bytes(&serde_json::to_vec(&output)?)?;
    Ok(ActionObservation {
        action_id: proposal.action_id,
        status: ActionStatus::Failed,
        summary: "Tool arguments were rejected before the operation started".into(),
        output,
        evidence_sha256: Some(retained.sha256),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use local_ai_core::{
        ActionId, CapabilityGrant, CapabilityName, CorrelationId, GrantBudget, IdempotencyKey,
        ResourceId, ResourceScope, RetrySafety, SessionId,
    };
    #[derive(Debug, thiserror::Error)]
    enum Failure {
        #[error("{0}")]
        Arguments(#[from] ToolArgumentError),
        #[error("output JSON: {0}")]
        Json(#[from] serde_json::Error),
        #[error(transparent)]
        Evidence(#[from] EvidenceError),
        #[error("host operation failed")]
        Host,
    }
    fn proposal() -> ActionProposal {
        ActionProposal {
            action_id: ActionId::new(),
            session_id: SessionId::new(),
            correlation_id: CorrelationId::new(),
            idempotency_key: IdempotencyKey::new(),
            retry_safety: RetrySafety::Idempotent,
            action_kind: "file.read".into(),
            required_grant: CapabilityGrant {
                name: CapabilityName::parse("file.read").unwrap(),
                scope: ResourceScope::Exact(ResourceId::parse("workspace:test").unwrap()),
                budget: GrantBudget {
                    max_calls: Some(1),
                    max_bytes: None,
                    expires_at_ms: None,
                },
            },
            input: json!({}),
        }
    }
    #[test]
    fn marked_input_errors_settle_before_effects_and_keep_evidence() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
        let mut touched = false;
        let result: Result<ActionObservation, Failure> = (|| {
            let _: crate::ProjectPath = decode_tool_arguments(json!("/tmp/outside"))?;
            touched = true;
            Err(Failure::Host)
        })();
        let observed = recover_tool_argument_result(&evidence, &proposal(), result).unwrap();
        assert!(!touched);
        assert_eq!(observed.status, ActionStatus::Failed);
        assert_eq!(observed.output["error_code"], "invalid_tool_arguments");
        assert_eq!(observed.output["operation_started"], false);
        evidence.verify(observed.evidence_sha256.unwrap()).unwrap();
    }
    #[test]
    fn output_and_host_failures_are_never_reclassified_as_bad_model_arguments() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
        let malformed = serde_json::from_str::<Value>("{").unwrap_err();
        assert!(matches!(
            recover_tool_argument_result(&evidence, &proposal(), Err(Failure::Json(malformed))),
            Err(Failure::Json(_))
        ));
        assert!(matches!(
            recover_tool_argument_result(&evidence, &proposal(), Err(Failure::Host)),
            Err(Failure::Host)
        ));
    }
}
