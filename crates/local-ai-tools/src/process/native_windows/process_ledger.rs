//! Exact action-attempt custody around the existing native job executor.
//!
//! This follows the retained Linux durable-job wrapper's transition protocol;
//! MemoryStore remains the common authority, and native tools retain all actual
//! request/launch/result custody. No process lifetime or access mode is changed.
use super::{
    WindowsProcessManager,
    tools::{NativeProcessToolError, NativeProcessToolExecutor},
};
use crate::{CatalogError, PinnedToolAttempt, ToolCatalog};
use local_ai_controller::{
    ActionObservation, ActionProposal, ActionReconciler, ActionStatus, ToolExecutor,
};
use local_ai_core::{ActionAttemptId, EventId, Sha256Digest};
use local_ai_memory::{
    ActionAttemptExecutionAuthority, ActionAttemptExecutionPin, ActionAttemptState,
    ActionAttemptTransition, MemoryStore, MemoryStoreError,
};
use local_ai_store::{EvidenceError, EvidenceStore};
use thiserror::Error;

pub struct LedgerBoundWindowsDurableProcessJobToolExecutor<'a> {
    manager: &'a WindowsProcessManager,
    evidence: &'a EvidenceStore,
    catalog: &'a ToolCatalog,
    memory: &'a mut MemoryStore,
    attempt: PinnedToolAttempt,
    action_attempt_id: ActionAttemptId,
    observed_at_ms: i64,
}

impl<'a> LedgerBoundWindowsDurableProcessJobToolExecutor<'a> {
    #[must_use]
    pub fn new(
        manager: &'a WindowsProcessManager,
        evidence: &'a EvidenceStore,
        catalog: &'a ToolCatalog,
        memory: &'a mut MemoryStore,
        attempt: PinnedToolAttempt,
        action_attempt_id: ActionAttemptId,
        observed_at_ms: i64,
    ) -> Self {
        Self {
            manager,
            evidence,
            catalog,
            memory,
            attempt,
            action_attempt_id,
            observed_at_ms,
        }
    }

    fn authority(
        &self,
        proposal: &ActionProposal,
        enforce_deadline: bool,
    ) -> Result<ActionAttemptExecutionAuthority, WindowsProcessLedgerError> {
        let pin = ActionAttemptExecutionPin {
            attempt_id: self.action_attempt_id,
            controller_action_id: self.attempt.action_id,
            tool_name: self.attempt.tool.descriptor.name.to_string(),
            catalog_revision: self.attempt.catalog_revision,
            runtime_profile_evidence_sha256: self.attempt.runtime_profile_evidence_sha256,
            tool_descriptor_sha256: json_digest(&self.attempt.tool.descriptor)?,
            input_schema_sha256: self.attempt.tool.input_schema_sha256,
            arguments_sha256: self.attempt.arguments_sha256,
            capability_grants_sha256: json_digest(&self.attempt.required_grants)?,
            configuration_sha256: self.attempt.configuration_sha256,
            isolation_profile_sha256: self.attempt.isolation_profile_sha256,
            retry_safety: proposal.retry_safety,
        };
        let authority = self.memory.authorize_action_attempt_execution(&pin)?;
        let mut cancelled = || false;
        let validator = NativeProcessToolExecutor {
            manager: self.manager,
            evidence: self.evidence,
            catalog: self.catalog,
            attempt: self.attempt.clone(),
            action_attempt_id: self.action_attempt_id,
            prepared_at_ms: authority.attempt.prepared_at_ms,
            cancelled: &mut cancelled,
            execution_workspace_root: None,
            draft_overlay_sha256: None,
        };
        validator.validate(proposal)?;
        if !matches!(
            proposal.action_kind.as_str(),
            "process.job" | "process.job.start" | "process.job.status" | "process.job.cancel"
        ) {
            return Err(WindowsProcessLedgerError::AttemptMismatch);
        }
        if proposal.action_id != authority.attempt.controller_action_id
            || self.observed_at_ms < authority.attempt.prepared_at_ms
            || (enforce_deadline && self.observed_at_ms > authority.attempt.hard_deadline_at_ms)
        {
            return Err(WindowsProcessLedgerError::AttemptMismatch);
        }
        Ok(authority)
    }

    fn advance_from_observation(
        &mut self,
        proposal: &ActionProposal,
        observation: &ActionObservation,
    ) -> Result<(), WindowsProcessLedgerError> {
        let output_evidence_sha256 = observation
            .evidence_sha256
            .ok_or(WindowsProcessLedgerError::AttemptEvidenceMissing)?;
        self.evidence.verify(output_evidence_sha256)?;
        let result_sha256 = retain_action_observation(self.evidence, observation)?;
        let mut authority = self.authority(proposal, false)?;
        if authority.head.state == ActionAttemptState::Prepared {
            if self.observed_at_ms > authority.attempt.hard_deadline_at_ms {
                self.memory.transition_action_attempt(
                    &ActionAttemptTransition {
                        event_id: EventId::new(),
                        attempt_id: self.action_attempt_id,
                        expected_state: ActionAttemptState::Prepared,
                        expected_event_count: authority.head.event_count,
                        state: ActionAttemptState::Quarantined,
                        occurred_at_ms: self.observed_at_ms,
                        result_sha256: Some(result_sha256),
                        evidence_sha256: result_sha256,
                        rationale:
                            "external process state was observed only after the attempt deadline"
                                .into(),
                    },
                    self.evidence,
                )?;
                return Ok(());
            }
            let launched = self.memory.transition_action_attempt(
                &ActionAttemptTransition {
                    event_id: EventId::new(),
                    attempt_id: self.action_attempt_id,
                    expected_state: ActionAttemptState::Prepared,
                    expected_event_count: authority.head.event_count,
                    state: ActionAttemptState::Launched,
                    occurred_at_ms: self.observed_at_ms,
                    result_sha256: None,
                    evidence_sha256: result_sha256,
                    rationale:
                        "controller retained the exact durable process invocation observation"
                            .into(),
                },
                self.evidence,
            )?;
            authority.head = launched.head;
        }
        if authority.head.state == ActionAttemptState::Launched {
            let state = match observation.status {
                ActionStatus::Passed => ActionAttemptState::Observed,
                ActionStatus::Failed => ActionAttemptState::Failed,
                ActionStatus::Denied => {
                    return Err(WindowsProcessLedgerError::AttemptMismatch);
                }
            };
            self.memory.transition_action_attempt(
                &ActionAttemptTransition {
                    event_id: EventId::new(),
                    attempt_id: self.action_attempt_id,
                    expected_state: ActionAttemptState::Launched,
                    expected_event_count: authority.head.event_count,
                    state,
                    occurred_at_ms: self.observed_at_ms,
                    result_sha256: Some(result_sha256),
                    evidence_sha256: result_sha256,
                    rationale:
                        "controller bound the durable process result to the exact action attempt"
                            .into(),
                },
                self.evidence,
            )?;
            return Ok(());
        }
        let expected_status = match authority.head.state {
            ActionAttemptState::Observed
            | ActionAttemptState::Verified
            | ActionAttemptState::Settled => ActionStatus::Passed,
            ActionAttemptState::Failed
            | ActionAttemptState::Cancelled
            | ActionAttemptState::TimedOut
            | ActionAttemptState::Quarantined => ActionStatus::Failed,
            ActionAttemptState::Prepared | ActionAttemptState::Launched => {
                return Err(WindowsProcessLedgerError::AttemptStateMismatch);
            }
        };
        if authority.head.result_sha256 != Some(result_sha256)
            || observation.status != expected_status
        {
            return Err(WindowsProcessLedgerError::AttemptStateMismatch);
        }
        Ok(())
    }

    fn retained_observation(
        &self,
        proposal: &ActionProposal,
        authority: &ActionAttemptExecutionAuthority,
    ) -> Result<ActionObservation, WindowsProcessLedgerError> {
        let result_sha256 = authority
            .head
            .result_sha256
            .ok_or(WindowsProcessLedgerError::AttemptEvidenceMissing)?;
        let receipt = self.evidence.verify(result_sha256)?;
        let observation: ActionObservation = serde_json::from_slice(
            &self
                .evidence
                .read_verified(result_sha256, receipt.bytes, receipt.bytes)?,
        )?;
        let status = match authority.head.state {
            ActionAttemptState::Observed
            | ActionAttemptState::Verified
            | ActionAttemptState::Settled => ActionStatus::Passed,
            ActionAttemptState::Failed
            | ActionAttemptState::Cancelled
            | ActionAttemptState::TimedOut
            | ActionAttemptState::Quarantined => ActionStatus::Failed,
            ActionAttemptState::Prepared | ActionAttemptState::Launched => {
                return Err(WindowsProcessLedgerError::AttemptStateMismatch);
            }
        };
        if observation.action_id != proposal.action_id || observation.status != status {
            return Err(WindowsProcessLedgerError::AttemptStateMismatch);
        }
        self.evidence.verify(
            observation
                .evidence_sha256
                .ok_or(WindowsProcessLedgerError::AttemptEvidenceMissing)?,
        )?;
        if status == ActionStatus::Passed {
            self.catalog
                .validate_output(&self.attempt, &observation.output)?;
        }
        Ok(observation)
    }
}

impl ToolExecutor for LedgerBoundWindowsDurableProcessJobToolExecutor<'_> {
    type Error = WindowsProcessLedgerError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let authority = self.authority(proposal, true)?;
        if authority.head.state != ActionAttemptState::Prepared {
            return Err(WindowsProcessLedgerError::AttemptStateMismatch);
        }
        let mut cancelled = || false;
        let mut executor = NativeProcessToolExecutor {
            manager: self.manager,
            evidence: self.evidence,
            catalog: self.catalog,
            attempt: self.attempt.clone(),
            action_attempt_id: self.action_attempt_id,
            prepared_at_ms: authority.attempt.prepared_at_ms,
            cancelled: &mut cancelled,
            execution_workspace_root: None,
            draft_overlay_sha256: None,
        };
        let observation = executor.execute(proposal)?;
        self.advance_from_observation(proposal, &observation)?;
        Ok(observation)
    }
}

impl ActionReconciler for LedgerBoundWindowsDurableProcessJobToolExecutor<'_> {
    type Error = WindowsProcessLedgerError;

    fn reconcile(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let authority = self.authority(proposal, false)?;
        if !matches!(
            authority.head.state,
            ActionAttemptState::Prepared | ActionAttemptState::Launched
        ) {
            return self.retained_observation(proposal, &authority);
        }
        let mut cancelled = || false;
        let mut reconciler = NativeProcessToolExecutor {
            manager: self.manager,
            evidence: self.evidence,
            catalog: self.catalog,
            attempt: self.attempt.clone(),
            action_attempt_id: self.action_attempt_id,
            prepared_at_ms: authority.attempt.prepared_at_ms,
            cancelled: &mut cancelled,
            execution_workspace_root: None,
            draft_overlay_sha256: None,
        };
        let mut observation = reconciler.reconcile(proposal)?;
        if authority.head.state == ActionAttemptState::Prepared
            && self.observed_at_ms > authority.attempt.hard_deadline_at_ms
        {
            observation.status = ActionStatus::Failed;
            observation.summary =
                "external process state was quarantined after the action-attempt deadline".into();
        }
        self.advance_from_observation(proposal, &observation)?;
        Ok(observation)
    }
}

fn json_digest<T: serde::Serialize>(value: &T) -> Result<Sha256Digest, serde_json::Error> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}
fn retain_action_observation(
    evidence: &EvidenceStore,
    observation: &ActionObservation,
) -> Result<Sha256Digest, WindowsProcessLedgerError> {
    Ok(evidence
        .put_bytes(&serde_json::to_vec(observation)?)?
        .sha256)
}
#[derive(Debug, Error)]
pub enum WindowsProcessLedgerError {
    #[error("native process action does not match its exact pinned attempt")]
    AttemptMismatch,
    #[error("native process action-attempt state does not match this execution")]
    AttemptStateMismatch,
    #[error("native process action-attempt result evidence is missing")]
    AttemptEvidenceMissing,
    #[error(transparent)]
    Native(#[from] NativeProcessToolError),
    #[error(transparent)]
    Memory(#[from] MemoryStoreError),
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Catalog(#[from] CatalogError),
}
