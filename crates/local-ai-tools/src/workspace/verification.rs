use super::{WORKSPACE_CANDIDATE_ATTEST_TOOL, WORKSPACE_CANDIDATE_SEAL_TOOL};
use local_ai_controller::{ActionObservation, ActionProposal, ActionStatus, ControllerError};
use local_ai_core::{ActionId, CorrelationId, SessionId, Sha256Digest};
use local_ai_store::{EvidenceError, EvidenceStore, Ledger, LedgerError, StoredEvent};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

const BUNDLE_VERSION: u32 = 1;
const MAX_VERIFICATION_ACTIONS: usize = 256;
const MAX_BUNDLE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationActionExpectation {
    pub action_id: ActionId,
    pub action_kind: String,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedActionReceipt {
    pub action_id: ActionId,
    pub action_kind: String,
    pub request_sha256: Sha256Digest,
    pub event_seq: i64,
    pub occurred_at_ms: i64,
    pub observation_sha256: Sha256Digest,
    pub evidence_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateVerificationBundle {
    pub version: u32,
    pub candidate_id: ActionId,
    pub base_commit: String,
    pub base_tree: String,
    pub candidate_tree: String,
    pub candidate_commit: String,
    pub session_id: SessionId,
    pub correlation_id: CorrelationId,
    pub verification_plan_sha256: Sha256Digest,
    pub seal: VerifiedActionReceipt,
    pub pre_verification_attestation: VerifiedActionReceipt,
    pub verification_actions: Vec<VerifiedActionReceipt>,
    pub post_verification_attestation: VerifiedActionReceipt,
    pub created_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateVerificationReceipt {
    pub bundle: CandidateVerificationBundle,
    pub bundle_bytes: u64,
    pub bundle_sha256: Sha256Digest,
}

pub struct CandidateVerificationManager<'a> {
    ledger: &'a Ledger,
    evidence: &'a EvidenceStore,
}

pub struct ValidatedCandidateBundle {
    receipt: CandidateVerificationReceipt,
}

impl ValidatedCandidateBundle {
    #[must_use]
    pub const fn receipt(&self) -> &CandidateVerificationReceipt {
        &self.receipt
    }

    #[must_use]
    pub const fn bundle(&self) -> &CandidateVerificationBundle {
        &self.receipt.bundle
    }

    #[must_use]
    pub const fn sha256(&self) -> Sha256Digest {
        self.receipt.bundle_sha256
    }
}

struct ValidatedAction {
    proposal: ActionProposal,
    observation: ActionObservation,
    event: StoredEvent,
    receipt: VerifiedActionReceipt,
}

#[derive(Deserialize)]
struct CandidateIdentity {
    candidate_id: ActionId,
    base_commit: String,
    base_tree: String,
    candidate_tree: String,
    candidate_commit: String,
}

impl<'a> CandidateVerificationManager<'a> {
    #[must_use]
    pub const fn new(ledger: &'a Ledger, evidence: &'a EvidenceStore) -> Self {
        Self { ledger, evidence }
    }

    /// Build a retained proof that declared verification actions passed between
    /// two unchanged-tree attestations for one exact sealed candidate.
    ///
    /// The declared action kinds remain plan-defined. This component checks
    /// identity, ordering, settlement, evidence, and source-tree linkage; it
    /// does not hard-code which compilers or tests a project must use.
    ///
    /// # Errors
    ///
    /// Returns [`CandidateVerificationError`] when any action, request,
    /// observation, evidence object, ordering edge, or candidate identity does
    /// not match the durable ledger.
    pub fn build_bundle(
        &self,
        seal_action_id: ActionId,
        pre_attestation_action_id: ActionId,
        verification_actions: &[VerificationActionExpectation],
        post_attestation_action_id: ActionId,
        verification_plan_sha256: Sha256Digest,
        created_at_ms: i64,
    ) -> Result<CandidateVerificationReceipt, CandidateVerificationError> {
        if verification_actions.is_empty()
            || verification_actions.len() > MAX_VERIFICATION_ACTIONS
            || created_at_ms <= 0
        {
            return Err(CandidateVerificationError::InvalidRequest);
        }
        let mut action_ids = BTreeSet::new();
        for action_id in std::iter::once(seal_action_id)
            .chain(std::iter::once(pre_attestation_action_id))
            .chain(verification_actions.iter().map(|action| action.action_id))
            .chain(std::iter::once(post_attestation_action_id))
        {
            if !action_ids.insert(action_id) {
                return Err(CandidateVerificationError::DuplicateAction { action_id });
            }
        }

        let seal = self.validate_action(seal_action_id, WORKSPACE_CANDIDATE_SEAL_TOOL)?;
        let pre =
            self.validate_action(pre_attestation_action_id, WORKSPACE_CANDIDATE_ATTEST_TOOL)?;
        let post =
            self.validate_action(post_attestation_action_id, WORKSPACE_CANDIDATE_ATTEST_TOOL)?;
        let seal_identity = candidate_identity(&seal.observation)?;
        let pre_identity = candidate_identity(&pre.observation)?;
        let post_identity = candidate_identity(&post.observation)?;
        if seal_identity != pre_identity || seal_identity != post_identity {
            return Err(CandidateVerificationError::CandidateIdentityMismatch);
        }
        if !(seal.event.event_seq < pre.event.event_seq
            && pre.event.event_seq < post.event.event_seq)
        {
            return Err(CandidateVerificationError::InvalidActionOrder);
        }
        validate_task_identity(&seal, &pre)?;
        validate_task_identity(&seal, &post)?;

        let mut verified = Vec::with_capacity(verification_actions.len());
        for expectation in verification_actions {
            if expectation.action_kind == WORKSPACE_CANDIDATE_SEAL_TOOL
                || expectation.action_kind == WORKSPACE_CANDIDATE_ATTEST_TOOL
            {
                return Err(CandidateVerificationError::InvalidVerificationAction {
                    action_id: expectation.action_id,
                });
            }
            let action = self.validate_action(expectation.action_id, &expectation.action_kind)?;
            if action.event.event_seq <= pre.event.event_seq
                || action.event.event_seq >= post.event.event_seq
            {
                return Err(CandidateVerificationError::InvalidActionOrder);
            }
            validate_task_identity(&seal, &action)?;
            verified.push(action.receipt);
        }
        verified.sort_by_key(|receipt| receipt.event_seq);

        let bundle = CandidateVerificationBundle {
            version: BUNDLE_VERSION,
            candidate_id: seal_identity.candidate_id,
            base_commit: seal_identity.base_commit,
            base_tree: seal_identity.base_tree,
            candidate_tree: seal_identity.candidate_tree,
            candidate_commit: seal_identity.candidate_commit,
            session_id: seal.event.session_id,
            correlation_id: seal.event.correlation_id,
            verification_plan_sha256,
            seal: seal.receipt,
            pre_verification_attestation: pre.receipt,
            verification_actions: verified,
            post_verification_attestation: post.receipt,
            created_at_ms,
        };
        let bytes = serde_json::to_vec(&bundle)?;
        let evidence = self.evidence.put_bytes(&bytes)?;
        Ok(CandidateVerificationReceipt {
            bundle,
            bundle_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            bundle_sha256: evidence.sha256,
        })
    }

    /// Reload and fully revalidate a retained bundle against the immutable
    /// action ledger and evidence store.
    ///
    /// # Errors
    ///
    /// Returns [`CandidateVerificationError`] when retained JSON is too large,
    /// malformed, unsupported, or cannot be rebuilt exactly from its durable
    /// action requests and settlements.
    pub fn validate_retained_bundle(
        &self,
        bundle_sha256: Sha256Digest,
    ) -> Result<ValidatedCandidateBundle, CandidateVerificationError> {
        let retained = self.evidence.verify(bundle_sha256)?;
        if retained.bytes == 0 || retained.bytes > MAX_BUNDLE_BYTES {
            return Err(CandidateVerificationError::InvalidRetainedBundle);
        }
        let bundle: CandidateVerificationBundle =
            serde_json::from_slice(&std::fs::read(retained.path)?)?;
        if bundle.version != BUNDLE_VERSION {
            return Err(CandidateVerificationError::InvalidRetainedBundle);
        }
        let expectations = bundle
            .verification_actions
            .iter()
            .map(|action| VerificationActionExpectation {
                action_id: action.action_id,
                action_kind: action.action_kind.clone(),
            })
            .collect::<Vec<_>>();
        let rebuilt = self.build_bundle(
            bundle.seal.action_id,
            bundle.pre_verification_attestation.action_id,
            &expectations,
            bundle.post_verification_attestation.action_id,
            bundle.verification_plan_sha256,
            bundle.created_at_ms,
        )?;
        if rebuilt.bundle != bundle || rebuilt.bundle_sha256 != bundle_sha256 {
            return Err(CandidateVerificationError::InvalidRetainedBundle);
        }
        Ok(ValidatedCandidateBundle { receipt: rebuilt })
    }

    fn validate_action(
        &self,
        action_id: ActionId,
        expected_kind: &str,
    ) -> Result<ValidatedAction, CandidateVerificationError> {
        if expected_kind.is_empty() || expected_kind.len() > 128 {
            return Err(CandidateVerificationError::InvalidVerificationAction { action_id });
        }
        let request = self
            .ledger
            .action_request(action_id)?
            .ok_or(CandidateVerificationError::MissingActionRequest { action_id })?;
        let proposal: ActionProposal = serde_json::from_value(request.request)?;
        if proposal.action_id != action_id || proposal.action_kind != expected_kind {
            return Err(CandidateVerificationError::ActionRequestMismatch { action_id });
        }
        let event = self
            .ledger
            .settled_action_event(action_id)?
            .ok_or(CandidateVerificationError::MissingSettlement { action_id })?;
        if event.event_kind != "action.settled"
            || event.session_id != proposal.session_id
            || event.correlation_id != proposal.correlation_id
        {
            return Err(CandidateVerificationError::SettlementMismatch { action_id });
        }
        let observation =
            ActionObservation::from_ledger_payload(event.payload.clone(), Some(self.evidence))?;
        if observation.action_id != action_id || observation.status != ActionStatus::Passed {
            return Err(CandidateVerificationError::ActionDidNotPass { action_id });
        }
        let evidence_sha256 = observation
            .evidence_sha256
            .ok_or(CandidateVerificationError::MissingActionEvidence { action_id })?;
        if event.evidence_sha256 != Some(evidence_sha256) {
            return Err(CandidateVerificationError::SettlementMismatch { action_id });
        }
        self.evidence.verify(evidence_sha256)?;
        let output_bytes = serde_json::to_vec(&observation.output)?;
        if Sha256Digest::hash(&output_bytes) != evidence_sha256 {
            return Err(CandidateVerificationError::ActionEvidenceMismatch { action_id });
        }
        let observation_sha256 = Sha256Digest::hash(&serde_json::to_vec(&observation)?);
        Ok(ValidatedAction {
            proposal,
            observation,
            receipt: VerifiedActionReceipt {
                action_id,
                action_kind: expected_kind.to_owned(),
                request_sha256: request.request_sha256,
                event_seq: event.event_seq,
                occurred_at_ms: event.occurred_at_ms,
                observation_sha256,
                evidence_sha256,
            },
            event,
        })
    }
}

impl PartialEq for CandidateIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.candidate_id == other.candidate_id
            && self.base_commit == other.base_commit
            && self.base_tree == other.base_tree
            && self.candidate_tree == other.candidate_tree
            && self.candidate_commit == other.candidate_commit
    }
}

fn candidate_identity(
    observation: &ActionObservation,
) -> Result<CandidateIdentity, CandidateVerificationError> {
    serde_json::from_value(observation.output.clone())
        .map_err(|_| CandidateVerificationError::CandidateIdentityMismatch)
}

fn validate_task_identity(
    anchor: &ValidatedAction,
    action: &ValidatedAction,
) -> Result<(), CandidateVerificationError> {
    if action.proposal.session_id != anchor.proposal.session_id
        || action.proposal.correlation_id != anchor.proposal.correlation_id
    {
        return Err(CandidateVerificationError::TaskIdentityMismatch {
            action_id: action.proposal.action_id,
        });
    }
    Ok(())
}

#[derive(Debug, Error)]
pub enum CandidateVerificationError {
    #[error("candidate verification request is empty, oversized, or has an invalid timestamp")]
    InvalidRequest,
    #[error("retained candidate verification bundle is invalid or unsupported")]
    InvalidRetainedBundle,
    #[error("candidate verification action {action_id} was declared more than once")]
    DuplicateAction { action_id: ActionId },
    #[error("action {action_id} has no immutable retained request")]
    MissingActionRequest { action_id: ActionId },
    #[error("action {action_id} has no durable settlement")]
    MissingSettlement { action_id: ActionId },
    #[error("action {action_id} request does not match its declared identity")]
    ActionRequestMismatch { action_id: ActionId },
    #[error("action {action_id} settlement does not match its retained request")]
    SettlementMismatch { action_id: ActionId },
    #[error("action {action_id} did not settle with passed status")]
    ActionDidNotPass { action_id: ActionId },
    #[error("action {action_id} has no retained evidence")]
    MissingActionEvidence { action_id: ActionId },
    #[error("action {action_id} evidence does not match its settled output")]
    ActionEvidenceMismatch { action_id: ActionId },
    #[error("action {action_id} is not a valid declared verification action")]
    InvalidVerificationAction { action_id: ActionId },
    #[error("candidate seal and attestation identities differ")]
    CandidateIdentityMismatch,
    #[error("candidate verification actions are not between the two attestations")]
    InvalidActionOrder,
    #[error("action {action_id} belongs to another session or task correlation")]
    TaskIdentityMismatch { action_id: ActionId },
    #[error("verification ledger failed: {0}")]
    Ledger(#[from] LedgerError),
    #[error("verification evidence failed: {0}")]
    Evidence(#[from] EvidenceError),
    #[error("verification evidence I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("verification JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("verification observation failed: {0}")]
    Observation(#[from] ControllerError),
}

#[cfg(test)]
mod tests {
    use super::{
        CandidateVerificationError, CandidateVerificationManager, VerificationActionExpectation,
    };
    use crate::workspace::{WORKSPACE_CANDIDATE_ATTEST_TOOL, WORKSPACE_CANDIDATE_SEAL_TOOL};
    use local_ai_controller::{
        ActionObservation, ActionProposal, ActionStatus, Controller, ToolExecutor,
    };
    use local_ai_core::{
        ActionId, CapabilityGrant, CapabilityName, CapabilitySet, CorrelationId, EgressPolicy,
        GrantBudget, IdempotencyKey, Locality, ProducerIdentity, ResourceId, ResourceScope,
        RetrySafety, SessionId, Sha256Digest,
    };
    use local_ai_store::{EvidenceStore, Ledger};
    use serde_json::{Value, json};

    struct FixtureExecutor<'a> {
        evidence: &'a EvidenceStore,
        status: ActionStatus,
        output: Value,
        retain_evidence: bool,
    }

    impl ToolExecutor for FixtureExecutor<'_> {
        type Error = local_ai_store::EvidenceError;

        fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
            let evidence_sha256 = if self.retain_evidence {
                Some(
                    self.evidence
                        .put_bytes(&serde_json::to_vec(&self.output).expect("fixture JSON"))?
                        .sha256,
                )
            } else {
                None
            };
            Ok(ActionObservation {
                action_id: proposal.action_id,
                status: self.status,
                summary: "fixture observation".into(),
                output: self.output.clone(),
                evidence_sha256,
            })
        }
    }

    fn grant() -> CapabilityGrant {
        CapabilityGrant {
            name: CapabilityName::parse("fixture.execute").expect("capability"),
            scope: ResourceScope::Exact(
                ResourceId::parse("workspace:verification-fixture").expect("resource"),
            ),
            budget: GrantBudget::default(),
        }
    }

    fn controller(path: &std::path::Path) -> Controller {
        Controller::new(
            Ledger::open(path, 1).expect("ledger"),
            CapabilitySet::new([grant()]),
            ProducerIdentity {
                adapter: "verification-fixture".into(),
                implementation_version: "1".into(),
                locality: Locality::SameProcess,
                egress_policy: EgressPolicy::Offline,
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_action(
        controller: &mut Controller,
        evidence: &EvidenceStore,
        session_id: SessionId,
        correlation_id: CorrelationId,
        action_kind: &str,
        output: Value,
        status: ActionStatus,
        retain_evidence: bool,
        occurred_at_ms: i64,
    ) -> ActionId {
        let action_id = ActionId::new();
        let proposal = ActionProposal {
            action_id,
            session_id,
            correlation_id,
            idempotency_key: IdempotencyKey::new(),
            retry_safety: RetrySafety::Idempotent,
            action_kind: action_kind.into(),
            required_grant: grant(),
            input: json!({"fixture": action_kind}),
        };
        let mut executor = FixtureExecutor {
            evidence,
            status,
            output,
            retain_evidence,
        };
        controller
            .run(&proposal, &mut executor, occurred_at_ms)
            .expect("settle fixture action");
        action_id
    }

    fn identity(candidate_id: ActionId, candidate_tree: &str) -> Value {
        json!({
            "candidate_id": candidate_id,
            "base_commit": "a".repeat(40),
            "base_tree": "b".repeat(40),
            "candidate_tree": candidate_tree,
            "candidate_commit": "d".repeat(40),
        })
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exact_durable_actions_build_one_ordered_bundle() {
        let directory = tempfile::tempdir().expect("directory");
        let evidence = EvidenceStore::open(directory.path().join("evidence")).expect("evidence");
        let mut controller = controller(&directory.path().join("ledger.db"));
        let session_id = SessionId::new();
        let correlation_id = CorrelationId::new();
        let candidate_id = ActionId::new();
        let candidate_tree = "c".repeat(40);
        let seal = run_action(
            &mut controller,
            &evidence,
            session_id,
            correlation_id,
            WORKSPACE_CANDIDATE_SEAL_TOOL,
            identity(candidate_id, &candidate_tree),
            ActionStatus::Passed,
            true,
            10,
        );
        let pre = run_action(
            &mut controller,
            &evidence,
            session_id,
            correlation_id,
            WORKSPACE_CANDIDATE_ATTEST_TOOL,
            identity(candidate_id, &candidate_tree),
            ActionStatus::Passed,
            true,
            20,
        );
        let verification = run_action(
            &mut controller,
            &evidence,
            session_id,
            correlation_id,
            "cargo.test",
            json!({"passed": true}),
            ActionStatus::Passed,
            true,
            30,
        );
        let post = run_action(
            &mut controller,
            &evidence,
            session_id,
            correlation_id,
            WORKSPACE_CANDIDATE_ATTEST_TOOL,
            identity(candidate_id, &candidate_tree),
            ActionStatus::Passed,
            true,
            40,
        );
        let manager = CandidateVerificationManager::new(controller.ledger(), &evidence);
        let expectation = VerificationActionExpectation {
            action_id: verification,
            action_kind: "cargo.test".into(),
        };
        let receipt = manager
            .build_bundle(
                seal,
                pre,
                std::slice::from_ref(&expectation),
                post,
                Sha256Digest::hash(b"plan"),
                50,
            )
            .expect("verification bundle");
        assert_eq!(receipt.bundle.candidate_id, candidate_id);
        assert_eq!(receipt.bundle.verification_actions.len(), 1);
        evidence
            .verify(receipt.bundle_sha256)
            .expect("bundle evidence");

        assert!(matches!(
            manager.build_bundle(
                seal,
                post,
                std::slice::from_ref(&expectation),
                pre,
                Sha256Digest::hash(b"plan"),
                51,
            ),
            Err(CandidateVerificationError::InvalidActionOrder)
        ));
        assert!(matches!(
            manager.build_bundle(
                seal,
                pre,
                &[VerificationActionExpectation {
                    action_id: verification,
                    action_kind: "wrong.test".into(),
                }],
                post,
                Sha256Digest::hash(b"plan"),
                52,
            ),
            Err(CandidateVerificationError::ActionRequestMismatch { .. })
        ));
        assert!(matches!(
            manager.build_bundle(
                seal,
                pre,
                &[VerificationActionExpectation {
                    action_id: pre,
                    action_kind: WORKSPACE_CANDIDATE_ATTEST_TOOL.into(),
                }],
                post,
                Sha256Digest::hash(b"plan"),
                53,
            ),
            Err(CandidateVerificationError::DuplicateAction { .. })
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn failed_missing_evidence_and_mismatched_identity_never_bundle() {
        let directory = tempfile::tempdir().expect("directory");
        let evidence = EvidenceStore::open(directory.path().join("evidence")).expect("evidence");
        let mut controller = controller(&directory.path().join("ledger.db"));
        let session_id = SessionId::new();
        let correlation_id = CorrelationId::new();
        let candidate_id = ActionId::new();
        let tree = "c".repeat(40);
        let seal = run_action(
            &mut controller,
            &evidence,
            session_id,
            correlation_id,
            WORKSPACE_CANDIDATE_SEAL_TOOL,
            identity(candidate_id, &tree),
            ActionStatus::Passed,
            true,
            10,
        );
        let pre = run_action(
            &mut controller,
            &evidence,
            session_id,
            correlation_id,
            WORKSPACE_CANDIDATE_ATTEST_TOOL,
            identity(candidate_id, &tree),
            ActionStatus::Passed,
            true,
            20,
        );
        let failed = run_action(
            &mut controller,
            &evidence,
            session_id,
            correlation_id,
            "cargo.test",
            json!({"passed": false}),
            ActionStatus::Failed,
            true,
            30,
        );
        let no_evidence = run_action(
            &mut controller,
            &evidence,
            session_id,
            correlation_id,
            "cargo.clippy",
            json!({"passed": true}),
            ActionStatus::Passed,
            false,
            31,
        );
        let post = run_action(
            &mut controller,
            &evidence,
            session_id,
            correlation_id,
            WORKSPACE_CANDIDATE_ATTEST_TOOL,
            identity(candidate_id, &"e".repeat(40)),
            ActionStatus::Passed,
            true,
            40,
        );
        {
            let manager = CandidateVerificationManager::new(controller.ledger(), &evidence);
            assert!(matches!(
                manager.build_bundle(
                    seal,
                    pre,
                    &[VerificationActionExpectation {
                        action_id: failed,
                        action_kind: "cargo.test".into(),
                    }],
                    post,
                    Sha256Digest::hash(b"plan"),
                    50,
                ),
                Err(CandidateVerificationError::CandidateIdentityMismatch)
            ));
        }

        let matching_post = run_action(
            &mut controller,
            &evidence,
            session_id,
            correlation_id,
            WORKSPACE_CANDIDATE_ATTEST_TOOL,
            identity(candidate_id, &tree),
            ActionStatus::Passed,
            true,
            41,
        );
        let manager = CandidateVerificationManager::new(controller.ledger(), &evidence);
        assert!(matches!(
            manager.build_bundle(
                seal,
                pre,
                &[VerificationActionExpectation {
                    action_id: failed,
                    action_kind: "cargo.test".into(),
                }],
                matching_post,
                Sha256Digest::hash(b"plan"),
                51,
            ),
            Err(CandidateVerificationError::ActionDidNotPass { .. })
        ));
        assert!(matches!(
            manager.build_bundle(
                seal,
                pre,
                &[VerificationActionExpectation {
                    action_id: no_evidence,
                    action_kind: "cargo.clippy".into(),
                }],
                matching_post,
                Sha256Digest::hash(b"plan"),
                52,
            ),
            Err(CandidateVerificationError::MissingActionEvidence { .. })
        ));
    }
}
