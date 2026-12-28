//! Retained evidence when optional memory maintenance cannot fit its input.

use super::{
    ContextCompileError, CumulativeBackgroundContextRequest, CumulativeModelTurnSettings,
    CumulativePlatformError, CumulativeQueuedModelTurnReceipt, CumulativeToolCatalog,
    EvidenceStore, GoalPlanStartReceipt, ModelMemoryMaintenanceKind, OwnerId, Sha256Digest,
    put_evidence_json,
};
use serde::{Deserialize, Serialize};

/// Preparation does not imply inference. Capacity refusal leaves the current
/// summary, source history, scheduler and model permit unchanged. A curator
/// also releases its unqueued source claim before returning a refusal.
#[derive(Debug)]
pub enum CumulativeMemoryMaintenancePreparation {
    NotDue,
    Queued(Box<CumulativeQueuedModelTurnReceipt>),
    InputCapacityExceeded(Box<CumulativeMemoryMaintenanceInputCapacityReceipt>),
}

impl CumulativeMemoryMaintenancePreparation {
    pub(super) fn into_queued(
        self,
    ) -> Result<Option<CumulativeQueuedModelTurnReceipt>, CumulativePlatformError> {
        match self {
            Self::NotDue => Ok(None),
            Self::Queued(queued) => Ok(Some(*queued)),
            Self::InputCapacityExceeded(receipt) => {
                let observation = receipt.observation;
                Err(ContextCompileError::RequiredContextOverflow {
                    stable_id: observation.stable_id,
                    observed_tokens: observation.observed_tokens,
                    maximum_tokens: observation.maximum_tokens,
                }
                .into())
            }
        }
    }
}

/// Exact inputs and the configured counter's refusal, before any model turn
/// is queued. The retained work contains the complete unmodified source.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeMemoryMaintenanceInputCapacityObservation {
    pub version: u16,
    pub kind: ModelMemoryMaintenanceKind,
    pub owner_id: OwnerId,
    pub context_request_sha256: Sha256Digest,
    pub settings_sha256: Sha256Digest,
    pub goal_plan_sha256: Sha256Digest,
    pub catalog_receipt_sha256: Sha256Digest,
    pub work_evidence_sha256: Sha256Digest,
    pub stable_id: String,
    pub observed_tokens: u32,
    pub maximum_tokens: u32,
    pub observed_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeMemoryMaintenanceInputCapacityReceipt {
    pub observation: CumulativeMemoryMaintenanceInputCapacityObservation,
    pub evidence_sha256: Sha256Digest,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn retain_input_capacity<T: Serialize>(
    evidence: &EvidenceStore,
    owner_id: OwnerId,
    request: &CumulativeBackgroundContextRequest,
    settings: &CumulativeModelTurnSettings,
    catalog: &CumulativeToolCatalog,
    active: &GoalPlanStartReceipt,
    kind: ModelMemoryMaintenanceKind,
    work: &T,
    stable_id: String,
    observed_tokens: u32,
    maximum_tokens: u32,
) -> Result<CumulativeMemoryMaintenanceInputCapacityReceipt, CumulativePlatformError> {
    let observation = CumulativeMemoryMaintenanceInputCapacityObservation {
        version: 1,
        kind,
        owner_id,
        context_request_sha256: put_evidence_json(evidence, request)?.sha256,
        settings_sha256: put_evidence_json(evidence, settings)?.sha256,
        goal_plan_sha256: put_evidence_json(evidence, active)?.sha256,
        catalog_receipt_sha256: put_evidence_json(evidence, catalog.receipt())?.sha256,
        work_evidence_sha256: put_evidence_json(evidence, work)?.sha256,
        stable_id,
        observed_tokens,
        maximum_tokens,
        observed_at_ms: settings.queued_at_ms,
    };
    let evidence_sha256 = put_evidence_json(evidence, &observation)?.sha256;
    Ok(CumulativeMemoryMaintenanceInputCapacityReceipt {
        observation,
        evidence_sha256,
    })
}
