use crate::{RetrievalDomain, RetrievalHit};
use local_ai_core::Sha256Digest;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

const MAX_CLAIMS: usize = 64;
const MAX_CLAIM_BYTES: usize = 16 * 1024;
const MAX_CITATIONS_PER_CLAIM: usize = 16;

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SupportedClaimDraft {
    pub text: String,
    pub evidence_indices: Vec<u32>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GroundedAnswerDraft {
    pub claims: Vec<SupportedClaimDraft>,
    pub abstained: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BoundClaimSource {
    pub evidence_index: u32,
    pub domain: RetrievalDomain,
    pub stable_id: String,
    pub version: u64,
    pub integrity_sha256: Sha256Digest,
    pub content_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BoundSupportedClaim {
    pub text: String,
    pub sources: Vec<BoundClaimSource>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimSupportAuthority {
    AdvisorySourceBindingOnlySemanticEntailmentUnverified,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimCompletionAuthority {
    None,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimSupportReceipt {
    pub claims: Vec<BoundSupportedClaim>,
    pub abstained: bool,
    pub selected_evidence_set_sha256: Sha256Digest,
    pub support_authority: ClaimSupportAuthority,
    pub completion_authority: ClaimCompletionAuthority,
    pub integrity_sha256: Sha256Digest,
}

/// Bind every model-authored answer claim to the exact retrieved records that
/// were actually supplied. This proves source selection and current bytes, not
/// semantic entailment; an independent evaluator must still check whether the
/// cited text supports the claim.
///
/// # Errors
///
/// Rejects an inconsistent abstention, empty/oversized/duplicated claims,
/// missing/duplicated/out-of-range citations, malformed selected records, or
/// serialization failure.
pub fn bind_claim_support(
    draft: &GroundedAnswerDraft,
    selected: &[RetrievalHit],
) -> Result<ClaimSupportReceipt, ClaimSupportError> {
    validate_answer_shape(draft, selected)?;
    let claims = draft
        .claims
        .iter()
        .map(|claim| bind_claim(claim, selected))
        .collect::<Result<Vec<_>, _>>()?;
    let selected_evidence_set_sha256 = digest_selected_evidence(selected)?;
    let mut receipt = ClaimSupportReceipt {
        claims,
        abstained: draft.abstained,
        selected_evidence_set_sha256,
        support_authority:
            ClaimSupportAuthority::AdvisorySourceBindingOnlySemanticEntailmentUnverified,
        completion_authority: ClaimCompletionAuthority::None,
        integrity_sha256: Sha256Digest::hash(&[]),
    };
    receipt.integrity_sha256 = digest_receipt(&receipt)?;
    Ok(receipt)
}

fn validate_answer_shape(
    draft: &GroundedAnswerDraft,
    selected: &[RetrievalHit],
) -> Result<(), ClaimSupportError> {
    if draft.claims.len() > MAX_CLAIMS
        || draft.abstained != draft.claims.is_empty()
        || selected.len() > 128
    {
        return Err(ClaimSupportError::InvalidAnswer);
    }
    let mut claims = BTreeSet::new();
    for claim in &draft.claims {
        if claim.text.trim().is_empty()
            || claim.text.len() > MAX_CLAIM_BYTES
            || claim.evidence_indices.is_empty()
            || claim.evidence_indices.len() > MAX_CITATIONS_PER_CLAIM
            || !claim
                .evidence_indices
                .windows(2)
                .all(|pair| pair[0] < pair[1])
            || !claims.insert(claim.text.trim())
        {
            return Err(ClaimSupportError::InvalidAnswer);
        }
    }
    Ok(())
}

fn bind_claim(
    claim: &SupportedClaimDraft,
    selected: &[RetrievalHit],
) -> Result<BoundSupportedClaim, ClaimSupportError> {
    let sources = claim
        .evidence_indices
        .iter()
        .map(|index| {
            let hit = selected
                .get(usize::try_from(*index).map_err(|_| ClaimSupportError::InvalidCitation)?)
                .ok_or(ClaimSupportError::InvalidCitation)?;
            if hit.stable_id.trim().is_empty() || hit.version == 0 || !hit.explanation.advisory_only
            {
                return Err(ClaimSupportError::InvalidSelectedEvidence);
            }
            Ok(BoundClaimSource {
                evidence_index: *index,
                domain: hit.explanation.domain,
                stable_id: hit.stable_id.clone(),
                version: hit.version,
                integrity_sha256: hit.integrity_sha256,
                content_sha256: Sha256Digest::hash(hit.content.as_bytes()),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(BoundSupportedClaim {
        text: claim.text.trim().to_owned(),
        sources,
    })
}

fn digest_selected_evidence(selected: &[RetrievalHit]) -> Result<Sha256Digest, ClaimSupportError> {
    let identity = selected
        .iter()
        .enumerate()
        .map(|(index, hit)| -> Result<_, ClaimSupportError> {
            Ok((
                u32::try_from(index).map_err(|_| ClaimSupportError::InvalidSelectedEvidence)?,
                hit.explanation.domain,
                hit.stable_id.as_str(),
                hit.version,
                hit.integrity_sha256,
                Sha256Digest::hash(hit.content.as_bytes()),
            ))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Sha256Digest::hash(&serde_json::to_vec(&identity)?))
}

fn digest_receipt(receipt: &ClaimSupportReceipt) -> Result<Sha256Digest, ClaimSupportError> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(&(
        "local-ai-claim-support-v1",
        &receipt.claims,
        receipt.abstained,
        receipt.selected_evidence_set_sha256,
        receipt.support_authority,
        receipt.completion_authority,
    ))?))
}

#[derive(Debug, Error)]
pub enum ClaimSupportError {
    #[error("grounded answer shape is invalid")]
    InvalidAnswer,
    #[error("claim citation is invalid")]
    InvalidCitation,
    #[error("selected evidence is malformed or not advisory")]
    InvalidSelectedEvidence,
    #[error("claim-support serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
}
