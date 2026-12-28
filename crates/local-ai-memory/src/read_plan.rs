use crate::{ClaimApplicability, ContextScope};
use local_ai_core::Sha256Digest;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum MemoryPlane {
    ControllerTask,
    Working,
    Continuation,
    Conversation,
    OwnerProfile,
    Project,
    Experience,
    Procedure,
    NewKnowledge,
    RawSource,
}

impl MemoryPlane {
    const fn controller_exact(self) -> bool {
        matches!(
            self,
            Self::ControllerTask | Self::Working | Self::Continuation
        )
    }

    pub(crate) const fn searchable(self) -> bool {
        !self.controller_exact() && !matches!(self, Self::RawSource)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryReadIntent {
    DirectRecall,
    TemporalUpdate,
    MultiSourceSynthesis,
    Procedure,
    FailureRecovery,
    IndirectConstraint,
    ExternalResearch,
}

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum MemoryBudgetTier {
    Economy,
    Standard,
    Deep,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemorySearchProposal {
    pub plane: MemoryPlane,
    pub query: String,
    #[schemars(range(min = 1))]
    pub maximum_hits: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryReadPlanProposal {
    pub intent: MemoryReadIntent,
    pub tier: MemoryBudgetTier,
    pub searches: Vec<MemorySearchProposal>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryReadPlanPolicy {
    pub maximum_tier: MemoryBudgetTier,
    #[schemars(range(min = 1, max = 16))]
    pub maximum_searches: u32,
    #[schemars(range(min = 1, max = 64))]
    pub maximum_hits_per_search: u32,
    #[schemars(range(min = 1, max = 128))]
    pub maximum_total_hits: u32,
    #[schemars(range(min = 1, max = 2048))]
    pub maximum_query_utf8_bytes: u32,
}

impl MemoryReadPlanPolicy {
    #[must_use]
    pub const fn stage5_v2_default() -> Self {
        Self {
            maximum_tier: MemoryBudgetTier::Deep,
            maximum_searches: 6,
            maximum_hits_per_search: 8,
            maximum_total_hits: 24,
            maximum_query_utf8_bytes: 512,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryReadPlanRequest {
    pub scope: ContextScope,
    pub applicability: ClaimApplicability,
    pub question_sha256: Sha256Digest,
    pub required_planes: Vec<MemoryPlane>,
    pub allowed_search_planes: Vec<MemoryPlane>,
    pub policy: MemoryReadPlanPolicy,
    pub allow_new_knowledge: bool,
    pub allow_raw_source: bool,
    pub occurred_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryReadPlan {
    pub scope: ContextScope,
    pub applicability: ClaimApplicability,
    pub question_sha256: Sha256Digest,
    pub intent: MemoryReadIntent,
    pub tier: MemoryBudgetTier,
    pub required_planes: Vec<MemoryPlane>,
    pub searches: Vec<MemorySearchProposal>,
    pub total_maximum_hits: u32,
    pub occurred_at_ms: i64,
    pub advisory_only: bool,
    pub integrity_sha256: Sha256Digest,
}

/// Validate one model-proposed read route under controller-owned scope and
/// resource ceilings. Exact controller/task planes cannot be model-searched.
///
/// # Errors
///
/// Rejects malformed scope, duplicated or unavailable planes, disallowed
/// external/raw access, duplicate queries, or any tier/query/hit budget excess.
pub fn validate_memory_read_plan(
    request: &MemoryReadPlanRequest,
    proposal: &MemoryReadPlanProposal,
) -> Result<MemoryReadPlan, MemoryReadPlanError> {
    validate_request(request)?;
    if proposal.tier > request.policy.maximum_tier {
        return Err(MemoryReadPlanError::BudgetExceeded);
    }
    let (tier_searches, tier_total_hits) = match proposal.tier {
        MemoryBudgetTier::Economy => (1_u32, 4_u32),
        MemoryBudgetTier::Standard => (4, 16),
        MemoryBudgetTier::Deep => (
            request.policy.maximum_searches,
            request.policy.maximum_total_hits,
        ),
    };
    let maximum_searches = request.policy.maximum_searches.min(tier_searches);
    if proposal.searches.is_empty()
        || u32::try_from(proposal.searches.len())
            .map_err(|_| MemoryReadPlanError::BudgetExceeded)?
            > maximum_searches
    {
        return Err(MemoryReadPlanError::BudgetExceeded);
    }

    let allowed = request
        .allowed_search_planes
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();
    let mut identities = BTreeSet::new();
    let mut total_maximum_hits = 0_u32;
    let mut searches = Vec::with_capacity(proposal.searches.len());
    for search in &proposal.searches {
        let normalized_query = search
            .query
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let query_bytes = u32::try_from(normalized_query.len())
            .map_err(|_| MemoryReadPlanError::InvalidProposal)?;
        if !search.plane.searchable()
            || !allowed.contains(&search.plane)
            || normalized_query.is_empty()
            || query_bytes > request.policy.maximum_query_utf8_bytes
            || search.maximum_hits == 0
            || search.maximum_hits > request.policy.maximum_hits_per_search
            || search.plane == MemoryPlane::NewKnowledge && !request.allow_new_knowledge
            || search.plane == MemoryPlane::RawSource && !request.allow_raw_source
            || !plane_has_scope(search.plane, &request.scope, &request.applicability)
            || !identities.insert((search.plane, normalized_query.clone()))
        {
            return Err(MemoryReadPlanError::InvalidProposal);
        }
        total_maximum_hits = total_maximum_hits
            .checked_add(search.maximum_hits)
            .ok_or(MemoryReadPlanError::BudgetExceeded)?;
        searches.push(MemorySearchProposal {
            plane: search.plane,
            query: normalized_query,
            maximum_hits: search.maximum_hits,
        });
    }
    if total_maximum_hits > request.policy.maximum_total_hits.min(tier_total_hits) {
        return Err(MemoryReadPlanError::BudgetExceeded);
    }

    let mut plan = MemoryReadPlan {
        scope: request.scope.clone(),
        applicability: request.applicability.clone(),
        question_sha256: request.question_sha256,
        intent: proposal.intent,
        tier: proposal.tier,
        required_planes: request.required_planes.clone(),
        searches,
        total_maximum_hits,
        occurred_at_ms: request.occurred_at_ms,
        advisory_only: true,
        integrity_sha256: Sha256Digest::hash(&[]),
    };
    plan.integrity_sha256 = digest_plan(&plan)?;
    Ok(plan)
}

fn validate_request(request: &MemoryReadPlanRequest) -> Result<(), MemoryReadPlanError> {
    if !request.scope.owner_id.is_v7()
        || request.occurred_at_ms < 0
        || request.policy.maximum_searches == 0
        || request.policy.maximum_searches > 16
        || request.policy.maximum_hits_per_search == 0
        || request.policy.maximum_hits_per_search > 64
        || request.policy.maximum_total_hits == 0
        || request.policy.maximum_total_hits > 128
        || request.policy.maximum_query_utf8_bytes == 0
        || request.policy.maximum_query_utf8_bytes > 2_048
        || request.required_planes.is_empty()
    {
        return Err(MemoryReadPlanError::InvalidRequest);
    }
    validate_optional_ids(request)?;
    let required = request
        .required_planes
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();
    let allowed = request
        .allowed_search_planes
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();
    if required.len() != request.required_planes.len()
        || allowed.len() != request.allowed_search_planes.len()
        || required.iter().any(|plane| !plane.controller_exact())
        || allowed.iter().any(|plane| {
            !plane.searchable()
                || *plane == MemoryPlane::NewKnowledge && !request.allow_new_knowledge
                || *plane == MemoryPlane::RawSource && !request.allow_raw_source
                || !plane_has_scope(*plane, &request.scope, &request.applicability)
        })
    {
        return Err(MemoryReadPlanError::InvalidRequest);
    }
    Ok(())
}

fn validate_optional_ids(request: &MemoryReadPlanRequest) -> Result<(), MemoryReadPlanError> {
    if request.scope.profile_id.is_some_and(|value| !value.is_v7())
        || request.scope.project_id.is_some_and(|value| !value.is_v7())
        || request
            .scope
            .conversation_id
            .is_some_and(|value| !value.is_v7())
        || request
            .applicability
            .task_id
            .is_some_and(|value| !value.is_v7())
        || request
            .applicability
            .branch_id
            .is_some_and(|value| !value.is_v7())
        || request
            .applicability
            .workspace_revision
            .as_ref()
            .is_some_and(|value| value.trim().is_empty() || value.len() > 512)
    {
        return Err(MemoryReadPlanError::InvalidRequest);
    }
    Ok(())
}

fn plane_has_scope(
    plane: MemoryPlane,
    scope: &ContextScope,
    applicability: &ClaimApplicability,
) -> bool {
    match plane {
        MemoryPlane::ControllerTask | MemoryPlane::Working => applicability.task_id.is_some(),
        MemoryPlane::Continuation | MemoryPlane::Conversation | MemoryPlane::RawSource => {
            scope.conversation_id.is_some()
        }
        MemoryPlane::OwnerProfile => scope.profile_id.is_some(),
        MemoryPlane::Project => scope.project_id.is_some(),
        MemoryPlane::Experience | MemoryPlane::Procedure => {
            scope.profile_id.is_some()
                || scope.project_id.is_some()
                || scope.conversation_id.is_some()
                || applicability.task_id.is_some()
        }
        MemoryPlane::NewKnowledge => true,
    }
}

fn digest_plan(plan: &MemoryReadPlan) -> Result<Sha256Digest, MemoryReadPlanError> {
    let bytes = serde_json::to_vec(&(
        "local-ai-memory-read-plan-v1",
        &plan.scope,
        &plan.applicability,
        plan.question_sha256,
        plan.intent,
        plan.tier,
        &plan.required_planes,
        &plan.searches,
        plan.total_maximum_hits,
        plan.occurred_at_ms,
        plan.advisory_only,
    ))?;
    Ok(Sha256Digest::hash(&bytes))
}

#[derive(Debug, Error)]
pub enum MemoryReadPlanError {
    #[error("memory read-plan request is invalid")]
    InvalidRequest,
    #[error("memory read-plan proposal is invalid or exceeds its authority")]
    InvalidProposal,
    #[error("memory read-plan budget is exceeded")]
    BudgetExceeded,
    #[error("memory read-plan serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
}
