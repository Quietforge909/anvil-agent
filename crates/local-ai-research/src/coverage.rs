use crate::citation::{AcceptedClaim, ResearchAnswer, ResearchOutcome};
use crate::contract::{
    ResearchContractError, SearchPlan, SearchQuery, SearchRefinementPlan, SourceQuality,
};
use local_ai_core::Sha256Digest;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

const MAX_REQUIREMENTS: usize = 12;
const MAX_REQUIREMENT_ID_BYTES: usize = 64;
const MAX_REQUIREMENT_QUESTION_BYTES: usize = 2 * 1024;
const MAX_DEPENDENCIES: usize = 4;
const MAX_CLAIMS_PER_REQUIREMENT: usize = 32;
const MAX_COVERAGE_ROUNDS: u8 = 4;
const MAX_FOLLOW_UP_QUERIES_PER_ROUND: usize = 2;
const MAX_TOTAL_FOLLOW_UP_QUERIES: u16 = 6;
const MAX_FOLLOW_UP_SEARCH_RESULTS: u16 = 8;

/// Controller-owned bounds for the optional evidence-coverage loop. Time is a
/// transport hang guard elsewhere; research completion is decided from typed
/// requirement coverage and hard call/query limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResearchCoveragePolicy {
    pub max_rounds: u8,
    pub max_total_follow_up_queries: u16,
}

impl ResearchCoveragePolicy {
    pub fn validate(self) -> Result<Self, ResearchCoverageError> {
        if self.max_rounds == 0 || self.max_rounds > MAX_COVERAGE_ROUNDS {
            return Err(ResearchCoverageError::InvalidPolicy(
                "max_rounds must be within 1..=4".into(),
            ));
        }
        if self.max_total_follow_up_queries == 0
            || self.max_total_follow_up_queries > MAX_TOTAL_FOLLOW_UP_QUERIES
        {
            return Err(ResearchCoverageError::InvalidPolicy(
                "max_total_follow_up_queries must be within 1..=6".into(),
            ));
        }
        Ok(self)
    }
}

impl Default for ResearchCoveragePolicy {
    fn default() -> Self {
        Self {
            max_rounds: 3,
            max_total_follow_up_queries: 4,
        }
    }
}

/// One stable question in a coarse-to-fine research graph. Dependencies must
/// refer to earlier requirements, making the supplied order a deterministic
/// topological order rather than a model-controlled scheduler.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResearchRequirement {
    pub requirement_id: String,
    pub question: String,
    #[serde(default)]
    #[schemars(length(max = 4))]
    pub depends_on: Vec<String>,
    #[schemars(range(min = 1, max = 4))]
    pub min_supported_claims: u16,
    #[schemars(range(min = 1, max = 4))]
    pub min_distinct_sources: u16,
    #[schemars(range(min = 0, max = 4))]
    pub min_primary_sources: u16,
    pub accept_explicit_conflict: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResearchCoverageProgram {
    #[schemars(length(min = 1, max = 12))]
    pub requirements: Vec<ResearchRequirement>,
}

impl ResearchCoverageProgram {
    pub fn validate(&self) -> Result<(), ResearchCoverageError> {
        if self.requirements.is_empty() || self.requirements.len() > MAX_REQUIREMENTS {
            return Err(ResearchCoverageError::InvalidProgram(format!(
                "requirements must contain 1..={MAX_REQUIREMENTS} entries"
            )));
        }
        let mut prior = BTreeSet::new();
        for requirement in &self.requirements {
            validate_requirement_id(&requirement.requirement_id)?;
            bounded_nonblank(
                &requirement.question,
                MAX_REQUIREMENT_QUESTION_BYTES,
                "requirement question",
            )?;
            if prior.contains(&requirement.requirement_id) {
                return Err(ResearchCoverageError::InvalidProgram(format!(
                    "duplicate requirement_id {}",
                    requirement.requirement_id
                )));
            }
            if requirement.depends_on.len() > MAX_DEPENDENCIES
                || requirement.depends_on.iter().collect::<BTreeSet<_>>().len()
                    != requirement.depends_on.len()
                || requirement
                    .depends_on
                    .iter()
                    .any(|dependency| !prior.contains(dependency))
            {
                return Err(ResearchCoverageError::InvalidProgram(format!(
                    "requirement {} has duplicate, forward, or unknown dependencies",
                    requirement.requirement_id
                )));
            }
            prior.insert(requirement.requirement_id.clone());
            if !(1..=4).contains(&requirement.min_supported_claims)
                || !(1..=4).contains(&requirement.min_distinct_sources)
                || requirement.min_primary_sources > 4
                || requirement.min_primary_sources > requirement.min_distinct_sources
            {
                return Err(ResearchCoverageError::InvalidProgram(format!(
                    "requirement {} has invalid evidence thresholds",
                    requirement.requirement_id
                )));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResearchClaimAssignment {
    pub requirement_id: String,
    #[schemars(length(max = 32))]
    pub claim_ids: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResearchCoverageQuery {
    pub requirement_id: String,
    pub query: SearchQuery,
}

/// Model proposal over already accepted claims. It can associate claims and
/// propose searches, but cannot declare a requirement complete.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResearchCoverageProposal {
    #[schemars(length(min = 1, max = 12))]
    pub assignments: Vec<ResearchClaimAssignment>,
    #[schemars(length(max = 2))]
    pub follow_up_queries: Vec<ResearchCoverageQuery>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ResearchRequirementStatus {
    Blocked,
    Missing,
    Conflicted,
    Covered,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResearchRequirementCoverage {
    pub requirement_id: String,
    pub status: ResearchRequirementStatus,
    pub accepted_claim_ids: Vec<String>,
    pub distinct_source_ids: Vec<String>,
    pub primary_source_ids: Vec<String>,
    pub conflicting_claim_ids: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ResearchCoverageDecision {
    Complete,
    Continue,
    EvidenceInsufficient,
    BudgetExhausted,
    NoProgress,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResearchCoverageEvaluation {
    pub round: u8,
    pub answer_outcome: ResearchOutcome,
    pub requirements: Vec<ResearchRequirementCoverage>,
    pub accepted_follow_up_plan: SearchRefinementPlan,
    /// Deterministic controller repairs applied to a bounded model proposal.
    /// This keeps harmless shape mistakes out of the correction loop without
    /// hiding them from replay or audit.
    #[serde(default, skip_serializing_if = "normalization_is_empty")]
    pub normalization: ResearchCoverageNormalizationReceipt,
    pub decision: ResearchCoverageDecision,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResearchCoverageNormalizationReceipt {
    pub missing_assignments_added: u16,
    pub duplicate_assignments_merged: u16,
    pub unknown_assignments_dropped: u16,
    pub unknown_claim_ids_dropped: u16,
    pub duplicate_claim_ids_dropped: u16,
    pub follow_up_queries_dropped: u16,
    pub max_results_clamped: u16,
}

fn normalization_is_empty(value: &ResearchCoverageNormalizationReceipt) -> bool {
    value == &ResearchCoverageNormalizationReceipt::default()
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResearchCoverageRoundReceipt {
    pub evaluation: ResearchCoverageEvaluation,
    pub added_source_count: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResearchCoverageReceipt {
    pub policy: ResearchCoveragePolicy,
    pub program: ResearchCoverageProgram,
    pub rounds: Vec<ResearchCoverageRoundReceipt>,
    pub final_decision: ResearchCoverageDecision,
    pub total_follow_up_queries: u16,
    pub integrity_sha256: Sha256Digest,
}

/// Exact controller inputs for one coverage decision.
#[derive(Clone, Copy)]
pub struct ResearchCoverageInput<'a> {
    pub policy: ResearchCoveragePolicy,
    pub program: &'a ResearchCoverageProgram,
    pub proposal: &'a ResearchCoverageProposal,
    pub answer: &'a ResearchAnswer,
    pub source_quality: &'a BTreeMap<String, SourceQuality>,
    pub prior_queries: &'a BTreeSet<String>,
    pub round: u8,
    pub prior_follow_up_query_count: u16,
}

/// Deterministically evaluate one model proposal against claims that already
/// passed citation and independent semantic-support checks.
pub fn evaluate_research_coverage(
    input: ResearchCoverageInput<'_>,
) -> Result<ResearchCoverageEvaluation, ResearchCoverageError> {
    input.policy.validate()?;
    input.program.validate()?;
    if input.round == 0 || input.round > input.policy.max_rounds {
        return Err(ResearchCoverageError::InvalidProposal(
            "coverage round is outside the configured bound".into(),
        ));
    }
    let accepted = input
        .answer
        .claims
        .iter()
        .map(|claim| (claim.claim_id.as_str(), claim))
        .collect::<BTreeMap<_, _>>();
    let conflicting = input
        .answer
        .conflicts
        .iter()
        .flat_map(|conflict| conflict.claim_ids.iter().map(String::as_str))
        .collect::<BTreeSet<_>>();
    let (assignments, mut normalization) =
        normalize_assignments(input.program, input.proposal, &accepted);
    let (statuses, requirements) = evaluate_requirements(
        input.program,
        &assignments,
        &accepted,
        &conflicting,
        input.source_quality,
    )?;
    let complete = requirements
        .iter()
        .all(|coverage| coverage.status == ResearchRequirementStatus::Covered);
    let remaining_query_budget = input
        .policy
        .max_total_follow_up_queries
        .saturating_sub(input.prior_follow_up_query_count);
    let accepted_queries = normalize_follow_up_queries(
        input.proposal,
        &statuses,
        input.prior_queries,
        complete,
        remaining_query_budget,
        &mut normalization,
    );
    let decision = coverage_decision(
        complete,
        input.round,
        input.policy.max_rounds,
        remaining_query_budget,
        accepted_queries.len(),
    );
    let accepted_queries = if decision == ResearchCoverageDecision::Continue {
        accepted_queries
    } else {
        Vec::new()
    };
    Ok(ResearchCoverageEvaluation {
        round: input.round,
        answer_outcome: input.answer.outcome,
        requirements,
        accepted_follow_up_plan: SearchRefinementPlan {
            queries: accepted_queries,
        },
        normalization,
        decision,
    })
}

fn normalize_assignments(
    program: &ResearchCoverageProgram,
    proposal: &ResearchCoverageProposal,
    accepted: &BTreeMap<&str, &AcceptedClaim>,
) -> (
    BTreeMap<String, Vec<String>>,
    ResearchCoverageNormalizationReceipt,
) {
    let known_requirements = program
        .requirements
        .iter()
        .map(|requirement| requirement.requirement_id.as_str())
        .collect::<BTreeSet<_>>();
    let mut assignments = program
        .requirements
        .iter()
        .map(|requirement| (requirement.requirement_id.clone(), Vec::new()))
        .collect::<BTreeMap<_, _>>();
    let mut seen_requirements = BTreeSet::new();
    let mut normalization = ResearchCoverageNormalizationReceipt::default();
    for assignment in &proposal.assignments {
        if !known_requirements.contains(assignment.requirement_id.as_str()) {
            normalization.unknown_assignments_dropped =
                normalization.unknown_assignments_dropped.saturating_add(1);
            continue;
        }
        if !seen_requirements.insert(assignment.requirement_id.as_str()) {
            normalization.duplicate_assignments_merged =
                normalization.duplicate_assignments_merged.saturating_add(1);
        }
        let target = assignments
            .get_mut(&assignment.requirement_id)
            .expect("known requirement was initialized");
        for claim_id in assignment.claim_ids.iter().take(MAX_CLAIMS_PER_REQUIREMENT) {
            if !accepted.contains_key(claim_id.as_str()) {
                normalization.unknown_claim_ids_dropped =
                    normalization.unknown_claim_ids_dropped.saturating_add(1);
            } else if target.contains(claim_id) {
                normalization.duplicate_claim_ids_dropped =
                    normalization.duplicate_claim_ids_dropped.saturating_add(1);
            } else {
                target.push(claim_id.clone());
            }
        }
    }
    normalization.missing_assignments_added = u16::try_from(
        program
            .requirements
            .len()
            .saturating_sub(seen_requirements.len()),
    )
    .unwrap_or(u16::MAX);
    (assignments, normalization)
}

fn evaluate_requirements(
    program: &ResearchCoverageProgram,
    assignments: &BTreeMap<String, Vec<String>>,
    accepted: &BTreeMap<&str, &AcceptedClaim>,
    conflicting: &BTreeSet<&str>,
    source_quality: &BTreeMap<String, SourceQuality>,
) -> Result<
    (
        BTreeMap<String, ResearchRequirementStatus>,
        Vec<ResearchRequirementCoverage>,
    ),
    ResearchCoverageError,
> {
    let mut statuses = BTreeMap::new();
    let mut requirements = Vec::with_capacity(program.requirements.len());
    for requirement in &program.requirements {
        let claim_ids = assignments
            .get(requirement.requirement_id.as_str())
            .ok_or_else(|| {
                ResearchCoverageError::InvalidProposal(format!(
                    "missing assignment for {}",
                    requirement.requirement_id
                ))
            })?;
        let blocked = requirement.depends_on.iter().any(|dependency| {
            statuses.get(dependency) != Some(&ResearchRequirementStatus::Covered)
        });
        let mut source_ids = BTreeSet::new();
        let mut primary_source_ids = BTreeSet::new();
        let mut conflicting_claim_ids = Vec::new();
        for claim_id in claim_ids {
            let claim = accepted
                .get(claim_id.as_str())
                .ok_or_else(|| ResearchCoverageError::InvalidProposal("unknown claim".into()))?;
            if conflicting.contains(claim_id.as_str()) {
                conflicting_claim_ids.push(claim_id.clone());
            }
            for source_id in &claim.source_ids {
                source_ids.insert(source_id.clone());
                if source_quality
                    .get(source_id)
                    .is_some_and(|quality| *quality >= SourceQuality::Primary)
                {
                    primary_source_ids.insert(source_id.clone());
                }
            }
        }
        let thresholds_met = claim_ids.len() >= usize::from(requirement.min_supported_claims)
            && source_ids.len() >= usize::from(requirement.min_distinct_sources)
            && primary_source_ids.len() >= usize::from(requirement.min_primary_sources);
        let status = if blocked {
            ResearchRequirementStatus::Blocked
        } else if !conflicting_claim_ids.is_empty() && !requirement.accept_explicit_conflict {
            ResearchRequirementStatus::Conflicted
        } else if thresholds_met {
            ResearchRequirementStatus::Covered
        } else {
            ResearchRequirementStatus::Missing
        };
        statuses.insert(requirement.requirement_id.clone(), status);
        requirements.push(ResearchRequirementCoverage {
            requirement_id: requirement.requirement_id.clone(),
            status,
            accepted_claim_ids: claim_ids.clone(),
            distinct_source_ids: source_ids.into_iter().collect(),
            primary_source_ids: primary_source_ids.into_iter().collect(),
            conflicting_claim_ids,
        });
    }
    Ok((statuses, requirements))
}

fn normalize_follow_up_queries(
    proposal: &ResearchCoverageProposal,
    statuses: &BTreeMap<String, ResearchRequirementStatus>,
    prior_queries: &BTreeSet<String>,
    complete: bool,
    remaining_query_budget: u16,
    normalization: &mut ResearchCoverageNormalizationReceipt,
) -> Vec<SearchQuery> {
    let mut accepted_queries = Vec::new();
    let mut seen = prior_queries.clone();
    for follow_up in &proposal.follow_up_queries {
        let Some(status) = statuses.get(&follow_up.requirement_id) else {
            normalization.follow_up_queries_dropped =
                normalization.follow_up_queries_dropped.saturating_add(1);
            continue;
        };
        if complete
            || matches!(
                status,
                ResearchRequirementStatus::Covered | ResearchRequirementStatus::Blocked
            )
        {
            normalization.follow_up_queries_dropped =
                normalization.follow_up_queries_dropped.saturating_add(1);
            continue;
        }
        if accepted_queries.len()
            >= MAX_FOLLOW_UP_QUERIES_PER_ROUND.min(usize::from(remaining_query_budget))
        {
            normalization.follow_up_queries_dropped =
                normalization.follow_up_queries_dropped.saturating_add(1);
            continue;
        }
        let mut query = follow_up.query.clone();
        if query.max_results > MAX_FOLLOW_UP_SEARCH_RESULTS {
            query.max_results = MAX_FOLLOW_UP_SEARCH_RESULTS;
            normalization.max_results_clamped = normalization.max_results_clamped.saturating_add(1);
        }
        if (SearchPlan {
            queries: vec![query.clone()],
        })
        .validate()
        .is_err()
        {
            normalization.follow_up_queries_dropped =
                normalization.follow_up_queries_dropped.saturating_add(1);
            continue;
        }
        let normalized = normalized_query(&query.query);
        if !seen.insert(normalized) {
            normalization.follow_up_queries_dropped =
                normalization.follow_up_queries_dropped.saturating_add(1);
            continue;
        }
        accepted_queries.push(query);
    }
    accepted_queries
}

fn coverage_decision(
    complete: bool,
    round: u8,
    max_rounds: u8,
    remaining_query_budget: u16,
    query_count: usize,
) -> ResearchCoverageDecision {
    if complete {
        ResearchCoverageDecision::Complete
    } else if round >= max_rounds || remaining_query_budget == 0 {
        ResearchCoverageDecision::BudgetExhausted
    } else if query_count == 0 {
        ResearchCoverageDecision::EvidenceInsufficient
    } else {
        ResearchCoverageDecision::Continue
    }
}

pub(crate) fn normalized_query(value: &str) -> String {
    value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn validate_requirement_id(value: &str) -> Result<(), ResearchCoverageError> {
    bounded_nonblank(value, MAX_REQUIREMENT_ID_BYTES, "requirement_id")?;
    if !value.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.')
    }) {
        return Err(ResearchCoverageError::InvalidProgram(format!(
            "invalid requirement_id {value}"
        )));
    }
    Ok(())
}

fn bounded_nonblank(
    value: &str,
    maximum: usize,
    field: &'static str,
) -> Result<(), ResearchCoverageError> {
    if value.trim().is_empty() || value.len() > maximum || value.chars().any(char::is_control) {
        return Err(ResearchCoverageError::InvalidProgram(format!(
            "{field} is blank, unbounded, or contains a control character"
        )));
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum ResearchCoverageError {
    #[error("invalid evidence-coverage policy: {0}")]
    InvalidPolicy(String),
    #[error("invalid evidence-coverage program: {0}")]
    InvalidProgram(String),
    #[error("invalid evidence-coverage proposal: {0}")]
    InvalidProposal(String),
    #[error("invalid search query in evidence-coverage proposal: {0}")]
    SearchContract(#[from] ResearchContractError),
}

#[cfg(test)]
mod tests {
    use super::{
        ResearchClaimAssignment, ResearchCoverageDecision, ResearchCoverageInput,
        ResearchCoveragePolicy, ResearchCoverageProgram, ResearchCoverageProposal,
        ResearchCoverageQuery, ResearchRequirement, ResearchRequirementStatus,
        evaluate_research_coverage, normalized_query,
    };
    use crate::citation::{
        AcceptedClaim, ClaimKind, Conflict, EvidenceSupport, ResearchAnswer, ResearchOutcome,
    };
    use crate::contract::{
        SearchCategory, SearchPurpose, SearchQuery, SearchTimeRange, SourceQuality,
    };
    use std::collections::{BTreeMap, BTreeSet};

    fn requirement(
        requirement_id: &str,
        depends_on: Vec<String>,
        accept_explicit_conflict: bool,
    ) -> ResearchRequirement {
        ResearchRequirement {
            requirement_id: requirement_id.into(),
            question: format!("What evidence answers {requirement_id}?"),
            depends_on,
            min_supported_claims: 1,
            min_distinct_sources: 1,
            min_primary_sources: 1,
            accept_explicit_conflict,
        }
    }

    fn claim(claim_id: &str, source_id: &str) -> AcceptedClaim {
        AcceptedClaim {
            claim_id: claim_id.into(),
            text: format!("Supported {claim_id}"),
            kind: ClaimKind::MaterialFact,
            evidence_ids: vec![format!("evidence-{claim_id}")],
            source_ids: vec![source_id.into()],
            citation_suffix: format!("[{claim_id}]"),
            evidence_support: EvidenceSupport::SemanticallyAssessed,
            support_assessor_revision: Some("fixture-assessor".into()),
        }
    }

    fn query(text: &str) -> SearchQuery {
        SearchQuery {
            query: text.into(),
            preferred_domains: Vec::new(),
            max_results: 4,
            purpose: SearchPurpose::OfficialPrimary,
            category: SearchCategory::General,
            time_range: Some(SearchTimeRange::Year),
        }
    }

    #[test]
    fn stable_program_is_topological_and_bounded() {
        ResearchCoverageProgram {
            requirements: vec![
                requirement("regime", Vec::new(), true),
                requirement("sectors", vec!["regime".into()], true),
                requirement("candidates", vec!["sectors".into()], false),
            ],
        }
        .validate()
        .expect("valid coarse-to-fine graph");

        assert!(
            ResearchCoverageProgram {
                requirements: vec![requirement("regime", vec!["regime".into()], true,)],
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn controller_continues_only_for_uncovered_eligible_requirement() {
        let program = ResearchCoverageProgram {
            requirements: vec![
                requirement("regime", Vec::new(), true),
                requirement("sectors", vec!["regime".into()], true),
            ],
        };
        let answer = ResearchAnswer {
            outcome: ResearchOutcome::Partial,
            claims: vec![claim("regime-claim", "source-a")],
            decisions: Vec::new(),
            conflicts: Vec::new(),
            deduplicated_source_count: 1,
        };
        let proposal = ResearchCoverageProposal {
            assignments: vec![
                ResearchClaimAssignment {
                    requirement_id: "regime".into(),
                    claim_ids: vec!["regime-claim".into()],
                },
                ResearchClaimAssignment {
                    requirement_id: "sectors".into(),
                    claim_ids: Vec::new(),
                },
            ],
            follow_up_queries: vec![ResearchCoverageQuery {
                requirement_id: "sectors".into(),
                query: query("official current sector breadth data"),
            }],
        };
        let evaluation = evaluate_research_coverage(ResearchCoverageInput {
            policy: ResearchCoveragePolicy::default(),
            program: &program,
            proposal: &proposal,
            answer: &answer,
            source_quality: &BTreeMap::from([("source-a".into(), SourceQuality::OfficialPrimary)]),
            prior_queries: &BTreeSet::new(),
            round: 1,
            prior_follow_up_query_count: 0,
        })
        .expect("coverage evaluation");
        assert_eq!(evaluation.decision, ResearchCoverageDecision::Continue);
        assert_eq!(
            evaluation.requirements[0].status,
            ResearchRequirementStatus::Covered
        );
        assert_eq!(
            evaluation.requirements[1].status,
            ResearchRequirementStatus::Missing
        );
        assert_eq!(evaluation.accepted_follow_up_plan.queries.len(), 1);
    }

    #[test]
    fn accepted_claims_and_source_authority_decide_completion() {
        let program = ResearchCoverageProgram {
            requirements: vec![requirement("answer", Vec::new(), true)],
        };
        let answer = ResearchAnswer {
            outcome: ResearchOutcome::Complete,
            claims: vec![claim("answer-claim", "source-a")],
            decisions: Vec::new(),
            conflicts: Vec::new(),
            deduplicated_source_count: 1,
        };
        let proposal = ResearchCoverageProposal {
            assignments: vec![ResearchClaimAssignment {
                requirement_id: "answer".into(),
                claim_ids: vec!["answer-claim".into()],
            }],
            follow_up_queries: Vec::new(),
        };
        let evaluation = evaluate_research_coverage(ResearchCoverageInput {
            policy: ResearchCoveragePolicy::default(),
            program: &program,
            proposal: &proposal,
            answer: &answer,
            source_quality: &BTreeMap::from([("source-a".into(), SourceQuality::Primary)]),
            prior_queries: &BTreeSet::new(),
            round: 1,
            prior_follow_up_query_count: 0,
        })
        .expect("complete coverage");
        assert_eq!(evaluation.decision, ResearchCoverageDecision::Complete);
        assert!(evaluation.accepted_follow_up_plan.queries.is_empty());
        assert!(
            serde_json::to_value(&evaluation)
                .expect("serialize evaluation")
                .get("normalization")
                .is_none(),
            "default normalization must stay absent for historical receipt compatibility"
        );
    }

    #[test]
    fn unresolved_conflict_and_duplicate_query_are_safely_normalized() {
        let program = ResearchCoverageProgram {
            requirements: vec![requirement("answer", Vec::new(), false)],
        };
        let answer = ResearchAnswer {
            outcome: ResearchOutcome::Conflicted,
            claims: vec![claim("left", "source-a"), claim("right", "source-b")],
            decisions: Vec::new(),
            conflicts: vec![Conflict {
                claim_key: "answer".into(),
                claim_ids: vec!["left".into(), "right".into()],
                normalized_values: vec!["left".into(), "right".into()],
            }],
            deduplicated_source_count: 2,
        };
        let repeated = "official resolution of conflict";
        let proposal = ResearchCoverageProposal {
            assignments: vec![ResearchClaimAssignment {
                requirement_id: "answer".into(),
                claim_ids: vec!["left".into(), "right".into()],
            }],
            follow_up_queries: vec![ResearchCoverageQuery {
                requirement_id: "answer".into(),
                query: query(repeated),
            }],
        };
        let evaluation = evaluate_research_coverage(ResearchCoverageInput {
            policy: ResearchCoveragePolicy::default(),
            program: &program,
            proposal: &proposal,
            answer: &answer,
            source_quality: &BTreeMap::from([
                ("source-a".into(), SourceQuality::OfficialPrimary),
                ("source-b".into(), SourceQuality::OfficialPrimary),
            ]),
            prior_queries: &BTreeSet::from([normalized_query(repeated)]),
            round: 1,
            prior_follow_up_query_count: 0,
        })
        .expect("duplicate query is dropped rather than causing a correction loop");
        assert_eq!(
            evaluation.decision,
            ResearchCoverageDecision::EvidenceInsufficient
        );
        assert_eq!(evaluation.normalization.follow_up_queries_dropped, 1);
    }

    #[test]
    fn incomplete_oversized_proposal_is_bounded_and_receipted() {
        let program = ResearchCoverageProgram {
            requirements: vec![
                requirement("answer", Vec::new(), true),
                requirement("details", Vec::new(), true),
            ],
        };
        let answer = ResearchAnswer {
            outcome: ResearchOutcome::Partial,
            claims: vec![claim("answer-claim", "source-a")],
            decisions: Vec::new(),
            conflicts: Vec::new(),
            deduplicated_source_count: 1,
        };
        let mut oversized = query("official details");
        oversized.max_results = 20;
        let proposal = ResearchCoverageProposal {
            assignments: vec![ResearchClaimAssignment {
                requirement_id: "answer".into(),
                claim_ids: vec!["answer-claim".into(), "unknown-claim".into()],
            }],
            follow_up_queries: vec![ResearchCoverageQuery {
                requirement_id: "details".into(),
                query: oversized,
            }],
        };
        let evaluation = evaluate_research_coverage(ResearchCoverageInput {
            policy: ResearchCoveragePolicy::default(),
            program: &program,
            proposal: &proposal,
            answer: &answer,
            source_quality: &BTreeMap::from([("source-a".into(), SourceQuality::Primary)]),
            prior_queries: &BTreeSet::new(),
            round: 1,
            prior_follow_up_query_count: 0,
        })
        .expect("controller normalizes bounded model mistakes");
        assert_eq!(evaluation.decision, ResearchCoverageDecision::Continue);
        assert_eq!(evaluation.accepted_follow_up_plan.queries[0].max_results, 8);
        assert_eq!(evaluation.normalization.missing_assignments_added, 1);
        assert_eq!(evaluation.normalization.unknown_claim_ids_dropped, 1);
        assert_eq!(evaluation.normalization.max_results_clamped, 1);
        assert!(
            serde_json::to_value(&evaluation)
                .expect("serialize normalized evaluation")
                .get("normalization")
                .is_some()
        );
    }
}
