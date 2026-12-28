use crate::{
    ClaimApplicability, ContextScope, RetrievalDomain, RetrievalHit, RetrievalQuery, SourceType,
};
use local_ai_core::{EventId, Sha256Digest};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Controller policy for deterministic fusion of several independently ranked
/// retrieval angles.
///
/// Fusion is round-robin by query angle. It never changes an individual
/// query's order, and it records every bounded candidate that was omitted.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetrievalFusionPolicy {
    pub maximum_hits: u32,
    pub maximum_per_exact_source_id: Option<u32>,
}

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RetrievalExclusionReason {
    DuplicateRevision,
    ExactSourceLimit,
    GlobalLimit,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetrievalCandidateRef {
    pub query_ordinal: u32,
    pub query_rank: u32,
    pub domain: RetrievalDomain,
    pub stable_id: String,
    pub version: u64,
    pub integrity_sha256: local_ai_core::Sha256Digest,
    pub source_handles: Vec<RetrievalSourceHandle>,
}

/// Non-content handle proving which exact source revisions support one
/// bounded retrieval candidate.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetrievalSourceHandle {
    pub source_type: SourceType,
    pub source_id: String,
    pub source_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetrievalSelection {
    pub candidate: RetrievalCandidateRef,
    pub merged_rank: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetrievalExclusion {
    pub candidate: RetrievalCandidateRef,
    pub reason: RetrievalExclusionReason,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FusedRetrieval {
    pub hits: Vec<RetrievalHit>,
    pub selections: Vec<RetrievalSelection>,
    pub exclusions: Vec<RetrievalExclusion>,
}

/// Exact receipt for rebuilding the two derived FTS5 projections from the
/// immutable version and current-head tables.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SearchProjectionRebuildReceipt {
    pub operation_id: EventId,
    pub occurred_at_ms: i64,
    pub memory_rows: u64,
    pub knowledge_rows: u64,
    pub memory_before_sha256: Sha256Digest,
    pub knowledge_before_sha256: Sha256Digest,
    pub memory_after_sha256: Sha256Digest,
    pub knowledge_after_sha256: Sha256Digest,
    pub integrity_sha256: Sha256Digest,
}

/// Several independently bounded query angles that must be retrieved and
/// fused into one append-only audit receipt.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetrievalAuditRequest {
    pub audit_id: EventId,
    pub occurred_at_ms: i64,
    pub queries: Vec<RetrievalQuery>,
    pub fusion_policy: RetrievalFusionPolicy,
}

/// Non-content identity and outcome count for one exact query angle.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetrievalAngleAudit {
    pub query_ordinal: u32,
    pub query_sha256: Sha256Digest,
    pub requested_limit: u32,
    pub candidate_count: u32,
}

/// Immutable selection/exclusion receipt. Query text and recalled content are
/// intentionally absent; hashes and exact source handles are retained.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetrievalAudit {
    pub audit_id: EventId,
    pub scope: ContextScope,
    pub applicability: ClaimApplicability,
    pub applicable_at_ms: i64,
    pub include_memory: bool,
    pub include_new_knowledge: bool,
    pub angles: Vec<RetrievalAngleAudit>,
    pub fusion_policy: RetrievalFusionPolicy,
    pub selections: Vec<RetrievalSelection>,
    pub exclusions: Vec<RetrievalExclusion>,
    pub candidate_set_sha256: Sha256Digest,
    pub occurred_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuditedRetrieval {
    pub hits: Vec<RetrievalHit>,
    pub audit: RetrievalAudit,
}

/// Fuse several bounded, independently ranked query results without allowing
/// the first query to consume the entire context frontier.
///
/// Each query may contribute at most one selected hit per round. Duplicate
/// revisions and exact-source caps are skipped within that query's turn, so a
/// duplicate does not forfeit the query angle's opportunity to contribute a
/// different hit. Inputs are not re-ranked and the result is independent of
/// hash-map iteration order.
///
/// # Errors
///
/// Rejects an empty query set, zero bounds, an empty source set, duplicate
/// candidates inside one query result, or a candidate whose identity fields
/// are malformed.
pub fn fuse_retrieval_queries(
    query_hits: &[Vec<RetrievalHit>],
    policy: RetrievalFusionPolicy,
) -> Result<FusedRetrieval, RetrievalFusionError> {
    validate_fusion_input(query_hits, policy)?;
    let mut cursors = vec![0_usize; query_hits.len()];
    let mut selected_identities = BTreeSet::new();
    let mut source_counts = BTreeMap::<String, u32>::new();
    let mut hits = Vec::new();
    let mut selections = Vec::new();
    let mut exclusions = Vec::new();
    let maximum_hits =
        usize::try_from(policy.maximum_hits).map_err(|_| RetrievalFusionError::InvalidPolicy)?;

    while hits.len() < maximum_hits {
        let mut advanced = false;
        for (query_ordinal, candidates) in query_hits.iter().enumerate() {
            if hits.len() == maximum_hits {
                break;
            }
            while let Some(hit) = candidates.get(cursors[query_ordinal]) {
                let query_rank = cursors[query_ordinal];
                cursors[query_ordinal] += 1;
                advanced = true;
                let candidate = candidate_ref(query_ordinal, query_rank, hit)?;
                let identity = candidate_identity(hit);
                if selected_identities.contains(&identity) {
                    exclusions.push(RetrievalExclusion {
                        candidate,
                        reason: RetrievalExclusionReason::DuplicateRevision,
                    });
                    continue;
                }
                if exceeds_exact_source_limit(hit, &source_counts, policy) {
                    exclusions.push(RetrievalExclusion {
                        candidate,
                        reason: RetrievalExclusionReason::ExactSourceLimit,
                    });
                    continue;
                }
                selected_identities.insert(identity);
                for source in &hit.explanation.sources {
                    *source_counts.entry(source.source_id.clone()).or_default() += 1;
                }
                let merged_rank =
                    u32::try_from(hits.len()).map_err(|_| RetrievalFusionError::InvalidPolicy)?;
                selections.push(RetrievalSelection {
                    candidate,
                    merged_rank,
                });
                hits.push(hit.clone());
                break;
            }
        }
        if !advanced {
            break;
        }
    }

    for (query_ordinal, candidates) in query_hits.iter().enumerate() {
        for (query_rank, hit) in candidates.iter().enumerate().skip(cursors[query_ordinal]) {
            exclusions.push(RetrievalExclusion {
                candidate: candidate_ref(query_ordinal, query_rank, hit)?,
                reason: RetrievalExclusionReason::GlobalLimit,
            });
        }
    }
    exclusions.sort_by(|left, right| {
        left.candidate
            .query_ordinal
            .cmp(&right.candidate.query_ordinal)
            .then_with(|| left.candidate.query_rank.cmp(&right.candidate.query_rank))
            .then_with(|| left.reason.cmp(&right.reason))
    });
    Ok(FusedRetrieval {
        hits,
        selections,
        exclusions,
    })
}

fn validate_fusion_input(
    query_hits: &[Vec<RetrievalHit>],
    policy: RetrievalFusionPolicy,
) -> Result<(), RetrievalFusionError> {
    if query_hits.is_empty()
        || policy.maximum_hits == 0
        || policy.maximum_per_exact_source_id == Some(0)
    {
        return Err(RetrievalFusionError::InvalidPolicy);
    }
    for hits in query_hits {
        let mut identities = BTreeSet::new();
        for hit in hits {
            if hit.stable_id.is_empty()
                || hit.version == 0
                || hit.explanation.sources.is_empty()
                || !identities.insert(candidate_identity(hit))
            {
                return Err(RetrievalFusionError::InvalidCandidate);
            }
        }
    }
    Ok(())
}

pub(crate) fn candidate_ref(
    query_ordinal: usize,
    query_rank: usize,
    hit: &RetrievalHit,
) -> Result<RetrievalCandidateRef, RetrievalFusionError> {
    Ok(RetrievalCandidateRef {
        query_ordinal: u32::try_from(query_ordinal)
            .map_err(|_| RetrievalFusionError::InvalidPolicy)?,
        query_rank: u32::try_from(query_rank).map_err(|_| RetrievalFusionError::InvalidPolicy)?,
        domain: hit.explanation.domain,
        stable_id: hit.stable_id.clone(),
        version: hit.version,
        integrity_sha256: hit.integrity_sha256,
        source_handles: hit
            .explanation
            .sources
            .iter()
            .map(|source| RetrievalSourceHandle {
                source_type: source.source_type,
                source_id: source.source_id.clone(),
                source_sha256: source.source_sha256,
            })
            .collect(),
    })
}

fn candidate_identity(hit: &RetrievalHit) -> (RetrievalDomain, String, u64) {
    (hit.explanation.domain, hit.stable_id.clone(), hit.version)
}

fn exceeds_exact_source_limit(
    hit: &RetrievalHit,
    source_counts: &BTreeMap<String, u32>,
    policy: RetrievalFusionPolicy,
) -> bool {
    let Some(limit) = policy.maximum_per_exact_source_id else {
        return false;
    };
    hit.explanation.sources.iter().any(|source| {
        source_counts
            .get(&source.source_id)
            .copied()
            .unwrap_or_default()
            >= limit
    })
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum RetrievalFusionError {
    #[error("retrieval fusion policy is invalid")]
    InvalidPolicy,
    #[error("retrieval fusion candidate is invalid or duplicated inside one query")]
    InvalidCandidate,
}

#[cfg(test)]
mod tests {
    use super::{
        RetrievalExclusionReason, RetrievalFusionError, RetrievalFusionPolicy,
        fuse_retrieval_queries,
    };
    use crate::{
        ClaimApplicability, ContextScope, MemoryAuthority, MemoryKind, RecordSource,
        RetrievalDomain, RetrievalExplanation, RetrievalHit, SourceType,
    };
    use local_ai_core::{OwnerId, Sha256Digest};

    fn hit(id: &str, source: &str) -> RetrievalHit {
        RetrievalHit {
            stable_id: id.into(),
            version: 1,
            kind: MemoryKind::Fact,
            content: format!("content-{id}"),
            authority: MemoryAuthority::ControllerObserved,
            integrity_sha256: Sha256Digest::hash(id.as_bytes()),
            explanation: RetrievalExplanation {
                domain: RetrievalDomain::Memory,
                scope_kind: None,
                matched_scope: ContextScope {
                    owner_id: OwnerId::from_uuid(uuid::Uuid::from_u128(1)),
                    profile_id: None,
                    project_id: None,
                    conversation_id: None,
                },
                matched_applicability: ClaimApplicability::default(),
                sources: vec![RecordSource {
                    source_type: SourceType::ControllerEvidence,
                    source_id: source.into(),
                    source_sha256: Sha256Digest::hash(source.as_bytes()),
                    provenance: "fixture".into(),
                }],
                derivation: None,
                rank_micros: 0,
                scope_distance: 0,
                observed_at_ms: 1,
                valid_from_ms: None,
                valid_until_ms: None,
                advisory_only: true,
            },
        }
    }

    #[test]
    fn round_robin_preserves_each_query_order_and_records_global_limit() {
        let fused = fuse_retrieval_queries(
            &[
                vec![hit("a1", "a"), hit("a2", "a2"), hit("a3", "a3")],
                vec![hit("b1", "b"), hit("b2", "b2"), hit("b3", "b3")],
                vec![hit("c1", "c"), hit("c2", "c2"), hit("c3", "c3")],
            ],
            RetrievalFusionPolicy {
                maximum_hits: 6,
                maximum_per_exact_source_id: None,
            },
        )
        .expect("fusion");
        assert_eq!(
            fused
                .hits
                .iter()
                .map(|item| item.stable_id.as_str())
                .collect::<Vec<_>>(),
            ["a1", "b1", "c1", "a2", "b2", "c2"]
        );
        assert_eq!(fused.selections.len(), 6);
        assert_eq!(fused.exclusions.len(), 3);
        assert!(
            fused
                .exclusions
                .iter()
                .all(|item| item.reason == RetrievalExclusionReason::GlobalLimit)
        );
    }

    #[test]
    fn duplicate_and_exact_source_limit_do_not_forfeit_an_angle_turn() {
        let fused = fuse_retrieval_queries(
            &[
                vec![hit("shared", "source-shared"), hit("a2", "source-a")],
                vec![
                    hit("shared", "source-shared"),
                    hit("blocked", "source-shared"),
                    hit("b3", "source-b"),
                ],
            ],
            RetrievalFusionPolicy {
                maximum_hits: 3,
                maximum_per_exact_source_id: Some(1),
            },
        )
        .expect("fusion");
        assert_eq!(
            fused
                .hits
                .iter()
                .map(|item| item.stable_id.as_str())
                .collect::<Vec<_>>(),
            ["shared", "b3", "a2"]
        );
        assert!(fused.exclusions.iter().any(|item| {
            item.candidate.stable_id == "shared"
                && item.reason == RetrievalExclusionReason::DuplicateRevision
        }));
        assert!(fused.exclusions.iter().any(|item| {
            item.candidate.stable_id == "blocked"
                && item.reason == RetrievalExclusionReason::ExactSourceLimit
        }));
    }

    #[test]
    fn malformed_policy_and_in_query_duplicates_fail_closed() {
        assert_eq!(
            fuse_retrieval_queries(
                &[vec![hit("a", "a")]],
                RetrievalFusionPolicy {
                    maximum_hits: 0,
                    maximum_per_exact_source_id: None,
                },
            ),
            Err(RetrievalFusionError::InvalidPolicy)
        );
        assert_eq!(
            fuse_retrieval_queries(
                &[vec![hit("a", "a"), hit("a", "a")]],
                RetrievalFusionPolicy {
                    maximum_hits: 2,
                    maximum_per_exact_source_id: None,
                },
            ),
            Err(RetrievalFusionError::InvalidCandidate)
        );
    }
}
