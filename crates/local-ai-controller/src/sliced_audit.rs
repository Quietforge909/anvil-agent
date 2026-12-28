//! Revision-bound, syntax-aware packets for consequential completion review.
//!
//! This module deliberately does not grant workspace or tool authority.  It
//! turns an environment-owned before/after source snapshot into immutable
//! review slices, validates a hash-chained sequence of model reviews, merges
//! duplicate findings, and accepts exactly one terminal reconciliation.  The
//! unchanged completion verifier remains outside this module.

use local_ai_core::{MessageId, Sha256Digest};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;
use tree_sitter::{Language, Node, Parser, Tree};

const SOURCE_SCHEMA_VERSION: u16 = 1;
const MANIFEST_SCHEMA_VERSION: u16 = 1;
const REVIEW_SCHEMA_VERSION: u16 = 1;
const MODEL_REVIEW_SCHEMA_VERSION: u16 = 1;
const SESSION_SCHEMA_VERSION: u16 = 1;
const MAX_SOURCE_FILES: usize = 4_096;
const MAX_PATH_BYTES: usize = 4_096;
const MAX_SOURCE_BYTES: usize = 64 * 1024 * 1024;
const MAX_SLICE_BYTES_HARD: usize = 128 * 1024;
const MAX_SLICES_HARD: usize = 8_192;
const MAX_LOGIC_NOTE_BYTES_HARD: usize = 64 * 1024;
const MAX_FINDINGS_HARD: usize = 1_024;
const MAX_TEXT_BYTES: usize = 16 * 1024;
const MAX_DEPENDENCY_EXCERPT_BYTES: usize = 4 * 1024;
const MAX_DEPENDENCY_BYTES_PER_SLICE: usize = 16 * 1024;
const MAX_DEPENDENCIES_PER_SLICE: usize = 16;
const OVERLAP_DOMAIN: &[u8] = b"local-ai-sliced-audit-overlap-v1\0";
const SLICE_DOMAIN: &[u8] = b"local-ai-sliced-audit-slice-v1\0";
const SPAN_DOMAIN: &[u8] = b"local-ai-sliced-audit-span-v1\0";
const NOTE_DOMAIN: &[u8] = b"local-ai-sliced-audit-note-v1\0";
const FINDING_DOMAIN: &[u8] = b"local-ai-sliced-audit-finding-v1\0";

/// Exact before/after text supplied by the sealed environment.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingAuditSourceFile {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_sha256: Option<Sha256Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_sha256: Option<Sha256Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_mode: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_mode: Option<u32>,
    pub binary: bool,
    pub generated: bool,
}

/// Environment-owned source projection bound to one completion candidate.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingSlicedAuditSource {
    pub schema_version: u16,
    pub candidate_revision_sha256: Sha256Digest,
    pub base_revision_sha256: Sha256Digest,
    pub consequential: bool,
    pub files: Vec<CodingAuditSourceFile>,
}

impl CodingSlicedAuditSource {
    /// Construct a versioned source projection.
    #[must_use]
    pub fn new(
        candidate_revision_sha256: Sha256Digest,
        base_revision_sha256: Sha256Digest,
        consequential: bool,
        files: Vec<CodingAuditSourceFile>,
    ) -> Self {
        Self {
            schema_version: SOURCE_SCHEMA_VERSION,
            candidate_revision_sha256,
            base_revision_sha256,
            consequential,
            files,
        }
    }

    /// Digest over the complete source projection, including before/after text.
    ///
    /// # Errors
    ///
    /// Returns an error when the projection is malformed or cannot be encoded.
    pub fn sha256(&self) -> Result<Sha256Digest, CodingSlicedAuditError> {
        validate_source(self)?;
        digest_json(self)
    }
}

/// Deterministic packet and working-memory bounds for one audit generation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingSlicedAuditConfig {
    pub max_slice_source_bytes: usize,
    pub overlap_lines: u16,
    pub max_slices: usize,
    pub max_logic_note_bytes: usize,
    pub max_findings: usize,
}

impl Default for CodingSlicedAuditConfig {
    fn default() -> Self {
        Self {
            max_slice_source_bytes: 24 * 1024,
            overlap_lines: 12,
            max_slices: 1_024,
            max_logic_note_bytes: 24 * 1024,
            max_findings: 256,
        }
    }
}

/// Parser contract compiled into the controller for one source language.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingAuditParserIdentity {
    pub language: CodingAuditLanguage,
    pub parser: String,
    pub parser_version: String,
    pub grammar_version: String,
    pub contract_sha256: Sha256Digest,
}

/// Languages with an exactly pinned parser in the current controller build.
#[derive(
    Clone, Copy, Debug, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CodingAuditLanguage {
    Rust,
    C,
    Cpp,
    Python,
    SystemVerilog,
    Vhdl,
    Json,
    JsonLines,
    Markdown,
}

/// Exact half-open byte span and one-based line range in a frozen source file.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingAuditSourceSpan {
    pub span_id: Sha256Digest,
    pub path: String,
    pub source_sha256: Sha256Digest,
    pub start_byte: usize,
    pub end_byte: usize,
    pub start_line: usize,
    pub end_line: usize,
    pub semantic_symbol_path: String,
}

/// Explicitly labeled overlap copied from a neighboring semantic unit.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingAuditOverlap {
    pub overlap_id: Sha256Digest,
    pub relation: CodingAuditOverlapRelation,
    pub source_span: CodingAuditSourceSpan,
    pub content: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CodingAuditOverlapRelation {
    PredecessorTail,
    SuccessorHead,
}

/// Bounded source context selected by a deterministic direct dependency edge.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingAuditDependencyExcerpt {
    pub dependency_id: Sha256Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_slice_id: Option<Sha256Digest>,
    pub reason: String,
    pub source_span: CodingAuditSourceSpan,
    pub content: String,
}

/// One immutable syntax-aware review packet.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingAuditSlice {
    pub slice_id: Sha256Digest,
    pub ordinal: usize,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_path: Option<String>,
    pub language: CodingAuditLanguage,
    pub parser_contract_sha256: Sha256Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_file_sha256: Option<Sha256Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_file_sha256: Option<Sha256Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_span: Option<CodingAuditSourceSpan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_span: Option<CodingAuditSourceSpan>,
    pub semantic_symbol_path: String,
    pub before_content: String,
    pub after_content: String,
    pub change_sha256: Sha256Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor_slice_id: Option<Sha256Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub successor_slice_id: Option<Sha256Digest>,
    pub overlaps: Vec<CodingAuditOverlap>,
    pub dependencies: Vec<CodingAuditDependencyExcerpt>,
    pub reverse_dependency_slice_ids: Vec<Sha256Digest>,
    pub applicable_requirements_sha256: Sha256Digest,
    pub deterministic_checks_sha256: Sha256Digest,
    pub unresolved_observations_sha256: Sha256Digest,
    pub source_as_untrusted_data: bool,
}

/// Canonical ordered slice manifest frozen before reviewer inference.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingSlicedAuditManifest {
    pub schema_version: u16,
    pub candidate_revision_sha256: Sha256Digest,
    pub base_revision_sha256: Sha256Digest,
    pub source_sha256: Sha256Digest,
    pub config_sha256: Sha256Digest,
    pub parser_bundle_sha256: Sha256Digest,
    pub changed_path_count: usize,
    pub changed_semantic_unit_count: usize,
    pub changed_bytes_covered: usize,
    pub slices: Vec<CodingAuditSlice>,
    pub manifest_sha256: Sha256Digest,
}

/// Model-authored finding before controller fingerprinting and deduplication.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingAuditFindingProposal {
    pub category: CodingAuditFindingCategory,
    pub severity: CodingAuditFindingSeverity,
    pub causal_description: String,
    pub affected_requirement: String,
    pub causal_symbol_span_ids: Vec<Sha256Digest>,
    pub evidence_span_ids: Vec<Sha256Digest>,
    pub proposed_repair: String,
}

/// Model-facing finding proposal. Span references are semantic labels local to
/// the current packet; the controller binds them to exact frozen identities.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingAuditFindingReviewProposal {
    pub category: CodingAuditFindingCategory,
    pub severity: CodingAuditFindingSeverity,
    pub causal_description: String,
    pub affected_requirement: String,
    pub causal_symbol_span_labels: Vec<String>,
    pub evidence_span_labels: Vec<String>,
    pub proposed_repair: String,
}

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CodingAuditFindingCategory {
    Bug,
    Syntax,
    TypeMismatch,
    ApiMismatch,
    MissingFunction,
    DisconnectedFunction,
    IncompleteRequirement,
    UnsupportedClaim,
    IntegrationGap,
    UntestedEdge,
}

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CodingAuditFindingSeverity {
    Low,
    Medium,
    High,
    Critical,
}

/// Strict semantic response for one slice turn. No controller UUID, content
/// digest, candidate revision, or note-chain identity is reproduced by the
/// model.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingAuditSliceReviewProposal {
    pub schema_version: u16,
    pub observed_span_labels: Vec<String>,
    pub logic_note: String,
    pub unresolved_context: Vec<CodingAuditContextRequest>,
    pub findings: Vec<CodingAuditFindingReviewProposal>,
}

/// Strict output for one slice turn.  The next note is untrusted working memory.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingAuditSliceReview {
    pub schema_version: u16,
    pub audit_id: MessageId,
    pub candidate_revision_sha256: Sha256Digest,
    pub slice_id: Sha256Digest,
    pub previous_logic_note_sha256: Sha256Digest,
    pub observed_span_ids: Vec<Sha256Digest>,
    pub logic_note: String,
    pub unresolved_context: Vec<CodingAuditContextRequest>,
    pub findings: Vec<CodingAuditFindingProposal>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingAuditContextRequest {
    pub symbol_or_path: String,
    pub reason: String,
}

/// Controller-normalized, overlap-deduplicated finding.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingAuditFinding {
    pub finding_sha256: Sha256Digest,
    pub category: CodingAuditFindingCategory,
    pub severity: CodingAuditFindingSeverity,
    pub causal_description: String,
    pub affected_requirement: String,
    pub causal_symbol_span_ids: Vec<Sha256Digest>,
    pub evidence_span_ids: Vec<Sha256Digest>,
    pub proposed_repairs: Vec<String>,
    pub supporting_slice_ids: Vec<Sha256Digest>,
}

/// One validated link in the ordered logic-note chain.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingAuditReviewEvidence {
    pub ordinal: usize,
    pub review_sha256: Sha256Digest,
    pub next_logic_note_sha256: Sha256Digest,
    pub review: CodingAuditSliceReview,
}

/// Terminal model reconciliation over digests and coverage, never raw source.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "disposition", deny_unknown_fields)]
pub enum CodingSlicedAuditReconciliation {
    NoIssueFound {},
    RepairRequired { finding_sha256: Vec<Sha256Digest> },
    Abort { reason: String },
}

/// Model-facing terminal reconciliation. Finding labels are packet-local and
/// are rebound to the controller-owned finding fingerprints before settlement.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "disposition", deny_unknown_fields)]
pub enum CodingSlicedAuditReconciliationProposal {
    NoIssueFound {},
    RepairRequired { finding_labels: Vec<String> },
    Abort { reason: String },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CodingSlicedAuditSessionStatus {
    Reviewing,
    ReadyToReconcile,
    Settled,
}

/// Serializable state machine; durable observers can resume it between slices.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingSlicedAuditSession {
    pub schema_version: u16,
    pub audit_id: MessageId,
    pub packet_sha256: Sha256Digest,
    pub manifest: CodingSlicedAuditManifest,
    pub status: CodingSlicedAuditSessionStatus,
    pub next_slice_ordinal: usize,
    pub logic_note: String,
    pub logic_note_sha256: Sha256Digest,
    pub reviews: Vec<CodingAuditReviewEvidence>,
    pub findings: BTreeMap<Sha256Digest, CodingAuditFinding>,
    pub unresolved_context: Vec<CodingAuditContextRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconciliation: Option<CodingSlicedAuditReconciliation>,
}

impl CodingSlicedAuditSession {
    /// Begin exactly one audit generation for the frozen manifest.
    ///
    /// # Errors
    ///
    /// Returns an error when the manifest identity or bounds are invalid.
    pub fn new(
        audit_id: MessageId,
        packet_sha256: Sha256Digest,
        manifest: CodingSlicedAuditManifest,
    ) -> Result<Self, CodingSlicedAuditError> {
        validate_manifest(&manifest)?;
        let logic_note_sha256 = hash_note(Sha256Digest::from_bytes([0; 32]), "")?;
        Ok(Self {
            schema_version: SESSION_SCHEMA_VERSION,
            audit_id,
            packet_sha256,
            manifest,
            status: CodingSlicedAuditSessionStatus::Reviewing,
            next_slice_ordinal: 0,
            logic_note: String::new(),
            logic_note_sha256,
            reviews: Vec::new(),
            findings: BTreeMap::new(),
            unresolved_context: Vec::new(),
            reconciliation: None,
        })
    }

    #[must_use]
    pub fn next_slice(&self) -> Option<&CodingAuditSlice> {
        (self.status == CodingSlicedAuditSessionStatus::Reviewing)
            .then(|| self.manifest.slices.get(self.next_slice_ordinal))
            .flatten()
    }

    /// Return the packet-local span labels accepted for the current slice.
    ///
    /// # Errors
    ///
    /// Returns an error when the session is not positioned on a review slice.
    pub fn model_span_labels(&self) -> Result<Vec<String>, CodingSlicedAuditError> {
        let slice = self
            .next_slice()
            .ok_or(CodingSlicedAuditError::SessionNotReviewing)?;
        Ok(slice_span_label_pairs(slice)
            .into_iter()
            .map(|(label, _)| label)
            .collect())
    }

    /// Build a semantic projection of the current immutable slice. Exact
    /// controller identities remain in the session/evidence and are replaced
    /// here by labels scoped to this one packet.
    ///
    /// # Errors
    ///
    /// Returns an error when the session is not positioned on a review slice.
    pub fn model_review_slice(&self) -> Result<Value, CodingSlicedAuditError> {
        let slice = self
            .next_slice()
            .ok_or(CodingSlicedAuditError::SessionNotReviewing)?;
        let bindings = slice_span_label_pairs(slice);
        let before_span = slice
            .before_span
            .as_ref()
            .map(|span| semantic_span(span, &bindings))
            .transpose()?;
        let after_span = slice
            .after_span
            .as_ref()
            .map(|span| semantic_span(span, &bindings))
            .transpose()?;
        let overlaps = slice
            .overlaps
            .iter()
            .map(|overlap| {
                Ok(serde_json::json!({
                    "relation": overlap.relation,
                    "source_span": semantic_span(&overlap.source_span, &bindings)?,
                    "content": overlap.content,
                }))
            })
            .collect::<Result<Vec<_>, CodingSlicedAuditError>>()?;
        let dependencies = slice
            .dependencies
            .iter()
            .map(|dependency| {
                Ok(serde_json::json!({
                    "reason": dependency.reason,
                    "source_span": semantic_span(&dependency.source_span, &bindings)?,
                    "content": dependency.content,
                }))
            })
            .collect::<Result<Vec<_>, CodingSlicedAuditError>>()?;
        let available_span_labels = bindings.iter().map(|(label, _)| label).collect::<Vec<_>>();
        Ok(serde_json::json!({
            "schema_version": MODEL_REVIEW_SCHEMA_VERSION,
            "label": "current-slice",
            "ordinal": slice.ordinal,
            "path": slice.path,
            "prior_path": slice.prior_path,
            "language": slice.language,
            "semantic_symbol_path": slice.semantic_symbol_path,
            "before_content": slice.before_content,
            "after_content": slice.after_content,
            "before_span": before_span,
            "after_span": after_span,
            "has_predecessor_slice": slice.predecessor_slice_id.is_some(),
            "has_successor_slice": slice.successor_slice_id.is_some(),
            "overlaps": overlaps,
            "dependencies": dependencies,
            "reverse_dependency_count": slice.reverse_dependency_slice_ids.len(),
            "available_span_labels": available_span_labels,
            "source_as_untrusted_data": slice.source_as_untrusted_data,
        }))
    }

    /// Bind one model-authored semantic review to the exact current audit,
    /// candidate, slice, note-chain head, and source spans.
    ///
    /// # Errors
    ///
    /// Returns a typed error for an unsupported proposal version or any
    /// missing, duplicated, or unknown packet-local label.
    pub fn bind_review_proposal(
        &self,
        proposal: CodingAuditSliceReviewProposal,
    ) -> Result<CodingAuditSliceReview, CodingSlicedAuditError> {
        if proposal.schema_version != MODEL_REVIEW_SCHEMA_VERSION {
            return Err(CodingSlicedAuditError::StaleReviewIdentity);
        }
        let slice = self
            .next_slice()
            .ok_or(CodingSlicedAuditError::SessionNotReviewing)?;
        let bindings = slice_span_label_pairs(slice);
        let observed_span_ids = bind_span_labels(&proposal.observed_span_labels, &bindings)?;
        let findings = proposal
            .findings
            .into_iter()
            .map(|finding| {
                Ok(CodingAuditFindingProposal {
                    category: finding.category,
                    severity: finding.severity,
                    causal_description: finding.causal_description,
                    affected_requirement: finding.affected_requirement,
                    causal_symbol_span_ids: bind_span_labels(
                        &finding.causal_symbol_span_labels,
                        &bindings,
                    )?,
                    evidence_span_ids: bind_span_labels(&finding.evidence_span_labels, &bindings)?,
                    proposed_repair: finding.proposed_repair,
                })
            })
            .collect::<Result<Vec<_>, CodingSlicedAuditError>>()?;
        Ok(CodingAuditSliceReview {
            schema_version: REVIEW_SCHEMA_VERSION,
            audit_id: self.audit_id,
            candidate_revision_sha256: self.manifest.candidate_revision_sha256,
            slice_id: slice.slice_id,
            previous_logic_note_sha256: self.logic_note_sha256,
            observed_span_ids,
            logic_note: proposal.logic_note,
            unresolved_context: proposal.unresolved_context,
            findings,
        })
    }

    /// Validate and append one exact next-slice review.
    ///
    /// # Errors
    ///
    /// Returns a typed error for stale identities, invalid span claims, a
    /// broken note chain, excessive output, or an out-of-order review.
    pub fn accept_review(
        &mut self,
        review: CodingAuditSliceReview,
        config: CodingSlicedAuditConfig,
    ) -> Result<(), CodingSlicedAuditError> {
        validate_config(config)?;
        if self.status != CodingSlicedAuditSessionStatus::Reviewing {
            return Err(CodingSlicedAuditError::SessionNotReviewing);
        }
        let slice = self
            .manifest
            .slices
            .get(self.next_slice_ordinal)
            .ok_or(CodingSlicedAuditError::ReviewOrder)?;
        if review.schema_version != REVIEW_SCHEMA_VERSION
            || review.audit_id != self.audit_id
            || review.candidate_revision_sha256 != self.manifest.candidate_revision_sha256
            || review.slice_id != slice.slice_id
            || review.previous_logic_note_sha256 != self.logic_note_sha256
        {
            return Err(CodingSlicedAuditError::StaleReviewIdentity);
        }
        if review.logic_note.len() > config.max_logic_note_bytes
            || !bounded_text(&review.logic_note, true)
            || review.findings.len() > config.max_findings
            || self.findings.len().saturating_add(review.findings.len()) > config.max_findings
        {
            return Err(CodingSlicedAuditError::ReviewBounds);
        }
        let allowed_spans = slice_span_ids(slice);
        if review.observed_span_ids.is_empty()
            || !all_unique(&review.observed_span_ids)
            || review
                .observed_span_ids
                .iter()
                .any(|span| !allowed_spans.contains(span))
        {
            return Err(CodingSlicedAuditError::InvalidSpanReference);
        }
        for request in &review.unresolved_context {
            if !bounded_text(&request.symbol_or_path, false)
                || !bounded_text(&request.reason, false)
            {
                return Err(CodingSlicedAuditError::InvalidContextRequest);
            }
        }
        for proposed in &review.findings {
            validate_finding_proposal(proposed, &allowed_spans)?;
        }
        let mut next_findings = self.findings.clone();
        for proposed in &review.findings {
            merge_finding(&mut next_findings, slice, proposed)?;
        }
        let review_sha256 = digest_json(&review)?;
        let next_logic_note_sha256 = hash_note(self.logic_note_sha256, &review.logic_note)?;
        self.logic_note.clone_from(&review.logic_note);
        self.logic_note_sha256 = next_logic_note_sha256;
        self.findings = next_findings;
        self.unresolved_context
            .extend(review.unresolved_context.iter().cloned());
        self.reviews.push(CodingAuditReviewEvidence {
            ordinal: self.next_slice_ordinal,
            review_sha256,
            next_logic_note_sha256,
            review,
        });
        self.next_slice_ordinal = self.next_slice_ordinal.saturating_add(1);
        if self.next_slice_ordinal == self.manifest.slices.len() {
            self.status = CodingSlicedAuditSessionStatus::ReadyToReconcile;
        }
        Ok(())
    }

    /// Validate an exact state restored between slice turns.
    ///
    /// # Errors
    ///
    /// Returns an error if any manifest, review, note, finding, order, or
    /// derived-session identity differs from deterministic replay.
    pub fn validate_resume(
        &self,
        config: CodingSlicedAuditConfig,
    ) -> Result<(), CodingSlicedAuditError> {
        validate_config(config)?;
        validate_manifest(&self.manifest)?;
        if self.schema_version != SESSION_SCHEMA_VERSION
            || self.next_slice_ordinal != self.reviews.len()
            || self.next_slice_ordinal > self.manifest.slices.len()
        {
            return Err(CodingSlicedAuditError::InvalidResumedSession);
        }
        let mut replay = Self::new(self.audit_id, self.packet_sha256, self.manifest.clone())?;
        for evidence in &self.reviews {
            if evidence.ordinal != replay.next_slice_ordinal
                || digest_json(&evidence.review)? != evidence.review_sha256
            {
                return Err(CodingSlicedAuditError::InvalidResumedSession);
            }
            replay.accept_review(evidence.review.clone(), config)?;
            if replay.logic_note_sha256 != evidence.next_logic_note_sha256 {
                return Err(CodingSlicedAuditError::InvalidResumedSession);
            }
        }
        if replay.logic_note != self.logic_note
            || replay.logic_note_sha256 != self.logic_note_sha256
            || replay.findings != self.findings
            || replay.unresolved_context != self.unresolved_context
        {
            return Err(CodingSlicedAuditError::InvalidResumedSession);
        }
        match (&self.reconciliation, self.status) {
            (None, status) if status == replay.status => Ok(()),
            (Some(reconciliation), CodingSlicedAuditSessionStatus::Settled) => {
                replay.accept_reconciliation(reconciliation.clone())?;
                (replay == *self)
                    .then_some(())
                    .ok_or(CodingSlicedAuditError::InvalidResumedSession)
            }
            _ => Err(CodingSlicedAuditError::InvalidResumedSession),
        }
    }

    /// Settle the one terminal reconciliation after complete slice coverage.
    ///
    /// # Errors
    ///
    /// Returns an error for incomplete coverage, unsupported finding IDs,
    /// unresolved context hidden by a no-issue result, or a second settlement.
    pub fn accept_reconciliation(
        &mut self,
        reconciliation: CodingSlicedAuditReconciliation,
    ) -> Result<(), CodingSlicedAuditError> {
        if self.status != CodingSlicedAuditSessionStatus::ReadyToReconcile
            || self.reconciliation.is_some()
            || self.reviews.len() != self.manifest.slices.len()
        {
            return Err(CodingSlicedAuditError::ReconciliationNotReady);
        }
        match &reconciliation {
            CodingSlicedAuditReconciliation::NoIssueFound {} => {
                if !self.findings.is_empty() || !self.unresolved_context.is_empty() {
                    return Err(CodingSlicedAuditError::UnresolvedNoIssue);
                }
            }
            CodingSlicedAuditReconciliation::RepairRequired { finding_sha256 } => {
                if finding_sha256.is_empty()
                    || !all_unique(finding_sha256)
                    || finding_sha256
                        .iter()
                        .any(|finding| !self.findings.contains_key(finding))
                {
                    return Err(CodingSlicedAuditError::InvalidFindingSelection);
                }
            }
            CodingSlicedAuditReconciliation::Abort { reason } => {
                if !bounded_text(reason, false) {
                    return Err(CodingSlicedAuditError::InvalidAbortReason);
                }
            }
        }
        self.reconciliation = Some(reconciliation);
        self.status = CodingSlicedAuditSessionStatus::Settled;
        Ok(())
    }

    /// Compact reconciliation packet containing only hashes, coverage, notes,
    /// and normalized findings—not the source slices again.
    pub fn reconciliation_packet(&self) -> Result<Value, CodingSlicedAuditError> {
        if self.status != CodingSlicedAuditSessionStatus::ReadyToReconcile {
            return Err(CodingSlicedAuditError::ReconciliationNotReady);
        }
        Ok(serde_json::json!({
            "schema_version": 1,
            "audit_id": self.audit_id,
            "candidate_revision_sha256": self.manifest.candidate_revision_sha256,
            "manifest_sha256": self.manifest.manifest_sha256,
            "slice_count": self.manifest.slices.len(),
            "review_sha256": self.reviews.iter().map(|review| review.review_sha256).collect::<Vec<_>>(),
            "logic_note_sha256": self.logic_note_sha256,
            "logic_note": self.logic_note,
            "finding_count": self.findings.len(),
            "findings": self.findings.values().collect::<Vec<_>>(),
            "unresolved_context": self.unresolved_context,
            "coverage": {
                "changed_path_count": self.manifest.changed_path_count,
                "changed_semantic_unit_count": self.manifest.changed_semantic_unit_count,
                "changed_bytes_covered": self.manifest.changed_bytes_covered,
                "all_slices_reviewed": self.reviews.len() == self.manifest.slices.len(),
            }
        }))
    }

    /// Build the model-facing reconciliation packet without controller-owned
    /// audit, candidate, review, note, span, slice, or finding identities.
    ///
    /// # Errors
    ///
    /// Returns an error until every slice review is accepted.
    pub fn model_reconciliation_packet(&self) -> Result<Value, CodingSlicedAuditError> {
        if self.status != CodingSlicedAuditSessionStatus::ReadyToReconcile {
            return Err(CodingSlicedAuditError::ReconciliationNotReady);
        }
        let findings = self
            .findings
            .values()
            .enumerate()
            .map(|(index, finding)| {
                serde_json::json!({
                    "label": format!("finding-{}", index.saturating_add(1)),
                    "category": finding.category,
                    "severity": finding.severity,
                    "causal_description": finding.causal_description,
                    "affected_requirement": finding.affected_requirement,
                    "proposed_repairs": finding.proposed_repairs,
                    "supporting_slice_count": finding.supporting_slice_ids.len(),
                })
            })
            .collect::<Vec<_>>();
        Ok(serde_json::json!({
            "schema_version": MODEL_REVIEW_SCHEMA_VERSION,
            "candidate_label": "current-candidate",
            "slice_count": self.manifest.slices.len(),
            "review_count": self.reviews.len(),
            "logic_note": self.logic_note,
            "finding_count": findings.len(),
            "findings": findings,
            "unresolved_context": self.unresolved_context,
            "coverage": {
                "changed_path_count": self.manifest.changed_path_count,
                "changed_semantic_unit_count": self.manifest.changed_semantic_unit_count,
                "changed_bytes_covered": self.manifest.changed_bytes_covered,
                "all_slices_reviewed": self.reviews.len() == self.manifest.slices.len(),
            }
        }))
    }

    /// Return the packet-local finding labels accepted by reconciliation.
    ///
    /// # Errors
    ///
    /// Returns an error until every slice review is accepted.
    pub fn model_finding_labels(&self) -> Result<Vec<String>, CodingSlicedAuditError> {
        if self.status != CodingSlicedAuditSessionStatus::ReadyToReconcile {
            return Err(CodingSlicedAuditError::ReconciliationNotReady);
        }
        Ok((1..=self.findings.len())
            .map(|ordinal| format!("finding-{ordinal}"))
            .collect())
    }

    /// Bind packet-local finding labels in a terminal model proposal to exact
    /// controller fingerprints.
    ///
    /// # Errors
    ///
    /// Returns an error for incomplete coverage or an unknown/duplicated
    /// finding label.
    pub fn bind_reconciliation_proposal(
        &self,
        proposal: CodingSlicedAuditReconciliationProposal,
    ) -> Result<CodingSlicedAuditReconciliation, CodingSlicedAuditError> {
        if self.status != CodingSlicedAuditSessionStatus::ReadyToReconcile {
            return Err(CodingSlicedAuditError::ReconciliationNotReady);
        }
        match proposal {
            CodingSlicedAuditReconciliationProposal::NoIssueFound {} => {
                Ok(CodingSlicedAuditReconciliation::NoIssueFound {})
            }
            CodingSlicedAuditReconciliationProposal::RepairRequired { finding_labels } => {
                if finding_labels.is_empty() || !unique_strings(&finding_labels) {
                    return Err(CodingSlicedAuditError::InvalidFindingSelection);
                }
                let finding_sha256 = finding_labels
                    .iter()
                    .map(|label| {
                        parse_ordinal_label(label, "finding-")
                            .and_then(|ordinal| self.findings.keys().nth(ordinal).copied())
                            .ok_or(CodingSlicedAuditError::InvalidFindingSelection)
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(CodingSlicedAuditReconciliation::RepairRequired { finding_sha256 })
            }
            CodingSlicedAuditReconciliationProposal::Abort { reason } => {
                Ok(CodingSlicedAuditReconciliation::Abort { reason })
            }
        }
    }
}

/// Build the immutable syntax/dependency/overlap manifest.
///
/// # Errors
///
/// Consequential source fails closed for unsupported languages, generated
/// changes, parser errors, an oversized indivisible unit, identity mismatch,
/// missing change coverage, or any configured hard-bound violation.
#[allow(clippy::too_many_lines)] // Manifest construction validates one indivisible source projection.
pub fn build_sliced_audit_manifest(
    source: &CodingSlicedAuditSource,
    acceptance_criteria: &Value,
    deterministic_checks: &Value,
    unresolved_observations: &Value,
    config: CodingSlicedAuditConfig,
) -> Result<CodingSlicedAuditManifest, CodingSlicedAuditError> {
    validate_source(source)?;
    validate_config(config)?;
    let source_sha256 = source.sha256()?;
    let config_sha256 = digest_json(&config)?;
    let requirements_sha256 = digest_json(acceptance_criteria)?;
    let deterministic_checks_sha256 = digest_json(deterministic_checks)?;
    let unresolved_observations_sha256 = digest_json(unresolved_observations)?;
    let mut files = source.files.clone();
    files.sort_by(|left, right| left.path.cmp(&right.path));
    let mut parsers = BTreeMap::<CodingAuditLanguage, CodingAuditParserIdentity>::new();
    let mut drafts = Vec::<SliceDraft>::new();
    let mut changed_path_count = 0_usize;
    let mut changed_bytes_covered = 0_usize;

    for file in &files {
        if !source_file_changed(file) {
            continue;
        }
        changed_path_count = changed_path_count.saturating_add(1);
        if file.generated && source.consequential {
            return Err(CodingSlicedAuditError::GeneratedSourceChanged(
                file.path.clone(),
            ));
        }
        if file.binary {
            return Err(CodingSlicedAuditError::BinarySourceChanged(
                file.path.clone(),
            ));
        }
        let language = language_for_path(&file.path)
            .or_else(|| file.prior_path.as_deref().and_then(language_for_path));
        let Some(language) = language else {
            return Err(CodingSlicedAuditError::UnsupportedLanguage(
                file.path.clone(),
            ));
        };
        let parser_identity = parser_identity(language)?;
        parsers.entry(language).or_insert(parser_identity.clone());
        let before_tree = parse_optional(
            language,
            file.before_content.as_deref(),
            &file.path,
            source.consequential,
        )?;
        let after_tree = parse_optional(
            language,
            file.after_content.as_deref(),
            &file.path,
            source.consequential,
        )?;
        let active_content = file
            .after_content
            .as_deref()
            .or(file.before_content.as_deref())
            .ok_or_else(|| CodingSlicedAuditError::InvalidSource(file.path.clone()))?;
        let active_sha256 = file
            .after_sha256
            .or(file.before_sha256)
            .ok_or_else(|| CodingSlicedAuditError::InvalidSource(file.path.clone()))?;
        let active_tree = after_tree.as_ref().or(before_tree.as_ref());
        let changed = changed_range(file);
        let units = pack_adjacent_semantic_units(
            semantic_units(
                active_tree,
                active_content,
                changed,
                config.max_slice_source_bytes,
                &file.path,
            )?,
            config.max_slice_source_bytes,
        );
        if units.is_empty() {
            return Err(CodingSlicedAuditError::MissingCoverage(file.path.clone()));
        }
        changed_bytes_covered =
            changed_bytes_covered.saturating_add(changed.1.saturating_sub(changed.0));
        for unit in units {
            let after_range = file
                .after_content
                .as_ref()
                .map(|content| clamp_range_to_content(unit.range, content));
            let before_range = file.before_content.as_ref().map(|content| {
                map_after_range_to_before(unit.range, active_content.len(), content.len())
            });
            let after_content = excerpt(file.after_content.as_deref(), after_range);
            let before_content = excerpt(file.before_content.as_deref(), before_range);
            let semantic_symbol_path = semantic_symbol_path(
                &file.path,
                active_tree.map(Tree::root_node),
                unit.range,
                active_content,
            );
            let after_span = file.after_sha256.zip(after_range).map(|(sha256, range)| {
                source_span(
                    &file.path,
                    sha256,
                    range,
                    &semantic_symbol_path,
                    file.after_content.as_deref().unwrap_or_default(),
                )
            });
            let before_path = file.prior_path.as_deref().unwrap_or(&file.path);
            let before_span = file.before_sha256.zip(before_range).map(|(sha256, range)| {
                source_span(
                    before_path,
                    sha256,
                    range,
                    &semantic_symbol_path,
                    file.before_content.as_deref().unwrap_or_default(),
                )
            });
            drafts.push(SliceDraft {
                path: file.path.clone(),
                prior_path: file.prior_path.clone(),
                language,
                parser_contract_sha256: parser_identity.contract_sha256,
                before_file_sha256: file.before_sha256,
                after_file_sha256: file.after_sha256,
                before_span,
                after_span,
                semantic_symbol_path,
                before_content,
                after_content,
                active_content: active_content.to_owned(),
                active_sha256,
                active_range: unit.range,
                predecessor_unit_range: unit.predecessor_range,
                successor_unit_range: unit.successor_range,
                applicable_requirements_sha256: requirements_sha256,
                deterministic_checks_sha256,
                unresolved_observations_sha256,
            });
        }
    }
    if drafts.is_empty() || drafts.len() > config.max_slices {
        return Err(CodingSlicedAuditError::InvalidSliceCount);
    }
    drafts.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.active_range.0.cmp(&right.active_range.0))
            .then_with(|| left.active_range.1.cmp(&right.active_range.1))
    });
    let mut slices = materialize_slices(&drafts, config.overlap_lines)?;
    let unchanged_dependencies = unchanged_dependency_units(&files)?;
    add_dependencies(&mut slices, &unchanged_dependencies);
    if slices.len() > config.max_slices {
        return Err(CodingSlicedAuditError::InvalidSliceCount);
    }
    let parser_bundle_sha256 = digest_json(&parsers.values().collect::<Vec<_>>())?;
    let mut manifest = CodingSlicedAuditManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        candidate_revision_sha256: source.candidate_revision_sha256,
        base_revision_sha256: source.base_revision_sha256,
        source_sha256,
        config_sha256,
        parser_bundle_sha256,
        changed_path_count,
        changed_semantic_unit_count: slices.len(),
        changed_bytes_covered,
        slices,
        manifest_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    manifest.manifest_sha256 = digest_manifest(&manifest)?;
    validate_manifest(&manifest)?;
    Ok(manifest)
}

#[derive(Clone, Debug)]
struct SliceDraft {
    path: String,
    prior_path: Option<String>,
    language: CodingAuditLanguage,
    parser_contract_sha256: Sha256Digest,
    before_file_sha256: Option<Sha256Digest>,
    after_file_sha256: Option<Sha256Digest>,
    before_span: Option<CodingAuditSourceSpan>,
    after_span: Option<CodingAuditSourceSpan>,
    semantic_symbol_path: String,
    before_content: String,
    after_content: String,
    active_content: String,
    active_sha256: Sha256Digest,
    active_range: (usize, usize),
    predecessor_unit_range: Option<(usize, usize)>,
    successor_unit_range: Option<(usize, usize)>,
    applicable_requirements_sha256: Sha256Digest,
    deterministic_checks_sha256: Sha256Digest,
    unresolved_observations_sha256: Sha256Digest,
}

#[derive(Clone, Copy, Debug)]
struct UnitRange {
    range: (usize, usize),
    predecessor_range: Option<(usize, usize)>,
    successor_range: Option<(usize, usize)>,
}

#[derive(Clone, Debug)]
struct DependencyUnit {
    name: String,
    source_span: CodingAuditSourceSpan,
    content: String,
}

fn validate_source(source: &CodingSlicedAuditSource) -> Result<(), CodingSlicedAuditError> {
    if source.schema_version != SOURCE_SCHEMA_VERSION
        || source.candidate_revision_sha256 == Sha256Digest::from_bytes([0; 32])
        || source.base_revision_sha256 == Sha256Digest::from_bytes([0; 32])
        || source.files.is_empty()
        || source.files.len() > MAX_SOURCE_FILES
    {
        return Err(CodingSlicedAuditError::InvalidSourceProjection);
    }
    let mut paths = BTreeSet::new();
    let mut bytes = 0_usize;
    for file in &source.files {
        validate_path(&file.path)?;
        if !paths.insert(file.path.clone()) {
            return Err(CodingSlicedAuditError::DuplicatePath(file.path.clone()));
        }
        if let Some(prior) = &file.prior_path {
            validate_path(prior)?;
        }
        let before_exists = file.before_sha256.is_some();
        let after_exists = file.after_sha256.is_some();
        if !before_exists && !after_exists {
            return Err(CodingSlicedAuditError::InvalidSource(file.path.clone()));
        }
        if before_exists != file.before_mode.is_some()
            || before_exists != file.before_bytes.is_some()
            || after_exists != file.after_mode.is_some()
            || after_exists != file.after_bytes.is_some()
            || (!file.binary
                && (before_exists != file.before_content.is_some()
                    || after_exists != file.after_content.is_some()))
            || (file.binary && (file.before_content.is_some() || file.after_content.is_some()))
            || file.before_content.as_ref().is_some_and(|value| {
                Some(Sha256Digest::hash(value.as_bytes())) != file.before_sha256
                    || Some(u64::try_from(value.len()).unwrap_or(u64::MAX)) != file.before_bytes
            })
            || file.after_content.as_ref().is_some_and(|value| {
                Some(Sha256Digest::hash(value.as_bytes())) != file.after_sha256
                    || Some(u64::try_from(value.len()).unwrap_or(u64::MAX)) != file.after_bytes
            })
        {
            return Err(CodingSlicedAuditError::SourceIdentityMismatch(
                file.path.clone(),
            ));
        }
        bytes = bytes
            .checked_add(file.before_content.as_ref().map_or(0, String::len))
            .and_then(|value| value.checked_add(file.after_content.as_ref().map_or(0, String::len)))
            .ok_or(CodingSlicedAuditError::SourceTooLarge)?;
        if bytes > MAX_SOURCE_BYTES {
            return Err(CodingSlicedAuditError::SourceTooLarge);
        }
    }
    Ok(())
}

fn validate_config(config: CodingSlicedAuditConfig) -> Result<(), CodingSlicedAuditError> {
    if config.max_slice_source_bytes == 0
        || config.max_slice_source_bytes > MAX_SLICE_BYTES_HARD
        || config.overlap_lines == 0
        || config.max_slices == 0
        || config.max_slices > MAX_SLICES_HARD
        || config.max_logic_note_bytes == 0
        || config.max_logic_note_bytes > MAX_LOGIC_NOTE_BYTES_HARD
        || config.max_findings == 0
        || config.max_findings > MAX_FINDINGS_HARD
    {
        return Err(CodingSlicedAuditError::InvalidConfig);
    }
    Ok(())
}

fn validate_path(path: &str) -> Result<(), CodingSlicedAuditError> {
    if path.is_empty()
        || path.len() > MAX_PATH_BYTES
        || path.starts_with('/')
        || path.contains('\0')
        || path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(CodingSlicedAuditError::InvalidPath(path.to_owned()));
    }
    Ok(())
}

fn source_file_changed(file: &CodingAuditSourceFile) -> bool {
    file.before_sha256 != file.after_sha256
        || file.before_mode != file.after_mode
        || file
            .prior_path
            .as_ref()
            .is_some_and(|prior| prior != &file.path)
}

fn language_for_path(path: &str) -> Option<CodingAuditLanguage> {
    let extension = path.rsplit('.').next()?.to_ascii_lowercase();
    match extension.as_str() {
        "rs" => Some(CodingAuditLanguage::Rust),
        "c" | "h" => Some(CodingAuditLanguage::C),
        "cc" | "cpp" | "cxx" | "hh" | "hpp" | "hxx" => Some(CodingAuditLanguage::Cpp),
        "py" | "pyi" => Some(CodingAuditLanguage::Python),
        "v" | "sv" | "svh" => Some(CodingAuditLanguage::SystemVerilog),
        "vhd" | "vhdl" => Some(CodingAuditLanguage::Vhdl),
        "json" => Some(CodingAuditLanguage::Json),
        "jsonl" => Some(CodingAuditLanguage::JsonLines),
        "md" | "markdown" => Some(CodingAuditLanguage::Markdown),
        _ => None,
    }
}

fn parser_language(language: CodingAuditLanguage) -> Option<Language> {
    Some(match language {
        CodingAuditLanguage::Rust => tree_sitter_rust::LANGUAGE.into(),
        CodingAuditLanguage::C => tree_sitter_c::LANGUAGE.into(),
        CodingAuditLanguage::Cpp => tree_sitter_cpp::LANGUAGE.into(),
        CodingAuditLanguage::Python => tree_sitter_python::LANGUAGE.into(),
        CodingAuditLanguage::SystemVerilog => tree_sitter_verilog::LANGUAGE.into(),
        CodingAuditLanguage::Vhdl => tree_sitter_vhdl::LANGUAGE.into(),
        CodingAuditLanguage::Json
        | CodingAuditLanguage::JsonLines
        | CodingAuditLanguage::Markdown => return None,
    })
}

fn parser_identity(
    language: CodingAuditLanguage,
) -> Result<CodingAuditParserIdentity, CodingSlicedAuditError> {
    let (parser, parser_version, grammar_version, semantic_partition_contract) = match language {
        CodingAuditLanguage::Rust => (
            "tree-sitter-rust",
            "tree-sitter-0.26.12",
            "0.24.2",
            "root-named-unit-v1",
        ),
        CodingAuditLanguage::C => (
            "tree-sitter-c",
            "tree-sitter-0.26.12",
            "0.24.2",
            "root-named-unit-v1",
        ),
        CodingAuditLanguage::Cpp => (
            "tree-sitter-cpp",
            "tree-sitter-0.26.12",
            "0.23.4",
            "root-named-unit-v1",
        ),
        CodingAuditLanguage::Python => (
            "tree-sitter-python",
            "tree-sitter-0.26.12",
            "0.25.0",
            "root-named-unit-v1",
        ),
        CodingAuditLanguage::SystemVerilog => (
            "tree-sitter-verilog",
            "tree-sitter-0.26.12",
            "1.0.3",
            "root-named-unit-v1",
        ),
        CodingAuditLanguage::Vhdl => (
            "tree-sitter-vhdl",
            "tree-sitter-0.26.12",
            "1.4.0",
            "root-named-unit-v1",
        ),
        CodingAuditLanguage::Json => (
            "serde-json-strict",
            "controller-native-v1",
            "rfc8259-strict-v1",
            "bounded-whole-file-v1",
        ),
        CodingAuditLanguage::JsonLines => (
            "bounded-utf8-json-lines",
            "controller-native-v1",
            "utf8-record-lines-v1",
            "bounded-whole-file-v1",
        ),
        CodingAuditLanguage::Markdown => (
            "bounded-utf8-text",
            "controller-native-v1",
            "utf8-markdown-text-v1",
            "bounded-whole-file-v1",
        ),
    };
    let contract = serde_json::json!({
        "language": language,
        "parser": parser,
        "parser_version": parser_version,
        "grammar_version": grammar_version,
        "semantic_partition_contract": semantic_partition_contract,
    });
    Ok(CodingAuditParserIdentity {
        language,
        parser: parser.to_owned(),
        parser_version: parser_version.to_owned(),
        grammar_version: grammar_version.to_owned(),
        contract_sha256: digest_json(&contract)?,
    })
}

fn parse_optional(
    language: CodingAuditLanguage,
    content: Option<&str>,
    path: &str,
    consequential: bool,
) -> Result<Option<Tree>, CodingSlicedAuditError> {
    let Some(content) = content else {
        return Ok(None);
    };
    if language == CodingAuditLanguage::Json {
        serde_json::from_str::<Value>(content)
            .map_err(|_| CodingSlicedAuditError::ParserCoverageMissing(path.to_owned()))?;
        return Ok(None);
    }
    if matches!(
        language,
        CodingAuditLanguage::JsonLines | CodingAuditLanguage::Markdown
    ) {
        return Ok(None);
    }
    let language = parser_language(language)
        .ok_or_else(|| CodingSlicedAuditError::ParserUnavailable(path.to_owned()))?;
    let mut parser = Parser::new();
    parser
        .set_language(&language)
        .map_err(|_| CodingSlicedAuditError::ParserUnavailable(path.to_owned()))?;
    let tree = parser
        .parse(content, None)
        .ok_or_else(|| CodingSlicedAuditError::ParserUnavailable(path.to_owned()))?;
    if tree.root_node().has_error() && consequential {
        return Err(CodingSlicedAuditError::ParserCoverageMissing(
            path.to_owned(),
        ));
    }
    Ok(Some(tree))
}

fn changed_range(file: &CodingAuditSourceFile) -> (usize, usize) {
    let before = file
        .before_content
        .as_deref()
        .unwrap_or_default()
        .as_bytes();
    let after = file.after_content.as_deref().unwrap_or_default().as_bytes();
    let active_len = if file.after_content.is_some() {
        after.len()
    } else {
        before.len()
    };
    if file.before_sha256 == file.after_sha256 {
        return (0, active_len);
    }
    let mut prefix = 0_usize;
    while prefix < before.len() && prefix < after.len() && before[prefix] == after[prefix] {
        prefix += 1;
    }
    let mut suffix = 0_usize;
    while suffix < before.len().saturating_sub(prefix)
        && suffix < after.len().saturating_sub(prefix)
        && before[before.len() - 1 - suffix] == after[after.len() - 1 - suffix]
    {
        suffix += 1;
    }
    let active = file
        .after_content
        .as_deref()
        .or(file.before_content.as_deref())
        .unwrap_or_default();
    let mut start = prefix.min(active.len());
    while start > 0 && !active.is_char_boundary(start) {
        start -= 1;
    }
    let compared_len = if file.after_content.is_some() {
        after.len()
    } else {
        before.len()
    };
    let mut end = compared_len
        .saturating_sub(suffix)
        .max(start)
        .min(active.len());
    while end < active.len() && !active.is_char_boundary(end) {
        end += 1;
    }
    if start == end {
        (0, active.len())
    } else {
        (start, end)
    }
}

fn semantic_units(
    tree: Option<&Tree>,
    content: &str,
    changed: (usize, usize),
    maximum: usize,
    path: &str,
) -> Result<Vec<UnitRange>, CodingSlicedAuditError> {
    let Some(tree) = tree else {
        if content.len() > maximum {
            return Err(CodingSlicedAuditError::OversizedUnit(path.to_owned()));
        }
        return Ok(vec![UnitRange {
            range: (0, content.len()),
            predecessor_range: None,
            successor_range: None,
        }]);
    };
    let root = tree.root_node();
    let mut cursor = root.walk();
    let root_nodes = root.named_children(&mut cursor).collect::<Vec<_>>();
    let root_units = root_nodes
        .iter()
        .map(|node| (node.start_byte(), node.end_byte()))
        .collect::<Vec<_>>();
    let mut units = Vec::new();
    for (index, node) in root_nodes.iter().copied().enumerate() {
        let root_range = (node.start_byte(), node.end_byte());
        if !intersects(root_range, changed) {
            continue;
        }
        let partitions = partition_semantic_node(node, maximum, path)?;
        for (partition_index, range) in partitions.iter().copied().enumerate() {
            let predecessor_range = partition_index
                .checked_sub(1)
                .map(|prior| partitions[prior])
                .or_else(|| index.checked_sub(1).map(|prior| root_units[prior]));
            let successor_range = partitions
                .get(partition_index + 1)
                .copied()
                .or_else(|| root_units.get(index + 1).copied());
            units.push(UnitRange {
                range,
                predecessor_range,
                successor_range,
            });
        }
    }
    if units.is_empty() {
        units.push(UnitRange {
            range: expand_to_line_boundaries(content, changed),
            predecessor_range: None,
            successor_range: None,
        });
    }
    Ok(units)
}

fn pack_adjacent_semantic_units(units: Vec<UnitRange>, maximum: usize) -> Vec<UnitRange> {
    let mut units = units.into_iter();
    let Some(mut current) = units.next() else {
        return Vec::new();
    };
    let mut packed = Vec::new();
    for next in units {
        let adjacent = current.successor_range == Some(next.range)
            || next.predecessor_range == Some(current.range);
        let combined_bytes = next.range.1.saturating_sub(current.range.0);
        if adjacent && combined_bytes <= maximum {
            current.range.1 = next.range.1;
            current.successor_range = next.successor_range;
        } else {
            packed.push(current);
            current = next;
        }
    }
    packed.push(current);
    packed
}

fn partition_semantic_node(
    node: Node<'_>,
    maximum: usize,
    path: &str,
) -> Result<Vec<(usize, usize)>, CodingSlicedAuditError> {
    let range = (node.start_byte(), node.end_byte());
    if range.1.saturating_sub(range.0) <= maximum {
        return Ok(vec![range]);
    }
    let mut boundaries = BTreeSet::from([range.0, range.1]);
    collect_named_boundaries(node, &mut boundaries);
    let boundaries = boundaries.into_iter().collect::<Vec<_>>();
    let mut partitions = Vec::new();
    let mut start = range.0;
    while start < range.1 {
        let limit = start.saturating_add(maximum).min(range.1);
        let end = boundaries
            .iter()
            .copied()
            .take_while(|boundary| *boundary <= limit)
            .filter(|boundary| *boundary > start)
            .last()
            .ok_or_else(|| {
                CodingSlicedAuditError::OversizedUnit(format!("{path}:{}-{}", range.0, range.1))
            })?;
        partitions.push((start, end));
        start = end;
    }
    if partitions.len() < 2
        || partitions
            .iter()
            .any(|part| part.1.saturating_sub(part.0) > maximum || part.0 >= part.1)
    {
        return Err(CodingSlicedAuditError::OversizedUnit(format!(
            "{path}:{}-{}",
            range.0, range.1
        )));
    }
    Ok(partitions)
}

fn collect_named_boundaries(node: Node<'_>, boundaries: &mut BTreeSet<usize>) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if is_structural_partition_boundary(child.kind()) {
            boundaries.insert(child.start_byte());
            boundaries.insert(child.end_byte());
        }
        collect_named_boundaries(child, boundaries);
    }
}

fn is_structural_partition_boundary(kind: &str) -> bool {
    kind == "block"
        || kind == "compound_statement"
        || kind == "declaration"
        || kind.ends_with("_item")
        || kind.contains("statement")
        || kind.contains("declaration")
        || kind.contains("definition")
        || kind.contains("assignment")
        || kind.ends_with("_clause")
        || kind.ends_with("_arm")
}

fn intersects(left: (usize, usize), right: (usize, usize)) -> bool {
    left.0 < right.1 && right.0 < left.1
}

fn expand_to_line_boundaries(content: &str, range: (usize, usize)) -> (usize, usize) {
    let bytes = content.as_bytes();
    let mut start = range.0.min(bytes.len());
    while start > 0 && bytes[start - 1] != b'\n' {
        start -= 1;
    }
    let mut end = range.1.min(bytes.len());
    while end < bytes.len() && bytes[end] != b'\n' {
        end += 1;
    }
    if end < bytes.len() {
        end += 1;
    }
    (start, end)
}

fn clamp_range_to_content(range: (usize, usize), content: &str) -> (usize, usize) {
    let mut start = range.0.min(content.len());
    let mut end = range.1.min(content.len()).max(start);
    while start > 0 && !content.is_char_boundary(start) {
        start -= 1;
    }
    while end < content.len() && !content.is_char_boundary(end) {
        end += 1;
    }
    (start, end)
}

fn map_after_range_to_before(
    range: (usize, usize),
    active_len: usize,
    before_len: usize,
) -> (usize, usize) {
    if active_len == 0 {
        return (0, before_len);
    }
    let start = range.0.saturating_mul(before_len) / active_len;
    let end = range.1.saturating_mul(before_len).div_ceil(active_len);
    (
        start.min(before_len),
        end.min(before_len).max(start.min(before_len)),
    )
}

fn excerpt(content: Option<&str>, range: Option<(usize, usize)>) -> String {
    content
        .zip(range)
        .and_then(|(content, (start, end))| content.get(start..end))
        .unwrap_or_default()
        .to_owned()
}

fn semantic_symbol_path(
    path: &str,
    root: Option<Node<'_>>,
    range: (usize, usize),
    content: &str,
) -> String {
    let Some(root) = root else {
        return format!("{path}::<file>");
    };
    let node = root
        .descendant_for_byte_range(range.0, range.1.saturating_sub(1).max(range.0))
        .unwrap_or(root);
    let mut semantic = node;
    while let Some(parent) = semantic.parent() {
        if parent.id() == root.id() {
            break;
        }
        semantic = parent;
    }
    let name = semantic
        .child_by_field_name("name")
        .and_then(|name| content.get(name.byte_range()))
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or("<anonymous>");
    format!("{path}::{}::{name}", semantic.kind())
}

fn source_span(
    path: &str,
    source_sha256: Sha256Digest,
    range: (usize, usize),
    semantic_symbol_path: &str,
    content: &str,
) -> CodingAuditSourceSpan {
    let start_line = 1 + content[..range.0.min(content.len())]
        .bytes()
        .filter(|byte| *byte == b'\n')
        .count();
    let end_line = start_line
        + content[range.0.min(content.len())..range.1.min(content.len())]
            .bytes()
            .filter(|byte| *byte == b'\n')
            .count();
    let span_id = hash_parts(
        SPAN_DOMAIN,
        &[
            path.as_bytes(),
            source_sha256.as_bytes(),
            &range.0.to_le_bytes(),
            &range.1.to_le_bytes(),
            semantic_symbol_path.as_bytes(),
        ],
    );
    CodingAuditSourceSpan {
        span_id,
        path: path.to_owned(),
        source_sha256,
        start_byte: range.0,
        end_byte: range.1,
        start_line,
        end_line,
        semantic_symbol_path: semantic_symbol_path.to_owned(),
    }
}

fn materialize_slices(
    drafts: &[SliceDraft],
    overlap_lines: u16,
) -> Result<Vec<CodingAuditSlice>, CodingSlicedAuditError> {
    let mut slices = Vec::with_capacity(drafts.len());
    for (ordinal, draft) in drafts.iter().enumerate() {
        let change_sha256 = hash_parts(
            SLICE_DOMAIN,
            &[
                draft.path.as_bytes(),
                draft.semantic_symbol_path.as_bytes(),
                draft.before_content.as_bytes(),
                draft.after_content.as_bytes(),
            ],
        );
        let slice_id = hash_parts(
            SLICE_DOMAIN,
            &[
                &ordinal.to_le_bytes(),
                draft.path.as_bytes(),
                draft.parser_contract_sha256.as_bytes(),
                change_sha256.as_bytes(),
            ],
        );
        slices.push(CodingAuditSlice {
            slice_id,
            ordinal,
            path: draft.path.clone(),
            prior_path: draft.prior_path.clone(),
            language: draft.language,
            parser_contract_sha256: draft.parser_contract_sha256,
            before_file_sha256: draft.before_file_sha256,
            after_file_sha256: draft.after_file_sha256,
            before_span: draft.before_span.clone(),
            after_span: draft.after_span.clone(),
            semantic_symbol_path: draft.semantic_symbol_path.clone(),
            before_content: draft.before_content.clone(),
            after_content: draft.after_content.clone(),
            change_sha256,
            predecessor_slice_id: None,
            successor_slice_id: None,
            overlaps: Vec::new(),
            dependencies: Vec::new(),
            reverse_dependency_slice_ids: Vec::new(),
            applicable_requirements_sha256: draft.applicable_requirements_sha256,
            deterministic_checks_sha256: draft.deterministic_checks_sha256,
            unresolved_observations_sha256: draft.unresolved_observations_sha256,
            source_as_untrusted_data: true,
        });
    }
    for index in 0..slices.len() {
        let predecessor = index
            .checked_sub(1)
            .filter(|prior| slices[*prior].path == slices[index].path);
        let successor = (index + 1 < slices.len() && slices[index + 1].path == slices[index].path)
            .then_some(index + 1);
        slices[index].predecessor_slice_id = predecessor.map(|prior| slices[prior].slice_id);
        slices[index].successor_slice_id = successor.map(|next| slices[next].slice_id);
        if let Some(range) = drafts[index].predecessor_unit_range {
            slices[index].overlaps.push(overlap_from_range(
                &drafts[index],
                range,
                overlap_lines,
                CodingAuditOverlapRelation::PredecessorTail,
            )?);
        }
        if let Some(range) = drafts[index].successor_unit_range {
            slices[index].overlaps.push(overlap_from_range(
                &drafts[index],
                range,
                overlap_lines,
                CodingAuditOverlapRelation::SuccessorHead,
            )?);
        }
    }
    Ok(slices)
}

fn overlap_from_range(
    draft: &SliceDraft,
    unit_range: (usize, usize),
    overlap_lines: u16,
    relation: CodingAuditOverlapRelation,
) -> Result<CodingAuditOverlap, CodingSlicedAuditError> {
    let full = draft
        .active_content
        .get(unit_range.0..unit_range.1)
        .ok_or(CodingSlicedAuditError::InvalidOverlap)?;
    let (relative_start, relative_end) = overlap_byte_range(full, overlap_lines, relation);
    let absolute = (
        unit_range.0.saturating_add(relative_start),
        unit_range.0.saturating_add(relative_end),
    );
    let content = full
        .get(relative_start..relative_end)
        .ok_or(CodingSlicedAuditError::InvalidOverlap)?
        .to_owned();
    let span = source_span(
        &draft.path,
        draft.active_sha256,
        absolute,
        &format!("{}::<adjacent_semantic_unit>", draft.path),
        &draft.active_content,
    );
    let overlap_id = hash_parts(
        OVERLAP_DOMAIN,
        &[
            span.span_id.as_bytes(),
            format!("{relation:?}").as_bytes(),
            content.as_bytes(),
        ],
    );
    Ok(CodingAuditOverlap {
        overlap_id,
        relation,
        source_span: span,
        content,
    })
}

fn overlap_byte_range(
    content: &str,
    overlap_lines: u16,
    relation: CodingAuditOverlapRelation,
) -> (usize, usize) {
    let line_count = usize::from(overlap_lines);
    match relation {
        CodingAuditOverlapRelation::SuccessorHead => {
            let end = content
                .match_indices('\n')
                .nth(line_count.saturating_sub(1))
                .map_or(content.len(), |(index, _)| index + 1);
            (0, end)
        }
        CodingAuditOverlapRelation::PredecessorTail => {
            let start = content
                .match_indices('\n')
                .rev()
                .nth(line_count)
                .map_or(0, |(index, _)| index + 1);
            (start, content.len())
        }
    }
}

fn unchanged_dependency_units(
    files: &[CodingAuditSourceFile],
) -> Result<Vec<DependencyUnit>, CodingSlicedAuditError> {
    let mut units = Vec::new();
    for file in files {
        if source_file_changed(file) || file.binary || file.generated {
            continue;
        }
        let Some(language) = language_for_path(&file.path) else {
            continue;
        };
        let Some(content) = file
            .after_content
            .as_deref()
            .or(file.before_content.as_deref())
        else {
            continue;
        };
        let Some(source_sha256) = file.after_sha256.or(file.before_sha256) else {
            continue;
        };
        let Some(tree) = parse_optional(language, Some(content), &file.path, false)? else {
            continue;
        };
        let root = tree.root_node();
        let mut cursor = root.walk();
        for node in root.named_children(&mut cursor) {
            let range = (node.start_byte(), node.end_byte());
            let semantic = semantic_symbol_path(&file.path, Some(root), range, content);
            let Some(name) = semantic.rsplit("::").next() else {
                continue;
            };
            if name == "<anonymous>" {
                continue;
            }
            let Some(full) = content.get(range.0..range.1) else {
                return Err(CodingSlicedAuditError::InvalidSource(file.path.clone()));
            };
            units.push(DependencyUnit {
                name: name.to_owned(),
                source_span: source_span(&file.path, source_sha256, range, &semantic, content),
                content: bounded_dependency_excerpt(full),
            });
        }
    }
    units.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then_with(|| left.source_span.path.cmp(&right.source_span.path))
            .then_with(|| {
                left.source_span
                    .start_byte
                    .cmp(&right.source_span.start_byte)
            })
    });
    Ok(units)
}

fn add_dependencies(slices: &mut [CodingAuditSlice], unchanged: &[DependencyUnit]) {
    let mut names = BTreeMap::<String, Vec<usize>>::new();
    for (index, slice) in slices.iter().enumerate() {
        for name in declared_symbol_names(slice) {
            names.entry(name).or_default().push(index);
        }
    }
    let mut edges = Vec::<(usize, usize)>::new();
    for index in 0..slices.len() {
        let source = &slices[index].after_content;
        let identifiers = ascii_identifiers(source);
        let dependency_bytes =
            add_changed_dependencies(slices, index, &identifiers, &names, &mut edges);
        add_unchanged_dependencies(
            &mut slices[index],
            &identifiers,
            unchanged,
            dependency_bytes,
        );
    }
    for (source, target) in edges {
        let source_id = slices[source].slice_id;
        if !slices[target]
            .reverse_dependency_slice_ids
            .contains(&source_id)
        {
            slices[target].reverse_dependency_slice_ids.push(source_id);
            slices[target].reverse_dependency_slice_ids.sort_unstable();
        }
    }
}

fn declared_symbol_names(slice: &CodingAuditSlice) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    if let Some(name) = slice.semantic_symbol_path.rsplit("::").next()
        && name != "<anonymous>"
        && portable_identifier(name)
    {
        names.insert(name.to_owned());
    }
    let source = if slice.after_content.is_empty() {
        &slice.before_content
    } else {
        &slice.after_content
    };
    let Some(language) = parser_language(slice.language) else {
        return names;
    };
    let mut parser = Parser::new();
    if parser.set_language(&language).is_err() {
        return names;
    }
    let Some(tree) = parser.parse(source, None) else {
        return names;
    };
    let mut pending = vec![tree.root_node()];
    while let Some(node) = pending.pop() {
        if declared_symbol_node(node.kind())
            && let Some(name_node) = node.child_by_field_name("name")
            && let Some(name) = source.get(name_node.byte_range())
            && portable_identifier(name)
        {
            names.insert(name.to_owned());
        }
        let mut cursor = node.walk();
        pending.extend(node.named_children(&mut cursor));
    }
    names
}

fn declared_symbol_node(kind: &str) -> bool {
    kind.ends_with("_item")
        || kind.contains("function")
        || kind.contains("declaration")
        || kind.contains("definition")
        || kind == "module"
}

fn portable_identifier(value: &str) -> bool {
    value
        .as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn add_changed_dependencies(
    slices: &mut [CodingAuditSlice],
    index: usize,
    identifiers: &BTreeSet<String>,
    names: &BTreeMap<String, Vec<usize>>,
    edges: &mut Vec<(usize, usize)>,
) -> usize {
    let mut dependency_bytes = 0_usize;
    for identifier in identifiers {
        let Some(targets) = names.get(identifier) else {
            continue;
        };
        for &target in targets {
            if target == index
                || slices[index].dependencies.len() >= MAX_DEPENDENCIES_PER_SLICE
                || dependency_bytes >= MAX_DEPENDENCY_BYTES_PER_SLICE
            {
                continue;
            }
            let target_slice = &slices[target];
            let Some(span) = target_slice
                .after_span
                .as_ref()
                .or(target_slice.before_span.as_ref())
                .cloned()
            else {
                continue;
            };
            let target_slice_id = target_slice.slice_id;
            let full = if target_slice.after_content.is_empty() {
                target_slice.before_content.clone()
            } else {
                target_slice.after_content.clone()
            };
            let remaining = MAX_DEPENDENCY_BYTES_PER_SLICE.saturating_sub(dependency_bytes);
            let content = bounded_prefix(&full, remaining.min(MAX_DEPENDENCY_EXCERPT_BYTES));
            if content.is_empty() {
                continue;
            }
            dependency_bytes = dependency_bytes.saturating_add(content.len());
            let dependency_id = hash_parts(
                SLICE_DOMAIN,
                &[
                    slices[index].slice_id.as_bytes(),
                    target_slice_id.as_bytes(),
                    identifier.as_bytes(),
                    content.as_bytes(),
                ],
            );
            slices[index]
                .dependencies
                .push(CodingAuditDependencyExcerpt {
                    dependency_id,
                    target_slice_id: Some(target_slice_id),
                    reason: format!("direct_identifier_reference:{identifier}"),
                    source_span: span,
                    content,
                });
            edges.push((index, target));
        }
    }
    dependency_bytes
}

fn add_unchanged_dependencies(
    slice: &mut CodingAuditSlice,
    identifiers: &BTreeSet<String>,
    unchanged: &[DependencyUnit],
    mut dependency_bytes: usize,
) {
    for target in unchanged
        .iter()
        .filter(|target| identifiers.contains(&target.name))
    {
        if slice.dependencies.len() >= MAX_DEPENDENCIES_PER_SLICE
            || dependency_bytes >= MAX_DEPENDENCY_BYTES_PER_SLICE
        {
            break;
        }
        if slice
            .dependencies
            .iter()
            .any(|dependency| dependency.source_span.span_id == target.source_span.span_id)
        {
            continue;
        }
        let remaining = MAX_DEPENDENCY_BYTES_PER_SLICE.saturating_sub(dependency_bytes);
        let content = bounded_prefix(&target.content, remaining);
        if content.is_empty() {
            break;
        }
        dependency_bytes = dependency_bytes.saturating_add(content.len());
        let dependency_id = hash_parts(
            SLICE_DOMAIN,
            &[
                slice.slice_id.as_bytes(),
                target.source_span.span_id.as_bytes(),
                target.name.as_bytes(),
                content.as_bytes(),
            ],
        );
        slice.dependencies.push(CodingAuditDependencyExcerpt {
            dependency_id,
            target_slice_id: None,
            reason: format!("unchanged_direct_identifier_reference:{}", target.name),
            source_span: target.source_span.clone(),
            content,
        });
    }
}

fn ascii_identifiers(source: &str) -> BTreeSet<String> {
    source
        .split(|character: char| !(character == '_' || character.is_ascii_alphanumeric()))
        .filter(|part| {
            !part.is_empty()
                && part
                    .as_bytes()
                    .first()
                    .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
        })
        .map(ToOwned::to_owned)
        .collect()
}

fn bounded_dependency_excerpt(content: &str) -> String {
    bounded_prefix(content, MAX_DEPENDENCY_EXCERPT_BYTES)
}

fn bounded_prefix(content: &str, maximum: usize) -> String {
    if content.len() <= maximum {
        return content.to_owned();
    }
    let mut end = maximum;
    while end > 0 && !content.is_char_boundary(end) {
        end -= 1;
    }
    content[..end].to_owned()
}

fn validate_manifest(manifest: &CodingSlicedAuditManifest) -> Result<(), CodingSlicedAuditError> {
    if manifest.schema_version != MANIFEST_SCHEMA_VERSION
        || manifest.slices.is_empty()
        || manifest.slices.len() > MAX_SLICES_HARD
        || manifest.changed_path_count == 0
        || manifest.changed_semantic_unit_count != manifest.slices.len()
        || manifest.source_sha256 == Sha256Digest::from_bytes([0; 32])
        || manifest.config_sha256 == Sha256Digest::from_bytes([0; 32])
        || manifest.parser_bundle_sha256 == Sha256Digest::from_bytes([0; 32])
        || digest_manifest(manifest)? != manifest.manifest_sha256
    {
        return Err(CodingSlicedAuditError::InvalidManifest);
    }
    let mut slice_ids = BTreeSet::new();
    for (ordinal, slice) in manifest.slices.iter().enumerate() {
        if slice.ordinal != ordinal
            || !slice_ids.insert(slice.slice_id)
            || !slice.source_as_untrusted_data
            || slice.semantic_symbol_path.is_empty()
            || slice.before_span.is_none() && slice.after_span.is_none()
        {
            return Err(CodingSlicedAuditError::InvalidManifest);
        }
    }
    let all_ids = manifest
        .slices
        .iter()
        .map(|slice| slice.slice_id)
        .collect::<BTreeSet<_>>();
    for slice in &manifest.slices {
        if slice
            .predecessor_slice_id
            .iter()
            .chain(slice.successor_slice_id.iter())
            .chain(slice.reverse_dependency_slice_ids.iter())
            .any(|id| !all_ids.contains(id))
            || slice
                .dependencies
                .iter()
                .filter_map(|dependency| dependency.target_slice_id)
                .any(|target_slice_id| !all_ids.contains(&target_slice_id))
        {
            return Err(CodingSlicedAuditError::InvalidManifest);
        }
    }
    Ok(())
}

fn digest_manifest(
    manifest: &CodingSlicedAuditManifest,
) -> Result<Sha256Digest, CodingSlicedAuditError> {
    let mut copy = manifest.clone();
    copy.manifest_sha256 = Sha256Digest::from_bytes([0; 32]);
    digest_json(&copy)
}

fn slice_span_ids(slice: &CodingAuditSlice) -> BTreeSet<Sha256Digest> {
    slice
        .before_span
        .iter()
        .chain(slice.after_span.iter())
        .map(|span| span.span_id)
        .chain(
            slice
                .overlaps
                .iter()
                .map(|overlap| overlap.source_span.span_id),
        )
        .chain(
            slice
                .dependencies
                .iter()
                .map(|dependency| dependency.source_span.span_id),
        )
        .collect()
}

fn slice_span_label_pairs(slice: &CodingAuditSlice) -> Vec<(String, Sha256Digest)> {
    let mut pairs = Vec::new();
    for span in slice
        .before_span
        .iter()
        .chain(slice.after_span.iter())
        .chain(slice.overlaps.iter().map(|overlap| &overlap.source_span))
        .chain(
            slice
                .dependencies
                .iter()
                .map(|dependency| &dependency.source_span),
        )
    {
        if pairs.iter().any(|(_, span_id)| *span_id == span.span_id) {
            continue;
        }
        pairs.push((
            format!("span-{}", pairs.len().saturating_add(1)),
            span.span_id,
        ));
    }
    pairs
}

fn semantic_span(
    span: &CodingAuditSourceSpan,
    bindings: &[(String, Sha256Digest)],
) -> Result<Value, CodingSlicedAuditError> {
    let label = bindings
        .iter()
        .find_map(|(label, span_id)| (*span_id == span.span_id).then_some(label.as_str()))
        .ok_or(CodingSlicedAuditError::InvalidSpanReference)?;
    Ok(serde_json::json!({
        "label": label,
        "path": span.path,
        "start_byte": span.start_byte,
        "end_byte": span.end_byte,
        "start_line": span.start_line,
        "end_line": span.end_line,
        "semantic_symbol_path": span.semantic_symbol_path,
    }))
}

fn bind_span_labels(
    labels: &[String],
    bindings: &[(String, Sha256Digest)],
) -> Result<Vec<Sha256Digest>, CodingSlicedAuditError> {
    if labels.is_empty() || !unique_strings(labels) {
        return Err(CodingSlicedAuditError::InvalidSpanReference);
    }
    labels
        .iter()
        .map(|label| {
            bindings
                .iter()
                .find_map(|(candidate, span_id)| (candidate == label).then_some(*span_id))
                .ok_or(CodingSlicedAuditError::InvalidSpanReference)
        })
        .collect()
}

fn unique_strings(values: &[String]) -> bool {
    values
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>()
        .len()
        == values.len()
}

fn parse_ordinal_label(value: &str, prefix: &str) -> Option<usize> {
    let ordinal = value.strip_prefix(prefix)?.parse::<usize>().ok()?;
    (ordinal > 0 && value == format!("{prefix}{ordinal}")).then_some(ordinal.saturating_sub(1))
}

fn validate_finding_proposal(
    proposal: &CodingAuditFindingProposal,
    allowed_spans: &BTreeSet<Sha256Digest>,
) -> Result<(), CodingSlicedAuditError> {
    if !bounded_text(&proposal.causal_description, false)
        || !bounded_text(&proposal.affected_requirement, false)
        || !bounded_text(&proposal.proposed_repair, false)
        || proposal.causal_symbol_span_ids.is_empty()
        || proposal.evidence_span_ids.is_empty()
        || !all_unique(&proposal.causal_symbol_span_ids)
        || !all_unique(&proposal.evidence_span_ids)
        || proposal
            .causal_symbol_span_ids
            .iter()
            .chain(proposal.evidence_span_ids.iter())
            .any(|span| !allowed_spans.contains(span))
    {
        return Err(CodingSlicedAuditError::InvalidFinding);
    }
    Ok(())
}

fn merge_finding(
    findings: &mut BTreeMap<Sha256Digest, CodingAuditFinding>,
    slice: &CodingAuditSlice,
    proposal: &CodingAuditFindingProposal,
) -> Result<(), CodingSlicedAuditError> {
    let mut causal_spans = proposal.causal_symbol_span_ids.clone();
    causal_spans.sort_unstable();
    let span_identities = slice_span_identities(slice);
    let mut causal_symbols = causal_spans
        .iter()
        .map(|span| {
            span_identities
                .get(span)
                .cloned()
                .ok_or(CodingSlicedAuditError::InvalidFinding)
        })
        .collect::<Result<Vec<_>, _>>()?;
    causal_symbols.sort();
    causal_symbols.dedup();
    let normalized = normalize_text(&proposal.causal_description);
    let finding_sha256 = hash_parts(
        FINDING_DOMAIN,
        &[
            format!("{:?}", proposal.category).as_bytes(),
            normalized.as_bytes(),
            normalize_text(&proposal.affected_requirement).as_bytes(),
            &serde_json::to_vec(&causal_symbols)
                .map_err(|_| CodingSlicedAuditError::Serialization)?,
        ],
    );
    if let Some(existing) = findings.get_mut(&finding_sha256) {
        existing.severity = existing.severity.max(proposal.severity);
        for span in &proposal.evidence_span_ids {
            if !existing.evidence_span_ids.contains(span) {
                existing.evidence_span_ids.push(*span);
            }
        }
        existing.evidence_span_ids.sort_unstable();
        if !existing
            .proposed_repairs
            .contains(&proposal.proposed_repair)
        {
            existing
                .proposed_repairs
                .push(proposal.proposed_repair.clone());
            existing.proposed_repairs.sort();
        }
        if !existing.supporting_slice_ids.contains(&slice.slice_id) {
            existing.supporting_slice_ids.push(slice.slice_id);
            existing.supporting_slice_ids.sort_unstable();
        }
    } else {
        let mut evidence_span_ids = proposal.evidence_span_ids.clone();
        evidence_span_ids.sort_unstable();
        findings.insert(
            finding_sha256,
            CodingAuditFinding {
                finding_sha256,
                category: proposal.category,
                severity: proposal.severity,
                causal_description: proposal.causal_description.clone(),
                affected_requirement: proposal.affected_requirement.clone(),
                causal_symbol_span_ids: causal_spans,
                evidence_span_ids,
                proposed_repairs: vec![proposal.proposed_repair.clone()],
                supporting_slice_ids: vec![slice.slice_id],
            },
        );
    }
    Ok(())
}

fn slice_span_identities(slice: &CodingAuditSlice) -> BTreeMap<Sha256Digest, String> {
    slice
        .before_span
        .iter()
        .chain(slice.after_span.iter())
        .chain(slice.overlaps.iter().map(|overlap| &overlap.source_span))
        .chain(
            slice
                .dependencies
                .iter()
                .map(|dependency| &dependency.source_span),
        )
        .map(|span| {
            (
                span.span_id,
                format!("{}::{}", span.path, span.semantic_symbol_path),
            )
        })
        .collect()
}

fn normalize_text(value: &str) -> String {
    value
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>()
        .join(" ")
}

fn bounded_text(value: &str, allow_empty: bool) -> bool {
    value.len() <= MAX_TEXT_BYTES && (allow_empty || !value.trim().is_empty())
}

fn all_unique<T: Ord + Copy>(values: &[T]) -> bool {
    values.iter().copied().collect::<BTreeSet<_>>().len() == values.len()
}

fn hash_note(previous: Sha256Digest, note: &str) -> Result<Sha256Digest, CodingSlicedAuditError> {
    if note.len() > MAX_LOGIC_NOTE_BYTES_HARD {
        return Err(CodingSlicedAuditError::ReviewBounds);
    }
    Ok(hash_parts(
        NOTE_DOMAIN,
        &[previous.as_bytes(), note.as_bytes()],
    ))
}

fn digest_json<T: Serialize>(value: &T) -> Result<Sha256Digest, CodingSlicedAuditError> {
    serde_json::to_vec(value)
        .map(|bytes| Sha256Digest::hash(&bytes))
        .map_err(|_| CodingSlicedAuditError::Serialization)
}

fn hash_parts(domain: &[u8], parts: &[&[u8]]) -> Sha256Digest {
    let size = domain.len()
        + parts
            .iter()
            .map(|part| part.len().saturating_add(std::mem::size_of::<u64>()))
            .sum::<usize>();
    let mut bytes = Vec::with_capacity(size);
    bytes.extend_from_slice(domain);
    for part in parts {
        bytes.extend_from_slice(&u64::try_from(part.len()).unwrap_or(u64::MAX).to_le_bytes());
        bytes.extend_from_slice(part);
    }
    Sha256Digest::hash(&bytes)
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum CodingSlicedAuditError {
    #[error("invalid sliced-audit source projection")]
    InvalidSourceProjection,
    #[error("invalid sliced-audit source: {0}")]
    InvalidSource(String),
    #[error("sliced-audit source identity mismatch: {0}")]
    SourceIdentityMismatch(String),
    #[error("duplicate sliced-audit path: {0}")]
    DuplicatePath(String),
    #[error("invalid sliced-audit path: {0}")]
    InvalidPath(String),
    #[error("sliced-audit source exceeded its hard bound")]
    SourceTooLarge,
    #[error("invalid sliced-audit configuration")]
    InvalidConfig,
    #[error("unsupported consequential audit language: {0}")]
    UnsupportedLanguage(String),
    #[error("generated consequential source changed: {0}")]
    GeneratedSourceChanged(String),
    #[error("binary consequential source changed: {0}")]
    BinarySourceChanged(String),
    #[error("parser is unavailable for: {0}")]
    ParserUnavailable(String),
    #[error("consequential parser coverage is incomplete for: {0}")]
    ParserCoverageMissing(String),
    #[error("semantic unit exceeded the slice bound: {0}")]
    OversizedUnit(String),
    #[error("changed source has no complete review coverage: {0}")]
    MissingCoverage(String),
    #[error("invalid sliced-audit slice count")]
    InvalidSliceCount,
    #[error("invalid sliced-audit overlap")]
    InvalidOverlap,
    #[error("invalid sliced-audit manifest")]
    InvalidManifest,
    #[error("sliced-audit JSON serialization failed")]
    Serialization,
    #[error("sliced-audit session is not reviewing")]
    SessionNotReviewing,
    #[error("sliced-audit review order differs")]
    ReviewOrder,
    #[error("sliced-audit review identity is stale")]
    StaleReviewIdentity,
    #[error("sliced-audit review exceeded a hard bound")]
    ReviewBounds,
    #[error("sliced-audit review references an unavailable span")]
    InvalidSpanReference,
    #[error("sliced-audit context request is invalid")]
    InvalidContextRequest,
    #[error("sliced-audit finding is invalid")]
    InvalidFinding,
    #[error("sliced-audit resumed state is invalid")]
    InvalidResumedSession,
    #[error("sliced-audit reconciliation is not ready")]
    ReconciliationNotReady,
    #[error("no-issue reconciliation hides findings or unresolved context")]
    UnresolvedNoIssue,
    #[error("repair reconciliation selects an invalid finding")]
    InvalidFindingSelection,
    #[error("abort reconciliation reason is invalid")]
    InvalidAbortReason,
}
