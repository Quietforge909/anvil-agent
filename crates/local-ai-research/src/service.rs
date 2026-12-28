use crate::citation::{
    CitationGate, ClaimComparisonCandidate, ClaimComparisonGroup, ClaimProposal,
    ClaimSupportAssessor, ResearchAnswer, ResearchOutcome, apply_comparison_groups,
    comparison_candidates,
};
use crate::contract::{
    DateRequirement, ResearchContractError, ResearchWebRequest, SearchCandidate, SearchPlan,
    SearchPurpose, SearchQuery, SearchRefinementPlan, SourceQuality,
};
use crate::coverage::{
    ResearchCoverageDecision, ResearchCoverageInput, ResearchCoveragePolicy,
    ResearchCoverageProgram, ResearchCoverageProposal, ResearchCoverageReceipt,
    ResearchCoverageRoundReceipt, evaluate_research_coverage, normalized_query,
};
use crate::extract::{
    EvidenceSpan, ExtractError, ExtractedSource, PdfTextExtractor, extract_source,
    extract_source_with_pdf,
};
use crate::fetch::{AddressResolver, BoundedHttpReader, FetchError, FetchResponse, HttpTransport};
use crate::github::{
    RepositoryExplorationOutcome, RepositoryExplorationReceipt, RepositoryTargetOutcome,
    RepositoryTargetReceipt, explore_repository, is_repository_target_candidate,
    resolve_repository_targets,
};
use crate::snapshot::{SnapshotError, SourceSnapshot, retain_snapshot};
use local_ai_core::Sha256Digest;
use local_ai_store::{EvidenceError, EvidenceStore};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use thiserror::Error;
mod youtube_access;

const MAX_ADAPTER_ERROR_BYTES: usize = 4 * 1024;
const MAX_SOURCES_PER_DOMAIN: usize = 2;
const LEGACY_SOURCE_PACKING_REVISION: &str = "query-lane-round-robin-domain-cap-v1";
const SOURCE_PACKING_REVISION: &str = "query-lane-round-robin-query-domain-priority-domain-cap-v2";
const LEGACY_MODEL_EVIDENCE_PACKING_REVISION: &str =
    "query-token-phrase-structured-priority-span-round-robin-v3";
const MODEL_EVIDENCE_PACKING_REVISION: &str =
    "visible-prose-query-phrase-structured-span-round-robin-v4";
const MAX_MODEL_EVIDENCE_JSON_BYTES: usize = 16 * 1024;
const MAX_PHRASE_PRIORITY_SPANS_PER_SOURCE: usize = 5;
const MAX_SCOUT_CHOICES: usize = 8;
pub const MAX_PARALLEL_SOURCE_FETCHES: usize = 3;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResearchSessionCapability {
    pub session_id: String,
    pub public_read_enabled: bool,
    pub expires_at_unix_ms: u64,
}

impl ResearchSessionCapability {
    /// Verify that this exact owner-authorized research session may perform
    /// public reads at `now_unix_ms`.
    pub fn validate_at(&self, now_unix_ms: u64) -> Result<(), ResearchServiceError> {
        if self.session_id.trim().is_empty() || self.session_id.len() > 256 {
            return Err(ResearchServiceError::InvalidSessionCapability);
        }
        if !self.public_read_enabled || self.expires_at_unix_ms < now_unix_ms {
            return Err(ResearchServiceError::NetworkNotAuthorized);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AdapterFailure {
    pub code: String,
    pub message: String,
}

impl AdapterFailure {
    #[must_use]
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    fn validate(&self) -> Result<(), ResearchServiceError> {
        if self.code.trim().is_empty()
            || self.code.len() > 256
            || self.message.len() > MAX_ADAPTER_ERROR_BYTES
        {
            return Err(ResearchServiceError::MalformedAdapterFailure);
        }
        Ok(())
    }
}

/// Replaceable dynamic planner; the controller only validates its output.
pub trait ResearchPlanner {
    fn plan(&self, request: &ResearchWebRequest) -> Result<SearchPlan, AdapterFailure>;

    /// Propose at most one bounded follow-up plan after observing the initial
    /// retained evidence. Static planners remain explicit no-ops.
    fn refine(
        &self,
        _request: &ResearchWebRequest,
        _initial_plan: &SearchPlan,
        _sources: &[ExtractedSource],
    ) -> Result<SearchRefinementPlan, AdapterFailure> {
        Ok(SearchRefinementPlan {
            queries: Vec::new(),
        })
    }

    /// Optionally reduce one retained, controller-ordered candidate set to a
    /// bounded semantic shortlist. Implementations select only supplied
    /// indexes; URL construction and network access remain controller-owned.
    fn scout(
        &self,
        _request: &ResearchWebRequest,
        _phase: ResearchScoutPhase,
        _candidates: &[ResearchScoutCandidate],
    ) -> Result<Option<ResearchScoutSelection>, AdapterFailure> {
        Ok(None)
    }

    /// Optionally decompose a complex owner question into a stable bounded
    /// requirement DAG. Returning `None` keeps the accepted one-refinement
    /// path and performs no additional model work.
    fn coverage_program(
        &self,
        _request: &ResearchWebRequest,
        _initial_plan: &SearchPlan,
    ) -> Result<Option<ResearchCoverageProgram>, AdapterFailure> {
        Ok(None)
    }

    /// Associate independently accepted claims with the stable requirements
    /// and propose at most two searches for uncovered eligible nodes. The Rust
    /// controller, not this proposal, decides coverage and stopping.
    fn assess_coverage(
        &self,
        _request: &ResearchWebRequest,
        _program: &ResearchCoverageProgram,
        _answer: &ResearchAnswer,
        _round: u8,
    ) -> Result<ResearchCoverageProposal, AdapterFailure> {
        Err(AdapterFailure::new(
            "research_coverage_unavailable",
            "planner did not implement evidence coverage",
        ))
    }
}

/// Replaceable semantic shortlist role. A scout ranks existing candidates;
/// it cannot search, fetch, cite, or make final factual decisions.
pub trait ResearchSourceScout {
    fn scout(
        &self,
        request: &ResearchWebRequest,
        phase: ResearchScoutPhase,
        candidates: &[ResearchScoutCandidate],
    ) -> Result<ResearchScoutSelection, AdapterFailure>;
}

/// Keep the established planner/refiner and an independently configured
/// source scout separate, allowing the latter to use a smaller local model.
pub struct ResearchPlannerWithScout<P, S> {
    planner: P,
    scout: S,
}

impl<P, S> ResearchPlannerWithScout<P, S> {
    #[must_use]
    pub const fn new(planner: P, scout: S) -> Self {
        Self { planner, scout }
    }
}

impl<P: ResearchPlanner, S: ResearchSourceScout> ResearchPlanner
    for ResearchPlannerWithScout<P, S>
{
    fn plan(&self, request: &ResearchWebRequest) -> Result<SearchPlan, AdapterFailure> {
        self.planner.plan(request)
    }

    fn refine(
        &self,
        request: &ResearchWebRequest,
        initial_plan: &SearchPlan,
        sources: &[ExtractedSource],
    ) -> Result<SearchRefinementPlan, AdapterFailure> {
        self.planner.refine(request, initial_plan, sources)
    }

    fn scout(
        &self,
        request: &ResearchWebRequest,
        phase: ResearchScoutPhase,
        candidates: &[ResearchScoutCandidate],
    ) -> Result<Option<ResearchScoutSelection>, AdapterFailure> {
        self.scout.scout(request, phase, candidates).map(Some)
    }

    fn coverage_program(
        &self,
        request: &ResearchWebRequest,
        initial_plan: &SearchPlan,
    ) -> Result<Option<ResearchCoverageProgram>, AdapterFailure> {
        self.planner.coverage_program(request, initial_plan)
    }

    fn assess_coverage(
        &self,
        request: &ResearchWebRequest,
        program: &ResearchCoverageProgram,
        answer: &ResearchAnswer,
        round: u8,
    ) -> Result<ResearchCoverageProposal, AdapterFailure> {
        self.planner
            .assess_coverage(request, program, answer, round)
    }
}

/// Replaceable local or public search index adapter.
#[derive(Clone, Debug, Default)]
pub struct SearchBatch {
    pub candidates: Vec<SearchCandidate>,
    pub diagnostics: Vec<AdapterFailure>,
    pub responses: Vec<crate::SearchResponseCapture>,
}

pub trait SearchProvider {
    fn search(&self, query: &SearchQuery) -> Result<Vec<SearchCandidate>, AdapterFailure>;

    /// Preserve usable results alongside partial engine outages. Existing
    /// adapters retain their original behavior through this default.
    fn search_with_diagnostics(&self, query: &SearchQuery) -> Result<SearchBatch, AdapterFailure> {
        self.search(query).map(|candidates| SearchBatch { candidates, ..SearchBatch::default() })
    }
}

/// Replaceable local-model synthesis pass over retained evidence spans.
pub trait ClaimSynthesizer {
    fn propose(
        &self,
        request: &ResearchWebRequest,
        sources: &[ExtractedSource],
    ) -> Result<Vec<ClaimProposal>, AdapterFailure>;
}

/// Replaceable semantic grouping pass over claims that already passed evidence
/// and support verification. It proposes comparability, never factual support.
pub trait ClaimGrouper {
    fn group(
        &self,
        request: &ResearchWebRequest,
        candidates: &[ClaimComparisonCandidate],
    ) -> Result<Vec<ClaimComparisonGroup>, AdapterFailure>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ResearchFailureStage {
    Search,
    CandidateValidation,
    Fetch,
    Snapshot,
    DuplicateSource,
    Extraction,
    RepositoryExploration,
}

/// Whether the returned brief used the ordinary one-pass deterministic
/// citation gate or the optional multi-pass semantic verification pipeline.
/// Normal research deliberately avoids the claim-coverage graph; the stronger
/// mode remains available for independent verification and high-risk work.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ResearchVerificationMode {
    #[default]
    Standard,
    HighAssurance,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResearchFailure {
    pub stage: ResearchFailureStage,
    pub subject: String,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResearchWebReport {
    pub session_id: String,
    pub request: ResearchWebRequest,
    pub search_plan: SearchPlan,
    pub candidate_count: usize,
    pub source_packing: SourcePackingReceipt,
    pub model_evidence_packing: ModelEvidencePackingReceipt,
    #[serde(default)]
    pub refinement: Option<ResearchRefinementReceipt>,
    #[serde(default)]
    pub source_scouting: Vec<ResearchSourceScoutReceipt>,
    #[serde(default)]
    pub repository_exploration: Vec<RepositoryExplorationReceipt>,
    #[serde(default)]
    pub repository_targeting: Vec<RepositoryTargetReceipt>,
    #[serde(default)]
    pub evidence_coverage: Option<ResearchCoverageReceipt>,
    #[serde(default)]
    pub verification_mode: ResearchVerificationMode,
    pub sources: Vec<SourceSnapshot>,
    /// Complete retained text, independently searchable/readable after the
    /// bounded synthesis pack omitted a passage. Not a summary of the source.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub documents: Vec<crate::PublicDocumentReference>,
    pub failures: Vec<ResearchFailure>,
    pub answer: ResearchAnswer,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ResearchScoutPhase {
    Initial,
    Refined,
    Repository,
}

/// Controller-issued projection supplied to the scout. `candidate_index` is
/// the only value the model may return; URLs remain immutable controller data.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResearchScoutCandidate {
    pub candidate_index: u16,
    pub url: String,
    pub title: String,
    pub snippet: String,
    pub published_date: Option<String>,
    pub source_quality: SourceQuality,
    pub query_indexes: Vec<u16>,
    pub purposes: Vec<SearchPurpose>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResearchScoutChoice {
    pub candidate_index: u16,
    pub reason: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResearchScoutSelection {
    #[schemars(length(max = 8))]
    pub choices: Vec<ResearchScoutChoice>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResearchSourceScoutReceipt {
    pub phase: ResearchScoutPhase,
    pub candidate_order_sha256: Sha256Digest,
    pub candidate_order_bytes: u64,
    pub candidate_count: usize,
    pub choices: Vec<ResearchScoutChoice>,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResearchRefinementReceipt {
    pub initial_source_packing: SourcePackingReceipt,
    pub initial_model_evidence_packing: ModelEvidencePackingReceipt,
    pub follow_up_plan: SearchRefinementPlan,
}

/// Exact, rebuildable projection of retained source spans supplied to the
/// synthesis model. Raw source snapshots remain authoritative and unabridged.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModelEvidencePackingReceipt {
    pub algorithm_revision: String,
    pub maximum_serialized_bytes: u64,
    pub packed_sources_sha256: Sha256Digest,
    pub packed_sources_bytes: u64,
    pub source_count: usize,
    pub span_count: usize,
    pub selected_evidence_ids: Vec<String>,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Serialize)]
struct ModelEvidencePackingPayload<'a> {
    algorithm_revision: &'a str,
    maximum_serialized_bytes: u64,
    packed_sources_sha256: Sha256Digest,
    packed_sources_bytes: u64,
    source_count: usize,
    span_count: usize,
    selected_evidence_ids: &'a [String],
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PackedSourceSelection {
    pub url: String,
    pub domain: String,
    pub snapshot_sha256: Sha256Digest,
    pub query_indexes: Vec<u16>,
    pub purposes: Vec<SearchPurpose>,
    pub source_quality: SourceQuality,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourcePackingReceipt {
    pub algorithm_revision: String,
    pub candidate_set_sha256: Sha256Digest,
    pub candidate_set_bytes: u64,
    pub packed_order_sha256: Sha256Digest,
    pub packed_order_bytes: u64,
    pub candidate_count: usize,
    pub unique_candidate_count: usize,
    pub duplicate_url_count: usize,
    pub domain_cap_skip_count: usize,
    pub max_sources: u16,
    pub max_sources_per_domain: u16,
    pub covered_purposes: Vec<SearchPurpose>,
    pub selected: Vec<PackedSourceSelection>,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct CandidateLane {
    query_index: u16,
    purpose: SearchPurpose,
    #[serde(default)]
    preferred_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    search_evidence_sha256: Option<Sha256Digest>,
    candidates: Vec<SearchCandidate>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct PackedCandidate {
    candidate: SearchCandidate,
    query_indexes: Vec<u16>,
    purposes: Vec<SearchPurpose>,
}

struct RetainedCandidatePacking {
    candidates: Vec<PackedCandidate>,
    candidate_count: usize,
    candidate_set_sha256: Sha256Digest,
    candidate_set_bytes: u64,
    packed_order_sha256: Sha256Digest,
    packed_order_bytes: u64,
    duplicate_url_count: usize,
}

struct RetrievedSources {
    sources: Vec<ExtractedSource>,
    selected: Vec<PackedSourceSelection>,
    domain_cap_skip_count: usize,
    failures: Vec<ResearchFailure>,
}

struct PreparedSources {
    lanes: Vec<CandidateLane>,
    packing: RetainedCandidatePacking,
    source_packing: SourcePackingReceipt,
    sources: Vec<ExtractedSource>,
}

struct RepositoryCandidates {
    lanes: Vec<CandidateLane>,
    receipts: Vec<RepositoryExplorationReceipt>,
    failures: Vec<ResearchFailure>,
}

struct FinalSources {
    candidate_count: usize,
    source_packing: SourcePackingReceipt,
    sources: Vec<ExtractedSource>,
    repository_exploration: Vec<RepositoryExplorationReceipt>,
    failures: Vec<ResearchFailure>,
}

struct ResearchReportParts {
    request: ResearchWebRequest,
    plan: SearchPlan,
    refinement: ResearchRefinementReceipt,
    evidence_coverage: Option<ResearchCoverageReceipt>,
    coverage_synthesis: Option<CoverageFinalSynthesis>,
    source_scouting: Vec<ResearchSourceScoutReceipt>,
    repository_targeting: Vec<RepositoryTargetReceipt>,
    final_sources: FinalSources,
    failures: Vec<ResearchFailure>,
}

struct CoverageFinalSynthesis {
    source_sha256s: BTreeSet<Sha256Digest>,
    model_evidence_packing: ModelEvidencePackingReceipt,
    answer: ResearchAnswer,
}

/// Production direct discovery and page reading, shared with CPU-only callers.
/// This function never invokes a model role.
pub fn execute_direct_web<R: AddressResolver,T: HttpTransport,S: SearchProvider>(
    store:&EvidenceStore,reader:&BoundedHttpReader<R,T>,search:&S,
    pdf_extractor:Option<&dyn PdfTextExtractor>,capability:&ResearchSessionCapability,
    request:crate::DirectWebRequest,now_unix_ms:u64)
    ->Result<crate::DirectWebReport,ResearchServiceError> {
    execute_direct_web_with_references(store,reader,search,pdf_extractor,capability,request,now_unix_ms,
        &crate::DocumentReferenceBinding::LegacyEnvironment)
}
pub fn execute_direct_web_with_references<R: AddressResolver,T: HttpTransport,S: SearchProvider>(
    store:&EvidenceStore,reader:&BoundedHttpReader<R,T>,search:&S,
    pdf_extractor:Option<&dyn PdfTextExtractor>,capability:&ResearchSessionCapability,
    request:crate::DirectWebRequest,now_unix_ms:u64,references:&crate::DocumentReferenceBinding)
    ->Result<crate::DirectWebReport,ResearchServiceError> {
        use crate::{DirectWebReport, DirectWebRequest, DocumentReport, DocumentRequest,
            PublicDocumentLibrary, PublicDocumentReference};
        capability.validate_at(now_unix_ms)?;
        match request {
            DirectWebRequest::SearchWeb {query, preferred_domains, limit, category, time_range} => {
                let query=SearchQuery {query,preferred_domains,max_results:limit,
                    purpose:SearchPurpose::Direct,category,time_range};
                SearchPlan {queries:vec![query.clone()]}.validate()?;
                let batch=search.search_with_diagnostics(&query).map_err(adapter_error)?;
                let search_evidence_sha256=crate::discovery::retain_discovery(
                    store,&query,&batch,Some(now_unix_ms))?;
                let engines=crate::discovery::candidate_engines(&batch);
                let mut diagnostics=batch.diagnostics;
                let mut candidates=Vec::new();
                let mut seen=HashSet::new();
                for mut candidate in batch.candidates {
                    if let Err(error)=candidate.validate() {
                        diagnostics.push(AdapterFailure::new("invalid_search_candidate",error.to_string()));
                        continue;
                    }
                    match crate::UrlPolicy::default().parse(&candidate.url) {
                        Ok(url) => candidate.url=url.canonical().into(),
                        Err(error) => {
                            diagnostics.push(AdapterFailure::new("invalid_search_url",error.to_string()));
                            continue;
                        }
                    }
                    if seen.insert(candidate.url.clone()) {
                        let names=engines.get(&candidate.url).cloned().unwrap_or_default();
                        let mut hit=crate::WebSearchHit::preview(candidate);
                        hit.engines=names;
                        candidates.push(hit);
                    }
                    if candidates.len()>=usize::from(limit) {break;}
                }
                Ok(DirectWebReport::SearchWeb {session_id:capability.session_id.clone(),query,
                    retrieved_at_unix_ms:now_unix_ms,candidates,diagnostics,search_evidence_sha256})
            }
            DirectWebRequest::OpenWeb {url,max_bytes} => {
                // Reject an invalid read size before fetching anything.
                if !(32..=32768).contains(&max_bytes) {
                    return Err(adapter_error(AdapterFailure::new("invalid_preview_size","max_bytes must be 32..32768")));
                }
                let response=reader.fetch_for_navigation(&url).map_err(|error|
                    adapter_error(AdapterFailure::new("public_fetch",error.to_string())))?;
                let snapshot=retain_snapshot(store,response,now_unix_ms,None,None,None)
                    .map_err(|error|adapter_error(AdapterFailure::new("snapshot",error.to_string())))?;
                let extracted=match pdf_extractor {
                    Some(pdf)=>extract_source_with_pdf(store,snapshot,pdf),
                    None=>extract_source(store,snapshot),
                }.map_err(|error|adapter_error(AdapterFailure::new("source_extraction",error.to_string())))?;
                let reference=PublicDocumentReference::retain(store,&extracted)
                    .map_err(|error|adapter_error(AdapterFailure::new("document_retention",error.to_string())))?;
                let library=references.open(store,&capability.session_id)
                    .map_err(|error|adapter_error(AdapterFailure::new("document_session",error.to_string())))?;
                library.issue(&reference)
                    .map_err(|error|adapter_error(AdapterFailure::new("document_issuance",error.to_string())))?;
                let byte_start=if extracted.snapshot.content_kind==crate::ContentKind::Html
                    && extracted.snapshot.http_status.is_none_or(|code|code<400) {
                    let raw=store.read_verified(extracted.snapshot.snapshot_sha256,extracted.snapshot.snapshot_bytes,32*1024*1024)
                        .map_err(|error|adapter_error(AdapterFailure::new("preview_snapshot",error.to_string())))?;
                    let text=library.read_text(reference.document_sha256).map_err(|error|adapter_error(AdapterFailure::new("preview_text",error.to_string())))?;
                    crate::extract::content_preview_start(&raw,&text.1)
                } else {0};
                let report=library.execute(DocumentRequest::ReadSource {
                    document_sha256:reference.document_sha256,byte_start,byte_end:None,
                    max_bytes,save_for_next_turn:None,
                }).map_err(|error|adapter_error(AdapterFailure::new("document_read",error.to_string())))?;
                let DocumentReport::Read(read)=report else {unreachable!("requested a read")};
                Ok(DirectWebReport::OpenWeb {session_id:capability.session_id.clone(),read:Box::new(read)})
            }
        }
}

pub struct ResearchWebService<'a, R, T, P, S, C, A, G> {
    store: &'a EvidenceStore,
    document_references: crate::DocumentReferenceBinding,
    reader: BoundedHttpReader<R, T>,
    planner: P,
    search: S,
    synthesizer: C,
    support_assessor: A,
    claim_grouper: G,
    pdf_extractor: Option<&'a dyn PdfTextExtractor>,
    youtube_provider: Option<&'a dyn crate::YoutubeProvider>,
    coverage_policy: Option<ResearchCoveragePolicy>,
    parallel_source_fetches: usize,
}

impl<R,T,P,S,C,A,G> ResearchWebService<'_,R,T,P,S,C,A,G> {
    #[must_use]
    pub fn with_document_references(mut self,binding:crate::DocumentReferenceBinding)->Self {
        self.document_references=binding;self
    }
}

impl<'a,R,T,S> ResearchWebService<'a,R,T,(),S,(),(),()> {
    /// Open CPU navigation components without substituting a model agent.
    pub fn without_model_roles(store:&'a EvidenceStore,reader:BoundedHttpReader<R,T>,
        search:S,pdf_extractor:Option<&'a dyn PdfTextExtractor>,
        youtube_provider:Option<&'a dyn crate::YoutubeProvider>)->Self {
        Self {store,document_references:crate::DocumentReferenceBinding::LegacyEnvironment,reader,search,pdf_extractor,youtube_provider,planner:(),synthesizer:(),
            support_assessor:(),claim_grouper:(),coverage_policy:None,parallel_source_fetches:1}
    }
}

impl<'a, R, T, P, S, C, A, G> ResearchWebService<'a, R, T, P, S, C, A, G>
where
    R: AddressResolver,
    T: HttpTransport,
    P: ResearchPlanner,
    S: SearchProvider,
    C: ClaimSynthesizer,
    A: ClaimSupportAssessor,
    G: ClaimGrouper,
{
    #[must_use]
    pub const fn new(
        store: &'a EvidenceStore,
        reader: BoundedHttpReader<R, T>,
        planner: P,
        search: S,
        synthesizer: C,
        support_assessor: A,
        claim_grouper: G,
    ) -> Self {
        Self {
            store,
            document_references: crate::DocumentReferenceBinding::LegacyEnvironment,
            reader,
            planner,
            search,
            synthesizer,
            support_assessor,
            claim_grouper,
            pdf_extractor: None,
            youtube_provider: None,
            coverage_policy: None,
            parallel_source_fetches: 1,
        }
    }

    /// Overlap only bounded public reads. Evidence extraction and acceptance
    /// still run in the original candidate order, independent of completion order.
    #[must_use]
    pub fn with_parallel_source_fetches(mut self, maximum: usize) -> Self {
        self.parallel_source_fetches = maximum.clamp(1, MAX_PARALLEL_SOURCE_FETCHES);
        self
    }

    /// Enable a separately qualified PDF adapter without changing the public
    /// `research_web` contract or widening the network reader.
    #[must_use]
    pub fn with_pdf_extractor(mut self, extractor: &'a dyn PdfTextExtractor) -> Self {
        self.pdf_extractor = Some(extractor);
        self
    }

    #[must_use]
    pub fn with_youtube_provider(mut self, provider:Option<&'a dyn crate::YoutubeProvider>)->Self {
        self.youtube_provider=provider;
        self
    }

    /// Enable the bounded evidence-coverage loop for complex multi-part work.
    /// The ordinary accepted path remains unchanged unless this is explicit.
    pub fn with_evidence_coverage(
        mut self,
        policy: ResearchCoveragePolicy,
    ) -> Result<Self, ResearchServiceError> {
        self.coverage_policy = Some(policy.validate()?);
        Ok(self)
    }

    /// Execute the one model-facing research operation under a session grant.
    /// Direct discovery/opening uses the same reader, search provider, PDF
    /// adapter and evidence store, but never calls planner or synthesis models.
    pub fn direct_web(
        &self,
        capability: &ResearchSessionCapability,
        request: crate::DirectWebRequest,
        now_unix_ms: u64,
    ) -> Result<crate::DirectWebReport, ResearchServiceError> {
        execute_direct_web_with_references(self.store,&self.reader,&self.search,
            self.pdf_extractor,capability,request,now_unix_ms,&self.document_references)
    }

    /// Delegate one question to the retained research workflow.
    #[allow(clippy::too_many_lines)] // Keep search, scout, refinement, and retained-source ordering visible in one transaction.
    pub fn research_web(
        &self,
        capability: &ResearchSessionCapability,
        request: ResearchWebRequest,
        now_unix_ms: u64,
    ) -> Result<ResearchWebReport, ResearchServiceError> {
        capability.validate_at(now_unix_ms)?;
        request.validate()?;
        let plan = self.planner.plan(&request).map_err(adapter_error)?;
        plan.validate()?;
        let coverage_program = match self.coverage_policy {
            Some(_) => {
                let program = self
                    .planner
                    .coverage_program(&request, &plan)
                    .map_err(adapter_error)?
                    .ok_or_else(|| {
                        ResearchServiceError::Coverage(
                            crate::coverage::ResearchCoverageError::InvalidProgram(
                                "coverage was enabled but the planner returned no program".into(),
                            ),
                        )
                    })?;
                program.validate()?;
                Some(program)
            }
            None => None,
        };
        let repository_targeting =
            resolve_repository_targets(self.store, &self.reader, &request.question, now_unix_ms)
                .map_err(|error| ResearchServiceError::RepositoryExploration(error.to_string()))?;
        let mut target_failures = repository_targeting
            .iter()
            .filter(|receipt| receipt.outcome == RepositoryTargetOutcome::Failed)
            .map(|receipt| ResearchFailure {
                stage: ResearchFailureStage::RepositoryExploration,
                subject: receipt.repository_url.clone(),
                detail: receipt.failure_detail.clone().unwrap_or_else(|| {
                    "repository target resolution failed without retained detail".into()
                }),
            })
            .collect::<Vec<_>>();
        let mut target_candidates = repository_targeting
            .iter()
            .filter_map(|receipt| receipt.candidate.clone())
            .collect::<Vec<_>>();
        for source_url in &request.source_urls {
            let url = crate::UrlPolicy::default()
                .parse(source_url)
                .map_err(|error| ResearchContractError::InvalidSourceUrl(error.to_string()))?;
            target_candidates.push(SearchCandidate {
                url: url.canonical().into(),
                title: "Explicitly requested public source".into(),
                snippet: String::new(),
                published_date: None,
                provider: "explicit_url".into(),
                source_quality: SourceQuality::Unknown,
            });
        }
        let unresolved_repository_target = repository_targeting
            .iter()
            .any(|receipt| receipt.outcome != RepositoryTargetOutcome::CandidateDiscovered);
        let (initial_candidate_lanes, mut failures) = if target_candidates.is_empty() {
            let (lanes, mut failures) = self.search_candidates(&plan, 0);
            target_failures.append(&mut failures);
            (lanes, target_failures)
        } else {
            let mut lanes = vec![CandidateLane {
                query_index: 0,
                purpose: if request.source_urls.is_empty() {
                    SearchPurpose::OfficialPrimary
                } else {
                    SearchPurpose::Direct
                },
                preferred_domains: Vec::new(),
                search_evidence_sha256: None,
                candidates: target_candidates,
            }];
            // An exact repository/file hit is stronger than metasearch and
            // keeps the established no-search fast path when every explicit
            // target resolves. If even one named repository fails or has no
            // matching file, however, retaining only the successful target
            // silently starves the unresolved branch of the owner's request.
            // Preserve the exact hit and append bounded discovery candidates
            // so semantic scouting can recover from stale or mistaken repo
            // identities without hard-coded aliases.
            if unresolved_repository_target {
                let (mut discovery_lanes, mut discovery_failures) =
                    self.search_candidates(&plan, 0);
                lanes.append(&mut discovery_lanes);
                target_failures.append(&mut discovery_failures);
            }
            (lanes, target_failures)
        };
        let initial_packing = self.retain_candidate_packing(
            initial_candidate_lanes.clone(),
            &request.preferred_domains,
        )?;
        let mut source_scouting = Vec::new();
        let initial_shortlist = if request.source_urls.is_empty() {
            self.scout_and_record(
                &request,
                ResearchScoutPhase::Initial,
                &initial_packing,
                &mut source_scouting,
            )?
        } else {
            // The caller already selected these exact URLs. Read them through
            // the ordinary bounded public fetcher before relevance scouting
            // decides whether additional discovery is useful.
            None
        };
        let mut retrieval_cache = BTreeMap::new();
        let initial_retrieved = self.retrieve_packed_sources(
            &initial_packing,
            request.max_sources,
            now_unix_ms,
            &request.date_requirement,
            &mut retrieval_cache,
            initial_shortlist.as_ref(),
        );
        failures.extend(initial_retrieved.failures);
        let initial_source_packing = self.finish_source_packing(
            &initial_packing,
            request.max_sources,
            initial_retrieved.domain_cap_skip_count,
            initial_retrieved.selected,
            &request.preferred_domains,
        )?;
        let (refinement_sources, initial_model_evidence_packing) =
            self.pack_model_evidence(&request, &initial_retrieved.sources)?;
        let follow_up_plan = self
            .planner
            .refine(&request, &plan, &refinement_sources)
            .map_err(adapter_error)?;
        follow_up_plan.validate_against(&plan)?;
        let refinement = ResearchRefinementReceipt {
            initial_source_packing: initial_source_packing.clone(),
            initial_model_evidence_packing,
            follow_up_plan,
        };
        refinement.verify_integrity(self.store, &plan, &request.preferred_domains)?;

        let prepared = if refinement.follow_up_plan.queries.is_empty() {
            PreparedSources {
                lanes: initial_candidate_lanes,
                packing: initial_packing,
                source_packing: initial_source_packing,
                sources: initial_retrieved.sources,
            }
        } else {
            let offset = u16::try_from(plan.queries.len()).unwrap_or(u16::MAX);
            let follow_up_as_plan = SearchPlan {
                queries: refinement.follow_up_plan.queries.clone(),
            };
            let (mut refined_lanes, refined_failures) =
                self.search_candidates(&follow_up_as_plan, offset);
            failures.extend(refined_failures);
            // Refined lanes lead the deterministic round robin so a newly
            // discovered primary-source lead cannot be starved by the
            // already-observed broad lanes.
            refined_lanes.extend(initial_candidate_lanes);
            let packing =
                self.retain_candidate_packing(refined_lanes.clone(), &request.preferred_domains)?;
            let shortlist = self.scout_and_record(
                &request,
                ResearchScoutPhase::Refined,
                &packing,
                &mut source_scouting,
            )?;
            let retrieved = self.retrieve_packed_sources(
                &packing,
                request.max_sources,
                now_unix_ms,
                &request.date_requirement,
                &mut retrieval_cache,
                shortlist.as_ref(),
            );
            failures.extend(retrieved.failures);
            let source_packing = self.finish_source_packing(
                &packing,
                request.max_sources,
                retrieved.domain_cap_skip_count,
                retrieved.selected,
                &request.preferred_domains,
            )?;
            PreparedSources {
                lanes: refined_lanes,
                packing,
                source_packing,
                sources: retrieved.sources,
            }
        };

        let (prepared, evidence_coverage, coverage_synthesis, coverage_failures) =
            match coverage_program {
                Some(program) => {
                    let (prepared, receipt, synthesis, failures) = self.run_coverage_loop(
                        &request,
                        &plan,
                        &refinement.follow_up_plan,
                        prepared,
                        program,
                        now_unix_ms,
                        &mut retrieval_cache,
                    )?;
                    (prepared, Some(receipt), Some(synthesis), failures)
                }
                None => (prepared, None, None, Vec::new()),
            };
        failures.extend(coverage_failures);
        let coverage_query_count = evidence_coverage
            .as_ref()
            .map_or(0, |receipt| receipt.total_follow_up_queries);
        let repository_query_index =
            repository_query_index(&plan, &refinement.follow_up_plan, coverage_query_count);
        let final_sources = self.finish_repository_sources(
            &request,
            prepared,
            repository_query_index,
            now_unix_ms,
            &mut retrieval_cache,
            &mut source_scouting,
        )?;
        self.build_report(
            capability,
            now_unix_ms,
            ResearchReportParts {
                request,
                plan,
                refinement,
                evidence_coverage,
                coverage_synthesis,
                source_scouting,
                repository_targeting,
                final_sources,
                failures,
            },
        )
    }

    fn build_report(
        &self,
        capability: &ResearchSessionCapability,
        now_unix_ms: u64,
        mut parts: ResearchReportParts,
    ) -> Result<ResearchWebReport, ResearchServiceError> {
        parts.failures.extend(parts.final_sources.failures);
        let final_source_sha256s = parts
            .final_sources
            .sources
            .iter()
            .map(|source| source.snapshot.snapshot_sha256)
            .collect::<BTreeSet<_>>();
        let (model_evidence_packing, answer) = if let Some(synthesis) = parts
            .coverage_synthesis
            .filter(|synthesis| synthesis.source_sha256s == final_source_sha256s)
        {
            (synthesis.model_evidence_packing, synthesis.answer)
        } else {
            let (model_sources, packing) =
                self.pack_model_evidence(&parts.request, &parts.final_sources.sources)?;
            let answer = self.synthesize_answer(&parts.request, &model_sources, now_unix_ms)?;
            (packing, answer)
        };
        Ok(ResearchWebReport {
            session_id: capability.session_id.clone(),
            request: parts.request,
            search_plan: parts.plan,
            candidate_count: parts.final_sources.candidate_count,
            source_packing: parts.final_sources.source_packing,
            model_evidence_packing,
            refinement: Some(parts.refinement),
            source_scouting: parts.source_scouting,
            repository_exploration: parts.final_sources.repository_exploration,
            repository_targeting: parts.repository_targeting,
            evidence_coverage: parts.evidence_coverage,
            verification_mode: if self.coverage_policy.is_some() {
                ResearchVerificationMode::HighAssurance
            } else {
                ResearchVerificationMode::Standard
            },
            documents: parts.final_sources.sources.iter()
                .map(|source| crate::PublicDocumentReference::retain(self.store, source)
                    .map_err(|error| ResearchServiceError::Adapter {
                        code: "retain_public_document".into(), message: error.to_string(),
                    }))
                .collect::<Result<_, _>>()?,
            sources: parts
                .final_sources
                .sources
                .into_iter()
                .map(|source| source.snapshot)
                .collect(),
            failures: parts.failures,
            answer,
        })
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn run_coverage_loop(
        &self,
        request: &ResearchWebRequest,
        initial_plan: &SearchPlan,
        initial_refinement: &SearchRefinementPlan,
        mut prepared: PreparedSources,
        program: ResearchCoverageProgram,
        now_unix_ms: u64,
        retrieval_cache: &mut BTreeMap<String, ExtractedSource>,
    ) -> Result<
        (
            PreparedSources,
            ResearchCoverageReceipt,
            CoverageFinalSynthesis,
            Vec<ResearchFailure>,
        ),
        ResearchServiceError,
    > {
        let policy = self
            .coverage_policy
            .ok_or_else(|| ResearchServiceError::InvalidCoverageReceipt("missing policy".into()))?;
        let mut prior_queries = initial_plan
            .queries
            .iter()
            .chain(initial_refinement.queries.iter())
            .map(|query| normalized_query(&query.query))
            .collect::<BTreeSet<_>>();
        let initial_query_count = initial_plan
            .queries
            .len()
            .saturating_add(initial_refinement.queries.len());
        let mut total_follow_up_queries = 0_u16;
        let mut rounds = Vec::new();
        let mut failures = Vec::new();
        let mut final_decision = ResearchCoverageDecision::EvidenceInsufficient;
        let mut final_synthesis = None;

        for round in 1..=policy.max_rounds {
            let (model_sources, model_evidence_packing) =
                self.pack_model_evidence(request, &prepared.sources)?;
            let answer = self.synthesize_answer(request, &model_sources, now_unix_ms)?;
            final_synthesis = Some(CoverageFinalSynthesis {
                source_sha256s: prepared
                    .sources
                    .iter()
                    .map(|source| source.snapshot.snapshot_sha256)
                    .collect(),
                model_evidence_packing,
                answer: answer.clone(),
            });
            let proposal = self
                .planner
                .assess_coverage(request, &program, &answer, round)
                .map_err(adapter_error)?;
            let source_quality = source_quality_by_id(
                &prepared.sources,
                &prepared.source_packing,
                &request.preferred_domains,
            );
            let mut evaluation = evaluate_research_coverage(ResearchCoverageInput {
                policy,
                program: &program,
                proposal: &proposal,
                answer: &answer,
                source_quality: &source_quality,
                prior_queries: &prior_queries,
                round,
                prior_follow_up_query_count: total_follow_up_queries,
            })?;
            if evaluation.decision == ResearchCoverageDecision::Continue
                && prepared.sources.len() >= usize::from(request.max_sources)
            {
                evaluation.decision = ResearchCoverageDecision::BudgetExhausted;
                evaluation.accepted_follow_up_plan.queries.clear();
            }
            final_decision = evaluation.decision;
            let mut round_receipt = ResearchCoverageRoundReceipt {
                evaluation: evaluation.clone(),
                added_source_count: 0,
            };
            if evaluation.decision != ResearchCoverageDecision::Continue {
                rounds.push(round_receipt);
                break;
            }

            let follow_up_query_count =
                u16::try_from(evaluation.accepted_follow_up_plan.queries.len()).unwrap_or(u16::MAX);
            let offset = u16::try_from(initial_query_count)
                .unwrap_or(u16::MAX)
                .saturating_add(total_follow_up_queries);
            let follow_up_plan = SearchPlan {
                queries: evaluation.accepted_follow_up_plan.queries.clone(),
            };
            let (follow_up_lanes, follow_up_failures) =
                self.search_candidates(&follow_up_plan, offset);
            failures.extend(follow_up_failures);
            let follow_up_lanes = coverage_locked_candidate_lanes(&prepared, follow_up_lanes)?;
            let packing =
                self.retain_candidate_packing(follow_up_lanes.clone(), &request.preferred_domains)?;
            let prior_digests = prepared
                .sources
                .iter()
                .map(|source| source.snapshot.snapshot_sha256)
                .collect::<BTreeSet<_>>();
            let retrieved = self.retrieve_packed_sources(
                &packing,
                request.max_sources,
                now_unix_ms,
                &request.date_requirement,
                retrieval_cache,
                None,
            );
            failures.extend(retrieved.failures);
            round_receipt.added_source_count = retrieved
                .sources
                .iter()
                .filter(|source| !prior_digests.contains(&source.snapshot.snapshot_sha256))
                .count();
            let retrieved_digests = retrieved
                .sources
                .iter()
                .map(|source| source.snapshot.snapshot_sha256)
                .collect::<BTreeSet<_>>();
            if !prior_digests.is_subset(&retrieved_digests) {
                return Err(ResearchServiceError::InvalidCoverageReceipt(
                    "a follow-up round displaced previously accepted source evidence".into(),
                ));
            }
            let source_packing = self.finish_source_packing(
                &packing,
                request.max_sources,
                retrieved.domain_cap_skip_count,
                retrieved.selected,
                &request.preferred_domains,
            )?;
            for query in &follow_up_plan.queries {
                prior_queries.insert(normalized_query(&query.query));
            }
            total_follow_up_queries = total_follow_up_queries.saturating_add(follow_up_query_count);
            prepared = PreparedSources {
                lanes: follow_up_lanes,
                packing,
                source_packing,
                sources: retrieved.sources,
            };
            if round_receipt.added_source_count == 0 {
                evaluation.decision = ResearchCoverageDecision::NoProgress;
                round_receipt.evaluation = evaluation;
                final_decision = ResearchCoverageDecision::NoProgress;
                rounds.push(round_receipt);
                break;
            }
            rounds.push(round_receipt);
        }

        let mut receipt = ResearchCoverageReceipt {
            policy,
            program,
            rounds,
            final_decision,
            total_follow_up_queries,
            integrity_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        receipt.integrity_sha256 = digest_json(&receipt)?;
        receipt.verify_integrity()?;
        Ok((
            prepared,
            receipt,
            final_synthesis.ok_or_else(|| {
                ResearchServiceError::InvalidCoverageReceipt(
                    "coverage completed without a synthesis round".into(),
                )
            })?,
            failures,
        ))
    }

    fn synthesize_answer(
        &self,
        request: &ResearchWebRequest,
        model_sources: &[ExtractedSource],
        now_unix_ms: u64,
    ) -> Result<ResearchAnswer, ResearchServiceError> {
        if model_sources.is_empty() {
            return Ok(empty_answer(model_sources.len()));
        }
        let proposals = self
            .synthesizer
            .propose(request, model_sources)
            .map_err(adapter_error)?;
        let gate = CitationGate::new(self.store);
        if self.coverage_policy.is_none() {
            // Ordinary research verifies source links and returns the model's
            // findings without a numeric-matching content rejection. Source
            // linkage is not a verdict on factual meaning or calculations.
            // The explicit high-assurance comparison remains separately available.
            return Ok(gate.evaluate_source_links(now_unix_ms, model_sources, &proposals)?);
        }
        let mut answer = gate.evaluate_with_assessor(
            now_unix_ms,
            model_sources,
            &proposals,
            &self.support_assessor,
        )?;
        let candidates = comparison_candidates(&answer, &proposals);
        if candidates.len() > 1 {
            let groups = self
                .claim_grouper
                .group(request, &candidates)
                .map_err(adapter_error)?;
            apply_comparison_groups(&mut answer, &candidates, &groups)?;
        }
        Ok(answer)
    }

    fn pack_model_evidence(
        &self,
        request: &ResearchWebRequest,
        sources: &[ExtractedSource],
    ) -> Result<(Vec<ExtractedSource>, ModelEvidencePackingReceipt), ResearchServiceError> {
        let query = LexicalQuery::new(&request.question);
        let ranked = sources
            .iter()
            .map(|source| ranked_spans(&source.evidence_spans, &query))
            .collect::<Vec<_>>();
        let mut packed = sources
            .iter()
            .cloned()
            .map(|mut source| {
                source.evidence_spans.clear();
                source
            })
            .collect::<Vec<_>>();
        let mut phrase_priority = ranked
            .iter()
            .enumerate()
            .flat_map(|(source_index, candidates)| {
                candidates
                    .iter()
                    .filter(|candidate| {
                        candidate.phrase_hits > 0
                            || candidate.prose_evidence
                            || candidate.source_context
                    })
                    .map(move |candidate| (source_index, *candidate))
            })
            .collect::<Vec<_>>();
        phrase_priority.sort_by(|left, right| {
            right
                .1
                .source_context
                .cmp(&left.1.source_context)
                .then_with(|| right.1.prose_evidence.cmp(&left.1.prose_evidence))
                .then_with(|| right.1.phrase_hits.cmp(&left.1.phrase_hits))
                .then_with(|| right.1.structured_hits.cmp(&left.1.structured_hits))
                .then_with(|| right.1.term_hits.cmp(&left.1.term_hits))
                .then_with(|| left.0.cmp(&right.0))
                .then_with(|| left.1.original_index.cmp(&right.1.original_index))
        });
        let mut phrase_counts = vec![0_usize; sources.len()];
        for (source_index, candidate) in phrase_priority {
            if phrase_counts[source_index] >= MAX_PHRASE_PRIORITY_SPANS_PER_SOURCE {
                continue;
            }
            if try_pack_model_span(&mut packed, source_index, candidate.span)? {
                phrase_counts[source_index] = phrase_counts[source_index].saturating_add(1);
            }
        }
        let maximum_rounds = ranked.iter().map(Vec::len).max().unwrap_or(0);
        for round in 0..maximum_rounds {
            for (source_index, candidates) in ranked.iter().enumerate() {
                let Some(candidate) = candidates.get(round) else {
                    continue;
                };
                try_pack_model_span(&mut packed, source_index, candidate.span)?;
            }
        }
        packed.retain(|source| !source.evidence_spans.is_empty());
        let packed_bytes = serialize_receipt_data(&packed)?;
        if packed_bytes.len() > MAX_MODEL_EVIDENCE_JSON_BYTES {
            return Err(ResearchServiceError::InvalidModelEvidencePackingReceipt(
                "packed source projection exceeds its byte budget".into(),
            ));
        }
        let retained = self.store.put_bytes(&packed_bytes)?;
        let selected_evidence_ids = packed
            .iter()
            .flat_map(|source| {
                source
                    .evidence_spans
                    .iter()
                    .map(|span| span.evidence_id.clone())
            })
            .collect::<Vec<_>>();
        let payload = ModelEvidencePackingPayload {
            algorithm_revision: MODEL_EVIDENCE_PACKING_REVISION,
            maximum_serialized_bytes: u64::try_from(MAX_MODEL_EVIDENCE_JSON_BYTES)
                .unwrap_or(u64::MAX),
            packed_sources_sha256: retained.sha256,
            packed_sources_bytes: retained.bytes,
            source_count: packed.len(),
            span_count: selected_evidence_ids.len(),
            selected_evidence_ids: &selected_evidence_ids,
        };
        let integrity_sha256 = digest_json(&payload)?;
        let receipt = ModelEvidencePackingReceipt {
            algorithm_revision: payload.algorithm_revision.into(),
            maximum_serialized_bytes: payload.maximum_serialized_bytes,
            packed_sources_sha256: payload.packed_sources_sha256,
            packed_sources_bytes: payload.packed_sources_bytes,
            source_count: payload.source_count,
            span_count: payload.span_count,
            selected_evidence_ids,
            integrity_sha256,
        };
        receipt.verify_integrity(self.store)?;
        Ok((packed, receipt))
    }

    fn retain_candidate_packing(
        &self,
        candidate_lanes: Vec<CandidateLane>,
        preferred_domains: &[String],
    ) -> Result<RetainedCandidatePacking, ResearchServiceError> {
        let candidate_count = candidate_lanes
            .iter()
            .map(|lane| lane.candidates.len())
            .sum();
        let candidate_set_bytes = serialize_receipt_data(&candidate_lanes)?;
        let candidate_set_evidence = self.store.put_bytes(&candidate_set_bytes)?;
        let (candidates, duplicate_url_count) = pack_candidates(candidate_lanes, preferred_domains);
        let packed_order_bytes = serialize_receipt_data(&candidates)?;
        let packed_order_evidence = self.store.put_bytes(&packed_order_bytes)?;
        Ok(RetainedCandidatePacking {
            candidates,
            candidate_count,
            candidate_set_sha256: candidate_set_evidence.sha256,
            candidate_set_bytes: candidate_set_evidence.bytes,
            packed_order_sha256: packed_order_evidence.sha256,
            packed_order_bytes: packed_order_evidence.bytes,
            duplicate_url_count,
        })
    }

    fn scout_packing(
        &self,
        request: &ResearchWebRequest,
        phase: ResearchScoutPhase,
        packing: &RetainedCandidatePacking,
    ) -> Result<(Option<BTreeSet<usize>>, Option<ResearchSourceScoutReceipt>), ResearchServiceError>
    {
        if packing.candidates.is_empty() {
            return Ok((None, None));
        }
        let deterministic_targets = packing
            .candidates
            .iter()
            .enumerate()
            .filter_map(|(index, packed)| {
                is_repository_target_candidate(&packed.candidate).then_some(index)
            })
            .collect::<BTreeSet<_>>();
        if !deterministic_targets.is_empty()
            && deterministic_targets.len() == packing.candidates.len()
        {
            return Ok((Some(deterministic_targets), None));
        }
        let candidates = packing
            .candidates
            .iter()
            .enumerate()
            .map(|(index, packed)| ResearchScoutCandidate {
                candidate_index: u16::try_from(index).unwrap_or(u16::MAX),
                url: packed.candidate.url.clone(),
                title: packed.candidate.title.clone(),
                snippet: packed.candidate.snippet.clone(),
                published_date: packed.candidate.published_date.clone(),
                source_quality: packed.candidate.source_quality,
                query_indexes: packed.query_indexes.clone(),
                purposes: packed.purposes.clone(),
            })
            .collect::<Vec<_>>();
        let Some(selection) = self
            .planner
            .scout(request, phase, &candidates)
            .map_err(adapter_error)?
        else {
            // With mixed exact and discovery candidates, no semantic scout
            // means deterministic controller order remains authoritative.
            // Returning only the exact subset here would recreate the
            // unresolved-target starvation this mixed packing is meant to
            // repair.
            return Ok((None, None));
        };
        let mut selected = validate_scout_selection(&selection, candidates.len())?;
        // A replaceable semantic scout may rank discovery candidates, but it
        // cannot discard an exact commit-bound repository source selected by
        // the controller.
        selected.extend(deterministic_targets);
        let mut receipt = ResearchSourceScoutReceipt {
            phase,
            candidate_order_sha256: packing.packed_order_sha256,
            candidate_order_bytes: packing.packed_order_bytes,
            candidate_count: candidates.len(),
            choices: selection.choices,
            integrity_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        receipt.integrity_sha256 = digest_json(&receipt)?;
        receipt.verify_integrity(self.store)?;
        Ok((Some(selected), Some(receipt)))
    }

    fn scout_and_record(
        &self,
        request: &ResearchWebRequest,
        phase: ResearchScoutPhase,
        packing: &RetainedCandidatePacking,
        receipts: &mut Vec<ResearchSourceScoutReceipt>,
    ) -> Result<Option<BTreeSet<usize>>, ResearchServiceError> {
        let (shortlist, receipt) = self.scout_packing(request, phase, packing)?;
        receipts.extend(receipt);
        Ok(shortlist)
    }

    fn finish_source_packing(
        &self,
        packing: &RetainedCandidatePacking,
        max_sources: u16,
        domain_cap_skip_count: usize,
        selected: Vec<PackedSourceSelection>,
        preferred_domains: &[String],
    ) -> Result<SourcePackingReceipt, ResearchServiceError> {
        let covered_purposes = selected
            .iter()
            .flat_map(|source| source.purposes.iter().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let mut receipt = SourcePackingReceipt {
            algorithm_revision: SOURCE_PACKING_REVISION.into(),
            candidate_set_sha256: packing.candidate_set_sha256,
            candidate_set_bytes: packing.candidate_set_bytes,
            packed_order_sha256: packing.packed_order_sha256,
            packed_order_bytes: packing.packed_order_bytes,
            candidate_count: packing.candidate_count,
            unique_candidate_count: packing.candidates.len(),
            duplicate_url_count: packing.duplicate_url_count,
            domain_cap_skip_count,
            max_sources,
            max_sources_per_domain: u16::try_from(MAX_SOURCES_PER_DOMAIN).unwrap_or(u16::MAX),
            covered_purposes,
            selected,
            integrity_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        receipt.integrity_sha256 = digest_json(&receipt)?;
        receipt.verify_integrity(self.store, preferred_domains)?;
        Ok(receipt)
    }

    fn search_candidates(
        &self,
        plan: &SearchPlan,
        query_index_offset: u16,
    ) -> (Vec<CandidateLane>, Vec<ResearchFailure>) {
        let mut lanes = Vec::new();
        let mut failures = Vec::new();
        for (query_index, query) in plan.queries.iter().enumerate() {
            let mut candidates = Vec::new();
            let mut search_evidence_sha256 = None;
            let explicit_site_domains = explicit_site_domains(&query.query);
            match self.search.search_with_diagnostics(query) {
                Ok(results) => {
                    match crate::discovery::retain_discovery(self.store, query, &results, None) {
                        Ok(receipt) => search_evidence_sha256 = Some(receipt),
                        Err(error) => failures.push(ResearchFailure {
                            stage: ResearchFailureStage::Search,
                            subject: query.query.clone(),
                            detail: format!("discovery evidence retention failed: {error}"),
                        }),
                    }
                    for error in results.diagnostics {
                        failures.push(ResearchFailure {
                            stage: ResearchFailureStage::Search,
                            subject: query.query.clone(),
                            detail: if error.validate().is_ok() {
                                format!("{}: {}", error.code, error.message)
                            } else { "search adapter returned a malformed diagnostic".into() },
                        });
                    }
                    for candidate in results.candidates.into_iter().take(usize::from(query.max_results)) {
                        match candidate.validate() {
                            Ok(()) => match candidate_rejection_reason(&candidate) {
                                Some(detail) => failures.push(ResearchFailure {
                                    stage: ResearchFailureStage::CandidateValidation,
                                    subject: candidate.url.clone(),
                                    detail: detail.into(),
                                }),
                                None if candidate_matches_domains(
                                    &candidate.url,
                                    &explicit_site_domains,
                                ) =>
                                {
                                    candidates.push(candidate);
                                }
                                None => failures.push(ResearchFailure {
                                    stage: ResearchFailureStage::CandidateValidation,
                                    subject: candidate.url.clone(),
                                    detail: format!(
                                        "candidate falls outside explicit site constraint: {}",
                                        explicit_site_domains.join(", ")
                                    ),
                                }),
                            },
                            Err(error) => failures.push(ResearchFailure {
                                stage: ResearchFailureStage::CandidateValidation,
                                subject: query.query.clone(),
                                detail: error.to_string(),
                            }),
                        }
                    }
                }
                Err(error) => {
                    let detail = if error.validate().is_ok() {
                        format!("{}: {}", error.code, error.message)
                    } else {
                        "search adapter returned a malformed failure".into()
                    };
                    failures.push(ResearchFailure {
                        stage: ResearchFailureStage::Search,
                        subject: query.query.clone(),
                        detail,
                    });
                }
            }
            lanes.push(CandidateLane {
                query_index: query_index_offset
                    .saturating_add(u16::try_from(query_index).unwrap_or(u16::MAX)),
                purpose: query.purpose,
                preferred_domains: query.preferred_domains.clone(),
                search_evidence_sha256,
                candidates,
            });
        }
        (lanes, failures)
    }

    fn finish_repository_sources(
        &self,
        request: &ResearchWebRequest,
        prepared: PreparedSources,
        query_index: u16,
        now_unix_ms: u64,
        retrieval_cache: &mut BTreeMap<String, ExtractedSource>,
        source_scouting: &mut Vec<ResearchSourceScoutReceipt>,
    ) -> Result<FinalSources, ResearchServiceError> {
        let RepositoryCandidates {
            mut lanes,
            receipts,
            failures,
        } = self.repository_candidates(request, &prepared.sources, query_index, now_unix_ms)?;
        if lanes.is_empty() {
            return Ok(FinalSources {
                candidate_count: prepared.packing.candidate_count,
                source_packing: prepared.source_packing,
                sources: prepared.sources,
                repository_exploration: receipts,
                failures,
            });
        }
        // An API-discovered primary document leads one last deterministic
        // pack. This is not another model or search generation.
        lanes.extend(prepared.lanes);
        let packing = self.retain_candidate_packing(lanes, &request.preferred_domains)?;
        let shortlist = self.scout_and_record(
            request,
            ResearchScoutPhase::Repository,
            &packing,
            source_scouting,
        )?;
        let retrieved = self.retrieve_packed_sources(
            &packing,
            request.max_sources,
            now_unix_ms,
            &request.date_requirement,
            retrieval_cache,
            shortlist.as_ref(),
        );
        let source_packing = self.finish_source_packing(
            &packing,
            request.max_sources,
            retrieved.domain_cap_skip_count,
            retrieved.selected,
            &request.preferred_domains,
        )?;
        let mut failures = failures;
        failures.extend(retrieved.failures);
        Ok(FinalSources {
            candidate_count: packing.candidate_count,
            source_packing,
            sources: retrieved.sources,
            repository_exploration: receipts,
            failures,
        })
    }

    fn repository_candidates(
        &self,
        request: &ResearchWebRequest,
        sources: &[ExtractedSource],
        query_index: u16,
        now_unix_ms: u64,
    ) -> Result<RepositoryCandidates, ResearchServiceError> {
        let mut lanes = Vec::new();
        let mut receipts = Vec::new();
        let mut failures = Vec::new();
        for source in sources {
            let Some(receipt) = explore_repository(
                self.store,
                &self.reader,
                &source.snapshot.final_url,
                source.snapshot.snapshot_sha256,
                &request.question,
                now_unix_ms,
            )
            .map_err(|error| ResearchServiceError::RepositoryExploration(error.to_string()))?
            else {
                continue;
            };
            receipt
                .verify_integrity(self.store, &request.question)
                .map_err(|error| ResearchServiceError::RepositoryExploration(error.to_string()))?;
            if receipt.outcome == RepositoryExplorationOutcome::Failed {
                failures.push(ResearchFailure {
                    stage: ResearchFailureStage::RepositoryExploration,
                    subject: receipt.repository_url.clone(),
                    detail: receipt.failure_detail.clone().unwrap_or_else(|| {
                        "repository exploration failed without retained detail".into()
                    }),
                });
            }
            if let Some(candidate) = receipt.candidate.clone() {
                lanes.push(CandidateLane {
                    query_index,
                    purpose: SearchPurpose::OfficialPrimary,
                    preferred_domains: Vec::new(),
                    search_evidence_sha256: None,
                    candidates: vec![candidate],
                });
            }
            receipts.push(receipt);
            // Exactly one observed repository is eligible per research call.
            break;
        }
        Ok(RepositoryCandidates {
            lanes,
            receipts,
            failures,
        })
    }

    #[allow(clippy::too_many_lines)] // Keep ordered acceptance beside bounded look-ahead.
    fn retrieve_packed_sources(
        &self,
        packing: &RetainedCandidatePacking,
        max_sources: u16,
        now_unix_ms: u64,
        date_requirement: &DateRequirement,
        cache: &mut BTreeMap<String, ExtractedSource>,
        shortlist: Option<&BTreeSet<usize>>,
    ) -> RetrievedSources {
        let mut sources = Vec::new();
        let mut digests = HashSet::new();
        let mut per_domain = BTreeMap::<String, usize>::new();
        let mut domain_cap_skip_count = 0_usize;
        let mut selected = Vec::new();
        let mut failures = Vec::new();
        let mut prefetched = BTreeMap::new();
        for (candidate_index, packed) in packing.candidates.iter().enumerate() {
            if sources.len() >= usize::from(max_sources) {
                break;
            }
            if shortlist.is_some_and(|selected| !selected.contains(&candidate_index)) {
                continue;
            }
            let domain = candidate_domain(&packed.candidate.url);
            if per_domain.get(&domain).copied().unwrap_or(0) >= MAX_SOURCES_PER_DOMAIN {
                domain_cap_skip_count = domain_cap_skip_count.saturating_add(1);
                continue;
            }
            let cache_key = normalized_candidate_url(&packed.candidate.url);
            if !cache.contains_key(&cache_key) && !prefetched.contains_key(&cache_key) {
                let maximum = self
                    .parallel_source_fetches
                    .min(usize::from(max_sources) - sources.len());
                let mut batch_domains = per_domain.clone();
                let mut batch_urls = BTreeSet::new();
                let mut batch = Vec::new();
                for (offset, next) in packing.candidates[candidate_index..].iter().enumerate() {
                    if shortlist
                        .is_some_and(|selected| !selected.contains(&(candidate_index + offset)))
                    {
                        continue;
                    }
                    let domain = candidate_domain(&next.candidate.url);
                    let key = normalized_candidate_url(&next.candidate.url);
                    if batch_domains.get(&domain).copied().unwrap_or(0) >= MAX_SOURCES_PER_DOMAIN
                        || cache.contains_key(&key)
                        || prefetched.contains_key(&key)
                        || !batch_urls.insert(key.clone())
                    {
                        continue;
                    }
                    *batch_domains.entry(domain).or_default() += 1;
                    batch.push((key, next.candidate.url.as_str()));
                    if batch.len() >= maximum {
                        break;
                    }
                }
                let reader = &self.reader;
                let fetched = std::thread::scope(|scope| {
                    let jobs = batch
                        .into_iter()
                        .map(|(key, url)| (key, scope.spawn(move || reader.fetch(url))))
                        .collect::<Vec<_>>();
                    jobs.into_iter()
                        .map(|(key, job)| {
                            (
                                key,
                                job.join()
                                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
                            )
                        })
                        .collect::<Vec<_>>()
                });
                prefetched.extend(fetched);
            }
            let result = cache.get(&cache_key).cloned().map_or_else(
                || {
                    let response = prefetched
                        .remove(&cache_key)
                        .unwrap_or_else(|| self.reader.fetch(&packed.candidate.url));
                    self.extract_candidate(
                        &packed.candidate,
                        response,
                        now_unix_ms,
                        date_requirement,
                    )
                    .inspect(|source| {
                        cache.insert(cache_key.clone(), source.clone());
                    })
                },
                Ok,
            );
            match result {
                Ok(source) if digests.insert(source.snapshot.snapshot_sha256) => {
                    *per_domain.entry(domain.clone()).or_default() += 1;
                    selected.push(PackedSourceSelection {
                        url: packed.candidate.url.clone(),
                        domain,
                        snapshot_sha256: source.snapshot.snapshot_sha256,
                        query_indexes: packed.query_indexes.clone(),
                        purposes: packed.purposes.clone(),
                        source_quality: packed.candidate.source_quality,
                    });
                    sources.push(source);
                }
                Ok(source) => failures.push(ResearchFailure {
                    stage: ResearchFailureStage::DuplicateSource,
                    subject: packed.candidate.url.clone(),
                    detail: format!("duplicate snapshot {}", source.snapshot.snapshot_sha256),
                }),
                Err((stage, detail)) => failures.push(ResearchFailure {
                    stage,
                    subject: packed.candidate.url.clone(),
                    detail,
                }),
            }
        }
        RetrievedSources {
            sources,
            selected,
            domain_cap_skip_count,
            failures,
        }
    }

    fn extract_candidate(
        &self,
        candidate: &SearchCandidate,
        response: Result<FetchResponse, FetchError>,
        now_unix_ms: u64,
        date_requirement: &DateRequirement,
    ) -> Result<ExtractedSource, (ResearchFailureStage, String)> {
        let response =
            response.map_err(|error| (ResearchFailureStage::Fetch, error.to_string()))?;
        if is_authentication_url(&response.final_url) {
            return Err((
                ResearchFailureStage::Fetch,
                "source redirected to an authentication endpoint".into(),
            ));
        }
        if is_generic_root_url(&response.final_url) && !is_generic_root_url(&candidate.url) {
            return Err((
                ResearchFailureStage::Fetch,
                "source redirected from a specific result to a generic site root".into(),
            ));
        }
        let (applicable_date, valid_until) = snapshot_dates(date_requirement, now_unix_ms);
        let snapshot = retain_snapshot(
            self.store,
            response,
            now_unix_ms,
            candidate.published_date.clone(),
            applicable_date,
            valid_until,
        )
        .map_err(|error| (ResearchFailureStage::Snapshot, error.to_string()))?;
        let extraction = match self.pdf_extractor {
            Some(pdf_extractor) => extract_source_with_pdf(self.store, snapshot, pdf_extractor),
            None => extract_source(self.store, snapshot),
        };
        extraction.map_err(|error| (ResearchFailureStage::Extraction, error.to_string()))
    }
}

impl ResearchRefinementReceipt {
    /// Verify the exact preliminary source set and model packet that were
    /// frozen before the single follow-up plan was accepted.
    pub fn verify_integrity(
        &self,
        store: &EvidenceStore,
        initial_plan: &SearchPlan,
        preferred_domains: &[String],
    ) -> Result<(), ResearchServiceError> {
        self.initial_source_packing
            .verify_integrity(store, preferred_domains)?;
        self.initial_model_evidence_packing
            .verify_integrity(store)?;
        self.follow_up_plan.validate_against(initial_plan)?;
        let bytes = store.read_verified(
            self.initial_model_evidence_packing.packed_sources_sha256,
            self.initial_model_evidence_packing.packed_sources_bytes,
            self.initial_model_evidence_packing.maximum_serialized_bytes,
        )?;
        let packed = serde_json::from_slice::<Vec<ExtractedSource>>(&bytes)
            .map_err(|error| invalid_packing_receipt(format!("refinement packet: {error}")))?;
        let selected = self
            .initial_source_packing
            .selected
            .iter()
            .map(|source| source.snapshot_sha256)
            .collect::<BTreeSet<_>>();
        if packed
            .iter()
            .any(|source| !selected.contains(&source.snapshot.snapshot_sha256))
        {
            return Err(invalid_packing_receipt(
                "refinement packet contains a source outside the preliminary selection",
            ));
        }
        Ok(())
    }
}

impl ResearchCoverageReceipt {
    pub fn verify_integrity(&self) -> Result<(), ResearchServiceError> {
        self.policy.validate()?;
        self.program.validate()?;
        if self.rounds.is_empty() || self.rounds.len() > usize::from(self.policy.max_rounds) {
            return Err(ResearchServiceError::InvalidCoverageReceipt(
                "coverage round count is outside its policy".into(),
            ));
        }
        let mut query_count = 0_u16;
        for (index, round) in self.rounds.iter().enumerate() {
            if round.evaluation.round != u8::try_from(index + 1).unwrap_or(u8::MAX)
                || (index + 1 < self.rounds.len()
                    && (round.evaluation.decision != ResearchCoverageDecision::Continue
                        || round.added_source_count == 0))
            {
                return Err(ResearchServiceError::InvalidCoverageReceipt(
                    "coverage round sequence or progress changed".into(),
                ));
            }
            query_count = query_count.saturating_add(
                u16::try_from(round.evaluation.accepted_follow_up_plan.queries.len())
                    .unwrap_or(u16::MAX),
            );
        }
        if self
            .rounds
            .last()
            .is_none_or(|round| round.evaluation.decision != self.final_decision)
            || query_count != self.total_follow_up_queries
            || self.total_follow_up_queries > self.policy.max_total_follow_up_queries
        {
            return Err(ResearchServiceError::InvalidCoverageReceipt(
                "coverage terminal decision or query accounting changed".into(),
            ));
        }
        let mut unsigned = self.clone();
        unsigned.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
        if self.integrity_sha256 == Sha256Digest::from_bytes([0; 32])
            || digest_json(&unsigned)? != self.integrity_sha256
        {
            return Err(ResearchServiceError::InvalidCoverageReceipt(
                "coverage receipt integrity mismatch".into(),
            ));
        }
        Ok(())
    }
}

impl ResearchSourceScoutReceipt {
    /// Verify that every semantic choice is an index into the exact retained
    /// controller candidate order and that no URL was introduced by a model.
    pub fn verify_integrity(&self, store: &EvidenceStore) -> Result<(), ResearchServiceError> {
        let mut unsigned = self.clone();
        unsigned.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
        if digest_json(&unsigned)? != self.integrity_sha256 {
            return Err(invalid_scout_receipt("integrity digest mismatch"));
        }
        let bytes = store.read_verified(
            self.candidate_order_sha256,
            self.candidate_order_bytes,
            maximum_candidate_evidence_bytes(),
        )?;
        let candidates = serde_json::from_slice::<Vec<PackedCandidate>>(&bytes)
            .map_err(|error| invalid_scout_receipt(format!("candidate evidence: {error}")))?;
        if candidates.len() != self.candidate_count {
            return Err(invalid_scout_receipt("candidate count mismatch"));
        }
        validate_scout_selection(
            &ResearchScoutSelection {
                choices: self.choices.clone(),
            },
            candidates.len(),
        )?;
        Ok(())
    }
}

fn validate_scout_selection(
    selection: &ResearchScoutSelection,
    candidate_count: usize,
) -> Result<BTreeSet<usize>, ResearchServiceError> {
    let maximum = candidate_count.min(MAX_SCOUT_CHOICES);
    if selection.choices.len() > maximum {
        return Err(invalid_scout_receipt(format!(
            "expected at most {maximum} choices, got {}",
            selection.choices.len()
        )));
    }
    let mut selected = BTreeSet::new();
    for choice in &selection.choices {
        let index = usize::from(choice.candidate_index);
        if index >= candidate_count || !selected.insert(index) {
            return Err(invalid_scout_receipt(
                "choice index is absent or duplicated",
            ));
        }
        let reason = choice.reason.trim();
        if reason.is_empty() || reason.len() > 512 || choice.reason.chars().any(char::is_control) {
            return Err(invalid_scout_receipt("choice reason is invalid"));
        }
    }
    Ok(selected)
}

impl SourcePackingReceipt {
    /// Verify the self-hash, retained candidate inputs, deterministic packing,
    /// and bounded selected-source projection.
    ///
    /// # Errors
    ///
    /// Returns an error when retained evidence is missing or corrupt, when the
    /// receipt was modified, or when its source projection is inconsistent.
    pub fn verify_integrity(
        &self,
        store: &EvidenceStore,
        preferred_domains: &[String],
    ) -> Result<(), ResearchServiceError> {
        if !matches!(
            self.algorithm_revision.as_str(),
            SOURCE_PACKING_REVISION | LEGACY_SOURCE_PACKING_REVISION
        ) {
            return Err(invalid_packing_receipt("unknown algorithm revision"));
        }
        let mut unsigned = self.clone();
        unsigned.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
        if digest_json(&unsigned)? != self.integrity_sha256 {
            return Err(invalid_packing_receipt("integrity digest mismatch"));
        }

        let candidate_bytes = store.read_verified(
            self.candidate_set_sha256,
            self.candidate_set_bytes,
            maximum_candidate_evidence_bytes(),
        )?;
        let lanes = serde_json::from_slice::<Vec<CandidateLane>>(&candidate_bytes)
            .map_err(|error| invalid_packing_receipt(format!("candidate evidence: {error}")))?;
        let observed_candidate_count = lanes
            .iter()
            .try_fold(0_usize, |total, lane| {
                total.checked_add(lane.candidates.len())
            })
            .ok_or_else(|| invalid_packing_receipt("candidate count overflow"))?;
        if observed_candidate_count != self.candidate_count {
            return Err(invalid_packing_receipt("candidate count mismatch"));
        }

        let (expected_packed, expected_duplicates) =
            if self.algorithm_revision == LEGACY_SOURCE_PACKING_REVISION {
                pack_candidates_legacy(lanes, preferred_domains)
            } else {
                pack_candidates(lanes, preferred_domains)
            };
        let packed_bytes = store.read_verified(
            self.packed_order_sha256,
            self.packed_order_bytes,
            maximum_candidate_evidence_bytes(),
        )?;
        let retained_packed = serde_json::from_slice::<Vec<PackedCandidate>>(&packed_bytes)
            .map_err(|error| invalid_packing_receipt(format!("packed evidence: {error}")))?;
        if retained_packed != expected_packed
            || retained_packed.len() != self.unique_candidate_count
            || expected_duplicates != self.duplicate_url_count
        {
            return Err(invalid_packing_receipt(
                "deterministic packing projection mismatch",
            ));
        }
        self.verify_selection_projection(&retained_packed)
    }

    fn verify_selection_projection(
        &self,
        packed: &[PackedCandidate],
    ) -> Result<(), ResearchServiceError> {
        if self.max_sources_per_domain != u16::try_from(MAX_SOURCES_PER_DOMAIN).unwrap_or(u16::MAX)
            || self.selected.len() > usize::from(self.max_sources)
        {
            return Err(invalid_packing_receipt("invalid source cap"));
        }
        let mut domain_counts = BTreeMap::<&str, usize>::new();
        let mut previous_position = None;
        let mut seen_urls = BTreeSet::new();
        for selected in &self.selected {
            if selected.domain != candidate_domain(&selected.url)
                || !seen_urls.insert(normalized_candidate_url(&selected.url))
            {
                return Err(invalid_packing_receipt("invalid selected URL projection"));
            }
            let position = packed
                .iter()
                .position(|candidate| {
                    normalized_candidate_url(&candidate.candidate.url)
                        == normalized_candidate_url(&selected.url)
                })
                .ok_or_else(|| invalid_packing_receipt("selected source was not a candidate"))?;
            if previous_position.is_some_and(|previous| position <= previous) {
                return Err(invalid_packing_receipt("selected order is not stable"));
            }
            previous_position = Some(position);
            let source = &packed[position];
            if source.query_indexes != selected.query_indexes
                || source.purposes != selected.purposes
                || source.candidate.source_quality != selected.source_quality
            {
                return Err(invalid_packing_receipt("selected source metadata mismatch"));
            }
            let count = domain_counts.entry(selected.domain.as_str()).or_default();
            *count = count.saturating_add(1);
            if *count > MAX_SOURCES_PER_DOMAIN {
                return Err(invalid_packing_receipt("selected domain exceeds cap"));
            }
        }
        let covered = self
            .selected
            .iter()
            .flat_map(|source| source.purposes.iter().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        if covered != self.covered_purposes {
            return Err(invalid_packing_receipt("covered-purpose mismatch"));
        }
        Ok(())
    }
}

impl ModelEvidencePackingReceipt {
    pub fn verify_integrity(&self, store: &EvidenceStore) -> Result<(), ResearchServiceError> {
        if !matches!(
            self.algorithm_revision.as_str(),
            MODEL_EVIDENCE_PACKING_REVISION | LEGACY_MODEL_EVIDENCE_PACKING_REVISION
        ) || self.maximum_serialized_bytes
            != u64::try_from(MAX_MODEL_EVIDENCE_JSON_BYTES).unwrap_or(u64::MAX)
            || self.packed_sources_bytes > self.maximum_serialized_bytes
        {
            return Err(invalid_model_evidence_packing_receipt(
                "algorithm revision or byte budget changed",
            ));
        }
        let bytes = store.read_verified(
            self.packed_sources_sha256,
            self.packed_sources_bytes,
            self.maximum_serialized_bytes,
        )?;
        let packed = serde_json::from_slice::<Vec<ExtractedSource>>(&bytes).map_err(|error| {
            invalid_model_evidence_packing_receipt(format!("packed evidence: {error}"))
        })?;
        let selected_evidence_ids = packed
            .iter()
            .flat_map(|source| {
                source
                    .evidence_spans
                    .iter()
                    .map(|span| span.evidence_id.clone())
            })
            .collect::<Vec<_>>();
        let span_count = selected_evidence_ids.len();
        let payload = ModelEvidencePackingPayload {
            algorithm_revision: &self.algorithm_revision,
            maximum_serialized_bytes: self.maximum_serialized_bytes,
            packed_sources_sha256: self.packed_sources_sha256,
            packed_sources_bytes: self.packed_sources_bytes,
            source_count: self.source_count,
            span_count: self.span_count,
            selected_evidence_ids: &self.selected_evidence_ids,
        };
        if packed.len() != self.source_count
            || span_count != self.span_count
            || selected_evidence_ids != self.selected_evidence_ids
            || digest_json(&payload)? != self.integrity_sha256
        {
            return Err(invalid_model_evidence_packing_receipt(
                "deterministic model-evidence projection mismatch",
            ));
        }
        Ok(())
    }
}

struct LexicalQuery {
    terms: BTreeSet<String>,
    phrases: BTreeSet<String>,
    structured_values_requested: bool,
}

impl LexicalQuery {
    fn new(value: &str) -> Self {
        let tokens = lexical_tokens(value);
        let terms = tokens.iter().cloned().collect::<BTreeSet<_>>();
        let phrases = tokens
            .windows(2)
            .map(|pair| format!("{} {}", pair[0], pair[1]))
            .collect();
        let structured_values_requested = [
            "artifact", "checksum", "digest", "download", "firmware", "hash", "sha256", "version",
        ]
        .iter()
        .any(|term| terms.contains(*term));
        Self {
            terms,
            phrases,
            structured_values_requested,
        }
    }
}

#[derive(Clone, Copy)]
struct RankedSpan<'a> {
    span: &'a EvidenceSpan,
    source_context: bool,
    prose_evidence: bool,
    phrase_hits: usize,
    structured_hits: usize,
    term_hits: usize,
    original_index: usize,
}

fn lexical_tokens(value: &str) -> Vec<String> {
    value
        .split(|character: char| !character.is_ascii_alphanumeric())
        .filter(|term| term.len() >= 3 && !lexical_stopword(term))
        .map(str::to_ascii_lowercase)
        .collect()
}

fn lexical_stopword(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "and"
            | "are"
            | "can"
            | "for"
            | "from"
            | "how"
            | "its"
            | "research"
            | "that"
            | "the"
            | "then"
            | "this"
            | "was"
            | "were"
            | "what"
            | "when"
            | "where"
            | "who"
            | "why"
            | "will"
            | "with"
    )
}

fn prose_ranking_text(value: &str) -> String {
    value
        .lines()
        .filter(|line| {
            let line = line.trim_start();
            let reference = line
                .strip_prefix('[')
                .and_then(|tail| tail.split_once("]:"));
            !reference.is_some_and(|(id, _)| {
                !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit())
            })
        })
        .flat_map(str::split_whitespace)
        .filter(|word| !word.starts_with("https://") && !word.starts_with("http://"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn narrative_word_count(value: &str) -> usize {
    value
        .lines()
        .filter_map(|line| {
            let line = line.trim_start();
            let after_number =
                line.trim_start_matches(|character: char| character.is_ascii_digit());
            let numbered_list = after_number.len() < line.len()
                && (after_number.starts_with(". ") || after_number.starts_with(") "));
            if line.starts_with(['#', '*', '-', '[', ']']) || numbered_list {
                return None;
            }
            let words = lexical_tokens(&prose_ranking_text(line)).len();
            // Many short menu labels do not form a narrative paragraph.
            (words >= 8).then_some(words)
        })
        .sum()
}

fn source_date_context(value: &str) -> bool {
    if value.len() > 512 {
        return false;
    }
    value.lines().any(|line| {
        let text = line.trim_start().to_ascii_lowercase();
        (text.starts_with("updated ")
            || text.starts_with("published ")
            || text.starts_with("last updated "))
            && text
                .split(|character: char| !character.is_ascii_digit())
                .any(|number| number.len() == 4)
    })
}

fn ranked_spans<'a>(spans: &'a [EvidenceSpan], query: &LexicalQuery) -> Vec<RankedSpan<'a>> {
    // Preserve one short source-stated absolute publication/update header.
    // A live quote widget must not obscure an older article's date context.
    let context_index = (!query.structured_values_requested)
        .then(|| {
            spans
                .iter()
                .position(|span| source_date_context(&span.text))
        })
        .flatten();
    let mut ranked = spans
        .iter()
        .enumerate()
        .map(|(index, span)| {
            // HTML-to-text reference appendices repeat article slugs and can
            // outscore the article itself. Rank prose queries on visible words;
            // retain raw spans and their exact byte ranges without alteration.
            // Artifact queries still need literal download URLs and hashes.
            let ranking_text = if query.structured_values_requested {
                span.text.clone()
            } else {
                prose_ranking_text(&span.text)
            };
            let tokens = lexical_tokens(&ranking_text);
            let terms = tokens.iter().cloned().collect::<BTreeSet<_>>();
            let phrases = tokens
                .windows(2)
                .map(|pair| format!("{} {}", pair[0], pair[1]))
                .collect::<BTreeSet<_>>();
            let phrase_hits = query.phrases.intersection(&phrases).count();
            let term_hits = query.terms.intersection(&terms).count();
            RankedSpan {
                span,
                source_context: context_index == Some(index),
                prose_evidence: !query.structured_values_requested
                    && term_hits > 0
                    && narrative_word_count(&span.text) >= 12,
                phrase_hits,
                structured_hits: if query.structured_values_requested
                    && (phrase_hits > 0 || term_hits > 0)
                {
                    structured_signal_hits(&span.text)
                } else {
                    0
                },
                term_hits,
                original_index: index,
            }
        })
        .collect::<Vec<_>>();
    ranked.sort_by(|left, right| {
        right
            .source_context
            .cmp(&left.source_context)
            .then_with(|| right.prose_evidence.cmp(&left.prose_evidence))
            .then_with(|| right.phrase_hits.cmp(&left.phrase_hits))
            .then_with(|| right.structured_hits.cmp(&left.structured_hits))
            .then_with(|| right.term_hits.cmp(&left.term_hits))
            .then_with(|| left.original_index.cmp(&right.original_index))
    });
    ranked
}

fn structured_signal_hits(value: &str) -> usize {
    let has_long_hex = value
        .split(|character: char| !character.is_ascii_hexdigit())
        .any(|token| token.len() >= 32);
    let has_version = value.as_bytes().windows(3).any(|window| {
        window[0].is_ascii_digit() && window[1] == b'.' && window[2].is_ascii_digit()
    });
    let has_project_identifier = value
        .split(char::is_whitespace)
        .map(|token| {
            token.trim_matches(|character: char| {
                !character.is_ascii_alphanumeric() && character != '_'
            })
        })
        .any(|token| {
            token.len() >= 5
                && token.contains('_')
                && token.bytes().any(|byte| byte.is_ascii_alphabetic())
                && token.bytes().any(|byte| byte.is_ascii_digit())
        });
    usize::from(has_long_hex) + usize::from(has_version) + usize::from(has_project_identifier)
}

fn try_pack_model_span(
    packed: &mut [ExtractedSource],
    source_index: usize,
    span: &EvidenceSpan,
) -> Result<bool, ResearchServiceError> {
    if packed[source_index]
        .evidence_spans
        .iter()
        .any(|selected| selected.evidence_id == span.evidence_id)
    {
        return Ok(false);
    }
    packed[source_index].evidence_spans.push(span.clone());
    let active_sources = packed
        .iter()
        .filter(|source| !source.evidence_spans.is_empty())
        .collect::<Vec<_>>();
    if serialize_receipt_data(&active_sources)?.len() > MAX_MODEL_EVIDENCE_JSON_BYTES {
        packed[source_index].evidence_spans.pop();
        Ok(false)
    } else {
        Ok(true)
    }
}

fn pack_candidates(
    lanes: Vec<CandidateLane>,
    preferred_domains: &[String],
) -> (Vec<PackedCandidate>, usize) {
    pack_candidates_with_policy(lanes, preferred_domains, true)
}

fn pack_candidates_legacy(
    lanes: Vec<CandidateLane>,
    preferred_domains: &[String],
) -> (Vec<PackedCandidate>, usize) {
    pack_candidates_with_policy(lanes, preferred_domains, false)
}

fn pack_candidates_with_policy(
    mut lanes: Vec<CandidateLane>,
    preferred_domains: &[String],
    honor_query_domains: bool,
) -> (Vec<PackedCandidate>, usize) {
    for lane in &mut lanes {
        let mut ranked = std::mem::take(&mut lane.candidates)
            .into_iter()
            .enumerate()
            .map(|(index, candidate)| {
                let query_preferred = honor_query_domains
                    && candidate_matches_domains(&candidate.url, &lane.preferred_domains);
                let request_preferred =
                    candidate_matches_domains(&candidate.url, preferred_domains);
                (
                    request_preferred,
                    query_preferred,
                    candidate.source_quality,
                    index,
                    candidate,
                )
            })
            .collect::<Vec<_>>();
        ranked.sort_by(|left, right| {
            right
                .0
                .cmp(&left.0)
                .then_with(|| right.1.cmp(&left.1))
                .then_with(|| right.2.cmp(&left.2))
                .then_with(|| left.3.cmp(&right.3))
        });
        lane.candidates = ranked
            .into_iter()
            .map(|(_, _, _, _, candidate)| candidate)
            .collect();
    }

    let maximum_lane_length = lanes
        .iter()
        .map(|lane| lane.candidates.len())
        .max()
        .unwrap_or(0);
    let mut packed = Vec::<PackedCandidate>::new();
    let mut positions = BTreeMap::<String, usize>::new();
    let mut duplicate_url_count = 0_usize;
    for rank in 0..maximum_lane_length {
        for lane in &lanes {
            let Some(candidate) = lane.candidates.get(rank) else {
                continue;
            };
            let key = normalized_candidate_url(&candidate.url);
            if let Some(position) = positions.get(&key).copied() {
                duplicate_url_count = duplicate_url_count.saturating_add(1);
                let existing = &mut packed[position];
                if !existing.query_indexes.contains(&lane.query_index) {
                    existing.query_indexes.push(lane.query_index);
                }
                if !existing.purposes.contains(&lane.purpose) {
                    existing.purposes.push(lane.purpose);
                    existing.purposes.sort();
                }
                continue;
            }
            positions.insert(key, packed.len());
            packed.push(PackedCandidate {
                candidate: candidate.clone(),
                query_indexes: vec![lane.query_index],
                purposes: vec![lane.purpose],
            });
        }
    }
    (packed, duplicate_url_count)
}

fn explicit_site_domains(query: &str) -> Vec<String> {
    let mut domains = query
        .split_ascii_whitespace()
        .filter_map(|token| {
            let candidate = token.trim_matches(['"', '\'', '(', ')', ',', ';']);
            let (operator, operand) = candidate.split_once(':')?;
            if !operator.eq_ignore_ascii_case("site") {
                return None;
            }
            let domain = operand
                .trim_matches(['"', '\'', '(', ')', ',', ';'])
                .trim_end_matches('.')
                .to_ascii_lowercase();
            match url::Host::parse(&domain) {
                Ok(url::Host::Domain(normalized)) if normalized.contains('.') => Some(normalized),
                _ => None,
            }
        })
        .collect::<Vec<_>>();
    domains.sort();
    domains.dedup();
    domains
}

fn candidate_matches_domains(candidate_url: &str, domains: &[String]) -> bool {
    if domains.is_empty() {
        return true;
    }
    url::Url::parse(candidate_url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
        .is_some_and(|host| {
            domains.iter().any(|domain| {
                host.eq_ignore_ascii_case(domain)
                    || host.ends_with(&format!(".{}", domain.to_ascii_lowercase()))
            })
        })
}

fn normalized_candidate_url(value: &str) -> String {
    url::Url::parse(value).map_or_else(
        |_| value.to_owned(),
        |mut url| {
            url.set_fragment(None);
            url.to_string()
        },
    )
}

fn candidate_rejection_reason(candidate: &SearchCandidate) -> Option<&'static str> {
    if is_authentication_url(&candidate.url) {
        Some("authentication or sign-in URL is not research evidence")
    } else if candidate.source_quality == SourceQuality::Unknown
        && is_generic_root_url(&candidate.url)
    {
        Some("generic site root with unknown provenance is not specific evidence")
    } else {
        None
    }
}

fn is_authentication_url(value: &str) -> bool {
    let Ok(url) = url::Url::parse(value) else {
        return false;
    };
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    let path = url.path().to_ascii_lowercase();
    host.starts_with("accounts.")
        || host.starts_with("login.")
        || path.split('/').any(|segment| {
            matches!(
                segment,
                "login" | "signin" | "sign-in" | "oauth" | "authorize" | "auth"
            )
        })
}

fn is_generic_root_url(value: &str) -> bool {
    url::Url::parse(value)
        .is_ok_and(|url| (url.path().is_empty() || url.path() == "/") && url.query().is_none())
}

fn coverage_locked_candidate_lanes(
    prepared: &PreparedSources,
    follow_up_lanes: Vec<CandidateLane>,
) -> Result<Vec<CandidateLane>, ResearchServiceError> {
    let mut lanes = Vec::with_capacity(
        prepared
            .source_packing
            .selected
            .len()
            .saturating_add(follow_up_lanes.len()),
    );
    for selected in &prepared.source_packing.selected {
        let packed = prepared
            .packing
            .candidates
            .iter()
            .find(|candidate| {
                normalized_candidate_url(&candidate.candidate.url)
                    == normalized_candidate_url(&selected.url)
            })
            .ok_or_else(|| {
                ResearchServiceError::InvalidCoverageReceipt(
                    "locked source is absent from its retained candidate set".into(),
                )
            })?;
        let query_index = selected.query_indexes.first().copied().ok_or_else(|| {
            ResearchServiceError::InvalidCoverageReceipt(
                "locked source has no originating query".into(),
            )
        })?;
        let purpose = selected.purposes.first().copied().ok_or_else(|| {
            ResearchServiceError::InvalidCoverageReceipt(
                "locked source has no evidence purpose".into(),
            )
        })?;
        lanes.push(CandidateLane {
            query_index,
            purpose,
            preferred_domains: Vec::new(),
            search_evidence_sha256: None,
            candidates: vec![packed.candidate.clone()],
        });
    }
    lanes.extend(follow_up_lanes);
    Ok(lanes)
}

fn candidate_domain(value: &str) -> String {
    url::Url::parse(value)
        .ok()
        .and_then(|url| {
            url.host_str()
                .map(|host| host.trim_end_matches('.').to_ascii_lowercase())
        })
        .unwrap_or_else(|| "invalid-url".into())
}

fn repository_query_index(
    plan: &SearchPlan,
    refinement: &SearchRefinementPlan,
    coverage_query_count: u16,
) -> u16 {
    u16::try_from(plan.queries.len().saturating_add(refinement.queries.len()))
        .unwrap_or(u16::MAX)
        .saturating_add(coverage_query_count)
}

fn digest_json(value: &impl Serialize) -> Result<Sha256Digest, ResearchServiceError> {
    serialize_receipt_data(value).map(|bytes| Sha256Digest::hash(&bytes))
}

fn serialize_receipt_data(value: &impl Serialize) -> Result<Vec<u8>, ResearchServiceError> {
    serde_json::to_vec(value)
        .map_err(|error| ResearchServiceError::ReceiptSerialization(error.to_string()))
}

const fn maximum_candidate_evidence_bytes() -> u64 {
    16 * 1024 * 1024
}

fn invalid_packing_receipt(detail: impl Into<String>) -> ResearchServiceError {
    ResearchServiceError::InvalidSourcePackingReceipt(detail.into())
}

fn invalid_model_evidence_packing_receipt(detail: impl Into<String>) -> ResearchServiceError {
    ResearchServiceError::InvalidModelEvidencePackingReceipt(detail.into())
}

fn invalid_scout_receipt(detail: impl Into<String>) -> ResearchServiceError {
    ResearchServiceError::InvalidSourceScoutReceipt(detail.into())
}

fn snapshot_dates(
    requirement: &DateRequirement,
    now_unix_ms: u64,
) -> (Option<String>, Option<u64>) {
    match requirement {
        DateRequirement::Any => (None, None),
        DateRequirement::AsOf { date } | DateRequirement::PublishedOnOrAfter { date } => {
            (Some(date.clone()), None)
        }
        DateRequirement::FreshWithinDays { days } => {
            let lifespan = u64::from(*days).saturating_mul(86_400_000);
            (None, now_unix_ms.checked_add(lifespan))
        }
    }
}

fn empty_answer(source_count: usize) -> ResearchAnswer {
    ResearchAnswer {
        outcome: ResearchOutcome::EvidenceInsufficient,
        claims: Vec::new(),
        decisions: Vec::new(),
        conflicts: Vec::new(),
        deduplicated_source_count: source_count,
    }
}

fn source_quality_by_id(
    sources: &[ExtractedSource],
    packing: &SourcePackingReceipt,
    preferred_domains: &[String],
) -> BTreeMap<String, SourceQuality> {
    let quality_by_snapshot = packing
        .selected
        .iter()
        .map(|selection| (selection.snapshot_sha256, selection.source_quality))
        .collect::<BTreeMap<_, _>>();
    sources
        .iter()
        .filter_map(|source| {
            quality_by_snapshot
                .get(&source.snapshot.snapshot_sha256)
                .copied()
                .map(|quality| {
                    let quality = if quality < SourceQuality::Primary
                        && preferred_specific_url(&source.snapshot.final_url, preferred_domains)
                    {
                        // Matching the request's exact preferred domain is a
                        // bounded provenance hint, never OfficialPrimary.
                        SourceQuality::Primary
                    } else {
                        quality
                    };
                    (source.snapshot.source_id.clone(), quality)
                })
        })
        .collect()
}

fn preferred_specific_url(value: &str, preferred_domains: &[String]) -> bool {
    let Ok(url) = url::Url::parse(value) else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    !is_generic_root_url(value)
        && preferred_domains.iter().any(|domain| {
            host.eq_ignore_ascii_case(domain)
                || host
                    .to_ascii_lowercase()
                    .ends_with(&format!(".{}", domain.to_ascii_lowercase()))
        })
}

fn adapter_error(error: AdapterFailure) -> ResearchServiceError {
    if error.validate().is_err() {
        ResearchServiceError::MalformedAdapterFailure
    } else {
        ResearchServiceError::Adapter {
            code: error.code,
            message: error.message,
        }
    }
}

#[derive(Debug, Error)]
pub enum ResearchServiceError {
    #[error("invalid research session capability")]
    InvalidSessionCapability,
    #[error("public read access is not enabled for this session")]
    NetworkNotAuthorized,
    #[error("research request or plan is invalid: {0}")]
    Contract(#[from] ResearchContractError),
    #[error("evidence-coverage controller rejected the research state: {0}")]
    Coverage(#[from] crate::coverage::ResearchCoverageError),
    #[error("research adapter failed ({code}): {message}")]
    Adapter { code: String, message: String },
    #[error("research adapter returned an unbounded or malformed failure")]
    MalformedAdapterFailure,
    #[error("citation gate failed: {0}")]
    Citation(#[from] crate::citation::CitationGateError),
    #[error("source-packing receipt serialization failed: {0}")]
    ReceiptSerialization(String),
    #[error("source-packing receipt is invalid: {0}")]
    InvalidSourcePackingReceipt(String),
    #[error("model-evidence-packing receipt is invalid: {0}")]
    InvalidModelEvidencePackingReceipt(String),
    #[error("source-scout receipt is invalid: {0}")]
    InvalidSourceScoutReceipt(String),
    #[error("evidence-coverage receipt is invalid: {0}")]
    InvalidCoverageReceipt(String),
    #[error("repository exploration evidence or integrity failed: {0}")]
    RepositoryExploration(String),
    #[error("source-packing evidence storage failed: {0}")]
    Evidence(#[from] EvidenceError),
}

impl From<FetchError> for ResearchServiceError {
    fn from(error: FetchError) -> Self {
        Self::Adapter {
            code: "fetch".into(),
            message: error.to_string(),
        }
    }
}

impl From<SnapshotError> for ResearchServiceError {
    fn from(error: SnapshotError) -> Self {
        Self::Adapter {
            code: "snapshot".into(),
            message: error.to_string(),
        }
    }
}

impl From<ExtractError> for ResearchServiceError {
    fn from(error: ExtractError) -> Self {
        Self::Adapter {
            code: "extract".into(),
            message: error.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AdapterFailure, ClaimGrouper, ClaimSynthesizer, LexicalQuery, ResearchPlanner,
        ResearchPlannerWithScout, ResearchScoutCandidate, ResearchScoutChoice, ResearchScoutPhase,
        ResearchScoutSelection, ResearchSessionCapability, ResearchSourceScout,
        ResearchVerificationMode, ResearchWebService, SearchProvider, ranked_spans,
    };
    use crate::citation::{
        ClaimComparisonCandidate, ClaimComparisonGroup, ClaimKind, ClaimProposal,
        ClaimSupportAssessment, ClaimSupportAssessor, ClaimSupportVerdict, EvidenceSupport,
        ResearchOutcome,
    };
    use crate::contract::{
        DateRequirement, ResearchWebRequest, SearchCandidate, SearchCategory, SearchPlan,
        SearchQuery, SourceQuality,
    };
    use crate::fetch::{
        AddressResolver, BoundedHttpReader, FetchError, FetchLimits, HttpTransport, RawHttpResponse,
    };
    use crate::snapshot::{ContentKind, SourceSnapshot};
    use crate::url_policy::{PublicUrl, UrlPolicy};
    use local_ai_core::Sha256Digest;
    use local_ai_store::EvidenceStore;
    use std::collections::VecDeque;
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use std::time::Duration;
    use tempfile::tempdir;

    #[test]
    fn semantic_scout_accepts_an_adaptive_bounded_set_of_unique_indexes() {
        let selection = super::ResearchScoutSelection {
            choices: vec![
                super::ResearchScoutChoice {
                    candidate_index: 4,
                    reason: "official primary source".into(),
                },
                super::ResearchScoutChoice {
                    candidate_index: 1,
                    reason: "directly answers the request".into(),
                },
                super::ResearchScoutChoice {
                    candidate_index: 3,
                    reason: "material counterevidence".into(),
                },
            ],
        };
        assert_eq!(
            super::validate_scout_selection(&selection, 5)
                .expect("valid semantic shortlist")
                .into_iter()
                .collect::<Vec<_>>(),
            vec![1, 3, 4]
        );

        let mut duplicate = selection.clone();
        duplicate.choices[2].candidate_index = 1;
        assert!(super::validate_scout_selection(&duplicate, 5).is_err());

        let mut invented = selection.clone();
        invented.choices[2].candidate_index = 5;
        assert!(super::validate_scout_selection(&invented, 5).is_err());

        let mut fewer = selection;
        fewer.choices.pop();
        assert!(super::validate_scout_selection(&fewer, 5).is_ok());
        assert!(
            super::validate_scout_selection(
                &super::ResearchScoutSelection {
                    choices: Vec::new()
                },
                5
            )
            .is_ok()
        );
        let eight = ResearchScoutSelection {
            choices: (0_u16..8)
                .map(|candidate_index| ResearchScoutChoice {
                    candidate_index,
                    reason: format!("relevant source {candidate_index}"),
                })
                .collect(),
        };
        assert!(super::validate_scout_selection(&eight, 12).is_ok());
        let mut nine = eight;
        nine.choices.push(ResearchScoutChoice {
            candidate_index: 8,
            reason: "ninth candidate exceeds the compact evidence budget".into(),
        });
        assert!(super::validate_scout_selection(&nine, 12).is_err());
    }

    #[test]
    fn candidate_sanitation_rejects_auth_and_generic_unknown_roots() {
        assert_eq!(
            super::candidate_rejection_reason(&candidate_with_quality(
                "https://accounts.google.com/signin",
                SourceQuality::Unknown,
            )),
            Some("authentication or sign-in URL is not research evidence")
        );
        assert!(
            super::candidate_rejection_reason(&candidate_with_quality(
                "https://github.com/",
                SourceQuality::Unknown,
            ))
            .is_some()
        );
        assert!(
            super::candidate_rejection_reason(&candidate_with_quality(
                "https://docs.python.org/3/library/tarfile.html",
                SourceQuality::Unknown,
            ))
            .is_none()
        );
        assert_eq!(
            super::normalized_candidate_url("https://example.com/docs#section"),
            "https://example.com/docs"
        );
        assert!(super::preferred_specific_url(
            "https://docs.python.org/3/library/tarfile.html",
            &["docs.python.org".into()]
        ));
        assert!(!super::preferred_specific_url(
            "https://docs.python.org/",
            &["docs.python.org".into()]
        ));
    }

    #[test]
    fn explicit_site_scope_rejects_relaxed_cross_domain_results() {
        assert_eq!(
            super::explicit_site_domains("site:github.com pcileech firmware site:docs.github.com"),
            ["docs.github.com", "github.com"]
        );
        assert!(super::candidate_matches_domains(
            "https://github.com/ufrisk/pcileech-fpga",
            &["github.com".into()]
        ));
        assert!(super::candidate_matches_domains(
            "https://docs.github.com/en/repositories",
            &["github.com".into()]
        ));
        assert!(!super::candidate_matches_domains(
            "https://en.wikipedia.org/wiki/PCI_Express",
            &["github.com".into()]
        ));
        assert!(super::explicit_site_domains("website:github.com firmware").is_empty());
        assert!(super::explicit_site_domains("site:localhost firmware").is_empty());
    }

    #[test]
    fn query_preferred_domain_leads_its_lane_without_rewriting_quality() {
        let preferred = candidate_with_quality(
            "https://github.com/ufrisk/pcileech-fpga",
            SourceQuality::Unknown,
        );
        let unrelated = candidate_with_quality(
            "https://example.com/high-quality-but-off-query-domain",
            SourceQuality::OfficialPrimary,
        );
        let lane = super::CandidateLane {
            query_index: 0,
            purpose: crate::SearchPurpose::OfficialPrimary,
            preferred_domains: vec!["github.com".into()],
            search_evidence_sha256: None,
            candidates: vec![unrelated.clone(), preferred.clone()],
        };

        let (packed, _) = super::pack_candidates(vec![lane.clone()], &[]);
        assert_eq!(packed[0].candidate, preferred);

        let (legacy, _) = super::pack_candidates_legacy(vec![lane], &[]);
        assert_eq!(legacy[0].candidate, unrelated);
    }

    struct Planner;

    impl ResearchPlanner for Planner {
        fn plan(&self, _request: &ResearchWebRequest) -> Result<SearchPlan, AdapterFailure> {
            Ok(SearchPlan {
                queries: vec![SearchQuery {
                    query: "measured values official".into(),
                    preferred_domains: vec!["example.com".into()],
                    max_results: 5,
                    purpose: crate::SearchPurpose::OfficialPrimary,
                    category: SearchCategory::General,
                    time_range: None,
                }],
            })
        }
    }

    struct Search;

    impl SearchProvider for Search {
        fn search(&self, _query: &SearchQuery) -> Result<Vec<SearchCandidate>, AdapterFailure> {
            Ok(vec![
                candidate("https://example.com/one"),
                candidate("https://example.com/two"),
            ])
        }
    }

    struct BalancedPlanner;

    impl ResearchPlanner for BalancedPlanner {
        fn plan(&self, _request: &ResearchWebRequest) -> Result<SearchPlan, AdapterFailure> {
            use crate::SearchPurpose;
            Ok(SearchPlan {
                queries: vec![
                    ("direct", SearchPurpose::Direct),
                    ("official", SearchPurpose::OfficialPrimary),
                    ("baseline", SearchPurpose::Baseline),
                    ("alternative", SearchPurpose::Alternative),
                    ("counter", SearchPurpose::Counterevidence),
                ]
                .into_iter()
                .map(|(query, purpose)| SearchQuery {
                    query: query.into(),
                    preferred_domains: Vec::new(),
                    max_results: 5,
                    purpose,
                    category: SearchCategory::General,
                    time_range: None,
                })
                .collect(),
            })
        }
    }

    struct BalancedSearch;

    impl SearchProvider for BalancedSearch {
        fn search(&self, query: &SearchQuery) -> Result<Vec<SearchCandidate>, AdapterFailure> {
            use crate::SearchPurpose;
            let candidates = match query.purpose {
                SearchPurpose::Direct => vec![
                    candidate_with_quality(
                        "https://monopoly.example.com/direct-1",
                        SourceQuality::OfficialPrimary,
                    ),
                    candidate_with_quality(
                        "https://monopoly.example.com/direct-2",
                        SourceQuality::OfficialPrimary,
                    ),
                    candidate_with_quality(
                        "https://monopoly.example.com/direct-3",
                        SourceQuality::OfficialPrimary,
                    ),
                ],
                SearchPurpose::OfficialPrimary => vec![candidate_with_quality(
                    "https://official.example.com/source",
                    SourceQuality::Primary,
                )],
                SearchPurpose::Baseline => vec![candidate_with_quality(
                    "https://baseline.example.com/source",
                    SourceQuality::Primary,
                )],
                SearchPurpose::Alternative => vec![candidate_with_quality(
                    "https://alternative.example.com/source",
                    SourceQuality::Primary,
                )],
                SearchPurpose::Counterevidence => vec![candidate_with_quality(
                    "https://counter.example.com/source",
                    SourceQuality::Primary,
                )],
            };
            Ok(candidates)
        }
    }

    struct FixedTopThreeScout;

    impl ResearchSourceScout for FixedTopThreeScout {
        fn scout(
            &self,
            _request: &ResearchWebRequest,
            _phase: ResearchScoutPhase,
            candidates: &[ResearchScoutCandidate],
        ) -> Result<ResearchScoutSelection, AdapterFailure> {
            assert!(candidates.len() >= 5);
            Ok(ResearchScoutSelection {
                choices: [0_u16, 3, 4]
                    .into_iter()
                    .map(|candidate_index| ResearchScoutChoice {
                        candidate_index,
                        reason: format!("fixture relevance rank {candidate_index}"),
                    })
                    .collect(),
            })
        }
    }

    fn candidate(url: &str) -> SearchCandidate {
        candidate_with_quality(url, SourceQuality::OfficialPrimary)
    }

    fn candidate_with_quality(url: &str, source_quality: SourceQuality) -> SearchCandidate {
        SearchCandidate {
            url: url.into(),
            title: "Official measurement".into(),
            snippet: String::new(),
            published_date: Some("2026-08-19".into()),
            provider: "fixture".into(),
            source_quality,
        }
    }

    struct Synthesizer;

    impl ClaimSynthesizer for Synthesizer {
        fn propose(
            &self,
            _request: &ResearchWebRequest,
            sources: &[crate::extract::ExtractedSource],
        ) -> Result<Vec<ClaimProposal>, AdapterFailure> {
            Ok(vec![ClaimProposal {
                claim_id: "value".into(),
                text: "The first measured value is 37.".into(),
                kind: ClaimKind::MaterialFact,
                evidence_ids: vec![sources[0].evidence_spans[0].evidence_id.clone()],
                claim_key: None,
                normalized_value: None,
            }])
        }
    }

    struct SupportAssessor;

    impl ClaimSupportAssessor for SupportAssessor {
        fn assess(
            &self,
            _proposal: &ClaimProposal,
            _evidence: &[crate::extract::EvidenceSpan],
        ) -> ClaimSupportAssessment {
            ClaimSupportAssessment {
                verdict: ClaimSupportVerdict::Supported,
                assessor_revision: "deterministic-support-fixture-v1".into(),
                rationale: "fixture evidence directly states the proposed value".into(),
            }
        }
    }

    struct Grouper;

    impl ClaimGrouper for Grouper {
        fn group(
            &self,
            _request: &ResearchWebRequest,
            _candidates: &[ClaimComparisonCandidate],
        ) -> Result<Vec<ClaimComparisonGroup>, AdapterFailure> {
            Ok(Vec::new())
        }
    }

    struct Resolver;

    impl AddressResolver for Resolver {
        fn resolve(
            &self,
            _host: &str,
            port: u16,
            _timeout: Duration,
        ) -> Result<Vec<SocketAddr>, FetchError> {
            Ok(vec![SocketAddr::from(([93, 184, 216, 34], port))])
        }
    }

    struct Transport(Mutex<VecDeque<RawHttpResponse>>);

    impl HttpTransport for Transport {
        fn get(
            &self,
            _url: &PublicUrl,
            _addresses: &[SocketAddr],
            _limits: &FetchLimits,
        ) -> Result<RawHttpResponse, FetchError> {
            self.0
                .lock()
                .expect("transport")
                .pop_front()
                .ok_or(FetchError::HttpStatus(599))
        }
    }

    fn response(body: &str) -> RawHttpResponse {
        RawHttpResponse {
            status: 200,
            content_type: Some("text/plain".into()),
            content_length: Some(body.len().to_string()),
            location: None,
            header_bytes: 64,
            body: body.as_bytes().to_vec(),
        }
    }

    struct ModelMustNotRun;
    impl ResearchPlanner for ModelMustNotRun {
        fn plan(&self,_:&ResearchWebRequest)->Result<SearchPlan,AdapterFailure> {
            panic!("direct access must not invoke a planner")
        }
    }
    impl ClaimSynthesizer for ModelMustNotRun {
        fn propose(&self,_:&ResearchWebRequest,_:&[crate::ExtractedSource])->Result<Vec<ClaimProposal>,AdapterFailure> {
            panic!("direct access must not invoke synthesis")
        }
    }
    impl ClaimSupportAssessor for ModelMustNotRun {
        fn assess(&self,_:&ClaimProposal,_:&[crate::EvidenceSpan])->ClaimSupportAssessment {
            panic!("direct access must not invoke assessment")
        }
    }
    impl ClaimGrouper for ModelMustNotRun {
        fn group(&self,_:&ResearchWebRequest,_:&[ClaimComparisonCandidate])->Result<Vec<ClaimComparisonGroup>,AdapterFailure> {
            panic!("direct access must not invoke grouping")
        }
    }

    #[test]
    fn youtube_discovery_and_captions_share_session_source_access_without_inference() {
        use crate::{YoutubeProvider,YoutubeVideo,YoutubeRequest,YoutubeReport,YoutubeMetadata,
            YoutubeCaptionTrack,YoutubeSearchResult,DocumentReport,PublicDocumentLibrary};
        struct Provider;
        fn video()->YoutubeVideo {YoutubeVideo {video_id:"Kl90J5RmPxY".into(),title:"Rust talk".into(),channel:Some("Publisher".into()),
            duration_seconds:Some(100.0),upload_date:None,description:"Discovery metadata".into(),title_truncated:false,description_truncated:false}}
        impl YoutubeProvider for Provider {
            fn search(&self,_:&str,_:u16)->Result<YoutubeSearchResult,AdapterFailure> {
                Ok(YoutubeSearchResult {videos:vec![video()],execution_evidence_sha256:Sha256Digest::hash(b"search")})
            }
            fn metadata(&self,_:&str)->Result<YoutubeMetadata,AdapterFailure> {
                Ok(YoutubeMetadata {video:video(),execution_evidence_sha256:Sha256Digest::hash(b"metadata"),tracks:vec![
                    YoutubeCaptionTrack {language:"en".into(),automatic:true,url:"https://www.youtube.com/api/timedtext?fmt=json3&auto=1".into()},
                    YoutubeCaptionTrack {language:"en-US".into(),automatic:false,url:"https://www.youtube.com/api/timedtext?fmt=json3".into()}]})
            }
        }
        let root=tempdir().unwrap();let store=EvidenceStore::open(root.path()).unwrap();
        let caption=serde_json::json!({"events":[{"tStartMs":1234,"segs":[{"utf8":"Rust ownership and memory safety. More text follows."}]}]}).to_string();
        let reader=BoundedHttpReader::new(UrlPolicy::default(),FetchLimits::default(),Resolver,
            Transport(Mutex::new(VecDeque::from([response(&caption)])))).unwrap();
        let service=ResearchWebService::new(&store,reader,ModelMustNotRun,Search,ModelMustNotRun,ModelMustNotRun,ModelMustNotRun)
            .with_youtube_provider(Some(&Provider));
        let cap=ResearchSessionCapability {session_id:"video-owner".into(),public_read_enabled:true,expires_at_unix_ms:100};
        assert!(matches!(service.youtube(&cap,YoutubeRequest::SearchYoutube {query:"Rust".into(),limit:3},50).unwrap(),YoutubeReport::SearchYoutube {..}));
        let expired=ResearchSessionCapability {expires_at_unix_ms:49,..cap.clone()};
        assert!(service.youtube(&expired,YoutubeRequest::SearchYoutube {query:"Rust".into(),limit:3},50).is_err());
        let report=service.youtube(&cap,YoutubeRequest::OpenYoutube {video_id:"Kl90J5RmPxY".into(),languages:vec!["en".into()],max_bytes:32},50).unwrap();
        let YoutubeReport::OpenYoutube {transcript:Some(transcript),read:Some(read),failures,..}=report.clone() else {panic!("captions")};
        assert!(failures.is_empty());assert!(!transcript.automatic);assert_eq!(transcript.language,"en-US");
        let snapshot=store.verify(transcript.caption_snapshot_evidence_sha256.expect("retained caption fetch provenance")).unwrap();
        let snapshot:crate::SourceSnapshot=serde_json::from_slice(&store.read_verified(snapshot.sha256,snapshot.bytes,snapshot.bytes).unwrap()).unwrap();
        assert_eq!(snapshot.snapshot_sha256,transcript.document.document.snapshot_sha256);
        assert_eq!(snapshot.snapshot_bytes,caption.len() as u64);
        assert_eq!(snapshot.final_url,"https://www.youtube.com/api/timedtext?fmt=json3");
        assert!(read.text.starts_with("[1.234s] Rust ownership"));assert!(read.continuation.is_some());
        let library=PublicDocumentLibrary::open(&store,&cap.session_id).unwrap();
        let DocumentReport::Read(next)=library.execute(read.continuation.unwrap()).unwrap() else {panic!("read")};
        assert_eq!(next.byte_start,read.byte_end);
        assert!(PublicDocumentLibrary::open(&store,"other-owner").unwrap().read_text(transcript.document.document_sha256).is_err());
        let corpus=crate::research_output_grounding_sources(vec![(Sha256Digest::hash(b"video-report"),crate::PublicResearchReport::Youtube(Box::new(report)))]);
        assert_eq!(corpus.len(),1);assert!(!corpus[0].accepted_claims.join(" ").contains("More text follows"));
        let unavailable=service.youtube(&cap,YoutubeRequest::OpenYoutube {video_id:"Kl90J5RmPxY".into(),languages:vec!["ja".into()],max_bytes:128},50).unwrap();
        let YoutubeReport::OpenYoutube {transcript,read,failures,..}=unavailable else {panic!("open")};
        assert!(transcript.is_none() && read.is_none());assert_eq!(failures[0].code,"captions_unavailable");
    }

    #[test]
    fn direct_error_page_keeps_status_navigation_and_durable_scoped_reads() {
        use crate::{DirectWebReport,DirectWebRequest,DocumentReport,DocumentRequest,PublicDocumentLibrary};
        use local_ai_core::text_search::{ProximitySearch,SearchUnit};
        let root=tempdir().unwrap();let store=EvidenceStore::open(root.path()).unwrap();
        let body=format!("<html><body><p>Not found.</p><p><a href=\"https://example.com/investors/reports\">Investor reports</a></p><p>{}</p></body></html>","Navigation explanation. ".repeat(100));
        let error_page=RawHttpResponse {status:404,content_type:Some("text/html".into()),
            content_length:Some(body.len().to_string()),location:None,header_bytes:64,body:body.as_bytes().to_vec()};
        let reader=BoundedHttpReader::new(UrlPolicy::default(),FetchLimits::default(),Resolver,
            Transport(Mutex::new(VecDeque::from([error_page,response("Actual reports index.")])))).unwrap();
        let service=ResearchWebService::new(&store,reader,ModelMustNotRun,Search,
            ModelMustNotRun,ModelMustNotRun,ModelMustNotRun);
        let capability=ResearchSessionCapability {session_id:"error-navigation".into(),public_read_enabled:true,expires_at_unix_ms:100};
        let DirectWebReport::OpenWeb {read,..}=service.direct_web(&capability,
            DirectWebRequest::OpenWeb {url:"https://example.com/guessed-path".into(),max_bytes:64},50).unwrap() else {panic!("open")};
        assert_eq!(read.document.document.http_status,Some(404));
        assert!(read.text.contains("Not found"));assert!(read.continuation.is_some());
        let snapshot=store.verify(read.document.document.snapshot_sha256).unwrap();
        assert_eq!(store.read_verified(snapshot.sha256,snapshot.bytes,snapshot.bytes).unwrap(),body.as_bytes());
        let library=PublicDocumentLibrary::open(&store,&capability.session_id).unwrap();
        let (reference,text)=library.read_text(read.document.document_sha256).unwrap();
        assert_eq!(reference.document.http_status,Some(404));
        assert!(text.contains("https://example.com/investors/reports"));
        drop(library);
        let reopened=PublicDocumentLibrary::open(&store,&capability.session_id).unwrap();
        let DocumentReport::List(list)=reopened.execute(DocumentRequest::ListSources {after_document_sha256:None,limit:16}).unwrap() else {panic!("list")};
        assert_eq!(list.documents[0].document.http_status,Some(404));
        let DocumentReport::Search(found)=reopened.execute(DocumentRequest::SearchSource {
            document_sha256:reference.document_sha256,section_ids:vec![],proximity:ProximitySearch {terms:vec!["investor".into(),"reports".into()],
                unit:SearchUnit::Paragraph,before:0,after:0,preview_bytes:128},limit:4}).unwrap() else {panic!("search")};
        assert!(!found.passages.is_empty());assert_eq!(found.document.document.http_status,Some(404));
        let mut full=read.text.clone();let mut continuation=read.continuation.clone();
        while let Some(next)=continuation {
            let DocumentReport::Read(part)=reopened.execute(next).unwrap() else {panic!("read")};
            assert_eq!(part.byte_start,full.len() as u64);
            assert_eq!(part.document.document.http_status,Some(404));
            full.push_str(&part.text);continuation=part.continuation;
        }
        assert_eq!(full,text);
        assert!(PublicDocumentLibrary::open(&store,"another-owner").unwrap().read_text(reference.document_sha256).is_err());
        let mut legacy=reference.document.clone();legacy.http_status=None;
        let bytes=serde_json::to_vec(&legacy).unwrap();
        let decoded:crate::PublicDocument=serde_json::from_slice(&bytes).unwrap();
        assert_eq!(decoded.http_status,None);assert_eq!(serde_json::to_vec(&decoded).unwrap(),bytes);
        let receipt=store.put_bytes(&bytes).unwrap();
        reopened.issue(&crate::PublicDocumentReference {document_sha256:receipt.sha256,document:decoded}).unwrap();
        assert_eq!(reopened.read_text(receipt.sha256).unwrap().0.document.http_status,None);
        let DirectWebReport::OpenWeb {read:next,..}=service.direct_web(&capability,
            DirectWebRequest::OpenWeb {url:"https://example.com/investors/reports".into(),max_bytes:128},51).unwrap() else {panic!("next")};
        assert_eq!(next.document.document.http_status,Some(200));
        assert_eq!(next.text,"Actual reports index.");
    }

    #[test]
    fn direct_search_and_open_retain_full_sources_without_nested_inference() {
        use crate::{DirectWebReport,DirectWebRequest,DocumentReport,DocumentRequest,PublicDocumentLibrary};
        use local_ai_core::text_search::{ProximitySearch,SearchUnit};
        struct DirectSearch;
        impl SearchProvider for DirectSearch {
            fn search(&self,_:&SearchQuery)->Result<Vec<SearchCandidate>,AdapterFailure> {
                panic!("diagnostic-capable search is required")
            }
            fn search_with_diagnostics(&self,_:&SearchQuery)->Result<super::SearchBatch,AdapterFailure> {
                let candidates=vec![candidate("https://example.com/one"),
                    candidate("https://example.com/one"),candidate("http://127.0.0.1/private")];
                let body=serde_json::to_vec(&serde_json::json!({"results":candidates.iter().map(|c|
                    serde_json::json!({"url":c.url,"title":c.title,"content":c.snippet,"engines":["bing"]}))
                    .collect::<Vec<_>>()})).unwrap();
                Ok(super::SearchBatch {candidates,
                    diagnostics:vec![AdapterFailure::new("engine_timeout","one engine unavailable")],
                    responses:vec![crate::SearchResponseCapture {provider:"fixture".into(),
                        request_url:"http://127.0.0.1:1/search?q=profit+sales".into(),status_code:200,
                        content_type:"application/json".into(),body,
                        result_engines:std::collections::BTreeMap::from([
                            ("https://example.com/one".into(),vec!["bing".into()])])}]})
            }
        }
        let root=tempdir().unwrap();let store=EvidenceStore::open(root.path()).unwrap();
        let body=format!("{}\n\nprofit and sales were recorded together.\n", "Unrelated paragraph.\n\n".repeat(1000));
        let reader=BoundedHttpReader::new(UrlPolicy::default(),FetchLimits::default(),Resolver,
            Transport(Mutex::new(VecDeque::from([response(&body)])))).unwrap();
        let service=ResearchWebService::new(&store,reader,ModelMustNotRun,DirectSearch,
            ModelMustNotRun,ModelMustNotRun,ModelMustNotRun);
        let capability=ResearchSessionCapability {session_id:"direct-fixture".into(),public_read_enabled:true,expires_at_unix_ms:100};
        let search:DirectWebRequest=serde_json::from_value(serde_json::json!({"operation":"search_web","query":"profit sales"})).unwrap();
        let DirectWebReport::SearchWeb {candidates,diagnostics,search_evidence_sha256,..}=service.direct_web(&capability,search.clone(),50).unwrap() else {panic!("search")};
        assert_eq!(candidates.len(),1);assert_eq!(diagnostics.len(),2);
        assert_eq!(candidates[0].engines,vec!["bing"]);
        let receipt=store.verify(search_evidence_sha256).unwrap();
        let metadata:serde_json::Value=serde_json::from_slice(&store.read_verified(
            search_evidence_sha256,receipt.bytes,receipt.bytes).unwrap()).unwrap();
        let raw:Sha256Digest=serde_json::from_value(metadata["provider_responses"][0]["raw_response"]["sha256"].clone()).unwrap();
        let receipt=store.verify(raw).unwrap();
        let original:serde_json::Value=serde_json::from_slice(&store.read_verified(raw,receipt.bytes,receipt.bytes).unwrap()).unwrap();
        assert_eq!(original["results"].as_array().unwrap().len(),3);
        let expired=ResearchSessionCapability {expires_at_unix_ms:49,..capability.clone()};
        assert!(service.direct_web(&expired,search,50).is_err());
        assert!(service.direct_web(&capability,DirectWebRequest::OpenWeb {url:"https://example.com/one".into(),max_bytes:1},50).is_err());
        let DirectWebReport::OpenWeb {read,..}=service.direct_web(&capability,
            DirectWebRequest::OpenWeb {url:candidates[0].candidate.url.clone(),max_bytes:128},50).unwrap() else {panic!("open")};
        assert_eq!(read.text.len(),128);assert!(read.continuation.is_some());
        assert!(!read.text.contains("profit"));
        let library=PublicDocumentLibrary::open(&store,&capability.session_id).unwrap();
        let (document,complete)=library.read_text(read.document.document_sha256).unwrap();
        assert!(complete.trim_end().ends_with("profit and sales were recorded together."));
        assert_eq!(read.text,&complete[..128]);
        assert_eq!(document.document.text_bytes,complete.len() as u64);
        let original=store.verify(document.document.snapshot_sha256).unwrap();
        assert!(store.read_verified(original.sha256,original.bytes,original.bytes).unwrap()==body.as_bytes());
        let DocumentReport::Search(found)=library.execute(DocumentRequest::SearchSource {
            document_sha256:read.document.document_sha256,section_ids:vec![],proximity:ProximitySearch {
                terms:vec!["profit".into(),"sales".into()],unit:SearchUnit::Paragraph,
                before:0,after:0,preview_bytes:128,
            },limit:4,
        }).unwrap() else {panic!("search retained text")};
        assert_eq!(found.passages[0].matched_terms.len(),2);
        let observed=crate::research_output_grounding_sources(vec![(Sha256Digest::hash(b"open"),
            crate::PublicResearchReport::Web(Box::new(DirectWebReport::OpenWeb {session_id:capability.session_id,read})))]);
        assert_eq!(observed.len(),1);
        assert!(!observed[0].accepted_claims.join(" ").contains("profit"),"unread source tails are not observed evidence");
    }

    #[test]
    fn parallel_fetches_preserve_priority_failures_domain_caps_cache_and_early_stop() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use std::time::Instant;

        struct DelayedTransport {
            active: Arc<AtomicUsize>,
            peak: Arc<AtomicUsize>,
            calls: Arc<Mutex<Vec<String>>>,
        }
        impl HttpTransport for DelayedTransport {
            fn get(
                &self,
                url: &PublicUrl,
                _: &[SocketAddr],
                _: &FetchLimits,
            ) -> Result<RawHttpResponse, FetchError> {
                let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
                self.peak.fetch_max(active, Ordering::SeqCst);
                self.calls
                    .lock()
                    .expect("calls")
                    .push(url.canonical().into());
                let delay = if url.canonical().ends_with("slow") {
                    120
                } else {
                    35
                };
                std::thread::sleep(Duration::from_millis(delay));
                self.active.fetch_sub(1, Ordering::SeqCst);
                if url.canonical().ends_with("denied") {
                    return Err(FetchError::HttpStatus(403));
                }
                Ok(response(&format!(
                    "Retained evidence for {}.",
                    url.canonical()
                )))
            }
        }
        let run = |parallelism| {
            let directory = tempdir().expect("directory");
            let store = EvidenceStore::open(directory.path()).expect("store");
            let active = Arc::new(AtomicUsize::new(0));
            let peak = Arc::new(AtomicUsize::new(0));
            let calls = Arc::new(Mutex::new(Vec::new()));
            let reader = BoundedHttpReader::new(
                UrlPolicy::default(),
                FetchLimits::default(),
                Resolver,
                DelayedTransport {
                    active: active.clone(),
                    peak: peak.clone(),
                    calls: calls.clone(),
                },
            )
            .expect("reader");
            let service = ResearchWebService::new(
                &store,
                reader,
                Planner,
                Search,
                Synthesizer,
                SupportAssessor,
                Grouper,
            )
            .with_parallel_source_fetches(parallelism);
            let urls = [
                "https://a.example.com/slow",
                "https://a.example.com/second",
                "https://a.example.com/capped",
                "https://b.example.com/denied",
                "https://c.example.com/third",
                "https://d.example.com/fourth",
                "https://e.example.com/fifth",
                "https://f.example.com/unused",
            ];
            let packing = service
                .retain_candidate_packing(
                    vec![super::CandidateLane {
                        query_index: 0,
                        purpose: crate::SearchPurpose::Direct,
                        preferred_domains: Vec::new(),
                        search_evidence_sha256: None,
                        candidates: urls.iter().map(|url| candidate(url)).collect(),
                    }],
                    &[],
                )
                .expect("packing");
            let mut cache = std::collections::BTreeMap::new();
            let started = Instant::now();
            let result = service.retrieve_packed_sources(
                &packing,
                5,
                100,
                &DateRequirement::Any,
                &mut cache,
                None,
            );
            let elapsed = started.elapsed();
            assert_eq!(
                active.load(Ordering::SeqCst),
                0,
                "all fetches joined before return"
            );
            assert_eq!(result.sources.len(), 5);
            assert_eq!(result.domain_cap_skip_count, 1);
            assert_eq!(result.failures.len(), 1);
            let calls = calls.lock().expect("calls").clone();
            assert_eq!(calls.len(), 6);
            assert!(
                !calls
                    .iter()
                    .any(|url| url.ends_with("capped") || url.ends_with("unused"))
            );
            for source in &result.sources {
                store
                    .verify(source.snapshot.snapshot_sha256)
                    .expect("raw evidence retained");
            }
            let identities = result
                .sources
                .iter()
                .map(|source| {
                    (
                        source.snapshot.final_url.clone(),
                        source.snapshot.snapshot_sha256,
                    )
                })
                .collect::<Vec<_>>();
            let cached = service.retrieve_packed_sources(
                &packing,
                2,
                100,
                &DateRequirement::Any,
                &mut cache,
                None,
            );
            assert_eq!(cached.sources.len(), 2);
            (
                identities,
                result.selected,
                result.failures,
                elapsed,
                peak.load(Ordering::SeqCst),
            )
        };
        let serial = run(1);
        let parallel = run(3);
        assert_eq!(serial.0, parallel.0);
        assert_eq!(serial.1, parallel.1);
        assert_eq!(serial.2, parallel.2);
        assert_eq!(serial.4, 1);
        assert_eq!(parallel.4, 3);
        println!(
            "ordered fetch comparison: serial_ms={} parallel_ms={} peak_fetches={}",
            serial.3.as_millis(),
            parallel.3.as_millis(),
            parallel.4
        );
    }

    fn json_response(body: &str) -> RawHttpResponse {
        RawHttpResponse {
            status: 200,
            content_type: Some("application/json".into()),
            content_length: Some(body.len().to_string()),
            location: None,
            header_bytes: 64,
            body: body.as_bytes().to_vec(),
        }
    }

    fn redirect_response(status: u16, location: &str) -> RawHttpResponse {
        RawHttpResponse {
            status,
            content_type: None,
            content_length: Some("0".into()),
            location: Some(location.into()),
            header_bytes: 64,
            body: Vec::new(),
        }
    }

    #[test]
    fn one_bounded_tool_runs_dynamic_plan_to_cited_answer() {
        let directory = tempdir().expect("directory");
        let store = EvidenceStore::open(directory.path()).expect("store");
        let reader = BoundedHttpReader::new(
            UrlPolicy::default(),
            FetchLimits::default(),
            Resolver,
            Transport(Mutex::new(
                vec![
                    response("The first measured value is 37."),
                    response("Independent context confirms the report."),
                    response("The first measured value is 37."),
                ]
                .into(),
            )),
        )
        .expect("reader");
        let service = ResearchWebService::new(
            &store,
            reader,
            Planner,
            Search,
            Synthesizer,
            SupportAssessor,
            Grouper,
        );
        let capability = ResearchSessionCapability {
            session_id: "research-session-1".into(),
            public_read_enabled: true,
            expires_at_unix_ms: 1_000,
        };
        let report = service
            .research_web(
                &capability,
                ResearchWebRequest {
                    source_urls: Vec::new(),
                    question: "What value was measured?".into(),
                    preferred_domains: vec!["example.com".into()],
                    date_requirement: DateRequirement::FreshWithinDays { days: 7 },
                    max_sources: 2,
                },
                100,
            )
            .expect("research report");
        assert_eq!(report.sources.len(), 2);
        assert_eq!(report.verification_mode, ResearchVerificationMode::Standard);
        assert_eq!(report.answer.outcome, ResearchOutcome::Complete);
        assert_eq!(report.answer.claims.len(), 1);
        assert_eq!(
            report.answer.claims[0].evidence_support,
            EvidenceSupport::SourceLinked
        );
        assert!(
            report.model_evidence_packing.packed_sources_bytes
                <= report.model_evidence_packing.maximum_serialized_bytes
        );
        report
            .model_evidence_packing
            .verify_integrity(&store)
            .expect("model evidence packing is rebuildable");

        let one_source_report = service
            .research_web(
                &capability,
                ResearchWebRequest {
                    source_urls: Vec::new(),
                    question: "What value was measured?".into(),
                    preferred_domains: vec!["example.com".into()],
                    date_requirement: DateRequirement::FreshWithinDays { days: 7 },
                    max_sources: 1,
                },
                101,
            )
            .expect("one strong source is a valid bounded result");
        assert_eq!(one_source_report.sources.len(), 1);
        assert_eq!(
            one_source_report.verification_mode,
            ResearchVerificationMode::Standard
        );
        assert_eq!(one_source_report.answer.outcome, ResearchOutcome::Complete);
    }

    #[test]
    fn relaxed_search_results_cannot_escape_the_planned_site_scope() {
        struct SitePlanner;

        impl ResearchPlanner for SitePlanner {
            fn plan(&self, _request: &ResearchWebRequest) -> Result<SearchPlan, AdapterFailure> {
                Ok(SearchPlan {
                    queries: vec![SearchQuery {
                        query: "site:docs.example.com measured value".into(),
                        preferred_domains: vec!["docs.example.com".into()],
                        max_results: 2,
                        purpose: crate::SearchPurpose::OfficialPrimary,
                        category: SearchCategory::General,
                        time_range: None,
                    }],
                })
            }
        }

        struct RelaxedSearch;

        impl SearchProvider for RelaxedSearch {
            fn search(&self, _query: &SearchQuery) -> Result<Vec<SearchCandidate>, AdapterFailure> {
                Ok(vec![
                    candidate("https://en.wikipedia.org/wiki/Unrelated"),
                    candidate("https://docs.example.com/measurement"),
                ])
            }
        }

        let directory = tempdir().expect("directory");
        let store = EvidenceStore::open(directory.path()).expect("store");
        let reader = BoundedHttpReader::new(
            UrlPolicy::default(),
            FetchLimits::default(),
            Resolver,
            Transport(Mutex::new(
                vec![response("The first measured value is 37.")].into(),
            )),
        )
        .expect("reader");
        let service = ResearchWebService::new(
            &store,
            reader,
            SitePlanner,
            RelaxedSearch,
            Synthesizer,
            SupportAssessor,
            Grouper,
        );
        let report = service
            .research_web(
                &ResearchSessionCapability {
                    session_id: "site-bound-research".into(),
                    public_read_enabled: true,
                    expires_at_unix_ms: 1_000,
                },
                ResearchWebRequest {
                    source_urls: Vec::new(),
                    question: "What value was measured?".into(),
                    preferred_domains: Vec::new(),
                    date_requirement: DateRequirement::Any,
                    max_sources: 1,
                },
                100,
            )
            .expect("site-bound research report");

        assert_eq!(report.sources.len(), 1);
        assert_eq!(
            report.sources[0].final_url,
            "https://docs.example.com/measurement"
        );
        assert!(report.failures.iter().any(|failure| {
            failure.stage == super::ResearchFailureStage::CandidateValidation
                && failure.subject == "https://en.wikipedia.org/wiki/Unrelated"
                && failure.detail.contains("outside explicit site constraint")
        }));
    }

    #[test]
    fn explicit_public_source_url_is_fetched_without_metasearch() {
        struct SearchMustNotRun;
        impl SearchProvider for SearchMustNotRun {
            fn search(&self, _query: &SearchQuery) -> Result<Vec<SearchCandidate>, AdapterFailure> {
                panic!("an explicit public source URL must be read before metasearch");
            }
        }
        struct ExactPlanner;
        impl ResearchPlanner for ExactPlanner {
            fn plan(&self, request: &ResearchWebRequest) -> Result<SearchPlan, AdapterFailure> {
                Planner.plan(request)
            }
            fn scout(
                &self, _request: &ResearchWebRequest, _phase: super::ResearchScoutPhase,
                _candidates: &[super::ResearchScoutCandidate],
            ) -> Result<Option<super::ResearchScoutSelection>, AdapterFailure> {
                panic!("exact source selection must not be discarded by the scout before reading");
            }
        }
        let directory = tempdir().expect("directory");
        let store = EvidenceStore::open(directory.path()).expect("store");
        let reader = BoundedHttpReader::new(
            UrlPolicy::default(), FetchLimits::default(), Resolver,
            Transport(Mutex::new(vec![response("The first measured value is 37.")].into())),
        ).expect("reader");
        let service = ResearchWebService::new(
            &store, reader, ExactPlanner, SearchMustNotRun, Synthesizer, SupportAssessor, Grouper,
        );
        let request: ResearchWebRequest = serde_json::from_value(serde_json::json!({
            "question": "Read this exact report and identify the measured value.",
            "source_urls": ["https://example.com/quarterly-results?period=2026Q2"],
            "preferred_domains": ["example.com"],
            "date_requirement": {"kind":"any"}, "max_sources": 1,
        })).expect("explicit source URL contract");
        let report = service.research_web(
            &ResearchSessionCapability {
                session_id: "direct-url-session".into(), public_read_enabled: true,
                expires_at_unix_ms: 1000,
            }, request, 100,
        ).expect("direct URL report");
        assert_eq!(report.sources.len(), 1);
        assert_eq!(report.sources[0].final_url,
            "https://example.com/quarterly-results?period=2026Q2");
        assert_eq!(report.answer.outcome, ResearchOutcome::Complete);
        assert_eq!(report.answer.claims[0].text, "The first measured value is 37.");
        report.source_packing.verify_integrity(&store, &["example.com".into()])
            .expect("direct URL provenance retained");
    }

    #[test]
    fn blocked_explicit_public_source_is_reported_without_invented_evidence() {
        let directory = tempdir().expect("directory");
        let store = EvidenceStore::open(directory.path()).expect("store");
        let mut blocked = response("Access denied");
        blocked.status = 403;
        let reader = BoundedHttpReader::new(
            UrlPolicy::default(), FetchLimits::default(), Resolver,
            Transport(Mutex::new(vec![blocked].into())),
        ).expect("reader");
        let service = ResearchWebService::new(
            &store, reader, Planner, Search, Synthesizer, SupportAssessor, Grouper,
        );
        let request: ResearchWebRequest = serde_json::from_value(serde_json::json!({
            "question":"Read the financial report.",
            "source_urls":["https://example.com/financial-report"],
            "preferred_domains":[], "date_requirement":{"kind":"any"}, "max_sources":1,
        })).expect("request");
        let report = service.research_web(
            &ResearchSessionCapability {
                session_id:"blocked-source".into(), public_read_enabled:true,
                expires_at_unix_ms:1000,
            }, request, 100,
        ).expect("honest failed retrieval report");
        assert!(report.sources.is_empty());
        assert!(report.answer.claims.is_empty());
        assert_eq!(report.answer.outcome, ResearchOutcome::EvidenceInsufficient);
        assert!(report.failures.iter().any(|failure| {
            failure.stage == super::ResearchFailureStage::Fetch
                && failure.subject == "https://example.com/financial-report"
                && failure.detail.contains("403")
        }));
    }

    #[test]
    fn explicit_github_repository_and_filename_bypass_unrelated_web_search() {
        struct SearchMustNotRun;

        impl SearchProvider for SearchMustNotRun {
            fn search(&self, _query: &SearchQuery) -> Result<Vec<SearchCandidate>, AdapterFailure> {
                panic!("an explicit repository file target must bypass metasearch")
            }
        }

        let tree = r#"{
          "sha":"2222222222222222222222222222222222222222",
          "truncated":false,
          "tree":[
            {"path":"tests/unit/test_utils_unpacking.py","type":"blob","size":200},
            {"path":"src/pip/_internal/utils/unpacking.py","type":"blob","size":300},
            {"path":"LICENSE.txt","type":"blob","size":100}
          ]
        }"#;
        let directory = tempdir().expect("directory");
        let store = EvidenceStore::open(directory.path()).expect("store");
        let reader = BoundedHttpReader::new(
            UrlPolicy::default(),
            FetchLimits::default(),
            Resolver,
            Transport(Mutex::new(
                vec![
                    json_response(
                        r#"{"sha":"1111111111111111111111111111111111111111","html_url":"https://github.com/pypa/pip/commit/1111111111111111111111111111111111111111"}"#,
                    ),
                    json_response(tree),
                    response("The first measured value is 37. Safe archive containment guard."),
                ]
                .into(),
            )),
        )
        .expect("reader");
        let service = ResearchWebService::new(
            &store,
            reader,
            Planner,
            SearchMustNotRun,
            Synthesizer,
            SupportAssessor,
            Grouper,
        );
        let question = "Inspect pypa/pip's unpacking.py safe-extraction guard.";
        let report = service
            .research_web(
                &ResearchSessionCapability {
                    session_id: "exact-repository-target".into(),
                    public_read_enabled: true,
                    expires_at_unix_ms: 1_000,
                },
                ResearchWebRequest {
                    source_urls: Vec::new(),
                    question: question.into(),
                    preferred_domains: Vec::new(),
                    date_requirement: DateRequirement::Any,
                    max_sources: 2,
                },
                100,
            )
            .expect("exact repository target research");

        assert_eq!(report.repository_targeting.len(), 1);
        let target = &report.repository_targeting[0];
        assert_eq!(
            target.outcome,
            crate::RepositoryTargetOutcome::CandidateDiscovered
        );
        assert_eq!(
            target.selected_path.as_deref(),
            Some("src/pip/_internal/utils/unpacking.py")
        );
        assert_eq!(report.sources.len(), 1);
        assert_eq!(
            report.sources[0].final_url,
            "https://raw.githubusercontent.com/pypa/pip/1111111111111111111111111111111111111111/src/pip/_internal/utils/unpacking.py"
        );
        assert!(report.source_scouting.is_empty());
        target
            .verify_integrity(&store, question)
            .expect("target receipt is independently rebuildable");
    }

    #[test]
    fn renamed_github_repository_uses_canonical_tree_and_raw_source_identity() {
        struct SearchMustNotRun;

        impl SearchProvider for SearchMustNotRun {
            fn search(&self, _query: &SearchQuery) -> Result<Vec<SearchCandidate>, AdapterFailure> {
                panic!("an explicit repository file target must bypass metasearch")
            }
        }

        let tree = r#"{
          "sha":"2222222222222222222222222222222222222222",
          "truncated":false,
          "tree":[{"path":"src/unpack.js","type":"blob","size":300}]
        }"#;
        let directory = tempdir().expect("directory");
        let store = EvidenceStore::open(directory.path()).expect("store");
        let reader = BoundedHttpReader::new(
            UrlPolicy::default(),
            FetchLimits::default(),
            Resolver,
            Transport(Mutex::new(
                vec![
                    redirect_response(
                        301,
                        "https://api.github.com/repositories/1534331/commits/HEAD",
                    ),
                    json_response(
                        r#"{"sha":"1111111111111111111111111111111111111111","html_url":"https://github.com/isaacs/node-tar/commit/1111111111111111111111111111111111111111"}"#,
                    ),
                    json_response(tree),
                    response("Canonical archive extraction implementation."),
                ]
                .into(),
            )),
        )
        .expect("reader");
        let service = ResearchWebService::new(
            &store,
            reader,
            Planner,
            SearchMustNotRun,
            Synthesizer,
            SupportAssessor,
            Grouper,
        );
        let question = "Inspect npm/node-tar's unpack.js extraction guard.";
        let report = service
            .research_web(
                &ResearchSessionCapability {
                    session_id: "renamed-repository-target".into(),
                    public_read_enabled: true,
                    expires_at_unix_ms: 1_000,
                },
                ResearchWebRequest {
                    source_urls: Vec::new(),
                    question: question.into(),
                    preferred_domains: Vec::new(),
                    date_requirement: DateRequirement::Any,
                    max_sources: 1,
                },
                100,
            )
            .expect("renamed repository target research");

        let target = &report.repository_targeting[0];
        assert_eq!(
            target.outcome,
            crate::RepositoryTargetOutcome::CandidateDiscovered
        );
        assert_eq!(
            target
                .candidate
                .as_ref()
                .map(|candidate| candidate.url.as_str()),
            Some(
                "https://raw.githubusercontent.com/isaacs/node-tar/1111111111111111111111111111111111111111/src/unpack.js"
            )
        );
        assert_eq!(
            report.sources[0].final_url,
            "https://raw.githubusercontent.com/isaacs/node-tar/1111111111111111111111111111111111111111/src/unpack.js"
        );
        target
            .verify_integrity(&store, question)
            .expect("renamed repository receipt is independently rebuildable");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn unresolved_explicit_repository_keeps_exact_hit_and_runs_bounded_discovery() {
        struct RecoveryPlanner;

        impl ResearchPlanner for RecoveryPlanner {
            fn plan(&self, _request: &ResearchWebRequest) -> Result<SearchPlan, AdapterFailure> {
                Ok(SearchPlan {
                    queries: vec![SearchQuery {
                        query: "recover unresolved archive project source".into(),
                        preferred_domains: Vec::new(),
                        max_results: 2,
                        purpose: crate::SearchPurpose::OfficialPrimary,
                        category: SearchCategory::General,
                        time_range: None,
                    }],
                })
            }

            fn scout(
                &self,
                _request: &ResearchWebRequest,
                _phase: ResearchScoutPhase,
                candidates: &[ResearchScoutCandidate],
            ) -> Result<Option<ResearchScoutSelection>, AdapterFailure> {
                assert_eq!(candidates.len(), 2);
                // The replaceable scout ranks only the discovery result. The
                // controller must still retain the exact commit-bound target.
                Ok(Some(ResearchScoutSelection {
                    choices: vec![ResearchScoutChoice {
                        candidate_index: 1,
                        reason: "recovery source for the unresolved project".into(),
                    }],
                }))
            }
        }

        struct RecoverySearch;

        impl SearchProvider for RecoverySearch {
            fn search(&self, _query: &SearchQuery) -> Result<Vec<SearchCandidate>, AdapterFailure> {
                Ok(vec![candidate_with_quality(
                    "https://recovery.example.com/archive-guard",
                    SourceQuality::OfficialPrimary,
                )])
            }
        }

        let good_tree = r#"{
          "sha":"2222222222222222222222222222222222222222",
          "truncated":false,
          "tree":[{"path":"src/guard.py","type":"blob","size":300}]
        }"#;
        let missing_repository = RawHttpResponse {
            status: 404,
            content_type: Some("application/json".into()),
            content_length: Some("2".into()),
            location: None,
            header_bytes: 64,
            body: b"{}".to_vec(),
        };
        let directory = tempdir().expect("directory");
        let store = EvidenceStore::open(directory.path()).expect("store");
        let reader = BoundedHttpReader::new(
            UrlPolicy::default(),
            FetchLimits::default(),
            Resolver,
            Transport(Mutex::new(
                vec![
                    json_response(
                        r#"{"sha":"1111111111111111111111111111111111111111","html_url":"https://github.com/acme/good/commit/1111111111111111111111111111111111111111"}"#,
                    ),
                    json_response(good_tree),
                    missing_repository,
                    response("The first measured value is 37. Exact repository guard."),
                    response("Recovered project-owned archive guard documentation."),
                ]
                .into(),
            )),
        )
        .expect("reader");
        let service = ResearchWebService::new(
            &store,
            reader,
            RecoveryPlanner,
            RecoverySearch,
            Synthesizer,
            SupportAssessor,
            Grouper,
        );
        let question = "Compare acme/good guard.py with broken/missing guard.py.";
        let report = service
            .research_web(
                &ResearchSessionCapability {
                    session_id: "partial-repository-target-recovery".into(),
                    public_read_enabled: true,
                    expires_at_unix_ms: 1_000,
                },
                ResearchWebRequest {
                    source_urls: Vec::new(),
                    question: question.into(),
                    preferred_domains: Vec::new(),
                    date_requirement: DateRequirement::Any,
                    max_sources: 2,
                },
                100,
            )
            .expect("unresolved target falls back to bounded discovery");

        assert_eq!(report.repository_targeting.len(), 2);
        assert_eq!(
            report.repository_targeting[0].outcome,
            crate::RepositoryTargetOutcome::CandidateDiscovered
        );
        assert_eq!(
            report.repository_targeting[1].outcome,
            crate::RepositoryTargetOutcome::Failed
        );
        assert_eq!(report.sources.len(), 2);
        assert!(report.sources.iter().any(|source| {
            source
                .final_url
                .starts_with("https://raw.githubusercontent.com/acme/good/")
        }));
        assert!(
            report
                .sources
                .iter()
                .any(|source| { source.final_url == "https://recovery.example.com/archive-guard" })
        );
        assert_eq!(report.source_scouting.len(), 1);
        assert_eq!(report.source_scouting[0].choices.len(), 1);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn evidence_coverage_adds_only_missing_branch_and_locks_accepted_sources() {
        struct CoveragePlanner;

        impl ResearchPlanner for CoveragePlanner {
            fn plan(&self, _request: &ResearchWebRequest) -> Result<SearchPlan, AdapterFailure> {
                Ok(SearchPlan {
                    queries: vec![SearchQuery {
                        query: "official market regime evidence".into(),
                        preferred_domains: Vec::new(),
                        max_results: 2,
                        purpose: crate::SearchPurpose::OfficialPrimary,
                        category: SearchCategory::General,
                        time_range: None,
                    }],
                })
            }

            fn coverage_program(
                &self,
                _request: &ResearchWebRequest,
                _initial_plan: &SearchPlan,
            ) -> Result<Option<crate::ResearchCoverageProgram>, AdapterFailure> {
                Ok(Some(crate::ResearchCoverageProgram {
                    requirements: vec![
                        crate::ResearchRequirement {
                            requirement_id: "regime".into(),
                            question: "What is the current market regime?".into(),
                            depends_on: Vec::new(),
                            min_supported_claims: 1,
                            min_distinct_sources: 1,
                            min_primary_sources: 1,
                            accept_explicit_conflict: true,
                        },
                        crate::ResearchRequirement {
                            requirement_id: "sectors".into(),
                            question: "Which sectors have confirmed breadth?".into(),
                            depends_on: vec!["regime".into()],
                            min_supported_claims: 1,
                            min_distinct_sources: 1,
                            min_primary_sources: 1,
                            accept_explicit_conflict: true,
                        },
                    ],
                }))
            }

            fn assess_coverage(
                &self,
                _request: &ResearchWebRequest,
                _program: &crate::ResearchCoverageProgram,
                answer: &crate::ResearchAnswer,
                round: u8,
            ) -> Result<crate::ResearchCoverageProposal, AdapterFailure> {
                let has_sector = answer
                    .claims
                    .iter()
                    .any(|claim| claim.claim_id == "sector-claim");
                Ok(crate::ResearchCoverageProposal {
                    assignments: vec![
                        crate::ResearchClaimAssignment {
                            requirement_id: "regime".into(),
                            claim_ids: vec!["regime-claim".into()],
                        },
                        crate::ResearchClaimAssignment {
                            requirement_id: "sectors".into(),
                            claim_ids: has_sector
                                .then(|| "sector-claim".into())
                                .into_iter()
                                .collect(),
                        },
                    ],
                    follow_up_queries: if round == 1 && !has_sector {
                        vec![crate::ResearchCoverageQuery {
                            requirement_id: "sectors".into(),
                            query: SearchQuery {
                                query: "official sector breadth evidence".into(),
                                preferred_domains: Vec::new(),
                                max_results: 2,
                                purpose: crate::SearchPurpose::OfficialPrimary,
                                category: SearchCategory::General,
                                time_range: None,
                            },
                        }]
                    } else {
                        Vec::new()
                    },
                })
            }
        }

        struct CoverageSearch;

        impl SearchProvider for CoverageSearch {
            fn search(&self, query: &SearchQuery) -> Result<Vec<SearchCandidate>, AdapterFailure> {
                if query.query == "official market regime evidence" {
                    Ok(vec![
                        candidate("https://regime.example.com/official"),
                        candidate("https://context.example.com/independent"),
                    ])
                } else {
                    Ok(vec![candidate("https://sectors.example.com/breadth")])
                }
            }
        }

        struct CoverageSynthesizer;

        impl ClaimSynthesizer for CoverageSynthesizer {
            fn propose(
                &self,
                _request: &ResearchWebRequest,
                sources: &[crate::ExtractedSource],
            ) -> Result<Vec<ClaimProposal>, AdapterFailure> {
                let mut claims = vec![ClaimProposal {
                    claim_id: "regime-claim".into(),
                    text: "The official regime is expansion 37.".into(),
                    kind: ClaimKind::MaterialFact,
                    evidence_ids: vec![
                        sources
                            .iter()
                            .flat_map(|source| &source.evidence_spans)
                            .find(|span| span.text.contains("official regime is expansion 37"))
                            .expect("regime evidence")
                            .evidence_id
                            .clone(),
                    ],
                    claim_key: Some("regime".into()),
                    normalized_value: Some("expansion 37".into()),
                }];
                if let Some(span) = sources
                    .iter()
                    .flat_map(|source| &source.evidence_spans)
                    .find(|span| span.text.contains("sector breadth is technology 61"))
                {
                    claims.push(ClaimProposal {
                        claim_id: "sector-claim".into(),
                        text: "The confirmed sector breadth is technology 61.".into(),
                        kind: ClaimKind::MaterialFact,
                        evidence_ids: vec![span.evidence_id.clone()],
                        claim_key: Some("sector-breadth".into()),
                        normalized_value: Some("technology 61".into()),
                    });
                }
                Ok(claims)
            }
        }

        let directory = tempdir().expect("directory");
        let store = EvidenceStore::open(directory.path()).expect("store");
        let reader = BoundedHttpReader::new(
            UrlPolicy::default(),
            FetchLimits::default(),
            Resolver,
            Transport(Mutex::new(
                vec![
                    response("The official regime is expansion 37."),
                    response("Independent background context."),
                    response("The confirmed sector breadth is technology 61."),
                ]
                .into(),
            )),
        )
        .expect("reader");
        let service = ResearchWebService::new(
            &store,
            reader,
            CoveragePlanner,
            CoverageSearch,
            CoverageSynthesizer,
            SupportAssessor,
            Grouper,
        )
        .with_evidence_coverage(crate::ResearchCoveragePolicy::default())
        .expect("enable evidence coverage");
        let report = service
            .research_web(
                &ResearchSessionCapability {
                    session_id: "coverage-research".into(),
                    public_read_enabled: true,
                    expires_at_unix_ms: 1_000,
                },
                ResearchWebRequest {
                    source_urls: Vec::new(),
                    question: "Identify the regime and then the strongest confirmed sector.".into(),
                    preferred_domains: Vec::new(),
                    date_requirement: DateRequirement::Any,
                    max_sources: 4,
                },
                100,
            )
            .expect("coverage research report");
        assert_eq!(
            report.verification_mode,
            ResearchVerificationMode::HighAssurance
        );
        assert!(
            report
                .answer
                .claims
                .iter()
                .all(|claim| { claim.evidence_support == EvidenceSupport::SemanticallyAssessed })
        );
        let coverage = report.evidence_coverage.expect("coverage receipt");
        coverage.verify_integrity().expect("coverage integrity");
        assert_eq!(coverage.rounds.len(), 2);
        assert_eq!(
            coverage.final_decision,
            crate::ResearchCoverageDecision::Complete
        );
        assert_eq!(coverage.total_follow_up_queries, 1);
        assert_eq!(coverage.rounds[0].added_source_count, 1);
        assert_eq!(report.sources.len(), 3);
        assert!(
            report
                .sources
                .iter()
                .any(|source| source.final_url == "https://regime.example.com/official")
        );
        assert!(
            report
                .answer
                .claims
                .iter()
                .any(|claim| claim.claim_id == "sector-claim")
        );
    }

    #[test]
    fn optional_scout_fetches_only_three_retained_candidates() {
        let directory = tempdir().expect("directory");
        let store = EvidenceStore::open(directory.path()).expect("store");
        let reader = BoundedHttpReader::new(
            UrlPolicy::default(),
            FetchLimits::default(),
            Resolver,
            Transport(Mutex::new(
                vec![
                    response("The first measured value is 37."),
                    response("Alternative source reports measured context 41."),
                    response("Counterevidence reports measured context 43."),
                ]
                .into(),
            )),
        )
        .expect("reader");
        let service = ResearchWebService::new(
            &store,
            reader,
            ResearchPlannerWithScout::new(BalancedPlanner, FixedTopThreeScout),
            BalancedSearch,
            Synthesizer,
            SupportAssessor,
            Grouper,
        );
        let report = service
            .research_web(
                &ResearchSessionCapability {
                    session_id: "research-scout-session".into(),
                    public_read_enabled: true,
                    expires_at_unix_ms: 1_000,
                },
                ResearchWebRequest {
                    source_urls: Vec::new(),
                    question: "What value was measured?".into(),
                    preferred_domains: Vec::new(),
                    date_requirement: DateRequirement::FreshWithinDays { days: 7 },
                    max_sources: 6,
                },
                100,
            )
            .expect("scouted research report");
        assert_eq!(report.candidate_count, 7);
        assert_eq!(report.sources.len(), 3);
        assert_eq!(report.source_packing.selected.len(), 3);
        assert_eq!(report.source_scouting.len(), 1);
        report.source_scouting[0]
            .verify_integrity(&store)
            .expect("source scout receipt");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn one_refinement_observes_a_lead_and_prioritizes_the_new_primary_source() {
        struct RefiningPlanner;

        impl ResearchPlanner for RefiningPlanner {
            fn plan(&self, _request: &ResearchWebRequest) -> Result<SearchPlan, AdapterFailure> {
                Ok(SearchPlan {
                    queries: vec![SearchQuery {
                        query: "initial product research".into(),
                        preferred_domains: Vec::new(),
                        max_results: 2,
                        purpose: crate::SearchPurpose::Direct,
                        category: SearchCategory::General,
                        time_range: None,
                    }],
                })
            }

            fn refine(
                &self,
                _request: &ResearchWebRequest,
                _initial_plan: &SearchPlan,
                sources: &[crate::ExtractedSource],
            ) -> Result<crate::SearchRefinementPlan, AdapterFailure> {
                assert!(sources.iter().any(|source| {
                    source
                        .evidence_spans
                        .iter()
                        .any(|span| span.text.contains("ufrisk/pcileech-fpga"))
                }));
                Ok(crate::SearchRefinementPlan {
                    queries: vec![SearchQuery {
                        query: "ufrisk pcileech-fpga official firmware metadata".into(),
                        preferred_domains: vec!["github.com".into()],
                        max_results: 2,
                        purpose: crate::SearchPurpose::OfficialPrimary,
                        category: SearchCategory::General,
                        time_range: None,
                    }],
                })
            }
        }

        struct RefiningSearch;

        impl SearchProvider for RefiningSearch {
            fn search(&self, query: &SearchQuery) -> Result<Vec<SearchCandidate>, AdapterFailure> {
                if query.query == "initial product research" {
                    Ok(vec![candidate_with_quality(
                        "https://community.example.com/lead",
                        SourceQuality::Secondary,
                    )])
                } else {
                    Ok(vec![candidate_with_quality(
                        "https://github.com/ufrisk/pcileech-fpga",
                        SourceQuality::OfficialPrimary,
                    )])
                }
            }
        }

        let directory = tempdir().expect("directory");
        let store = EvidenceStore::open(directory.path()).expect("store");
        let reader = BoundedHttpReader::new(
            UrlPolicy::default(),
            FetchLimits::default(),
            Resolver,
            Transport(Mutex::new(
                vec![
                    response("The project lead is ufrisk/pcileech-fpga."),
                    response("Official primary project firmware identity."),
                ]
                .into(),
            )),
        )
        .expect("reader");
        let service = ResearchWebService::new(
            &store,
            reader,
            RefiningPlanner,
            RefiningSearch,
            Synthesizer,
            SupportAssessor,
            Grouper,
        );
        let report = service
            .research_web(
                &ResearchSessionCapability {
                    session_id: "refined-research".into(),
                    public_read_enabled: true,
                    expires_at_unix_ms: 1_000,
                },
                ResearchWebRequest {
                    source_urls: Vec::new(),
                    question: "Find the exact official firmware project.".into(),
                    preferred_domains: Vec::new(),
                    date_requirement: DateRequirement::Any,
                    max_sources: 2,
                },
                100,
            )
            .expect("refined research report");
        assert_eq!(
            report.sources.len(),
            2,
            "research failures: {:#?}",
            report.failures
        );
        assert_eq!(
            report.sources[0].final_url,
            "https://github.com/ufrisk/pcileech-fpga"
        );
        let refinement = report.refinement.expect("typed refinement receipt");
        assert_eq!(
            refinement.initial_source_packing.selected.len(),
            1,
            "research failures: {:#?}",
            report.failures
        );
        assert_eq!(refinement.follow_up_plan.queries.len(), 1);
        assert_eq!(report.source_packing.selected[0].query_indexes, vec![1]);
        refinement
            .verify_integrity(&store, &report.search_plan, &[])
            .expect("refinement evidence is rebuildable");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn one_bounded_repository_pass_discovers_and_prioritizes_a_nested_readme() {
        struct RepositoryPlanner;

        impl ResearchPlanner for RepositoryPlanner {
            fn plan(&self, _request: &ResearchWebRequest) -> Result<SearchPlan, AdapterFailure> {
                Ok(SearchPlan {
                    queries: vec![SearchQuery {
                        query: "initial DMA project research".into(),
                        preferred_domains: Vec::new(),
                        max_results: 2,
                        purpose: crate::SearchPurpose::Direct,
                        category: SearchCategory::General,
                        time_range: None,
                    }],
                })
            }

            fn refine(
                &self,
                _request: &ResearchWebRequest,
                _initial_plan: &SearchPlan,
                sources: &[crate::ExtractedSource],
            ) -> Result<crate::SearchRefinementPlan, AdapterFailure> {
                assert!(sources.iter().any(|source| {
                    source
                        .evidence_spans
                        .iter()
                        .any(|span| span.text.contains("ufrisk/pcileech-fpga"))
                }));
                Ok(crate::SearchRefinementPlan {
                    queries: vec![SearchQuery {
                        query: "ufrisk pcileech-fpga official firmware metadata".into(),
                        preferred_domains: vec!["github.com".into()],
                        max_results: 2,
                        purpose: crate::SearchPurpose::OfficialPrimary,
                        category: SearchCategory::General,
                        time_range: None,
                    }],
                })
            }
        }

        struct RepositorySearch;

        impl SearchProvider for RepositorySearch {
            fn search(&self, query: &SearchQuery) -> Result<Vec<SearchCandidate>, AdapterFailure> {
                if query.query == "initial DMA project research" {
                    Ok(vec![candidate_with_quality(
                        "https://community.example.com/lead",
                        SourceQuality::Secondary,
                    )])
                } else {
                    Ok(vec![candidate_with_quality(
                        "https://github.com/ufrisk/pcileech-fpga",
                        SourceQuality::OfficialPrimary,
                    )])
                }
            }
        }

        let root_listing = r#"[
          {"name":".github","path":".github","sha":"1111111111111111111111111111111111111111","size":0,"type":"dir"},
          {"name":"CaptainDMA","path":"CaptainDMA","sha":"2222222222222222222222222222222222222222","size":0,"type":"dir"}
        ]"#;
        let readme_metadata = r#"{
          "name":"readme.md",
          "path":"CaptainDMA/readme.md",
          "sha":"14693f8cd4a3383bf3b292870fa345f31c010097",
          "size":120,
          "type":"file",
          "download_url":"https://raw.githubusercontent.com/ufrisk/pcileech-fpga/master/CaptainDMA/readme.md"
        }"#;
        let directory = tempdir().expect("directory");
        let store = EvidenceStore::open(directory.path()).expect("store");
        let reader = BoundedHttpReader::new(
            UrlPolicy::default(),
            FetchLimits::default(),
            Resolver,
            Transport(Mutex::new(
                vec![
                    response("The project lead is ufrisk/pcileech-fpga."),
                    response("Official primary project root."),
                    json_response(root_listing),
                    json_response(readme_metadata),
                    response("CaptainDMA 100T | firmware 4.14 | exact official metadata"),
                ]
                .into(),
            )),
        )
        .expect("reader");
        let service = ResearchWebService::new(
            &store,
            reader,
            RepositoryPlanner,
            RepositorySearch,
            Synthesizer,
            SupportAssessor,
            Grouper,
        );
        let report = service
            .research_web(
                &ResearchSessionCapability {
                    session_id: "repository-research".into(),
                    public_read_enabled: true,
                    expires_at_unix_ms: 1_000,
                },
                ResearchWebRequest {
                    source_urls: Vec::new(),
                    question: "Find exact CaptainDMA 100T firmware metadata.".into(),
                    preferred_domains: Vec::new(),
                    date_requirement: DateRequirement::Any,
                    max_sources: 3,
                },
                100,
            )
            .expect("repository-aware research report");
        assert_eq!(report.repository_exploration.len(), 1);
        let receipt = &report.repository_exploration[0];
        assert_eq!(
            receipt.outcome,
            crate::RepositoryExplorationOutcome::CandidateDiscovered
        );
        assert_eq!(receipt.selected_directory.as_deref(), Some("CaptainDMA"));
        assert_eq!(receipt.api_snapshots.len(), 2);
        assert_eq!(
            receipt
                .candidate
                .as_ref()
                .map(|candidate| candidate.url.as_str()),
            Some(
                "https://raw.githubusercontent.com/ufrisk/pcileech-fpga/master/CaptainDMA/readme.md"
            )
        );
        assert_eq!(
            report.sources[0].final_url,
            "https://raw.githubusercontent.com/ufrisk/pcileech-fpga/master/CaptainDMA/readme.md"
        );
        assert_eq!(report.source_packing.selected[0].query_indexes, vec![2]);
        receipt
            .verify_integrity(&store, &report.request.question)
            .expect("repository exploration is rebuildable");

        let mut tampered = receipt.clone();
        tampered.candidate.as_mut().expect("candidate").url =
            "https://raw.githubusercontent.com/other/project/main/README.md".into();
        assert!(
            tampered
                .verify_integrity(&store, &report.request.question)
                .is_err()
        );
    }

    #[test]
    fn large_retained_sources_are_bounded_before_model_synthesis() {
        let directory = tempdir().expect("directory");
        let store = EvidenceStore::open(directory.path()).expect("store");
        let filler =
            "Unrelated historical background without the requested measurement. ".repeat(2_000);
        let reader = BoundedHttpReader::new(
            UrlPolicy::default(),
            FetchLimits::default(),
            Resolver,
            Transport(Mutex::new(
                vec![
                    response(&format!("The first measured value is 37.\n\n{filler}")),
                    response(&format!(
                        "Independent context confirms the report.\n\n{filler}"
                    )),
                ]
                .into(),
            )),
        )
        .expect("reader");
        let service = ResearchWebService::new(
            &store,
            reader,
            Planner,
            Search,
            Synthesizer,
            SupportAssessor,
            Grouper,
        );
        let report = service
            .research_web(
                &ResearchSessionCapability {
                    session_id: "large-source-research".into(),
                    public_read_enabled: true,
                    expires_at_unix_ms: 1_000,
                },
                ResearchWebRequest {
                    source_urls: Vec::new(),
                    question: "What value was measured?".into(),
                    preferred_domains: vec!["example.com".into()],
                    date_requirement: DateRequirement::Any,
                    max_sources: 2,
                },
                100,
            )
            .expect("bounded research report");
        assert!(
            report
                .sources
                .iter()
                .map(|source| source.snapshot_bytes)
                .sum::<u64>()
                > 200_000
        );
        assert!(
            report.model_evidence_packing.packed_sources_bytes
                <= report.model_evidence_packing.maximum_serialized_bytes
        );
        assert_eq!(report.answer.outcome, ResearchOutcome::Complete);
        report
            .model_evidence_packing
            .verify_integrity(&store)
            .expect("large-source projection remains exact");
    }

    #[test]
    fn exact_named_phrase_outranks_generic_download_language() {
        let source_id = "source:phrase-ranking";
        let snapshot_sha256 = Sha256Digest::hash(b"phrase-ranking-snapshot");
        let extracted_text_sha256 = Sha256Digest::hash(b"phrase-ranking-text");
        let span = |index: usize, text: &str| crate::EvidenceSpan {
            evidence_id: format!("evidence:phrase-ranking-{index}"),
            source_id: source_id.into(),
            snapshot_sha256,
            extracted_text_sha256,
            byte_start: u64::try_from(index * 100).expect("start"),
            byte_end: u64::try_from(index * 100 + text.len()).expect("end"),
            text: text.into(),
        };
        let spans = vec![
            span(
                0,
                "Download the CaptainDMA M2 firmware from the firmware section.",
            ),
            span(
                1,
                "CaptainDMA 100T is an Artix7 100T board for advanced firmware projects.",
            ),
            span(2, "CaptainDMA 100T | 4.14 | 14693f8c | 100t484_x1"),
        ];
        let query = LexicalQuery::new(
            "Research what DMA is and what a CaptainDMA 100T card is, then find its firmware.",
        );
        let ranked = ranked_spans(&spans, &query);
        assert_eq!(ranked[0].span.evidence_id, "evidence:phrase-ranking-2");
        assert_eq!(ranked[1].span.evidence_id, "evidence:phrase-ranking-1");
        assert_eq!(ranked[2].span.evidence_id, "evidence:phrase-ranking-0");
        assert!(ranked[0].phrase_hits > 0);
        assert!(ranked[0].structured_hits > 0);
        assert_eq!(ranked[1].structured_hits, 0);
        assert_eq!(ranked[2].phrase_hits, 0);
    }

    #[test]
    fn article_passage_outranks_reference_urls_with_matching_slugs() {
        let source = fixture_extracted_source(0, vec![
            "[17]: https://example.com/stock-market-weekly-recap-dow-nasdaq-inflation-ai-stocks.html\nhttps://example.com/dow-nasdaq-weekly-recap-market-performance.html".into(),
            "The Nasdaq ended the week down 3%. Inflation concerns pressured stocks.".into(),
        ]);
        let query = LexicalQuery::new(
            "Stock market weekly recap: Nasdaq performance and inflation concerns",
        );
        let ranked = ranked_spans(&source.evidence_spans, &query);
        assert!(ranked[0].span.text.contains("down 3%"));
    }

    #[test]
    #[ignore = "read-only retained source replay; explicit evidence paths required"]
    fn retained_research_packet_keeps_article_figures_ahead_of_reference_urls() {
        let archived_packet =
            std::fs::read(std::env::var("LOCAL_AI_RETAINED_RESEARCH_PACKET").expect("packet path"))
                .expect("retained packet");
        let retained: Vec<crate::ExtractedSource> =
            serde_json::from_slice(&archived_packet).expect("packet JSON");
        let request: ResearchWebRequest = serde_json::from_slice(
            &std::fs::read(
                std::env::var("LOCAL_AI_RETAINED_RESEARCH_REQUEST").expect("request path"),
            )
            .expect("retained request"),
        )
        .expect("request JSON");
        let original = std::path::PathBuf::from(
            std::env::var("LOCAL_AI_RETAINED_RESEARCH_EVIDENCE").expect("evidence root"),
        );
        let directory = tempdir().expect("directory");
        let store = EvidenceStore::open(directory.path()).expect("store");
        let receipt_path = std::env::var("LOCAL_AI_RETAINED_RESEARCH_LEGACY_RECEIPT")
            .expect("legacy receipt path");
        let legacy: super::ModelEvidencePackingReceipt =
            serde_json::from_slice(&std::fs::read(receipt_path).expect("legacy receipt"))
                .expect("receipt JSON");
        assert_eq!(
            store
                .put_bytes(&archived_packet)
                .expect("copy original packet")
                .sha256,
            legacy.packed_sources_sha256
        );
        legacy
            .verify_integrity(&store)
            .expect("historical v3 packet remains verifiable");
        let sources = retained
            .into_iter()
            .map(|source| {
                let digest = source.snapshot.snapshot_sha256.to_string();
                let raw = std::fs::read(original.join("sha256").join(&digest[..2]).join(&digest))
                    .expect("raw source");
                assert_eq!(
                    store.put_bytes(&raw).expect("copy raw source").sha256,
                    source.snapshot.snapshot_sha256
                );
                crate::extract::extract_source(&store, source.snapshot)
                    .expect("re-extract full retained source")
            })
            .collect::<Vec<_>>();
        let reader = BoundedHttpReader::new(
            UrlPolicy::default(),
            FetchLimits::default(),
            Resolver,
            Transport(Mutex::new(VecDeque::new())),
        )
        .expect("reader");
        let service = ResearchWebService::new(
            &store,
            reader,
            Planner,
            Search,
            Synthesizer,
            SupportAssessor,
            Grouper,
        );
        let (packed, receipt) = service
            .pack_model_evidence(&request, &sources)
            .expect("repacked evidence");
        let texts = packed
            .iter()
            .flat_map(|source| &source.evidence_spans)
            .map(|span| span.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let artifact =
            std::env::var("LOCAL_AI_RETAINED_RESEARCH_REPLAY_OUTPUT").expect("replay output path");
        std::fs::write(
            artifact,
            serde_json::to_vec_pretty(&serde_json::json!({"receipt":receipt,"packed":packed}))
                .expect("replay JSON"),
        )
        .expect("retain replay");
        assert!(
            texts.contains("weekly losses"),
            "actual article figures were omitted from the model packet"
        );
        assert!(texts.contains("down nearly 2%"));
        assert!(
            texts.contains("Updated November 21, 2025"),
            "source date context must accompany article figures"
        );
        assert!(receipt.packed_sources_bytes <= receipt.maximum_serialized_bytes);
        receipt
            .verify_integrity(&store)
            .expect("exact evidence packet remains rebuildable");
    }

    #[test]
    fn phrase_priority_retains_named_firmware_metadata_under_packet_pressure() {
        let directory = tempdir().expect("directory");
        let store = EvidenceStore::open(directory.path()).expect("store");
        let reader = BoundedHttpReader::new(
            UrlPolicy::default(),
            FetchLimits::default(),
            Resolver,
            Transport(Mutex::new(VecDeque::new())),
        )
        .expect("reader");
        let service = ResearchWebService::new(
            &store,
            reader,
            Planner,
            Search,
            Synthesizer,
            SupportAssessor,
            Grouper,
        );
        let generic =
            "DMA card firmware download background without the exact named product. ".repeat(25);
        assert!(generic.len() < 2_048);
        let mut sources = (0..8)
            .map(|index| fixture_extracted_source(index, vec![generic.clone()]))
            .collect::<Vec<_>>();
        for distractor in 0..6 {
            sources[5].evidence_spans.push(fixture_span(
                5,
                distractor + 1,
                &format!(
                    "CaptainDMA 100T general product description number {distractor} without the requested firmware identity."
                ),
            ));
        }
        sources[5].evidence_spans.push(fixture_span(
            5,
            7,
            "CaptainDMA 100T | firmware 4.14 | 14693f8cd4a3383bf3b292870fa345f31c01009751a48242af31d27729466b89 | 100t484_x1",
        ));
        let request = ResearchWebRequest {
            source_urls: Vec::new(),
            question: "Research what DMA is and what a CaptainDMA 100T card is. Then find and download its firmware.".into(),
            preferred_domains: Vec::new(),
            date_requirement: DateRequirement::Any,
            max_sources: 8,
        };
        let (packed, receipt) = service
            .pack_model_evidence(&request, &sources)
            .expect("bounded model packet");
        let packed_text = packed
            .iter()
            .flat_map(|source| &source.evidence_spans)
            .map(|span| span.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(packed_text.contains("CaptainDMA 100T"));
        assert!(packed_text.contains("100t484_x1"));
        assert!(
            packed_text
                .contains("14693f8cd4a3383bf3b292870fa345f31c01009751a48242af31d27729466b89")
        );
        assert!(receipt.packed_sources_bytes <= receipt.maximum_serialized_bytes);
        receipt
            .verify_integrity(&store)
            .expect("phrase-priority packet is rebuildable");
    }

    fn fixture_extracted_source(
        source_index: usize,
        texts: Vec<String>,
    ) -> crate::extract::ExtractedSource {
        let snapshot_sha256 = Sha256Digest::hash(format!("snapshot-{source_index}").as_bytes());
        let extracted_text_sha256 =
            Sha256Digest::hash(format!("extracted-{source_index}").as_bytes());
        let source_id = format!("source:fixture-{source_index}");
        crate::extract::ExtractedSource {
            snapshot: SourceSnapshot {
                http_status: None,
                source_id: source_id.clone(),
                original_url: format!("https://source-{source_index}.example/report"),
                final_url: format!("https://source-{source_index}.example/report"),
                redirects: Vec::new(),
                content_kind: ContentKind::PlainText,
                media_type: "text/plain".into(),
                snapshot_sha256,
                snapshot_bytes: 1,
                retrieved_at_unix_ms: 100,
                published_date: None,
                applicable_date: None,
                valid_until_unix_ms: None,
                invalidated: false,
            },
            extractor_revision: "fixture-extractor-v1".into(),
            extracted_text_sha256,
            extracted_text_bytes: texts.iter().map(String::len).sum::<usize>() as u64,
            evidence_spans: texts
                .into_iter()
                .enumerate()
                .map(|(span_index, text)| fixture_span(source_index, span_index, &text))
                .collect(),
            suspected_prompt_injection: Vec::new(),
        }
    }

    fn fixture_span(source_index: usize, span_index: usize, text: &str) -> crate::EvidenceSpan {
        crate::EvidenceSpan {
            evidence_id: format!("evidence:fixture-{source_index}-{span_index}"),
            source_id: format!("source:fixture-{source_index}"),
            snapshot_sha256: Sha256Digest::hash(format!("snapshot-{source_index}").as_bytes()),
            extracted_text_sha256: Sha256Digest::hash(
                format!("extracted-{source_index}").as_bytes(),
            ),
            byte_start: u64::try_from(span_index * 2_048).expect("start"),
            byte_end: u64::try_from(span_index * 2_048 + text.len()).expect("end"),
            text: text.into(),
        }
    }

    #[test]
    fn offline_or_expired_session_cannot_start_retrieval() {
        let directory = tempdir().expect("directory");
        let store = EvidenceStore::open(directory.path()).expect("store");
        let reader = BoundedHttpReader::new(
            UrlPolicy::default(),
            FetchLimits::default(),
            Resolver,
            Transport(Mutex::new(VecDeque::new())),
        )
        .expect("reader");
        let service = ResearchWebService::new(
            &store,
            reader,
            Planner,
            Search,
            Synthesizer,
            SupportAssessor,
            Grouper,
        );
        let capability = ResearchSessionCapability {
            session_id: "offline".into(),
            public_read_enabled: false,
            expires_at_unix_ms: 1_000,
        };
        assert!(
            service
                .research_web(
                    &capability,
                    ResearchWebRequest {
                        source_urls: Vec::new(),
                        question: "Question?".into(),
                        preferred_domains: Vec::new(),
                        date_requirement: DateRequirement::Any,
                        max_sources: 2,
                    },
                    100,
                )
                .is_err()
        );
    }

    #[test]
    fn source_packing_round_robins_query_purposes_and_caps_domain_concentration() {
        let directory = tempdir().expect("directory");
        let store = EvidenceStore::open(directory.path()).expect("store");
        let reader = BoundedHttpReader::new(
            UrlPolicy::default(),
            FetchLimits::default(),
            Resolver,
            Transport(Mutex::new(
                (0..6)
                    .map(|index| response(&format!("Independent source {index}.")))
                    .collect(),
            )),
        )
        .expect("reader");
        let service = ResearchWebService::new(
            &store,
            reader,
            BalancedPlanner,
            BalancedSearch,
            Synthesizer,
            SupportAssessor,
            Grouper,
        );
        let report = service
            .research_web(
                &ResearchSessionCapability {
                    session_id: "balanced-research".into(),
                    public_read_enabled: true,
                    expires_at_unix_ms: 1_000,
                },
                ResearchWebRequest {
                    source_urls: Vec::new(),
                    question: "Compare the candidate against evidence and alternatives.".into(),
                    preferred_domains: Vec::new(),
                    date_requirement: DateRequirement::Any,
                    max_sources: 7,
                },
                100,
            )
            .expect("balanced research");
        let hosts = report
            .sources
            .iter()
            .map(|source| {
                url::Url::parse(&source.final_url)
                    .expect("source URL")
                    .host_str()
                    .expect("source host")
                    .to_owned()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            hosts,
            [
                "monopoly.example.com",
                "official.example.com",
                "baseline.example.com",
                "alternative.example.com",
                "counter.example.com",
                "monopoly.example.com",
            ]
        );
        assert_eq!(report.source_packing.domain_cap_skip_count, 1);
        assert_eq!(report.source_packing.covered_purposes.len(), 5);
        store
            .verify(report.source_packing.candidate_set_sha256)
            .expect("retained raw candidate lanes");
        store
            .verify(report.source_packing.packed_order_sha256)
            .expect("retained deterministic packed order");
        report
            .source_packing
            .verify_integrity(&store, &[])
            .expect("reproducible source-packing receipt");

        let mut tampered = report.source_packing.clone();
        tampered.selected[0].domain = "forged.example.com".into();
        assert!(tampered.verify_integrity(&store, &[]).is_err());
    }
    #[test]
    fn research_keeps_partial_search_results_and_reports_engine_outage() {
        struct PartialSearch;
        impl SearchProvider for PartialSearch {
            fn search(&self,_query:&SearchQuery)->Result<Vec<SearchCandidate>,AdapterFailure> {
                Err(AdapterFailure::new("wrong_interface","diagnostic interface required"))
            }
            fn search_with_diagnostics(&self,_query:&SearchQuery)->Result<super::SearchBatch,AdapterFailure> {
                Ok(super::SearchBatch { candidates:vec![candidate("https://example.com/one"),candidate("https://example.com/two")],
                    diagnostics:vec![AdapterFailure::new("searxng_engine","google: access denied")],
                    responses:vec![crate::SearchResponseCapture {provider:"fixture".into(),
                        request_url:"http://127.0.0.1:1/search?q=measured".into(),status_code:200,
                        content_type:"application/json".into(),body:br#"{"results":[],"unresponsive_engines":[["google","access denied"]]}"#.to_vec(),
                        result_engines:std::collections::BTreeMap::new()}] })
            }
        }
        let directory=tempdir().expect("directory");let store=EvidenceStore::open(directory.path()).expect("store");
        let reader=BoundedHttpReader::new(UrlPolicy::default(),FetchLimits::default(),Resolver,
            Transport(Mutex::new(vec![response("The first measured value is 37."),response("Independent context confirms the report."),response("The first measured value is 37.")].into()))).expect("reader");
        let service=ResearchWebService::new(&store,reader,Planner,PartialSearch,Synthesizer,SupportAssessor,Grouper);
        let report=service.research_web(&ResearchSessionCapability {session_id:"research-session-1".into(),public_read_enabled:true,expires_at_unix_ms:1000},
            ResearchWebRequest {source_urls: Vec::new(), question:"What value was measured?".into(),preferred_domains:vec!["example.com".into()],date_requirement:DateRequirement::Any,max_sources:2},100).expect("report");
        assert_eq!(report.sources.len(),2);
        assert!(report.failures.iter().any(|failure|failure.stage==super::ResearchFailureStage::Search && failure.detail.contains("google: access denied")));
        assert!(!report.answer.claims.is_empty());
        let packing=&report.source_packing;
        let lanes:Vec<super::CandidateLane>=serde_json::from_slice(&store.read_verified(
            packing.candidate_set_sha256,packing.candidate_set_bytes,packing.candidate_set_bytes).unwrap()).unwrap();
        let discovery=lanes.iter().find_map(|lane|lane.search_evidence_sha256).unwrap();
        let retained=store.verify(discovery).unwrap();
        let metadata:serde_json::Value=serde_json::from_slice(&store.read_verified(discovery,retained.bytes,retained.bytes).unwrap()).unwrap();
        assert_eq!(metadata["provider_responses"].as_array().unwrap().len(),1);
    }

}
