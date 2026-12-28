//! Bounded, read-only, evidence-grounded public-web research.

mod artifact;
mod auto_thinking;
mod citation;
mod contract;
mod coverage;
mod document;
mod direct;
mod discovery;
mod extract;
mod fetch;
mod github;
mod model;
mod outline;
mod runtime;
mod searxng;
mod service;
mod snapshot;
mod url_policy;
mod youtube;

pub use service::MAX_PARALLEL_SOURCE_FETCHES;

pub use artifact::{
    ResearchArtifactGroundingSource, ResearchArtifactLiteralReceipt, ResearchArtifactReleaseError,
    ResearchArtifactReleaseReceipt, ResearchArtifactUnsupportedProposition,
    research_artifact_grounding_sources, research_output_grounding_sources, verify_research_derived_json_artifact,
};
pub use citation::{
    AcceptedClaim, CitationGate, CitationGateError, ClaimComparisonCandidate, ClaimComparisonGroup,
    ClaimDecision, ClaimDisposition, ClaimKind, ClaimProposal, ClaimSupportAssessment,
    ClaimSupportAssessor, ClaimSupportVerdict, Conflict, EvidenceSupport, ResearchAnswer,
    ResearchOutcome, apply_comparison_groups, comparison_candidates,
};
pub use contract::{
    DateRequirement, ResearchContractError, ResearchWebRequest, SearchCandidate, SearchCategory,
    SearchPlan, SearchPurpose, SearchQuery, SearchRefinementPlan, SearchTimeRange, SourceQuality,
};
pub use coverage::{
    ResearchClaimAssignment, ResearchCoverageDecision, ResearchCoverageError,
    ResearchCoverageEvaluation, ResearchCoverageInput, ResearchCoveragePolicy,
    ResearchCoverageProgram, ResearchCoverageProposal, ResearchCoverageQuery,
    ResearchCoverageReceipt, ResearchCoverageRoundReceipt, ResearchRequirement,
    ResearchRequirementCoverage, ResearchRequirementStatus, evaluate_research_coverage,
};
pub use extract::{
    EvidenceSpan, ExtractError, ExtractedSource, InjectionMarker, PdfExtractionFailure,
    PdfTextExtraction, PdfTextExtractor, extract_source, extract_source_with_pdf,
};
pub use document::{DocumentReferenceBinding, DocumentToolRequest, DocumentNavigation, SourceNavigation, DocumentError, DocumentReadReport, DocumentReport, DocumentRequest,
    DocumentSearchReport, DocumentListReport, DocumentOutlineReport, PublicDocument, PublicDocumentLibrary, PublicDocumentReference,
    PublicResearchReport};
pub use outline::{DocumentSection, document_sections};
pub use direct::{DirectWebReport, DirectWebRequest, WebSearchHit};
pub use discovery::SearchResponseCapture;
pub use youtube::{RetainedYoutubeTranscript,YoutubeCaptionCue,YoutubeCaptionError,
    retain_youtube_json3,valid_youtube_video_id,YoutubeRequest,YoutubeReport,YoutubeVideo,
    YoutubeCaptionTrack,YoutubeMetadata,YoutubeSearchResult,YoutubeProvider,
    select_youtube_track,validate_youtube_query,valid_youtube_caption_url};
pub use fetch::{
    AddressResolver, BoundedHttpReader, FetchError, FetchLimits, FetchResponse, HttpTransport,
    PUBLIC_HTTP_READER_RUNTIME_RECEIPT_VERSION, PublicHttpReaderRuntimeReceipt, RawHttpResponse,
    SystemResolver, UreqTransport,
};
pub use github::{
    RepositoryExplorationError, RepositoryExplorationOutcome, RepositoryExplorationReceipt,
    RepositoryTargetOutcome, RepositoryTargetReceipt,
};
pub use model::{
    LocalModelResearchAgent, RESEARCH_MODEL_AGENT_RUNTIME_RECEIPT_VERSION,
    ResearchModelAgentRuntimeReceipt, ResearchModelConfig, ResearchModelError,
    ResearchModelInvocation, ResearchModelInvocationFailure, ResearchModelInvocationOutcome,
    ResearchModelInvoker, ResearchModelMetrics, ResearchModelOperation,
    ResearchModelRequestBinding,
};
pub use runtime::ResearchRuntimeReceiptError;
pub use searxng::{
    SEARXNG_RUNTIME_RECEIPT_VERSION, SearxngConfig, SearxngConfigError, SearxngRuntimeReceipt,
    SearxngSearchProvider,
};
pub use service::{
    AdapterFailure, ClaimGrouper, ClaimSynthesizer, ModelEvidencePackingReceipt,
    PackedSourceSelection, ResearchFailure, ResearchFailureStage, ResearchPlanner,
    ResearchPlannerWithScout, ResearchRefinementReceipt, ResearchScoutCandidate,
    ResearchScoutChoice, ResearchScoutPhase, ResearchScoutSelection, ResearchServiceError,
    ResearchSessionCapability, ResearchSourceScout, ResearchSourceScoutReceipt,
    ResearchVerificationMode, ResearchWebReport, ResearchWebService, SearchBatch, SearchProvider,
    SourcePackingReceipt, execute_direct_web, execute_direct_web_with_references,
};
pub use snapshot::{ContentKind, RedirectHop, SnapshotError, SourceSnapshot, retain_snapshot};
pub use url_policy::{PublicUrl, UrlPolicy, UrlPolicyError, is_public_ip};
