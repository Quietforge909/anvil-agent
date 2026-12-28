//! Revision-bound, controller-owned project intelligence.

mod catalog;
mod instructions;
mod parser;
mod retrieval;
mod scip;
mod source;
mod types;
mod workspace_grant;

pub use parser::{function_source_ranges, FunctionReadError, FunctionSourceRange};

pub use catalog::{ProjectCatalog, ProjectCatalogError};
pub use instructions::{
    ApplicableInstruction, InstructionConflict, InstructionError, InstructionOrigin,
    InstructionRecord, InstructionResolution, InstructionResolver, InstructionTrust,
};
pub use retrieval::{
    AdaptiveExplorationPack, ContextExcerpt, ContextPack, OmittedCandidate, ProjectRetriever,
    RetrievalContribution, RetrievalError, RetrievalLane, RetrievedPassage, RetrievedRegion, SelectionReceipt,
    SemanticNavigationHit, SymbolNavigation, TaskProjectFileState, TaskProjectGraphEdge,
    TaskProjectMap, TaskProjectMapEntry, TaskProjectPathState, TaskProjectSymbol,
};
pub use scip::{ScipBundleReceipt, ScipError, ScipProviderState, install_scip_bundle};
pub use source::{NativeProjectSource, ProjectScan, ProjectSourceError};
/// Retained source compatibility. New code uses the host-native source.
pub type LinuxProjectSource = NativeProjectSource;
pub use types::{
    BuildManifest, ExclusionReason, FileIdentity, FileReadability, GitObservation,
    IncrementalRefreshReport, ManifestRole, ProjectExclusion, ProjectFile,
    ProjectFileMaterializationReceipt, ProjectIndexLimits, ProjectMutationReceipt,
    ProjectMutationStatus, ProjectMutationTicket, ProjectProvider, ProjectReference,
    ProjectSnapshot, ProjectSnapshotDelta, ProjectSummary, ProviderCapability, ProviderHealth,
    ReferenceKind, ReferenceResolution, SourceSpan, SymbolDefinition,
};
pub use workspace_grant::{
    WorkspaceGrantDefinition, WorkspaceGrantError, WorkspaceGrantIndexReceipt,
    WorkspaceGrantIndexState, WorkspaceGrantRegistration, WorkspaceGrantReplacement,
    WorkspaceGrantReplacementReceipt, WorkspaceGrantStatus, WorkspaceGrantStore,
    WorkspaceGrantView, WorkspaceReadAuthority,
};
