use std::collections::BTreeMap;

use crate::{
    CatalogError, EffectClass, PinnedToolAttempt, QualificationState, ToolCatalog, ToolDescriptor,
    ToolHealth, ToolName, ToolRegistration, ToolResourceCost, ToolVersion,
};
use local_ai_controller::{ActionObservation, ActionProposal, ActionStatus, ToolExecutor};
use local_ai_core::text_search::{ProximitySearch, TextPassage};
use local_ai_core::{
    CapabilityName, ConversationId, EgressPolicy, Locality, OwnerId, ProfileId, Sha256Digest,
    WorkspaceGrantId,
};
use local_ai_project::{
    AdaptiveExplorationPack, ContextPack, FileReadability, InstructionError, InstructionOrigin,
    InstructionResolution, InstructionResolver, InstructionTrust, ManifestRole, ProjectCatalog,
    ProjectCatalogError, ProjectProvider, ProjectReference, ProjectRetriever, ProjectSnapshot,
    ProjectSourceError, ReferenceKind, ReferenceResolution, RetrievalError, RetrievedPassage,
    RetrievedRegion, ScipProviderState, SemanticNavigationHit, SymbolNavigation,
    WorkspaceGrantError, WorkspaceGrantStore,
};
use local_ai_store::{EvidenceError, EvidenceStore};
use schemars::{JsonSchema, schema_for};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

#[path = "project/source_intake.rs"]
mod source_intake;

pub const PROJECT_MAP_TOOL: &str = "project.map";
pub const PROJECT_SEARCH_TOOL: &str = "project.search";
pub const PROJECT_CONTEXT_TOOL: &str = "project.context";
pub const PROJECT_EXPLORE_TOOL: &str = "project.explore";
pub const PROJECT_NAVIGATE_TOOL: &str = "project.navigate";
pub const PROJECT_INSTRUCTIONS_TOOL: &str = "project.instructions";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectToolIdentity {
    pub version: ToolVersion,
    pub adapter_revision: String,
    pub adapter_sha256: Sha256Digest,
    pub qualification: QualificationState,
    pub qualification_evidence_sha256: Option<Sha256Digest>,
    pub health: ToolHealth,
}

pub fn project_tool_registrations(
    identity: &ProjectToolIdentity,
) -> Result<Vec<ToolRegistration>, CatalogError> {
    Ok(vec![
        registration::<ProjectMapArguments, ProjectMapOutput>(
            identity,
            PROJECT_MAP_TOOL,
            "Inspect revision-bound project map",
            "Map the current project revision, with provider limits, opaque-artifact metadata and explicit omissions.",
            &["project", "map", "structure", "symbols", "architecture"],
        )?,
        registration::<ProjectSearchArguments, ProjectSearchOutput>(
            identity,
            PROJECT_SEARCH_TOOL,
            "Search revision-bound project intelligence",
            "Rank files/symbols/references; proximity finds keyword windows. Read selected source_candidates paths/ranges with file.read.",
            &["project", "search", "symbol", "reference", "retrieval"],
        )?,
        registration::<ProjectContextArguments, ProjectContextOutput>(
            identity,
            PROJECT_CONTEXT_TOOL,
            "Compile bounded project context",
            if std::env::var("LOCAL_AI_GROUPED_READ_GUIDANCE").as_deref() == Ok("1") {
                "Read several independent files in one call. Use required_paths for known paths; retain exact excerpts and explicit omissions. Use file.read for one file or a needed omitted range."
            } else {
                "Read a bounded multi-file pack with exact excerpts and omissions. required_paths selects known files; query adds relevant sources."
            },
            &["project", "context", "source", "excerpt", "provenance"],
        )?,
        registration::<ProjectExploreArguments, ProjectExploreOutput>(
            identity,
            PROJECT_EXPLORE_TOOL,
            "Explore a large repository without redundant reads",
            "Read related source batches. Repeating a query advances the frontier; exhaustion is explicit. required_paths selects known files.",
            &[
                "project",
                "explore",
                "inspect",
                "understand",
                "discover",
                "repository",
                "codebase",
                "files",
                "source",
                "batch",
                "novelty",
                "large-repository",
            ],
        )?,
        registration::<ProjectNavigateArguments, ProjectNavigateOutput>(
            identity,
            PROJECT_NAVIGATE_TOOL,
            "Navigate definitions, callers, and dependencies",
            "Find symbol definitions, callers and dependencies. Returns matching source and available revision-matched SCIP evidence.",
            &[
                "project",
                "navigate",
                "symbol",
                "relationship",
                "definition",
                "caller",
                "callee",
                "reference",
                "dependency",
            ],
        )?,
        registration::<ProjectInstructionArguments, ProjectInstructionOutput>(
            identity,
            PROJECT_INSTRUCTIONS_TOOL,
            "Resolve project instructions for path",
            "Read path-specific repository advice with hashes, precedence, conflicts and omissions; it grants no authority.",
            &["project", "instructions", "agents", "rules", "path"],
        )?,
    ])
}

fn registration<I: JsonSchema, O: JsonSchema>(
    identity: &ProjectToolIdentity,
    name: &str,
    title: &str,
    summary: &str,
    keywords: &[&str],
) -> Result<ToolRegistration, CatalogError> {
    let capability = CapabilityName::parse("file.read")
        .map_err(|_| CatalogError::InvalidDescriptor("built-in project-read capability"))?;
    let mut input_schema = serde_json::to_value(schema_for!(I))?;
    let mut output_schema = serde_json::to_value(schema_for!(O))?;
    strip_rust_numeric_formats(&mut input_schema);
    strip_rust_numeric_formats(&mut output_schema);
    Ok(ToolRegistration {
        descriptor: ToolDescriptor {
            name: ToolName::parse(name)?,
            version: identity.version.clone(),
            title: title.into(),
            summary: summary.into(),
            keywords: keywords.iter().map(|keyword| (*keyword).into()).collect(),
            effects: vec![EffectClass::ReadOnly],
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline,
            required_capabilities: vec![capability],
            resource_cost: ToolResourceCost {
                expected_memory_mib: Some(64),
                expected_duration_ms: Some(2_000),
                supports_background: false,
            },
            adapter_revision: identity.adapter_revision.clone(),
            adapter_sha256: identity.adapter_sha256,
            runtime_sha256: None,
            health: identity.health.clone(),
            qualification: identity.qualification,
            qualification_evidence_sha256: identity.qualification_evidence_sha256,
        },
        input_schema,
        output_schema: Some(output_schema),
    })
}

const fn default_map_limit() -> u32 { 32 }
const fn default_instruction_budget() -> u32 { 2048 }

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ProjectMapArguments {
    expected_workspace_revision: Sha256Digest,
    #[serde(default = "default_map_limit")]
    #[schemars(range(min = 1, max = 512))]
    max_files: u32,
    #[serde(default = "default_map_limit")]
    #[schemars(range(min = 1, max = 512))]
    max_symbols: u32,
    #[serde(default = "default_map_limit")]
    #[schemars(range(min = 1, max = 512))]
    max_references: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ProjectSearchArguments {
    #[schemars(length(min = 1, max = 4096))]
    query: String,
    expected_workspace_revision: Sha256Digest,
    #[schemars(range(min = 1, max = 64))]
    limit: u32,
    /// Optional literal passage search over all readable project files.
    /// Omit for the existing hybrid file/symbol/relationship ranking.
    #[serde(default)]
    proximity: Option<ProximitySearch>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ProjectContextArguments {
    #[schemars(length(min = 1, max = 4096))]
    query: String,
    expected_workspace_revision: Sha256Digest,
    #[schemars(range(min = 1, max = 32768))]
    token_budget: u32,
    #[schemars(range(min = 1, max = 64))]
    candidate_limit: u32,
    /// Exact readable source-file paths from the current project snapshot. Directories are invalid;
    /// discover their files with project.map or file.list first.
    #[schemars(length(max = 32))]
    required_paths: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ProjectExploreArguments {
    #[schemars(length(min = 1, max = 4096))]
    query: String,
    expected_workspace_revision: Sha256Digest,
    #[schemars(range(min = 256, max = 32768))]
    token_budget: u32,
    #[schemars(range(min = 1, max = 32))]
    candidate_limit: u32,
    /// Exact readable source-file paths from the current project map. Directories are invalid;
    /// discover their files with project.map or file.list first. Use an empty array when no exact
    /// source file is mandatory.
    #[schemars(length(max = 16))]
    required_paths: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ProjectNavigateArguments {
    #[schemars(length(min = 1, max = 512))]
    symbol: String,
    #[schemars(length(min = 1, max = 4096))]
    path: Option<String>,
    expected_workspace_revision: Sha256Digest,
    #[schemars(range(min = 1, max = 64))]
    max_definitions: u32,
    #[schemars(range(min = 1, max = 256))]
    max_references: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ProjectInstructionArguments {
    #[schemars(length(min = 1, max = 4096))]
    target_path: String,
    expected_workspace_revision: Sha256Digest,
    #[serde(default = "default_instruction_budget")]
    #[schemars(range(min = 1, max = 16384))]
    token_budget: u32,
}

#[derive(Debug, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectMapOutput {
    max_files: usize,
    max_symbols: usize,
    max_references: usize,
    snapshot_sha256: Sha256Digest,
    workspace_revision: Sha256Digest,
    manifest_sha256: Sha256Digest,
    observed_at: String,
    git: Option<ProjectMapGit>,
    summary: ProjectMapSummary,
    providers: Vec<ProjectMapProvider>,
    manifests: Vec<ProjectMapManifest>,
    files: Vec<ProjectMapFile>,
    symbols: Vec<ProjectMapSymbol>,
    references: Vec<ProjectMapReference>,
    exclusion_counts: BTreeMap<String, usize>,
    omitted_manifests: usize,
    omitted_files: usize,
    omitted_symbols: usize,
    omitted_references: usize,
}

#[derive(Debug, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectMapGit {
    head: Option<String>,
    branch: Option<String>,
    dirty: Option<bool>,
    observation_error: Option<String>,
}

#[derive(Debug, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectMapSummary {
    indexed_files: usize,
    indexed_text_bytes: u64,
    indexed_symbols: usize,
    indexed_references: usize,
    opaque_files: usize,
    excluded_files: usize,
    discovery_truncated: bool,
    readable_coverage_millionths: u32,
    languages: BTreeMap<String, usize>,
    unknowns: Vec<String>,
}

#[derive(Debug, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectMapProvider {
    provider_id: String,
    provider_version: String,
    health: String,
    detail: String,
    languages: Vec<String>,
    relationships: Vec<String>,
    compiler_precise: bool,
}

#[derive(Debug, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectMapManifest {
    path: String,
    ecosystem: String,
    role: String,
    source_sha256: Sha256Digest,
}

#[derive(Debug, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectMapFile {
    path: String,
    size_bytes: u64,
    source_sha256: Sha256Digest,
    language: Option<String>,
    line_count: Option<u64>,
    readability: String,
    artifact_format: Option<String>,
}

#[derive(Debug, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectMapSymbol {
    symbol_id: Sha256Digest,
    name: String,
    qualified_name: String,
    kind: String,
    path: String,
    language: String,
    start_line: u64,
    end_line: u64,
    source_sha256: Sha256Digest,
    provider_id: String,
    confidence_millionths: u32,
}

#[derive(Debug, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectMapReference {
    reference_id: Sha256Digest,
    name: String,
    kind: String,
    path: String,
    language: String,
    start_line: u64,
    end_line: u64,
    resolution: String,
    target_symbol_ids: Vec<Sha256Digest>,
    source_sha256: Sha256Digest,
    provider_id: String,
    confidence_millionths: u32,
}

#[derive(Debug, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectSearchOutput {
    workspace_revision: Sha256Digest,
    results: Vec<ProjectSearchHit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_candidates: Option<Vec<crate::source_discovery::SourceCandidate>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_discovery: Option<crate::source_discovery::DiscoveryStatus>,
}

#[derive(Debug, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectSearchHit {
    path: String,
    span_kind: ProjectSearchSpanKind,
    start_line: u64,
    end_line: u64,
    source_sha256: Sha256Digest,
    fused_score_millionths: i64,
    contributions: Vec<ProjectSearchContribution>,
    #[serde(skip_serializing_if = "Option::is_none")]
    passage: Option<TextPassage>,
}

#[derive(Debug, JsonSchema, Serialize)]
#[serde(rename_all = "snake_case")]
enum ProjectSearchSpanKind {
    Representative,
    Passage,
}

#[derive(Debug, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectSearchContribution {
    lane: String,
    rank: usize,
    raw_score_millionths: i64,
    fused_score_millionths: i64,
    reason: String,
}

#[derive(Debug, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectContextOutput {
    pack_sha256: Sha256Digest,
    query: String,
    snapshot_sha256: Sha256Digest,
    workspace_revision: Sha256Digest,
    excerpts: Vec<ProjectContextExcerpt>,
    selector_version: String,
    candidates_considered: usize,
    selected_paths: Vec<String>,
    required_paths: Vec<String>,
    omitted: Vec<ProjectContextOmission>,
    token_budget: usize,
    estimated_tokens: usize,
    scip_state: String,
}

#[derive(Debug, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectExploreOutput {
    explorer_version: String,
    exploration_sha256: Sha256Digest,
    prior_pack_count: usize,
    previously_selected_paths: Vec<String>,
    new_paths: Vec<String>,
    frontier_exhausted: bool,
    context: ProjectContextOutput,
}

#[derive(Debug, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectNavigateOutput {
    workspace_revision: Sha256Digest,
    query: String,
    definitions: Vec<ProjectMapSymbol>,
    inbound_references: Vec<ProjectMapReference>,
    outbound_references: Vec<ProjectMapReference>,
    scip_hits: Vec<ProjectSemanticHit>,
    omitted_definitions: usize,
    omitted_inbound_references: usize,
    omitted_outbound_references: usize,
}

#[derive(Debug, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectSemanticHit {
    path: String,
    line: u64,
    score_millionths: i64,
    reason: String,
}

#[derive(Debug, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectContextExcerpt {
    path: String,
    source_sha256: Sha256Digest,
    workspace_revision: Sha256Digest,
    start_line: u64,
    end_line: u64,
    content: String,
    retrieval_reasons: Vec<String>,
    required: bool,
}

#[derive(Debug, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectContextOmission {
    path: String,
    fused_score_millionths: i64,
    reason: String,
}

#[derive(Debug, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectInstructionOutput {
    target_path: String,
    workspace_revision: Sha256Digest,
    instructions: Vec<ProjectInstructionItem>,
    omitted_instruction_ids: Vec<Sha256Digest>,
    conflicts: Vec<ProjectInstructionConflict>,
    estimated_tokens: usize,
    token_budget: usize,
    oversized: bool,
    can_elevate_authority: bool,
}

#[derive(Debug, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectInstructionItem {
    instruction_id: Sha256Digest,
    origin: String,
    source_path: String,
    source_sha256: Sha256Digest,
    applies_to_globs: Vec<String>,
    directory_scope: String,
    precedence: u32,
    trust: String,
    content: String,
    estimated_tokens: usize,
    applicability: String,
}

#[derive(Debug, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectInstructionConflict {
    instruction_ids: Vec<Sha256Digest>,
    directory_scope: String,
    reason: String,
}

pub struct ProjectToolExecutor<'a> {
    project: &'a ProjectCatalog,
    evidence: &'a EvidenceStore,
    catalog: &'a ToolCatalog,
    attempt: PinnedToolAttempt,
    context_created_at: &'a str,
    workspace_grant: Option<WorkspaceGrantExecutionScope<'a>>,
    source_discovery: crate::source_discovery::SourceDiscoveryBinding,
}

#[derive(Clone, Copy)]
struct WorkspaceGrantExecutionScope<'a> {
    store: &'a WorkspaceGrantStore,
    grant_id: WorkspaceGrantId,
    owner_id: OwnerId,
    profile_id: ProfileId,
    conversation_id: ConversationId,
}

impl<'a> ProjectToolExecutor<'a> {
    #[must_use]
    pub const fn new(
        project: &'a ProjectCatalog,
        evidence: &'a EvidenceStore,
        catalog: &'a ToolCatalog,
        attempt: PinnedToolAttempt,
        context_created_at: &'a str,
    ) -> Self {
        Self {
            project,
            evidence,
            catalog,
            attempt,
            context_created_at,
            workspace_grant: None,
            source_discovery: crate::source_discovery::SourceDiscoveryBinding::LegacyEnvironment,
        }
    }

    /// Bind execution to a live, revocable, conversation-scoped external
    /// workspace grant. Authorization is rechecked for every tool call.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn new_with_workspace_grant(
        project: &'a ProjectCatalog,
        evidence: &'a EvidenceStore,
        catalog: &'a ToolCatalog,
        attempt: PinnedToolAttempt,
        context_created_at: &'a str,
        store: &'a WorkspaceGrantStore,
        grant_id: WorkspaceGrantId,
        owner_id: OwnerId,
        profile_id: ProfileId,
        conversation_id: ConversationId,
    ) -> Self {
        Self {
            project,
            evidence,
            catalog,
            attempt,
            context_created_at,
            source_discovery: crate::source_discovery::SourceDiscoveryBinding::LegacyEnvironment,
            workspace_grant: Some(WorkspaceGrantExecutionScope {
                store,
                grant_id,
                owner_id,
                profile_id,
                conversation_id,
            }),
        }
    }

    /// Bind discovery to this execution context. Disabled never reads legacy settings.
    #[must_use]
    pub fn with_source_discovery(mut self, binding: crate::source_discovery::SourceDiscoveryBinding) -> Self {
        self.source_discovery = binding;
        self
    }

    fn search_discovery_output(
        &self,
        arguments: &ProjectSearchArguments,
        results: Vec<ProjectSearchHit>,
    ) -> Result<ProjectSearchOutput, ProjectCatalogError> {
        use crate::source_discovery::{self, SourceCandidate, SourceDescriptor};
        let mut output = ProjectSearchOutput {workspace_revision:arguments.expected_workspace_revision,
            results, source_candidates:None, source_discovery:None};
        if !self.source_discovery.configured() { return Ok(output); }
        let snapshot=self.project.require_snapshot(arguments.expected_workspace_revision)?;
        let sources=snapshot.files.iter().filter(|file|file.readability==FileReadability::Text)
            .map(|file|SourceDescriptor {reference:file.path.clone(),sha256:file.content_sha256,
                line_count:file.line_count.unwrap_or(1).max(1)}).collect::<Vec<_>>();
        let intake=source_intake::queue_current(self.project,&snapshot,&self.source_discovery)?;
        let limit=(arguments.limit as usize).clamp(1,8);
        let Some((dense,mut status))=self.source_discovery.dense_candidates(&arguments.query,&sources,limit) else {return Ok(output);};
        intake.observe_coverage(status.indexed_sources);
        status.elapsed_ms=status.elapsed_ms.saturating_add(intake.elapsed_ms());
        status.detail.push_str(&intake.detail());
        let existing=output.results.iter().map(|hit|hit.path.clone()).collect::<Vec<_>>();
        let ranked=source_discovery::fuse_candidates(&existing,&dense,limit);
        let mut candidates=Vec::new();
        for (reference,score,lanes) in ranked {
            let Some(source)=sources.iter().find(|source|source.reference==reference) else {continue;};
            let dense_hit=dense.iter().find(|hit|hit.reference==reference);
            let original=output.results.iter().find(|hit|hit.path==reference);
            let start=dense_hit.map(|hit|hit.start_line).or_else(||original.map(|hit|hit.start_line)).unwrap_or(1);
            let end=dense_hit.map(|hit|hit.end_line).or_else(||original.map(|hit|hit.end_line)).unwrap_or(start)
                .min(source.line_count).max(start);
            let text=self.project.read_verified_text(&reference,source.sha256)?;
            candidates.push(SourceCandidate {reference,source_sha256:source.sha256,start_line:start,end_line:end,
                preview:source_discovery::preview(&text,start,end),matched_by:lanes,fused_score_millionths:score});
        }
        // Recheck the whole revision after the optional external ranker returns.
        self.project.require_snapshot(arguments.expected_workspace_revision)?;
        output.source_candidates=Some(candidates);output.source_discovery=Some(status);
        Ok(output)
    }

    fn authorize_workspace(
        &self,
        expected_workspace_revision: Sha256Digest,
    ) -> Result<(), ProjectToolExecutorError> {
        if let Some(scope) = self.workspace_grant {
            let authority = scope.store.authorize_project_read(
                scope.grant_id,
                scope.owner_id,
                scope.profile_id,
                scope.conversation_id,
                expected_workspace_revision,
                self.project,
            )?;
            if !authority.read_only || !authority.untrusted || authority.grants_capability {
                return Err(ProjectToolExecutorError::WorkspaceGrantInvariant);
            }
        }
        Ok(())
    }

    fn finish<T: Serialize>(
        &self,
        proposal: &ActionProposal,
        result: Result<T, ProjectOperationError>,
    ) -> Result<ActionObservation, ProjectToolExecutorError> {
        match result {
            Ok(output) => {
                let output = serde_json::to_value(output)?;
                self.catalog.validate_output(&self.attempt, &output)?;
                self.observation(
                    proposal,
                    ActionStatus::Passed,
                    "revision-bound project intelligence completed",
                    output,
                )
            }
            Err(error) => self.observation(
                proposal,
                ActionStatus::Failed,
                "project intelligence failed closed",
                project_error_output(&error),
            ),
        }
    }

    fn observation(
        &self,
        proposal: &ActionProposal,
        status: ActionStatus,
        summary: &str,
        output: Value,
    ) -> Result<ActionObservation, ProjectToolExecutorError> {
        let receipt = self.evidence.put_bytes(&serde_json::to_vec(&output)?)?;
        Ok(ActionObservation {
            action_id: proposal.action_id,
            status,
            summary: summary.into(),
            output,
            evidence_sha256: Some(receipt.sha256),
        })
    }

    fn execute_explore(
        &self,
        proposal: &ActionProposal,
    ) -> Result<ActionObservation, ProjectToolExecutorError> {
        if self.context_created_at.is_empty() {
            return Err(ProjectToolExecutorError::InvalidConfiguration);
        }
        let arguments: ProjectExploreArguments = crate::decode_tool_arguments(proposal.input.clone())?;
        self.authorize_workspace(arguments.expected_workspace_revision)?;
        let result = ProjectRetriever::new(self.project)
            .compile_adaptive_exploration_pack(
                &arguments.query,
                arguments.expected_workspace_revision,
                arguments.token_budget as usize,
                arguments.candidate_limit as usize,
                &arguments.required_paths,
                self.context_created_at,
            )
            .map(project_exploration)
            .map_err(ProjectOperationError::Retrieval);
        self.finish(proposal, result)
    }

    fn execute_navigate(
        &self,
        proposal: &ActionProposal,
    ) -> Result<ActionObservation, ProjectToolExecutorError> {
        let arguments: ProjectNavigateArguments = crate::decode_tool_arguments(proposal.input.clone())?;
        self.authorize_workspace(arguments.expected_workspace_revision)?;
        let result = ProjectRetriever::new(self.project)
            .navigate_symbols(
                &arguments.symbol,
                arguments.path.as_deref(),
                arguments.expected_workspace_revision,
                arguments.max_definitions as usize,
                arguments.max_references as usize,
            )
            .map(project_navigation)
            .map_err(ProjectOperationError::Retrieval);
        self.finish(proposal, result)
    }
}

impl ToolExecutor for ProjectToolExecutor<'_> {
    type Error = ProjectToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let result: Result<ActionObservation,Self::Error>=(|| {
            if proposal.action_id != self.attempt.action_id
                || proposal.action_kind != self.attempt.tool.descriptor.name.as_str()
                || !self
                    .attempt
                    .required_grants
                    .contains(&proposal.required_grant)
            {
                return Err(ProjectToolExecutorError::AttemptMismatch);
            }
            self.catalog
                .validate_pinned_arguments(&self.attempt, &proposal.input)?;
            match proposal.action_kind.as_str() {
                PROJECT_MAP_TOOL => {
                    let arguments: ProjectMapArguments =
                        crate::decode_tool_arguments(proposal.input.clone())?;
                    self.authorize_workspace(arguments.expected_workspace_revision)?;
                    let result = self
                        .project
                        .require_snapshot(arguments.expected_workspace_revision)
                        .map(|snapshot| {
                            project_map(
                                &snapshot,
                                arguments.max_files as usize,
                                arguments.max_symbols as usize,
                                arguments.max_references as usize,
                            )
                        })
                        .map_err(ProjectOperationError::Catalog);
                    self.finish(proposal, result)
                }
                PROJECT_SEARCH_TOOL => {
                    let arguments: ProjectSearchArguments =
                        crate::decode_tool_arguments(proposal.input.clone())?;
                    self.authorize_workspace(arguments.expected_workspace_revision)?;
                    let retriever = ProjectRetriever::new(self.project);
                    let results = if let Some(search) = &arguments.proximity {
                        retriever
                            .search_passages(
                                search,
                                arguments.expected_workspace_revision,
                                arguments.limit as usize,
                            )
                            .map(|results| results.into_iter().map(project_passage_hit).collect())
                    } else {
                        retriever
                            .retrieve(
                                &arguments.query,
                                arguments.expected_workspace_revision,
                                arguments.limit as usize,
                            )
                            .map(|results| results.into_iter().map(project_search_hit).collect())
                    };
                    let result = results
                        .and_then(|results| self.search_discovery_output(&arguments, results)
                            .map_err(RetrievalError::Catalog))
                        .map_err(ProjectOperationError::Retrieval);
                    self.finish(proposal, result)
                }
                PROJECT_CONTEXT_TOOL => {
                    if self.context_created_at.is_empty() {
                        return Err(ProjectToolExecutorError::InvalidConfiguration);
                    }
                    let arguments: ProjectContextArguments =
                        crate::decode_tool_arguments(proposal.input.clone())?;
                    self.authorize_workspace(arguments.expected_workspace_revision)?;
                    let result = ProjectRetriever::new(self.project)
                        .compile_context_pack(
                            &arguments.query,
                            arguments.expected_workspace_revision,
                            arguments.token_budget as usize,
                            arguments.candidate_limit as usize,
                            &arguments.required_paths,
                            self.context_created_at,
                        )
                        .map(project_context)
                        .map_err(ProjectOperationError::Retrieval);
                    self.finish(proposal, result)
                }
                PROJECT_EXPLORE_TOOL => self.execute_explore(proposal),
                PROJECT_NAVIGATE_TOOL => self.execute_navigate(proposal),
                PROJECT_INSTRUCTIONS_TOOL => {
                    let arguments: ProjectInstructionArguments =
                        crate::decode_tool_arguments(proposal.input.clone())?;
                    self.authorize_workspace(arguments.expected_workspace_revision)?;
                    let result = InstructionResolver::new(self.project)
                        .resolve_for_path(
                            arguments.target_path,
                            arguments.expected_workspace_revision,
                            arguments.token_budget as usize,
                        )
                        .map(project_instructions)
                        .map_err(ProjectOperationError::Instruction);
                    self.finish(proposal, result)
                }
                _ => Err(ProjectToolExecutorError::AttemptMismatch),
            }
        })();
        crate::recover_tool_argument_result(self.evidence,proposal,result)
    }
}

fn project_map(
    snapshot: &ProjectSnapshot,
    max_files: usize,
    max_symbols: usize,
    max_references: usize,
) -> ProjectMapOutput {
    let manifests = snapshot
        .manifests
        .iter()
        .take(max_files)
        .map(|manifest| ProjectMapManifest {
            path: manifest.path.clone(),
            ecosystem: manifest.ecosystem.clone(),
            role: manifest_role(manifest.role).into(),
            source_sha256: manifest.source_sha256,
        })
        .collect();
    let files = snapshot
        .files
        .iter()
        .take(max_files)
        .map(|file| ProjectMapFile {
            path: file.path.clone(),
            size_bytes: file.size_bytes,
            source_sha256: file.content_sha256,
            language: file.language.clone(),
            line_count: file.line_count,
            readability: readability(file.readability).into(),
            artifact_format: file.artifact_format.clone(),
        })
        .collect();
    let symbols = snapshot
        .symbols
        .iter()
        .take(max_symbols)
        .map(|symbol| ProjectMapSymbol {
            symbol_id: symbol.symbol_id,
            name: symbol.name.clone(),
            qualified_name: symbol.qualified_name.clone(),
            kind: symbol.kind.clone(),
            path: symbol.path.clone(),
            language: symbol.language.clone(),
            start_line: symbol.span.start_line,
            end_line: symbol.span.end_line,
            source_sha256: symbol.source_sha256,
            provider_id: symbol.provider_id.clone(),
            confidence_millionths: symbol.confidence_millionths,
        })
        .collect();
    let references = snapshot
        .references
        .iter()
        .take(max_references)
        .map(project_map_reference)
        .collect();
    let exclusion_counts = snapshot.exclusions.iter().fold(
        BTreeMap::<String, usize>::new(),
        |mut counts, exclusion| {
            *counts
                .entry(exclusion_reason(exclusion.reason).into())
                .or_default() += 1;
            counts
        },
    );
    ProjectMapOutput {
        max_files,
        max_symbols,
        max_references,
        snapshot_sha256: snapshot.snapshot_sha256,
        workspace_revision: snapshot.workspace_revision,
        manifest_sha256: snapshot.manifest_sha256,
        observed_at: snapshot.observed_at.clone(),
        git: snapshot.git.as_ref().map(|git| ProjectMapGit {
            head: git.head.clone(),
            branch: git.branch.clone(),
            dirty: git.dirty,
            observation_error: git.observation_error.clone(),
        }),
        summary: project_map_summary(snapshot),
        providers: snapshot
            .providers
            .iter()
            .map(project_map_provider)
            .collect(),
        manifests,
        files,
        symbols,
        references,
        exclusion_counts,
        omitted_manifests: snapshot.manifests.len().saturating_sub(max_files),
        omitted_files: snapshot.files.len().saturating_sub(max_files),
        omitted_symbols: snapshot.symbols.len().saturating_sub(max_symbols),
        omitted_references: snapshot.references.len().saturating_sub(max_references),
    }
}

fn project_map_summary(snapshot: &ProjectSnapshot) -> ProjectMapSummary {
    ProjectMapSummary {
        indexed_files: snapshot.summary.indexed_files,
        indexed_text_bytes: snapshot.summary.indexed_text_bytes,
        indexed_symbols: snapshot.summary.indexed_symbols,
        indexed_references: snapshot.summary.indexed_references,
        opaque_files: snapshot.summary.opaque_files,
        excluded_files: snapshot.summary.excluded_files,
        discovery_truncated: snapshot.summary.discovery_truncated,
        readable_coverage_millionths: snapshot.summary.readable_coverage_millionths,
        languages: snapshot.summary.languages.clone(),
        unknowns: snapshot
            .summary
            .unknowns
            .iter()
            .take(128)
            .cloned()
            .collect(),
    }
}

fn project_map_provider(provider: &ProjectProvider) -> ProjectMapProvider {
    ProjectMapProvider {
        provider_id: provider.provider_id.clone(),
        provider_version: provider.provider_version.clone(),
        health: provider_health(provider.health).into(),
        detail: provider.detail.clone(),
        languages: provider.capability.languages.clone(),
        relationships: provider
            .capability
            .relationships
            .iter()
            .map(|kind| reference_kind(*kind).into())
            .collect(),
        compiler_precise: provider.capability.compiler_precise,
    }
}

fn project_map_reference(reference: &ProjectReference) -> ProjectMapReference {
    ProjectMapReference {
        reference_id: reference.reference_id,
        name: reference.name.clone(),
        kind: reference_kind(reference.kind).into(),
        path: reference.path.clone(),
        language: reference.language.clone(),
        start_line: reference.span.start_line,
        end_line: reference.span.end_line,
        resolution: reference_resolution(reference.resolution).into(),
        target_symbol_ids: reference.target_symbol_ids.clone(),
        source_sha256: reference.source_sha256,
        provider_id: reference.provider_id.clone(),
        confidence_millionths: reference.confidence_millionths,
    }
}

fn project_search_hit(region: RetrievedRegion) -> ProjectSearchHit {
    ProjectSearchHit {
        path: region.path,
        span_kind: ProjectSearchSpanKind::Representative,
        start_line: region.start_line,
        end_line: region.end_line,
        source_sha256: region.source_sha256,
        fused_score_millionths: region.fused_score_millionths,
        passage: None,
        contributions: region
            .contributions
            .into_iter()
            .map(|contribution| ProjectSearchContribution {
                lane: retrieval_lane(contribution.lane).into(),
                rank: contribution.rank,
                raw_score_millionths: contribution.raw_score_millionths,
                fused_score_millionths: contribution.fused_score_millionths,
                reason: contribution.reason,
            })
            .collect(),
    }
}

fn project_passage_hit(region: RetrievedPassage) -> ProjectSearchHit {
    ProjectSearchHit {
        path: region.path,
        span_kind: ProjectSearchSpanKind::Passage,
        start_line: region.passage.start_line,
        end_line: region.passage.end_line,
        source_sha256: region.source_sha256,
        // This mode uses explicit term coverage/distance, not hybrid RRF.
        fused_score_millionths: 0,
        contributions: Vec::new(),
        passage: Some(region.passage),
    }
}

fn project_context(pack: ContextPack) -> ProjectContextOutput {
    ProjectContextOutput {
        pack_sha256: pack.pack_sha256,
        query: pack.query,
        snapshot_sha256: pack.snapshot_sha256,
        workspace_revision: pack.workspace_revision,
        excerpts: pack
            .excerpts
            .into_iter()
            .map(|excerpt| ProjectContextExcerpt {
                path: excerpt.path,
                source_sha256: excerpt.source_sha256,
                workspace_revision: excerpt.workspace_revision,
                start_line: excerpt.start_line,
                end_line: excerpt.end_line,
                content: excerpt.content,
                retrieval_reasons: excerpt.retrieval_reasons,
                required: excerpt.required,
            })
            .collect(),
        selector_version: pack.receipt.selector_version,
        candidates_considered: pack.receipt.candidates_considered,
        selected_paths: pack.receipt.selected_paths,
        required_paths: pack.receipt.required_paths,
        omitted: pack
            .receipt
            .omitted
            .into_iter()
            .map(|omitted| ProjectContextOmission {
                path: omitted.path,
                fused_score_millionths: omitted.fused_score_millionths,
                reason: omitted.reason,
            })
            .collect(),
        token_budget: pack.receipt.token_budget,
        estimated_tokens: pack.receipt.estimated_tokens,
        scip_state: scip_state(pack.receipt.scip_state).into(),
    }
}

fn project_exploration(pack: AdaptiveExplorationPack) -> ProjectExploreOutput {
    ProjectExploreOutput {
        explorer_version: pack.explorer_version,
        exploration_sha256: pack.exploration_sha256,
        prior_pack_count: pack.prior_pack_count,
        previously_selected_paths: pack.previously_selected_paths,
        new_paths: pack.new_paths,
        frontier_exhausted: pack.frontier_exhausted,
        context: project_context(pack.context),
    }
}

fn project_navigation(navigation: SymbolNavigation) -> ProjectNavigateOutput {
    ProjectNavigateOutput {
        workspace_revision: navigation.workspace_revision,
        query: navigation.query,
        definitions: navigation
            .definitions
            .into_iter()
            .map(|symbol| ProjectMapSymbol {
                symbol_id: symbol.symbol_id,
                name: symbol.name,
                qualified_name: symbol.qualified_name,
                kind: symbol.kind,
                path: symbol.path,
                language: symbol.language,
                start_line: symbol.span.start_line,
                end_line: symbol.span.end_line,
                source_sha256: symbol.source_sha256,
                provider_id: symbol.provider_id,
                confidence_millionths: symbol.confidence_millionths,
            })
            .collect(),
        inbound_references: navigation
            .inbound_references
            .iter()
            .map(project_map_reference)
            .collect(),
        outbound_references: navigation
            .outbound_references
            .iter()
            .map(project_map_reference)
            .collect(),
        scip_hits: navigation
            .scip_hits
            .into_iter()
            .map(project_semantic_hit)
            .collect(),
        omitted_definitions: navigation.omitted_definitions,
        omitted_inbound_references: navigation.omitted_inbound_references,
        omitted_outbound_references: navigation.omitted_outbound_references,
    }
}

fn project_semantic_hit(hit: SemanticNavigationHit) -> ProjectSemanticHit {
    ProjectSemanticHit {
        path: hit.path,
        line: hit.line,
        score_millionths: hit.score_millionths,
        reason: hit.reason,
    }
}

fn project_instructions(resolution: InstructionResolution) -> ProjectInstructionOutput {
    ProjectInstructionOutput {
        target_path: resolution.target_path,
        workspace_revision: resolution.workspace_revision,
        instructions: resolution
            .chain
            .into_iter()
            .map(|instruction| ProjectInstructionItem {
                instruction_id: instruction.record.instruction_id,
                origin: instruction_origin(instruction.record.origin).into(),
                source_path: instruction.record.source_path,
                source_sha256: instruction.record.source_sha256,
                applies_to_globs: instruction.record.applies_to_globs,
                directory_scope: instruction.record.directory_scope,
                precedence: instruction.record.precedence,
                trust: instruction_trust(instruction.record.trust).into(),
                content: instruction.record.content,
                estimated_tokens: instruction.record.estimated_tokens,
                applicability: instruction.applicability,
            })
            .collect(),
        omitted_instruction_ids: resolution.omitted_instruction_ids,
        conflicts: resolution
            .conflicts
            .into_iter()
            .map(|conflict| ProjectInstructionConflict {
                instruction_ids: conflict.instruction_ids,
                directory_scope: conflict.directory_scope,
                reason: conflict.reason,
            })
            .collect(),
        estimated_tokens: resolution.estimated_tokens,
        token_budget: resolution.token_budget,
        oversized: resolution.oversized,
        can_elevate_authority: resolution.can_elevate_authority,
    }
}

#[derive(Debug)]
enum ProjectOperationError {
    Catalog(ProjectCatalogError),
    Retrieval(RetrievalError),
    Instruction(InstructionError),
}

fn project_error_code(error: &ProjectOperationError) -> &'static str {
    match error {
        ProjectOperationError::Catalog(error)
        | ProjectOperationError::Retrieval(RetrievalError::Catalog(error))
        | ProjectOperationError::Instruction(InstructionError::Catalog(error)) => {
            project_catalog_error_code(error)
        }
        ProjectOperationError::Retrieval(RetrievalError::RequiredContextDoesNotFit { .. }) => {
            "required_project_context_does_not_fit"
        }
        ProjectOperationError::Retrieval(RetrievalError::RequiredSourceMissing(_)) => {
            "required_project_source_missing"
        }
        ProjectOperationError::Retrieval(RetrievalError::RequiredSourceNotText(_)) => {
            "required_project_source_not_text"
        }
        ProjectOperationError::Instruction(InstructionError::UnsafeTarget(_)) => {
            "unsafe_project_instruction_target"
        }
        ProjectOperationError::Retrieval(_) => "project_retrieval_failed",
        ProjectOperationError::Instruction(_) => "project_instruction_resolution_failed",
    }
}

fn project_error_output(error: &ProjectOperationError) -> Value {
    let mut output = json!({"error_code": project_error_code(error)});
    match error {
        ProjectOperationError::Retrieval(RetrievalError::RequiredContextDoesNotFit {
            path,
            required_tokens,
            remaining_tokens,
        }) => {
            output["path"] = json!(path);
            output["required_tokens"] = json!(required_tokens);
            output["remaining_tokens"] = json!(remaining_tokens);
            output["recoverable"] = json!(true);
            output["instruction"] = json!(
                "Use file.read for the reported path, or retry project.context with fewer required_paths or a larger token_budget; do not guess missing source."
            );
        }
        ProjectOperationError::Retrieval(RetrievalError::RequiredSourceMissing(path)) => {
            output["path"] = json!(path);
            output["recoverable"] = json!(true);
            output["instruction"] = json!(
                "required_paths accepts exact readable source-file paths from the current project map, not directories. Use project.map or file.list to discover files, then retry with mapped file paths or an empty required_paths array. If the exact bounded UTF-8 file exists but is deliberately outside project intelligence, inspect it directly with file.read instead."
            );
        }
        ProjectOperationError::Retrieval(RetrievalError::RequiredSourceNotText(path)) => {
            output["path"] = json!(path);
            output["recoverable"] = json!(true);
            output["instruction"] = json!(
                "The required path is not readable source text. Inspect its artifact metadata with project.map and omit it from required_paths; use the appropriate artifact tool when its contents are needed."
            );
        }
        _ => {}
    }
    let revision = match error {
        ProjectOperationError::Catalog(ProjectCatalogError::RevisionMismatch {
            actual, ..
        })
        | ProjectOperationError::Retrieval(RetrievalError::Catalog(
            ProjectCatalogError::RevisionMismatch { actual, .. },
        ))
        | ProjectOperationError::Instruction(InstructionError::Catalog(
            ProjectCatalogError::RevisionMismatch { actual, .. },
        )) => Some(*actual),
        _ => None,
    };
    if let Some(revision) = revision {
        output["current_workspace_revision"] = json!(revision);
        output["instruction"] = json!(
            "Retry with current_workspace_revision as expected_workspace_revision; do not guess a revision."
        );
    }
    output
}

const fn project_catalog_error_code(error: &ProjectCatalogError) -> &'static str {
    match error {
        ProjectCatalogError::ContextStale => "project_context_stale",
        ProjectCatalogError::RevisionMismatch { .. }
        | ProjectCatalogError::Source(ProjectSourceError::RevisionChanged { .. }) => {
            "project_revision_mismatch"
        }
        ProjectCatalogError::MissingSnapshot => "project_snapshot_missing",
        _ => "project_catalog_failed",
    }
}

#[derive(Debug, Error)]
pub enum ProjectToolExecutorError {
    #[error("{0}")]
    Arguments(#[from] crate::ToolArgumentError),
    #[error("action does not match its exact pinned project-tool attempt")]
    AttemptMismatch,
    #[error("project tool requires a nonempty controller timestamp")]
    InvalidConfiguration,
    #[error("tool catalog contract failed: {0}")]
    Catalog(#[from] CatalogError),
    #[error("project arguments or output JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("evidence retention failed: {0}")]
    Evidence(#[from] EvidenceError),
    #[error("external workspace grant authorization failed: {0}")]
    WorkspaceGrant(#[from] WorkspaceGrantError),
    #[error("external workspace grant violated read-only untrusted authority invariants")]
    WorkspaceGrantInvariant,
}

const fn readability(value: FileReadability) -> &'static str {
    match value {
        FileReadability::Text => "text",
        FileReadability::OpaqueMetadata => "opaque_metadata",
    }
}

const fn manifest_role(value: ManifestRole) -> &'static str {
    match value {
        ManifestRole::Build => "build",
        ManifestRole::DependencyLock => "dependency_lock",
        ManifestRole::TestConfiguration => "test_configuration",
        ManifestRole::HardwareProject => "hardware_project",
        ManifestRole::Documentation => "documentation",
    }
}

const fn reference_kind(value: ReferenceKind) -> &'static str {
    match value {
        ReferenceKind::Call => "call",
        ReferenceKind::Import => "import",
        ReferenceKind::Include => "include",
        ReferenceKind::Instantiate => "instantiate",
        ReferenceKind::Use => "use",
        ReferenceKind::Implements => "implements",
        ReferenceKind::Inherits => "inherits",
        ReferenceKind::Lexical => "lexical",
    }
}

const fn reference_resolution(value: ReferenceResolution) -> &'static str {
    match value {
        ReferenceResolution::Exact => "exact",
        ReferenceResolution::Ambiguous => "ambiguous",
        ReferenceResolution::Unresolved => "unresolved",
    }
}

const fn retrieval_lane(value: local_ai_project::RetrievalLane) -> &'static str {
    match value {
        local_ai_project::RetrievalLane::Exact => "exact",
        local_ai_project::RetrievalLane::Path => "path",
        local_ai_project::RetrievalLane::LexicalBm25 => "lexical_bm25",
        local_ai_project::RetrievalLane::Symbol => "symbol",
        local_ai_project::RetrievalLane::PortableGraph => "portable_graph",
        local_ai_project::RetrievalLane::ScipSemantic => "scip_semantic",
    }
}

const fn scip_state(value: ScipProviderState) -> &'static str {
    match value {
        ScipProviderState::Missing => "missing",
        ScipProviderState::Loaded => "loaded",
        ScipProviderState::Stale => "stale",
        ScipProviderState::Rejected => "rejected",
    }
}

const fn instruction_origin(value: InstructionOrigin) -> &'static str {
    match value {
        InstructionOrigin::CopilotRepository => "copilot_repository",
        InstructionOrigin::Gemini => "gemini",
        InstructionOrigin::Claude => "claude",
        InstructionOrigin::CopilotPathScoped => "copilot_path_scoped",
        InstructionOrigin::Agents => "agents",
        InstructionOrigin::AgentsOverride => "agents_override",
    }
}

const fn instruction_trust(value: InstructionTrust) -> &'static str {
    match value {
        InstructionTrust::RepositoryAdvisory => "repository_advisory",
    }
}

const fn provider_health(value: local_ai_project::ProviderHealth) -> &'static str {
    match value {
        local_ai_project::ProviderHealth::Healthy => "healthy",
        local_ai_project::ProviderHealth::Unavailable => "unavailable",
        local_ai_project::ProviderHealth::Degraded => "degraded",
        local_ai_project::ProviderHealth::Rejected => "rejected",
    }
}

const fn exclusion_reason(value: local_ai_project::ExclusionReason) -> &'static str {
    match value {
        local_ai_project::ExclusionReason::Generated => "generated",
        local_ai_project::ExclusionReason::Ignored => "ignored",
        local_ai_project::ExclusionReason::Symlink => "symlink",
        local_ai_project::ExclusionReason::SpecialFile => "special_file",
        local_ai_project::ExclusionReason::Unsupported => "unsupported",
        local_ai_project::ExclusionReason::Oversized => "oversized",
        local_ai_project::ExclusionReason::TotalByteLimit => "total_byte_limit",
        local_ai_project::ExclusionReason::FileCountLimit => "file_count_limit",
        local_ai_project::ExclusionReason::NonUtf8 => "non_utf8",
        local_ai_project::ExclusionReason::SecretPath => "secret_path",
        local_ai_project::ExclusionReason::SecretContent => "secret_content",
        local_ai_project::ExclusionReason::Unavailable => "unavailable",
    }
}

fn strip_rust_numeric_formats(value: &mut Value) {
    match value {
        Value::Object(object) => {
            if object
                .get("format")
                .and_then(Value::as_str)
                .is_some_and(|format| {
                    matches!(
                        format,
                        "uint"
                            | "uint8"
                            | "uint16"
                            | "uint32"
                            | "uint64"
                            | "uint128"
                            | "int8"
                            | "int16"
                            | "int32"
                            | "int64"
                            | "int128"
                            | "usize"
                            | "isize"
                    )
                })
            {
                object.remove("format");
            }
            for child in object.values_mut() {
                strip_rust_numeric_formats(child);
            }
        }
        Value::Array(values) => {
            for child in values {
                strip_rust_numeric_formats(child);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_call_project_limits_default_independently() {
        let revision = Sha256Digest::hash(b"project");
        let args: ProjectMapArguments = serde_json::from_value(serde_json::json!({
            "expected_workspace_revision":revision,"max_files":1
        })).unwrap();
        assert_eq!((args.max_files, args.max_symbols, args.max_references), (1,32,32));
        let schema = serde_json::to_value(schemars::schema_for!(ProjectInstructionArguments)).unwrap();
        assert_eq!(schema["properties"]["token_budget"]["default"], 2048);
        for (budget, expected) in [(None, 2048), (Some(1), 1)] {
            let mut input = serde_json::json!({"target_path":".","expected_workspace_revision":revision});
            if let Some(budget) = budget { input["token_budget"] = serde_json::json!(budget); }
            let args: ProjectInstructionArguments = serde_json::from_value(input).unwrap();
            assert_eq!(args.token_budget, expected);
        }
    }

    #[test]
    fn oversized_required_context_reports_a_safe_split_recovery() {
        let output = project_error_output(&ProjectOperationError::Retrieval(
            RetrievalError::RequiredContextDoesNotFit {
                path: "src/core.rs".into(),
                required_tokens: 5_000,
                remaining_tokens: 1_024,
            },
        ));
        assert_eq!(
            output["error_code"],
            "required_project_context_does_not_fit"
        );
        assert_eq!(output["path"], "src/core.rs");
        assert_eq!(output["required_tokens"], 5_000);
        assert_eq!(output["remaining_tokens"], 1_024);
        assert_eq!(output["recoverable"], true);
        assert!(
            output["instruction"]
                .as_str()
                .is_some_and(|instruction| instruction.contains("file.read"))
        );
    }

    #[test]
    fn missing_required_source_reports_the_path_and_file_only_contract() {
        let output = project_error_output(&ProjectOperationError::Retrieval(
            RetrievalError::RequiredSourceMissing("src".into()),
        ));
        assert_eq!(output["error_code"], "required_project_source_missing");
        assert_eq!(output["path"], "src");
        assert_eq!(output["recoverable"], true);
        assert!(output["instruction"].as_str().is_some_and(|instruction| {
            instruction.contains("not directories") && instruction.contains("file.read")
        }));
    }

    #[test]
    fn unreadable_required_source_reports_the_path_and_artifact_recovery() {
        let output = project_error_output(&ProjectOperationError::Retrieval(
            RetrievalError::RequiredSourceNotText("assets/archive.zip".into()),
        ));
        assert_eq!(output["error_code"], "required_project_source_not_text");
        assert_eq!(output["path"], "assets/archive.zip");
        assert_eq!(output["recoverable"], true);
        assert!(
            output["instruction"]
                .as_str()
                .is_some_and(|instruction| instruction.contains("artifact"))
        );
    }

    #[test]
    fn project_explore_schema_describes_file_only_required_paths() {
        let schema = serde_json::to_value(schemars::schema_for!(ProjectExploreArguments))
            .expect("serialize project.explore schema");
        let description = schema["properties"]["required_paths"]["description"]
            .as_str()
            .expect("required_paths description");
        assert!(description.contains("source-file paths"));
        assert!(description.contains("Directories are invalid"));
    }
}
