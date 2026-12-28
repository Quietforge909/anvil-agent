//! The complete retained tool registry, policy and integrity checks.
//! Native desktop authority; concrete OS runtime installers supply actual
//! registrations and bind their evidence. Metadata is not execution admission.
use local_ai_core::{CapabilityName, RetrySafety, Sha256Digest, ToolSchemaLimits};
use local_ai_project::ProjectCatalogError;
use local_ai_tools::workspace_names::{
    WORKSPACE_CANDIDATE_ATTEST_TOOL, WORKSPACE_CANDIDATE_CREATE_TOOL,
    WORKSPACE_CANDIDATE_PROMOTE_TOOL, WORKSPACE_CANDIDATE_SEAL_TOOL,
};
use local_ai_tools::{
    CatalogError, DraftManagerError, EffectClass, QualificationState, ToolCatalog, ToolHealthState,
    ToolName, ToolRegistration,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

const CUMULATIVE_CATALOG_POLICY_VERSION: u16 = 1;

const CUMULATIVE_CATALOG_RECEIPT_VERSION: u16 = 2;

const MCP_DOCUMENT_PROVIDER: &str = "libreoffice";

const MAXIMUM_HEALTH_AGE_MS: i64 = 5 * 60 * 1_000;

pub const MCP_DOCUMENT_TOOLS: &[&str] = &[
    "mcp.libreoffice.artifact_2erender",
    "mcp.libreoffice.document_2ecreate",
    "mcp.libreoffice.presentation_2ecreate",
];

pub const REQUIRED_FAMILIES: &[CumulativeToolFamily] = &[
    CumulativeToolFamily::ArtifactLifecycle,
    CumulativeToolFamily::BrowserSessions,
    CumulativeToolFamily::CredentialVault,
    CumulativeToolFamily::Drafts,
    CumulativeToolFamily::Filesystem,
    CumulativeToolFamily::McpDocuments,
    CumulativeToolFamily::ProcessDurableJobs,
    CumulativeToolFamily::ProcessImmediate,
    CumulativeToolFamily::ProjectIntelligence,
    CumulativeToolFamily::PublicResearch,
    CumulativeToolFamily::TerminalSessions,
    CumulativeToolFamily::WorkspaceGit,
];

/// Every accepted model-facing tool family at the retained Stage 5 boundary.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CumulativeToolFamily {
    ArtifactLifecycle,
    BrowserSessions,
    CredentialVault,
    Drafts,
    Filesystem,
    McpDocuments,
    ProcessDurableJobs,
    ProcessImmediate,
    ProjectIntelligence,
    PublicResearch,
    TerminalSessions,
    WorkspaceGit,
}

/// Compact model-facing purpose retained for every admitted action. This is
/// derived by the controller from the qualified family and effects, never
/// authored by the working model.
#[derive(
    Clone, Copy, Debug, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CumulativeCapabilityArea {
    Inspect,
    Code,
    Run,
    Research,
    Browser,
    Git,
    Docs,
    Secrets,
    Artifacts,
}

/// Durable compact capability-memory entry. The exact schema remains in the
/// catalog and is loaded only after routing selects this action.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeToolCapabilityEntry {
    pub family: CumulativeToolFamily,
    pub area: CumulativeCapabilityArea,
    pub purpose_tags: Vec<String>,
    pub input_schema_sha256: Sha256Digest,
    pub qualification_evidence_sha256: Sha256Digest,
}

/// Immutable catalog policy that must be retained with every main-test run.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeToolCatalogPolicy {
    pub version: u16,
    pub mcp_document_provider: String,
    pub mcp_document_tools: Vec<ToolName>,
    pub maximum_health_age_ms: i64,
}

/// Registrations supplied by one concrete, already-open production runtime.
pub struct CumulativeToolFamilyRegistration {
    pub family: CumulativeToolFamily,
    pub registrations: Vec<ToolRegistration>,
}

/// Exact normalized configuration and isolation identity for one live manager.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeRuntimeComponentBinding {
    pub configuration_sha256: Sha256Digest,
    pub isolation_profile_sha256: Sha256Digest,
}

/// Executor-facing identities for every manager component in the cumulative
/// runtime. Artifact lifecycle has two distinct executors, so 12 catalog
/// families resolve to 13 component bindings.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeToolRuntimeBindings {
    pub artifact_download: CumulativeRuntimeComponentBinding,
    pub artifact_import: CumulativeRuntimeComponentBinding,
    pub browser: CumulativeRuntimeComponentBinding,
    pub credentials: CumulativeRuntimeComponentBinding,
    pub drafts: CumulativeRuntimeComponentBinding,
    pub filesystem: CumulativeRuntimeComponentBinding,
    pub mcp_documents: CumulativeRuntimeComponentBinding,
    pub process_durable_jobs: CumulativeRuntimeComponentBinding,
    pub process_immediate: CumulativeRuntimeComponentBinding,
    pub project: CumulativeRuntimeComponentBinding,
    pub public_research: CumulativeRuntimeComponentBinding,
    pub terminal_durable: CumulativeRuntimeComponentBinding,
    pub workspace_git: CumulativeRuntimeComponentBinding,
}

/// Durable inventory proof for one exact assembled catalog.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeToolCatalogReceipt {
    pub version: u16,
    pub assembled_at_ms: i64,
    pub policy_sha256: Sha256Digest,
    /// Content-addressed evidence for the exact live manager configuration.
    /// Standalone inventory fixtures omit this; production runtime sessions
    /// must bind it before the catalog can leave the constructor boundary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_profile_evidence_sha256: Option<Sha256Digest>,
    pub catalog_revision: u64,
    pub catalog_sha256: Sha256Digest,
    pub tool_count: usize,
    pub family_tools: BTreeMap<CumulativeToolFamily, Vec<ToolName>>,
    pub capability_index: BTreeMap<ToolName, CumulativeToolCapabilityEntry>,
    pub tools: Vec<ToolName>,
    pub integrity_sha256: Sha256Digest,
}

/// The exact admitted catalog and the receipt that proves its complete shape.
pub struct CumulativeToolCatalog {
    catalog: ToolCatalog,
    receipt: CumulativeToolCatalogReceipt,
}

/// Controller metadata for an exact admitted action. Capabilities come from
/// the actual registration; this contract never grants them to a caller.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CumulativeToolActionContract {
    pub name: ToolName,
    pub family: CumulativeToolFamily,
    pub effects: Vec<EffectClass>,
    pub required_capabilities: Vec<CapabilityName>,
    pub retry_safety: RetrySafety,
    pub expected_evidence_key: &'static str,
}

#[derive(Debug, Error)]
pub enum CumulativeToolCatalogError {
    #[error("tool is not an action in the complete accepted catalog: {0}")]
    UnknownActionTool(ToolName),
    #[error("cumulative tool catalog policy differs from the retained Stage 5 policy")]
    PolicyMismatch,
    #[error("catalog assembly time must be nonnegative")]
    InvalidAssemblyTime,
    #[error("a live cumulative runtime has no immutable profile evidence")]
    MissingRuntimeProfileEvidence,
    #[error("the pinned tool attempt belongs to another or detached runtime profile")]
    RuntimeProfileMismatch,
    #[error("tool family was supplied more than once: {0:?}")]
    DuplicateFamily(CumulativeToolFamily),
    #[error("required tool family is missing: {0:?}")]
    MissingFamily(CumulativeToolFamily),
    #[error(
        "tool family {family:?} has the wrong exact tool set; missing={missing:?}, unexpected={unexpected:?}"
    )]
    ToolSetMismatch {
        family: CumulativeToolFamily,
        missing: Vec<ToolName>,
        unexpected: Vec<ToolName>,
    },
    #[error("tool name occurs in more than one registration: {0}")]
    DuplicateTool(ToolName),
    #[error("tool is not qualified for the cumulative catalog: {0}")]
    ToolNotQualified(ToolName),
    #[error("qualified tool has no retained qualification evidence: {0}")]
    MissingQualificationEvidence(ToolName),
    #[error("tool is not currently available: {0}")]
    ToolUnavailable(ToolName),
    #[error("tool health observation is later than catalog assembly: {0}")]
    HealthFromFuture(ToolName),
    #[error("tool health observation is stale at catalog assembly: {0}")]
    StaleHealth(ToolName),
    #[error("tool health detail is empty: {0}")]
    EmptyHealthDetail(ToolName),
    #[error("tool health observation time is invalid: {0}")]
    InvalidHealthTime(ToolName),
    #[error("live MCP server identity does not match the retained LibreOffice provider")]
    McpProviderMismatch,
    #[error("one cumulative runtime manager is bound to a different workspace")]
    RuntimeWorkspaceMismatch,
    #[error("the draft execution overlay is unsafe, stale, or mismatched")]
    DraftOverlayInvalid,
    #[error("cumulative tool catalog receipt does not match its {0}")]
    ReceiptMismatch(&'static str),
    #[error(transparent)]
    Catalog(#[from] CatalogError),
    #[error(transparent)]
    ProjectCatalog(#[from] ProjectCatalogError),
    #[error(transparent)]
    Draft(#[from] DraftManagerError),
    #[error(transparent)]
    Filesystem(#[from] local_ai_tools::FilesystemError),
    #[error(transparent)]
    Evidence(#[from] local_ai_store::EvidenceError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("could not serialize cumulative catalog evidence: {0}")]
    EvidenceSerialization(#[from] serde_json::Error),
}

#[derive(Serialize)]
struct CumulativeToolCatalogReceiptPayload<'a> {
    version: u16,
    assembled_at_ms: i64,
    policy_sha256: Sha256Digest,
    #[serde(skip_serializing_if = "Option::is_none")]
    runtime_profile_evidence_sha256: Option<Sha256Digest>,
    catalog_revision: u64,
    catalog_sha256: Sha256Digest,
    tool_count: usize,
    family_tools: &'a BTreeMap<CumulativeToolFamily, Vec<ToolName>>,
    capability_index: &'a BTreeMap<ToolName, CumulativeToolCapabilityEntry>,
    tools: &'a [ToolName],
}

#[derive(Serialize)]
struct CumulativeToolCatalogSemanticPayload<'a> {
    version: u16,
    policy_sha256: Sha256Digest,
    #[serde(skip_serializing_if = "Option::is_none")]
    runtime_profile_evidence_sha256: Option<Sha256Digest>,
    catalog_revision: u64,
    tool_count: usize,
    family_tools: &'a BTreeMap<CumulativeToolFamily, Vec<ToolName>>,
    capability_index: &'a BTreeMap<ToolName, CumulativeToolCapabilityEntry>,
    tools: &'a [ToolName],
    registrations: Vec<ToolRegistration>,
}

impl CumulativeToolCatalogPolicy {
    #[must_use]
    pub fn retained_stage5() -> Self {
        Self {
            version: CUMULATIVE_CATALOG_POLICY_VERSION,
            mcp_document_provider: MCP_DOCUMENT_PROVIDER.to_owned(),
            mcp_document_tools: tool_names(MCP_DOCUMENT_TOOLS),
            maximum_health_age_ms: MAXIMUM_HEALTH_AGE_MS,
        }
    }

    /// Return the exact accepted tool names for every retained family. This is
    /// inventory data only; it does not create registrations or qualify a
    /// runtime.
    pub fn required_inventory(
        &self,
    ) -> Result<BTreeMap<CumulativeToolFamily, Vec<ToolName>>, CumulativeToolCatalogError> {
        validate_policy(self)?;
        Ok(REQUIRED_FAMILIES
            .iter()
            .map(|family| (*family, expected_names(*family, self).into_iter().collect()))
            .collect())
    }
}

impl CumulativeToolRuntimeBindings {
    #[must_use]
    pub fn for_tool(&self, name: &ToolName) -> Option<CumulativeRuntimeComponentBinding> {
        let name = name.as_str();
        Some(match name {
            "artifact.download" => self.artifact_download,
            "artifact.import" => self.artifact_import,
            _ if name.starts_with("browser.") => self.browser,
            _ if name.starts_with("credential.") => self.credentials,
            _ if name == local_ai_tools::FILE_WRITE_TOOL || name.starts_with("draft.") => {
                self.drafts
            }
            _ if name.starts_with("file.") => self.filesystem,
            _ if name.starts_with("mcp.") => self.mcp_documents,
            _ if (name == local_ai_tools::process::names::JOB
                || name.starts_with("process.job.")) =>
            {
                self.process_durable_jobs
            }
            "process.run" => self.process_immediate,
            _ if name.starts_with("project.") => self.project,
            "research.select" | "research_web" => self.public_research,
            _ if (name == local_ai_tools::process::names::TERMINAL
                || name.starts_with("terminal.session.")) =>
            {
                self.terminal_durable
            }
            _ if name.starts_with("workspace.candidate.") => self.workspace_git,
            _ => return None,
        })
    }
}

impl CumulativeToolCatalog {
    /// Stable identity for the admitted catalog semantics. Unlike the full
    /// receipt integrity, this deliberately excludes the catalog assembly time
    /// and each otherwise-identical health observation time. A pending turn
    /// may use it to prove that a freshly observed runtime still exposes the
    /// exact same health state/detail, policy, runtime profile, tools, schemas,
    /// qualifications, and capability inventory.
    pub fn semantic_integrity_sha256(&self) -> Result<Sha256Digest, CumulativeToolCatalogError> {
        let mut registrations = self.catalog.registrations();
        registrations.sort_by(|left, right| left.descriptor.name.cmp(&right.descriptor.name));
        for registration in &mut registrations {
            registration.descriptor.health.checked_at_ms = 0;
        }
        Ok(digest_json(&CumulativeToolCatalogSemanticPayload {
            version: self.receipt.version,
            policy_sha256: self.receipt.policy_sha256,
            runtime_profile_evidence_sha256: self.receipt.runtime_profile_evidence_sha256,
            catalog_revision: self.receipt.catalog_revision,
            tool_count: self.receipt.tool_count,
            family_tools: &self.receipt.family_tools,
            capability_index: &self.receipt.capability_index,
            tools: &self.receipt.tools,
            registrations,
        })?)
    }

    /// Validate a completed response against the full current tool contracts.
    /// Runtime provenance may change because inference has already finished;
    /// Retained inventory and input schemas must match. Fresh descriptor
    /// health/provenance is verified by the current runtime, not replayed as
    /// historical dispatch authority.
    /// This does not authorize dispatch, infer, or grant any tool capability.
    pub fn verify_completed_turn_contract(
        &self,
        original: &CumulativeToolCatalogReceipt,
    ) -> Result<(), CumulativeToolCatalogError> {
        self.verify(&CumulativeToolCatalogPolicy::retained_stage5())?;
        let payload = CumulativeToolCatalogReceiptPayload {
            version: original.version,
            assembled_at_ms: original.assembled_at_ms,
            policy_sha256: original.policy_sha256,
            runtime_profile_evidence_sha256: original.runtime_profile_evidence_sha256,
            catalog_revision: original.catalog_revision,
            catalog_sha256: original.catalog_sha256,
            tool_count: original.tool_count,
            family_tools: &original.family_tools,
            capability_index: &original.capability_index,
            tools: &original.tools,
        };
        let mut registrations = self.catalog.registrations();
        for registration in &mut registrations {
            registration.descriptor.health.checked_at_ms = original.assembled_at_ms;
        }
        if original.integrity_sha256 != digest_json(&payload)?
            || original.version != self.receipt.version
            || original.policy_sha256 != self.receipt.policy_sha256
            || original.catalog_revision != self.receipt.catalog_revision
            || original.tool_count != self.receipt.tool_count
            || original.family_tools != self.receipt.family_tools
            || original.capability_index != self.receipt.capability_index
            || original.tools != self.receipt.tools
        {
            eprintln!(
                "COMPLETED_TURN_CONTRACT_MISMATCH={}",
                serde_json::json!({
                    "receipt_integrity": original.integrity_sha256 == digest_json(&payload)?,
                    "version": original.version == self.receipt.version,
                    "policy": original.policy_sha256 == self.receipt.policy_sha256,
                    "revision": original.catalog_revision == self.receipt.catalog_revision,
                    "count": original.tool_count == self.receipt.tool_count,
                    "families": original.family_tools == self.receipt.family_tools,
                    "capabilities": original.capability_index == self.receipt.capability_index,
                    "tools": original.tools == self.receipt.tools,
                    "registrations": original.catalog_sha256 == digest_json(&registrations)?,
                })
            );
            return Err(CumulativeToolCatalogError::ReceiptMismatch(
                "completed-turn tool contract",
            ));
        }
        Ok(())
    }

    pub fn capability_entry(
        &self,
        name: &ToolName,
    ) -> Result<&CumulativeToolCapabilityEntry, CumulativeToolCatalogError> {
        self.receipt
            .capability_index
            .get(name)
            .ok_or_else(|| CumulativeToolCatalogError::UnknownActionTool(name.clone()))
    }

    pub fn action_contract(
        &self,
        name: &ToolName,
    ) -> Result<CumulativeToolActionContract, CumulativeToolCatalogError> {
        self.verify(&CumulativeToolCatalogPolicy::retained_stage5())?;
        let family = self
            .receipt
            .family_tools
            .iter()
            .find_map(|(family, names)| names.contains(name).then_some(*family))
            .ok_or_else(|| CumulativeToolCatalogError::UnknownActionTool(name.clone()))?;
        let registration = self
            .catalog
            .registrations()
            .into_iter()
            .find(|registration| registration.descriptor.name == *name)
            .ok_or_else(|| CumulativeToolCatalogError::UnknownActionTool(name.clone()))?;
        let expected_evidence_key = match family {
            CumulativeToolFamily::ArtifactLifecycle if name.as_str() == "artifact.download" => {
                "artifact-download-result"
            }
            CumulativeToolFamily::ArtifactLifecycle => "artifact-import-result",
            CumulativeToolFamily::BrowserSessions => "browser-result",
            CumulativeToolFamily::CredentialVault => "credential-result",
            CumulativeToolFamily::Drafts => "draft-result",
            CumulativeToolFamily::Filesystem
                if matches!(name.as_str(), "file.replace" | "file.edit" | "file.patch") =>
            {
                "filesystem-mutation-result"
            }
            CumulativeToolFamily::Filesystem => "filesystem-read-result",
            CumulativeToolFamily::McpDocuments => "mcp-document-result",
            CumulativeToolFamily::ProcessDurableJobs => "durable-process-result",
            CumulativeToolFamily::ProcessImmediate => "process-immediate-result",
            CumulativeToolFamily::ProjectIntelligence => "project-read-result",
            CumulativeToolFamily::PublicResearch => "research-result",
            CumulativeToolFamily::TerminalSessions => "durable-terminal-result",
            CumulativeToolFamily::WorkspaceGit => "workspace-git-result",
        };
        let retry_safety = if matches!(
            name.as_str(),
            "artifact.download"
                | "credential.list"
                | "draft.abandon"
                | "draft.append"
                | "draft.begin"
                | "draft.inspect"
                | "draft.rebase"
                | "file.list"
                | "file.read"
                | "process.job.status"
                | "project.context"
                | "project.explore"
                | "project.instructions"
                | "project.map"
                | "project.navigate"
                | "project.search"
                | "research.select"
                | "research_web"
                | "terminal.session.observe"
        ) {
            RetrySafety::Idempotent
        } else {
            RetrySafety::RequiresReconciliation
        };
        Ok(CumulativeToolActionContract {
            name: name.clone(),
            family,
            effects: registration.descriptor.effects,
            required_capabilities: registration.descriptor.required_capabilities,
            retry_safety,
            expected_evidence_key,
        })
    }

    #[must_use]
    pub const fn catalog(&self) -> &ToolCatalog {
        &self.catalog
    }

    #[must_use]
    pub const fn receipt(&self) -> &CumulativeToolCatalogReceipt {
        &self.receipt
    }

    #[must_use]
    pub fn into_catalog(self) -> ToolCatalog {
        self.catalog
    }

    /// Recheck the receipt against the immutable policy and live catalog.
    pub fn verify(
        &self,
        policy: &CumulativeToolCatalogPolicy,
    ) -> Result<(), CumulativeToolCatalogError> {
        validate_policy(policy)?;
        if self.receipt.version != CUMULATIVE_CATALOG_RECEIPT_VERSION {
            return Err(CumulativeToolCatalogError::ReceiptMismatch(
                "receipt version",
            ));
        }
        if self.receipt.policy_sha256 != digest_json(policy)? {
            return Err(CumulativeToolCatalogError::ReceiptMismatch("policy digest"));
        }
        if self.receipt.catalog_revision != self.catalog.revision() {
            return Err(CumulativeToolCatalogError::ReceiptMismatch(
                "catalog revision",
            ));
        }
        let registrations = self.catalog.registrations();
        if self.receipt.catalog_sha256 != digest_json(&registrations)? {
            return Err(CumulativeToolCatalogError::ReceiptMismatch(
                "catalog registration digest",
            ));
        }
        let names = registrations
            .iter()
            .map(|registration| registration.descriptor.name.clone())
            .collect::<Vec<_>>();
        if self.receipt.tool_count != names.len() || self.receipt.tools != names {
            return Err(CumulativeToolCatalogError::ReceiptMismatch(
                "tool inventory",
            ));
        }
        if self.receipt.family_tools.len() != REQUIRED_FAMILIES.len()
            || REQUIRED_FAMILIES.iter().any(|family| {
                self.receipt.family_tools.get(family).is_none_or(|names| {
                    names.iter().cloned().collect::<BTreeSet<_>>()
                        != expected_names(*family, policy)
                })
            })
        {
            return Err(CumulativeToolCatalogError::ReceiptMismatch(
                "family inventory",
            ));
        }
        let expected_capability_index =
            build_capability_index(&self.catalog, &self.receipt.family_tools)?;
        if self.receipt.capability_index != expected_capability_index
            || self.receipt.capability_index.len() != self.receipt.tool_count
        {
            return Err(CumulativeToolCatalogError::ReceiptMismatch(
                "capability index",
            ));
        }
        let payload = CumulativeToolCatalogReceiptPayload {
            version: self.receipt.version,
            assembled_at_ms: self.receipt.assembled_at_ms,
            policy_sha256: self.receipt.policy_sha256,
            runtime_profile_evidence_sha256: self.receipt.runtime_profile_evidence_sha256,
            catalog_revision: self.receipt.catalog_revision,
            catalog_sha256: self.receipt.catalog_sha256,
            tool_count: self.receipt.tool_count,
            family_tools: &self.receipt.family_tools,
            capability_index: &self.receipt.capability_index,
            tools: &self.receipt.tools,
        };
        if self.receipt.integrity_sha256 != digest_json(&payload)? {
            return Err(CumulativeToolCatalogError::ReceiptMismatch(
                "receipt integrity",
            ));
        }
        Ok(())
    }

    pub fn bind_runtime_profile_evidence(
        &mut self,
        evidence_sha256: Sha256Digest,
    ) -> Result<(), CumulativeToolCatalogError> {
        if evidence_sha256 == zero_digest() {
            return Err(CumulativeToolCatalogError::MissingRuntimeProfileEvidence);
        }
        self.receipt.runtime_profile_evidence_sha256 = Some(evidence_sha256);
        let payload = CumulativeToolCatalogReceiptPayload {
            version: self.receipt.version,
            assembled_at_ms: self.receipt.assembled_at_ms,
            policy_sha256: self.receipt.policy_sha256,
            runtime_profile_evidence_sha256: self.receipt.runtime_profile_evidence_sha256,
            catalog_revision: self.receipt.catalog_revision,
            catalog_sha256: self.receipt.catalog_sha256,
            tool_count: self.receipt.tool_count,
            family_tools: &self.receipt.family_tools,
            capability_index: &self.receipt.capability_index,
            tools: &self.receipt.tools,
        };
        self.receipt.integrity_sha256 = digest_json(&payload)?;
        Ok(())
    }
}

/// Assemble the one full Stage 5 tool inventory. A caller cannot omit an
/// accepted family, shrink its tools, or silently substitute a new MCP tool.
#[allow(clippy::too_many_lines)] // Keep validation and its one atomic receipt construction together.
pub fn build_cumulative_tool_catalog(
    policy: &CumulativeToolCatalogPolicy,
    supplied: Vec<CumulativeToolFamilyRegistration>,
    assembled_at_ms: i64,
    schema_limits: ToolSchemaLimits,
) -> Result<CumulativeToolCatalog, CumulativeToolCatalogError> {
    validate_policy(policy)?;
    if assembled_at_ms < 0 {
        return Err(CumulativeToolCatalogError::InvalidAssemblyTime);
    }

    let mut families = BTreeMap::new();
    for family in supplied {
        if families
            .insert(family.family, family.registrations)
            .is_some()
        {
            return Err(CumulativeToolCatalogError::DuplicateFamily(family.family));
        }
    }
    for family in REQUIRED_FAMILIES {
        if !families.contains_key(family) {
            return Err(CumulativeToolCatalogError::MissingFamily(*family));
        }
    }

    let mut family_tools = BTreeMap::new();
    let mut fixed_registrations = Vec::new();
    let mut mcp_registrations = Vec::new();
    let mut all_names = BTreeSet::new();
    for family in REQUIRED_FAMILIES {
        let mut registrations = families
            .remove(family)
            .expect("required family presence was checked");
        registrations.sort_by(|left, right| left.descriptor.name.cmp(&right.descriptor.name));
        let actual = registrations
            .iter()
            .map(|registration| registration.descriptor.name.clone())
            .collect::<BTreeSet<_>>();
        let expected = expected_names(*family, policy);
        if actual != expected {
            return Err(CumulativeToolCatalogError::ToolSetMismatch {
                family: *family,
                missing: expected.difference(&actual).cloned().collect(),
                unexpected: actual.difference(&expected).cloned().collect(),
            });
        }
        if actual.len() != registrations.len() {
            let mut local = BTreeSet::new();
            let duplicate = registrations
                .iter()
                .map(|registration| registration.descriptor.name.clone())
                .find(|name| !local.insert(name.clone()))
                .expect("set cardinality proved a duplicate");
            return Err(CumulativeToolCatalogError::DuplicateTool(duplicate));
        }
        for registration in &registrations {
            validate_current_identity(registration, policy, assembled_at_ms)?;
            if !all_names.insert(registration.descriptor.name.clone()) {
                return Err(CumulativeToolCatalogError::DuplicateTool(
                    registration.descriptor.name.clone(),
                ));
            }
        }
        family_tools.insert(*family, actual.into_iter().collect());
        if *family == CumulativeToolFamily::McpDocuments {
            mcp_registrations = registrations;
        } else {
            fixed_registrations.extend(registrations);
        }
    }

    fixed_registrations.sort_by(|left, right| left.descriptor.name.cmp(&right.descriptor.name));
    let mut catalog = ToolCatalog::new(schema_limits);
    for registration in fixed_registrations {
        catalog.register(registration)?;
    }
    catalog.replace_provider_tools(&policy.mcp_document_provider, mcp_registrations)?;

    let tools = all_names.into_iter().collect::<Vec<_>>();
    let policy_sha256 = digest_json(policy)?;
    let catalog_sha256 = digest_json(&catalog.registrations())?;
    let capability_index = build_capability_index(&catalog, &family_tools)?;
    let payload = CumulativeToolCatalogReceiptPayload {
        version: CUMULATIVE_CATALOG_RECEIPT_VERSION,
        assembled_at_ms,
        policy_sha256,
        runtime_profile_evidence_sha256: None,
        catalog_revision: catalog.revision(),
        catalog_sha256,
        tool_count: tools.len(),
        family_tools: &family_tools,
        capability_index: &capability_index,
        tools: &tools,
    };
    let integrity_sha256 = digest_json(&payload)?;
    Ok(CumulativeToolCatalog {
        catalog,
        receipt: CumulativeToolCatalogReceipt {
            version: payload.version,
            assembled_at_ms: payload.assembled_at_ms,
            policy_sha256: payload.policy_sha256,
            runtime_profile_evidence_sha256: payload.runtime_profile_evidence_sha256,
            catalog_revision: payload.catalog_revision,
            catalog_sha256: payload.catalog_sha256,
            tool_count: payload.tool_count,
            family_tools,
            capability_index,
            tools,
            integrity_sha256,
        },
    })
}

fn build_capability_index(
    catalog: &ToolCatalog,
    family_tools: &BTreeMap<CumulativeToolFamily, Vec<ToolName>>,
) -> Result<BTreeMap<ToolName, CumulativeToolCapabilityEntry>, CumulativeToolCatalogError> {
    let registrations = catalog
        .registrations()
        .into_iter()
        .map(|registration| (registration.descriptor.name.clone(), registration))
        .collect::<BTreeMap<_, _>>();
    let mut index = BTreeMap::new();
    for (family, names) in family_tools {
        for name in names {
            let registration = registrations
                .get(name)
                .ok_or_else(|| CumulativeToolCatalogError::UnknownActionTool(name.clone()))?;
            let public = catalog.catalog_tool(catalog.revision(), name)?;
            let area = capability_area(*family, &registration.descriptor.effects);
            let area_tag = capability_area_tag(area).to_owned();
            let mut purpose_tags = vec![area_tag.clone()];
            if let Some(keyword) = registration
                .descriptor
                .keywords
                .iter()
                .find(|keyword| keyword.as_str() != area_tag)
            {
                purpose_tags.push(keyword.clone());
            }
            let qualification_evidence_sha256 = registration
                .descriptor
                .qualification_evidence_sha256
                .ok_or_else(|| {
                    CumulativeToolCatalogError::MissingQualificationEvidence(name.clone())
                })?;
            index.insert(
                name.clone(),
                CumulativeToolCapabilityEntry {
                    family: *family,
                    area,
                    purpose_tags,
                    input_schema_sha256: public.input_schema_sha256,
                    qualification_evidence_sha256,
                },
            );
        }
    }
    Ok(index)
}

fn capability_area(
    family: CumulativeToolFamily,
    effects: &[EffectClass],
) -> CumulativeCapabilityArea {
    match family {
        CumulativeToolFamily::ArtifactLifecycle => CumulativeCapabilityArea::Artifacts,
        CumulativeToolFamily::BrowserSessions => CumulativeCapabilityArea::Browser,
        CumulativeToolFamily::CredentialVault => CumulativeCapabilityArea::Secrets,
        CumulativeToolFamily::Filesystem
            if effects
                .iter()
                .all(|effect| *effect == EffectClass::ReadOnly) =>
        {
            CumulativeCapabilityArea::Inspect
        }
        CumulativeToolFamily::Drafts | CumulativeToolFamily::Filesystem => {
            CumulativeCapabilityArea::Code
        }
        CumulativeToolFamily::McpDocuments => CumulativeCapabilityArea::Docs,
        CumulativeToolFamily::ProcessDurableJobs
        | CumulativeToolFamily::ProcessImmediate
        | CumulativeToolFamily::TerminalSessions => CumulativeCapabilityArea::Run,
        CumulativeToolFamily::ProjectIntelligence => CumulativeCapabilityArea::Inspect,
        CumulativeToolFamily::PublicResearch => CumulativeCapabilityArea::Research,
        CumulativeToolFamily::WorkspaceGit => CumulativeCapabilityArea::Git,
    }
}

const fn capability_area_tag(area: CumulativeCapabilityArea) -> &'static str {
    match area {
        CumulativeCapabilityArea::Inspect => "inspect",
        CumulativeCapabilityArea::Code => "code",
        CumulativeCapabilityArea::Run => "run",
        CumulativeCapabilityArea::Research => "research",
        CumulativeCapabilityArea::Browser => "browser",
        CumulativeCapabilityArea::Git => "git",
        CumulativeCapabilityArea::Docs => "docs",
        CumulativeCapabilityArea::Secrets => "secrets",
        CumulativeCapabilityArea::Artifacts => "artifacts",
    }
}

/// Deterministic entry actions for capability areas whose first action cannot
/// be inferred reliably from free-form wording alone. Both plan routing and
/// one-turn work selection use this ordering so a request such as
/// "import-check the module" does not lose the only ordinary run action just
/// because its wording omits "process", "command", or "test".
#[must_use]
pub const fn preferred_entry_action_names(
    area: CumulativeCapabilityArea,
) -> &'static [&'static str] {
    match area {
        // Large-repository inspection should begin with one novelty-aware
        // multi-file batch instead of repeatedly requesting the standing map.
        CumulativeCapabilityArea::Inspect => &["project.explore", "project.navigate"],
        CumulativeCapabilityArea::Code => &["file.write"],
        CumulativeCapabilityArea::Run => &["process.run", "process.job"],
        // Research exposes one adaptive bounded contract. Requiring its
        // arbitrary subject words to overlap tool metadata can otherwise
        // disconnect it after the model has explicitly selected this area.
        CumulativeCapabilityArea::Research => &["research.select"],
        // The model-facing `git` area means source-control work inside the
        // isolated project. Public remote source enters through the bounded
        // download quarantine; local Git commands run through the ordinary
        // process sandbox. The workspace.candidate.* family is a separate
        // controller/verifier lifecycle whose identities must never be
        // reconstructed by the working model.
        CumulativeCapabilityArea::Git => &["artifact.download", "process.run", "artifact.import"],
        _ => &[],
    }
}

/// Exact candidate publication actions remain in the cumulative catalog for
/// controller execution and historical replay, but current model turns must
/// never be asked to supply their receipt-bound repository identities.
#[must_use]
pub fn controller_owned_model_hidden_action(name: &str) -> bool {
    matches!(
        name,
        WORKSPACE_CANDIDATE_CREATE_TOOL
            | WORKSPACE_CANDIDATE_SEAL_TOOL
            | WORKSPACE_CANDIDATE_ATTEST_TOOL
            | WORKSPACE_CANDIDATE_PROMOTE_TOOL
    )
}

fn validate_current_identity(
    registration: &ToolRegistration,
    policy: &CumulativeToolCatalogPolicy,
    assembled_at_ms: i64,
) -> Result<(), CumulativeToolCatalogError> {
    let descriptor = &registration.descriptor;
    if descriptor.qualification != QualificationState::Qualified {
        return Err(CumulativeToolCatalogError::ToolNotQualified(
            descriptor.name.clone(),
        ));
    }
    if descriptor.qualification_evidence_sha256.is_none() {
        return Err(CumulativeToolCatalogError::MissingQualificationEvidence(
            descriptor.name.clone(),
        ));
    }
    if descriptor.health.state != ToolHealthState::Available {
        return Err(CumulativeToolCatalogError::ToolUnavailable(
            descriptor.name.clone(),
        ));
    }
    if descriptor.health.checked_at_ms < 0 {
        return Err(CumulativeToolCatalogError::InvalidHealthTime(
            descriptor.name.clone(),
        ));
    }
    if descriptor.health.checked_at_ms > assembled_at_ms {
        return Err(CumulativeToolCatalogError::HealthFromFuture(
            descriptor.name.clone(),
        ));
    }
    if assembled_at_ms - descriptor.health.checked_at_ms > policy.maximum_health_age_ms {
        return Err(CumulativeToolCatalogError::StaleHealth(
            descriptor.name.clone(),
        ));
    }
    if descriptor.health.detail.trim().is_empty() {
        return Err(CumulativeToolCatalogError::EmptyHealthDetail(
            descriptor.name.clone(),
        ));
    }
    Ok(())
}

#[must_use]
pub fn expected_names(
    family: CumulativeToolFamily,
    policy: &CumulativeToolCatalogPolicy,
) -> BTreeSet<ToolName> {
    let names = match family {
        CumulativeToolFamily::ArtifactLifecycle => &["artifact.download", "artifact.import"][..],
        CumulativeToolFamily::BrowserSessions => &[
            "browser.action",
            "browser.capture",
            "browser.click",
            "browser.navigate",
            "browser.session.close",
            "browser.session.start",
        ],
        CumulativeToolFamily::CredentialVault => &[
            "credential.generate",
            "credential.handle.issue",
            "credential.handle.revoke",
            "credential.list",
            "credential.revoke",
        ],
        CumulativeToolFamily::Drafts => &[
            "draft.abandon",
            "draft.append",
            "draft.begin",
            "draft.commit",
            "draft.inspect",
            "draft.rebase",
            "file.write",
        ],
        CumulativeToolFamily::Filesystem => &[
            "file.edit",
            "file.list",
            "file.patch",
            "file.read",
            "file.replace",
        ],
        CumulativeToolFamily::McpDocuments => {
            return policy.mcp_document_tools.iter().cloned().collect();
        }
        CumulativeToolFamily::ProcessDurableJobs => &[
            "process.job",
            "process.job.cancel",
            "process.job.start",
            "process.job.status",
        ],
        CumulativeToolFamily::ProcessImmediate => &["process.run"],
        CumulativeToolFamily::ProjectIntelligence => &[
            "project.context",
            "project.explore",
            "project.instructions",
            "project.map",
            "project.navigate",
            "project.search",
        ],
        CumulativeToolFamily::PublicResearch => &["research.select"],
        CumulativeToolFamily::TerminalSessions => &[
            "terminal.session",
            "terminal.session.cancel",
            "terminal.session.observe",
            "terminal.session.resize",
            "terminal.session.start",
            "terminal.session.write",
        ],
        CumulativeToolFamily::WorkspaceGit => &[
            "workspace.candidate.attest",
            "workspace.candidate.create",
            "workspace.candidate.promote",
            "workspace.candidate.seal",
        ],
    };
    tool_names(names).into_iter().collect()
}

pub fn validate_policy(
    policy: &CumulativeToolCatalogPolicy,
) -> Result<(), CumulativeToolCatalogError> {
    if policy != &CumulativeToolCatalogPolicy::retained_stage5() {
        return Err(CumulativeToolCatalogError::PolicyMismatch);
    }
    Ok(())
}

fn tool_names(names: &[&str]) -> Vec<ToolName> {
    names
        .iter()
        .map(|name| ToolName::parse(*name).expect("built-in cumulative tool name is valid"))
        .collect()
}

fn digest_json(value: &impl Serialize) -> Result<Sha256Digest, serde_json::Error> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}

const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use tests::full_catalog_stress_fixture;
