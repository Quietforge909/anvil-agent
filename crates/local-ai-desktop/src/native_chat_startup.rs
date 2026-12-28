//! Explicit owner startup selects the existing full native chat runtime.
//! Loading retains configuration evidence, never creates a chat/Core/goal or
//! launches inference. Per-chat enrollment remains the owner's dispatcher job.
#[cfg(test)]
use crate::native_launch_authority::NativeLaunchInspection;
use crate::{
    catalog_ranking_binding::CatalogRankingBinding,
    communication::{CommunicationBinding, CommunicationResources},
    native_chat_coordinator::{
        NativeChatCoordinator, NativeChatWorkerFactory, NativeChatWorkerStartRequest,
    },
    native_chat_worker::{
        NativeChatWorkerConfig, NativeWorkerMemory, NativeWorkerResources, NativeWorkerSkills,
    },
    native_inference_recipe::NativeInferenceRecipe,
    native_launch_authority::{NativeLaunchAuthority, NativeLaunchSelection},
    native_runtime_profile::{
        NativeRuntimeManifest, NativeSelectedProfile, NativeSupportingEvidence,
    },
    native_session_policy::NativeSessionPolicy,
    native_thinking_policy::NativeThinkingPolicy,
    native_worker_vault::{NativeVaultSelection, NativeWorkerVault},
    owner_intent::DesktopOwnerIntent,
    owner_ui_registry::{ModelProfileReference, OwnerAccessMode, OwnerThinkingEffort},
    service::NativeChatIngressBinding,
};
use local_ai_core::{
    PlatformConfig, ProfileId, ProjectId, Sha256Digest, tool_interface::ThinkingShares,
};
use local_ai_host::{
    filesystem::{Root, file_state},
    private_fs,
};
use local_ai_store::EvidenceStore;
use local_ai_tools::{
    AgentWorkflowManager,
    source_discovery::{DenseSourceClient, SourceDiscoveryBinding},
    vector_connector::{VectorClient, VectorEndpoint},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

#[path = "native_runtime_recipe_binding.rs"]
pub(crate) mod runtime_recipe_bindings;
#[path = "native_model_selection.rs"]
mod model_selection;
pub use model_selection::{NativeModelVariant,NativeModelChoice,NativeModelDefaults,NativeChatModelSelection};
#[path = "native_model_takeover.rs"]
mod model_takeover;
pub use model_takeover::{NativeImportedSelectionOrigin,NativeModelTakeoverPreparation};
pub(crate) use model_takeover::{NativeModelTakeoverReceipt,NativeModelTakeoverPhase,NativeModelTakeoverJournal,NativeColdTakeoverScope,native_cold_takeover_authorized,pending_native_model_takeover};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeChatStartupManifest {
    /// Installed complete tool template; no model launch is authorized until owner Setup.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub setup_only: bool,
    pub version: u16,
    pub execution_host_id: String,
    pub platform_config: PlatformConfig,
    pub scope: NativeStartupScope,
    pub defaults: NativeChatStartupDefaults,
    pub agents: Vec<NativeChatStartupAgent>,
    /// Trusted service lifecycle adapters; never supplied by a browser request.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub agent_services: BTreeMap<String, NativeSupportingEvidence>,
    /// Additional trusted complete native startup variants. Browser requests never provide paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profile_catalog_sources: Vec<NativeSupportingEvidence>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeStartupScope {
    Production,
    ComponentOnly,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeChatStartupDefaults {
    pub initial_agent_id: String,
    pub initial_model: ModelProfileReference,
    pub general_working_directory: PathBuf,
    pub owner_iana_zone: String,
    pub access: OwnerAccessMode,
    pub thinking: OwnerThinkingEffort,
    pub connection_id: String,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeChatStartupAgent {
    pub agent_id: String,
    /// An explicit per-agent connector; absent only for retained component specs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_authority: Option<NativeLaunchSelection>,
    pub logical_profile_id: ProfileId,
    pub model: ModelProfileReference,
    pub selected_profile: NativeSelectedProfile,
    pub behavior_profile: NativeSelectedProfile,
    pub runtime_manifest: NativeSupportingEvidence,
    pub inference_recipe: NativeSupportingEvidence,
    pub approved_capabilities: Vec<String>,
    pub remaining_attempts: u64,
    pub idle_poll_interval_ms: u64,
    pub resources: NativeStartupResources,
    pub vault: NativeVaultSelection,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeProjectScope {
    /// None is the existing General library scope, not a synthetic owner project.
    pub source_project_id: Option<ProjectId>,
    pub scope: String,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum NativeStartupMemory {
    Disabled,
    Selected {
        root: PathBuf,
        scopes: Vec<NativeProjectScope>,
        short_references: bool,
        ranking: NativeStartupRanking,
    },
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum NativeStartupSkills {
    Disabled,
    Selected {
        library: PathBuf,
        published: PathBuf,
        alias_root: PathBuf,
        staged: bool,
        extend_instructions: bool,
    },
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeStartupRanking {
    Disabled,
    Vector,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeStartupSources {
    Disabled,
    Vector,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum NativeStartupCommunication {
    Disabled,
    /// The owner ingress must enroll this chat first. Startup/factory selection
    /// never registers peers, chooses a default broker or falls back to env.
    OwnerRouted {
        scopes: Vec<NativeProjectScope>,
    },
    Registered {
        database: PathBuf,
        scopes: Vec<NativeProjectScope>,
    },
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeStartupVector {
    pub endpoint: VectorEndpoint,
    /// Private owner-file reference only. Token contents never enter this JSON,
    /// model context, HTTP output or registry records.
    pub credential_file: Option<PathBuf>,
    /// Explicit candidate selection only. Absent keeps the retained legacy
    /// endpoint and serialized resource identity unchanged.
    #[cfg(windows)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_index: Option<NativeSupportingEvidence>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum NativeStartupDesktop {
    PendingProvider,
    Selected {
        executable: PathBuf,
        sha256: Sha256Digest,
        operation_timeout_ms: u64,
    },
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeStartupResources {
    pub memory: NativeStartupMemory,
    pub skills: NativeStartupSkills,
    pub vector: Option<NativeStartupVector>,
    pub catalog_ranking: NativeStartupRanking,
    pub source_discovery: NativeStartupSources,
    pub communication: NativeStartupCommunication,
    pub session_policy: NativeSessionPolicy,
    pub thinking_preference: Option<OwnerThinkingEffort>,
    pub thinking_shares: ThinkingShares,
    pub desktop: NativeStartupDesktop,
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn convert(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}
fn private_directory(path: &Path) -> io::Result<PathBuf> {
    let root = Root::open(path)?;
    if !path.is_absolute() || !private_fs::is_owner_private(root.path())? {
        return Err(invalid("Select an existing owner-private state directory"));
    }
    Ok(root.path().to_path_buf())
}
fn pinned_read(pin: &NativeSupportingEvidence, private: bool, maximum: u64) -> io::Result<Vec<u8>> {
    if !pin.path.is_absolute() {
        return Err(invalid("Use an absolute retained artifact path"));
    }
    let root = Root::open(
        pin.path
            .parent()
            .ok_or_else(|| invalid("Missing artifact parent"))?,
    )?;
    let name = pin
        .path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| invalid("Invalid artifact filename"))?;
    let (file, before) = root.open_read(name).map_err(convert)?;
    if before.links != 1
        || before.size < 0
        || before.size as u64 > maximum
        || (private && !private_fs::is_owner_private(&pin.path)?)
    {
        return Err(invalid("Retained owner artifact is not bounded/private"));
    }
    let mut bytes = Vec::new();
    (&file).take(maximum + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > maximum
        || file_state(&file)? != before
        || Sha256Digest::hash(&bytes) != pin.sha256
    {
        return Err(invalid("Retained startup artifact pin changed"));
    }
    Ok(bytes)
}
fn credential(path: &Path) -> io::Result<String> {
    let root = Root::open(
        path.parent()
            .ok_or_else(|| invalid("Missing private credential parent"))?,
    )?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| invalid("Invalid credential reference"))?;
    let (file, before) = root.open_read(name).map_err(convert)?;
    if !path.is_absolute()
        || before.links != 1
        || before.size <= 0
        || before.size > 4096
        || !private_fs::is_owner_private(path)?
    {
        return Err(invalid(
            "Select a bounded owner-private connector credential",
        ));
    }
    let mut bytes = Vec::new();
    (&file).take(4097).read_to_end(&mut bytes)?;
    if file_state(&file)? != before || bytes.len() > 4096 {
        return Err(invalid("Private connector credential changed"));
    }
    String::from_utf8(bytes).map_err(|_| invalid("Invalid private connector credential encoding"))
}
impl NativeStartupVector {
    fn build(&self) -> io::Result<Arc<VectorClient>> {
        let client = match (&self.endpoint, &self.credential_file) {
            (VectorEndpoint::PrivateUnix { path }, None) => {
                VectorClient::private_unix(path.clone()).map_err(convert)?
            }
            (VectorEndpoint::LoopbackHttp { address }, Some(path)) => {
                VectorClient::loopback_http(*address, credential(path)?).map_err(convert)?
            }
            _ => {
                return Err(invalid(
                    "Match vector transport to its explicit private credential reference",
                ));
            }
        };
        Ok(Arc::new(client))
    }
}
fn scopes_valid(scopes: &[NativeProjectScope]) -> bool {
    !scopes.is_empty()
        && scopes.len() <= 4096
        && scopes.iter().all(|s| {
            s.source_project_id.is_none_or(|id| id.is_v7())
                && !s.scope.is_empty()
                && s.scope.len() <= 512
                && !s.scope.chars().any(char::is_control)
        })
        && scopes
            .iter()
            .map(|s| s.source_project_id)
            .collect::<BTreeSet<_>>()
            .len()
            == scopes.len()
}
fn scope_for(scopes: &[NativeProjectScope], project: Option<ProjectId>) -> io::Result<String> {
    scopes
        .iter()
        .find(|s| s.source_project_id == project)
        .map(|s| s.scope.clone())
        .ok_or_else(|| invalid("This project has no explicitly selected existing resource scope"))
}
/// New owner projects obtain a stable isolated scope without changing legacy mappings.
/// Only retained owner metadata can introduce a scope; model arguments cannot.
pub(crate) fn owner_scope_for(
    scopes: &[NativeProjectScope],
    chat: &crate::owner_ui_registry::ChatRecord,
    owner_registry: Option<&Path>,
) -> io::Result<String> {
    use crate::owner_ui_registry::{ChatRecord, ChatTarget, ProjectRecord, RecordState};
    if let Ok(existing) = scope_for(scopes, chat.target.source_project_id()) {
        return Ok(existing);
    }
    let ChatTarget::Project { project_id, project_revision, source_project_id, root } = &chat.target else {
        return Err(invalid("General requires its explicitly selected resource scope"));
    };
    let identity = uuid::Uuid::parse_str(&source_project_id.to_string()).map_err(convert)?;
    if identity.get_version_num() != 7 {
        return Err(invalid("New owner project scope requires its allocated project identity"));
    }
    let path = owner_registry.ok_or_else(|| invalid("Native owner project metadata is not bound"))?.join("owner-ui.sqlite3");
    if !private_fs::is_owner_private(&path)? {
        return Err(invalid("Owner project metadata is unavailable"));
    }
    let db = rusqlite::Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(convert)?;
    let raw: String = db.query_row("SELECT record FROM projects WHERE host=? AND id=?", rusqlite::params![chat.host_id, project_id], |r| r.get(0)).map_err(convert)?;
    let project: ProjectRecord = serde_json::from_str(&raw).map_err(convert)?;
    let raw: String = db.query_row("SELECT record FROM chats WHERE id=?", [&chat.id], |r| r.get(0)).map_err(convert)?;
    let retained: ChatRecord = serde_json::from_str(&raw).map_err(convert)?;
    if project.state != RecordState::Active || project.host_id != chat.host_id
        || project.id != *project_id || project.revision < *project_revision
        || project.source_project_id != *source_project_id || project.root != *root
        || retained.state != RecordState::Active || retained.host_id != chat.host_id
        || retained.conversation_id != chat.conversation_id || retained.target != chat.target
    {
        return Err(invalid("New project scope differs from retained owner project authority"));
    }
    crate::service::NativeOwnerLibraryBinding::native_project_scope(*source_project_id)
}
fn ranking(
    mode: NativeStartupRanking,
    client: Option<&Arc<VectorClient>>,
) -> io::Result<CatalogRankingBinding> {
    match mode {
        NativeStartupRanking::Disabled => Ok(CatalogRankingBinding::Disabled),
        NativeStartupRanking::Vector => Ok(CatalogRankingBinding::Client(
            client
                .ok_or_else(|| invalid("Select the existing vector connector"))?
                .clone(),
        )),
    }
}
impl NativeStartupResources {
    fn validate(&self, scope: NativeStartupScope) -> io::Result<()> {
        NativeThinkingPolicy::new(self.thinking_preference, self.thinking_shares)
            .map_err(convert)?;
        if scope == NativeStartupScope::Production
            && matches!(self.desktop, NativeStartupDesktop::PendingProvider)
        {
            #[cfg(windows)]
            return Err(invalid(
                "Production startup requires the selected native desktop-use worker",
            ));
            #[cfg(not(windows))]
            return Err(invalid(
                "Production native desktop-use provider remains an explicit execution-OS migration gap",
            ));
        }

        if scope == NativeStartupScope::Production
            && (matches!(self.memory, NativeStartupMemory::Disabled)
                || matches!(self.skills, NativeStartupSkills::Disabled)
                || matches!(self.communication, NativeStartupCommunication::Disabled)
                || matches!(self.catalog_ranking, NativeStartupRanking::Disabled)
                || matches!(self.source_discovery, NativeStartupSources::Disabled)
                || matches!(
                    self.memory,
                    NativeStartupMemory::Selected {
                        ranking: NativeStartupRanking::Disabled,
                        ..
                    }
                ))
        {
            return Err(invalid(
                "Disabled resources are explicit component-only qualification, not full production startup",
            ));
        }
        if let NativeStartupMemory::Selected { root, scopes, .. } = &self.memory {
            private_directory(root)?;
            if !scopes_valid(scopes) {
                return Err(invalid("Select unique existing memory project scopes"));
            }
        }
        if let NativeStartupSkills::Selected {
            library,
            published,
            alias_root,
            ..
        } = &self.skills
        {
            Root::open(library)?;
            private_directory(published)?;
            private_directory(alias_root)?;
        }
        if let NativeStartupCommunication::Registered { database, scopes } = &self.communication {
            if !database.is_absolute() || !database.is_file() || !scopes_valid(scopes) {
                return Err(invalid(
                    "Select the existing registered communication database/scopes",
                ));
            }
            private_directory(
                database
                    .parent()
                    .ok_or_else(|| invalid("Missing mail parent"))?,
            )?;
        }
        if let NativeStartupCommunication::OwnerRouted { scopes } = &self.communication {
            if !scopes_valid(scopes) {
                return Err(invalid(
                    "Select unique explicit owner-routed communication scopes",
                ));
            }
        }
        let needs_vector = matches!(self.catalog_ranking, NativeStartupRanking::Vector)
            || matches!(self.source_discovery, NativeStartupSources::Vector)
            || matches!(
                self.memory,
                NativeStartupMemory::Selected {
                    ranking: NativeStartupRanking::Vector,
                    ..
                }
            );
        if needs_vector && self.vector.is_none() {
            return Err(invalid(
                "Selected vector operations require the explicit existing connector",
            ));
        }
        if let Some(vector) = &self.vector {
            vector.build()?;
        }
        if let NativeStartupDesktop::Selected {
            executable,
            sha256,
            operation_timeout_ms,
        } = &self.desktop
        {
            if *operation_timeout_ms == 0 {
                return Err(invalid("Select the desktop worker operation bound"));
            }
            pinned_read(
                &NativeSupportingEvidence {
                    path: executable.clone(),
                    sha256: *sha256,
                },
                false,
                256 * 1024 * 1024,
            )?;
            #[cfg(not(windows))]
            return Err(invalid(
                "A native desktop worker adapter is not configured for this execution OS",
            ));
        }
        Ok(())
    }
    fn build(
        &self,
        request: &NativeChatWorkerStartRequest,
        platform_root: &Path,
    ) -> io::Result<NativeWorkerResources> {
        self.build_with_owner_registry(request, platform_root, None)
    }
    fn build_with_owner_registry(
        &self,
        request: &NativeChatWorkerStartRequest,
        platform_root: &Path,
        owner_registry: Option<&Path>,
    ) -> io::Result<NativeWorkerResources> {
        self.build_with_owner_library(request, platform_root, owner_registry, None)
    }
    fn build_with_owner_library(
        &self,
        request: &NativeChatWorkerStartRequest,
        platform_root: &Path,
        owner_registry: Option<&Path>,
        shared_library: Option<&crate::service::NativeOwnerLibraryBinding>,
    ) -> io::Result<NativeWorkerResources> {
        let vector = self
            .vector
            .as_ref()
            .map(NativeStartupVector::build)
            .transpose()?;
        let project = request.chat.target.source_project_id();
        Ok(NativeWorkerResources {
            memory: match &self.memory {
                NativeStartupMemory::Disabled => NativeWorkerMemory::Disabled,
                NativeStartupMemory::Selected {
                    root,
                    scopes,
                    short_references,
                    ranking: mode,
                } => NativeWorkerMemory::Selected {
                    root: root.clone(),
                    project: if let Some(shared) = shared_library {
                        if private_directory(root)? != shared.root || *short_references != shared.short_references {
                            return Err(invalid("Selected model memory differs from the desktop's shared owner library"));
                        }
                        if scopes.iter().any(|scope| shared.project_scopes.get(&scope.source_project_id.map_or_else(|| "General".into(), |id| id.to_string())) != Some(&scope.scope)) {
                            return Err(invalid("Selected model has a conflicting explicit owner memory scope"));
                        }
                        let shared_scopes = shared.project_scopes.iter().map(|(id,scope)| {
                            Ok(NativeProjectScope { source_project_id: if id=="General" {None} else {Some(serde_json::from_value(serde_json::json!(id)).map_err(convert)?)}, scope:scope.clone() })
                        }).collect::<io::Result<Vec<_>>>()?;
                        owner_scope_for(&shared_scopes, &request.chat, owner_registry)?
                    } else if matches!(self.communication, NativeStartupCommunication::OwnerRouted { .. }) {
                        owner_scope_for(scopes, &request.chat, owner_registry)?
                    } else { scope_for(scopes, project)? },
                    short_references: *short_references,
                    rank: ranking(*mode, vector.as_ref())?,
                },
            },
            skills: match &self.skills {
                NativeStartupSkills::Disabled => NativeWorkerSkills::Disabled,
                NativeStartupSkills::Selected {
                    library,
                    published,
                    alias_root,
                    staged,
                    extend_instructions,
                } => NativeWorkerSkills::Selected {
                    library: library.clone(),
                    published: published.clone(),
                    alias_root: alias_root.clone(),
                    staged: *staged,
                    extend_instructions: *extend_instructions,
                },
            },
            communication: match &self.communication {
                NativeStartupCommunication::Disabled => CommunicationBinding::Disabled,
                NativeStartupCommunication::OwnerRouted { scopes } => {
                    let selected_scope = owner_scope_for(scopes, &request.chat, owner_registry)?;
                    let route=crate::native_communication_enrollment::retained_native_communication_route(platform_root,&request.chat)?
                        .ok_or_else(||invalid("Owner communication enrollment is required before this chat worker can start; no default route was selected"))?;
                    if route.scope.project_scope != selected_scope {
                        return Err(invalid(
                            "Retained chat mail route differs from its explicitly selected project scope",
                        ));
                    }
                    CommunicationBinding::Selected(Arc::new(
                        CommunicationResources::open(
                            &route.scope.database,
                            &request.chat.agent_id,
                            &request.chat.conversation_id.to_string(),
                            &selected_scope,
                        )
                        .map_err(convert)?,
                    ))
                }
                NativeStartupCommunication::Registered { database, scopes } => {
                    CommunicationBinding::Selected(Arc::new(
                        CommunicationResources::open(
                            database,
                            &request.chat.agent_id,
                            &request.chat.conversation_id.to_string(),
                            &scope_for(scopes, project)?,
                        )
                        .map_err(convert)?,
                    ))
                }
            },
            catalog_ranking: ranking(self.catalog_ranking, vector.as_ref())?,
            source_discovery: match self.source_discovery {
                NativeStartupSources::Disabled => SourceDiscoveryBinding::Disabled,
                NativeStartupSources::Vector => {
                    SourceDiscoveryBinding::Client(DenseSourceClient::new(
                        (**vector
                            .as_ref()
                            .ok_or_else(|| invalid("Missing vector client"))?)
                        .clone(),
                    ))
                }
            },
            session_policy: self.session_policy,
            thinking_policy: NativeThinkingPolicy::new(
                self.thinking_preference,
                self.thinking_shares,
            )
            .map_err(convert)?,
        })
    }
}
struct StartupFactory {
    manifest: NativeChatStartupManifest,
    root: PathBuf,
    evidence_root: PathBuf,
    owner_registry: Mutex<Option<PathBuf>>,
    #[cfg(windows)]
    _native_vectors: Vec<Arc<crate::native_vector_startup::NativeVectorOwner>>,
}
impl StartupFactory {
    fn activate_qualification_mail(&self,agent:&NativeChatStartupAgent,request:&NativeChatWorkerStartRequest)->io::Result<()> {
        if matches!(agent.launch_authority,Some(NativeLaunchSelection::Qualification{..})) {
            let Some(NativeLaunchAuthority::Qualification(authority))=self.authority_for(agent)? else{return Err(invalid("Exact qualification mail authority absent"));};
            let execution=self.resolve_selection(&request.chat)?.execution_chat(&request.chat)?;
            let receipt=authority.inspect_for_chat(&execution,false).map_err(convert)?;
            crate::native_communication_enrollment::activate_qualification_solo_peer(&self.root,&request.chat,&receipt)?;
        }
        Ok(())
    }
    fn selected_agent(&self,request:&NativeChatWorkerStartRequest)->io::Result<NativeChatStartupAgent> {
        self.selected_agent_and_library(request).map(|(agent,_)|agent)
    }
    fn selected_agent_and_library(&self,request:&NativeChatWorkerStartRequest)->io::Result<(NativeChatStartupAgent,Option<crate::service::NativeOwnerLibraryBinding>)> {
        let selection=self.resolve_selection(&request.chat)?;
        let mut library=owner_library_binding(&self.manifest)?;
        if let Some(NativeLaunchSelection::Qualification{permit})=&selection.variant.agent()?.launch_authority {
            let source=self.manifest.agents.iter().find(|a|a.agent_id==request.chat.agent_id).ok_or_else(||invalid("Qualification logical source is absent"))?;
            let trial=selection.variant.agent()?;
            let authority=crate::native_launch_authority::qualification::NativeQualificationAuthority::select(permit.clone(),&request.chat.host_id,&trial.agent_id,trial.connection_id.as_ref().unwrap_or(&selection.variant.startup.defaults.connection_id),&trial.model)?;
            authority.binds_chat(&selection.execution_chat(&request.chat)?)?;
            let resources=authority.snapshot_resources(&self.root,&source.resources)?;
            let mut expected=source.clone();expected.resources=resources.clone();
            if serde_json::to_value(&expected).map_err(convert)?!=serde_json::to_value(&selection.logical_agent).map_err(convert)? {
                return Err(invalid("Retained qualification logical resources/capabilities differ from their exact source snapshot"));
            }
            // Only the exact retained qualification authority may redirect the
            // shared library to its copied mutable store. Keep the accepted
            // union of project identities and reference policy; ordinary model
            // selections still require the original shared root below.
            library=qualification_owner_library(library,&source.resources.memory,&resources.memory)?;
        }
        Ok((self.compose_variant(&selection.logical_agent,&selection.variant)?,library))
    }
    fn authority_for(
        &self,
        agent: &NativeChatStartupAgent,
    ) -> io::Result<Option<NativeLaunchAuthority>> {
        if self.manifest.setup_only && agent.launch_authority.is_none() {
            return Err(invalid("Choose a model host and run Setup before starting this portable template"));
        }
        let Some(selection) = &agent.launch_authority else {
            return if self.manifest.scope == NativeStartupScope::ComponentOnly {
                Ok(None)
            } else {
                Err(invalid(
                    "Production startup requires explicit launch authority",
                ))
            };
        };
        let connection = agent
            .connection_id
            .as_ref()
            .unwrap_or(&self.manifest.defaults.connection_id);
        let authority = NativeLaunchAuthority::select(
            selection.clone(),
            self.manifest.execution_host_id.clone(),
            agent.agent_id.clone(),
            connection.clone(),
            agent.model.clone(),
        )
        .map_err(convert)?;
        let inspected = authority.inspect().map_err(convert)?;
        if inspected.id() != agent.agent_id {
            return Err(invalid(
                "Registered launch authority belongs to another configured agent",
            ));
        }
        Ok(Some(authority))
    }
    fn verify_agent(
        &self,
        agent: &NativeChatStartupAgent,
        access: OwnerAccessMode,
    ) -> io::Result<Option<NativeLaunchAuthority>> {
        self.verify_agent_runtime(agent, access, false).map(|(authority,_)|authority)
    }
    fn verify_agent_runtime(
        &self, agent: &NativeChatStartupAgent, access: OwnerAccessMode, materialize: bool,
    ) -> io::Result<(Option<NativeLaunchAuthority>,NativeSupportingEvidence)> {
        let access = crate::native_runtime_profile::effective_owner_access(access);
        if crate::native_owner_retirement::agent_retired(&self.root,&self.manifest.execution_host_id,agent,&self.manifest.defaults.connection_id)? {return Err(invalid("This execution slot was removed by its owner; select a newly qualified slot or take over explicitly"));}
        let launch_authority = self.authority_for(agent)?;
        pinned_read(&agent.runtime_manifest, false, 16 * 1024 * 1024)?;
        pinned_read(&agent.inference_recipe, false, 16 * 1024 * 1024)?;
        let evidence = EvidenceStore::open(&self.evidence_root).map_err(convert)?;
        #[cfg(windows)]
        let effective = if matches!(agent.launch_authority,Some(NativeLaunchSelection::Qualification{..})) {
            crate::native_desktop_tools::frozen(&self.manifest.execution_host_id,&agent.runtime_manifest,&evidence)?
        } else {
            crate::native_desktop_tools::resolve(&self.root,&self.manifest.execution_host_id,&agent.runtime_manifest,&evidence)?
        };
        #[cfg(windows)]
        let runtime = &effective.runtime;
        #[cfg(not(windows))]
        let runtime = NativeRuntimeManifest::load(&agent.runtime_manifest.path, &evidence).map_err(convert)?;
        let recipe =
            NativeInferenceRecipe::load(&agent.inference_recipe, &evidence).map_err(convert)?;
        recipe.verify_runtime_manifest(&runtime).map_err(convert)?;
        let m = runtime.manifest();
        if !m.supports_access(access)
            || m.execution_host_id != self.manifest.execution_host_id
            || !m.selected_profile.same_identity(&agent.selected_profile)
            || !m.behavior_profile.same_identity(&agent.behavior_profile)
            || agent.model.profile_id != agent.selected_profile.id
            || agent.model.manifest_sha256 != Some(agent.selected_profile.manifest_sha256)
            || agent.model.context_tokens != recipe.recipe().profile.context_size
        {
            return Err(invalid(
                "Agent's retained model/runtime/behavior/context selection changed",
            ));
        }
        agent.resources.validate(self.manifest.scope)?;
        NativeWorkerVault::select(agent.vault.clone()).map_err(convert)?;
        #[cfg(windows)]
        let runtime_pin = if materialize {effective.materialize(&self.root,&evidence)?} else {agent.runtime_manifest.clone()};
        #[cfg(not(windows))]
        let runtime_pin = {let _=materialize;agent.runtime_manifest.clone()};
        Ok((launch_authority,runtime_pin))
    }
}

/// Derive presentation/execution binding only AFTER the authority verified the
/// exact job-owned resource snapshot and selected logical resources above.
/// This does not authorize an arbitrary copied root or change ordinary binding.
fn qualification_owner_library(
    shared:Option<crate::service::NativeOwnerLibraryBinding>,
    source:&NativeStartupMemory,
    snapshot:&NativeStartupMemory,
)->io::Result<Option<crate::service::NativeOwnerLibraryBinding>> {
    match (source,snapshot) {
        (NativeStartupMemory::Disabled,NativeStartupMemory::Disabled)=>Ok(shared),
        (NativeStartupMemory::Selected{root:original,short_references:source_refs,scopes:source_scopes,..},
         NativeStartupMemory::Selected{root,short_references,scopes,..})=>{
            let mut shared=shared.ok_or_else(||invalid("Qualification source owner library is not attached"))?;
            if private_directory(original)?!=shared.root||*source_refs!=shared.short_references||short_references!=source_refs {
                return Err(invalid("Qualification changed the shared memory root or reference policy"));
            }
            for scope in source_scopes {
                let key=scope.source_project_id.map_or_else(||"General".into(),|id|id.to_string());
                if shared.project_scopes.get(&key)!=Some(&scope.scope) {return Err(invalid("Qualification source conflicts with an accepted shared memory project mapping"));}
            }
            for scope in scopes {
                let key=scope.source_project_id.map_or_else(||"General".into(),|id|id.to_string());
                if shared.project_scopes.get(&key).is_some_and(|old|old!=&scope.scope) {return Err(invalid("Qualification conflicts with an accepted shared memory project mapping"));}
                shared.project_scopes.insert(key,scope.scope.clone());
            }
            shared.root=private_directory(root)?;
            Ok(Some(shared))
        },
        _=>Err(invalid("Qualification removed or substituted the selected owner memory library")),
    }
}
impl NativeChatWorkerFactory for StartupFactory {
    fn bind_owner_registry(&self, path: &Path) -> io::Result<()> {
        let root = private_directory(path)?;
        let dbpath = root.join("owner-ui.sqlite3");
        if !private_fs::is_owner_private(&dbpath)? {
            return Err(invalid("Native owner registry is not private"));
        }
        let db = rusqlite::Connection::open_with_flags(&dbpath, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(convert)?;
        let value = |name: &str| -> io::Result<String> {
            db.query_row("SELECT value FROM registry_identity WHERE name=?", [name], |r| r.get(0)).map_err(convert)
        };
        if value("schema")? != "local-ai.owner-ui-registry.v1"
            || value("host_id")? != self.manifest.execution_host_id
            || PathBuf::from(value("platform_root")?).canonicalize()? != self.root
        {
            return Err(invalid("Native owner registry host or platform binding differs"));
        }
        let mut selected = self.owner_registry.lock().map_err(|_| invalid("Owner registry binding is unavailable"))?;
        if selected.as_ref().is_some_and(|old| old != &root) {
            return Err(invalid("Native owner registry cannot be silently rebound"));
        }
        *selected = Some(root);
        Ok(())
    }
    fn admit_qualification_variant(&self,variant:&NativeModelVariant,proof:&NativeSupportingEvidence)->io::Result<Sha256Digest>{self.admit_trial_variant(variant,proof)}
    fn publish_owner_variant(&self,variant:&NativeModelVariant)->io::Result<Sha256Digest>{self.retain_owner_variant(variant)}
    fn owner_service_variants(&self,current_only:bool)->io::Result<Vec<NativeModelVariant>>{self.registered_owner_variants(current_only)}
    fn install_qualification_selection(&self,chat:&crate::owner_ui_registry::ChatRecord,source_agent:&str,variant:&NativeModelVariant)->io::Result<NativeChatModelSelection>{self.install_trial_selection(chat,source_agent,variant)}
    fn model_variant(&self,id:Sha256Digest)->io::Result<NativeModelVariant>{self.variant(id)}
    fn logical_agents(&self)->io::Result<Vec<NativeChatStartupAgent>> {StartupFactory::logical_agents(self)}
    fn model_catalog_metadata(&self)->io::Result<Vec<NativeModelChoice>>{self.catalog_metadata()}
    fn model_defaults_metadata(&self)->io::Result<Option<NativeModelDefaults>>{self.selections().defaults()}
    fn retained_chat_model_selection(&self,chat:&crate::owner_ui_registry::ChatRecord)->io::Result<Option<NativeChatModelSelection>>{self.selections().chat(chat)}
    fn verify_registered_slot(&self,id:&str,hash:Sha256Digest)->io::Result<()> {self.verify_selected_registered_slot(id,hash)}
    fn model_catalog(&self)->io::Result<Vec<NativeModelChoice>> {self.catalog_choices()}
    fn model_defaults(&self)->io::Result<Option<NativeModelDefaults>> {self.selected_defaults()}
    fn save_model_defaults(&self,expected:u64,logical:&str,id:Sha256Digest)->io::Result<NativeModelDefaults>{self.set_defaults(expected,logical,id)}
    fn chat_model_selection(&self,chat:&crate::owner_ui_registry::ChatRecord)->io::Result<NativeChatModelSelection>{self.resolve_selection(chat)}
    fn select_chat_model(&self,chat:&crate::owner_ui_registry::ChatRecord,id:Sha256Digest,request:&str)->io::Result<NativeChatModelSelection>{self.propose_selection(chat,id,request)}
    fn prepare_chat_model_takeover(&self,chat:&crate::owner_ui_registry::ChatRecord,id:Sha256Digest,request:&str)->io::Result<NativeModelTakeoverPreparation>{self.prepare_takeover(chat,id,request)}
    fn rollback_chat_model_selection(&self,chat:&crate::owner_ui_registry::ChatRecord,expected:Sha256Digest,before:Option<&NativeChatModelSelection>)->io::Result<()> {
        if let Some(before)=before {self.selections().save_chat(chat,Some(expected),before)}else{self.selections().remove_chat_if_current(chat,expected)}
    }
    fn remove_chat_model_selection_if_current(&self,chat:&crate::owner_ui_registry::ChatRecord,expected:Sha256Digest)->io::Result<()> {self.selections().remove_chat_if_current(chat,expected)}
    fn commit_chat_model(&self,chat:&crate::owner_ui_registry::ChatRecord,expected:Option<Sha256Digest>,selection:&NativeChatModelSelection)->io::Result<()>{self.commit_selection(chat,expected,selection)}

    fn verify_runtime_recipe_binding(&self,agent_id:&str,original:Sha256Digest,derived:&NativeSupportingEvidence)->io::Result<()> {
        let scope=self.runtime_binding_scope(agent_id,original)?;
        runtime_recipe_bindings::verify_derived(&scope.original,derived)?;
        if self.runtime_binding_store().effective(&scope)?.as_ref().is_some_and(|current|current.path!=derived.path||current.sha256!=derived.sha256) {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists,"A different verified runtime binding is still current; reconcile its exact process before replacement"));
        }
        Ok(())
    }
    fn install_runtime_recipe(&self,agent_id:&str,original:Sha256Digest,derived:&NativeSupportingEvidence)->io::Result<()> {
        let scope=self.runtime_binding_scope(agent_id,original)?;
        self.runtime_binding_store().install(&scope,derived)
    }
    fn effective_runtime_recipe(&self,agent_id:&str,original:Sha256Digest)->io::Result<Option<NativeSupportingEvidence>> {
        let scope=self.runtime_binding_scope(agent_id,original)?;
        self.runtime_binding_store().effective(&scope)
    }
    fn remove_runtime_recipe_if_current(&self,agent_id:&str,original:Sha256Digest,derived:&NativeSupportingEvidence)->io::Result<bool> {
        let scope=self.runtime_binding_scope(agent_id,original)?;
        self.runtime_binding_store().remove_if_current(&scope,derived)
    }
    fn owner_execution_slot(&self,request:&NativeChatWorkerStartRequest)->io::Result<Option<String>> {
        let agent=self.selected_agent(request)?;
        Ok(match self.authority_for(&agent)? {Some(NativeLaunchAuthority::Registered(_))=>Some(agent.agent_id),_=>None})
    }
    fn previous_owner_assignment(&self,request:&NativeChatWorkerStartRequest)->io::Result<Option<crate::native_chat_coordinator::NativeOwnerAssignment>> {
        let agent=self.selected_agent(request)?;
        let Some(NativeLaunchAuthority::Registered(authority))=self.authority_for(&agent)? else{return Ok(None)};
        let row=authority.inspect().map_err(convert)?;
        let Some(previous_id)=row.chat_id.as_deref().filter(|id|*id!=request.chat.id) else{return Ok(None)};
        let registry=self.owner_registry.lock().map_err(|_|invalid("Owner registry unavailable"))?.clone().ok_or_else(||invalid("Owner registry unavailable"))?;
        let root=Root::open(&registry).map_err(convert)?;
        let path=registry.join("owner-ui.sqlite3");
        let (_,state)=root.open_read("owner-ui.sqlite3").map_err(convert)?;
        if state.links!=1 || !private_fs::is_owner_private(&path)? {return Err(invalid("Owner chat custody changed"));}
        let db=rusqlite::Connection::open_with_flags(&path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(convert)?;
        let raw:String=db.query_row("SELECT record FROM chats WHERE id=?",[previous_id],|r|r.get(0)).map_err(convert)?;
        let previous:crate::owner_ui_registry::ChatRecord=serde_json::from_str(&raw).map_err(convert)?;
        if previous.id!=previous_id || previous.host_id!=request.chat.host_id {return Err(invalid("Previous assignment identity differs"));}
        let old=self.resolve_selection(&previous)?;
        let next=self.resolve_selection(&request.chat)?;
        let old_agent=old.variant.agent()?;
        let (
            Some(NativeLaunchSelection::Registered { registry_root: old_registry, agent_id: old_slot, .. }),
            Some(NativeLaunchSelection::Registered { registry_root: next_registry, agent_id: next_slot, .. }),
        ) = (&old_agent.launch_authority, &agent.launch_authority)
        else {
            return Err(invalid("Previous assignment lacks the exact registered slot identity"));
        };
        // Qualification can change the slot's verified model or context while
        // a stopped chat keeps its historical selection and lease. The coordinator
        // proves the old run settled before the registry advances the lease epoch.
        if old_agent.agent_id != agent.agent_id || old_slot != next_slot
            || old_registry.canonicalize()? != next_registry.canonicalize()? {
            return Err(invalid("Previous assignment belongs to a different registered slot"));
        }
        let previous_execution=old.execution_chat(&previous)?;
        let next_execution=next.execution_chat(&request.chat)?;
        Ok(Some(crate::native_chat_coordinator::NativeOwnerAssignment {previous,previous_execution,next_execution,authority,epoch:row.lease_epoch}))
    }
    fn verify_previous_model_settled(&self,assignment:&crate::native_chat_coordinator::NativeOwnerAssignment)->io::Result<()> {
        crate::native_chat_session::verify_assignment_model_settled(&self.root,&assignment.previous,&self.manifest.platform_config)
    }
    fn prepare_owner_start(
        &self,
        request: &NativeChatWorkerStartRequest,
        allow_new_solo: bool,
    ) -> io::Result<()> {
        use crate::native_communication_enrollment::*;
        let agent = self.selected_agent(request)?;
        let NativeStartupCommunication::OwnerRouted { scopes } = &agent.resources.communication
        else {
            return Ok(());
        };
        let owner_registry = self.owner_registry.lock().map_err(|_| invalid("Owner registry binding is unavailable"))?.clone();
        let project_scope = owner_scope_for(scopes, &request.chat, owner_registry.as_deref())?;
        if let Some(route) = retained_native_communication_route(&self.root, &request.chat)? {
            if route.scope.project_scope != project_scope {
                return Err(invalid(
                    "Retained chat mail route differs from its explicitly selected project scope",
                ));
            }
            if native_communication_initial_enrollment_pending(&self.root, &request.chat)? {
                let authority = self.authority_for(&agent)?.ok_or_else(|| {
                    invalid("Recovering initial mail enrollment requires explicit launch authority")
                })?;
                authority
                    .inspect_for_chat(&self.resolve_selection(&request.chat)?.execution_chat(&request.chat)?, false)
                    .map_err(convert)?;
                recover_native_communication_initial_enrollment(&self.root, &request.chat)?;
            }
            CommunicationResources::open(
                &route.scope.database,
                &request.chat.agent_id,
                &request.chat.conversation_id.to_string(),
                &project_scope,
            )
            .map_err(convert)?;
            self.activate_qualification_mail(&agent,request)?;
            return Ok(()); // preserve existing role/state/route bytes exactly
        }
        if !allow_new_solo {
            return Err(invalid(
                "This chat requires prior owner-authorized team mail enrollment; no private broker was created",
            ));
        }
        let authority = self.authority_for(&agent)?.ok_or_else(|| {
            invalid("New solo mail enrollment requires explicit launch authority")
        })?;
        let row = authority
            .inspect_for_chat(&self.resolve_selection(&request.chat)?.execution_chat(&request.chat)?, false)
            .map_err(convert)?;
        let role = match row.role() {
            "manager" => NativeCommunicationRole::Manager,
            "worker" => NativeCommunicationRole::Worker,
            "unassigned" => NativeCommunicationRole::Unassigned,
            _ => return Err(invalid("Unsupported configured owner agent role")),
        };
        enroll_native_communication(
            &self.root,
            &NativeCommunicationEnrollmentRequest {
                execution_host_id: self.manifest.execution_host_id.clone(),
                project_scope,
                route: NativeCommunicationRoute::Solo,
                members: vec![NativeCommunicationMember {
                    chat: request.chat.clone(),
                    label: format!("{} · {}", row.id(), agent.model.profile_id),
                    role,
                    state: NativeCommunicationState::Offline,
                    enabled: row.enabled(),
                }],
            },
        )?;
        self.activate_qualification_mail(&agent,request)?;
        Ok(())
    }
    fn prepare(
        &self,
        request: &NativeChatWorkerStartRequest,
    ) -> io::Result<NativeChatWorkerConfig> {
        let (agent,owner_library) = self.selected_agent_and_library(request)?;
        let owner_access = request
            .chat
            .preferences
            .as_ref()
            .and_then(|p| p.access)
            .unwrap_or(self.manifest.defaults.access);
        let (launch_authority,runtime_manifest) = self.verify_agent_runtime(&agent, owner_access, true)?;
        let inference_recipe=if matches!(agent.launch_authority,Some(NativeLaunchSelection::Qualification{..})) {agent.inference_recipe.clone()}
            else{self.effective_runtime_recipe(&agent.agent_id,agent.inference_recipe.sha256)?.unwrap_or_else(||agent.inference_recipe.clone())};
        let selection=self.resolve_selection(&request.chat)?;
        self.pin_initial_selection(&request.chat,&selection)?;
        let owner_intent = if request
            .first_message
            .as_ref()
            .is_some_and(|f| f.durable_authorized)
        {
            DesktopOwnerIntent::DurableOwner
        } else {
            DesktopOwnerIntent::Ordinary
        };
        let owner_registry=self.owner_registry.lock().map_err(|_| invalid("Owner registry binding is unavailable"))?.clone();
        let resources=agent.resources.build_with_owner_library(request,&self.root,owner_registry.as_deref(),owner_library.as_ref())?;
        Ok(NativeChatWorkerConfig {
            desktop_state_root: self.root.clone(),
            chat: request.chat.clone(),
            execution_chat: Some(selection.execution_chat(&request.chat)?),
            platform_config: self.manifest.platform_config.clone(),
            logical_profile_id: agent.logical_profile_id,
            launch_authority,
            selected_profile: agent.selected_profile.clone(),
            behavior_profile: agent.behavior_profile.clone(),
            owner_access,
            owner_intent,
            first_message: request.first_message.clone(),
            initial_client_request_id: request.initial_request_id.clone(),
            queue_database: request.queue_database.clone(),
            runtime_manifest,
            inference_recipe,
            approved_capabilities: agent.approved_capabilities.clone(),
            owner_iana_zone: self.manifest.defaults.owner_iana_zone.clone(),
            project_observed_at: jiff::Timestamp::now().to_string(),
            remaining_attempts: agent.remaining_attempts,
            resources,
            vault: Arc::new(NativeWorkerVault::select(agent.vault.clone()).map_err(convert)?),
            idle_poll_interval: Duration::from_millis(agent.idle_poll_interval_ms),
            takeover_reconciliation: vec![],
        })
    }
}
impl NativeChatStartupManifest {
    fn validate(&self, root: &Path, host: &str) -> io::Result<()> {
        self.platform_config.validate().map_err(convert)?;
        if self.setup_only && (self.scope != NativeStartupScope::Production || self.agents.iter().any(|a|a.launch_authority.is_some())) {
            return Err(invalid("Portable setup templates retain the full Production platform and no inherited model launch authority"));
        }
        if self.version != 1
            || self.execution_host_id != host
            || host.is_empty()
            || self.agents.is_empty()
            || self.agents.len() > 256
            || self.agent_services.len() > 256
            || self.profile_catalog_sources.len() > 64
            || self.platform_config.state.directory.canonicalize()? != root
            || self.defaults.connection_id.is_empty()
            || self.defaults.connection_id.chars().any(char::is_control)
            || jiff::tz::TimeZone::get(&self.defaults.owner_iana_zone).is_err()
        {
            return Err(invalid(
                "Startup version/host/root/default selection mismatch",
            ));
        }
        Root::open(&self.defaults.general_working_directory)?;
        for source in &self.profile_catalog_sources { pinned_read(source,true,4*1024*1024)?; }
        for (id,pin) in &self.agent_services {
            if id.is_empty() || id.len()>128 || !id.bytes().all(|b|b.is_ascii_alphanumeric() || matches!(b,b'-'|b'_'|b'.')) {
                return Err(invalid("Configure bounded stable service identities"));
            }
            pinned_read(pin,true,4*1024*1024)?;
        }
        let mut ids = BTreeSet::new();
        let supported: BTreeSet<_> =
            AgentWorkflowManager::supported_workbench_capabilities().collect();
        for a in &self.agents {
            if crate::owner_ui_registry::validate_agent_id(&a.agent_id).is_err()
                || !a.logical_profile_id.is_v7()
                || a.connection_id.as_ref().is_some_and(|connection| {
                    connection.is_empty() || connection.chars().any(char::is_control)
                })
                || !ids.insert(a.agent_id.clone())
                || a.remaining_attempts == 0
                || a.idle_poll_interval_ms == 0
                || a.idle_poll_interval_ms
                    > crate::native_chat_worker::MAX_NATIVE_WORKER_IDLE_POLL_INTERVAL_MS
                || a.approved_capabilities.is_empty()
                || a.approved_capabilities
                    .iter()
                    .any(|c| !supported.contains(c.as_str()))
                || a.approved_capabilities
                    .iter()
                    .collect::<BTreeSet<_>>()
                    .len()
                    != a.approved_capabilities.len()
            {
                return Err(invalid(
                    "Configure stable unique agents with explicit supported capabilities and observation cadence",
                ));
            }
        }
        if self.scope == NativeStartupScope::Production
            && self.agents.iter().any(|a| {
                a.approved_capabilities
                    .iter()
                    .map(String::as_str)
                    .collect::<BTreeSet<_>>()
                    != supported
            })
        {
            return Err(invalid(
                "Production startup preserves the complete supported workbench capability inventory; explicit subsets are component-only",
            ));
        }
        if self.scope == NativeStartupScope::Production
            && !self.setup_only
            && self
                .agents
                .iter()
                .any(|a| a.launch_authority.is_none() || a.connection_id.is_none())
        {
            return Err(invalid(
                "Production startup requires explicit launch authority and connection selection for every agent",
            ));
        }
        if !self.agents.iter().any(|a| {
            a.agent_id == self.defaults.initial_agent_id
                && a.model == self.defaults.initial_model
                && a.connection_id
                    .as_ref()
                    .unwrap_or(&self.defaults.connection_id)
                    == &self.defaults.connection_id
        }) {
            return Err(invalid(
                "Initial agent/model selection does not match the configured retained profile",
            ));
        }
        owner_library_binding(self)?;
        Ok(())
    }
}
/// Authenticated desktop startup only. No model, Core, chat, goal, communication
/// enrollment or key material is created by loading this configuration.
pub(crate) fn verified_native_chat_manifest(
    pin: &NativeSupportingEvidence,
    platform_root: &Path,
    execution_host_id: &str,
) -> io::Result<NativeChatStartupManifest> {
    let bytes = pinned_read(pin, true, 4 * 1024 * 1024)?;
    let manifest: NativeChatStartupManifest = serde_json::from_slice(&bytes).map_err(convert)?;
    manifest.validate(&private_directory(platform_root)?, execution_host_id)?;
    Ok(manifest)
}

pub fn load_native_chat_startup(
    pin: &NativeSupportingEvidence,
    platform_root: &Path,
    execution_host_id: &str,
) -> io::Result<NativeChatIngressBinding> {
    let bytes = pinned_read(pin, true, 4 * 1024 * 1024)?;
    let manifest: NativeChatStartupManifest = serde_json::from_slice(&bytes).map_err(convert)?;
    let root = private_directory(platform_root)?;
    manifest.validate(&root, execution_host_id)?;
    let evidence_root = root.join("native-startup-evidence");
    match private_fs::create_directory(&evidence_root) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    private_directory(&evidence_root)?;
    let mut factory = Arc::new(StartupFactory {
        manifest,
        root: root.clone(),
        evidence_root,
        owner_registry: Mutex::new(None),
            #[cfg(windows)]
            _native_vectors: Vec::new(),
    });
    for agent in &factory.manifest.agents {
        // Removed execution slots remain unavailable at launch, but their
        // historical startup entries must not prevent opening Settings/UI.
        if crate::native_owner_retirement::agent_retired(&factory.root,
            &factory.manifest.execution_host_id,agent,&factory.manifest.defaults.connection_id)? {continue;}
        if factory.manifest.setup_only {
            agent.resources.validate(NativeStartupScope::Production)?;
        } else {
            factory.verify_agent(agent, factory.manifest.defaults.access)?;
        }
    }
    #[cfg(windows)]
    {
        let vectors=factory.manifest.agents.iter().filter_map(|agent|agent.resources.vector.as_ref()).collect::<Vec<_>>();
        let selected=vectors.iter().filter_map(|vector|vector.native_index.as_ref().map(|pin|(*vector,pin))).collect::<Vec<_>>();
        if let Some((vector,pin))=selected.first() {
            if selected.iter().any(|(other_vector,other)|other.path!=pin.path||other.sha256!=pin.sha256||other_vector.endpoint!=vector.endpoint||other_vector.credential_file!=vector.credential_file)
                ||vectors.iter().any(|other|other.endpoint==vector.endpoint&&other.native_index.is_none()) {
                return Err(invalid("Native vector resources require one explicit shared index selection; legacy endpoints cannot silently migrate"));
            }
            let owner=crate::native_vector_startup::prepare(pin,&vector.endpoint,vector.credential_file.as_deref(),&factory.root)?;
            Arc::get_mut(&mut factory).ok_or_else(||invalid("Native vector lifetime already shared before admission"))?._native_vectors.push(owner);
        }
    }
    let evidence = EvidenceStore::open(&factory.evidence_root).map_err(convert)?;
    if evidence.put_bytes(&bytes).map_err(convert)?.sha256 != pin.sha256 {
        return Err(invalid("Startup source identity changed"));
    }
    let defaults = factory.manifest.defaults.clone();
    let owner_library = owner_library_binding(&factory.manifest)?;
    let runtime_roster=Some(Arc::new(crate::service::NativeOwnerRuntimeRoster{
        startup_source:Some(pin.clone()),
        agent_services:factory.manifest.agent_services.clone(),
        default_agent_id:defaults.initial_agent_id.clone(),
        agents:factory.manifest.agents.iter().map(|agent|(agent.agent_id.clone(),agent.clone())).collect(),
    }));
    let coordinator = Arc::new(NativeChatCoordinator::new(
        execution_host_id.into(),
        root,
        factory,
    )?);
    Ok(NativeChatIngressBinding {
        coordinator,
        initial_agent_id: defaults.initial_agent_id,
        initial_model: defaults.initial_model,
        general_working_directory: defaults.general_working_directory,
        owner_iana_zone: defaults.owner_iana_zone,
        initial_access: defaults.access,
        initial_thinking: defaults.thinking,
        connection_id: defaults.connection_id,
        owner_library,
        runtime_roster,
    })
}

fn owner_library_binding(manifest: &NativeChatStartupManifest) -> io::Result<Option<crate::service::NativeOwnerLibraryBinding>> {
    let mut selected: Option<crate::service::NativeOwnerLibraryBinding> = None;
    for agent in &manifest.agents {
        if let NativeStartupMemory::Selected { root, short_references, scopes, .. } = &agent.resources.memory {
            let root = private_directory(root)?;
            let binding = selected.get_or_insert_with(|| crate::service::NativeOwnerLibraryBinding {
                root: root.clone(), short_references: *short_references, project_scopes: Default::default(),
            });
            if binding.root != root || binding.short_references != *short_references {
                return Err(invalid("Agents on one desktop must share the selected owner memory library and reference policy"));
            }
            for scope in scopes {
                let key = scope.source_project_id.map_or_else(|| "General".into(), |id| id.to_string());
                if binding.project_scopes.insert(key, scope.scope.clone()).is_some_and(|previous| previous != scope.scope) {
                    return Err(invalid("Agents selected conflicting memory scopes for one project"));
                }
            }
        }
    }
    Ok(selected)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::owner_ui_registry::{NewChat, OwnerUiRegistry, SelectTarget};
    use local_ai_core::{ControllerConfig, OperationConfig, StateConfig};
    fn component_resources() -> NativeStartupResources {
        NativeStartupResources {
            memory: NativeStartupMemory::Disabled,
            skills: NativeStartupSkills::Disabled,
            vector: None,
            catalog_ranking: NativeStartupRanking::Disabled,
            source_discovery: NativeStartupSources::Disabled,
            communication: NativeStartupCommunication::Disabled,
            session_policy: NativeSessionPolicy::accepted(),
            thinking_preference: None,
            thinking_shares: ThinkingShares {
                medium: 20,
                high: 30,
                max: 50,
            },
            desktop: NativeStartupDesktop::PendingProvider,
        }
    }
    pub(crate) fn fixture() -> (
        tempfile::TempDir,
        NativeChatStartupManifest,
        crate::owner_ui_registry::ChatRecord,
    ) {
        let temp = tempfile::tempdir().unwrap();
        let app = temp.path().join("app");
        let source = temp.path().join("owner");
        let metadata = temp.path().join("metadata");
        for p in [&app, &source, &metadata] {
            private_fs::create_directory(p).unwrap();
        }
        let app = app.canonicalize().unwrap();
        let source = source.canonicalize().unwrap();
        let selected = NativeSelectedProfile {
            id: "accepted-explicit".into(),
            manifest_path: temp.path().join("selected.json"),
            manifest_sha256: Sha256Digest::hash(b"selected"),
        };
        let model = ModelProfileReference {
            profile_id: selected.id.clone(),
            context_tokens: 110592,
            manifest_sha256: Some(selected.manifest_sha256),
        };
        let pin = NativeSupportingEvidence {
            path: temp.path().join("unopened-explicit-artifact.json"),
            sha256: Sha256Digest::hash(b"artifact"),
        };
        let agent = NativeChatStartupAgent {
            agent_id: "D1".into(),
            connection_id: None,
            launch_authority: None,
            logical_profile_id: ProfileId::new(),
            model: model.clone(),
            selected_profile: selected.clone(),
            behavior_profile: selected,
            runtime_manifest: pin.clone(),
            inference_recipe: pin,
            approved_capabilities: AgentWorkflowManager::supported_workbench_capabilities()
                .map(str::to_owned)
                .collect(),
            remaining_attempts: u64::MAX,
            idle_poll_interval_ms: 100,
            resources: component_resources(),
            vault: NativeVaultSelection::OwnerPrivateFile {
                platform_identity_sha256: Sha256Digest::hash(b"stable-owner-platform"),
                path: app.join("existing-or-explicit-new-master-key"),
            },
        };
        let manifest = NativeChatStartupManifest {
            setup_only:false,
            agent_services:Default::default(),
            profile_catalog_sources:vec![],
            version: 1,
            execution_host_id: "H1".into(),
            platform_config: PlatformConfig {
                format_version: 1,
                operation: OperationConfig {
                    offline_by_default: true,
                    automatic_cloud_fallback: false,
                },
                state: StateConfig {
                    directory: app.clone(),
                },
                controller: ControllerConfig {
                    sqlite_busy_timeout_ms: 5000,
                    max_event_json_bytes: 1024 * 1024,
                    max_evidence_bytes: 1024 * 1024,
                },
            },
            scope: NativeStartupScope::ComponentOnly,
            defaults: NativeChatStartupDefaults {
                initial_agent_id: "D1".into(),
                initial_model: model.clone(),
                general_working_directory: source.clone(),
                owner_iana_zone: "America/Phoenix".into(),
                access: OwnerAccessMode::Full,
                thinking: OwnerThinkingEffort::High,
                connection_id: "explicit-private-connector".into(),
            },
            agents: vec![agent],
        };
        let mut registry = OwnerUiRegistry::open(&metadata, &app, "H1").unwrap();
        let chat = registry
            .create_chat(NewChat {
                id: uuid::Uuid::new_v4().to_string(),
                name: "Startup metadata fixture".into(),
                host_id: "H1".into(),
                agent_id: "D1".into(),
                target: SelectTarget::General(source),
                conversation_id: None,
                model: Some(model),
                created_ms: 1,
            })
            .unwrap();
        (temp, manifest, chat)
    }
    #[test]
    fn retired_default_slot_does_not_prevent_service_startup_or_resurrect_execution() {
        let (temp,manifest,_)=fixture();
        let root=manifest.platform_config.state.directory.clone();
        let record=crate::native_owner_retirement::Record {
            version:1,id:uuid::Uuid::new_v4().to_string(),host_id:"H1".into(),
            phase:crate::native_owner_retirement::Phase::Complete,requested_ids:vec!["D1".into()],
            connection:None,requested_slots:vec![],affected_slots:vec![],affected_ids:vec!["D1".into()],
            affected_connections:vec![],groups:Default::default(),retired_members:vec![],
            cleanup_unconfirmed:vec![],metadata_removed:true,message:"Owner removed default slot".into(),revision:1,
        };
        crate::native_owner_retirement::save(&root,&record,true).unwrap();
        let bytes=serde_json::to_vec(&manifest).unwrap();
        let path=temp.path().join("retired-default-startup.json");
        let mut file=private_fs::create_file(&path,false).unwrap();
        std::io::Write::write_all(&mut file,&bytes).unwrap();drop(file);
        let pin=NativeSupportingEvidence {path,sha256:Sha256Digest::hash(&bytes)};
        let _binding=load_native_chat_startup(&pin,&root,"H1").unwrap();
        let factory=StartupFactory {manifest,root:root.clone(),evidence_root:root.join("native-startup-evidence"),
            owner_registry:Mutex::new(None),#[cfg(windows)] _native_vectors:Vec::new()};
        assert!(factory.verify_agent(&factory.manifest.agents[0],factory.manifest.defaults.access)
            .err().unwrap().to_string().contains("removed by its owner"));
    }
    #[test]
    fn startup_pin_and_foreign_host_fail_before_core_or_runtime_evidence() {
        let (temp, manifest, _) = fixture();
        let root = manifest.platform_config.state.directory.clone();
        let path = temp.path().join("owner-startup.json");
        let bytes = serde_json::to_vec(&manifest).unwrap();
        let mut file = private_fs::create_file(&path, false).unwrap();
        std::io::Write::write_all(&mut file, &bytes).unwrap();
        drop(file);
        let pin = NativeSupportingEvidence {
            path: path.clone(),
            sha256: Sha256Digest::hash(&bytes),
        };
        assert!(load_native_chat_startup(&pin, &root, "H2").is_err());
        assert!(!root.join("native-startup-evidence").exists());
        assert!(!root.join("tool-runtime").exists());
        let bad = NativeSupportingEvidence {
            path,
            sha256: Sha256Digest::hash(b"wrong"),
        };
        assert!(load_native_chat_startup(&bad, &root, "H1").is_err());
        assert!(!root.join("native-startup-evidence").exists());
    }
    #[test]
    fn stable_explicit_profiles_and_capabilities_are_not_replaced_on_prepare() {
        let (_temp, manifest, mut chat) = fixture();
        let root = manifest.platform_config.state.directory.clone();
        manifest.validate(&root, "H1").unwrap();
        let logical = manifest.agents[0].logical_profile_id;
        let roundtrip: NativeChatStartupManifest =
            serde_json::from_slice(&serde_json::to_vec(&manifest).unwrap()).unwrap();
        assert_eq!(roundtrip.agents[0].logical_profile_id, logical);
        let factory = StartupFactory {
            manifest,
            root: root.clone(),
            evidence_root: root.join("not-created"),
            owner_registry: Mutex::new(None),
            #[cfg(windows)]
            _native_vectors: Vec::new(),
        };
        chat.model.as_mut().unwrap().context_tokens = 65536;
        let request = NativeChatWorkerStartRequest {
            chat,
            first_message: None,
            initial_request_id: None,
            queue_database: root.join("queue.sqlite"),
        };
        let error = factory.prepare(&request).err().unwrap().to_string();
        // An unstarted chat is rejected at the selected-default check before
        // the later retained-chat resize guard; neither may retarget a profile.
        assert!(error.contains("does not match its selected default"),"{error}");
        assert!(!root.join("not-created").exists());
        assert!(!root.join("tool-runtime").exists());
        let mut changed = factory.manifest.clone();
        changed.agents[0]
            .approved_capabilities
            .push("invented-tool-capability".into());
        assert!(changed.validate(&root, "H1").is_err());
        changed = factory.manifest.clone();
        changed.agents.push(changed.agents[0].clone());
        assert!(changed.validate(&root, "H1").is_err());
    }
    #[test]
    fn owner_new_project_scopes_are_retained_isolated_and_legacy_scopes_stay_exact() {
        use crate::owner_ui_registry::{NewProject, OwnerUiRegistry};
        let (temp, manifest, general) = fixture();
        let control = temp.path().join("control");
        private_fs::create_directory(&control).unwrap();
        private_fs::create_directory(&control.join("owner-ui")).unwrap();
        let mut registry = OwnerUiRegistry::open(&control.join("owner-ui"), &manifest.platform_config.state.directory, "H1").unwrap();
        let owner_registry = control.join("owner-ui");
        let mut chats = Vec::new();
        for name in ["one", "two"] {
            let root = temp.path().join(name);
            private_fs::create_directory(&root).unwrap();
            let project = registry.create_project(NewProject { id: uuid::Uuid::new_v4().to_string(), host_id: "H1".into(), name: name.into(), root, source_project_id: None }).unwrap();
            let chat = registry.create_chat(NewChat { id: uuid::Uuid::new_v4().to_string(), name: name.into(), host_id: "H1".into(), agent_id: "D1".into(), target: SelectTarget::Project(project.id), conversation_id: None, model: general.model.clone(), created_ms: 1 }).unwrap();
            chats.push(chat);
        }
        let scopes = vec![NativeProjectScope { source_project_id: None, scope: "General".into() }];
        let first = owner_scope_for(&scopes, &chats[0], Some(&owner_registry)).unwrap();
        let ui_library = crate::service::NativeOwnerLibraryBinding {
            root: temp.path().into(), short_references: true,
            project_scopes: [("General".into(), "General".into())].into(),
        };
        for chat in &chats {
            assert_eq!(owner_scope_for(&scopes, chat, Some(&owner_registry)).unwrap(),
                ui_library.project_scope(chat.target.source_project_id().unwrap()).unwrap(),
                "Model startup and owner CRUD share the allocated project scope");
        }
        assert_eq!(first, owner_scope_for(&scopes, &chats[0], Some(&owner_registry)).unwrap());
        assert_ne!(first, owner_scope_for(&scopes, &chats[1], Some(&owner_registry)).unwrap());
        assert!(first.starts_with("native-project:"));
        let crate::owner_ui_registry::ChatTarget::Project { project_id, .. } = &chats[0].target else { panic!("project") };
        let old = registry.project(project_id).unwrap();
        registry.update_project(&old.id, old.revision, "Renamed project", &old.root).unwrap();
        assert_eq!(first, owner_scope_for(&scopes, &chats[0], Some(&owner_registry)).unwrap());
        assert!(owner_scope_for(&scopes, &chats[0], None).is_err());
        let factory = StartupFactory { root: manifest.platform_config.state.directory.clone(), evidence_root: control.join("unused"), manifest: manifest.clone(), owner_registry: Mutex::new(None), #[cfg(windows)] _native_vectors: Vec::new() };
        factory.bind_owner_registry(&owner_registry).unwrap();
        factory.bind_owner_registry(&owner_registry).unwrap();
        assert!(factory.bind_owner_registry(&temp.path().join("metadata")).is_err());

        assert!(scope_for(&scopes, chats[0].target.source_project_id()).is_err());
        assert_eq!(owner_scope_for(&scopes, &general, Some(&owner_registry)).unwrap(), "General");
        assert!(owner_scope_for(&[], &general, Some(&owner_registry)).is_err());
        let legacy = vec![NativeProjectScope { source_project_id: chats[0].target.source_project_id(), scope: "old-project-scope".into() }];
        assert_eq!(owner_scope_for(&legacy, &chats[0], Some(&owner_registry)).unwrap(), "old-project-scope");
        let legacy_ui = crate::service::NativeOwnerLibraryBinding {
            project_scopes: [(chats[0].target.source_project_id().unwrap().to_string(), "old-project-scope".into())].into(),
            ..ui_library
        };
        assert_eq!(legacy_ui.project_scope(chats[0].target.source_project_id().unwrap()).unwrap(),
            owner_scope_for(&legacy, &chats[0], Some(&owner_registry)).unwrap());
        let mut forged = chats[0].clone();
        forged.target = chats[1].target.clone();
        assert!(owner_scope_for(&scopes, &forged, Some(&owner_registry)).is_err());
        forged = chats[0].clone(); forged.host_id = "other-host".into();
        assert!(owner_scope_for(&scopes, &forged, Some(&owner_registry)).is_err());
    }
    #[test]
    fn project_and_general_memory_scopes_are_exact_and_do_not_create_stores() {
        let (_temp, manifest, chat) = fixture();
        let root = manifest.platform_config.state.directory.clone();
        let project = ProjectId::new();
        let scopes = vec![
            NativeProjectScope {
                source_project_id: None,
                scope: "General".into(),
            },
            NativeProjectScope {
                source_project_id: Some(project),
                scope: "existing-owner-project-key".into(),
            },
        ];
        assert!(scopes_valid(&scopes));
        assert_eq!(scope_for(&scopes, None).unwrap(), "General");
        assert_eq!(
            scope_for(&scopes, Some(project)).unwrap(),
            "existing-owner-project-key"
        );
        assert!(scope_for(&scopes, Some(ProjectId::new())).is_err());
        let mut resources = component_resources();
        resources.memory = NativeStartupMemory::Selected {
            root: root.clone(),
            scopes,
            short_references: true,
            ranking: NativeStartupRanking::Disabled,
        };
        let request = NativeChatWorkerStartRequest {
            chat,
            first_message: None,
            initial_request_id: None,
            queue_database: root.join("queue.sqlite"),
        };
        let bound = resources.build(&request, &root).unwrap();
        assert!(
            matches!(bound.memory,NativeWorkerMemory::Selected{project,..}if project=="General")
        );
        assert!(!root.join("persistent-memory.db").exists());
        assert!(!root.join("tool-runtime").exists());
    }
    #[test]
    fn verified_qualification_copy_uses_its_root_and_preserves_shared_scope_union() {
        // Component derivation only. The production caller first verifies the
        // permit and exact copied-resource receipt; no model authority is faked.
        let (temp,manifest,chat)=fixture();
        let main=temp.path().join("main-memory");let copy=temp.path().join("trial-memory");
        for path in [&main,&copy] {private_fs::create_directory(path).unwrap();}
        let original=NativeStartupMemory::Selected {root:main.canonicalize().unwrap(),short_references:true,ranking:NativeStartupRanking::Disabled,
            scopes:vec![NativeProjectScope {source_project_id:None,scope:"General".into()}]};
        let mut snapshot=original.clone();
        if let NativeStartupMemory::Selected{root,..}=&mut snapshot {*root=copy.canonicalize().unwrap();}
        let project=ProjectId::new();
        let shared=crate::service::NativeOwnerLibraryBinding {root:main.canonicalize().unwrap(),short_references:true,
            project_scopes:[("General".into(),"General".into()),(project.to_string(),"accepted other-profile legacy scope".into())].into()};
        let original_bytes=serde_json::to_value(&original).unwrap();let snapshot_bytes=serde_json::to_value(&snapshot).unwrap();
        let derived=qualification_owner_library(Some(shared.clone()),&original,&snapshot).unwrap().unwrap();
        assert_eq!(derived.root,copy.canonicalize().unwrap());
        assert_eq!(derived.project_scopes,shared.project_scopes);assert_eq!(derived.short_references,shared.short_references);
        assert_eq!(serde_json::to_value(&original).unwrap(),original_bytes);assert_eq!(serde_json::to_value(&snapshot).unwrap(),snapshot_bytes);
        let mut resources=component_resources();resources.memory=snapshot;
        let request=NativeChatWorkerStartRequest {chat,first_message:None,initial_request_id:None,queue_database:temp.path().join("not-created.sqlite")};
        let platform=&manifest.platform_config.state.directory;
        assert!(resources.build_with_owner_library(&request,platform,None,Some(&shared)).is_err(),"Ordinary selection must still reject a foreign copied root");
        let bound=resources.build_with_owner_library(&request,platform,None,Some(&derived)).unwrap();
        assert!(matches!(bound.memory,NativeWorkerMemory::Selected{root,project,short_references:true,..}if root==copy.canonicalize().unwrap()&&project=="General"));
        resources.memory=original;
        assert!(resources.build_with_owner_library(&request,platform,None,Some(&shared)).is_ok());
        assert!(!request.queue_database.exists());assert!(!copy.join("library.db").exists());
    }
    #[test]
    fn qualification_copy_does_not_bypass_source_root_reference_or_scope_policy() {
        let temp=tempfile::tempdir().unwrap();let main=temp.path().join("main");let copy=temp.path().join("copy");let foreign=temp.path().join("foreign");
        for path in [&main,&copy,&foreign] {private_fs::create_directory(path).unwrap();}
        let memory=|root:PathBuf,refs,scope:&str|NativeStartupMemory::Selected {root,short_references:refs,ranking:NativeStartupRanking::Disabled,
            scopes:vec![NativeProjectScope {source_project_id:None,scope:scope.into()}]};
        let source=memory(main.canonicalize().unwrap(),true,"General");
        let snapshot=memory(copy.canonicalize().unwrap(),true,"General");
        let shared=crate::service::NativeOwnerLibraryBinding {root:main.canonicalize().unwrap(),short_references:true,project_scopes:[("General".into(),"General".into())].into()};
        let mut wrong=shared.clone();wrong.root=foreign.canonicalize().unwrap();
        assert!(qualification_owner_library(Some(wrong),&source,&snapshot).is_err());
        assert!(qualification_owner_library(Some(shared.clone()),&source,&memory(copy.canonicalize().unwrap(),false,"General")).is_err());
        assert!(qualification_owner_library(Some(shared.clone()),&source,&memory(copy.canonicalize().unwrap(),true,"changed scope")).is_err());
        assert!(qualification_owner_library(Some(shared.clone()),&memory(main.canonicalize().unwrap(),true,"changed source scope"),&snapshot).is_err());
        assert!(qualification_owner_library(Some(shared.clone()),&source,&NativeStartupMemory::Disabled).is_err());
        assert!(qualification_owner_library(None,&source,&snapshot).is_err());
        // A fresh trial-only project scope, already authorised by the snapshot
        // verifier, extends the isolated copy without changing shared mappings.
        let project=ProjectId::new();let mut extended=snapshot.clone();
        if let NativeStartupMemory::Selected{scopes,..}=&mut extended {scopes.push(NativeProjectScope {source_project_id:Some(project),scope:"qualification-job-fixture".into()});}
        let derived=qualification_owner_library(Some(shared.clone()),&source,&extended).unwrap().unwrap();
        assert_eq!(derived.project_scopes[&project.to_string()],"qualification-job-fixture");
        assert!(!shared.project_scopes.contains_key(&project.to_string()));
    }
    #[test]
    fn owner_library_uses_all_agents_original_scopes_without_ambient_fallback() {
        let (temp, mut manifest, chat) = fixture();
        assert!(owner_library_binding(&manifest).unwrap().is_none());
        let root = temp.path().join("owner-library");
        private_fs::create_directory(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let project = ProjectId::new();
        manifest.agents[0].resources.memory = NativeStartupMemory::Selected {
            root: root.clone(), short_references: true, ranking: NativeStartupRanking::Disabled,
            scopes: vec![NativeProjectScope{source_project_id:None, scope:"General".into()}],
        };
        let mut second = manifest.agents[0].clone();
        second.agent_id = "W1".into();
        if let NativeStartupMemory::Selected { scopes, .. } = &mut second.resources.memory {
            scopes.push(NativeProjectScope{source_project_id:Some(project), scope:"original-project".into()});
        }
        manifest.agents.push(second);
        let binding = owner_library_binding(&manifest).unwrap().unwrap();
        assert_eq!(binding.project_scopes[&project.to_string()], "original-project");
        assert_eq!(binding.root, root);
        assert!(!root.join("library.db").exists(), "Selecting Settings must not open/write a model library");
        for agent in &manifest.agents {
            let mut selected_chat=chat.clone();
            selected_chat.agent_id=agent.agent_id.clone();
            selected_chat.target=crate::owner_ui_registry::ChatTarget::Project {
                project_id:"explicit-component-project".into(),project_revision:1,
                source_project_id:project,root:chat.target.root().to_owned(),
            };
            let request=NativeChatWorkerStartRequest {chat:selected_chat,first_message:None,initial_request_id:None,queue_database:root.join("unused-queue")};
            let resources=agent.resources.build_with_owner_library(&request,&manifest.platform_config.state.directory,None,Some(&binding)).unwrap();
            let NativeWorkerMemory::Selected {project:selected,..}=resources.memory else {panic!("selected memory")};
            assert_eq!(selected,"original-project","Both profiles inherit the shared explicit mapping, including the profile without its own entry");
            assert_eq!(selected,binding.project_scope(project).unwrap(),"Owner API and model builds use the same scope");
        }
        if let NativeStartupMemory::Selected { scopes, .. } = &mut manifest.agents[1].resources.memory {
            scopes[0].scope = "conflicting-general".into();
        }
        assert!(owner_library_binding(&manifest).is_err());
        manifest.agents.pop();
        let mut second = manifest.agents[0].clone();
        if let NativeStartupMemory::Selected { short_references, .. } = &mut second.resources.memory { *short_references = false; }
        manifest.agents.push(second);
        assert!(owner_library_binding(&manifest).is_err());
        if let NativeStartupMemory::Selected { root, short_references, .. } = &mut manifest.agents[1].resources.memory {
            *short_references = true;
            *root = temp.path().join("missing-owner-library");
        }
        assert!(owner_library_binding(&manifest).is_err());
        assert!(!temp.path().join("missing-owner-library").exists());
    }

    #[test]
    fn component_disabled_resources_never_masquerade_as_production() {
        let resources = component_resources();
        resources
            .validate(NativeStartupScope::ComponentOnly)
            .unwrap();
        assert!(resources.validate(NativeStartupScope::Production).is_err());
        let mut invalid = resources;
        invalid.catalog_ranking = NativeStartupRanking::Vector;
        assert!(invalid.validate(NativeStartupScope::ComponentOnly).is_err());
        let mut json = serde_json::to_value(&invalid).unwrap();
        json["legacy_env_fallback"] = serde_json::json!(true);
        assert!(serde_json::from_value::<NativeStartupResources>(json).is_err());
    }
    #[test]
    fn vector_credentials_stay_private_and_shared_by_typed_client_without_network_calls() {
        let temp = tempfile::tempdir().unwrap();
        let token = temp.path().join("connector-token");
        let mut file = private_fs::create_file(&token, false).unwrap();
        std::io::Write::write_all(&mut file, b"synthetic-private-token").unwrap();
        drop(file);
        let spec = NativeStartupVector {
            endpoint: VectorEndpoint::LoopbackHttp {
                address: "127.0.0.1:19091".parse().unwrap(),
            },
            credential_file: Some(token.clone()),
            #[cfg(windows)]
            native_index: None,
        };
        let client = spec.build().unwrap();
        assert!(matches!(
            ranking(NativeStartupRanking::Vector, Some(&client)).unwrap(),
            CatalogRankingBinding::Client(_)
        ));
        let raw = serde_json::to_string(&spec).unwrap();
        assert!(!raw.contains("synthetic-private-token"));
        assert!(!raw.contains("native_index"),"Legacy resource serialization must stay unchanged");
        assert!(!format!("{client:?}").contains("synthetic-private-token"));
        let wrong = NativeStartupVector {
            endpoint: VectorEndpoint::LoopbackHttp {
                address: "192.0.2.1:19091".parse().unwrap(),
            },
            credential_file: Some(token),
            #[cfg(windows)]
            native_index: None,
        };
        assert!(wrong.build().is_err());
    }
    #[test]
    fn production_requires_full_capability_inventory_and_actual_desktop_provider() {
        let (_temp, mut manifest, _) = fixture();
        let root = manifest.platform_config.state.directory.clone();
        manifest.agents[0].approved_capabilities.pop();
        manifest.validate(&root, "H1").unwrap();
        manifest.scope = NativeStartupScope::Production;
        let error = manifest.validate(&root, "H1").unwrap_err().to_string();
        assert!(error.contains("complete supported workbench capability inventory"));
        assert!(!root.join("native-startup-evidence").exists());
        assert!(!root.join("tool-runtime").exists());
        let resources = component_resources();
        let error = resources
            .validate(NativeStartupScope::Production)
            .unwrap_err()
            .to_string();
        #[cfg(windows)]
        assert!(error.contains("selected native desktop-use worker"));
        #[cfg(not(windows))]
        assert!(error.contains("execution-OS migration gap"));
        resources
            .validate(NativeStartupScope::ComponentOnly)
            .unwrap();
    }
    #[test]
    fn startup_reuses_registry_ids_and_worker_cadence_limits_before_any_effects() {
        let (_temp, manifest, _) = fixture();
        let root = manifest.platform_config.state.directory.clone();
        for invalid in ["d1", "D-", "D123", "D"] {
            let mut changed = manifest.clone();
            changed.agents[0].agent_id = invalid.into();
            changed.defaults.initial_agent_id = invalid.into();
            assert!(changed.validate(&root, "H1").is_err());
        }
        let mut changed = manifest.clone();
        changed.agents[0].logical_profile_id =
            serde_json::from_value(serde_json::json!("00000000-0000-4000-8000-000000000001"))
                .unwrap();
        assert!(changed.validate(&root, "H1").is_err());
        changed = manifest.clone();
        changed.agents[0].idle_poll_interval_ms =
            crate::native_chat_worker::MAX_NATIVE_WORKER_IDLE_POLL_INTERVAL_MS;
        changed.validate(&root, "H1").unwrap();
        changed.agents[0].idle_poll_interval_ms += 1;
        assert!(changed.validate(&root, "H1").is_err());
        let project =
            serde_json::from_value(serde_json::json!("00000000-0000-4000-8000-000000000001"))
                .unwrap();
        assert!(!scopes_valid(&[NativeProjectScope {
            source_project_id: Some(project),
            scope: "existing-project".into()
        }]));
        assert!(!root.join("native-startup-evidence").exists());
        assert!(!root.join("tool-runtime").exists());
    }
    fn owner_routed_resources() -> NativeStartupResources {
        let mut resources = component_resources();
        resources.communication = NativeStartupCommunication::OwnerRouted {
            scopes: vec![NativeProjectScope {
                source_project_id: None,
                scope: "General".into(),
            }],
        };
        resources
    }
    fn enroll_solo(
        root: &Path,
        chat: &crate::owner_ui_registry::ChatRecord,
    ) -> crate::native_communication_enrollment::NativeCommunicationEnrollmentReceipt {
        use crate::native_communication_enrollment::*;
        enroll_native_communication(
            root,
            &NativeCommunicationEnrollmentRequest {
                execution_host_id: chat.host_id.clone(),
                project_scope: "General".into(),
                route: NativeCommunicationRoute::Solo,
                members: vec![NativeCommunicationMember {
                    chat: chat.clone(),
                    label: chat.agent_id.clone(),
                    role: NativeCommunicationRole::Manager,
                    state: NativeCommunicationState::Available,
                    enabled: true,
                }],
            },
        )
        .unwrap()
        .remove(0)
    }
    #[test]
    fn owner_routed_selection_requires_explicit_enrollment_and_keeps_separate_solo_d1_stores() {
        let (temp, manifest, chat) = fixture();
        let root = manifest.platform_config.state.directory.clone();
        let resources = owner_routed_resources();
        resources
            .validate(NativeStartupScope::ComponentOnly)
            .unwrap();
        let mut request = NativeChatWorkerStartRequest {
            chat: chat.clone(),
            first_message: None,
            initial_request_id: None,
            queue_database: root.join("queue.sqlite"),
        };
        let error = resources.build(&request, &root).err().unwrap().to_string();
        assert!(error.contains("enrollment is required"));
        assert!(
            !root.join("tool-runtime").exists(),
            "factory must not create a route/Core or register a peer"
        );
        let first = enroll_solo(&root, &chat);
        let selected = resources.build(&request, &root).unwrap();
        let CommunicationBinding::Selected(binding) = selected.communication else {
            panic!("selected owner route")
        };
        assert_eq!(binding.database(), first.resources.database());
        assert_eq!(binding.identity(), first.resources.identity());
        let mut registry =
            OwnerUiRegistry::open(&temp.path().join("metadata"), &root, "H1").unwrap();
        let second_chat = registry
            .create_chat(NewChat {
                id: uuid::Uuid::new_v4().to_string(),
                name: "Second explicit solo D1".into(),
                host_id: chat.host_id.clone(),
                agent_id: chat.agent_id.clone(),
                target: SelectTarget::General(chat.target.root().to_path_buf()),
                conversation_id: None,
                model: chat.model.clone(),
                created_ms: 2,
            })
            .unwrap();
        request.chat = second_chat.clone();
        assert!(resources.build(&request, &root).is_err());
        let second = enroll_solo(&root, &second_chat);
        let selected = resources.build(&request, &root).unwrap();
        let CommunicationBinding::Selected(binding) = selected.communication else {
            panic!("selected owner route")
        };
        assert_eq!(binding.database(), second.resources.database());
        assert_ne!(binding.database(), first.resources.database());
        assert!(!first.route.scope.chat_root.join("core").exists());
        assert!(!second.route.scope.chat_root.join("core").exists());
    }
    #[test]
    fn owner_routed_scope_and_corrupt_receipt_are_rejected_without_registration_fallback() {
        let (_temp, manifest, chat) = fixture();
        let root = manifest.platform_config.state.directory.clone();
        let enrolled = enroll_solo(&root, &chat);
        let route_path = enrolled
            .route
            .scope
            .chat_root
            .join("native-communication-route.json");
        let bytes = std::fs::read(&route_path).unwrap();
        let request = NativeChatWorkerStartRequest {
            chat,
            first_message: None,
            initial_request_id: None,
            queue_database: root.join("queue.sqlite"),
        };
        let mut resources = owner_routed_resources();
        resources.communication = NativeStartupCommunication::OwnerRouted {
            scopes: vec![NativeProjectScope {
                source_project_id: None,
                scope: "another-memory-project".into(),
            }],
        };
        assert!(resources.build(&request, &root).is_err());
        assert_eq!(std::fs::read(&route_path).unwrap(), bytes);
        let before = crate::communication::administer(
            enrolled.resources.database(),
            &serde_json::json!({"action":"inspect"}),
        )
        .unwrap();
        let mut corrupt: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        corrupt["scope"]["agent_id"] = serde_json::json!("D2");
        std::fs::write(&route_path, serde_json::to_vec(&corrupt).unwrap()).unwrap();
        assert!(owner_routed_resources().build(&request, &root).is_err());
        assert_eq!(
            crate::communication::administer(
                enrolled.resources.database(),
                &serde_json::json!({"action":"inspect"})
            )
            .unwrap(),
            before
        );
        assert!(!enrolled.route.scope.chat_root.join("core").exists());
        let parsed:NativeStartupCommunication=serde_json::from_value(serde_json::json!({"kind":"owner_routed","scopes":[{"source_project_id":null,"scope":"General"}]})).unwrap();
        assert!(matches!(
            parsed,
            NativeStartupCommunication::OwnerRouted { .. }
        ));
        assert!(serde_json::from_value::<NativeStartupCommunication>(serde_json::json!({"kind":"owner_routed","scopes":[],"database":"invented fallback"})).is_err());
    }
    #[test]
    fn owner_routed_team_selection_uses_exact_existing_shared_broker_for_real_mail() {
        use crate::native_communication_enrollment::*;
        let (temp, manifest, chat) = fixture();
        let root = manifest.platform_config.state.directory.clone();
        let mut registry =
            OwnerUiRegistry::open(&temp.path().join("metadata"), &root, "H1").unwrap();
        let peer = registry
            .create_chat(NewChat {
                id: uuid::Uuid::new_v4().to_string(),
                name: "Explicit team D2".into(),
                host_id: chat.host_id.clone(),
                agent_id: "D2".into(),
                target: SelectTarget::General(chat.target.root().to_path_buf()),
                conversation_id: None,
                model: chat.model.clone(),
                created_ms: 2,
            })
            .unwrap();
        let members = [chat.clone(), peer.clone()]
            .iter()
            .map(|chat| NativeCommunicationMember {
                chat: chat.clone(),
                label: chat.agent_id.clone(),
                role: NativeCommunicationRole::Worker,
                state: NativeCommunicationState::Available,
                enabled: true,
            })
            .collect();
        enroll_native_communication(
            &root,
            &NativeCommunicationEnrollmentRequest {
                execution_host_id: "H1".into(),
                project_scope: "General".into(),
                route: NativeCommunicationRoute::Team {
                    team_id: uuid::Uuid::new_v4(),
                },
                members,
            },
        )
        .unwrap();
        let resources = owner_routed_resources();
        let mut request = NativeChatWorkerStartRequest {
            chat,
            first_message: None,
            initial_request_id: None,
            queue_database: root.join("queue.sqlite"),
        };
        let CommunicationBinding::Selected(first) =
            resources.build(&request, &root).unwrap().communication
        else {
            panic!("owner routed")
        };
        request.chat = peer;
        let CommunicationBinding::Selected(second) =
            resources.build(&request, &root).unwrap().communication
        else {
            panic!("owner routed")
        };
        assert_eq!(first.database(), second.database());
        let sent=crate::communication::send_at(first.database(),"D1","startup-owner-routed-mail",&serde_json::json!({"to":["D2"],"message":"Synthetic component mail through the selected existing team route."})).unwrap();
        assert_eq!(sent["accepted_count"], 1);
        let _scope = CommunicationBinding::Selected(second).enter();
        assert!(
            crate::communication::context()
                .unwrap()
                .unwrap()
                .content
                .contains("Synthetic component mail")
        );
    }
    fn registered_authority_fixture(manifest: &mut NativeChatStartupManifest) -> PathBuf {
        let registry = manifest
            .platform_config
            .state
            .directory
            .join("owner-agent-registry");
        private_fs::create_directory(&registry).unwrap();
        let connection = "explicit-agent-connector";
        let agent = &mut manifest.agents[0];
        agent.connection_id = Some(connection.into());
        manifest.defaults.connection_id = connection.into();
        crate::agents::execute(&registry,&serde_json::to_vec(&serde_json::json!({"action":"save","agent":{"id":agent.agent_id,"connection_id":connection,"gpu":"synthetic-registered-slot","profile":agent.model.profile_id,"context_tokens":agent.model.context_tokens,"role":"worker","temporary":false}})).unwrap()).unwrap();
        let saved = crate::agents::inspect_readonly(&registry).unwrap().unwrap();
        let hash = serde_json::from_value(saved["agents"][0]["config_hash"].clone()).unwrap();
        agent.launch_authority = Some(NativeLaunchSelection::Registered {
            registry_root: registry.clone(),
            agent_id: agent.agent_id.clone(),
            expected_config_hash: hash,
        });
        registry
    }
    #[test]
    fn registered_startup_authority_is_read_only_and_matches_exact_agent_connection_model_hash() {
        let (_temp, mut manifest, _) = fixture();
        let root = manifest.platform_config.state.directory.clone();
        let registry = registered_authority_fixture(&mut manifest);
        manifest.validate(&root, "H1").unwrap();
        let before = crate::agents::inspect_readonly(&registry).unwrap().unwrap();
        let factory = StartupFactory {
            manifest,
            root: root.clone(),
            evidence_root: root.join("not-created"),
            owner_registry: Mutex::new(None),
            #[cfg(windows)]
            _native_vectors: Vec::new(),
        };
        let authority = factory
            .authority_for(&factory.manifest.agents[0])
            .unwrap()
            .unwrap();
        let NativeLaunchInspection::Registered(observed) = authority.inspect().unwrap() else {
            panic!("registered authority fixture")
        };
        assert_eq!(observed.id, "D1");
        assert_eq!(observed.connection_id, "explicit-agent-connector");
        assert_eq!(observed.chat_id, None);
        assert!(!observed.enabled);
        assert!(!observed.verified);
        assert_eq!(
            crate::agents::inspect_readonly(&registry).unwrap().unwrap(),
            before,
            "selection must not lease, enable, verify, or alter the registry"
        );
        let mut wrong = factory.manifest.agents[0].clone();
        wrong.connection_id = Some("another-connector".into());
        assert!(factory.authority_for(&wrong).is_err());
        wrong = factory.manifest.agents[0].clone();
        wrong.model.context_tokens += 1;
        assert!(factory.authority_for(&wrong).is_err());
        wrong = factory.manifest.agents[0].clone();
        if let Some(NativeLaunchSelection::Registered {
            expected_config_hash,
            ..
        }) = &mut wrong.launch_authority
        {
            *expected_config_hash = Sha256Digest::hash(b"changed-configuration");
        }
        assert!(factory.authority_for(&wrong).is_err());
        wrong = factory.manifest.agents[0].clone();
        wrong.agent_id = "D2".into();
        assert!(factory.authority_for(&wrong).is_err());
        assert_eq!(
            crate::agents::inspect_readonly(&registry).unwrap().unwrap(),
            before
        );
        assert!(!root.join("not-created").exists());
        assert!(!root.join("tool-runtime").exists());
    }
    #[test]
    fn portable_template_keeps_full_tools_but_inherits_no_model_authority() {
        let (_temp, mut manifest, _) = fixture();
        registered_authority_fixture(&mut manifest);
        manifest.scope=NativeStartupScope::Production;
        let root=manifest.platform_config.state.directory.clone();
        let workspace=manifest.defaults.general_working_directory.clone();
        let template=crate::portable_bootstrap::prepare_template(manifest.clone(),&root,"H2",&workspace).unwrap();
        template.validate(&root,"H2").unwrap();
        assert!(template.setup_only);
        assert!(template.agents.iter().all(|agent|agent.launch_authority.is_none()));
        assert!(template.agent_services.is_empty());
        assert!(template.profile_catalog_sources.is_empty());
        assert_eq!(template.agents[0].approved_capabilities,manifest.agents[0].approved_capabilities);
        let factory=StartupFactory {manifest:template.clone(),root:root.clone(),evidence_root:root.join("unused"),owner_registry:Mutex::new(None),#[cfg(windows)] _native_vectors:vec![]};
        assert!(factory.authority_for(&template.agents[0]).err().unwrap().to_string().contains("run Setup"));
        let mut copied=template.clone();copied.agents[0].launch_authority=manifest.agents[0].launch_authority.clone();
        assert!(copied.validate(&root,"H2").unwrap_err().to_string().contains("no inherited"));
        let mut missing=template;missing.agents[0].approved_capabilities.pop();
        assert!(missing.validate(&root,"H2").is_err());
        assert!(crate::portable_bootstrap::prepare_template(manifest,Path::new("relative"),"H2",&workspace).is_err());
    }
    #[test]
    fn portable_factory_accepts_fresh_owner_registered_variant_after_setup() {
        let (_temp, mut manifest, _) = fixture();
        registered_authority_fixture(&mut manifest);
        manifest.scope=NativeStartupScope::Production;
        let root=manifest.platform_config.state.directory.clone();
        let template=crate::portable_bootstrap::prepare_template(manifest.clone(),&root,"H1",&manifest.defaults.general_working_directory).unwrap();
        let factory=StartupFactory{manifest:template,root:root.clone(),evidence_root:root.join("unused"),owner_registry:Mutex::new(None),#[cfg(windows)] _native_vectors:vec![]};
        assert!(factory.authority_for(&factory.manifest.agents[0]).is_err());
        // A fresh owner-published variant still uses the original typed registry checks.
        assert!(factory.authority_for(&manifest.agents[0]).unwrap().is_some());
        let mut foreign=manifest.agents[0].clone();foreign.connection_id=Some("wrong-host".into());
        assert!(factory.authority_for(&foreign).is_err());
    }
    #[test]
    fn production_requires_explicit_agent_authority_and_connection_without_default_bypass() {
        let (_temp, mut manifest, _) = fixture();
        let root = manifest.platform_config.state.directory.clone();
        manifest.scope = NativeStartupScope::Production;
        assert!(
            manifest
                .validate(&root, "H1")
                .unwrap_err()
                .to_string()
                .contains("explicit launch authority and connection")
        );
        manifest.scope = NativeStartupScope::ComponentOnly;
        let factory = StartupFactory {
            manifest: manifest.clone(),
            root: root.clone(),
            evidence_root: root.join("not-created"),
            owner_registry: Mutex::new(None),
            #[cfg(windows)]
            _native_vectors: Vec::new(),
        };
        assert!(
            factory
                .authority_for(&manifest.agents[0])
                .unwrap()
                .is_none()
        );
        manifest.agents[0].launch_authority = Some(NativeLaunchSelection::OwnerDefault);
        assert!(
            factory
                .authority_for(&manifest.agents[0])
                .err()
                .unwrap()
                .to_string()
                .contains("unsupported")
        );
        let mut registered = manifest.clone();
        registered.agents[0].launch_authority = None;
        registered_authority_fixture(&mut registered);
        registered.scope = NativeStartupScope::Production;
        registered.validate(&root, "H1").unwrap();
        registered.agents[0].connection_id = None;
        assert!(registered.validate(&root, "H1").is_err());
        assert!(!root.join("tool-runtime").exists());
        assert!(!root.join("not-created").exists());
    }
    fn ready_owner_agent(registry: &Path) {
        let proof = registry.join("SYNTHETIC-owner-preparation-proof-not-model-qualification.json");
        std::fs::write(
            &proof,
            b"Synthetic component authority fixture; no model was run or qualified.",
        )
        .unwrap();
        for request in [
            serde_json::json!({"action":"verify","ids":["D1"],"evidence":proof,"min_free_mib":1024,"successful_turns":1,"source_commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","runtime_fingerprints":["SYNTHETIC-owner-preparation-fixture-no-model"]}),
            serde_json::json!({"action":"enable","id":"D1","enabled":true}),
        ] {
            crate::agents::execute(registry, &serde_json::to_vec(&request).unwrap()).unwrap();
        }
    }
    fn owner_start_fixture() -> (
        tempfile::TempDir,
        StartupFactory,
        NativeChatWorkerStartRequest,
        PathBuf,
    ) {
        let (temp, mut manifest, chat) = fixture();
        let root = manifest.platform_config.state.directory.clone();
        let registry = registered_authority_fixture(&mut manifest);
        manifest.agents[0].resources = owner_routed_resources();
        let request = NativeChatWorkerStartRequest {
            chat,
            first_message: None,
            initial_request_id: None,
            queue_database: root.join("unused-owner-queue.sqlite"),
        };
        (
            temp,
            StartupFactory {
                manifest,
                root: root.clone(),
                evidence_root: root.join("not-created"),
            owner_registry: Mutex::new(None),
            #[cfg(windows)]
            _native_vectors: Vec::new(),
            },
            request,
            registry,
        )
    }
    #[test]
    fn explicit_owner_preparation_enrolls_only_mail_without_lease_core_model_or_keys() {
        let (_temp, factory, request, registry) = owner_start_fixture();
        ready_owner_agent(&registry);
        let before = crate::agents::inspect_readonly(&registry).unwrap().unwrap();
        factory.prepare_owner_start(&request, true).unwrap();
        let route = crate::native_communication_enrollment::retained_native_communication_route(
            &factory.root,
            &request.chat,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            route.scope.database,
            route.scope.chat_root.join("communication.sqlite3")
        );
        assert_eq!(route.scope.project_scope, "General");
        let peers = crate::communication::administer(
            &route.scope.database,
            &serde_json::json!({"action":"inspect"}),
        )
        .unwrap();
        assert_eq!(peers["destinations"].as_array().unwrap().len(), 1);
        assert_eq!(peers["destinations"][0]["state"], "offline");
        assert_eq!(peers["destinations"][0]["enabled"], true);
        assert_eq!(
            crate::agents::inspect_readonly(&registry).unwrap().unwrap(),
            before,
            "no lease or agent mutation during owner preparation"
        );
        assert!(!route.scope.chat_root.join("core").exists());
        assert!(!factory.evidence_root.exists());
        assert!(!request.queue_database.exists());
        assert!(
            !factory
                .root
                .join("existing-or-explicit-new-master-key")
                .exists()
        );
        let db = rusqlite::Connection::open(&route.scope.database).unwrap();
        let role: String = db
            .query_row("SELECT role FROM peer_roles WHERE id='D1'", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(role, "worker");
    }
    #[test]
    fn owner_preparation_rejects_off_or_changed_agent_before_any_mail_effects() {
        let (_temp, factory, request, registry) = owner_start_fixture();
        assert!(factory.prepare_owner_start(&request, true).is_err());
        assert!(!factory.root.join("tool-runtime").exists());
        crate::agents::execute(&registry,&serde_json::to_vec(&serde_json::json!({"action":"save","agent":{"id":"D1","connection_id":"explicit-agent-connector","gpu":"synthetic-registered-slot","profile":factory.manifest.agents[0].model.profile_id,"context_tokens":65536,"role":"worker","temporary":false}})).unwrap()).unwrap();
        assert!(factory.prepare_owner_start(&request, true).is_err());
        assert!(!factory.root.join("tool-runtime").exists());
        assert!(!factory.evidence_root.exists());
    }
    #[test]
    fn owner_preparation_never_creates_private_team_fallback_or_missing_authority_bypass() {
        let (_temp, mut factory, request, registry) = owner_start_fixture();
        ready_owner_agent(&registry);
        assert!(
            factory
                .prepare_owner_start(&request, false)
                .unwrap_err()
                .to_string()
                .contains("prior owner-authorized team")
        );
        assert!(!factory.root.join("tool-runtime").exists());
        factory.manifest.agents[0].launch_authority = None;
        assert!(
            factory
                .prepare_owner_start(&request, true)
                .unwrap_err()
                .to_string()
                .contains("explicit launch authority")
        );
        assert!(!factory.root.join("tool-runtime").exists());
    }
    #[test]
    fn owner_preparation_preserves_existing_route_role_state_and_agent_settings() {
        let (_temp, factory, request, registry) = owner_start_fixture();
        ready_owner_agent(&registry);
        factory.prepare_owner_start(&request, true).unwrap();
        let route = crate::native_communication_enrollment::retained_native_communication_route(
            &factory.root,
            &request.chat,
        )
        .unwrap()
        .unwrap();
        let path = route
            .scope
            .chat_root
            .join("native-communication-route.json");
        let bytes = std::fs::read(&path).unwrap();
        for change in [
            serde_json::json!({"action":"role","id":"D1","role":"manager"}),
            serde_json::json!({"action":"state","id":"D1","state":"working","enabled":false}),
        ] {
            crate::communication::administer(&route.scope.database, &change).unwrap();
        }
        let before = crate::communication::administer(
            &route.scope.database,
            &serde_json::json!({"action":"inspect"}),
        )
        .unwrap();
        factory.prepare_owner_start(&request, false).unwrap();
        factory.prepare_owner_start(&request, true).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert_eq!(
            crate::communication::administer(
                &route.scope.database,
                &serde_json::json!({"action":"inspect"})
            )
            .unwrap(),
            before
        );
        let db = rusqlite::Connection::open(&route.scope.database).unwrap();
        let role: String = db
            .query_row("SELECT role FROM peer_roles WHERE id='D1'", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(role, "manager");
        assert!(!route.scope.chat_root.join("core").exists());
    }
    #[test]
    fn owner_hook_reconciles_only_retained_incomplete_initial_intent_after_current_eligibility() {
        let (_temp, factory, request, registry) = owner_start_fixture();
        ready_owner_agent(&registry);
        factory.prepare_owner_start(&request, true).unwrap();
        let route = crate::native_communication_enrollment::retained_native_communication_route(
            &factory.root,
            &request.chat,
        )
        .unwrap()
        .unwrap();
        let marker = route
            .scope
            .chat_root
            .join("native-communication-initial-complete.json");
        std::fs::remove_file(&marker).unwrap();
        crate::communication::administer(
            &route.scope.database,
            &serde_json::json!({"action":"role","id":"D1","role":"manager"}),
        )
        .unwrap();
        crate::communication::administer(
            &route.scope.database,
            &serde_json::json!({"action":"state","id":"D1","state":"working","enabled":false}),
        )
        .unwrap();
        let before = crate::communication::administer(
            &route.scope.database,
            &serde_json::json!({"action":"inspect"}),
        )
        .unwrap();
        crate::agents::execute(
            &registry,
            &serde_json::to_vec(&serde_json::json!({"action":"enable","id":"D1","enabled":false}))
                .unwrap(),
        )
        .unwrap();
        assert!(factory.prepare_owner_start(&request, false).is_err());
        assert!(!marker.exists());
        assert_eq!(
            crate::communication::administer(
                &route.scope.database,
                &serde_json::json!({"action":"inspect"})
            )
            .unwrap(),
            before
        );
        crate::agents::execute(
            &registry,
            &serde_json::to_vec(&serde_json::json!({"action":"enable","id":"D1","enabled":true}))
                .unwrap(),
        )
        .unwrap();
        factory.prepare_owner_start(&request, false).unwrap();
        assert!(marker.exists());
        assert_eq!(
            crate::communication::administer(
                &route.scope.database,
                &serde_json::json!({"action":"inspect"})
            )
            .unwrap(),
            before
        );
        assert!(!route.scope.chat_root.join("core").exists());
    }
    #[test]
    fn stopped_pre_model_assignment_moves_by_epoch_without_rerouting_original_mail() {
        let (temp,factory,original,registry)=owner_start_fixture();ready_owner_agent(&registry);
        let metadata=temp.path().join("metadata");factory.bind_owner_registry(&metadata).unwrap();
        factory.prepare_owner_start(&original,true).unwrap();
        let authority=match factory.authority_for(&factory.selected_agent(&original).unwrap()).unwrap().unwrap(){NativeLaunchAuthority::Registered(a)=>a,_=>panic!("registered fixture")};
        let old_lease=authority.acquire(&original.chat,false).unwrap();
        let old_epoch=old_lease.receipt().lease_epoch.unwrap();
        let old_route=crate::native_communication_enrollment::retained_native_communication_route(&factory.root,&original.chat).unwrap().unwrap();
        let old_mail=std::fs::read(&old_route.scope.database).unwrap();
        let mut owner=OwnerUiRegistry::open(&metadata,&factory.root,"H1").unwrap();
        let next=owner.create_chat(NewChat{id:uuid::Uuid::new_v4().to_string(),name:"Explicit next owner Send".into(),host_id:"H1".into(),agent_id:"D1".into(),target:SelectTarget::General(original.chat.target.root().to_path_buf()),conversation_id:None,model:original.chat.model.clone(),created_ms:2}).unwrap();
        let app=factory.root.clone();let coordinator=NativeChatCoordinator::new("H1".into(),app.clone(),Arc::new(factory)).unwrap();
        let request=NativeChatWorkerStartRequest{chat:next.clone(),first_message:None,initial_request_id:Some(uuid::Uuid::new_v4().to_string()),queue_database:app.join("unopened-owner-queue.sqlite")};
        let reserved=coordinator.reserve_start(&next).unwrap();coordinator.prepare_owner_start(&reserved,&request,true).unwrap();
        let row=authority.inspect().unwrap();assert_eq!(row.chat_id.as_deref(),Some(next.id.as_str()));assert_eq!(row.lease_epoch,old_epoch+1);
        assert!(coordinator.snapshot(&next).unwrap().unwrap().preparing,"Prepared owner start fences lifecycle reconfiguration before its thread is registered");
        assert!(old_lease.release_on_terminal().is_err(),"Old worker cannot release the successor assignment");
        assert_eq!(std::fs::read(&old_route.scope.database).unwrap(),old_mail);
        let next_route=crate::native_communication_enrollment::retained_native_communication_route(&app,&next).unwrap().unwrap();
        assert_ne!(old_route.scope.database,next_route.scope.database);assert_ne!(old_route.scope.conversation_id,next_route.scope.conversation_id);
        assert!(!old_route.scope.chat_root.join("core").exists());assert!(!next_route.scope.chat_root.join("core").exists());
        coordinator.stop(&next).unwrap();assert!(!coordinator.snapshot(&next).unwrap().unwrap().preparing);
        let retry=coordinator.reserve_start(&original.chat).unwrap();coordinator.prepare_owner_start(&retry,&original,true).unwrap();
        assert_eq!(authority.inspect().unwrap().chat_id.as_deref(),Some(original.chat.id.as_str()));
        assert_eq!(authority.inspect().unwrap().lease_epoch,old_epoch+2);
        assert_eq!(std::fs::read(&old_route.scope.database).unwrap(),old_mail);
    }

}

#[cfg(all(test,windows))]
#[path="native_desktop_tools_startup_tests.rs"]
mod desktop_tool_revision_tests;

