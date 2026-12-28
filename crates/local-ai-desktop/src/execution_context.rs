//! Immutable desktop execution binding, independent of the inference connector.
//!
//! Project files are shared by agents on a host. Transient tool state belongs
//! to the conversation, while existing task/session IDs remain authoritative.
use crate::cumulative_agent_session::CumulativeAgentSessionScope;
use local_ai_core::{ConversationId, ProjectId};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use local_ai_core::tool_presentation::ToolPresentationSettings;
use thiserror::Error;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DesktopProjectTarget {
    Project {
        project_id: ProjectId,
        root: PathBuf,
    },
    /// General has an explicit host working directory and an internal index
    /// identity; it is not registered as an owner project.
    General {
        index_id: ProjectId,
        working_directory: PathBuf,
    },
}
impl DesktopProjectTarget {
    pub fn root(&self) -> &Path {
        match self {
            Self::Project { root, .. } => root,
            Self::General {
                working_directory, ..
            } => working_directory,
        }
    }
    pub const fn index_id(&self) -> ProjectId {
        match self {
            Self::Project { project_id, .. } => *project_id,
            Self::General { index_id, .. } => *index_id,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DesktopSessionPaths {
    root: PathBuf,
}
impl DesktopSessionPaths {
    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn owner_inputs(&self) -> PathBuf {
        self.root.join("owner-inputs")
    }
    pub fn attachments(&self) -> PathBuf {
        self.owner_inputs().join("attachments")
    }
    pub fn artifacts(&self) -> PathBuf {
        self.root.join("downloads")
    }
    pub fn draft_overlays(&self) -> PathBuf {
        self.root.join("draft-overlays")
    }
}

/// Construct once per opened chat. No field consults or changes process-global
/// environment, and changing the inference connector cannot change this root.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DesktopExecutionContext {
    host_id: String,
    agent_id: String,
    conversation_id: ConversationId,
    session: CumulativeAgentSessionScope,
    target: DesktopProjectTarget,
    desktop_state_root: PathBuf,
    platform_state_root: PathBuf,
    paths: DesktopSessionPaths,
    owned_chat_core: bool,
    owner_intent: Option<crate::owner_intent::DesktopOwnerIntent>,
    tool_presentation: Option<Arc<ToolPresentationSettings>>,
    skill_resources: Option<crate::skill_runtime_binding::SkillRuntimeBinding>,
    catalog_ranking: Option<crate::catalog_ranking_binding::CatalogRankingBinding>,
    session_policy: Option<crate::native_session_policy::NativeSessionPolicy>,
    thinking_policy: Option<crate::native_thinking_policy::NativeThinkingPolicy>,
    communication: Option<crate::communication::CommunicationBinding>,
    #[cfg(windows)]
    scoped_runtime_evidence_sha256: Option<local_ai_core::Sha256Digest>,
    #[cfg(windows)]
    scoped_runtime: Option<crate::native_scoped_runtime::NativeScopedRuntimeBinding>,
}

#[derive(Debug, Error)]
pub enum DesktopExecutionContextError {
    #[error("execution context identity is invalid")]
    InvalidIdentity,
    #[error("execution root must identify an existing absolute directory")]
    InvalidRoot,
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl DesktopExecutionContext {
    pub fn new(
        host_id: String,
        agent_id: String,
        conversation_id: ConversationId,
        session: CumulativeAgentSessionScope,
        mut target: DesktopProjectTarget,
        platform_state_root: &Path,
    ) -> Result<Self, DesktopExecutionContextError> {
        let agent = agent_id.as_bytes();
        if host_id.is_empty()
            || host_id.len() > 128
            || !host_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
            || !(2..=3).contains(&agent.len())
            || !agent[0].is_ascii_uppercase()
            || !agent[1..].iter().all(u8::is_ascii_digit)
            || !conversation_id.is_v7()
            || !session.owner_id.is_v7()
            || !session.workbench_id.is_v7()
            || !session.task_id.is_v7()
            || !session.plan_id.is_v7()
            || !session.node_id.is_v7()
            || session.plan_revision == 0
            || !target.index_id().is_v7()
        {
            return Err(DesktopExecutionContextError::InvalidIdentity);
        }
        let root = canonical_directory(target.root())?;
        match &mut target {
            DesktopProjectTarget::Project { root: selected, .. } => *selected = root,
            DesktopProjectTarget::General {
                working_directory, ..
            } => *working_directory = root,
        }
        let platform_state_root = canonical_directory(platform_state_root)?;
        let paths = DesktopSessionPaths {
            root: platform_state_root
                .join("tool-runtime")
                .join("chats")
                .join(conversation_id.to_string()),
        };
        Ok(Self {
            host_id,
            agent_id,
            conversation_id,
            session,
            target,
            desktop_state_root: platform_state_root.clone(),
            platform_state_root,
            paths,
            owned_chat_core: false,
            owner_intent: None,
            tool_presentation: None,
            skill_resources: None,
            catalog_ranking: None,
            session_policy: None,
            thinking_policy: None,
            communication: None,
            #[cfg(windows)]
            scoped_runtime_evidence_sha256: None,
            #[cfg(windows)]
            scoped_runtime: None,
        })
    }

    /// One desktop backend may run several chats concurrently. Each chat keeps
    /// its existing single-permit execution journal, while all agents still use
    /// the same selected project and app-level personal/knowledge library.
    /// Storage must already have been created by the native owner runtime;
    /// constructing a binding never creates a goal, database or project copy.
    #[allow(clippy::too_many_arguments)]
    pub fn for_owned_chat(
        host_id: String,
        agent_id: String,
        conversation_id: ConversationId,
        session: CumulativeAgentSessionScope,
        target: DesktopProjectTarget,
        desktop_state_root: &Path,
    ) -> Result<Self, DesktopExecutionContextError> {
        let desktop = private_directory(desktop_state_root)?;
        let expected_chat = desktop.join("tool-runtime/chats").join(conversation_id.to_string());
        let chat = private_directory(&expected_chat)?;
        let core = private_directory(&chat.join("core"))?;
        if chat != expected_chat || core != chat.join("core") {
            return Err(DesktopExecutionContextError::InvalidRoot);
        }
        let mut context = Self::new(host_id, agent_id, conversation_id, session, target, &core)?;
        context.desktop_state_root = desktop;
        context.paths.root = chat;
        context.owned_chat_core = true;
        context.thinking_policy = Some(crate::native_thinking_policy::NativeThinkingPolicy::inherited());
        context.session_policy = Some(crate::native_session_policy::NativeSessionPolicy::accepted());
        context.catalog_ranking = Some(crate::catalog_ranking_binding::CatalogRankingBinding::Disabled);
        context.skill_resources = Some(crate::skill_runtime_binding::SkillRuntimeBinding::Disabled);
        context.communication = Some(crate::communication::CommunicationBinding::Disabled);
        context.owner_intent = Some(crate::owner_intent::DesktopOwnerIntent::Ordinary);
        context.verify_roots()?;
        Ok(context)
    }
    /// Bind immutable presentation independently of host/project or inference.
    pub fn with_tool_presentation(mut self, settings: Arc<ToolPresentationSettings>) -> Self {
        self.tool_presentation = Some(settings);
        self
    }
    pub fn tool_presentation(&self) -> Option<&Arc<ToolPresentationSettings>> {
        self.tool_presentation.as_ref()
    }
    #[cfg(windows)]
    pub(crate) fn with_scoped_runtime_evidence(mut self, digest: local_ai_core::Sha256Digest) -> Self {
        self.scoped_runtime_evidence_sha256 = Some(digest);
        self
    }
    #[cfg(windows)]
    pub(crate) fn scoped_runtime_evidence_sha256(&self) -> Option<local_ai_core::Sha256Digest> {
        self.scoped_runtime_evidence_sha256
    }
    #[cfg(windows)]
    pub(crate) fn with_scoped_runtime(mut self, binding: crate::native_scoped_runtime::NativeScopedRuntimeBinding) -> Self {
        self.scoped_runtime = Some(binding);
        self
    }
    #[cfg(windows)]
    pub(crate) fn scoped_runtime(&self) -> Option<&crate::native_scoped_runtime::NativeScopedRuntimeBinding> {
        self.scoped_runtime.as_ref()
    }
    #[cfg(windows)]
    pub(crate) fn without_scoped_runtime(mut self) -> Self {
        self.scoped_runtime = None;
        self
    }
    pub fn with_skill_resources(mut self, resources: crate::skill_runtime_binding::SkillRuntimeBinding) -> Self {
        self.skill_resources = Some(resources);
        self
    }
    /// Only the authenticated owner entry path selects durable mode. Ordinary
    /// native chats never infer authorization from a previous model process.
    pub fn with_owner_intent(mut self, intent: crate::owner_intent::DesktopOwnerIntent) -> Self {
        self.owner_intent = Some(intent);
        self
    }
    pub fn owner_intent(&self) -> Option<crate::owner_intent::DesktopOwnerIntent> {
        self.owner_intent
    }
    pub fn skill_resources(&self) -> Option<&crate::skill_runtime_binding::SkillRuntimeBinding> {
        self.skill_resources.as_ref()
    }
    pub fn with_communication(mut self, binding: crate::communication::CommunicationBinding) -> Self {
        self.communication = Some(binding);
        self
    }
    pub fn communication(&self) -> Option<&crate::communication::CommunicationBinding> {
        self.communication.as_ref()
    }
    pub fn with_catalog_ranking(mut self, binding: crate::catalog_ranking_binding::CatalogRankingBinding) -> Self {
        self.catalog_ranking = Some(binding);
        self
    }
    pub fn catalog_ranking(&self) -> Option<&crate::catalog_ranking_binding::CatalogRankingBinding> {
        self.catalog_ranking.as_ref()
    }
    pub fn with_session_policy(mut self, policy: crate::native_session_policy::NativeSessionPolicy) -> Self {
        self.session_policy = Some(policy);
        self
    }
    pub fn session_policy(&self) -> Option<crate::native_session_policy::NativeSessionPolicy> {
        self.session_policy
    }
    pub fn with_thinking_policy(mut self, policy: crate::native_thinking_policy::NativeThinkingPolicy) -> Self {
        self.thinking_policy = Some(policy);
        self
    }
    pub fn thinking_policy(&self) -> Option<crate::native_thinking_policy::NativeThinkingPolicy> {
        self.thinking_policy
    }
    pub fn host_id(&self) -> &str {
        &self.host_id
    }
    pub fn agent_id(&self) -> &str {
        &self.agent_id
    }
    pub const fn conversation_id(&self) -> ConversationId {
        self.conversation_id
    }
    pub fn session(&self) -> &CumulativeAgentSessionScope {
        &self.session
    }
    pub fn target(&self) -> &DesktopProjectTarget {
        &self.target
    }
    pub fn paths(&self) -> &DesktopSessionPaths {
        &self.paths
    }
    pub fn platform_state_root(&self) -> &Path {
        &self.platform_state_root
    }
    /// Shared owner metadata/library root, distinct from a private chat journal.
    pub fn desktop_state_root(&self) -> &Path {
        &self.desktop_state_root
    }
    pub const fn uses_owned_chat_core(&self) -> bool {
        self.owned_chat_core
    }
    pub fn verify_roots(&self) -> Result<(), DesktopExecutionContextError> {
        if let Some(crate::skill_runtime_binding::SkillRuntimeBinding::Selected(resources)) = &self.skill_resources {
            resources.verify().map_err(|_|DesktopExecutionContextError::InvalidRoot)?;
            if resources.drafts().is_some_and(|root|root != self.paths.root.join("skill-drafts")) {
                return Err(DesktopExecutionContextError::InvalidRoot);
            }
        }
        if let Some(crate::communication::CommunicationBinding::Selected(resources)) = &self.communication {
            resources.verify_session(&self.agent_id,self.conversation_id)
                .map_err(|_|DesktopExecutionContextError::InvalidIdentity)?;
        }

        if canonical_directory(self.target.root())? != self.target.root()
            || canonical_directory(&self.platform_state_root)? != self.platform_state_root
            || canonical_directory(&self.desktop_state_root)? != self.desktop_state_root
        {
            return Err(DesktopExecutionContextError::InvalidRoot);
        }
        let expected_chat = self.desktop_state_root.join("tool-runtime/chats")
            .join(self.conversation_id.to_string());
        if self.paths.root != expected_chat
            || (self.owned_chat_core && (
                self.platform_state_root != expected_chat.join("core")
                || private_directory(&expected_chat)? != expected_chat
                || private_directory(&self.platform_state_root)? != self.platform_state_root
            ))
            || (!self.owned_chat_core && self.desktop_state_root != self.platform_state_root)
        {
            return Err(DesktopExecutionContextError::InvalidRoot);
        }
        Ok(())
    }
}
fn private_directory(path: &Path) -> Result<PathBuf, DesktopExecutionContextError> {
    let root = local_ai_host::filesystem::Root::open(path)
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    if !local_ai_host::private_fs::is_owner_private(root.path())? {
        return Err(DesktopExecutionContextError::InvalidRoot);
    }
    Ok(root.path().to_path_buf())
}
fn canonical_directory(path: &Path) -> Result<PathBuf, DesktopExecutionContextError> {
    if !path.is_absolute() || !path.is_dir() {
        return Err(DesktopExecutionContextError::InvalidRoot);
    }
    Ok(path.canonicalize()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use local_ai_core::{OwnerId, PlanId, PlanNodeId, Sha256Digest, TaskId, WorkbenchId};
    fn scope() -> CumulativeAgentSessionScope {
        CumulativeAgentSessionScope {
            owner_id: OwnerId::new(),
            workbench_id: WorkbenchId::new(),
            task_id: TaskId::new(),
            plan_id: PlanId::new(),
            plan_revision: 1,
            plan_integrity_sha256: Sha256Digest::hash(b"plan"),
            node_id: PlanNodeId::new(),
        }
    }
    #[test]
    fn skill_draft_selection_cannot_cross_chat_boundaries() {
        use crate::skill_runtime_binding::{SkillRuntimeBinding,SkillRuntimeResources};
        let state = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let context = DesktopExecutionContext::new("H1".into(),"D1".into(),ConversationId::new(),scope(),
            DesktopProjectTarget::General {index_id:ProjectId::new(), working_directory:project.path().to_path_buf()},state.path()).unwrap();
        let library=state.path().join("library");
        let foreign=state.path().join("foreign-chat-drafts");
        for path in [library.clone(),foreign.clone(),state.path().join("tool-runtime"),state.path().join("tool-runtime/chats"),context.paths.root.clone(),context.paths.root.join("skill-drafts")] {
            local_ai_host::private_fs::create_directory(&path).unwrap();
        }
        let library=library.canonicalize().unwrap();
        let foreign=foreign.canonicalize().unwrap();
        let wrong=SkillRuntimeResources::select(&library,Some(&foreign),None,true,true).unwrap();
        assert!(context.clone().with_skill_resources(SkillRuntimeBinding::Selected(Arc::new(wrong))).verify_roots().is_err());
        let own=context.paths.root.join("skill-drafts").canonicalize().unwrap();
        let selected=SkillRuntimeResources::select(&library,Some(&own),None,true,true).unwrap();
        context.with_skill_resources(SkillRuntimeBinding::Selected(Arc::new(selected))).verify_roots().unwrap();
    }
    #[test]
    fn agents_share_selected_files_but_not_chat_state() {
        let state = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join("shared.txt"), b"shared").unwrap();
        let target = DesktopProjectTarget::Project {
            project_id: ProjectId::new(),
            root: project.path().to_path_buf(),
        };
        let a = DesktopExecutionContext::new(
            "desktop".into(),
            "D1".into(),
            ConversationId::new(),
            scope(),
            target.clone(),
            state.path(),
        )
        .unwrap();
        let b = DesktopExecutionContext::new(
            "desktop".into(),
            "P91".into(),
            ConversationId::new(),
            scope(),
            target,
            state.path(),
        )
        .unwrap();
        assert_eq!(a.target().root(), b.target().root());
        assert_ne!(a.paths(), b.paths());
        assert!(!a.paths().root().exists());
        std::fs::write(a.target().root().join("shared.txt"), b"changed").unwrap();
        assert_eq!(
            std::fs::read(b.target().root().join("shared.txt")).unwrap(),
            b"changed"
        );
    }
    #[test]
    fn general_is_explicit_and_does_not_invent_a_project_folder() {
        let state = tempfile::tempdir().unwrap();
        let general = tempfile::tempdir().unwrap();
        let ctx = DesktopExecutionContext::new(
            "desktop".into(),
            "D1".into(),
            ConversationId::new(),
            scope(),
            DesktopProjectTarget::General {
                index_id: ProjectId::new(),
                working_directory: general.path().to_path_buf(),
            },
            state.path(),
        )
        .unwrap();
        assert_eq!(ctx.target().root(), general.path().canonicalize().unwrap());
        assert_eq!(std::fs::read_dir(general.path()).unwrap().count(), 0);
        ctx.verify_roots().unwrap();
    }
    #[test]
    fn invalid_ids_and_relative_roots_do_not_create_state() {
        let state = tempfile::tempdir().unwrap();
        assert!(
            DesktopExecutionContext::new(
                "desktop".into(),
                "../".into(),
                ConversationId::new(),
                scope(),
                DesktopProjectTarget::Project {
                    project_id: ProjectId::new(),
                    root: state.path().into()
                },
                state.path()
            )
            .is_err()
        );
        assert!(
            DesktopExecutionContext::new(
                "desktop".into(),
                "D1".into(),
                ConversationId::new(),
                scope(),
                DesktopProjectTarget::General {
                    index_id: ProjectId::new(),
                    working_directory: "relative".into()
                },
                state.path()
            )
            .is_err()
        );
        assert_eq!(std::fs::read_dir(state.path()).unwrap().count(), 0);
    }
}
