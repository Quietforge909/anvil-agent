//! Crash-safe first-message intake into the existing cumulative core.
//!
//! This journal retains the exact prepared core task request before any of its
//! conversation/inbox/task effects. It neither invents a plan nor initializes
//! the separate model-facing durable-goal control. Ordinary and durable owner
//! intent remain distinct selections owned by the authenticated desktop API.
use crate::{
    owner_ui_registry::{ChatRecord, ChatTarget, RecordState},
    platform::{CumulativePlatform, CumulativePlatformError},
};
use local_ai_core::Sha256Digest;
use local_ai_host::{
    filesystem::{OpenError, Root},
    private_fs,
};
use local_ai_tools::{
    AgentGoalPlanStartReceipt, AgentGoalPlanStartRequest, AgentWorkflowError, AgentWorkflowManager,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{self, Read, Write},
    path::Path,
};

const INTENT: &str = "native-owner-intake.json";
const SETTLED: &str = "native-owner-intake-settled.json";
const LOCK: &str = "native-owner-intake.lock";
const MAX_RECORD_BYTES: u64 = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum IntakeError {
    #[error("Native owner intake does not match this chat or its retained first request")]
    Binding,
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Workflow(#[from] AgentWorkflowError),
    #[error(transparent)]
    Platform(#[from] CumulativePlatformError),
}
type Result<T> = std::result::Result<T, IntakeError>;

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    version: u16,
    chat_id: String,
    request_id: String,
    execution_host_id: String,
    agent_id: String,
    target: ChatTarget,
    owner_durable_authorized: bool,
    request: AgentGoalPlanStartRequest,
}

/// A reference to the original initialization, never a current continuation
/// head. Resume still reads the existing core session/checkpoint evidence.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeOwnerIntakeReceipt {
    pub version: u16,
    pub chat_id: String,
    pub request_id: String,
    pub owner_durable_authorized: bool,
    pub intent_sha256: Sha256Digest,
    pub start: AgentGoalPlanStartReceipt,
}

/// The backend supplies an already prepared exact request, using its normal
/// owner intake/plan machinery. This function adds no model call or tool list.
/// Every restart reuses the same native message and internal work identities.
pub fn initialize_owned_chat(
    platform: &mut CumulativePlatform,
    chat_root: &Path,
    chat: &ChatRecord,
    request_id: &str,
    owner_durable_authorized: bool,
    request: &AgentGoalPlanStartRequest,
) -> Result<NativeOwnerIntakeReceipt> {
    let parsed = uuid::Uuid::parse_str(request_id).map_err(|_| IntakeError::Binding)?;
    if parsed.to_string() != request_id
        || chat.state != RecordState::Active
        || request.conversation_id != chat.conversation_id
        || request.project_id != chat.target.source_project_id()
        || request.approval.owner_id != platform.owner_authority().owner_id
        || platform.profile().state_root != chat_root.join("core")
        || chat_root.file_name().and_then(|n| n.to_str())
            != Some(chat.conversation_id.to_string().as_str())
        || !private_fs::is_owner_private(chat_root)?
    {
        return Err(IntakeError::Binding);
    }
    AgentWorkflowManager::validate_goal_plan_start(request, platform.evidence())?;
    let root = Root::open(chat_root).map_err(io::Error::other)?;
    let _lock = lock(&root)?;
    let intent = Intent {
        version: 1,
        chat_id: chat.id.clone(),
        request_id: request_id.into(),
        execution_host_id: chat.host_id.clone(),
        agent_id: chat.agent_id.clone(),
        target: chat.target.clone(),
        owner_durable_authorized,
        request: request.clone(),
    };
    let intent_bytes = serde_json::to_vec(&intent)?;
    if intent_bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(IntakeError::Binding);
    }
    match read::<Intent>(&root, INTENT)? {
        Some(retained) if retained != intent => return Err(IntakeError::Binding),
        Some(_) => {}
        None => publish_new(&root, INTENT, &intent_bytes)?,
    }
    let intent_sha256 = Sha256Digest::hash(&intent_bytes);
    // Re-enter the existing exact-replay-safe three-boundary operation. A
    // settled marker alone never substitutes for authoritative core state.
    let start = platform.start_owner_task(&intent.request)?;
    let receipt = NativeOwnerIntakeReceipt {
        version: 1,
        chat_id: chat.id.clone(),
        request_id: request_id.into(),
        owner_durable_authorized,
        intent_sha256,
        start,
    };
    match read::<NativeOwnerIntakeReceipt>(&root, SETTLED)? {
        Some(retained) if retained != receipt => return Err(IntakeError::Binding),
        Some(_) => {}
        None => publish_new(&root, SETTLED, &serde_json::to_vec(&receipt)?)?,
    }
    Ok(receipt)
}

fn read<T: serde::de::DeserializeOwned>(root: &Root, name: &str) -> Result<Option<T>> {
    let (mut file, state) = match root.open_read(name) {
        Ok(value) => value,
        Err(OpenError::Io(error)) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io::Error::other(error).into()),
    };
    if state.links != 1 || !private_fs::is_owner_private(&root.path().join(name))? {
        return Err(IntakeError::Binding);
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(IntakeError::Binding);
    }
    Ok(Some(serde_json::from_slice(&bytes)?))
}
fn lock(root: &Root) -> Result<File> {
    let file = match root.create_private_child(LOCK, false) {
        Ok(file) => {
            file.sync_all()?;
            private_fs::sync_directory(root.path())?;
            file
        }
        Err(OpenError::Io(error)) if error.kind() == io::ErrorKind::AlreadyExists => {
            let (file, state) = root.open_read(LOCK).map_err(io::Error::other)?;
            if state.links != 1 || !private_fs::is_owner_private(&root.path().join(LOCK))? {
                return Err(IntakeError::Binding);
            }
            file
        }
        Err(error) => return Err(io::Error::other(error).into()),
    };
    file.lock()?;
    Ok(file)
}
fn publish_new(root: &Root, name: &str, bytes: &[u8]) -> Result<()> {
    let stage = format!(".native-intake-{}.pending", uuid::Uuid::now_v7());
    let result = (|| -> Result<()> {
        let mut file = root
            .create_private_child(&stage, false)
            .map_err(io::Error::other)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        root.rename_child_no_replace(&stage, name)
            .map_err(io::Error::other)?;
        private_fs::sync_directory(root.path())?;
        Ok(())
    })();
    if result.is_err() {
        let _ = root.remove_child(&stage);
    }
    result
}

#[cfg(test)]
pub(crate) mod tests {
    use super::IntakeError;
    use super::*;
    use crate::owner_ui_registry::{NewChat, OwnerUiRegistry, SelectTarget};
    use local_ai_core::*;
    use local_ai_memory::PlanNodeKind;
    use local_ai_tools::{AgentGoalPlanProposal, AgentPlanNodeBindings, AgentPlanNodeProposal};
    use std::{collections::BTreeMap, path::PathBuf};

    pub(crate) struct Fixture {
        pub(crate) platform: Option<CumulativePlatform>,
        pub(crate) config: PlatformConfig,
        pub(crate) chat_root: PathBuf,
        pub(crate) source: PathBuf,
        pub(crate) chat: ChatRecord,
        pub(crate) request: AgentGoalPlanStartRequest,
        pub(crate) request_id: String,
        _temporary: tempfile::TempDir,
    }
    impl Fixture {
        pub(crate) fn platform(&self) -> &CumulativePlatform {
            self.platform.as_ref().unwrap()
        }
        pub(crate) fn initialize(&mut self, durable: bool) -> Result<NativeOwnerIntakeReceipt> {
            initialize_owned_chat(
                self.platform.as_mut().unwrap(),
                &self.chat_root,
                &self.chat,
                &self.request_id,
                durable,
                &self.request,
            )
        }
        pub(crate) fn reopen(&mut self) {
            drop(self.platform.take());
            self.platform = Some(
                CumulativePlatform::open_owner_monitored(&self.config, 1_800_000_000_010).unwrap(),
            );
        }
        pub(crate) fn message_count(&self) -> i64 {
            let db = rusqlite::Connection::open_with_flags(
                &self.platform().layout().memory,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            db.query_row("SELECT COUNT(*) FROM messages", [], |row| row.get(0))
                .unwrap()
        }
    }
    pub(crate) fn fixture() -> Fixture {
        fixture_with_project(false)
    }
    pub(crate) fn fixture_with_project(project: bool) -> Fixture {
        static VERIFIER: std::sync::OnceLock<Sha256Digest> = std::sync::OnceLock::new();
        let temporary = tempfile::tempdir().unwrap();
        let app = temporary.path().join("desktop");
        let metadata = temporary.path().join("registry");
        let source = temporary.path().join("owner-files");
        for path in [&app, &metadata, &source] {
            private_fs::create_directory(path).unwrap();
        }
        std::fs::write(source.join("owner.txt"), b"unaltered owner file\n").unwrap();
        let mut registry = OwnerUiRegistry::open(&metadata, &app, "H1").unwrap();
        let target = if project {
            let project = registry.create_project(crate::owner_ui_registry::NewProject {
                id: uuid::Uuid::new_v4().to_string(),host_id:"H1".into(),
                name:"Prompt project fixture".into(),root:source.clone(),source_project_id:None,
            }).unwrap();
            SelectTarget::Project(project.id)
        } else { SelectTarget::General(source.clone()) };
        let chat = registry
            .create_chat(NewChat {
                id: uuid::Uuid::new_v4().to_string(),
                name: "Native ordinary intake".into(),
                host_id: "H1".into(),
                agent_id: "D1".into(),
                target,
                model: None,
                conversation_id: Some(ConversationId::new()),
                created_ms: 1_800_000_000_000,
            })
            .unwrap();
        let chat_root = registry.chat_resource_root(&chat.id).unwrap();
        for path in [
            app.join("tool-runtime"),
            app.join("tool-runtime/chats"),
            chat_root.clone(),
            chat_root.join("core"),
        ] {
            private_fs::create_directory(&path).unwrap();
        }
        let config = PlatformConfig {
            format_version: 1,
            operation: OperationConfig {
                offline_by_default: true,
                automatic_cloud_fallback: false,
            },
            state: StateConfig {
                directory: chat_root.join("core").canonicalize().unwrap(),
            },
            controller: ControllerConfig {
                sqlite_busy_timeout_ms: 5_000,
                max_event_json_bytes: 1024 * 1024,
                max_evidence_bytes: 1024 * 1024 * 1024,
            },
        };
        let platform =
            CumulativePlatform::open_owner_monitored(&config, 1_800_000_000_000).unwrap();
        let prompt = "Answer this ordinary owner message with the complete platform.";
        let proposal = AgentGoalPlanProposal {
            immutable_objective: prompt.into(),
            success_criteria: vec!["Respond to the actual owner request.".into()],
            constraints: vec![],
            non_goals: vec![],
            plan_reason: "Retain initial internal chat work state.".into(),
            nodes: vec![AgentPlanNodeProposal {
                label: "owner-request".into(),
                parent_label: None,
                dependency_labels: vec![],
                kind: PlanNodeKind::Task,
                objective: prompt.into(),
                editable_scope: vec![".".into()],
                expected_artifacts: vec![],
                verification_keys: vec!["answer".into()],
                capability_requirements: vec!["file.read".into()],
                tool_focus: None,
                resource_requirements: vec!["cpu".into()],
            }],
        };
        let approval = AgentWorkflowManager::goal_plan_approval_proposal(
            platform.owner_authority().owner_id,
            prompt,
            &proposal,
            EventId::new(),
            *VERIFIER.get_or_init(|| {
                Sha256Digest::hash(&std::fs::read(std::env::current_exe().unwrap()).unwrap())
            }),
            1_800_000_000_002,
        )
        .unwrap();
        let approval_sha = platform
            .retain_goal_plan_approval(&approval)
            .unwrap()
            .sha256;
        let request = AgentGoalPlanStartRequest {
            conversation_id: chat.conversation_id,
            initial_branch_id: BranchId::new(),
            source_message_id: MessageId::new(),
            inbox_entry_id: InboxEntryId::new(),
            task_id: TaskId::new(),
            goal_id: GoalId::new(),
            plan_id: PlanId::new(),
            disposition_id: DispositionId::new(),
            plan_event_id: EventId::new(),
            profile_id: Some(ProfileId::new()),
            project_id: chat.target.source_project_id(),
            owner_prompt: prompt.into(),
            proposal,
            node_bindings: AgentPlanNodeBindings {
                by_label: BTreeMap::from([("owner-request".into(), PlanNodeId::new())]),
            },
            approval,
            approval_evidence_sha256: approval_sha,
            owner_iana_zone: "America/Phoenix".into(),
            session_started_at_ms: 1_800_000_000_000,
            prompt_occurred_at_ms: 1_800_000_000_001,
        };
        Fixture {
            platform: Some(platform),
            config,
            chat_root,
            source,
            chat,
            request,
            request_id: uuid::Uuid::new_v4().to_string(),
            _temporary: temporary,
        }
    }

    #[test]
    fn ordinary_intake_reopens_and_replays_exactly_without_creating_a_model_goal_or_project_files()
    {
        let mut f = fixture();
        let first = f.initialize(false).unwrap();
        assert_eq!(f.message_count(), 1);
        assert!(!first.owner_durable_authorized);
        assert!(
            !f.platform()
                .layout()
                .agent_workflows
                .join("goal-control.db")
                .exists()
        );
        let intent = std::fs::read(f.chat_root.join(INTENT)).unwrap();
        f.reopen();
        assert_eq!(f.initialize(false).unwrap(), first);
        assert_eq!(f.message_count(), 1);
        assert_eq!(std::fs::read(f.chat_root.join(INTENT)).unwrap(), intent);
        assert_eq!(
            std::fs::read(f.source.join("owner.txt")).unwrap(),
            b"unaltered owner file\n"
        );
        assert_eq!(std::fs::read_dir(&f.source).unwrap().count(), 1);
    }

    #[test]
    fn a_missing_settlement_after_core_effects_recovers_the_same_message_and_task() {
        let mut f = fixture();
        let before = f.initialize(false).unwrap();
        std::fs::remove_file(f.chat_root.join(SETTLED)).unwrap();
        f.reopen();
        assert_eq!(f.initialize(false).unwrap(), before);
        assert_eq!(f.message_count(), 1);
        assert_eq!(
            f.platform()
                .memory()
                .message(f.request.source_message_id)
                .unwrap()
                .content,
            f.request.owner_prompt
        );
        assert!(f.chat_root.join(SETTLED).is_file());
    }

    #[test]
    fn mismatched_requests_or_durable_mode_cannot_reinterpret_a_retained_ordinary_message() {
        let mut f = fixture();
        let before = f.initialize(false).unwrap();
        assert!(matches!(f.initialize(true), Err(IntakeError::Binding)));
        f.request_id = uuid::Uuid::new_v4().to_string();
        assert!(matches!(f.initialize(false), Err(IntakeError::Binding)));
        assert_eq!(f.message_count(), 1);
        assert_eq!(
            read::<NativeOwnerIntakeReceipt>(&Root::open(&f.chat_root).unwrap(), SETTLED).unwrap(),
            Some(before)
        );
    }

    #[test]
    fn invalid_prepared_request_is_rejected_before_an_intent_or_core_message_is_written() {
        let mut f = fixture();
        f.request.approval_evidence_sha256 = Sha256Digest::hash(b"unavailable approval");
        assert!(matches!(f.initialize(false), Err(IntakeError::Workflow(_))));
        assert!(!f.chat_root.join(INTENT).exists());
        assert!(!f.chat_root.join(LOCK).exists());
        assert_eq!(f.message_count(), 0);
    }
    #[test]
    fn missing_logical_owner_profile_is_rejected_before_retaining_an_unusable_intent() {
        let mut f = fixture();
        f.request.profile_id = None;
        assert!(matches!(f.initialize(false), Err(IntakeError::Workflow(_))));
        assert!(!f.chat_root.join(INTENT).exists());
        assert!(!f.chat_root.join(LOCK).exists());
        assert_eq!(f.message_count(), 0);
    }
    #[test]
    fn actual_core_plan_limits_are_checked_before_a_recovery_intent_is_retained() {
        let mut f = fixture();
        f.request.proposal.nodes[0].tool_focus = Some(local_ai_memory::PlanToolFocus {
            preferred_tools: vec![
                "file.read".into(),
                "file.write".into(),
                "process.run".into(),
                "process.job".into(),
            ],
            allow_additional_tool_requests: true,
            reason: "Exercise the existing core focus-size bound.".into(),
        });
        let old = &f.request.approval;
        f.request.approval = AgentWorkflowManager::goal_plan_approval_proposal(
            old.owner_id,
            &f.request.owner_prompt,
            &f.request.proposal,
            old.authorization_event_id,
            old.verifier_identity_sha256,
            old.approved_at_ms,
        )
        .unwrap();
        f.request.approval_evidence_sha256 = f
            .platform()
            .retain_goal_plan_approval(&f.request.approval)
            .unwrap()
            .sha256;
        assert!(matches!(f.initialize(false), Err(IntakeError::Workflow(_))));
        assert!(!f.chat_root.join(INTENT).exists());
        assert!(!f.chat_root.join(LOCK).exists());
        assert_eq!(f.message_count(), 0);
    }
}
