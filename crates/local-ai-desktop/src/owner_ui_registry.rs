//! Owner-facing metadata only. Messages, goals, queues and execution receipts
//! remain in their existing core stores. Reading/selecting never starts a run.
#[path="owner_ui_client_state.rs"]
mod client_state;
pub use client_state::{ClientStatePacket,ClientStateRecord};
use crate::cumulative_agent_session::CumulativeAgentSessionScope;
use local_ai_core::{ConversationId, ProjectId};
use local_ai_host::{filesystem::Root, private_fs};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    path::{Component, Path, PathBuf},
    time::Duration,
};

#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error("Invalid owner UI metadata or native path binding")]
    Invalid,
    #[error("Owner UI record not found")]
    NotFound,
    #[error("Owner UI identity/revision collision")]
    Conflict,
    #[error("Deleted owner UI identities cannot be resurrected by discovery")]
    Deleted,
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}
type Result<T> = std::result::Result<T, RegistryError>;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordState {
    Active,
    Archived,
    Deleted,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectRecord {
    pub id: String,
    pub short_id: String,
    pub host_id: String,
    pub name: String,
    pub root: PathBuf,
    /// Allocated stable identity, not a claim that core indexing has run.
    pub source_project_id: ProjectId,
    pub revision: u64,
    pub state: RecordState,
}

pub struct NewProject {
    pub id: String,
    pub host_id: String,
    pub name: String,
    pub root: PathBuf,
    pub source_project_id: Option<ProjectId>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChatTarget {
    Project {
        project_id: String,
        project_revision: u64,
        source_project_id: ProjectId,
        root: PathBuf,
    },
    General {
        working_directory: PathBuf,
        index_id: ProjectId,
    },
}
impl ChatTarget {
    pub fn root(&self) -> &Path {
        match self {
            Self::Project { root, .. } => root,
            Self::General {
                working_directory, ..
            } => working_directory,
        }
    }
    /// Core index identity is stable even for General, which is not an owner project.
    pub fn index_id(&self) -> ProjectId {
        match self {
            Self::Project {
                source_project_id, ..
            } => *source_project_id,
            Self::General { index_id, .. } => *index_id,
        }
    }
    pub fn source_project_id(&self) -> Option<ProjectId> {
        match self {
            Self::Project {
                source_project_id, ..
            } => Some(*source_project_id),
            Self::General { .. } => None,
        }
    }
}

pub enum SelectTarget {
    Project(String),
    General(PathBuf),
    /// Imported core General state keeps its existing internal index identity.
    ExistingGeneral {
        working_directory: PathBuf,
        index_id: ProjectId,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelProfileReference {
    pub profile_id: String,
    pub context_tokens: u32,
    /// Retained profile/manifest reference; registry does not synthesize settings.
    pub manifest_sha256: Option<local_ai_core::Sha256Digest>,
}

/// An authenticated owner choice. It is never inferred from the model host's
/// OS or from the privileged mode of an installation template.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerAccessMode {
    Limited,
    Full,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum OwnerThinkingEffort {
    #[serde(rename = "medium")]
    Medium,
    #[serde(rename = "high")]
    High,
    #[serde(rename = "xhigh", alias = "max")]
    XHigh,
}

/// Unset fields inherit the owner's selected desktop defaults. These are saved
/// choices, not a claim that a pending model/tool action changed settings.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChatPreferences {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<OwnerAccessMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking_effort: Option<OwnerThinkingEffort>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CoreBinding {
    pub conversation_id: ConversationId,
    pub source_project_id: Option<ProjectId>,
    pub session: Option<CumulativeAgentSessionScope>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChatRecord {
    pub id: String,
    pub short_id: String,
    pub name: String,
    pub host_id: String,
    pub agent_id: String,
    pub conversation_id: ConversationId,
    pub target: ChatTarget,
    pub model: Option<ModelProfileReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferences: Option<ChatPreferences>,
    pub core_binding: Option<CoreBinding>,
    pub created_ms: i64,
    pub last_user_send_ms: Option<i64>,
    /// Commit order is independent of wall-clock adjustments or AI activity.
    pub last_user_send_sequence: Option<u64>,
    pub revision: u64,
    pub state: RecordState,
}

pub struct NewChat {
    pub id: String,
    pub name: String,
    pub host_id: String,
    pub agent_id: String,
    pub target: SelectTarget,
    pub conversation_id: Option<ConversationId>,
    pub model: Option<ModelProfileReference>,
    pub created_ms: i64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnedResourceKind {
    OwnerInputs,
    Attachments,
    AttachmentUploads,
    Downloads,
    DraftOverlays,
    Artifacts,
    StreamEvidence,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedChatResource {
    pub kind: OwnedResourceKind,
    pub path: PathBuf,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CleanupLink {
    TeamMembership { team_id: String },
    CommunicationPeer { peer_id: String },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChatCleanupPlan {
    pub chat_id: String,
    pub conversation_id: ConversationId,
    pub chat_resource_root: PathBuf,
    pub queue_chat_id: String,
    pub core_binding: Option<CoreBinding>,
    pub resources: Vec<OwnedChatResource>,
    pub links: Vec<CleanupLink>,
    pub cleanup_completed: bool,
    pub owner_project_files_deleted: bool,
    pub personal_memory_deleted: bool,
}

pub struct OwnerUiRegistry {
    db: Connection,
    _registry: Root,
    platform: Root,
    host_id: String,
}

impl OwnerUiRegistry {
    pub(crate) fn directory(&self) -> &Path { self._registry.path() }
    /// Both roots are explicit, existing canonical owner-private directories.
    /// Host ID is the executing desktop host, never an inference-pod identity.
    pub fn open(registry_root: &Path, platform_state_root: &Path, host_id: &str) -> Result<Self> {
        identity(host_id)?;
        let registry = private_root(registry_root)?;
        let platform = private_root(platform_state_root)?;
        let path = registry.path().join("owner-ui.sqlite3");
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if !metadata.is_file()
                    || metadata.file_type().is_symlink()
                    || !private_fs::is_owner_private(&path)?
                {
                    return Err(RegistryError::Invalid);
                }
                let (_, state) = registry
                    .open_read("owner-ui.sqlite3")
                    .map_err(io::Error::other)?;
                if state.links != 1 {
                    return Err(RegistryError::Invalid);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                registry
                    .create_private_child("owner-ui.sqlite3", false)
                    .map_err(io::Error::other)?
                    .sync_all()?;
            }
            Err(error) => return Err(error.into()),
        }
        let mut db = Connection::open(&path)?;
        db.busy_timeout(Duration::from_secs(5))?;
        db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;
            CREATE TABLE IF NOT EXISTS client_state(host TEXT PRIMARY KEY,revision INTEGER NOT NULL,packet TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS registry_identity(name TEXT PRIMARY KEY,value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS aliases(ordinal INTEGER PRIMARY KEY AUTOINCREMENT,kind TEXT NOT NULL,identity TEXT NOT NULL,UNIQUE(kind,identity));
            CREATE TABLE IF NOT EXISTS projects(host TEXT NOT NULL,id TEXT NOT NULL,record TEXT NOT NULL,PRIMARY KEY(host,id));
            CREATE TABLE IF NOT EXISTS chats(id TEXT PRIMARY KEY,conversation TEXT NOT NULL UNIQUE,record TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS sends(sequence INTEGER PRIMARY KEY AUTOINCREMENT,request_id TEXT NOT NULL UNIQUE,chat TEXT NOT NULL,received_ms INTEGER NOT NULL,FOREIGN KEY(chat) REFERENCES chats(id));
            CREATE TABLE IF NOT EXISTS owned_resources(chat TEXT NOT NULL,kind TEXT NOT NULL,path TEXT NOT NULL,PRIMARY KEY(chat,kind,path),FOREIGN KEY(chat) REFERENCES chats(id));
            CREATE TABLE IF NOT EXISTS cleanup_links(chat TEXT NOT NULL,record TEXT NOT NULL,PRIMARY KEY(chat,record),FOREIGN KEY(chat) REFERENCES chats(id));")?;
        // A registry cannot silently retarget resource cleanup to another host/root.
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (name, value) in [
            ("schema", "local-ai.owner-ui-registry.v1".to_owned()),
            ("host_id", host_id.to_owned()),
            ("platform_root", path_text(platform.path())?),
        ] {
            let old: Option<String> = tx
                .query_row(
                    "SELECT value FROM registry_identity WHERE name=?",
                    [name],
                    |r| r.get(0),
                )
                .optional()?;
            if old.as_ref().is_some_and(|old| old != &value) {
                return Err(RegistryError::Conflict);
            }
            tx.execute(
                "INSERT OR IGNORE INTO registry_identity VALUES(?,?)",
                params![name, value],
            )?;
        }
        tx.commit()?;
        Ok(Self {
            db,
            _registry: registry,
            platform,
            host_id: host_id.into(),
        })
    }

    pub fn project(&self, id: &str) -> Result<ProjectRecord> {
        let raw: Option<String> = self
            .db
            .query_row(
                "SELECT record FROM projects WHERE host=? AND id=?",
                params![self.host_id, id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(serde_json::from_str(&raw.ok_or(RegistryError::NotFound)?)?)
    }
    pub fn projects(&self, include_retired: bool) -> Result<Vec<ProjectRecord>> {
        let mut q = self
            .db
            .prepare("SELECT record FROM projects WHERE host=? ORDER BY id")?;
        let mut out = Vec::new();
        for row in q.query_map([&self.host_id], |r| r.get::<_, String>(0))? {
            let item: ProjectRecord = serde_json::from_str(&row?)?;
            if include_retired || item.state == RecordState::Active {
                out.push(item);
            }
        }
        Ok(out)
    }
    pub fn create_project(&mut self, request: NewProject) -> Result<ProjectRecord> {
        self.host(&request.host_id)?;
        text(&request.id, 192)?;
        text(&request.name, 192)?;
        if request.id == "General" {
            return Err(RegistryError::Invalid);
        }
        let pinned = canonical_root(&request.root)?;
        if let Some(existing) = match self.project(&request.id) {
            Ok(record) => Some(record),
            Err(RegistryError::NotFound) => None,
            Err(error) => return Err(error),
        } {
            if existing.state == RecordState::Deleted {
                return Err(RegistryError::Deleted);
            }
            if existing.name == request.name
                && existing.root == pinned.path()
                && request
                    .source_project_id
                    .is_none_or(|id| id == existing.source_project_id)
            {
                return Ok(existing);
            }
            return Err(RegistryError::Conflict);
        }
        let source = request.source_project_id.unwrap_or_default();
        if !source.is_v7() {
            return Err(RegistryError::Invalid);
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        {
            let mut rows = tx.prepare("SELECT record FROM projects WHERE host=?")?;
            for raw in rows.query_map([&self.host_id], |r| r.get::<_, String>(0))? {
                let other: ProjectRecord = serde_json::from_str(&raw?)?;
                if other.source_project_id == source
                    || (other.state == RecordState::Active && other.root == pinned.path())
                {
                    return Err(RegistryError::Conflict);
                }
            }
        }
        let short_id = alias(&tx, "project", &request.id, 'P')?;
        let record = ProjectRecord {
            id: request.id,
            short_id,
            host_id: self.host_id.clone(),
            name: request.name,
            root: pinned.path().to_path_buf(),
            source_project_id: source,
            revision: 1,
            state: RecordState::Active,
        };
        tx.execute(
            "INSERT INTO projects VALUES(?,?,?)",
            params![record.host_id, record.id, serde_json::to_string(&record)?],
        )?;
        tx.commit()?;
        Ok(record)
    }
    pub fn update_project(
        &mut self,
        id: &str,
        revision: u64,
        name: &str,
        root: &Path,
    ) -> Result<ProjectRecord> {
        text(name, 192)?;
        let pinned = canonical_root(root)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut record = load_project(&tx, &self.host_id, id)?;
        editable(record.state, record.revision, revision)?;
        {
            let mut rows = tx.prepare("SELECT record FROM projects WHERE host=? AND id<>?")?;
            for raw in rows.query_map(params![self.host_id, id], |r| r.get::<_, String>(0))? {
                let other: ProjectRecord = serde_json::from_str(&raw?)?;
                if other.state == RecordState::Active && other.root == pinned.path() {
                    return Err(RegistryError::Conflict);
                }
            }
        }
        record.name = name.into();
        record.root = pinned.path().into();
        record.revision += 1;
        tx.execute(
            "UPDATE projects SET record=? WHERE host=? AND id=?",
            params![serde_json::to_string(&record)?, self.host_id, id],
        )?;
        tx.commit()?;
        Ok(record)
    }
    pub fn retire_project(&mut self, id: &str, revision: u64) -> Result<ProjectRecord> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut record = load_project(&tx, &self.host_id, id)?;
        if record.state != RecordState::Deleted {
            editable(record.state, record.revision, revision)?;
            record.state = RecordState::Deleted;
            record.revision += 1;
        }
        tx.execute(
            "UPDATE projects SET record=? WHERE host=? AND id=?",
            params![serde_json::to_string(&record)?, self.host_id, id],
        )?;
        tx.commit()?;
        Ok(record)
    }
    pub fn chat(&self, id: &str) -> Result<ChatRecord> {
        load_chat(&self.db, id)
    }
    pub fn chats(&self, include_retired: bool) -> Result<Vec<ChatRecord>> {
        let mut q = self.db.prepare("SELECT record FROM chats")?;
        let mut out = Vec::new();
        for row in q.query_map([], |r| r.get::<_, String>(0))? {
            let chat: ChatRecord = serde_json::from_str(&row?)?;
            if include_retired || chat.state == RecordState::Active {
                out.push(chat);
            }
        }
        // Only committed owner-send order participates. Selection, response,
        // stream activity and metadata edits never change this ordering key.
        out.sort_by(|a, b| {
            b.last_user_send_sequence
                .cmp(&a.last_user_send_sequence)
                .then_with(|| b.created_ms.cmp(&a.created_ms))
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(out)
    }
    pub fn create_chat(&mut self, request: NewChat) -> Result<ChatRecord> {
        self.host(&request.host_id)?;
        identity(&request.id)?;
        text(&request.name, 192)?;
        validate_agent_id(&request.agent_id)?;
        model(request.model.as_ref())?;
        if request.created_ms < 0 {
            return Err(RegistryError::Invalid);
        }
        let existing = match self.chat(&request.id) {
            Ok(record) => Some(record),
            Err(RegistryError::NotFound) => None,
            Err(error) => return Err(error),
        };
        if existing
            .as_ref()
            .is_some_and(|chat| chat.state == RecordState::Deleted)
        {
            return Err(RegistryError::Deleted);
        }
        let target = match request.target {
            SelectTarget::Project(id) => {
                let p = self.project(&id)?;
                if p.state != RecordState::Active {
                    return Err(RegistryError::Deleted);
                }
                let pin = canonical_root(&p.root)?;
                ChatTarget::Project {
                    project_id: p.id,
                    project_revision: p.revision,
                    source_project_id: p.source_project_id,
                    root: pin.path().into(),
                }
            }
            SelectTarget::General(path) => ChatTarget::General {
                working_directory: canonical_root(&path)?.path().into(),
                index_id: existing
                    .as_ref()
                    .and_then(|chat| match chat.target {
                        ChatTarget::General { index_id, .. } => Some(index_id),
                        _ => None,
                    })
                    .unwrap_or_default(),
            },
            SelectTarget::ExistingGeneral {
                working_directory,
                index_id,
            } => {
                if !index_id.is_v7() {
                    return Err(RegistryError::Invalid);
                }
                ChatTarget::General {
                    working_directory: canonical_root(&working_directory)?.path().into(),
                    index_id,
                }
            }
        };
        if let Some(existing) = existing {
            if existing.state == RecordState::Deleted {
                return Err(RegistryError::Deleted);
            }
            if existing.name == request.name
                && existing.host_id == request.host_id
                && existing.agent_id == request.agent_id
                && existing.target == target
                && existing.model == request.model
                && existing.created_ms == request.created_ms
                && request
                    .conversation_id
                    .is_none_or(|id| id == existing.conversation_id)
            {
                return Ok(existing);
            }
            return Err(RegistryError::Conflict);
        }
        let conversation = request.conversation_id.unwrap_or_default();
        if !conversation.is_v7() {
            return Err(RegistryError::Invalid);
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if tx
            .query_row(
                "SELECT id FROM chats WHERE conversation=?",
                [conversation.to_string()],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .is_some()
        {
            return Err(RegistryError::Conflict);
        }
        let record = ChatRecord {
            id: request.id.clone(),
            short_id: alias(&tx, "chat", &request.id, 'C')?,
            name: request.name,
            host_id: self.host_id.clone(),
            agent_id: request.agent_id,
            conversation_id: conversation,
            target,
            model: request.model,
            preferences: None,
            core_binding: None,
            created_ms: request.created_ms,
            last_user_send_ms: None,
            last_user_send_sequence: None,
            revision: 1,
            state: RecordState::Active,
        };
        tx.execute(
            "INSERT INTO chats VALUES(?,?,?)",
            params![
                record.id,
                conversation.to_string(),
                serde_json::to_string(&record)?
            ],
        )?;
        tx.commit()?;
        Ok(record)
    }
    pub fn rename_chat(&mut self, id: &str, revision: u64, name: &str) -> Result<ChatRecord> {
        text(name, 192)?;
        self.edit_chat(id, revision, |chat| {
            chat.name = name.into();
            Ok(())
        })
    }

    pub fn set_chat_preferences(
        &mut self, id: &str, revision: u64, preferences: Option<ChatPreferences>,
    ) -> Result<ChatRecord> {
        self.edit_chat(id, revision, |chat| {
            chat.preferences = preferences;
            Ok(())
        })
    }
    pub fn set_chat_model(
        &mut self,
        id: &str,
        revision: u64,
        agent_id: &str,
        reference: ModelProfileReference,
    ) -> Result<ChatRecord> {
        validate_agent_id(agent_id)?;
        model(Some(&reference))?;
        self.edit_chat(id, revision, |chat| {
            chat.agent_id = agent_id.into();
            chat.model = Some(reference);
            Ok(())
        })
    }
    pub fn archive_chat(&mut self, id: &str, revision: u64, archived: bool) -> Result<ChatRecord> {
        self.edit_chat(id, revision, |chat| {
            chat.state = if archived {
                RecordState::Archived
            } else {
                RecordState::Active
            };
            Ok(())
        })
    }
    pub fn bind_existing_core(
        &mut self,
        id: &str,
        revision: u64,
        binding: CoreBinding,
    ) -> Result<ChatRecord> {
        self.edit_chat(id, revision, |chat| {
            if binding.conversation_id != chat.conversation_id
                || binding.source_project_id != chat.target.source_project_id()
            {
                return Err(RegistryError::Conflict);
            }
            if chat
                .core_binding
                .as_ref()
                .is_some_and(|old| old.session.is_some())
                && binding.session.is_none()
            {
                return Err(RegistryError::Conflict);
            }
            if let Some(scope) = &binding.session {
                if !scope.owner_id.is_v7()
                    || !scope.workbench_id.is_v7()
                    || !scope.task_id.is_v7()
                    || !scope.plan_id.is_v7()
                    || !scope.node_id.is_v7()
                    || scope.plan_revision == 0
                {
                    return Err(RegistryError::Invalid);
                }
                if let Some(previous) = chat.core_binding.as_ref().and_then(|b| b.session.as_ref())
                {
                    if previous.owner_id != scope.owner_id
                        || previous.workbench_id != scope.workbench_id
                        || previous.task_id != scope.task_id
                        || (previous.plan_id == scope.plan_id
                            && previous.plan_revision > scope.plan_revision)
                    {
                        return Err(RegistryError::Conflict);
                    }
                }
            }
            chat.core_binding = Some(binding);
            Ok(())
        })
    }
    pub fn record_user_send(
        &mut self,
        id: &str,
        request_id: &str,
        received_ms: i64,
    ) -> Result<ChatRecord> {
        identity(request_id)?;
        if received_ms < 0 {
            return Err(RegistryError::Invalid);
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut chat = load_chat(&tx, id)?;
        if chat.state != RecordState::Active {
            return Err(RegistryError::Deleted);
        }
        let old: Option<(String, i64)> = tx
            .query_row(
                "SELECT chat,received_ms FROM sends WHERE request_id=?",
                [request_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((owner, time)) = old {
            if owner != id || time != received_ms {
                return Err(RegistryError::Conflict);
            }
            return Ok(chat);
        }
        tx.execute(
            "INSERT INTO sends(request_id,chat,received_ms) VALUES(?,?,?)",
            params![request_id, id, received_ms],
        )?;
        chat.last_user_send_sequence =
            Some(u64::try_from(tx.last_insert_rowid()).map_err(|_| RegistryError::Invalid)?);
        chat.last_user_send_ms = Some(
            chat.last_user_send_ms
                .map_or(received_ms, |old| old.max(received_ms)),
        );
        chat.revision += 1;
        save_chat(&tx, &chat)?;
        tx.commit()?;
        Ok(chat)
    }
    /// Exactly the root already defined by DesktopSessionPaths. Does not create
    /// a conversation, goal, worker, project copy or any directory.
    pub fn chat_resource_root(&self, id: &str) -> Result<PathBuf> {
        Ok(self
            .platform
            .path()
            .join("tool-runtime/chats")
            .join(self.chat(id)?.conversation_id.to_string()))
    }
    /// Private execution journal within the same chat custody tree. Merely
    /// selecting or creating a chat still creates no core state or goal.
    pub fn chat_core_root(&self, id: &str) -> Result<PathBuf> {
        Ok(self.chat_resource_root(id)?.join("core"))
    }
    pub fn register_resource(&mut self, id: &str, resource: OwnedChatResource) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let chat = load_chat(&tx, id)?;
        if chat.state == RecordState::Deleted {
            return Err(RegistryError::Deleted);
        }
        let root = self
            .platform
            .path()
            .join("tool-runtime/chats")
            .join(chat.conversation_id.to_string());
        validate_resource(&root, &resource)?;
        tx.execute(
            "INSERT OR IGNORE INTO owned_resources VALUES(?,?,?)",
            params![
                id,
                serde_json::to_string(&resource.kind)?,
                path_text(&resource.path)?
            ],
        )?;
        tx.commit()?;
        Ok(())
    }
    pub fn register_cleanup_link(&mut self, id: &str, link: CleanupLink) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let chat = load_chat(&tx, id)?;
        if chat.state == RecordState::Deleted {
            return Err(RegistryError::Deleted);
        }
        match &link {
            CleanupLink::TeamMembership { team_id } => identity(team_id)?,
            CleanupLink::CommunicationPeer { peer_id } => validate_agent_id(peer_id)?,
        }
        tx.execute(
            "INSERT OR IGNORE INTO cleanup_links VALUES(?,?)",
            params![id, serde_json::to_string(&link)?],
        )?;
        tx.commit()?;
        Ok(())
    }
    /// Persist a tombstone and return cleanup authority references. This never
    /// performs cleanup, deletes project files, or touches personal memory.
    pub fn delete_chat(&mut self, id: &str, revision: u64) -> Result<ChatCleanupPlan> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut chat = load_chat(&tx, id)?;
        if chat.state != RecordState::Deleted {
            editable(chat.state, chat.revision, revision)?;
            chat.state = RecordState::Deleted;
            chat.revision += 1;
            save_chat(&tx, &chat)?;
        }
        let root = self
            .platform
            .path()
            .join("tool-runtime/chats")
            .join(chat.conversation_id.to_string());
        let mut resources = Vec::new();
        {
            let mut q = tx
                .prepare("SELECT kind,path FROM owned_resources WHERE chat=? ORDER BY kind,path")?;
            for row in q.query_map([id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })? {
                let (kind, path) = row?;
                let resource = OwnedChatResource {
                    kind: serde_json::from_str(&kind)?,
                    path: PathBuf::from(path),
                };
                validate_resource(&root, &resource)?;
                resources.push(resource);
            }
        }
        let mut links = Vec::new();
        {
            let mut q =
                tx.prepare("SELECT record FROM cleanup_links WHERE chat=? ORDER BY record")?;
            for row in q.query_map([id], |r| r.get::<_, String>(0))? {
                links.push(serde_json::from_str(&row?)?);
            }
        }
        tx.commit()?;
        Ok(ChatCleanupPlan {
            chat_id: id.into(),
            conversation_id: chat.conversation_id,
            chat_resource_root: root,
            queue_chat_id: id.into(),
            core_binding: chat.core_binding,
            resources,
            links,
            cleanup_completed: false,
            owner_project_files_deleted: false,
            personal_memory_deleted: false,
        })
    }
    pub fn resolve_short_id(&self, reference: &str) -> Result<Option<(String, String)>> {
        if reference.len() < 2 {
            return Ok(None);
        }
        let prefix = reference.as_bytes()[0];
        let kind = match prefix {
            b'C' => "chat",
            b'P' => "project",
            _ => return Ok(None),
        };
        let Ok(ordinal) = i64::from_str_radix(&reference[1..], 36) else {
            return Ok(None);
        };
        if ordinal <= 0 || format!("{}{}", char::from(prefix), base36(ordinal as u64)) != reference
        {
            return Ok(None);
        }
        Ok(self
            .db
            .query_row(
                "SELECT identity FROM aliases WHERE ordinal=? AND kind=?",
                params![ordinal, kind],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .map(|id| (kind.into(), id)))
    }
    fn host(&self, host: &str) -> Result<()> {
        if host != self.host_id {
            Err(RegistryError::Invalid)
        } else {
            Ok(())
        }
    }
    fn edit_chat(
        &mut self,
        id: &str,
        revision: u64,
        edit: impl FnOnce(&mut ChatRecord) -> Result<()>,
    ) -> Result<ChatRecord> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut chat = load_chat(&tx, id)?;
        editable(chat.state, chat.revision, revision)?;
        edit(&mut chat)?;
        chat.revision += 1;
        save_chat(&tx, &chat)?;
        tx.commit()?;
        Ok(chat)
    }
}

fn identity(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 192
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
    {
        Err(RegistryError::Invalid)
    } else {
        Ok(())
    }
}
fn text(value: &str, limit: usize) -> Result<()> {
    if value.trim().is_empty() || value.len() > limit || value.chars().any(char::is_control) {
        Err(RegistryError::Invalid)
    } else {
        Ok(())
    }
}
pub fn validate_agent_id(value: &str) -> Result<()> {
    let b = value.as_bytes();
    if !(2..=3).contains(&b.len())
        || !b[0].is_ascii_uppercase()
        || !b[1..].iter().all(u8::is_ascii_digit)
    {
        Err(RegistryError::Invalid)
    } else {
        Ok(())
    }
}
fn model(value: Option<&ModelProfileReference>) -> Result<()> {
    if let Some(value) = value {
        identity(&value.profile_id)?;
        if value.context_tokens == 0 {
            return Err(RegistryError::Invalid);
        }
    }
    Ok(())
}
fn path_text(path: &Path) -> Result<String> {
    path.to_str()
        .map(str::to_owned)
        .ok_or(RegistryError::Invalid)
}
fn canonical_root(path: &Path) -> Result<Root> {
    if !local_ai_host::is_canonical_path(path)? {
        return Err(RegistryError::Invalid);
    }
    Ok(Root::open(path)?)
}
fn private_root(path: &Path) -> Result<Root> {
    let root = canonical_root(path)?;
    if !private_fs::is_owner_private(root.path())? {
        return Err(RegistryError::Invalid);
    }
    Ok(root)
}
fn editable(state: RecordState, actual: u64, expected: u64) -> Result<()> {
    if state == RecordState::Deleted {
        Err(RegistryError::Deleted)
    } else if actual != expected {
        Err(RegistryError::Conflict)
    } else {
        Ok(())
    }
}
fn load_chat(db: &Connection, id: &str) -> Result<ChatRecord> {
    let raw: Option<String> = db
        .query_row("SELECT record FROM chats WHERE id=?", [id], |r| r.get(0))
        .optional()?;
    Ok(serde_json::from_str(&raw.ok_or(RegistryError::NotFound)?)?)
}
fn load_project(db: &Connection, host: &str, id: &str) -> Result<ProjectRecord> {
    let raw: Option<String> = db
        .query_row(
            "SELECT record FROM projects WHERE host=? AND id=?",
            params![host, id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(serde_json::from_str(&raw.ok_or(RegistryError::NotFound)?)?)
}
fn save_chat(db: &Connection, chat: &ChatRecord) -> Result<()> {
    db.execute(
        "UPDATE chats SET record=? WHERE id=?",
        params![serde_json::to_string(chat)?, chat.id],
    )?;
    Ok(())
}
fn alias(db: &Connection, kind: &str, id: &str, prefix: char) -> Result<String> {
    db.execute(
        "INSERT OR IGNORE INTO aliases(kind,identity) VALUES(?,?)",
        params![kind, id],
    )?;
    let n: i64 = db.query_row(
        "SELECT ordinal FROM aliases WHERE kind=? AND identity=?",
        params![kind, id],
        |r| r.get(0),
    )?;
    Ok(format!("{prefix}{}", base36(n as u64)))
}
fn base36(mut value: u64) -> String {
    let mut out = Vec::new();
    loop {
        out.push(b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"[(value % 36) as usize] as char);
        value /= 36;
        if value == 0 {
            break;
        }
    }
    out.iter().rev().collect()
}
fn validate_resource(root: &Path, resource: &OwnedChatResource) -> Result<()> {
    let relative = resource
        .path
        .strip_prefix(root)
        .map_err(|_| RegistryError::Invalid)?;
    if relative.as_os_str().is_empty()
        || relative
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(RegistryError::Invalid);
    }
    let base = match resource.kind {
        OwnedResourceKind::OwnerInputs => "owner-inputs",
        OwnedResourceKind::Attachments => "owner-inputs/attachments",
        OwnedResourceKind::AttachmentUploads => "attachment-uploads",
        OwnedResourceKind::Downloads => "downloads",
        OwnedResourceKind::DraftOverlays => "draft-overlays",
        OwnedResourceKind::Artifacts => "downloads",
        OwnedResourceKind::StreamEvidence => "model-stream.jsonl",
    };
    if !relative.starts_with(base) {
        return Err(RegistryError::Invalid);
    }
    // Existing components must not resolve through links/reparse points, even
    // when the rest of an engine-owned path has not been created yet.
    let mut current = root.to_path_buf();
    // Check existing ancestors even when this chat directory has not yet been
    // materialized. A missing leaf must not hide a linked tool-runtime parent.
    let mut ancestor = root;
    loop {
        match fs::symlink_metadata(ancestor) {
            Ok(_) => {
                let _pin = canonical_root(ancestor)?;
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                ancestor = ancestor.parent().ok_or(RegistryError::Invalid)?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    for part in relative.components() {
        current.push(part.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || current.canonicalize()? != current {
                    return Err(RegistryError::Invalid);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => break,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}
