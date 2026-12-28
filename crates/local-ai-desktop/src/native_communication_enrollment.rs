//! Owner-side mail enrollment preserves one immutable route for each chat.
//! This configures existing communication stores, never dispatches a model,
//! creates Core/goal state, or infers membership/activation permission.
use crate::{
    communication::{self, CommunicationResources},
    owner_ui_registry::{ChatRecord, RecordState, validate_agent_id},
};
use local_ai_core::{ConversationId, ProjectId, Sha256Digest};
use local_ai_host::{
    filesystem::{OpenError, Root, file_state},
    private_fs,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::BTreeSet,
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

const RECORD: &str = "native-communication-route.json";
const MAX_RECORD: u64 = 64 * 1024;
const INITIAL_INTENT: &str = "native-communication-initial-intent.json";
const INITIAL_COMPLETE: &str = "native-communication-initial-complete.json";
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct InitialIntent {
    version: u16,
    route: NativeCommunicationRouteReceipt,
    registration: communication::OwnerInitialRegistration,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct InitialJournal {
    intent: InitialIntent,
    intent_sha256: Sha256Digest,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct InitialComplete {
    version: u16,
    intent_sha256: Sha256Digest,
    broker_receipt: serde_json::Value,
    receipt_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum NativeCommunicationRoute {
    Solo,
    Team { team_id: uuid::Uuid },
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeCommunicationRole {
    Manager,
    Worker,
    Unassigned,
}
impl NativeCommunicationRole {
    fn text(self) -> &'static str {
        match self {
            Self::Manager => "manager",
            Self::Worker => "worker",
            Self::Unassigned => "unassigned",
        }
    }
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeCommunicationState {
    Offline,
    Idle,
    Available,
    Working,
    ReadyForTeamStart,
}
impl NativeCommunicationState {
    fn text(self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::Idle => "idle",
            Self::Available => "available",
            Self::Working => "working",
            Self::ReadyForTeamStart => "ready_for_team_start",
        }
    }
}
#[derive(Clone, Debug)]
pub struct NativeCommunicationMember {
    pub chat: ChatRecord,
    pub label: String,
    pub role: NativeCommunicationRole,
    pub state: NativeCommunicationState,
    pub enabled: bool,
}
/// Only a trusted owner dispatcher supplies this selection after its existing
/// agent lease/enabled and team membership/activation checks. Model tool input
/// cannot select a route or mint members through this API.
#[derive(Clone, Debug)]
pub struct NativeCommunicationEnrollmentRequest {
    pub execution_host_id: String,
    pub project_scope: String,
    pub route: NativeCommunicationRoute,
    pub members: Vec<NativeCommunicationMember>,
}
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeCommunicationRouteScope {
    pub version: u16,
    pub execution_host_id: String,
    pub chat_id: String,
    pub agent_id: String,
    pub conversation_id: ConversationId,
    pub source_project_id: Option<ProjectId>,
    pub project_root: PathBuf,
    pub project_scope: String,
    pub chat_root: PathBuf,
    pub database: PathBuf,
}
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeCommunicationRouteReceipt {
    pub scope: NativeCommunicationRouteScope,
    pub scope_sha256: Sha256Digest,
}
pub struct NativeCommunicationEnrollmentReceipt {
    pub route: NativeCommunicationRouteReceipt,
    pub resources: CommunicationResources,
}
/// Called only after the exact qualification authority inspected this chat.
/// This private Solo broker is not the slot registry or a team dispatcher.
pub(crate) fn activate_qualification_solo_peer(platform_root:&Path,chat:&ChatRecord,receipt:&crate::native_launch_authority::NativeQualificationReceipt)->io::Result<()> {
    if receipt.version!=1||!receipt.qualification_only||receipt.execution_host_id!=chat.host_id||receipt.chat_id!=chat.id||chat.state!=RecordState::Active {
        return Err(invalid("Qualification mail permission differs from this exact active trial chat"));
    }
    let app=private_existing(platform_root)?;
    let root=private_existing(&app.path().join("tool-runtime/chats").join(chat.conversation_id.to_string()))?;
    let _guard=lock(&root,"native-communication-route.lock")?;
    let journal=read_initial(&root)?.ok_or_else(||invalid("Qualification Solo mail requires its retained owner enrollment intent"))?;
    let route=read_named::<NativeCommunicationRouteReceipt>(&root,RECORD)?.ok_or_else(||invalid("Qualification mail route absent"))?;
    let general_trial = matches!(&chat.target, crate::owner_ui_registry::ChatTarget::General{..})
        && chat.target.root().starts_with(app.path().join("native-connector-jobs").join(&receipt.job_id))
        && route.scope.project_scope == "General";
    // Retained v1 routes encode Solo by this private per-chat layout; Team
    // brokers live elsewhere. Preserve the old receipt schema and checksum.
    if journal.intent.route!=route||route.scope.chat_root!=root.path()||route.scope.database!=route.scope.chat_root.join("communication.sqlite3")||route.scope.project_root!=chat.target.root()||route.scope.source_project_id!=chat.target.source_project_id()||route.scope.chat_id!=chat.id||route.scope.agent_id!=chat.agent_id||route.scope.conversation_id!=chat.conversation_id
        ||route.scope.execution_host_id!=chat.host_id||(!general_trial&&route.scope.project_scope!=format!("qualification-{}",receipt.job_id))||!complete_matches(&root,&journal)? {
        return Err(invalid("Qualification permission cannot activate a team, foreign or incomplete mail route"));
    }
    let permission=json!({"version":1,"scope_sha256":route.scope_sha256,"qualification":receipt});
    let name="native-communication-qualification-permission.json";
    let previous=read_named::<serde_json::Value>(&root,name)?;
    if previous.as_ref().is_some_and(|value|value!=&permission) {return Err(invalid("Retained qualification mail permission changed"));}
    let resources=CommunicationResources::open(&route.scope.database,&chat.agent_id,&chat.conversation_id.to_string(),&route.scope.project_scope).map_err(convert)?;
    let mut db=Connection::open_with_flags(resources.database(),OpenFlags::SQLITE_OPEN_READ_WRITE).map_err(convert)?;
    let tx=db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(convert)?;
    let total:i64=tx.query_row("SELECT COUNT(*) FROM destinations",[],|r|r.get(0)).map_err(convert)?;
    let matches:i64=tx.query_row("SELECT COUNT(*) FROM destinations WHERE id=? AND session=? AND project=? AND host=?",rusqlite::params![chat.agent_id,chat.conversation_id.to_string(),route.scope.project_scope,chat.host_id],|r|r.get(0)).map_err(convert)?;
    if total!=1||matches!=1 {return Err(invalid("Qualification mail must remain one exact isolated Solo peer"));}
    tx.execute("UPDATE destinations SET enabled=1 WHERE id=?",[&chat.agent_id]).map_err(convert)?;
    tx.commit().map_err(convert)?;
    // No role/state reset, message delivery/acknowledgement, slot enable or
    // worker wake occurs. Retain why the isolated broker became usable.
    if previous.is_none() {crate::private_state::atomic_new(&root,name,&serde_json::to_vec(&permission).map_err(convert)?)?;}
    Ok(())
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn convert(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}
fn private_existing(path: &Path) -> io::Result<Root> {
    let root = Root::open(path)?;
    if !path.is_absolute() || !private_fs::is_owner_private(root.path())? {
        return Err(invalid("Select existing private desktop-owned state"));
    }
    Ok(root)
}
fn directory(path: &Path) -> io::Result<Root> {
    match private_fs::create_directory(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    private_existing(path)
}
/// Imported source records remain historical. A signed destination uses its
/// own normal enrollment journal/broker, never the source mailbox or peers.
fn device_communication_path(chat_root:&Path,transfer_id:&str)->PathBuf {
    chat_root.join("native-device-communication").join(Sha256Digest::hash(format!("local-ai.device-mail.v1:{transfer_id}").as_bytes()).to_string())
}
fn communication_path(app: &Root, chat: &ChatRecord) -> io::Result<PathBuf> {
    let base=app.path().join("tool-runtime/chats").join(chat.conversation_id.to_string());
    if !base.exists() {return Ok(base);}
    let root=private_existing(&base)?;
    let Some(relocation)=crate::service::read_device_relocation(root.path(),app.path())? else{return Ok(base)};
    let destination=&relocation.destination_chat;
    if destination.id!=chat.id || destination.conversation_id!=chat.conversation_id || destination.host_id!=chat.host_id
        || destination.agent_id!=chat.agent_id || destination.target!=chat.target || destination.core_binding!=chat.core_binding {
        return Err(invalid("Imported mail selection differs from its signed destination chat"));
    }
    // Old routes/journals are historical source evidence, not destination
    // authority. Do not open their broker or replay their peers/messages.
    // Transfer identity also prevents reuse of an earlier host's broker when
    // a task returns to that host after several explicit handoffs.
    Ok(device_communication_path(&base,&relocation.transfer_id))
}
fn chat_root(app: &Root, chat: &ChatRecord) -> io::Result<Root> {
    directory(&app.path().join("tool-runtime"))?;
    directory(&app.path().join("tool-runtime/chats"))?;
    directory(&app.path().join("tool-runtime/chats").join(chat.conversation_id.to_string()))?;
    let selected=communication_path(app,chat)?;
    if selected.parent().is_some_and(|p|p.file_name().is_some_and(|name|name=="native-device-communication")){directory(selected.parent().unwrap())?;}
    directory(&selected)
}
fn lock(root: &Root, name: &str) -> io::Result<File> {
    #[cfg(windows)]
    {
        // Same private ACL/single-link checks, pinned file identity and native
        // lock used by retained owner journals. Windows mutable change stamps
        // are not an immutable lock-file identity across access-mode opens.
        crate::private_state::lock_named(root, name)
    }
    #[cfg(not(windows))]
    {
        match root.create_private_child(name, false) {
            Ok(file) => {
                file.sync_all()?;
            }
            Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(convert(e)),
        }
        let (original, before) = root.open_read(name).map_err(convert)?;
        if before.links != 1 || !private_fs::is_owner_private(&root.path().join(name))? {
            return Err(invalid("Private mail lock identity changed"));
        }
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true);
        let file = options.open(root.path().join(name))?;
        if file_state(&file)? != before || file_state(&original)? != before {
            return Err(invalid("Private mail lock identity changed"));
        }
        file.lock()?;
        Ok(file)
    }
}
fn read_named<T: serde::de::DeserializeOwned>(root: &Root, name: &str) -> io::Result<Option<T>> {
    let (mut file, before) = match root.open_read(name) {
        Ok(v) => v,
        Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(convert(e)),
    };
    if before.links != 1
        || before.size < 0
        || before.size as u64 > MAX_RECORD
        || !private_fs::is_owner_private(&root.path().join(name))?
    {
        return Err(invalid("Invalid retained private mail journal"));
    }
    let mut bytes = vec![];
    (&mut file).take(MAX_RECORD + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RECORD || file_state(&file)? != before {
        return Err(invalid("Immutable mail journal changed during read"));
    }
    Ok(Some(serde_json::from_slice(&bytes).map_err(convert)?))
}
fn verify_route(receipt: &NativeCommunicationRouteReceipt) -> io::Result<()> {
    if receipt.scope.version != 1
        || Sha256Digest::hash(&serde_json::to_vec(&receipt.scope).map_err(convert)?)
            != receipt.scope_sha256
    {
        return Err(invalid("Retained mail route checksum mismatch"));
    }
    Ok(())
}
fn read_receipt(root: &Root) -> io::Result<Option<NativeCommunicationRouteReceipt>> {
    let value = read_named::<NativeCommunicationRouteReceipt>(root, RECORD)?;
    if let Some(receipt) = &value {
        verify_route(receipt)?;
    }
    Ok(value)
}
fn read_initial(root: &Root) -> io::Result<Option<InitialJournal>> {
    let value = read_named::<InitialJournal>(root, INITIAL_INTENT)?;
    if let Some(journal) = &value {
        verify_route(&journal.intent.route)?;
        journal.intent.registration.validate().map_err(convert)?;
        let r = &journal.intent.registration;
        let scope = &journal.intent.route.scope;
        if journal.intent.version != 1
            || Sha256Digest::hash(&serde_json::to_vec(&journal.intent).map_err(convert)?)
                != journal.intent_sha256
            || r.id != scope.agent_id
            || r.session != scope.conversation_id.to_string()
            || r.project != scope.project_scope
            || r.host != scope.execution_host_id
        {
            return Err(invalid(
                "Retained initial mail intent scope/checksum mismatch",
            ));
        }
    }
    Ok(value)
}
fn publish_named<T: Serialize>(root: &Root, name: &str, value: &T) -> io::Result<()> {
    let bytes = serde_json::to_vec(value).map_err(convert)?;
    if bytes.len() as u64 > MAX_RECORD {
        return Err(invalid("Mail journal exceeds retained record bound"));
    }
    let stage = format!(".native-mail-journal-{}.pending", uuid::Uuid::now_v7());
    let result = (|| {
        let mut file = root.create_private_child(&stage, false).map_err(convert)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        root.rename_child_no_replace(&stage, name)
            .map_err(convert)?;
        private_fs::sync_directory(root.path())
    })();
    if result.is_err() {
        let _ = root.remove_child(&stage);
    }
    result
}
fn publish(root: &Root, receipt: &NativeCommunicationRouteReceipt) -> io::Result<()> {
    publish_named(root, RECORD, receipt)
}
fn registration(
    member: &NativeCommunicationMember,
    project: &str,
) -> communication::OwnerInitialRegistration {
    communication::OwnerInitialRegistration {
        id: member.chat.agent_id.clone(),
        session: member.chat.conversation_id.to_string(),
        project: project.into(),
        label: member.label.clone(),
        host: member.chat.host_id.clone(),
        role: member.role.text().into(),
        state: member.state.text().into(),
        enabled: member.enabled,
    }
}
fn initial_intent(
    route: NativeCommunicationRouteReceipt,
    member: &NativeCommunicationMember,
    project: &str,
) -> io::Result<InitialJournal> {
    let intent = InitialIntent {
        version: 1,
        route,
        registration: registration(member, project),
    };
    let intent_sha256 = Sha256Digest::hash(&serde_json::to_vec(&intent).map_err(convert)?);
    Ok(InitialJournal {
        intent,
        intent_sha256,
    })
}
fn complete_matches(root: &Root, journal: &InitialJournal) -> io::Result<bool> {
    let Some(marker) = read_named::<InitialComplete>(root, INITIAL_COMPLETE)? else {
        return Ok(false);
    };
    let raw = serde_json::to_string(&journal.intent).map_err(convert)?;
    let actual = communication::initial_enrollment_receipt(
        &journal.intent.route.scope.database,
        journal.intent_sha256,
        &raw,
    )
    .map_err(convert)?
    .ok_or_else(|| invalid("Completed enrollment has no matching atomic broker receipt"))?;
    if marker.version != 1
        || marker.intent_sha256 != journal.intent_sha256
        || marker.receipt_sha256
            != Sha256Digest::hash(&serde_json::to_vec(&marker.broker_receipt).map_err(convert)?)
        || marker.broker_receipt != actual
    {
        return Err(invalid("Initial enrollment completion proof changed"));
    }
    Ok(true)
}
fn validate_member(member: &NativeCommunicationMember, host: &str) -> io::Result<()> {
    let chat = &member.chat;
    validate_agent_id(&chat.agent_id).map_err(convert)?;
    if chat.host_id != host
        || !chat.conversation_id.is_v7()
        || chat.id.is_empty()
        || chat.id.len() > 128
        || chat.id.chars().any(char::is_control)
        || chat.target.source_project_id().is_some_and(|p| !p.is_v7())
        || member.label.trim().is_empty()
        || member.label.len() > 512
        || member.label.chars().any(char::is_control)
        || (member.enabled && chat.state != RecordState::Active)
    {
        return Err(invalid(
            "Mail enrollment differs from the selected owner chat scope",
        ));
    }
    Ok(())
}
fn scope(
    app: &Root,
    root: &Root,
    member: &NativeCommunicationMember,
    project: &str,
    database: PathBuf,
) -> io::Result<NativeCommunicationRouteScope> {
    let target = Root::open(member.chat.target.root())?;
    let value = NativeCommunicationRouteScope {
        version: 1,
        execution_host_id: member.chat.host_id.clone(),
        chat_id: member.chat.id.clone(),
        agent_id: member.chat.agent_id.clone(),
        conversation_id: member.chat.conversation_id,
        source_project_id: member.chat.target.source_project_id(),
        project_root: target.path().to_path_buf(),
        project_scope: project.into(),
        chat_root: root.path().to_path_buf(),
        database,
    };
    verify_database_location(app, &value.database)?;
    Ok(value)
}
fn verify_database_location(app: &Root, path: &Path) -> io::Result<()> {
    if !path.is_absolute() || path.file_name().is_none() || !path.starts_with(app.path()) {
        return Err(invalid("Mail route must remain in owned desktop state"));
    }
    let parent = private_existing(
        path.parent()
            .ok_or_else(|| invalid("Missing mail route parent"))?,
    )?;
    if !parent.path().starts_with(app.path())
        || parent.path().join(path.file_name().unwrap()) != path
    {
        return Err(invalid("Mail route path spelling or custody changed"));
    }
    match parent.open_read(
        path.file_name()
            .unwrap()
            .to_str()
            .ok_or_else(|| invalid("Invalid mail filename"))?,
    ) {
        Ok((file, state)) => {
            let after = file_state(&file)?;
            // SQLite bytes/stamps are mutable while peer mail is live. Keep
            // exact object identity, single-link custody and private ACL/mode.
            if state.links != 1
                || after.links != 1
                || !private_fs::is_owner_private(path)?
                || (state.device, state.inode) != (after.device, after.inode)
            {
                return Err(invalid("Mail database identity is not private"));
            }
        }
        Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(convert(e)),
    }
    Ok(())
}
fn existing_registration(
    database: &Path,
    member: &NativeCommunicationMember,
    project: &str,
) -> io::Result<bool> {
    if !database.exists() {
        return Ok(false);
    }
    let db =
        Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(convert)?;
    let tables: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
            [],
            |r| r.get(0),
        )
        .map_err(convert)?;
    if tables == 0 {
        return Ok(false);
    } // replay an interrupted initial SQLite creation
    let actual: Option<(String, String)> = db
        .query_row(
            "SELECT session,project FROM destinations WHERE id=?",
            [&member.chat.agent_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(convert)?;
    let present = actual.is_some();
    if actual.is_some_and(|(session, p)| {
        session != member.chat.conversation_id.to_string() || p != project
    }) {
        return Err(invalid(
            "An existing peer cannot be rebound to another chat or project",
        ));
    }
    let actual: Option<String> = db
        .query_row(
            "SELECT id FROM destinations WHERE session=?",
            [member.chat.conversation_id.to_string()],
            |r| r.get(0),
        )
        .optional()
        .map_err(convert)?;
    if actual.is_some_and(|id| id != member.chat.agent_id) {
        return Err(invalid(
            "An existing chat cannot be rebound to another peer ID",
        ));
    }
    Ok(present)
}
/// Enroll all explicitly permitted peers before any worker is started. Existing
/// participant routes win exactly as in the retained desktop broker; two stores
/// cannot be merged and an established chat route is never rewritten.
pub fn enroll_native_communication(
    platform_root: &Path,
    request: &NativeCommunicationEnrollmentRequest,
) -> io::Result<Vec<NativeCommunicationEnrollmentReceipt>> {
    let app = private_existing(platform_root)?;
    if request.execution_host_id.is_empty()
        || request.project_scope.trim().is_empty()
        || request.project_scope.len() > 512
        || request.project_scope.chars().any(char::is_control)
        || request.members.is_empty()
        || request.members.len() > 256
        || (matches!(request.route, NativeCommunicationRoute::Solo) && request.members.len() != 1)
    {
        return Err(invalid(
            "Select the owner-approved route and participant scope",
        ));
    }
    let mut members = request.members.iter().collect::<Vec<_>>();
    members.sort_by_key(|m| m.chat.conversation_id);
    let mut ids = BTreeSet::new();
    let mut conversations = BTreeSet::new();
    let mut chats = BTreeSet::new();
    let first = Root::open(members[0].chat.target.root())?;
    let project = members[0].chat.target.source_project_id();
    for member in &members {
        validate_member(member, &request.execution_host_id)?;
        if !ids.insert(member.chat.agent_id.clone())
            || !conversations.insert(member.chat.conversation_id)
            || !chats.insert(member.chat.id.clone())
            || member.chat.target.source_project_id() != project
            || Root::open(member.chat.target.root())?.path() != first.path()
        {
            return Err(invalid(
                "Owner team participants must share the exact project/root with unique peer/chat identities",
            ));
        }
    }
    let roots = members
        .iter()
        .map(|m| chat_root(&app, &m.chat))
        .collect::<io::Result<Vec<_>>>()?;
    let _guards = roots
        .iter()
        .map(|r| lock(r, "native-communication-route.lock"))
        .collect::<io::Result<Vec<_>>>()?;
    let previous = roots
        .iter()
        .map(read_receipt)
        .collect::<io::Result<Vec<_>>>()?;
    let mut journals = roots
        .iter()
        .map(read_initial)
        .collect::<io::Result<Vec<_>>>()?;
    let mut databases = BTreeSet::new();
    for (((member, root), route), journal) in
        members.iter().zip(&roots).zip(&previous).zip(&journals)
    {
        if journal.is_none() && read_named::<InitialComplete>(root, INITIAL_COMPLETE)?.is_some() {
            return Err(invalid(
                "Initial completion is missing its exact owner intent",
            ));
        }
        for receipt in route.iter().chain(journal.iter().map(|j| &j.intent.route)) {
            let expected = scope(
                &app,
                root,
                member,
                &request.project_scope,
                receipt.scope.database.clone(),
            )?;
            if expected != receipt.scope {
                return Err(invalid(
                    "Saved chat mail route scope changed; nothing was rebound",
                ));
            }
            databases.insert(receipt.scope.database.clone());
        }
        if let (Some(route), Some(journal)) = (route, journal) {
            if route != &journal.intent.route {
                return Err(invalid("Route and initial owner intent disagree"));
            }
        }
    }
    if databases.len() > 1 {
        return Err(invalid(
            "Saved chats have separate peer routes; different mail stores cannot be merged",
        ));
    }
    let database = if let Some(path) = databases.into_iter().next() {
        path
    } else {
        match request.route {
            NativeCommunicationRoute::Solo => roots[0].path().join("communication.sqlite3"),
            NativeCommunicationRoute::Team { team_id } => {
                let teams = directory(&app.path().join("teams"))?;
                let team = directory(&teams.path().join(team_id.to_string()))?;
                team.path().join("communication.sqlite3")
            }
        }
    };
    verify_database_location(&app, &database)?;
    let broker = private_existing(database.parent().unwrap())?;
    let _broker_guard = lock(&broker, "native-communication-store.lock")?;
    for ((member, route), journal) in members.iter().zip(&previous).zip(&journals) {
        let present = existing_registration(&database, member, &request.project_scope)?;
        if route.is_some() && journal.is_none() && !present {
            return Err(invalid(
                "Old mail route has no retained initial intent and no peer; explicit owner recovery is required",
            ));
        }
    }
    // Retain ALL exact per-peer owner intents before the first route is published.
    for (((member, root), route), journal) in
        members.iter().zip(&roots).zip(&previous).zip(&mut journals)
    {
        if journal.is_none() && route.is_none() {
            let scope = scope(&app, root, member, &request.project_scope, database.clone())?;
            let receipt = NativeCommunicationRouteReceipt {
                scope_sha256: Sha256Digest::hash(&serde_json::to_vec(&scope).map_err(convert)?),
                scope,
            };
            let intent = initial_intent(receipt, member, &request.project_scope)?;
            publish_named(root, INITIAL_INTENT, &intent)?;
            *journal = Some(intent);
        }
    }
    for ((root, route), journal) in roots.iter().zip(&previous).zip(&journals) {
        if route.is_none() {
            publish(
                root,
                &journal
                    .as_ref()
                    .ok_or_else(|| invalid("Missing initial intent before route publication"))?
                    .intent
                    .route,
            )?;
        }
    }
    let mut receipts = vec![];
    for (((member, root), route), journal) in members.iter().zip(&roots).zip(previous).zip(journals)
    {
        let receipt = if let Some(journal) = journal {
            if !complete_matches(root, &journal)? {
                if journal.intent.registration.enabled && !member.enabled {
                    return Err(invalid(
                        "Current owner permission does not allow completing this enabled initial peer",
                    ));
                }
                match broker.create_private_child(
                    database
                        .file_name()
                        .and_then(|n| n.to_str())
                        .ok_or_else(|| invalid("Invalid mail database filename"))?,
                    false,
                ) {
                    Ok(file) => {
                        file.sync_all()?;
                        private_fs::sync_directory(broker.path())?;
                    }
                    Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(convert(e)),
                }
                verify_database_location(&app, &database)?;
                let result=communication::administer(&database,&json!({"action":"enroll_initial","intent_sha256":journal.intent_sha256,"intent_json":serde_json::to_string(&journal.intent).map_err(convert)?})).map_err(convert)?;
                let marker = InitialComplete {
                    version: 1,
                    intent_sha256: journal.intent_sha256,
                    receipt_sha256: Sha256Digest::hash(
                        &serde_json::to_vec(&result).map_err(convert)?,
                    ),
                    broker_receipt: result,
                };
                publish_named(root, INITIAL_COMPLETE, &marker)?;
            }
            journal.intent.route
        } else {
            route.ok_or_else(|| invalid("Missing retained route"))?
        };
        let resources = CommunicationResources::open(
            &database,
            &member.chat.agent_id,
            &member.chat.conversation_id.to_string(),
            &request.project_scope,
        )
        .map_err(convert)?;
        receipts.push(NativeCommunicationEnrollmentReceipt {
            route: receipt,
            resources,
        });
    }
    Ok(receipts)
}
/// Read-only progress check. Existing legacy routes without initial journals
/// remain legacy; absence is never inferred to mean an authorized new intent.
pub fn native_communication_initial_enrollment_pending(
    platform_root: &Path,
    chat: &ChatRecord,
) -> io::Result<bool> {
    let app = private_existing(platform_root)?;
    let path = communication_path(&app,chat)?;
    if !path.exists() {
        return Ok(false);
    }
    let root = private_existing(&path)?;
    let _guard = lock(&root, "native-communication-route.lock")?;
    let Some(journal) = read_initial(&root)? else {
        if read_named::<InitialComplete>(&root, INITIAL_COMPLETE)?.is_some() {
            return Err(invalid("Initial completion is missing its owner intent"));
        }
        return Ok(false);
    };
    let member = NativeCommunicationMember {
        chat: chat.clone(),
        label: chat.agent_id.clone(),
        role: NativeCommunicationRole::Unassigned,
        state: NativeCommunicationState::Offline,
        enabled: false,
    };
    if scope(
        &app,
        &root,
        &member,
        &journal.intent.route.scope.project_scope,
        journal.intent.route.scope.database.clone(),
    )? != journal.intent.route.scope
    {
        return Err(invalid("Initial enrollment belongs to another chat scope"));
    }
    Ok(!complete_matches(&root, &journal)?)
}
/// Called only after the current owner authority/context eligibility check.
/// Recovery replays the immutable original intent, never new role/state guesses.
pub fn recover_native_communication_initial_enrollment(
    platform_root: &Path,
    chat: &ChatRecord,
) -> io::Result<()> {
    let app = private_existing(platform_root)?;
    let root = private_existing(&communication_path(&app,chat)?)?;
    let journal = read_initial(&root)?
        .ok_or_else(|| invalid("No exact initial owner enrollment intent is retained"))?;
    let registration = &journal.intent.registration;
    let member = NativeCommunicationMember {
        chat: chat.clone(),
        label: registration.label.clone(),
        role: serde_json::from_value(json!(registration.role)).map_err(convert)?,
        state: serde_json::from_value(json!(registration.state)).map_err(convert)?,
        enabled: registration.enabled,
    };
    enroll_native_communication(
        platform_root,
        &NativeCommunicationEnrollmentRequest {
            execution_host_id: chat.host_id.clone(),
            project_scope: registration.project.clone(),
            route: NativeCommunicationRoute::Solo,
            members: vec![member],
        },
    )?;
    Ok(())
}

/// Observe the existing immutable selection, without creating a directory,
/// changing state, registering a peer, delivering mail or launching a worker.
pub fn retained_native_communication_route(
    platform_root: &Path,
    chat: &ChatRecord,
) -> io::Result<Option<NativeCommunicationRouteReceipt>> {
    let app = private_existing(platform_root)?;
    validate_member(
        &NativeCommunicationMember {
            chat: chat.clone(),
            label: chat.agent_id.clone(),
            role: NativeCommunicationRole::Unassigned,
            state: NativeCommunicationState::Offline,
            enabled: false,
        },
        &chat.host_id,
    )?;
    let path = communication_path(&app,chat)?;
    if !path.exists() {
        return Ok(None);
    }
    let root = private_existing(&path)?;
    if read_receipt(&root)?.is_none() {
        return Ok(None);
    }
    let _guard = lock(&root, "native-communication-route.lock")?;
    let Some(receipt) = read_receipt(&root)? else {
        return Ok(None);
    };
    let member = NativeCommunicationMember {
        chat: chat.clone(),
        label: chat.agent_id.clone(),
        role: NativeCommunicationRole::Unassigned,
        state: NativeCommunicationState::Offline,
        enabled: false,
    };
    if scope(
        &app,
        &root,
        &member,
        &receipt.scope.project_scope,
        receipt.scope.database.clone(),
    )? != receipt.scope
    {
        return Err(invalid("Saved chat mail route identity changed"));
    }
    Ok(Some(receipt))
}
/// Cleanup retains every route/message and marks only this exact registered
/// destination offline. It never re-registers or enables a peer on restart.
pub fn mark_native_communication_offline(
    platform_root: &Path,
    chat: &ChatRecord,
) -> io::Result<bool> {
    let Some(receipt) = retained_native_communication_route(platform_root, chat)? else {
        return Ok(false);
    };
    let broker = private_existing(
        receipt
            .scope
            .database
            .parent()
            .ok_or_else(|| invalid("Missing mail route parent"))?,
    )?;
    let _guard = lock(&broker, "native-communication-store.lock")?;
    let resources = CommunicationResources::open(
        &receipt.scope.database,
        &chat.agent_id,
        &chat.conversation_id.to_string(),
        &receipt.scope.project_scope,
    )
    .map_err(convert)?;
    communication::administer(
        resources.database(),
        &json!({"action":"state","id":chat.agent_id,"state":"offline","enabled":false}),
    )
    .map_err(convert)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        communication::CommunicationBinding,
        owner_ui_registry::{NewChat, NewProject, OwnerUiRegistry, SelectTarget},
    };
    fn fixture() -> (tempfile::TempDir, PathBuf, Vec<ChatRecord>) {
        let temp = tempfile::tempdir().unwrap();
        let app = temp.path().join("app");
        let meta = temp.path().join("metadata");
        let source = temp.path().join("owner project");
        for p in [&app, &meta, &source] {
            private_fs::create_directory(p).unwrap();
        }
        std::fs::write(source.join("owner.txt"), b"owner file unchanged").unwrap();
        let app = app.canonicalize().unwrap();
        let source = source.canonicalize().unwrap();
        let mut registry = OwnerUiRegistry::open(&meta, &app, "H1").unwrap();
        let project = registry
            .create_project(NewProject {
                id: "project".into(),
                host_id: "H1".into(),
                name: "Owner project".into(),
                root: source,
                source_project_id: None,
            })
            .unwrap();
        let chats = ["D1", "D2", "D1"]
            .iter()
            .map(|agent| {
                registry
                    .create_chat(NewChat {
                        id: uuid::Uuid::new_v4().to_string(),
                        name: format!("Owner chat {agent}"),
                        host_id: "H1".into(),
                        agent_id: (*agent).into(),
                        target: SelectTarget::Project(project.id.clone()),
                        conversation_id: None,
                        model: None,
                        created_ms: 1,
                    })
                    .unwrap()
            })
            .collect();
        (temp, app, chats)
    }
    fn member(chat: &ChatRecord) -> NativeCommunicationMember {
        NativeCommunicationMember {
            chat: chat.clone(),
            label: chat.agent_id.clone(),
            role: if chat.agent_id == "D1" {
                NativeCommunicationRole::Manager
            } else {
                NativeCommunicationRole::Worker
            },
            state: NativeCommunicationState::Available,
            enabled: true,
        }
    }
    fn request(
        route: NativeCommunicationRoute,
        chats: &[ChatRecord],
    ) -> NativeCommunicationEnrollmentRequest {
        NativeCommunicationEnrollmentRequest {
            execution_host_id: "H1".into(),
            project_scope: "existing-owner-project".into(),
            route,
            members: chats.iter().map(member).collect(),
        }
    }
    #[test]
    fn signed_import_uses_fresh_destination_broker_without_source_access_or_history_rewrite() {
        let(temp,app,chats)=fixture();let original=chats[0].clone();
        let source=enroll_native_communication(&app,&request(NativeCommunicationRoute::Solo,&[original.clone()])).unwrap().remove(0);
        let source_root=source.route.scope.chat_root.clone();
        let destination=temp.path().join("destination");private_fs::create_directory(&destination).unwrap();let destination=destination.canonicalize().unwrap();
        let work=temp.path().join("destination-files");private_fs::create_directory(&work).unwrap();let work=work.canonicalize().unwrap();
        let mut chat=original.clone();chat.host_id="H2".into();
        match &mut chat.target {crate::owner_ui_registry::ChatTarget::Project{root,..}=>*root=work,crate::owner_ui_registry::ChatTarget::General{working_directory,..}=>*working_directory=work}
        let app_root=private_existing(&destination).unwrap();let root=chat_root(&app_root,&chat).unwrap();
        let mut originals=Vec::new();for name in [RECORD,INITIAL_INTENT,INITIAL_COMPLETE] {let bytes=std::fs::read(source_root.join(name)).unwrap();
            std::io::Write::write_all(&mut private_fs::create_file(&root.path().join(name),false).unwrap(),&bytes).unwrap();originals.push((name,bytes));}
        let key=destination.join("device-import-authority.key");std::io::Write::write_all(&mut private_fs::create_file(&key,false).unwrap(),&[8;32]).unwrap();
        let mut relocation=crate::service::DeviceRelocation{version:1,transfer_id:uuid::Uuid::new_v4().to_string(),manifest_sha256:Sha256Digest::hash(b"mail import fixture"),source_state_root:app.clone(),owner_key:key,authentication:Sha256Digest::from_bytes([0;32]),source_chat:original,destination_chat:chat.clone(),destination_state_root:destination.clone(),imported_at_ms:2,destination_grant_id:local_ai_core::WorkspaceGrantId::new(),mode:"handoff".into()};
        relocation.publish(root.path()).unwrap();
        // A vanished original broker must not prevent destination preparation.
        std::fs::remove_file(&source.route.scope.database).unwrap();
        assert!(retained_native_communication_route(&destination,&chat).unwrap().is_none());
        assert!(!native_communication_initial_enrollment_pending(&destination,&chat).unwrap());
        assert!(!root.path().join("native-device-communication").exists(),"observation never enrolls");
        let mut enrollment=request(NativeCommunicationRoute::Solo,&[chat.clone()]);enrollment.execution_host_id="H2".into();enrollment.members[0].role=NativeCommunicationRole::Worker;
        let selected=enroll_native_communication(&destination,&enrollment).unwrap().remove(0);
        assert!(selected.resources.configured().is_ok());
        assert_eq!(selected.route.scope.database,device_communication_path(root.path(),&relocation.transfer_id).join("communication.sqlite3"));
        let before=communication::administer(&selected.route.scope.database,&json!({"action":"inspect"})).unwrap();
        assert_eq!(before["destinations"].as_array().unwrap().len(),1);assert_eq!(before["destinations"][0]["host"],"H2");assert_eq!(Connection::open_with_flags(&selected.route.scope.database,OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap().query_row("SELECT role FROM peer_roles WHERE id=?",[&chat.agent_id],|r|r.get::<_,String>(0)).unwrap(),"worker");
        assert_eq!(retained_native_communication_route(&destination,&chat).unwrap().unwrap(),selected.route);
        std::fs::remove_file(selected.route.scope.chat_root.join(INITIAL_COMPLETE)).unwrap();
        assert!(native_communication_initial_enrollment_pending(&destination,&chat).unwrap());
        recover_native_communication_initial_enrollment(&destination,&chat).unwrap();
        assert!(selected.resources.configured().is_ok());
        assert!(!native_communication_initial_enrollment_pending(&destination,&chat).unwrap());
        assert_eq!(communication::administer(&selected.route.scope.database,&json!({"action":"inspect"})).unwrap(),before);
        for(name,bytes)in &originals{assert_eq!(std::fs::read(root.path().join(name)).unwrap(),*bytes);}
        // A second transfer keeps both earlier mail histories dormant and uses
        // a third owned broker, rather than reusing the previous overlay.
        let third=temp.path().join("third-host");private_fs::create_directory(&third).unwrap();let third=third.canonicalize().unwrap();
        let mut third_chat=chat.clone();third_chat.host_id="H3".into();let third_app=private_existing(&third).unwrap();let third_root=chat_root(&third_app,&third_chat).unwrap();
        for(name,bytes)in &originals{std::io::Write::write_all(&mut private_fs::create_file(&third_root.path().join(name),false).unwrap(),bytes).unwrap();}
        let history=device_communication_path(third_root.path(),&relocation.transfer_id);directory(history.parent().unwrap()).unwrap();directory(&history).unwrap();
        for name in [RECORD,INITIAL_INTENT,INITIAL_COMPLETE]{let bytes=std::fs::read(selected.route.scope.chat_root.join(name)).unwrap();std::io::Write::write_all(&mut private_fs::create_file(&history.join(name),false).unwrap(),&bytes).unwrap();}
        let third_key=third.join("device-import-authority.key");std::io::Write::write_all(&mut private_fs::create_file(&third_key,false).unwrap(),&[9;32]).unwrap();
        let mut again=relocation.clone();again.source_state_root=destination.clone();again.source_chat=chat.clone();again.destination_chat=third_chat.clone();again.destination_state_root=third.clone();again.owner_key=third_key;again.transfer_id=uuid::Uuid::new_v4().to_string();again.publish(third_root.path()).unwrap();
        assert!(retained_native_communication_route(&third,&third_chat).unwrap().is_none());
        let mut third_enrollment=enrollment.clone();third_enrollment.execution_host_id="H3".into();third_enrollment.members[0].chat=third_chat.clone();
        let third_receipt=enroll_native_communication(&third,&third_enrollment).unwrap().remove(0);
        assert_eq!(third_receipt.route.scope.database,device_communication_path(third_root.path(),&again.transfer_id).join("communication.sqlite3"));
        assert_ne!(third_receipt.route.scope.database.parent().unwrap(),history);assert_eq!(retained_native_communication_route(&third,&third_chat).unwrap().unwrap(),third_receipt.route);
        // Return to an earlier host: its old broker is preserved but must not
        // become authority for this newly signed transfer.
        let old_broker=std::fs::read(&selected.route.scope.database).unwrap();
        let mut cycle=again.clone();cycle.transfer_id=uuid::Uuid::new_v4().to_string();cycle.source_state_root=third.clone();cycle.source_chat=third_chat;
        cycle.destination_state_root=destination.clone();cycle.destination_chat=chat.clone();cycle.owner_key=relocation.owner_key.clone();
        std::fs::remove_file(root.path().join("device-relocation.json")).unwrap();cycle.publish(root.path()).unwrap();
        assert!(retained_native_communication_route(&destination,&chat).unwrap().is_none());
        let returned=enroll_native_communication(&destination,&enrollment).unwrap().remove(0);
        assert_ne!(returned.route.scope.database,selected.route.scope.database);assert_eq!(std::fs::read(&selected.route.scope.database).unwrap(),old_broker);
        let mut foreign=chat.clone();foreign.agent_id="W2".into();assert!(retained_native_communication_route(&destination,&foreign).is_err());
        let mut changed:NativeCommunicationRouteReceipt=serde_json::from_slice(&originals[0].1).unwrap();changed.scope.execution_host_id="unrelated".into();changed.scope_sha256=Sha256Digest::hash(&serde_json::to_vec(&changed.scope).unwrap());
        std::fs::write(root.path().join(RECORD),serde_json::to_vec(&changed).unwrap()).unwrap();
        assert_eq!(retained_native_communication_route(&destination,&chat).unwrap().unwrap(),returned.route,"historical source metadata never grants or changes the destination route");
    }
    fn route_bytes(app: &Path, chat: &ChatRecord) -> Vec<u8> {
        std::fs::read(
            app.join("tool-runtime/chats")
                .join(chat.conversation_id.to_string())
                .join(RECORD),
        )
        .unwrap()
    }
    #[test]
    fn separate_solo_chats_with_same_peer_id_never_rebind_or_merge() {
        let (_temp, app, chats) = fixture();
        let first = enroll_native_communication(
            &app,
            &request(NativeCommunicationRoute::Solo, &chats[0..1]),
        )
        .unwrap()
        .remove(0);
        let second = enroll_native_communication(
            &app,
            &request(NativeCommunicationRoute::Solo, &chats[2..3]),
        )
        .unwrap()
        .remove(0);
        assert_ne!(first.route.scope.database, second.route.scope.database);
        assert_eq!(first.route.scope.agent_id, second.route.scope.agent_id);
        assert_ne!(
            first.route.scope.conversation_id,
            second.route.scope.conversation_id
        );
        let old = route_bytes(&app, &chats[0]);
        let replay = enroll_native_communication(
            &app,
            &request(NativeCommunicationRoute::Solo, &chats[0..1]),
        )
        .unwrap();
        assert_eq!(old, route_bytes(&app, &chats[0]));
        assert_eq!(replay[0].route, first.route);
        for (chat, receipt) in [(&chats[0], &first), (&chats[2], &second)] {
            let inspect = communication::administer(
                &receipt.route.scope.database,
                &json!({"action":"inspect"}),
            )
            .unwrap();
            assert_eq!(inspect["destinations"].as_array().unwrap().len(), 1);
            assert_eq!(
                inspect["destinations"][0]["session"],
                chat.conversation_id.to_string()
            );
            assert!(!receipt.route.scope.chat_root.join("core").exists());
            assert_eq!(
                std::fs::read(chat.target.root().join("owner.txt")).unwrap(),
                b"owner file unchanged"
            );
        }
    }
    #[test]
    fn team_enrolls_actual_mail_delivery_acknowledgement_and_offline_cleanup() {
        let (_temp, app, chats) = fixture();
        let team = uuid::Uuid::new_v4();
        let receipts = enroll_native_communication(
            &app,
            &request(
                NativeCommunicationRoute::Team { team_id: team },
                &chats[..2],
            ),
        )
        .unwrap();
        let lead = receipts
            .iter()
            .find(|r| r.route.scope.agent_id == "D1")
            .unwrap();
        let peer = receipts
            .iter()
            .find(|r| r.route.scope.agent_id == "D2")
            .unwrap();
        assert_eq!(lead.route.scope.database, peer.route.scope.database);
        assert_eq!(
            lead.route.scope.database,
            app.join("teams")
                .join(team.to_string())
                .join("communication.sqlite3")
        );
        let sent=communication::send_at(&lead.route.scope.database,"D1","owner-mail-call",&json!({"to":["D2"],"kind":"request","message":"Own the visual review; acknowledge before working."})).unwrap();
        assert_eq!(sent["accepted_count"], 1);
        let sequence = sent["sequence"].as_u64().unwrap();
        {
            let _scope =
                CommunicationBinding::Selected(std::sync::Arc::new(peer.resources.clone())).enter();
            assert!(communication::has_pending());
            let view = communication::context().unwrap().unwrap();
            assert!(view.content.contains("Own the visual review"));
            communication::acknowledge_presented("synthetic-mail-delivery-fixture").unwrap();
        }
        let delivery = lead
            .resources
            .delivery("owner-mail-call", sequence)
            .unwrap();
        assert_eq!(
            delivery[0]["delivered_turn"],
            "synthetic-mail-delivery-fixture"
        );
        assert_eq!(delivery[0]["replied"], false);
        communication::send_at(&peer.route.scope.database,"D2","ack-call",&json!({"to":["D1"],"reply_to":sent["message_id"],"message":"Received; I own the visual review and will return evidence."})).unwrap();
        assert_eq!(
            lead.resources
                .delivery("owner-mail-call", sequence)
                .unwrap()[0]["replied"],
            true
        );
        let old = route_bytes(&app, &chats[1]);
        assert!(mark_native_communication_offline(&app, &chats[1]).unwrap());
        assert_eq!(old, route_bytes(&app, &chats[1]));
        let inspect =
            communication::administer(&lead.route.scope.database, &json!({"action":"inspect"}))
                .unwrap();
        assert_eq!(inspect["messages"].as_array().unwrap().len(), 2);
        let peer = inspect["destinations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == "D2")
            .unwrap();
        assert_eq!(peer["state"], "offline");
        assert_eq!(peer["enabled"], false);
    }
    #[test]
    fn one_retained_route_is_inherited_but_separate_stores_and_scope_changes_are_rejected() {
        let (_temp, app, chats) = fixture();
        let first = enroll_native_communication(
            &app,
            &request(NativeCommunicationRoute::Solo, &chats[..1]),
        )
        .unwrap()
        .remove(0);
        let old = route_bytes(&app, &chats[0]);
        let joined = enroll_native_communication(
            &app,
            &request(
                NativeCommunicationRoute::Team {
                    team_id: uuid::Uuid::new_v4(),
                },
                &chats[..2],
            ),
        )
        .unwrap();
        assert!(
            joined
                .iter()
                .all(|r| r.route.scope.database == first.route.scope.database)
        );
        assert_eq!(old, route_bytes(&app, &chats[0]));
        let (_other, other_app, other_chats) = fixture();
        for chat in &other_chats[..2] {
            enroll_native_communication(
                &other_app,
                &request(NativeCommunicationRoute::Solo, std::slice::from_ref(chat)),
            )
            .unwrap();
        }
        let old = other_chats[..2]
            .iter()
            .map(|c| route_bytes(&other_app, c))
            .collect::<Vec<_>>();
        assert!(
            enroll_native_communication(
                &other_app,
                &request(
                    NativeCommunicationRoute::Team {
                        team_id: uuid::Uuid::new_v4()
                    },
                    &other_chats[..2]
                )
            )
            .is_err()
        );
        assert_eq!(
            old,
            other_chats[..2]
                .iter()
                .map(|c| route_bytes(&other_app, c))
                .collect::<Vec<_>>()
        );
        let mut changed = request(NativeCommunicationRoute::Solo, &other_chats[..1]);
        changed.project_scope = "another-project".into();
        assert!(enroll_native_communication(&other_app, &changed).is_err());
        changed = request(NativeCommunicationRoute::Solo, &other_chats[..1]);
        changed.members[0].chat.agent_id = "D3".into();
        assert!(enroll_native_communication(&other_app, &changed).is_err());
    }
    #[test]
    fn crash_after_route_publication_replays_once_and_corrupt_route_never_falls_back() {
        let (_temp, app, chats) = fixture();
        let app_root = private_existing(&app).unwrap();
        let root = chat_root(&app_root, &chats[0]).unwrap();
        let value = scope(
            &app_root,
            &root,
            &member(&chats[0]),
            "existing-owner-project",
            root.path().join("communication.sqlite3"),
        )
        .unwrap();
        let receipt = NativeCommunicationRouteReceipt {
            scope_sha256: Sha256Digest::hash(&serde_json::to_vec(&value).unwrap()),
            scope: value,
        };
        let initial = initial_intent(
            receipt.clone(),
            &member(&chats[0]),
            "existing-owner-project",
        )
        .unwrap();
        publish_named(&root, INITIAL_INTENT, &initial).unwrap();
        publish(&root, &receipt).unwrap();
        let before = route_bytes(&app, &chats[0]);
        assert!(!receipt.scope.database.exists());
        let recovered = enroll_native_communication(
            &app,
            &request(NativeCommunicationRoute::Solo, &chats[..1]),
        )
        .unwrap();
        assert_eq!(recovered[0].route, receipt);
        assert_eq!(before, route_bytes(&app, &chats[0]));
        let mut bad: serde_json::Value = serde_json::from_slice(&before).unwrap();
        bad["scope"]["project_scope"] = json!("changed-without-checksum");
        std::fs::write(root.path().join(RECORD), serde_json::to_vec(&bad).unwrap()).unwrap();
        assert!(retained_native_communication_route(&app, &chats[0]).is_err());
        assert!(
            enroll_native_communication(
                &app,
                &request(NativeCommunicationRoute::Solo, &chats[..1])
            )
            .is_err()
        );
    }
    #[test]
    fn general_team_scope_is_shared_but_cannot_mix_with_owner_project_scope() {
        let (temp, app, chats) = fixture();
        let mut registry =
            OwnerUiRegistry::open(&temp.path().join("metadata"), &app, "H1").unwrap();
        let general = ["D4", "D5"]
            .iter()
            .map(|agent| {
                registry
                    .create_chat(NewChat {
                        id: uuid::Uuid::new_v4().to_string(),
                        name: format!("General {agent}"),
                        host_id: "H1".into(),
                        agent_id: (*agent).into(),
                        target: SelectTarget::General(chats[0].target.root().to_path_buf()),
                        conversation_id: None,
                        model: None,
                        created_ms: 1,
                    })
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let mut selected = request(
            NativeCommunicationRoute::Team {
                team_id: uuid::Uuid::new_v4(),
            },
            &general,
        );
        selected.project_scope = "General".into();
        let receipts = enroll_native_communication(&app, &selected).unwrap();
        assert!(
            receipts
                .iter()
                .all(|r| r.route.scope.source_project_id.is_none())
        );
        assert_eq!(
            receipts[0].route.scope.database,
            receipts[1].route.scope.database
        );
        let mixed = [chats[0].clone(), general[0].clone()];
        assert!(
            enroll_native_communication(
                &app,
                &request(
                    NativeCommunicationRoute::Team {
                        team_id: uuid::Uuid::new_v4()
                    },
                    &mixed
                )
            )
            .is_err()
        );
        assert!(!receipts[0].route.scope.chat_root.join("core").exists());
    }
    #[test]
    fn concurrent_identical_owner_enrollment_keeps_one_route_and_destination() {
        let (_temp, app, chats) = fixture();
        let request = request(NativeCommunicationRoute::Solo, &chats[..1]);
        let gate = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut handles = vec![];
        for _ in 0..2 {
            let app = app.clone();
            let request = request.clone();
            let gate = gate.clone();
            handles.push(std::thread::spawn(move || {
                gate.wait();
                enroll_native_communication(&app, &request)
                    .unwrap()
                    .remove(0)
                    .route
            }));
        }
        let first = handles.remove(0).join().unwrap();
        let second = handles.remove(0).join().unwrap();
        assert_eq!(first, second);
        let inspect =
            communication::administer(&first.scope.database, &json!({"action":"inspect"})).unwrap();
        assert_eq!(inspect["destinations"].as_array().unwrap().len(), 1);
        assert_eq!(
            retained_native_communication_route(&app, &chats[0])
                .unwrap()
                .unwrap(),
            first
        );
    }
    #[cfg(windows)]
    #[test]
    fn native_mail_lock_reuses_qualified_owner_journal_identity_and_records_metadata() {
        let temp = tempfile::tempdir().unwrap();
        let owned = temp.path().join("owner-private-lock-fixture");
        private_fs::create_directory(&owned).unwrap();
        let root = private_existing(&owned).unwrap();
        let name = "synthetic-mail-lock-probe.lock";
        let file = root.create_private_child(name, false).unwrap();
        file.sync_all().unwrap();
        drop(file);
        let (read, before) = root.open_read(name).unwrap();
        use std::os::windows::fs::OpenOptionsExt;
        let writable = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(3)
            .open(root.path().join(name))
            .unwrap();
        let after = file_state(&writable).unwrap();
        let retained_read = file_state(&read).unwrap();
        eprintln!(
            "synthetic_mail_lock_metadata before={before:?} writable={after:?} retained_read={retained_read:?}"
        );
        assert_eq!((before.device, before.inode), (after.device, after.inode));
        assert_eq!(
            (before.device, before.inode),
            (retained_read.device, retained_read.inode)
        );
        assert_eq!((before.links, after.links, retained_read.links), (1, 1, 1));
        assert!(private_fs::is_owner_private(&root.path().join(name)).unwrap());
        drop(writable);
        drop(read);
        let locked = lock(&root, name).unwrap();
        assert_eq!(
            (before.device, before.inode),
            (
                file_state(&locked).unwrap().device,
                file_state(&locked).unwrap().inode
            )
        );
    }
    #[test]
    fn ordinary_sqlite_creation_metadata_is_measured_and_owned_enrollment_precreates_private_db() {
        let (_temp, app, chats) = fixture();
        let app_root = private_existing(&app).unwrap();
        let observed = app.join("synthetic-ordinary-sqlite.sqlite3");
        communication::administer(&observed,&json!({"action":"register","id":"D8","session":ConversationId::new().to_string(),"project":"synthetic-metadata-only","label":"synthetic","host":"H1","state":"offline"})).unwrap();
        let (file, before) = app_root
            .open_read("synthetic-ordinary-sqlite.sqlite3")
            .unwrap();
        let private = private_fs::is_owner_private(&observed).unwrap();
        let after = file_state(&file).unwrap();
        eprintln!(
            "synthetic_ordinary_sqlite_metadata before={before:?} after={after:?} owner_private={private}"
        );
        if !private {
            assert!(verify_database_location(&app_root, &observed).is_err());
        }
        let receipt = enroll_native_communication(
            &app,
            &request(NativeCommunicationRoute::Solo, &chats[..1]),
        )
        .unwrap()
        .remove(0);
        assert!(private_fs::is_owner_private(&receipt.route.scope.database).unwrap());
        let parent = private_existing(receipt.route.scope.database.parent().unwrap()).unwrap();
        let (_file, state) = parent.open_read("communication.sqlite3").unwrap();
        eprintln!("synthetic_owned_sqlite_metadata state={state:?} owner_private=true");
        assert_eq!(state.links, 1);
        #[cfg(unix)]
        assert_eq!(state.mode & 0o077, 0);
    }
    #[cfg(unix)]
    #[test]
    fn preexisting_unsafe_sqlite_is_rejected_without_permission_rewrite() {
        use std::os::unix::fs::PermissionsExt;
        let (_temp, app, chats) = fixture();
        let app_root = private_existing(&app).unwrap();
        let root = chat_root(&app_root, &chats[0]).unwrap();
        let database = root.path().join("communication.sqlite3");
        let file = private_fs::create_file(&database, false).unwrap();
        drop(file);
        std::fs::set_permissions(&database, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            enroll_native_communication(
                &app,
                &request(NativeCommunicationRoute::Solo, &chats[..1])
            )
            .is_err()
        );
        assert_eq!(
            std::fs::metadata(&database).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert!(!root.path().join(RECORD).exists());
    }
    fn staged_team_intents(
        app: &Path,
        chats: &[ChatRecord],
    ) -> (
        NativeCommunicationEnrollmentRequest,
        Vec<(Root, InitialJournal)>,
    ) {
        let request = request(
            NativeCommunicationRoute::Team {
                team_id: uuid::Uuid::new_v4(),
            },
            chats,
        );
        let app = private_existing(app).unwrap();
        let teams = directory(&app.path().join("teams")).unwrap();
        let NativeCommunicationRoute::Team { team_id } = request.route else {
            unreachable!()
        };
        let team = directory(&teams.path().join(team_id.to_string())).unwrap();
        let database = team.path().join("communication.sqlite3");
        let mut staged = vec![];
        for member in &request.members {
            let root = chat_root(&app, &member.chat).unwrap();
            let scope = scope(
                &app,
                &root,
                member,
                &request.project_scope,
                database.clone(),
            )
            .unwrap();
            let receipt = NativeCommunicationRouteReceipt {
                scope_sha256: Sha256Digest::hash(&serde_json::to_vec(&scope).unwrap()),
                scope,
            };
            let journal = initial_intent(receipt, member, &request.project_scope).unwrap();
            publish_named(&root, INITIAL_INTENT, &journal).unwrap();
            staged.push((root, journal));
        }
        (request, staged)
    }
    fn commit_staged_initial(journal: &InitialJournal) -> serde_json::Value {
        let parent =
            private_existing(journal.intent.route.scope.database.parent().unwrap()).unwrap();
        if !journal.intent.route.scope.database.exists() {
            let file = parent
                .create_private_child("communication.sqlite3", false)
                .unwrap();
            file.sync_all().unwrap();
        }
        communication::administer(&journal.intent.route.scope.database,&json!({"action":"enroll_initial","intent_sha256":journal.intent_sha256,"intent_json":serde_json::to_string(&journal.intent).unwrap()})).unwrap()
    }
    fn mark_staged_complete(root: &Root, journal: &InitialJournal, receipt: serde_json::Value) {
        let complete = InitialComplete {
            version: 1,
            intent_sha256: journal.intent_sha256,
            receipt_sha256: Sha256Digest::hash(&serde_json::to_vec(&receipt).unwrap()),
            broker_receipt: receipt,
        };
        publish_named(root, INITIAL_COMPLETE, &complete).unwrap();
    }
    #[test]
    fn exact_owner_intents_before_route_or_db_recover_all_permitted_team_peers() {
        let (_temp, app, chats) = fixture();
        let (request, staged) = staged_team_intents(&app, &chats[..2]);
        for (root, journal) in &staged {
            assert!(!root.path().join(RECORD).exists());
            assert!(!journal.intent.route.scope.database.exists());
            assert!(
                native_communication_initial_enrollment_pending(
                    &app,
                    &request
                        .members
                        .iter()
                        .find(|m| m.chat.conversation_id
                            == journal.intent.route.scope.conversation_id)
                        .unwrap()
                        .chat
                )
                .unwrap()
            );
        }
        let original = staged
            .iter()
            .map(|(root, _)| std::fs::read(root.path().join(INITIAL_INTENT)).unwrap())
            .collect::<Vec<_>>();
        let receipts = enroll_native_communication(&app, &request).unwrap();
        assert_eq!(receipts.len(), 2);
        for ((root, journal), bytes) in staged.iter().zip(original) {
            assert_eq!(
                std::fs::read(root.path().join(INITIAL_INTENT)).unwrap(),
                bytes
            );
            assert!(complete_matches(root, journal).unwrap());
            assert!(!root.path().join("core").exists());
        }
        let db = Connection::open(&receipts[0].route.scope.database).unwrap();
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM owner_initial_enrollments", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap(),
            2
        );
    }
    #[test]
    fn partial_team_recovery_completes_only_incomplete_peers_without_resetting_live_state_or_mail()
    {
        let (_temp, app, chats) = fixture();
        let (request, staged) = staged_team_intents(&app, &chats[..2]);
        for (root, journal) in &staged {
            publish(root, &journal.intent.route).unwrap();
        }
        let (first_root, first) = &staged[0];
        let result = commit_staged_initial(first);
        mark_staged_complete(first_root, first, result);
        let database = &first.intent.route.scope.database;
        communication::administer(database,&json!({"action":"register","id":"D9","session":ConversationId::new().to_string(),"project":request.project_scope,"label":"Untouched existing observer","host":"H1","state":"available"})).unwrap();
        communication::send_at(
            database,
            "D1",
            "existing-mail",
            &json!({"to":["D9"],"message":"Existing mail must survive partial team enrollment."}),
        )
        .unwrap();
        for action in [
            json!({"action":"role","id":"D1","role":"unassigned"}),
            json!({"action":"state","id":"D1","state":"working","enabled":false}),
        ] {
            communication::administer(database, &action).unwrap();
        }
        let before = communication::administer(database, &json!({"action":"inspect"})).unwrap();
        let first_bytes = std::fs::read(first_root.path().join(RECORD)).unwrap();
        enroll_native_communication(&app, &request).unwrap();
        let after = communication::administer(database, &json!({"action":"inspect"})).unwrap();
        assert_eq!(before["messages"], after["messages"]);
        for id in ["D1", "D9"] {
            let old = before["destinations"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["id"] == id)
                .unwrap();
            let current = after["destinations"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["id"] == id)
                .unwrap();
            assert_eq!(old, current);
        }
        assert_eq!(
            std::fs::read(first_root.path().join(RECORD)).unwrap(),
            first_bytes
        );
        let db = Connection::open(database).unwrap();
        assert_eq!(
            db.query_row("SELECT role FROM peer_roles WHERE id='D1'", [], |r| r
                .get::<_, String>(0))
                .unwrap(),
            "unassigned"
        );
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM owner_initial_enrollments", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap(),
            2
        );
    }
    #[test]
    fn commit_before_completion_marker_recovers_from_atomic_receipt_not_mutable_peer_state() {
        let (_temp, app, chats) = fixture();
        let (_request, staged) = staged_team_intents(&app, &chats[..1]);
        let (root, journal) = &staged[0];
        publish(root, &journal.intent.route).unwrap();
        let committed = commit_staged_initial(journal);
        communication::administer(
            &journal.intent.route.scope.database,
            &json!({"action":"role","id":"D1","role":"worker"}),
        )
        .unwrap();
        communication::administer(
            &journal.intent.route.scope.database,
            &json!({"action":"state","id":"D1","state":"working","enabled":false}),
        )
        .unwrap();
        let before = communication::administer(
            &journal.intent.route.scope.database,
            &json!({"action":"inspect"}),
        )
        .unwrap();
        let raw = std::fs::read(root.path().join(INITIAL_INTENT)).unwrap();
        assert!(native_communication_initial_enrollment_pending(&app, &chats[0]).unwrap());
        recover_native_communication_initial_enrollment(&app, &chats[0]).unwrap();
        assert!(!native_communication_initial_enrollment_pending(&app, &chats[0]).unwrap());
        assert_eq!(
            read_named::<InitialComplete>(root, INITIAL_COMPLETE)
                .unwrap()
                .unwrap()
                .broker_receipt,
            committed
        );
        assert_eq!(
            std::fs::read(root.path().join(INITIAL_INTENT)).unwrap(),
            raw
        );
        assert_eq!(
            communication::administer(
                &journal.intent.route.scope.database,
                &json!({"action":"inspect"})
            )
            .unwrap(),
            before
        );
    }
    #[test]
    fn old_route_without_owner_intent_never_invents_missing_registration_or_resets_existing_peer() {
        let (_temp, app, chats) = fixture();
        let app_root = private_existing(&app).unwrap();
        let root = chat_root(&app_root, &chats[0]).unwrap();
        let value = scope(
            &app_root,
            &root,
            &member(&chats[0]),
            "existing-owner-project",
            root.path().join("communication.sqlite3"),
        )
        .unwrap();
        let receipt = NativeCommunicationRouteReceipt {
            scope_sha256: Sha256Digest::hash(&serde_json::to_vec(&value).unwrap()),
            scope: value,
        };
        publish(&root, &receipt).unwrap();
        assert!(
            enroll_native_communication(
                &app,
                &request(NativeCommunicationRoute::Solo, &chats[..1])
            )
            .is_err()
        );
        assert!(!receipt.scope.database.exists());
        assert!(!root.path().join(INITIAL_INTENT).exists());
        let file = root
            .create_private_child("communication.sqlite3", false)
            .unwrap();
        drop(file);
        communication::administer(&receipt.scope.database,&json!({"action":"register","id":"D1","session":chats[0].conversation_id.to_string(),"project":"existing-owner-project","label":"Existing legacy peer","host":"H1","state":"working"})).unwrap();
        communication::administer(
            &receipt.scope.database,
            &json!({"action":"state","id":"D1","state":"offline","enabled":false}),
        )
        .unwrap();
        let before =
            communication::administer(&receipt.scope.database, &json!({"action":"inspect"}))
                .unwrap();
        enroll_native_communication(&app, &request(NativeCommunicationRoute::Solo, &chats[..1]))
            .unwrap();
        assert_eq!(
            communication::administer(&receipt.scope.database, &json!({"action":"inspect"}))
                .unwrap(),
            before
        );
        assert!(!root.path().join(INITIAL_INTENT).exists());
    }
    #[test]
    fn atomic_initial_owner_api_rejects_changed_identity_or_session_without_other_peer_mail_mutation()
     {
        let (_temp, app, chats) = fixture();
        let enrolled = enroll_native_communication(
            &app,
            &request(NativeCommunicationRoute::Solo, &chats[..1]),
        )
        .unwrap()
        .remove(0);
        let root = private_existing(&enrolled.route.scope.chat_root).unwrap();
        let journal = read_initial(&root).unwrap().unwrap();
        let before =
            communication::administer(enrolled.resources.database(), &json!({"action":"inspect"}))
                .unwrap();
        for change in 0..2 {
            let mut changed = journal.intent.clone();
            if change == 0 {
                changed.registration.project = "different-owner-project".into();
            } else {
                changed.registration.id = "D8".into();
            }
            let raw = serde_json::to_string(&changed).unwrap();
            let sha = Sha256Digest::hash(raw.as_bytes());
            assert!(
                communication::administer(
                    enrolled.resources.database(),
                    &json!({"action":"enroll_initial","intent_json":raw,"intent_sha256":sha})
                )
                .is_err()
            );
        }
        assert_eq!(
            communication::administer(enrolled.resources.database(), &json!({"action":"inspect"}))
                .unwrap(),
            before
        );
        let db = Connection::open(enrolled.resources.database()).unwrap();
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM owner_initial_enrollments", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap(),
            1
        );
        assert!(complete_matches(&root, &journal).unwrap());
    }
    fn qualification_permission(chat:&ChatRecord)->crate::native_launch_authority::NativeQualificationReceipt {
        // Trusted-call metadata fixture only; not a model/qualification pass.
        let sha=Sha256Digest::hash(b"CPU scope fixture, no model proof");
        crate::native_launch_authority::NativeQualificationReceipt{version:1,agent_id:chat.agent_id.clone(),execution_host_id:chat.host_id.clone(),chat_id:chat.id.clone(),connection_id:"fixture-local".into(),job_id:"fixture-job".into(),operation_id:uuid::Uuid::new_v4().to_string(),permit_sha256:sha,config_hash:sha,inference_recipe_sha256:sha,process_sha256:sha,qualification_only:true}
    }
    #[test]
    fn exact_qualification_repairs_existing_disabled_solo_mail_without_enabling_the_slot() {
        let(_temp,app,chats)=fixture();let chat=&chats[0];let receipt=qualification_permission(chat);
        let mut request=request(NativeCommunicationRoute::Solo,std::slice::from_ref(chat));request.project_scope=format!("qualification-{}",receipt.job_id);request.members[0].enabled=false;
        let enrolled=enroll_native_communication(&app,&request).unwrap().remove(0);let route_path=enrolled.route.scope.chat_root.join(RECORD);let route_bytes=std::fs::read(&route_path).unwrap();
        let registry=app.join("agents");crate::agents::create_slot_if_absent(&registry,json!({"id":"D1","connection_id":"fixture-local","gpu":"0","profile":"fixture-profile","context_tokens":86016,"role":"unassigned","temporary":false})).unwrap();
        let before=crate::agents::inspect_readonly(&registry).unwrap().unwrap();assert_eq!(before["agents"][0]["enabled"],false);
        assert!(enrolled.resources.configured().is_err());
        activate_qualification_solo_peer(&app,chat,&receipt).unwrap();activate_qualification_solo_peer(&app,chat,&receipt).unwrap();
        enrolled.resources.configured().unwrap();assert_eq!(std::fs::read(route_path).unwrap(),route_bytes);
        assert_eq!(crate::agents::inspect_readonly(&registry).unwrap().unwrap(),before,"No slot enable, lease, profile or preference mutation");
        let state=communication::administer(enrolled.resources.database(),&json!({"action":"inspect"})).unwrap();
        assert_eq!(state["destinations"].as_array().unwrap().len(),1);assert_eq!(state["destinations"][0]["enabled"],true);
        assert_eq!(state["destinations"][0]["state"],"available");
        let db=Connection::open_with_flags(enrolled.resources.database(),OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();assert_eq!(db.query_row("SELECT COUNT(*) FROM messages",[],|r|r.get::<_,i64>(0)).unwrap(),0);
        let mut wrong=receipt.clone();wrong.permit_sha256=Sha256Digest::hash(b"another permission");assert!(activate_qualification_solo_peer(&app,chat,&wrong).is_err());
    }
    #[test]
    fn qualification_general_uses_private_job_folder_without_a_project_record() {
        let(_temp,app,chats)=fixture();
        for inside in [true,false] {
            let mut chat=chats[0].clone();chat.id=uuid::Uuid::new_v4().to_string();chat.conversation_id=ConversationId::new();
            let folder=if inside {app.join("native-connector-jobs/fixture-job/general")}else{app.join("ordinary-general")};
            std::fs::create_dir_all(&folder).unwrap();private_fs::restrict(&folder).unwrap();
            chat.target=crate::owner_ui_registry::ChatTarget::General{working_directory:folder,index_id:ProjectId::new()};
            let receipt=qualification_permission(&chat);
            let mut selected=request(NativeCommunicationRoute::Solo,std::slice::from_ref(&chat));selected.project_scope="General".into();selected.members[0].enabled=false;
            let enrolled=enroll_native_communication(&app,&selected).unwrap().remove(0);
            let activated=activate_qualification_solo_peer(&app,&chat,&receipt);
            assert_eq!(activated.is_ok(),inside,"{activated:?}");
            assert_eq!(enrolled.resources.configured().is_ok(),inside);
        }
    }
    #[test]
    fn qualification_mail_rejects_invalid_wrong_chat_team_and_additional_peers() {
        let(_temp,app,chats)=fixture();let chat=&chats[0];let receipt=qualification_permission(chat);
        let mut solo=request(NativeCommunicationRoute::Solo,std::slice::from_ref(chat));solo.project_scope=format!("qualification-{}",receipt.job_id);solo.members[0].enabled=false;
        let enrolled=enroll_native_communication(&app,&solo).unwrap().remove(0);
        let mut invalid=receipt.clone();invalid.qualification_only=false;assert!(activate_qualification_solo_peer(&app,chat,&invalid).is_err());
        let mut wrong=chat.clone();wrong.id=uuid::Uuid::new_v4().to_string();assert!(activate_qualification_solo_peer(&app,&wrong,&receipt).is_err());
        assert!(enrolled.resources.configured().is_err());
        communication::administer(enrolled.resources.database(),&json!({"action":"register","id":"D2","session":chats[1].conversation_id.to_string(),"project":solo.project_scope,"label":"Unexpected peer","host":"H1","state":"offline"})).unwrap();
        assert!(activate_qualification_solo_peer(&app,chat,&receipt).is_err());assert!(enrolled.resources.configured().is_err());
        let(_team_temp,team_app,team_chats)=fixture();let receipt=qualification_permission(&team_chats[0]);let mut team=request(NativeCommunicationRoute::Team{team_id:uuid::Uuid::new_v4()},&team_chats[..2]);
        team.project_scope=format!("qualification-{}",receipt.job_id);for member in &mut team.members{member.enabled=false;}
        let routes=enroll_native_communication(&team_app,&team).unwrap();assert!(activate_qualification_solo_peer(&team_app,&team_chats[0],&receipt).is_err());assert!(routes[0].resources.configured().is_err());
    }

}
