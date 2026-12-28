//! Explicit agent mail selection. Delivery policy and messages stay in communication.rs.
use local_ai_core::Sha256Digest;
use local_ai_host::filesystem::{FileState, Root};
use rusqlite::{Connection, OpenFlags};
use serde_json::json;
use std::{
    cell::RefCell,
    marker::PhantomData,
    path::{Path, PathBuf},
    rc::Rc,
    sync::Arc,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommunicationResources {
    database: PathBuf,
    parent_identity: (u64, u64),
    database_identity: (u64, u64),
    agent: String,
    session: String,
    project: String,
    identity: Sha256Digest,
}
fn identity(state: FileState) -> (u64, u64) {
    (state.device, state.inode)
}
impl CommunicationResources {
    /// Registration belongs to the owner. Selecting an existing registration
    /// never creates a destination, opens a model or consumes a queued message.
    pub fn open(database: &Path, agent: &str, session: &str, project: &str) -> Result<Self> {
        if !database.is_absolute() || agent.is_empty() || session.is_empty() || project.is_empty() {
            return Err("Missing communication selection".into());
        }
        let name = database
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("Invalid mail database filename")?;
        let root = Root::open(database.parent().ok_or("Missing mail database parent")?)?;
        let (_file, state) = root.open_read(name)?;
        let database = root.path().join(name);
        let db = Connection::open_with_flags(&database, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        verify_registration(&db, agent, session, project)?;
        let parent_identity = identity(root.identity()?);
        let database_identity = identity(state);
        let digest = Sha256Digest::hash(&serde_json::to_vec(&json!([
            "native-communication-binding-v1",
            database,
            parent_identity,
            database_identity,
            agent,
            session,
            project
        ]))?);
        Ok(Self {
            database,
            parent_identity,
            database_identity,
            agent: agent.into(),
            session: session.into(),
            project: project.into(),
            identity: digest,
        })
    }
    pub fn identity(&self) -> Sha256Digest {
        self.identity
    }
    pub fn database(&self) -> &Path {
        &self.database
    }
    pub fn agent_id(&self) -> &str {
        &self.agent
    }
    pub(crate) fn verify_session(
        &self,
        agent: &str,
        conversation: local_ai_core::ConversationId,
    ) -> Result<()> {
        if self.agent != agent || self.session != conversation.to_string() {
            return Err("Communication selection belongs to another agent/chat".into());
        }
        Ok(())
    }
    fn verified_connection(&self, readonly: bool) -> Result<Connection> {
        let root = Root::open(
            self.database
                .parent()
                .ok_or("Missing mail database parent")?,
        )?;
        let name = self
            .database
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("Invalid mail database filename")?;
        let (_file, state) = root.open_read(name)?;
        if identity(root.identity()?) != self.parent_identity
            || identity(state) != self.database_identity
        {
            return Err("Selected mail database identity changed".into());
        }
        let db = if readonly {
            Connection::open_with_flags(&self.database, OpenFlags::SQLITE_OPEN_READ_ONLY)?
        } else {
            super::open(&self.database)?
        };
        verify_registration(&db, &self.agent, &self.session, &self.project)?;
        let (_, after) = root.open_read(name)?;
        if identity(after) != self.database_identity {
            return Err("Selected mail database identity changed".into());
        }
        Ok(db)
    }
    pub(crate) fn configured(&self) -> Result<(Connection, String)> {
        let db = self.verified_connection(false)?;
        if !super::identity(&db, &self.agent)?.1 {
            return Err("communication disabled".into());
        }
        Ok((db, self.agent.clone()))
    }
    /// Read-only owner projection. This observes delivery/replies; it never
    /// acknowledges messages, enables a peer or dispatches another model.
    pub(crate) fn owner_role(&self) -> Result<String> {
        let db = self.verified_connection(true)?;
        let role: String = db.query_row("SELECT COALESCE((SELECT role FROM peer_roles WHERE id=?), 'unassigned')", [&self.agent], |row| row.get(0))?;
        if !matches!(role.as_str(), "manager" | "worker" | "unassigned") { return Err("Invalid retained peer role".into()); }
        Ok(role)
    }
    pub fn delivery(&self, call_id: &str, sequence: u64) -> Result<Vec<serde_json::Value>> {
        let db = self.verified_connection(true)?;
        db.busy_timeout(std::time::Duration::from_millis(500))?;
        let (actual, message_id): (i64, String) = db.query_row(
            "SELECT sequence,message_id FROM sends WHERE sender=? AND call_id=?",
            rusqlite::params![self.agent, call_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if u64::try_from(actual)? != sequence {
            return Err("Delivery observation differs from the retained send".into());
        }
        let mut statement=db.prepare("SELECT m.recipient,m.delivered_turn,m.kind,EXISTS(SELECT 1 FROM messages r WHERE r.reply_to=m.message_id AND r.sender=m.recipient AND r.recipient=m.sender) FROM messages m WHERE m.message_id=? AND m.sender=? ORDER BY m.seq LIMIT 64")?;
        Ok(statement.query_map(rusqlite::params![message_id,self.agent],|row|Ok(json!({"recipient":row.get::<_,String>(0)?,"delivered_turn":row.get::<_,Option<String>>(1)?,"kind":row.get::<_,String>(2)?,"replied":row.get::<_,bool>(3)?})))?.collect::<std::result::Result<Vec<_>,_>>()?)
    }
}
fn verify_registration(db: &Connection, agent: &str, session: &str, project: &str) -> Result<()> {
    let actual: (String, String) = db.query_row(
        "SELECT session,project FROM destinations WHERE id=?",
        [agent],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if actual.0 != session || actual.1 != project {
        return Err("Communication registration differs from the selected session/project".into());
    }
    Ok(())
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CommunicationBinding {
    LegacyEnvironment,
    Disabled,
    Selected(Arc<CommunicationResources>),
}
impl CommunicationBinding {
    pub fn identity(&self) -> Option<Sha256Digest> {
        match self {
            Self::LegacyEnvironment => None,
            Self::Disabled => Some(Sha256Digest::hash(b"native-communication-disabled-v1")),
            Self::Selected(resources) => Some(resources.identity()),
        }
    }
    pub fn enter(&self) -> Scope {
        enter(Some(self.clone()))
    }
}
thread_local! {static CURRENT:RefCell<Option<CommunicationBinding>>=const{RefCell::new(None)};}
pub struct Scope {
    previous: Option<CommunicationBinding>,
    _thread_bound: PhantomData<Rc<()>>,
}
fn enter(value: Option<CommunicationBinding>) -> Scope {
    let previous = CURRENT.with(|slot| slot.replace(value));
    Scope {
        previous,
        _thread_bound: PhantomData,
    }
}
impl Drop for Scope {
    fn drop(&mut self) {
        CURRENT.with(|slot| {
            slot.replace(self.previous.take());
        });
    }
}
pub(crate) fn current() -> Option<CommunicationBinding> {
    CURRENT.with(|slot| slot.borrow().clone())
}
#[derive(Clone)]
pub struct CapturedScope(Option<CommunicationBinding>);
impl CapturedScope {
    pub fn capture() -> Self {
        Self(current())
    }
    pub fn run<T>(&self, work: impl FnOnce() -> T) -> T {
        let _scope = enter(self.0.clone());
        work()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::communication as mail;
    fn register(path: &Path, id: &str) {
        mail::administer(path,&json!({"action":"register","id":id,"session":format!("chat-{id}"),"project":"project","label":id,"host":"host","state":"available"})).unwrap();
    }
    fn resources(path: &Path, id: &str) -> CommunicationBinding {
        CommunicationBinding::Selected(Arc::new(
            CommunicationResources::open(path, id, &format!("chat-{id}"), "project").unwrap(),
        ))
    }
    fn input(text: &str) -> local_ai_core::ToolCallProposal {
        local_ai_core::ToolCallProposal {
            call_id: local_ai_core::MessageId::new(),
            name: mail::TOOL.into(),
            arguments: json!({"to":["D2"],"kind":"request","message":text}),
        }
    }
    fn view() -> serde_json::Value {
        serde_json::from_str(&mail::context().unwrap().unwrap().content).unwrap()
    }
    #[test]
    fn selected_sender_scopes_retain_independent_snapshots_and_ack_only_their_batch() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("mail.db");
        register(&path, "D1");
        register(&path, "D2");
        let d1 = resources(&path, "D1");
        let d2 = resources(&path, "D2");
        let call = input("first");
        {
            let _scope = d1.enter();
            let sent = mail::execute(&call);
            assert_eq!(sent["accepted_count"], 1);
            assert_eq!(sent, mail::execute(&call));
        }
        let first;
        {
            let _scope = d2.enter();
            first = view();
            assert_eq!(first["self"], "D2");
            assert_eq!(first["inbox"].as_array().unwrap().len(), 1);
        }
        {
            let _scope = d1.enter();
            assert_eq!(view()["self"], "D1");
            assert_eq!(mail::execute(&input("second"))["accepted_count"], 1);
        }
        {
            let _scope = d2.enter();
            assert_eq!(
                view(),
                first,
                "A pending inference retains its exact receiving snapshot across multiplexing"
            );
            mail::acknowledge_presented("d2-turn").unwrap();
            let next = view();
            assert_eq!(next["inbox"].as_array().unwrap().len(), 1);
            assert_eq!(next["inbox"][0]["message"], "second");
        }
        let inspected = mail::administer(&path, &json!({"action":"inspect"})).unwrap();
        assert_eq!(inspected["messages"].as_array().unwrap().len(), 2);
        assert_eq!(inspected["messages"][0]["delivered_turn"], "d2-turn");
        assert!(inspected["messages"][1]["delivered_turn"].is_null());
    }
    #[test]
    fn same_agent_ids_on_different_mail_stores_and_captured_workers_do_not_leak() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let paths = [first.path().join("mail.db"), second.path().join("mail.db")];
        for (i, path) in paths.iter().enumerate() {
            register(path, "D1");
            register(path, "D2");
            mail::send_at(
                path,
                "D1",
                &format!("call-{i}"),
                &json!({"to":["D2"],"message":format!("store-{i}")}),
            )
            .unwrap();
        }
        let a = resources(&paths[0], "D2");
        let b = resources(&paths[1], "D2");
        let _a = a.enter();
        let saved = view();
        assert_eq!(saved["inbox"][0]["message"], "store-0");
        {
            let _b = b.enter();
            assert_eq!(view()["inbox"][0]["message"], "store-1");
            let captured = CapturedScope::capture();
            std::thread::spawn(move || {
                captured.run(|| assert_eq!(view()["inbox"][0]["message"], "store-1"))
            })
            .join()
            .unwrap();
            assert!(
                std::panic::catch_unwind(|| {
                    let _disabled = CommunicationBinding::Disabled.enter();
                    assert!(!mail::enabled());
                    assert!(mail::context().unwrap().is_none());
                    panic!("fixture");
                })
                .is_err()
            );
            assert_eq!(view()["inbox"][0]["message"], "store-1");
        }
        assert_eq!(view(), saved);
    }
    #[test]
    fn selected_registration_cannot_be_attached_to_another_agent_or_conversation() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("mail.db");
        let conversation = local_ai_core::ConversationId::new();
        mail::administer(&path,&json!({"action":"register","id":"D1","session":conversation.to_string(),"project":"project","label":"D1","host":"host","state":"available"})).unwrap();
        let resources =
            CommunicationResources::open(&path, "D1", &conversation.to_string(), "project")
                .unwrap();
        assert!(resources.verify_session("D1", conversation).is_ok());
        assert!(resources.verify_session("D2", conversation).is_err());
        assert!(
            resources
                .verify_session("D1", local_ai_core::ConversationId::new())
                .is_err()
        );
    }
    #[test]
    fn wrong_registration_replaced_database_and_disabled_selection_have_no_mail_effects() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("mail.db");
        register(&path, "D1");
        register(&path, "D2");
        assert!(CommunicationResources::open(&path, "D1", "wrong-session", "project").is_err());
        assert!(CommunicationResources::open(&path, "D1", "chat-D1", "other-project").is_err());
        let selected = resources(&path, "D1");
        {
            let _disabled = CommunicationBinding::Disabled.enter();
            assert!(!mail::enabled());
            assert_eq!(mail::execute(&input("must not send"))["accepted_count"], 0);
        }
        assert!(
            mail::administer(&path, &json!({"action":"inspect"})).unwrap()["messages"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        std::fs::rename(&path, temp.path().join("old-mail.db")).unwrap();
        register(&path, "D1");
        register(&path, "D2");
        let _scope = selected.enter();
        assert_eq!(
            mail::execute(&input("wrong replacement"))["accepted_count"],
            0
        );
        assert!(
            mail::administer(&path, &json!({"action":"inspect"})).unwrap()["messages"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }
}
