//! Owner team sessions and addressed-message outbox. No inference or tool execution.
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap,path::{Path,PathBuf},sync::{Arc,Mutex,OnceLock,Weak}};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Debug)]
pub(crate) struct StorageError {
    pub(crate) phase: &'static str,
    pub(crate) source: rusqlite::Error,
}
impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f,"Team storage {} failed",self.phase)
    }
}
impl std::error::Error for StorageError {
    fn source(&self)->Option<&(dyn std::error::Error+'static)>{Some(&self.source)}
}
fn sql_phase<T>(phase:&'static str,result:rusqlite::Result<T>)->Result<T>{
    result.map_err(|source|Box::new(StorageError{phase,source}) as Box<dyn std::error::Error>)
}

/// One desktop store has one in-process SQL owner. Keep the connection's final
/// WAL close inside the same boundary as schema setup and the transaction;
/// simultaneous UI/mail clients must not race WAL setup against one another.
/// Different stores remain independent and SQLite still arbitrates other processes.
fn with_database<T>(path:&Path,work:impl FnOnce(&mut Connection)->Result<T>)->Result<T>{
    static GATES:OnceLock<Mutex<BTreeMap<PathBuf,Weak<Mutex<()>>>>>=OnceLock::new();
    let key=if path==Path::new(":memory:"){path.to_owned()}else{
        let parent=path.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        std::fs::create_dir_all(parent)?;
        local_ai_host::private_fs::restrict(parent)?;
        match path.canonicalize(){Ok(path)=>path,Err(error)if error.kind()==std::io::ErrorKind::NotFound=>parent.canonicalize()?.join(path.file_name().ok_or("Missing team database name")?),Err(error)=>return Err(error.into())}
    };
    let gate={
        let mut gates=GATES.get_or_init(Default::default).lock().map_err(|_|"Team store ownership unavailable")?;
        gates.retain(|_,gate|gate.strong_count()>0);
        match gates.get(&key).and_then(Weak::upgrade){Some(gate)=>gate,None=>{
            let gate=Arc::new(Mutex::new(()));gates.insert(key,Arc::downgrade(&gate));gate
        }}
    };
    let _guard=gate.lock().map_err(|_|"Team store ownership unavailable")?;
    let mut db=open(path)?;
    work(&mut db)
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Member {
    agent_id: String,
    chat_id: String,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StartPolicy {
    agent_id: String,
    allowed: bool,
    config_hash: String,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Assignment {
    agent_id: String,
    category: String,
    role: String,
    #[serde(default)]
    responsibility: String,
    #[serde(default)]
    manager_id: Option<String>,
    #[serde(default)]
    lead: bool,
    #[serde(default)]
    coordinator: bool,
}
#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    List,
    Read {
        id: String,
        #[serde(default)]
        before: Option<i64>,
    },
    Create {
        id: String,
        name: String,
        project: String,
        folder: String,
        members: Vec<Member>,
    },
    Members {
        id: String,
        members: Vec<Member>,
    },
    Organize {
        id: String,
        assignments: Vec<Assignment>,
    },
    TeamStart {
        id: String,
        policies: Vec<StartPolicy>,
    },
    ClaimStart {
        id: String,
        key: String,
        message_id: String,
        sender: String,
        recipient: String,
        config_hash: String,
    },
    StartProgress {
        id: String,
        key: String,
        status: String,
        #[serde(default)]
        activation_job: Option<String>,
        #[serde(default)]
        error: String,
    },
    State {
        id: String,
        state: String,
    },
    Remove {
        id: String,
    },
    Post {
        id: String,
        message_id: String,
        text: String,
        to: Vec<String>,
    },
    Receipt {
        id: String,
        message_id: String,
        agent_id: String,
        status: String,
        detail: String,
    },
}
fn identity(s: &str) -> Result<()> {
    let u = uuid::Uuid::parse_str(s)?;
    if u.to_string() != s || u.get_version_num() != 4 {
        return Err("Use a canonical UUID v4".into());
    }
    Ok(())
}
fn members(v: &[Member]) -> Result<()> {
    if v.is_empty() || v.len() > 64 {
        return Err("Choose 1–64 participants".into());
    }
    let mut ids = std::collections::BTreeSet::new();
    let mut chats = std::collections::BTreeSet::new();
    for m in v {
        let b = m.agent_id.as_bytes();
        if !(2..=3).contains(&b.len())
            || !b[0].is_ascii_uppercase()
            || !b[1..].iter().all(u8::is_ascii_digit)
            || !ids.insert(&m.agent_id)
            || !chats.insert(&m.chat_id)
        {
            return Err("Use unique short agent IDs and saved chats".into());
        }
        identity(&m.chat_id)?;
    }
    Ok(())
}
fn open(path: &Path) -> Result<Connection> {
    if let Some(p) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(p)?;
        local_ai_host::private_fs::restrict(p)?;
    }
    let db = sql_phase("open",Connection::open(path))?;
    if path != Path::new(":memory:") {
        local_ai_host::private_fs::restrict(path)?;
    }
    sql_phase("busy_policy",db.busy_timeout(std::time::Duration::from_secs(5)))?;
    sql_phase("schema",db.execute_batch("PRAGMA journal_mode=WAL;
      CREATE TABLE IF NOT EXISTS teams(id TEXT PRIMARY KEY,name TEXT NOT NULL,project TEXT NOT NULL,folder TEXT NOT NULL,state TEXT NOT NULL,members TEXT NOT NULL,updated INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS messages(sequence INTEGER PRIMARY KEY AUTOINCREMENT,team TEXT NOT NULL,message_id TEXT UNIQUE NOT NULL,text TEXT NOT NULL,targets TEXT NOT NULL,created INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS receipts(message_id TEXT NOT NULL,agent TEXT NOT NULL,status TEXT NOT NULL,detail TEXT NOT NULL,PRIMARY KEY(message_id,agent));
      CREATE TABLE IF NOT EXISTS participant_routes(team TEXT NOT NULL,agent TEXT NOT NULL,chat TEXT NOT NULL,PRIMARY KEY(team,agent));
      CREATE TABLE IF NOT EXISTS team_organization(team TEXT PRIMARY KEY,assignments TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS team_start_policy(team TEXT NOT NULL,agent TEXT NOT NULL,allowed INTEGER NOT NULL,config_hash TEXT NOT NULL,PRIMARY KEY(team,agent));
      CREATE TABLE IF NOT EXISTS team_start_jobs(key TEXT PRIMARY KEY,team TEXT NOT NULL,message_id TEXT NOT NULL,sender TEXT NOT NULL,recipient TEXT NOT NULL,config_hash TEXT NOT NULL,status TEXT NOT NULL,activation_job TEXT,error TEXT NOT NULL,updated INTEGER NOT NULL);"))?;
    sql_phase("indexes",db.execute_batch(
        "CREATE INDEX IF NOT EXISTS team_pending_receipts ON receipts(status,message_id,agent);
        CREATE INDEX IF NOT EXISTS team_message_history ON messages(team,sequence);",
    ))?;
    Ok(db)
}
fn retain_routes(db: &Connection, id: &str, rows: &[Member]) -> Result<()> {
    for m in rows {
        db.execute(
            "INSERT OR IGNORE INTO participant_routes VALUES(?,?,?)",
            params![id, m.agent_id, m.chat_id],
        )?;
        let chat: String = db.query_row(
            "SELECT chat FROM participant_routes WHERE team=? AND agent=?",
            params![id, m.agent_id],
            |r| r.get(0),
        )?;
        if chat != m.chat_id {
            return Err("This participant has another saved route in the team. Use its original chat or start another team".into());
        }
    }
    Ok(())
}
fn team(db: &Connection, id: &str) -> Result<Value> {
    identity(id)?;
    let mut value=db.query_row("SELECT id,name,project,folder,state,members,updated FROM teams WHERE id=?",[id],|r|Ok(json!({"id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?,"project":r.get::<_,String>(2)?,"folder":r.get::<_,String>(3)?,"state":r.get::<_,String>(4)?,"members":serde_json::from_str::<Value>(&r.get::<_,String>(5)?).unwrap_or(json!([])),"updated_ms":r.get::<_,i64>(6)?})))?;
    let saved: Option<String> = db
        .query_row(
            "SELECT assignments FROM team_organization WHERE team=?",
            [id],
            |r| r.get(0),
        )
        .optional()?;
    value["assignments"] = saved
        .map(|s| serde_json::from_str(&s))
        .transpose()?
        .unwrap_or(json!([]));
    value["dispatch_policies"]=json!(db.prepare("SELECT agent,allowed,config_hash FROM team_start_policy WHERE team=? ORDER BY agent")?.query_map([id],|r|Ok(json!({"agent_id":r.get::<_,String>(0)?,"allowed":r.get::<_,bool>(1)?,"config_hash":r.get::<_,String>(2)?})))?.collect::<std::result::Result<Vec<_>,_>>()?);
    value["dispatch_jobs"]=json!(db.prepare("SELECT key,message_id,sender,recipient,config_hash,status,activation_job,error FROM team_start_jobs WHERE team=? ORDER BY (status IN ('pending','activating','starting')) DESC,updated DESC,key LIMIT 64")?.query_map([id],|r|Ok(json!({"key":r.get::<_,String>(0)?,"message_id":r.get::<_,String>(1)?,"sender":r.get::<_,String>(2)?,"recipient":r.get::<_,String>(3)?,"config_hash":r.get::<_,String>(4)?,"status":r.get::<_,String>(5)?,"activation_job":r.get::<_,Option<String>>(6)?,"error":r.get::<_,String>(7)?})))?.collect::<std::result::Result<Vec<_>,_>>()?);
    value["owner_brief"] = json!(
        db.query_row(
            "SELECT text FROM messages WHERE team=? ORDER BY sequence LIMIT 1",
            [id],
            |r| r.get::<_, String>(0)
        )
        .optional()?
        .unwrap_or_default()
    );
    Ok(value)
}
fn validate_assignments(rows: &[Assignment], participants: &[Member]) -> Result<()> {
    let mut ids = std::collections::BTreeSet::new();
    let mut managers = std::collections::BTreeMap::<&str, usize>::new();
    let mut leads = std::collections::BTreeSet::new();
    let mut coordinator = false;
    for row in rows {
        if !participants.iter().any(|m| m.agent_id == row.agent_id) || !ids.insert(&row.agent_id) {
            return Err("Assign each current participant at most once".into());
        }
        if !["signals", "cyber", "research", "engineering"].contains(&row.category.as_str())
            || !["manager", "worker", "unassigned"].contains(&row.role.as_str())
        {
            return Err("Choose a valid category and configured role".into());
        }
        if row.responsibility.len() > 160 || row.responsibility.chars().any(char::is_control) {
            return Err("Keep responsibilities within 160 bytes on one line".into());
        }
        if row.role == "manager" {
            let n = managers.entry(&row.category).or_default();
            *n += 1;
            if *n > 4 {
                return Err("Each category supports at most four managers".into());
            }
        }
        if row.lead && (row.role != "manager" || !leads.insert(&row.category)) {
            return Err("Choose at most one lead manager per category".into());
        }
        if row.coordinator {
            if coordinator || row.role != "manager" || !row.lead {
                return Err("Choose one lead manager as coordinator".into());
            }
            coordinator = true;
        }
    }
    for row in rows {
        if let Some(id) = &row.manager_id {
            if id == &row.agent_id
                || row.role == "manager"
                || !rows
                    .iter()
                    .any(|m| m.agent_id == *id && m.category == row.category && m.role == "manager")
            {
                return Err("Workers report to one manager in their category".into());
            }
        }
    }
    Ok(())
}
fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}
fn operate(db: &mut Connection, request: Request) -> Result<Value> {
    if let Request::List = request {
        let ids = db
            .prepare("SELECT id FROM teams ORDER BY updated DESC LIMIT 200")?
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        return Ok(json!({"teams":ids.iter().map(|id|team(db,id)).collect::<Result<Vec<_>>>()?}));
    }
    let tx = sql_phase("transaction_begin",db.transaction_with_behavior(TransactionBehavior::Immediate))?;
    let id = match &request {
        Request::Read { id, .. }
        | Request::Create { id, .. }
        | Request::Members { id, .. }
        | Request::Organize { id, .. }
        | Request::TeamStart { id, .. }
        | Request::ClaimStart { id, .. }
        | Request::StartProgress { id, .. }
        | Request::State { id, .. }
        | Request::Remove { id, .. }
        | Request::Post { id, .. }
        | Request::Receipt { id, .. } => id.clone(),
        _ => unreachable!(),
    };
    identity(&id)?;
    let before = if let Request::Read { before, .. } = &request {
        *before
    } else {
        None
    };
    match request {
        Request::Remove { .. } => {
            if team(&tx, &id)?["state"] != "closed" {
                return Err("End this session before removing it".into());
            }
            tx.execute("DELETE FROM receipts WHERE message_id IN (SELECT message_id FROM messages WHERE team=?)",[&id])?;
            for table in [
                "messages",
                "participant_routes",
                "team_organization",
                "team_start_policy",
                "team_start_jobs",
            ] {
                tx.execute(&format!("DELETE FROM {table} WHERE team=?"), [&id])?;
            }
            tx.execute("DELETE FROM teams WHERE id=?", [&id])?;
            tx.commit()?;
            return Ok(json!({"removed":id}));
        }
        Request::Create {
            name,
            project,
            folder,
            members: v,
            ..
        } => {
            members(&v)?;
            if name.trim().is_empty()
                || name.len() > 160
                || project.trim().is_empty()
                || project.len() > 192
                || folder.len() > 2048
                || [name.as_str(), project.as_str(), folder.as_str()]
                    .iter()
                    .any(|s| s.chars().any(char::is_control))
            {
                return Err("Use a team name, project and optional folder".into());
            }
            let old = tx
                .query_row("SELECT id FROM teams WHERE id=?", [&id], |r| {
                    r.get::<_, String>(0)
                })
                .optional()?;
            if old.is_some() {
                return Err("This team already exists".into());
            }
            tx.execute(
                "INSERT INTO teams VALUES(?,?,?,?,'active',?,?)",
                params![id, name, project, folder, serde_json::to_string(&v)?, now()],
            )?;
            retain_routes(&tx, &id, &v)?;
        }
        Request::Members { members: v, .. } => {
            members(&v)?;
            let old = team(&tx, &id)?;
            if old["state"] == "closed" {
                return Err("This team has ended".into());
            }
            let previous: Vec<Member> = serde_json::from_value(old["members"].clone())?;
            if v.iter().any(|m| {
                previous
                    .iter()
                    .any(|p| p.agent_id == m.agent_id && p.chat_id != m.chat_id)
            }) {
                return Err(
                    "A team participant keeps its saved chat. Use explicit takeover in Main".into(),
                );
            }
            let pending:i64=tx.query_row("SELECT COUNT(*) FROM receipts r JOIN messages m ON m.message_id=r.message_id WHERE m.team=? AND r.status='pending'",[&id],|r|r.get(0))?;
            if pending > 0 {
                return Err("Wait for pending deliveries before changing participants".into());
            }
            retain_routes(&tx, &id, &previous)?;
            retain_routes(&tx, &id, &v)?;
            tx.execute(
                "UPDATE teams SET members=?,updated=? WHERE id=?",
                params![serde_json::to_string(&v)?, now(), id],
            )?;
            let mut assignments: Vec<Assignment> =
                serde_json::from_value(old["assignments"].clone())?;
            assignments.retain(|a| v.iter().any(|m| m.agent_id == a.agent_id));
            let retained: Vec<String> = assignments.iter().map(|a| a.agent_id.clone()).collect();
            for row in &mut assignments {
                if row
                    .manager_id
                    .as_ref()
                    .is_some_and(|id| !retained.contains(id))
                {
                    row.manager_id = None;
                }
            }
            tx.execute(
                "INSERT OR REPLACE INTO team_organization VALUES(?,?)",
                params![id, serde_json::to_string(&assignments)?],
            )?;
            for old_member in previous
                .iter()
                .filter(|m| !v.iter().any(|n| n.agent_id == m.agent_id))
            {
                tx.execute(
                    "DELETE FROM team_start_policy WHERE team=? AND agent=?",
                    params![id, old_member.agent_id],
                )?;
                tx.execute("UPDATE team_start_jobs SET status='cancelled',error='Participant removed',updated=? WHERE team=? AND (recipient=? OR sender=?) AND status NOT IN ('dispatched','cancelled','error')",params![now(),id,old_member.agent_id,old_member.agent_id])?;
            }
        }
        Request::Organize { assignments, .. } => {
            let old = team(&tx, &id)?;
            if old["state"] == "closed" {
                return Err("This team has ended".into());
            }
            let participants: Vec<Member> = serde_json::from_value(old["members"].clone())?;
            validate_assignments(&assignments, &participants)?;
            tx.execute(
                "INSERT OR REPLACE INTO team_organization VALUES(?,?)",
                params![id, serde_json::to_string(&assignments)?],
            )?;
            tx.execute("UPDATE teams SET updated=? WHERE id=?", params![now(), id])?;
        }
        Request::TeamStart { policies, .. } => {
            let current = team(&tx, &id)?;
            if current["state"] == "closed" {
                return Err("This team has ended".into());
            }
            let participants: Vec<Member> = serde_json::from_value(current["members"].clone())?;
            let mut seen = std::collections::BTreeSet::new();
            for p in &policies {
                if !participants.iter().any(|m| m.agent_id == p.agent_id)
                    || !seen.insert(&p.agent_id)
                    || p.config_hash.len() != 64
                    || !p
                        .config_hash
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                {
                    return Err("Choose current participants and their exact configurations".into());
                }
            }
            for p in policies {
                tx.execute(
                    "INSERT OR REPLACE INTO team_start_policy VALUES(?,?,?,?)",
                    params![id, p.agent_id, p.allowed, p.config_hash],
                )?;
                if !p.allowed {
                    tx.execute("UPDATE team_start_jobs SET status='cancelled',error='Team-start permission revoked',updated=? WHERE team=? AND recipient=? AND status NOT IN ('dispatched','cancelled')",params![now(),id,p.agent_id])?;
                } else {
                    tx.execute("UPDATE team_start_jobs SET status='pending',activation_job=NULL,error='',updated=? WHERE team=? AND recipient=? AND status IN ('cancelled','error')",params![now(),id,p.agent_id])?;
                }
            }
        }
        Request::ClaimStart {
            key,
            message_id,
            sender,
            recipient,
            config_hash,
            ..
        } => {
            identity(&key)?;
            let current = team(&tx, &id)?;
            if current["state"] != "active" {
                return Err("Team is not active".into());
            }
            let participants: Vec<Member> = serde_json::from_value(current["members"].clone())?;
            if sender == recipient
                || ![&sender, &recipient]
                    .iter()
                    .all(|a| participants.iter().any(|m| &m.agent_id == *a))
            {
                return Err("Dispatch must stay within current team participants".into());
            }
            let allowed:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM team_start_policy WHERE team=? AND agent=? AND allowed=1 AND config_hash=?)",params![id,recipient,config_hash],|r|r.get(0))?;
            if !allowed {
                return Err("Owner has not allowed team startup for this configuration".into());
            }
            let prior:Option<(String,String,String,String,String)>=tx.query_row("SELECT team,message_id,sender,recipient,config_hash FROM team_start_jobs WHERE key=?",[&key],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
            if prior.as_ref().is_some_and(|v| {
                v != &(
                    id.clone(),
                    message_id.clone(),
                    sender.clone(),
                    recipient.clone(),
                    config_hash.clone(),
                )
            }) {
                return Err("Dispatch identity already has different content".into());
            }
            tx.execute(
                "INSERT OR IGNORE INTO team_start_jobs VALUES(?,?,?,?,?,?,'pending',NULL,'',?)",
                params![key, id, message_id, sender, recipient, config_hash, now()],
            )?;
        }
        Request::StartProgress {
            key,
            status,
            activation_job,
            error,
            ..
        } => {
            if ![
                "pending",
                "activating",
                "starting",
                "dispatched",
                "cancelled",
                "error",
            ]
            .contains(&status.as_str())
                || error.len() > 600
            {
                return Err("Invalid dispatch progress".into());
            }
            let old: String = tx.query_row(
                "SELECT status FROM team_start_jobs WHERE team=? AND key=?",
                params![id, key],
                |r| r.get(0),
            )?;
            if matches!(old.as_str(), "dispatched" | "cancelled" | "error") && old != status {
                return Err("Terminal dispatch requires an explicit owner retry".into());
            }
            tx.execute("UPDATE team_start_jobs SET status=?,activation_job=?,error=?,updated=? WHERE team=? AND key=?",params![status,activation_job,error,now(),id,key])?;
        }
        Request::State { state, .. } => {
            if !["active", "paused", "closed"].contains(&state.as_str()) {
                return Err("Invalid session state".into());
            }
            if team(&tx, &id)?["state"] == "closed" && state != "closed" {
                return Err("An ended team retains its history; create a new session".into());
            }
            tx.execute(
                "UPDATE teams SET state=?,updated=? WHERE id=?",
                params![state, now(), id],
            )?;
            if state != "active" {
                tx.execute("UPDATE team_start_jobs SET status='cancelled',error='Team paused or ended',updated=? WHERE team=? AND status NOT IN ('dispatched','cancelled','error')",params![now(),id])?;
            } else {
                // Owner resume restores only pause-cancelled, still-authorized
                // wakes. Manual Stop/Off and revoked configurations stay stopped.
                tx.execute("UPDATE team_start_jobs SET status='pending',error='',updated=? WHERE team=? AND status='cancelled' AND error='Team paused or ended' AND EXISTS(SELECT 1 FROM team_start_policy p WHERE p.team=team_start_jobs.team AND p.agent=team_start_jobs.recipient AND p.allowed=1 AND p.config_hash=team_start_jobs.config_hash)",params![now(),id])?;
            }
        }
        Request::Post {
            message_id,
            text,
            to,
            ..
        } => {
            identity(&message_id)?;
            let t = team(&tx, &id)?;
            if t["state"] != "active" {
                return Err("Activate the team before sending".into());
            }
            let current: Vec<Member> = serde_json::from_value(t["members"].clone())?;
            let mut targets = to;
            targets.sort();
            targets.dedup();
            if text.trim().is_empty()
                || text.len() > 30000
                || targets.is_empty()
                || targets
                    .iter()
                    .any(|s| !current.iter().any(|m| m.agent_id == *s))
            {
                return Err("Enter a message and select current participants".into());
            }
            let serialized = serde_json::to_string(&targets)?;
            let old = tx
                .query_row(
                    "SELECT team,text,targets FROM messages WHERE message_id=?",
                    [&message_id],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                        ))
                    },
                )
                .optional()?;
            if let Some(old) = old {
                if old != (id.clone(), text.clone(), serialized.clone()) {
                    return Err("Message ID already has different content".into());
                }
            } else {
                tx.execute(
                    "INSERT INTO messages(team,message_id,text,targets,created) VALUES(?,?,?,?,?)",
                    params![id, message_id, text, serialized, now()],
                )?;
                for a in &targets {
                    tx.execute(
                        "INSERT INTO receipts VALUES(?,?,'pending','')",
                        params![message_id, a],
                    )?;
                }
                tx.execute("UPDATE teams SET updated=? WHERE id=?", params![now(), id])?;
            }
        }
        Request::Receipt {
            message_id,
            agent_id,
            status,
            detail,
            ..
        } => {
            if ![
                "pending",
                "queued",
                "submitted",
                "offline",
                "error",
                "cancelled",
            ]
            .contains(&status.as_str())
                || detail.len() > 600
            {
                return Err("Invalid delivery receipt".into());
            }
            if tx.execute("UPDATE receipts SET status=?,detail=? WHERE message_id=? AND agent=? AND EXISTS(SELECT 1 FROM messages WHERE message_id=? AND team=?)",params![status,detail,message_id,agent_id,message_id,id])?!=1 {return Err("Delivery target not found".into())}
        }
        Request::Read { .. } => {}
        _ => unreachable!(),
    }
    let mut result = team(&tx, &id)?;
    let mut messages=tx.prepare("SELECT sequence,message_id,text,targets,created FROM messages WHERE team=? AND sequence<? ORDER BY sequence DESC LIMIT 50")?.query_map(params![id,before.unwrap_or(i64::MAX)],|r|Ok(json!({"sequence":r.get::<_,i64>(0)?,"id":r.get::<_,String>(1)?,"text":r.get::<_,String>(2)?,"to":serde_json::from_str::<Value>(&r.get::<_,String>(3)?).unwrap_or(json!([])),"created_ms":r.get::<_,i64>(4)?})))?.collect::<std::result::Result<Vec<Value>,_>>()?;
    messages.reverse();
    for m in &mut messages {
        let receipts=tx.prepare("SELECT agent,status,detail FROM receipts WHERE message_id=? ORDER BY agent")?.query_map([m["id"].as_str().unwrap()],|r|Ok(json!({"agent_id":r.get::<_,String>(0)?,"status":r.get::<_,String>(1)?,"detail":r.get::<_,String>(2)?})))?.collect::<std::result::Result<Vec<Value>,_>>()?;
        m["deliveries"] = json!(receipts);
    }
    result["messages"] = json!(messages);
    sql_phase("transaction_commit",tx.commit())?;
    Ok(result)
}
/// Apply one owner-authenticated team request without a subprocess.
/// The desktop transport authenticates the owner before calling this boundary.
pub fn execute(path: &Path, input: &[u8]) -> Result<Value> {
    if input.len() > 131_072 {
        return Err("Request too large".into());
    }
    let request: Request = serde_json::from_slice(input)?;
    with_database(path,|db|operate(db,request))
}

/// A bounded owner-outbox recovery batch. The pending-status index avoids
/// repeatedly visiting months of submitted, cancelled or failed history.
/// Completing a batch changes its receipts; the next tick continues naturally.
pub fn pending_outbox(path: &Path, id: &str, limit: usize) -> Result<Value> {
    identity(id)?;
    if !(1..=64).contains(&limit) {
        return Err("Choose a bounded pending batch".into());
    }
    with_database(path,|db| {
    let mut result = team(db, id)?;
    let mut statement=db.prepare("SELECT m.sequence,m.message_id,m.text,m.created,r.agent,r.detail FROM receipts r INDEXED BY team_pending_receipts JOIN messages m ON m.message_id=r.message_id WHERE r.status='pending' AND m.team=? ORDER BY m.sequence,r.agent LIMIT ?")?;
    let rows = statement
        .query_map(params![id, limit as i64], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut messages = Vec::<Value>::new();
    for (sequence, message, text, created, agent, detail) in rows {
        if messages.last().is_none_or(|m| m["id"] != message) {
            messages.push(json!({"sequence":sequence,"id":message,"text":text,"created_ms":created,"deliveries":[]}));
        }
        messages.last_mut().unwrap()["deliveries"]
            .as_array_mut()
            .unwrap()
            .push(json!({"agent_id":agent,"status":"pending","detail":detail}));
    }
    result["messages"] = json!(messages);
    Ok(result)
    })
}

/// Exact indexed lookup for retrying an owner message outside the newest page.
pub fn outbox_message(path: &Path, id: &str, message_id: &str) -> Result<Value> {
    identity(id)?;
    identity(message_id)?;
    with_database(path,|db| {
    let mut result = team(db, id)?;
    let mut message=db.query_row("SELECT sequence,text,created FROM messages WHERE team=? AND message_id=?",params![id,message_id],|r|Ok(json!({"sequence":r.get::<_,i64>(0)?,"id":message_id,"text":r.get::<_,String>(1)?,"created_ms":r.get::<_,i64>(2)?})))?;
    let mut stmt =
        db.prepare("SELECT agent,status,detail FROM receipts WHERE message_id=? ORDER BY agent")?;
    message["deliveries"]=json!(stmt.query_map([message_id],|r|Ok(json!({"agent_id":r.get::<_,String>(0)?,"status":r.get::<_,String>(1)?,"detail":r.get::<_,String>(2)?})))?.collect::<std::result::Result<Vec<_>,_>>()?);
    result["messages"] = json!([message]);
    Ok(result)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_team_stores_progress_while_another_store_is_busy() {
        let temp=tempfile::tempdir().unwrap();
        let first=temp.path().join("first.sqlite");
        let second=temp.path().join("second.sqlite");
        let (entered_tx,entered_rx)=std::sync::mpsc::channel();
        let (release_tx,release_rx)=std::sync::mpsc::channel();
        let first_worker=std::thread::spawn(move||{
            with_database(&first,|db|{
                db.execute("CREATE TABLE retained(value INTEGER)",[])?;
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                db.execute("INSERT INTO retained VALUES(1)",[])?;
                Ok(())
            }).unwrap();
        });
        entered_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        let (second_tx,second_rx)=std::sync::mpsc::channel();
        let second_worker=std::thread::spawn(move||{
            let value=execute(&second,br#"{"action":"list"}"#).unwrap();
            second_tx.send(value).unwrap();
        });
        let result=second_rx.recv_timeout(std::time::Duration::from_secs(5));
        release_tx.send(()).unwrap();
        first_worker.join().unwrap();
        second_worker.join().unwrap();
        assert_eq!(result.unwrap()["teams"],json!([]));
    }
    fn req(db: &mut Connection, v: Value) -> Result<Value> {
        operate(db, serde_json::from_value(v)?)
    }
    #[test]
    fn addressed_replay_lifecycle_and_atomic_validation() {
        let mut db = open(Path::new(":memory:")).unwrap();
        let id = "a0000000-0000-4000-8000-000000000001";
        let chat = "b0000000-0000-4000-8000-000000000001";
        let msg = "c0000000-0000-4000-8000-000000000001";
        req(&mut db,json!({"action":"create","id":id,"name":"Team","project":"General","folder":"","members":[{"agent_id":"D1","chat_id":chat}]})).unwrap();
        let post = json!({"action":"post","id":id,"message_id":msg,"text":"verify","to":["D1"]});
        req(&mut db, post.clone()).unwrap();
        let r = req(&mut db, post.clone()).unwrap();
        assert_eq!(r["messages"].as_array().unwrap().len(), 1);
        assert!(
            req(
                &mut db,
                json!({"action":"post","id":id,"message_id":msg,"text":"different","to":["D1"]})
            )
            .is_err()
        );
        assert!(req(&mut db,json!({"action":"post","id":id,"message_id":"d0000000-0000-4000-8000-000000000001","text":"verify","to":["M1"]})).is_err());
        req(&mut db, json!({"action":"state","id":id,"state":"paused"})).unwrap();
        assert!(req(&mut db, post.clone()).is_err());
        req(&mut db, json!({"action":"state","id":id,"state":"closed"})).unwrap();
        assert!(req(&mut db, json!({"action":"state","id":id,"state":"active"})).is_err());
        assert_eq!(
            req(&mut db, json!({"action":"read","id":id})).unwrap()["messages"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }
    #[test]
    fn dozens_are_not_a_four_desk_limit() {
        let v = (1..=64)
            .map(|i| Member {
                agent_id: format!("A{i}"),
                chat_id: format!("00000000-0000-4000-8000-{i:012}"),
            })
            .collect::<Vec<_>>();
        members(&v).unwrap();
        let mut dup = v.clone();
        dup[1] = dup[0].clone();
        assert!(members(&dup).is_err());
    }
    #[test]
    fn removed_participant_cannot_be_rebound_to_another_chat() {
        let mut db = open(Path::new(":memory:")).unwrap();
        let id = "a0000000-0000-4000-8000-000000000002";
        req(&mut db,json!({"action":"create","id":id,"name":"Routes","project":"General","folder":"","members":[{"agent_id":"D1","chat_id":"b0000000-0000-4000-8000-000000000001"}]})).unwrap();
        req(&mut db,json!({"action":"members","id":id,"members":[{"agent_id":"M1","chat_id":"b0000000-0000-4000-8000-000000000002"}]})).unwrap();
        assert!(req(&mut db,json!({"action":"members","id":id,"members":[{"agent_id":"D1","chat_id":"b0000000-0000-4000-8000-000000000003"}]})).is_err());
    }
    #[test]
    fn organization_is_atomic_scoped_and_survives_membership_changes() {
        let mut db = open(Path::new(":memory:")).unwrap();
        let id = "a0000000-0000-4000-8000-000000000003";
        let participants=(1..=7).map(|i|json!({"agent_id":format!("A{i}"),"chat_id":format!("00000000-0000-4000-8000-{i:012}")})).collect::<Vec<_>>();
        req(&mut db,json!({"action":"create","id":id,"name":"HQ","project":"General","folder":"","members":participants})).unwrap();
        let mut rows=(1..=4).map(|i|json!({"agent_id":format!("A{i}"),"category":"cyber","role":"manager","lead":i==1,"coordinator":i==1})).collect::<Vec<_>>();
        rows.push(json!({"agent_id":"A6","category":"cyber","role":"worker","manager_id":"A1"}));
        let saved = req(
            &mut db,
            json!({"action":"organize","id":id,"assignments":rows}),
        )
        .unwrap();
        assert_eq!(saved["assignments"].as_array().unwrap().len(), 5);
        let mut invalid = rows.clone();
        invalid.push(json!({"agent_id":"A5","category":"cyber","role":"manager"}));
        assert!(
            req(
                &mut db,
                json!({"action":"organize","id":id,"assignments":invalid})
            )
            .unwrap_err()
            .to_string()
            .contains("four managers")
        );
        assert_eq!(
            req(&mut db, json!({"action":"read","id":id})).unwrap()["assignments"],
            saved["assignments"]
        );
        invalid = rows.clone();
        invalid[1]["lead"] = json!(true);
        assert!(
            req(
                &mut db,
                json!({"action":"organize","id":id,"assignments":invalid})
            )
            .is_err()
        );
        invalid = rows.clone();
        invalid[4]["category"] = json!("research");
        assert!(
            req(
                &mut db,
                json!({"action":"organize","id":id,"assignments":invalid})
            )
            .is_err()
        );
        // Another category may have its own managers; the coordinator remains unique.
        rows.push(json!({"agent_id":"A5","category":"research","role":"manager","lead":true}));
        invalid = rows.clone();
        invalid.last_mut().unwrap()["coordinator"] = json!(true);
        assert!(
            req(
                &mut db,
                json!({"action":"organize","id":id,"assignments":invalid})
            )
            .is_err()
        );
        req(
            &mut db,
            json!({"action":"organize","id":id,"assignments":rows}),
        )
        .unwrap();
        let remaining = participants.into_iter().skip(1).collect::<Vec<_>>();
        let updated = req(
            &mut db,
            json!({"action":"members","id":id,"members":remaining}),
        )
        .unwrap();
        assert!(
            !updated["assignments"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["agent_id"] == "A1")
        );
        assert_eq!(
            updated["assignments"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["agent_id"] == "A6")
                .unwrap()["manager_id"],
            Value::Null
        );
        req(&mut db, json!({"action":"state","id":id,"state":"closed"})).unwrap();
        assert!(
            req(
                &mut db,
                json!({"action":"organize","id":id,"assignments":[]})
            )
            .is_err()
        );
    }

    #[test]
    fn team_start_is_owner_opt_in_configuration_bound_and_replay_safe() {
        let mut db = open(Path::new(":memory:")).unwrap();
        let id = "a0000000-0000-4000-8000-000000000001";
        let key = "c0000000-0000-4000-8000-000000000001";
        let hash = "a".repeat(64);
        let participants = json!([{"agent_id":"D1","chat_id":"b0000000-0000-4000-8000-000000000001"},{"agent_id":"P91","chat_id":"b0000000-0000-4000-8000-000000000002"}]);
        let created=req(&mut db,json!({"action":"create","id":id,"name":"Team","project":"General","folder":"","members":participants})).unwrap();
        assert_eq!(created["dispatch_policies"], json!([]));
        let claim = json!({"action":"claim_start","id":id,"key":key,"message_id":"mail-1","sender":"D1","recipient":"P91","config_hash":hash});
        assert!(req(&mut db, claim.clone()).is_err());
        let policy = json!({"action":"team_start","id":id,"policies":[{"agent_id":"P91","allowed":true,"config_hash":hash}]});
        req(&mut db, policy.clone()).unwrap();
        let mut wrong = claim.clone();
        wrong["config_hash"] = json!("b".repeat(64));
        assert!(req(&mut db, wrong).is_err());
        let first = req(&mut db, claim.clone()).unwrap();
        assert_eq!(first["dispatch_jobs"].as_array().unwrap().len(), 1);
        let again = req(&mut db, claim.clone()).unwrap();
        assert_eq!(again["dispatch_jobs"].as_array().unwrap().len(), 1);
        let mut changed = claim.clone();
        changed["message_id"] = json!("different");
        assert!(req(&mut db, changed).is_err());
        let mut outside = claim.clone();
        outside["sender"] = json!("X1");
        assert!(req(&mut db, outside).is_err());
        req(&mut db,json!({"action":"start_progress","id":id,"key":key,"status":"activating","activation_job":"job"})).unwrap();
        let mut revoked = policy.clone();
        revoked["policies"][0]["allowed"] = json!(false);
        let stopped = req(&mut db, revoked).unwrap();
        assert_eq!(stopped["dispatch_jobs"][0]["status"], "cancelled");
        assert!(
            req(
                &mut db,
                json!({"action":"start_progress","id":id,"key":key,"status":"starting"})
            )
            .is_err()
        );
        req(&mut db, policy).unwrap();
        let paused = req(&mut db, json!({"action":"state","id":id,"state":"paused"})).unwrap();
        assert_eq!(paused["dispatch_jobs"][0]["status"], "cancelled");
        assert!(req(&mut db, claim).is_err());
        let resumed = req(&mut db, json!({"action":"state","id":id,"state":"active"})).unwrap();
        assert_eq!(resumed["dispatch_jobs"][0]["status"], "pending");
        req(&mut db,json!({"action":"team_start","id":id,"policies":[{"agent_id":"P91","allowed":false,"config_hash":hash}]})).unwrap();
        req(&mut db, json!({"action":"state","id":id,"state":"paused"})).unwrap();
        let off = req(&mut db, json!({"action":"state","id":id,"state":"active"})).unwrap();
        assert_eq!(off["dispatch_jobs"][0]["status"], "cancelled");
        req(&mut db, json!({"action":"state","id":id,"state":"closed"})).unwrap();
        req(&mut db, json!({"action":"remove","id":id})).unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM team_start_policy", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            db.query_row("SELECT count(*) FROM team_start_jobs", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
}
