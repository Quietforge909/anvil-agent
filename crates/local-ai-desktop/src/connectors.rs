//! Owner-only connector registry. No credentials or arbitrary shell commands cross this contract.
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Role {
    Manager,
    Worker,
    Unassigned,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Device,
    Local,
    Ssh,
    Api,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Connector {
    id: String,
    name: String,
    kind: Kind,
    role: Role,
    configuration: Value,
}
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    List,
    Save {
        connector: Connector,
        #[serde(default)]
        discovered: bool,
    },
    Role {
        id: String,
        role: Role,
    },
    Remove {
        id: String,
    },
    KeySave {
        id: String,
        name: String,
        public_key: String,
        fingerprint: String,
        credential_id: String,
    },
    KeyRemove {
        id: String,
    },
    JobCreate {
        connection_id: String,
    },
    JobAdvance {
        id: String,
        phase: String,
        detail: Value,
    },
    JobGet {
        id: String,
    },
    ParseSsh {
        command: String,
    },
}
fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}
fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 96
        && s.bytes()
            .all(|x| x.is_ascii_alphanumeric() || x == b'-' || x == b'_')
}
fn check_id(s: &str) -> Result<(), String> {
    if valid_id(s) {
        Ok(())
    } else {
        Err("Invalid connector identity".into())
    }
}
fn no_secrets(v: &Value) -> bool {
    match v {
        Value::Object(o) => o.iter().all(|(k, v)| {
            !matches!(
                k.to_ascii_lowercase().as_str(),
                "api_key" | "private_key" | "password" | "secret" | "access_token"
            ) && no_secrets(v)
        }),
        Value::Array(a) => a.iter().all(no_secrets),
        _ => true,
    }
}
fn parse_ssh(command: &str) -> Result<Value, String> {
    let words = command.split_whitespace().collect::<Vec<_>>();
    if words.first() != Some(&"ssh") {
        return Err("Use ssh user@host -p PORT; choose the key separately".into());
    }
    let mut port = 22u16;
    let mut target = None;
    let mut i = 1;
    while i < words.len() {
        if words[i] == "-p" {
            i += 1;
            port = words
                .get(i)
                .ok_or("Missing SSH port")?
                .parse()
                .map_err(|_| "Invalid SSH port")?;
            if port == 0 {
                return Err("Invalid SSH port".into());
            }
        } else if words[i].starts_with('-') || target.is_some() {
            return Err(
                "Only user@host and -p PORT are supported; choose the key separately".into(),
            );
        } else {
            target = Some(words[i]);
        }
        i += 1;
    }
    let (user, host) = target
        .ok_or("Missing SSH destination")?
        .split_once('@')
        .ok_or("Specify user@host")?;
    if user.is_empty()
        || host.is_empty()
        || user.len() > 64
        || host.len() > 253
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
        || host.starts_with('-')
    {
        return Err("Invalid SSH destination".into());
    }
    Ok(json!({"user":user,"host":host.trim_start_matches('[').trim_end_matches(']'),"port":port}))
}
fn initialize(db: &Connection) -> Result<(), String> {
    db.busy_timeout(std::time::Duration::from_secs(10))
        .map_err(|e| e.to_string())?;
    db.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS connectors(id TEXT PRIMARY KEY, record TEXT NOT NULL, updated_ms INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS keys(id TEXT PRIMARY KEY, record TEXT NOT NULL); CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, connection_id TEXT NOT NULL, phase TEXT NOT NULL, detail TEXT NOT NULL, updated_ms INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS events(sequence INTEGER PRIMARY KEY, kind TEXT, subject TEXT, detail TEXT, occurred_ms INTEGER);
        CREATE TABLE IF NOT EXISTS forgotten_connectors(id TEXT PRIMARY KEY, endpoint TEXT, forgotten_ms INTEGER NOT NULL);
        INSERT OR IGNORE INTO forgotten_connectors(id,endpoint,forgotten_ms)
        SELECT subject,NULL,max(occurred_ms) FROM events WHERE kind='forget'
        AND NOT EXISTS(SELECT 1 FROM connectors WHERE connectors.id=events.subject)
        GROUP BY subject;").map_err(|e|e.to_string())
}
fn endpoint(c: &Connector) -> Option<String> {
    if !matches!(c.kind, Kind::Ssh) {
        return None;
    }
    let cfg = &c.configuration;
    Some(format!(
        "ssh:{}@{}:{}",
        cfg["user"].as_str()?,
        cfg["host"]
            .as_str()?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase(),
        cfg["port"].as_u64().unwrap_or(22)
    ))
}
fn record(db: &Connection, id: &str) -> Result<Connector, String> {
    db.query_row("SELECT record FROM connectors WHERE id=?", [id], |r| {
        r.get::<_, String>(0)
    })
    .map_err(|_| "Connection not found".to_string())
    .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
}
fn values(db: &Connection, table: &str) -> Result<Vec<Value>, String> {
    let sql = match table {
        "keys" => "SELECT record FROM keys ORDER BY id",
        _ => "SELECT record FROM connectors ORDER BY updated_ms DESC,id",
    };
    let mut statement = db.prepare(sql).map_err(|e| e.to_string())?;
    statement
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| e.to_string())?
        .map(|x| {
            x.map_err(|e| e.to_string())
                .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
        })
        .collect()
}
fn run(db: &mut Connection, request: Request) -> Result<Value, String> {
    let tx = db.transaction().map_err(|e| e.to_string())?;
    let mut event = None;
    let out = match request {
        Request::ParseSsh { command } => parse_ssh(&command)?,
        Request::List => {
            let mut stmt=tx.prepare("SELECT id,connection_id,phase,detail,updated_ms FROM jobs ORDER BY updated_ms DESC").map_err(|e|e.to_string())?;
            let jobs=stmt.query_map([],|r|Ok(json!({"id":r.get::<_,String>(0)?,"connection_id":r.get::<_,String>(1)?,"phase":r.get::<_,String>(2)?,"detail":serde_json::from_str::<Value>(&r.get::<_,String>(3)?).unwrap_or(Value::Null),"updated_ms":r.get::<_,i64>(4)?}))).map_err(|e|e.to_string())?.collect::<Result<Vec<_>,_>>().map_err(|e|e.to_string())?;
            let mut stmt = tx
                .prepare("SELECT id,endpoint FROM forgotten_connectors ORDER BY id")
                .map_err(|e| e.to_string())?;
            let forgotten = stmt
                .query_map([], |r| {
                    Ok(json!({"id":r.get::<_,String>(0)?,"endpoint":r.get::<_,Option<String>>(1)?}))
                })
                .map_err(|e| e.to_string())?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?;
            json!({"connections":values(&tx,"connectors")?,"keys":values(&tx,"keys")?,"jobs":jobs,"forgotten":forgotten})
        }
        Request::Save {
            connector: c,
            discovered,
        } => {
            check_id(&c.id)?;
            let endpoint = endpoint(&c);
            if discovered {
                let forgotten: i64 = tx
                    .query_row(
                        "SELECT count(*) FROM forgotten_connectors WHERE id=? OR endpoint=?",
                        params![c.id, endpoint],
                        |r| r.get(0),
                    )
                    .map_err(|e| e.to_string())?;
                if forgotten > 0 {
                    return Ok(json!({"saved":false,"forgotten":true}));
                }
            }
            if c.name.trim().is_empty()
                || c.name.len() > 100
                || !c.configuration.is_object()
                || !no_secrets(&c.configuration)
            {
                return Err(
                    "Use a connection name, configuration and credential references only".into(),
                );
            }
            if let Kind::Ssh = c.kind {
                let cfg = &c.configuration;
                let command = format!(
                    "ssh {}@{} -p {}",
                    cfg["user"].as_str().unwrap_or(""),
                    cfg["host"].as_str().unwrap_or(""),
                    cfg["port"].as_u64().unwrap_or(22)
                );
                parse_ssh(&command)?;
                check_id(cfg["key_id"].as_str().ok_or("Select an SSH key")?)?;
                if !values(&tx, "keys")?
                    .iter()
                    .any(|k| k["id"] == cfg["key_id"])
                {
                    return Err("Selected SSH key is unavailable".into());
                }
            }
            if let Kind::Device = c.kind {
                let cfg=&c.configuration;
                check_id(cfg["peer_id"].as_str().ok_or("Select a paired device")?)?;
                let source=cfg["source_agent_id"].as_str().ok_or("Select a source model slot")?;
                crate::owner_ui_registry::validate_agent_id(source).map_err(|e|e.to_string())?;
                if cfg.as_object().is_none_or(|fields|fields.keys().any(|key|!matches!(key.as_str(),"peer_id"|"source_agent_id"))) {
                    return Err("Paired model connections keep only device and source slot references".into());
                }
            }
            if let Kind::Api = c.kind {
                let cfg = &c.configuration;
                let url = cfg["base_url"].as_str().ok_or("API endpoint required")?;
                if !url.starts_with("https://")
                    || url.contains('@')
                    || url.contains('?')
                    || url.contains('#')
                {
                    return Err(
                        "Use an HTTPS API base URL without credentials or query parameters".into(),
                    );
                }
                if cfg["model"].as_str().is_none_or(str::is_empty) {
                    return Err("Select an API model".into());
                }
            }
            if let Ok(old) = record(&tx, &c.id) {
                let active:i64=tx.query_row("SELECT count(*) FROM jobs WHERE connection_id=? AND phase NOT IN ('ready','failed','cancelled')",[&c.id],|r|r.get(0)).map_err(|e|e.to_string())?;
                if active > 0
                    && (old.configuration != c.configuration
                        || serde_json::to_value(old.kind).unwrap()
                            != serde_json::to_value(&c.kind).unwrap())
                {
                    return Err("Cancel setup before editing this connection configuration".into());
                }
            }
            if record(&tx, &c.id).is_err() && endpoint.is_some() {
                for value in values(&tx, "connectors")? {
                    let other: Connector =
                        serde_json::from_value(value).map_err(|e| e.to_string())?;
                    if self::endpoint(&other) == endpoint {
                        return Ok(json!({"saved":true,"reused":true,"connection":other,
                            "message":"This pod is already saved. Reusing its existing connection."}));
                    }
                }
            }
            tx.execute("INSERT INTO connectors VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET record=excluded.record,updated_ms=excluded.updated_ms",params![c.id,serde_json::to_string(&c).unwrap(),now()]).map_err(|e|e.to_string())?;
            if !discovered {
                tx.execute(
                    "DELETE FROM forgotten_connectors WHERE id=? OR endpoint=?",
                    params![c.id, endpoint],
                )
                .map_err(|e| e.to_string())?;
            }
            event = Some(("save", c.id.clone(), json!({"kind":c.kind})));
            json!({"saved":true,"connection":c})
        }
        Request::Role { id, role } => {
            let mut c = record(&tx, &id)?;
            c.role = role;
            tx.execute(
                "UPDATE connectors SET record=?,updated_ms=? WHERE id=?",
                params![serde_json::to_string(&c).unwrap(), now(), id],
            )
            .map_err(|e| e.to_string())?;
            event = Some(("role", id, json!({"role":c.role})));
            json!({"saved":true,"connection":c})
        }
        Request::Remove { id } => {
            check_id(&id)?;
            let active:i64=tx.query_row("SELECT count(*) FROM jobs WHERE connection_id=? AND phase NOT IN ('ready','failed','cancelled')",[&id],|r|r.get(0)).map_err(|e|e.to_string())?;
            if active > 0 {
                return Err("Cancel the setup job before forgetting this connection".into());
            }
            let endpoint = record(&tx, &id).ok().and_then(|c| endpoint(&c));
            tx.execute("INSERT INTO forgotten_connectors VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET endpoint=coalesce(excluded.endpoint,forgotten_connectors.endpoint),forgotten_ms=excluded.forgotten_ms",
                params![id,endpoint,now()]).map_err(|e|e.to_string())?;
            tx.execute("DELETE FROM connectors WHERE id=?", [&id])
                .map_err(|e| e.to_string())?;
            event = Some(("forget", id, json!({"remote_service_stopped":false})));
            json!({"removed":true})
        }
        Request::KeySave {
            id,
            name,
            public_key,
            fingerprint,
            credential_id,
        } => {
            check_id(&id)?;
            check_id(&credential_id)?;
            if !public_key.starts_with("ssh-ed25519 ")
                || !fingerprint.starts_with("SHA256:")
                || name.trim().is_empty()
            {
                return Err("Use an Ed25519 public key and verified fingerprint".into());
            }
            let v = json!({"id":id,"name":name,"public_key":public_key,"fingerprint":fingerprint,"credential_id":credential_id});
            tx.execute(
                "INSERT INTO keys VALUES(?,?) ON CONFLICT(id) DO UPDATE SET record=excluded.record",
                params![id, v.to_string()],
            )
            .map_err(|e| e.to_string())?;
            json!({"saved":true,"key":v})
        }
        Request::KeyRemove { id } => {
            check_id(&id)?;
            if values(&tx, "connectors")?
                .iter()
                .any(|v| v["configuration"]["key_id"] == id)
            {
                return Err("A connection still uses this key; choose another key first".into());
            }
            tx.execute("DELETE FROM keys WHERE id=?", [id])
                .map_err(|e| e.to_string())?;
            json!({"removed":true})
        }
        Request::JobCreate { connection_id } => {
            let current = record(&tx, &connection_id)?;
            if let Some(key) = endpoint(&current) {
                for value in values(&tx, "connectors")? {
                    let other: Connector =
                        serde_json::from_value(value).map_err(|e| e.to_string())?;
                    if other.id != connection_id && endpoint(&other) == Some(key.clone()) {
                        let busy:i64=tx.query_row("SELECT count(*) FROM jobs WHERE connection_id=? AND phase NOT IN ('ready','failed','cancelled')",[&other.id],|r|r.get(0)).map_err(|e|e.to_string())?;
                        if busy > 0 {
                            return Err("This pod already has an active setup job. Reuse its existing setup.".into());
                        }
                    }
                }
            }
            let active:i64=tx.query_row("SELECT count(*) FROM jobs WHERE connection_id=? AND phase NOT IN ('ready','failed','cancelled')",[&connection_id],|r|r.get(0)).map_err(|e|e.to_string())?;
            if active > 0 {
                return Err("This connection already has an active setup job".into());
            }
            let id = uuid::Uuid::now_v7().simple().to_string();
            tx.execute(
                "INSERT INTO jobs VALUES(?,?,'queued','{}',?)",
                params![id, connection_id, now()],
            )
            .map_err(|e| e.to_string())?;
            json!({"id":id,"connection_id":connection_id,"phase":"queued"})
        }
        Request::JobAdvance { id, phase, detail } => {
            check_id(&id)?;
            if !no_secrets(&detail) {
                return Err("Do not journal credentials".into());
            }
            let old: String = tx
                .query_row("SELECT phase FROM jobs WHERE id=?", [&id], |r| r.get(0))
                .map_err(|_| "Job not found")?;
            let stages = [
                "queued",
                "connecting",
                "inspecting",
                "preparing",
                "installing",
                "starting",
                "verifying",
                "ready",
            ];
            let a = stages.iter().position(|x| *x == old);
            let b = stages.iter().position(|x| *x == phase);
            let normal = a.zip(b).is_some_and(|(a, b)| b == a || b == a + 1);
            if matches!(old.as_str(), "ready" | "failed" | "cancelled")
                || !(normal || phase == "failed" || phase == "cancelled")
            {
                return Err("Invalid setup transition".into());
            }
            if phase == "ready"
                && ((if detail["full_platform_verified"] == true {
                        detail["successful_turn"].as_u64().unwrap_or(0) == 0
                    } else {
                        detail["setup_ready"] != true || detail["model_ready"] != true || detail["connector_ready"] != true
                    })
                    || detail["profile_sha256"]
                        .as_str()
                        .is_none_or(|s| s.len() != 64))
            {
                return Err(
                    "Ready requires model/connector readiness or an explicitly claimed test result"
                        .into(),
                );
            }
            tx.execute(
                "UPDATE jobs SET phase=?,detail=?,updated_ms=? WHERE id=?",
                params![phase, detail.to_string(), now(), id],
            )
            .map_err(|e| e.to_string())?;
            event = Some(("job", id, json!({"phase":phase})));
            json!({"phase":phase,"detail":detail})
        }
        Request::JobGet { id } => {
            check_id(&id)?;
            tx.query_row("SELECT connection_id,phase,detail,updated_ms FROM jobs WHERE id=?",[&id],|r|Ok(json!({"id":id,"connection_id":r.get::<_,String>(0)?,"phase":r.get::<_,String>(1)?,"detail":serde_json::from_str::<Value>(&r.get::<_,String>(2)?).unwrap_or(Value::Null),"updated_ms":r.get::<_,i64>(3)?}))).map_err(|_|"Job not found")?
        }
    };
    if let Some((kind, id, detail)) = event {
        tx.execute(
            "INSERT INTO events(kind,subject,detail,occurred_ms) VALUES(?,?,?,?)",
            params![kind, id, detail.to_string(), now()],
        )
        .map_err(|e| e.to_string())?;
    }
    tx.commit().map_err(|e| e.to_string())?;
    Ok(out)
}
/// Stable execution selection excludes owner-facing labels and role badges.
/// Saved endpoint, key and all other configuration fields remain exact.
pub fn configuration_identity(record:&Value)->Result<local_ai_core::Sha256Digest,String> {
    let id=record.get("id").and_then(Value::as_str).ok_or("Connector identity is absent")?;check_id(id)?;
    let kind=record.get("kind").and_then(Value::as_str).filter(|kind|matches!(*kind,"local"|"ssh"|"api"|"device")).ok_or("Connector kind is invalid")?;
    let configuration=record.get("configuration").filter(|value|value.is_object()).ok_or("Connector configuration is absent")?;
    Ok(local_ai_core::Sha256Digest::hash(&serde_json::to_vec(&("local-ai.connector.configuration.v1",id,kind,configuration)).map_err(|e|e.to_string())?))
}
/// Apply one bounded owner connector request. Network/OS adapters remain separate.
pub fn execute(root: &Path, input: &[u8]) -> Result<Value, String> {
    if input.len() > 256 * 1024 {
        return Err("Request too large".into());
    }
    let request: Request =
        serde_json::from_slice(input).map_err(|e| format!("Invalid connector request: {e}"))?;
    std::fs::create_dir_all(root).map_err(|e| e.to_string())?;
    local_ai_host::private_fs::restrict(root).map_err(|e| e.to_string())?;
    let path = root.join("registry.db");
    let mut db = Connection::open(&path).map_err(|e| e.to_string())?;
    local_ai_host::private_fs::restrict(&path).map_err(|e| e.to_string())?;
    initialize(&db)?;
    run(&mut db, request)
}
/// Read the existing connector records without initialization or key/job access.
pub fn inspect_readonly(root: &Path) -> Result<Option<Value>, String> {
    let metadata = match std::fs::symlink_metadata(root) {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    if !metadata.is_dir() || metadata.file_type().is_symlink()
        || !local_ai_host::is_canonical_path(root).map_err(|e|e.to_string())?
        || !local_ai_host::private_fs::is_owner_private(root).map_err(|e|e.to_string())? {
        return Err("Connector registry is not its owner-private canonical directory".into());
    }
    let path=root.join("registry.db");
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink()=>{},
        Ok(_)=>return Err("Connector registry database is unsafe".into()),
        Err(error) if error.kind()==std::io::ErrorKind::NotFound=>return Ok(None),
        Err(error)=>return Err(error.to_string()),
    }
    let directory=local_ai_host::filesystem::Root::open(root).map_err(|e|e.to_string())?;
    let (_,state)=directory.open_read("registry.db").map_err(|e|e.to_string())?;
    if state.links!=1 || !local_ai_host::private_fs::is_owner_private(&path).map_err(|e|e.to_string())? {
        return Err("Connector registry database is unsafe".into());
    }
    let wal=root.join("registry.db-wal");
    let shm=root.join("registry.db-shm");
    let has_wal=wal.try_exists().map_err(|e|e.to_string())?;
    let has_shm=shm.try_exists().map_err(|e|e.to_string())?;
    if has_wal!=has_shm {return Err("Connector registry WAL snapshot is changing; retry this observation".into());}
    let sidecar_identity=if has_wal {
        let (_,wal_state)=directory.open_read("registry.db-wal").map_err(|e|e.to_string())?;
        let (_,shm_state)=directory.open_read("registry.db-shm").map_err(|e|e.to_string())?;
        if wal_state.links!=1 || shm_state.links!=1 {return Err("Connector registry sidecar identity is unsafe".into());}
        Some((wal_state,shm_state))
    } else {None};
    // A clean immutable snapshot never initializes WAL/SHM. An existing WAL
    // snapshot uses its existing index and is checked again before returning.
    let uri=connector_readonly_uri(&path,!has_wal)?;
    let mut db=Connection::open_with_flags(&uri,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI).map_err(|e|e.to_string())?;
    db.busy_timeout(std::time::Duration::from_secs(10)).map_err(|e|e.to_string())?;
    let tx=db.transaction().map_err(|e|e.to_string())?;
    let mut connections = Vec::new();
    {
        let mut statement = tx.prepare("SELECT id,record FROM connectors ORDER BY id").map_err(|e| e.to_string())?;
        for row in statement.query_map([], |row| Ok((row.get::<_,String>(0)?, row.get::<_,String>(1)?))).map_err(|e|e.to_string())? {
            let (id, raw) = row.map_err(|e|e.to_string())?;
            let connector: Connector = serde_json::from_str(&raw).map_err(|e|e.to_string())?;
            check_id(&connector.id)?;
            if connector.id != id || !connector.configuration.is_object() || !no_secrets(&connector.configuration) {
                return Err("Invalid retained connector record".into());
            }
            connections.push(serde_json::to_value(connector).map_err(|e|e.to_string())?);
        }
    }
    let result = json!({"connections": connections});
    tx.commit().map_err(|e|e.to_string())?;
    let (_,after)=directory.open_read("registry.db").map_err(|e|e.to_string())?;
    if state!=after || wal.try_exists().map_err(|e|e.to_string())?!=has_wal || shm.try_exists().map_err(|e|e.to_string())?!=has_shm {
        return Err("Connector registry changed during observation; retry from its current state".into());
    }
    if let Some((old_wal,old_shm))=sidecar_identity {
        let (_,new_wal)=directory.open_read("registry.db-wal").map_err(|e|e.to_string())?;
        let (_,new_shm)=directory.open_read("registry.db-shm").map_err(|e|e.to_string())?;
        if !same_connector_readonly_wal(old_wal,new_wal) || (old_shm.device,old_shm.inode,old_shm.links)!=(new_shm.device,new_shm.inode,new_shm.links) {
            return Err("Connector registry WAL changed during observation; retry from its current state".into());
        }
    }
    Ok(Some(result))
}

fn same_connector_readonly_wal(mut before:local_ai_host::filesystem::FileState,
    mut after:local_ai_host::filesystem::FileState)->bool {
    // An actual Windows read-only WAL observation changed only ChangeTime;
    // identity, length and LastWriteTime stayed equal. ChangeTime is mutable
    // metadata, not a claim that SQLite snapshot contents changed. Keep every
    // other original custody/content stamp, including mtime and link count.
    before.changed_seconds=0;before.changed_nanoseconds=0;
    after.changed_seconds=0;after.changed_nanoseconds=0;
    before==after
}

fn connector_readonly_uri(path:&Path,immutable:bool)->Result<String,String> {
    #[cfg(windows)]
    let path=local_ai_host::shell_path(path).map_err(|e|e.to_string())?;
    let text=path.to_str().ok_or("Connector registry path is not Unicode")?;
    #[cfg(windows)]
    let text=format!("/{}",text.replace('\\',"/"));
    let mut result=String::from("file:");
    for byte in text.as_bytes() {
        if byte.is_ascii_alphanumeric() || b"/-._~:".contains(byte) {result.push(char::from(*byte));}
        else {result.push_str(&format!("%{byte:02X}"));}
    }
    result.push_str(if immutable {"?mode=ro&immutable=1"} else {"?mode=ro"});
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(db: &mut Connection, value: Value) -> Value {
        run(db, serde_json::from_value(value).unwrap()).unwrap()
    }
    #[test]
    fn pod_endpoint_reuses_identity_and_serializes_legacy_alias_setup() {
        let mut db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        request(
            &mut db,
            json!({"action":"key_save","id":"key","name":"Fixture","public_key":"ssh-ed25519 fixture","fingerprint":"SHA256:fixture","credential_id":"key"}),
        );
        let one = json!({"id":"one","name":"Pod","kind":"ssh","role":"worker","configuration":{"host":"pod.example","user":"root","port":1584,"key_id":"key"}});
        request(&mut db, json!({"action":"save","connector":one}));
        let mut two = one.clone();
        two["id"] = json!("two");
        two["configuration"]["host"] = json!("POD.EXAMPLE.");
        let reused = request(&mut db, json!({"action":"save","connector":two}));
        assert_eq!(reused["reused"], true);
        assert_eq!(reused["connection"]["id"], "one");
        // Existing databases may contain aliases created before endpoint deduplication.
        db.execute(
            "INSERT INTO connectors VALUES(?,?,?)",
            params!["two", two.to_string(), now()],
        )
        .unwrap();
        let job = request(
            &mut db,
            json!({"action":"job_create","connection_id":"one"}),
        );
        assert!(
            run(
                &mut db,
                Request::JobCreate {
                    connection_id: "two".into()
                }
            )
            .is_err()
        );
        request(
            &mut db,
            json!({"action":"job_advance","id":job["id"],"phase":"cancelled","detail":{}}),
        );
        assert_eq!(
            request(
                &mut db,
                json!({"action":"job_create","connection_id":"two"})
            )["phase"],
            "queued"
        );
    }

    #[test]
    fn forgotten_pod_survives_reopen_and_blocks_discovery_until_explicitly_added() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("registry.db");
        let mut db = Connection::open(&path).unwrap();
        initialize(&db).unwrap();
        request(
            &mut db,
            json!({"action":"key_save","id":"key","name":"Fixture","public_key":"ssh-ed25519 fixture","fingerprint":"SHA256:fixture","credential_id":"key"}),
        );
        let connector = json!({"id":"pod","name":"Pod","kind":"ssh","role":"worker","configuration":{"host":"pod.example","user":"root","port":1584,"key_id":"key"}});
        request(&mut db, json!({"action":"save","connector":connector}));
        request(&mut db, json!({"action":"remove","id":"pod"}));
        drop(db);
        let mut db = Connection::open(path).unwrap();
        initialize(&db).unwrap();
        assert_eq!(
            request(
                &mut db,
                json!({"action":"save","connector":connector,"discovered":true})
            )["forgotten"],
            true
        );
        let mut alias = connector.clone();
        alias["id"] = json!("different-id");
        alias["configuration"]["host"] = json!("POD.EXAMPLE");
        assert_eq!(
            request(
                &mut db,
                json!({"action":"save","connector":alias,"discovered":true})
            )["forgotten"],
            true
        );
        let listed = request(&mut db, json!({"action":"list"}));
        assert_eq!(listed["connections"], json!([]));
        assert_eq!(listed["forgotten"][0]["id"], "pod");
        request(&mut db, json!({"action":"save","connector":connector}));
        assert_eq!(
            request(&mut db, json!({"action":"list"}))["forgotten"],
            json!([])
        );
        assert_eq!(
            request(
                &mut db,
                json!({"action":"save","connector":connector,"discovered":true})
            )["saved"],
            true
        );
        let job = request(
            &mut db,
            json!({"action":"job_create","connection_id":"pod"}),
        );
        assert!(run(&mut db, Request::Remove { id: "pod".into() }).is_err());
        assert_eq!(
            request(&mut db, json!({"action":"list"}))["forgotten"],
            json!([])
        );
        assert_eq!(
            request(&mut db, json!({"action":"job_get","id":job["id"]}))["phase"],
            "queued"
        );
    }
    #[test]
    fn missing_connections_forgotten_before_upgrade_stay_forgotten() {
        let mut db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        db.execute(
            "INSERT INTO events(kind,subject,detail,occurred_ms) VALUES('forget','old-pod','{}',1)",
            [],
        )
        .unwrap();
        initialize(&db).unwrap();
        assert_eq!(
            request(&mut db, json!({"action":"list"}))["forgotten"][0]["id"],
            "old-pod"
        );
    }
    #[test]
    fn ssh_rejects_options_and_injection() {
        for s in [
            "ssh x@host -o ProxyCommand=evil",
            "ssh x@host;echo hacked",
            "ssh -p 0 root@host",
            "ssh root@-host",
        ] {
            assert!(parse_ssh(s).is_err(), "{s}")
        }
        assert_eq!(
            parse_ssh("ssh root@n1.example.net -p 1567").unwrap()["port"],
            1567
        );
    }
    #[test]
    fn paired_model_registry_keeps_only_device_and_source_slot_references() {
        let mut db=Connection::open_in_memory().unwrap();initialize(&db).unwrap();
        let connector=|configuration|Connector{id:"paired-pc".into(),name:"Desktop model".into(),kind:Kind::Device,role:Role::Worker,configuration};
        let saved=run(&mut db,Request::Save{connector:connector(json!({"peer_id":"device-123","source_agent_id":"W1"})),discovered:false}).unwrap();
        assert!(serde_json::to_string(&saved).unwrap().contains("device"));
        for configuration in [json!({"peer_id":"device-123","source_agent_id":"W1","credential":"secret"}),json!({"peer_id":"device-123","source_agent_id":"long-agent-name"}),json!({"peer_id":"device-123"})] {
            assert!(run(&mut db,Request::Save{connector:connector(configuration),discovered:false}).is_err());
        }
    }
    #[test]
    fn roles_independent_and_ready_requires_evidence() {
        let mut db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        let c = Connector {
            id: "local".into(),
            name: "Local".into(),
            kind: Kind::Local,
            role: Role::Manager,
            configuration: json!({"profile":"accepted"}),
        };
        run(
            &mut db,
            Request::Save {
                connector: c,
                discovered: false,
            },
        )
        .unwrap();
        run(
            &mut db,
            Request::Role {
                id: "local".into(),
                role: Role::Worker,
            },
        )
        .unwrap();
        let j = run(
            &mut db,
            Request::JobCreate {
                connection_id: "local".into(),
            },
        )
        .unwrap();
        let id = j["id"].as_str().unwrap();
        assert!(
            run(
                &mut db,
                Request::JobAdvance {
                    id: id.into(),
                    phase: "ready".into(),
                    detail: json!({})
                }
            )
            .is_err()
        );
        for phase in [
            "connecting",
            "inspecting",
            "preparing",
            "installing",
            "starting",
            "verifying",
        ] {
            run(
                &mut db,
                Request::JobAdvance {
                    id: id.into(),
                    phase: phase.into(),
                    detail: json!({}),
                },
            )
            .unwrap();
        }
        assert!(
            run(
                &mut db,
                Request::JobAdvance {
                    id: id.into(),
                    phase: "ready".into(),
                    detail: json!({})
                }
            )
            .is_err()
        );
        // Ordinary Setup records real readiness; task qualification is optional.
        // In particular, readiness must never fabricate a successful model turn.
        assert!(run(&mut db,Request::JobAdvance{id:id.into(),phase:"ready".into(),detail:json!({"setup_ready":true,"model_ready":true,"connector_ready":false,"profile_sha256":"a".repeat(64)})}).is_err());
        assert!(run(&mut db,Request::JobAdvance{id:id.into(),phase:"ready".into(),detail:json!({"full_platform_verified":true,"setup_ready":true,"model_ready":true,"connector_ready":true,"profile_sha256":"a".repeat(64)})}).is_err());
        run(&mut db,Request::JobAdvance{id:id.into(),phase:"ready".into(),detail:json!({"setup_ready":true,"model_ready":true,"connector_ready":true,"full_platform_verified":false,"profile_sha256":"a".repeat(64)})}).unwrap();
        assert!(!no_secrets(&json!({"nested":{"api_key":"secret"}})));
    }
}
