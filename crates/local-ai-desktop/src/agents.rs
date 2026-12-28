//! Owner-managed execution slots. Saving/discovery never enables inference.
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};
#[path = "agents_qualification.rs"]
mod qualification;
#[path = "agents_native_leases.rs"]
mod native_leases;
pub(crate) use native_leases::{acquire_native_lease,reassign_native_lease,release_native_lease};
pub(crate) use qualification::{QualificationReservation, qualification_acquire, qualification_check, qualification_release};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Agent {
    id: String,
    connection_id: String,
    gpu: String,
    profile: String,
    context_tokens: u32,
    #[serde(default = "worker")]
    role: String,
    #[serde(default)]
    temporary: bool,
}
fn worker() -> String {
    "worker".into()
}
/// Owner-side draft validation before any lifecycle/registry effects.
pub(crate) fn validate_slot_configuration(value:&Value)->Result<(),String> {
    let agent:Agent=serde_json::from_value(value.clone()).map_err(|e|e.to_string())?;
    agent.validate()
}
pub(crate) fn slot_configuration_identity(value:&Value)->Result<local_ai_core::Sha256Digest,String> {
    let agent:Agent=serde_json::from_value(value.clone()).map_err(|e|e.to_string())?;agent.validate()?;agent.hash().parse().map_err(|_|"Invalid configuration digest".into())
}
pub(crate) fn invalidate_configurations(root:&Path,selected:&[(String,local_ai_core::Sha256Digest)],reason:&str)->Result<(),String> {
    let mut db=open(&root.to_owned())?;let tx=db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|e|e.to_string())?;
    let all=agents(&tx)?;
    for(id,expected)in selected {
        let Some(agent)=all.iter().find(|a|&a.id==id)else{continue};
        if agent.hash()!=expected.to_string()||enabled(&tx,id){return Err("Changed/enabled slot cannot be invalidated by stale owner metadata".into());}
        tx.execute("INSERT OR REPLACE INTO unverified_configurations VALUES(?,?,?)",params![id,expected.to_string(),reason]).map_err(|e|e.to_string())?;
        tx.execute("DELETE FROM preferences WHERE agent_id=?",[id]).map_err(|e|e.to_string())?;
    }
    tx.commit().map_err(|e|e.to_string())
}
pub(crate) fn reserved_short_ids_readonly(root:&Path)->Result<BTreeSet<String>,String> {
    if inspect_readonly(root)?.is_none(){return Ok(BTreeSet::new());}
    let uri=readonly_uri(&root.join("agents.db"),!root.join("agents.db-wal").exists())?;
    let mut db=Connection::open_with_flags(uri,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY|rusqlite::OpenFlags::SQLITE_OPEN_URI).map_err(|e|e.to_string())?;
    let tx=db.transaction().map_err(|e|e.to_string())?;let mut result=BTreeSet::new();
    let mut retain=|id:&str|{if crate::owner_ui_registry::validate_agent_id(id).is_ok(){result.insert(id.to_owned());}};
    for query in ["SELECT id FROM agents","SELECT agent_id FROM leases","SELECT agent_id FROM qualification_leases"] {
        let mut statement=tx.prepare(query).map_err(|e|e.to_string())?;
        for id in statement.query_map([],|r|r.get::<_,String>(0)).map_err(|e|e.to_string())?{retain(&id.map_err(|e|e.to_string())?);}
    }
    for query in ["SELECT record FROM events WHERE action IN ('save','setup_create','remove')","SELECT record FROM proofs"] {
        let mut statement=tx.prepare(query).map_err(|e|e.to_string())?;
        for row in statement.query_map([],|r|r.get::<_,String>(0)).map_err(|e|e.to_string())? {
            let value:Value=serde_json::from_str(&row.map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
            if let Some(id)=value["id"].as_str(){retain(id);}
            for agent in value["configuration"].as_array().into_iter().flatten(){if let Some(id)=agent["id"].as_str(){retain(id);}}
        }
    }
    tx.commit().map_err(|e|e.to_string())?;Ok(result)
}
impl Agent {
    fn validate(&self) -> Result<(), String> {
        let b = self.id.as_bytes();
        if !(2..=3).contains(&b.len())
            || !b[0].is_ascii_uppercase()
            || !b[1..].iter().all(u8::is_ascii_digit)
        {
            return Err("Use a short agent ID such as D1 or P12.".into());
        }
        for s in [&self.connection_id, &self.gpu, &self.profile] {
            if s.is_empty()
                || s.len() > 128
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
            {
                return Err("Select a detected connection, GPU and installed profile.".into());
            }
        }
        if !(32768..=262144).contains(&self.context_tokens) || self.context_tokens % 1024 != 0 {
            return Err("Context must be aligned to 1,024 tokens, from 32K through 256K.".into());
        }
        if !["manager", "worker", "unassigned"].contains(&self.role.as_str()) {
            return Err("Select a valid role.".into());
        }
        Ok(())
    }
    fn hash(&self) -> String {
        // Role does not affect inference allocation or invalidate a measured fit.
        hash(&json!([
            self.id,
            self.connection_id,
            self.gpu,
            self.profile,
            self.context_tokens
        ]))
    }
}
fn hash(v: &Value) -> String {
    local_ai_core::Sha256Digest::hash(v.to_string().as_bytes()).to_string()
}
fn now() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
}

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    List,
    Save {
        agent: Agent,
    },
    Remove {
        id: String,
    },
    Enable {
        id: String,
        enabled: bool,
    },
    EnableChecked {
        id: String,
        expected_config_hash: String,
        expected_proof_sha256: String,
    },
    DisableChecked { id:String, expected_config_hash:String },
    Plan {
        ids: Vec<String>,
        devices: Vec<Device>,
        costs: Vec<Cost>,
        ram_available_mib: u64,
        #[serde(default = "minimum")]
        minimum_context: u32,
        #[serde(default)]
        ram_by_host: BTreeMap<String, u64>,
        #[serde(default = "default_reserve")]
        reserve_mib: u64,
    },
    Verify {
        ids: Vec<String>,
        evidence: String,
        min_free_mib: u64,
        successful_turns: u32,
        source_commit: String,
        runtime_fingerprints: Vec<String>,
    },
    Proof {
        id: String,
    },
    Prefer {
        ids: Vec<String>,
        proof_id: String,
    },
    Lease {
        id: String,
        chat_id: String,
        #[serde(default)]
        expected_config_hash: Option<String>,
    },
    Release {
        id: String,
        chat_id: String,
    },
}
fn minimum() -> u32 {
    74 * 1024
}
fn default_reserve() -> u64 { 1024 }

/// Pure advisory calculation for owner drafts. Never opens a registry, starts
/// inference, mutates a slot, or promotes an estimate to measured evidence.
pub(crate) fn estimate_draft_configuration(value: &Value) -> Result<Value,String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Draft {
        agents:Vec<Agent>, devices:Vec<Device>, costs:Vec<Cost>, ram_available_mib:u64,
        #[serde(default)] ram_by_host:BTreeMap<String,u64>,
        #[serde(default="default_reserve")] reserve_mib:u64,
    }
    let draft:Draft=serde_json::from_value(value.clone()).map_err(|e|e.to_string())?;
    if draft.agents.is_empty() || draft.agents.len()>64 || draft.agents.iter().map(|a|&a.id).collect::<BTreeSet<_>>().len()!=draft.agents.len() {
        return Err("Choose 1–64 distinct draft agents".into());
    }
    for agent in &draft.agents {agent.validate()?;}
    let mut result=plan_shared_with_reserve(&draft.agents,&draft.devices,&draft.costs,draft.ram_available_mib,minimum(),&draft.ram_by_host,draft.reserve_mib)?;
    result["advisory"]=json!(true);result["registration_changed"]=json!(false);
    result["estimate_complete"]=json!(result["unknown_profiles"].as_array().is_some_and(Vec::is_empty));
    Ok(result)
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Device {
    connection_id: String,
    gpu: String,
    total_mib: u64,
    available_mib: u64,
    #[serde(default)]
    host_key: String,
}
impl Device {
    fn host(&self) -> String {
        if self.host_key.is_empty() {
            self.connection_id.clone()
        } else {
            self.host_key.clone()
        }
    }
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cost {
    profile: String,
    weights_mib: u64,
    fixed_mib: u64,
    kv_bytes_per_token: u64,
    per_sequence_mib: u64,
    host_cache_mib: u64,
    uniform_context: bool,
    max_context: u32,
    max_sequences: u32,
    identity: String,
    #[serde(default)]
    resident_mib: u64,
    #[serde(default)]
    reference_sequences: u32,
    #[serde(default)]
    token_capacity: u64,
}
fn open(path: &PathBuf) -> Result<Connection, String> {
    std::fs::create_dir_all(path).map_err(|e| e.to_string())?;
    local_ai_host::private_fs::restrict(path).map_err(|e| e.to_string())?;
    let db = Connection::open(path.join("agents.db")).map_err(|e| e.to_string())?;
    local_ai_host::private_fs::restrict(&path.join("agents.db")).map_err(|e| e.to_string())?;
    db.busy_timeout(std::time::Duration::from_secs(10))
        .map_err(|e| e.to_string())?;
    db.execute_batch("PRAGMA journal_mode=WAL;
      CREATE TABLE IF NOT EXISTS agents(id TEXT PRIMARY KEY,record TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 0);
      CREATE TABLE IF NOT EXISTS proofs(id TEXT PRIMARY KEY,record TEXT NOT NULL,created_ms INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS leases(agent_id TEXT PRIMARY KEY,chat_id TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS lease_epochs(agent_id TEXT PRIMARY KEY,epoch INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS qualification_leases(agent_id TEXT PRIMARY KEY,chat_id TEXT NOT NULL,permit_sha256 TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS preferences(agent_id TEXT PRIMARY KEY,proof_id TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS unverified_configurations(agent_id TEXT PRIMARY KEY,config_hash TEXT NOT NULL,reason TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS events(sequence INTEGER PRIMARY KEY,action TEXT NOT NULL,record TEXT NOT NULL);").map_err(|e|e.to_string())?;
    Ok(db)
}
fn agents(db: &Connection) -> Result<Vec<Agent>, String> {
    db.prepare("SELECT record FROM agents ORDER BY id")
        .map_err(|e| e.to_string())?
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| e.to_string())?
        .map(|r| serde_json::from_str(&r.map_err(|e| e.to_string())?).map_err(|e| e.to_string()))
        .collect()
}
fn enabled(db: &Connection, id: &str) -> bool {
    db.query_row("SELECT enabled FROM agents WHERE id=?", [id], |r| {
        r.get::<_, bool>(0)
    })
    .unwrap_or(false)
}
fn owner_reserve(db: &Connection, selected: &[Agent]) -> Result<u64, String> {
    let path = PathBuf::from(db.path().ok_or("Agent registry path is absent")?)
        .with_file_name("resource-budgets.json");
    let value: Value = if path.exists() {
        serde_json::from_slice(&std::fs::read(path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?
    } else {
        json!({})
    };
    selected
        .iter()
        .map(|a| {
            let reserve = value.get(&a.connection_id).and_then(|v| v.get(&a.gpu));
            let amount = match reserve {
                None => 1024,
                Some(v) => v.as_u64().ok_or("Invalid owner VRAM reserve")?,
            };
            if !(512..=16384).contains(&amount) {
                return Err("Invalid owner VRAM reserve".into());
            }
            Ok(amount)
        })
        .collect::<Result<Vec<_>, String>>()
        .map(|v| v.into_iter().max().unwrap_or(1024))
}
fn selection(db: &Connection, ids: &[String]) -> Result<Vec<Agent>, String> {
    if ids.is_empty() || ids.len() > 64 || ids.iter().collect::<BTreeSet<_>>().len() != ids.len() {
        return Err("Select one through 64 distinct agents.".into());
    }
    let all = agents(db)?;
    let mut selected = ids
        .iter()
        .map(|id| {
            all.iter()
                .find(|a| &a.id == id)
                .cloned()
                .ok_or_else(|| format!("Agent {id} not found."))
        })
        .collect::<Result<Vec<_>, _>>()?;
    selected.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(selected)
}
fn proof_for(db: &Connection, id: &str) -> Result<Value, String> {
    let marker_table:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='unverified_configurations')",[],|r|r.get(0)).map_err(|e|e.to_string())?;
    if marker_table {
        let marked:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM unverified_configurations WHERE agent_id=?)",[id],|r|r.get(0)).map_err(|e|e.to_string())?;
        if marked {return Err("This changed/retired allocation needs fresh qualification; historical proofs remain retained".into());}
    }
    let all = agents(db)?;
    if let Ok(preferred) = db.query_row(
        "SELECT p.record FROM preferences s JOIN proofs p ON p.id=s.proof_id WHERE s.agent_id=?",
        [id],
        |r| r.get::<_, String>(0),
    ) {
        let p: Value = serde_json::from_str(&preferred).map_err(|e| e.to_string())?;
        if let Some(group) = group_proof(&p, &all, id) {
            return Ok(group);
        }
        return Err("The selected configuration changed. Validate it again.".into());
    }
    let mut stmt = db
        .prepare("SELECT record FROM proofs ORDER BY created_ms DESC")
        .map_err(|e| e.to_string())?;
    for r in stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| e.to_string())?
    {
        let p: Value =
            serde_json::from_str(&r.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let hashes = p["agents"].as_object().ok_or("Invalid proof")?;
        if hashes.contains_key(id) {
            if let Some(group) = group_proof(&p, &all, id) {
                return Ok(group);
            }
        }
    }
    Err("Validate this configuration before enabling it.".into())
}
fn valid_proof(p: &Value, all: &[Agent]) -> bool {
    p["agents"].as_object().is_some_and(|hashes| {
        hashes.iter().all(|(id, h)| {
            all.iter()
                .any(|a| a.id == *id && h.as_str() == Some(a.hash().as_str()))
        })
    })
}
// Legacy validations may span independent hosts/GPUs. Retain their evidence,
// but invalidate only the historical group sharing this agent's GPU.
fn group_proof(p: &Value, all: &[Agent], id: &str) -> Option<Value> {
    let original: Vec<Agent> = serde_json::from_value(p["configuration"].clone()).ok()?;
    let target = original.iter().find(|a| a.id == id)?;
    let group = original
        .iter()
        .filter(|a| a.connection_id == target.connection_id && a.gpu == target.gpu)
        .cloned()
        .collect::<Vec<_>>();
    let mut scoped = p.clone();
    scoped["agents"] = serde_json::to_value(
        group
            .iter()
            .map(|a| (a.id.clone(), p["agents"][&a.id].clone()))
            .collect::<BTreeMap<_, _>>(),
    )
    .ok()?;
    scoped["configuration"] = serde_json::to_value(group).ok()?;
    valid_proof(&scoped, all).then_some(scoped)
}
fn plan(
    selected: &[Agent],
    devices: &[Device],
    costs: &[Cost],
    ram: u64,
    min_context: u32,
) -> Result<Value, String> {
    plan_shared(selected, devices, costs, ram, min_context, &BTreeMap::new())
}
fn plan_shared(
    selected: &[Agent],
    devices: &[Device],
    costs: &[Cost],
    ram: u64,
    min_context: u32,
    ram_by_host: &BTreeMap<String, u64>,
) -> Result<Value, String> {
    plan_shared_with_reserve(selected,devices,costs,ram,min_context,ram_by_host,default_reserve())
}
fn plan_shared_with_reserve(
    selected:&[Agent], devices:&[Device], costs:&[Cost], ram:u64, min_context:u32,
    ram_by_host:&BTreeMap<String,u64>, reserve_mib:u64,
) -> Result<Value,String> {
    if !(512..=16384).contains(&reserve_mib) {return Err("VRAM reserve must be 512–16,384 MiB".into());}
    let mut grouped: BTreeMap<(String, String, String), Vec<&Agent>> = BTreeMap::new();
    for a in selected {
        grouped
            .entry((a.connection_id.clone(), a.gpu.clone(), a.profile.clone()))
            .or_default()
            .push(a);
    }
    let mut totals: BTreeMap<(String, String), u64> = BTreeMap::new();
    let mut groups = vec![];
    let mut unknown = vec![];
    let mut host = 0u64;
    let mut host_totals: BTreeMap<String, u64> = BTreeMap::new();
    for ((connection, gpu, profile), items) in grouped {
        let Some(c) = costs.iter().find(|c| c.profile == profile) else {
            unknown.push(profile);
            continue;
        };
        if c.weights_mib > 1048576
            || c.fixed_mib > 1048576
            || c.per_sequence_mib > 1048576
            || c.host_cache_mib > 1048576
            || c.kv_bytes_per_token > 64 * 1024 * 1024
            || c.max_sequences > 64
            || c.resident_mib > 1048576
            || c.reference_sequences > 64
        {
            return Err("Memory geometry exceeds supported bounds.".into());
        }
        let max = items.iter().map(|a| a.context_tokens).max().unwrap();
        if max > c.max_context || items.len() > c.max_sequences as usize {
            return Err(format!(
                "{profile} exceeds its runtime context or sequence limit."
            ));
        }
        let tokens = if c.uniform_context {
            u64::from(max) * items.len() as u64
        } else {
            items.iter().map(|a| u64::from(a.context_tokens)).sum()
        };
        let kv = tokens
            .checked_mul(c.kv_bytes_per_token)
            .ok_or("Capacity overflow")?
            .div_ceil(1024 * 1024);
        let pooled = !c.uniform_context && c.resident_mib > 0 && c.token_capacity > 0;
        let extra = items.len().saturating_sub(c.reference_sequences as usize) as u64;
        let capacity = c
            .token_capacity
            .saturating_sub(extra * c.per_sequence_mib * 1024 * 1024 / c.kv_bytes_per_token.max(1));
        let context_fits = !pooled || tokens <= capacity;
        let used = if pooled {
            c.resident_mib
        } else {
            c.weights_mib + c.fixed_mib + kv + c.per_sequence_mib * items.len() as u64
        };
        let device = devices
            .iter()
            .find(|d| d.connection_id == connection && d.gpu == gpu)
            .ok_or("Select a detected GPU")?;
        *totals.entry((device.host(), gpu.clone())).or_default() += used;
        host += c.host_cache_mib;
        *host_totals.entry(device.host()).or_default() += c.host_cache_mib;
        groups.push(json!({"connection_id":connection,"gpu":gpu,"profile":profile,"agents":items.iter().map(|a|&a.id).collect::<Vec<_>>(),
            "context_max":max,"engine_kv_tokens":tokens,"context_fits":context_fits,"estimated_vram_mib":used,"host_cache_mib":c.host_cache_mib,"identity":c.identity,"uniform_context":c.uniform_context}));
    }
    let context_fit = groups.iter().all(|g| g["context_fits"] == true);
    let mut fit = unknown.is_empty() && context_fit;
    let mut gpu_results = vec![];
    for ((connection, gpu), used) in totals {
        let allowed = devices
            .iter()
            .filter(|d| d.host() == connection && d.gpu == gpu)
            .map(|d| d.available_mib.min(d.total_mib))
            .min()
            .ok_or("Select a detected GPU")?;
        let free = allowed.saturating_sub(used);
        let fits = used.checked_add(reserve_mib).is_some_and(|v| v <= allowed);
        fit &= fits;
        gpu_results.push(json!({"host":connection,"gpu":gpu,"estimated_used_mib":used,"estimated_free_mib":free,"reserve_mib":reserve_mib,"fits":fits}));
    }
    let ram_fits = host_totals.iter().all(|(key, used)| {
        used.checked_add(2048)
            .is_some_and(|v| v <= *ram_by_host.get(key).unwrap_or(&ram))
    });
    fit &= ram_fits;
    Ok(
        json!({"status":if fit {"estimated_fit"}else if unknown.is_empty(){"does_not_fit"}else{"needs_measurement"},"verified":false,
      "groups":groups,"devices":gpu_results,"host_cache_mib":host,"host_cache_by_host":host_totals,"ram_by_host":ram_by_host,"ram_available_mib":ram,"ram_fits":ram_fits,
      "unknown_profiles":unknown,"minimum_context":min_context,"below_preferred_minimum":selected.iter().filter(|a|a.context_tokens<min_context).map(|a|&a.id).collect::<Vec<_>>(),
      "inference_started":false}),
    )
}
fn snapshot(db: &Connection) -> Result<Value, String> {
            let all = agents(db)?;
            let rows = all
                .iter()
                .map(|a| {
                    let mut v = serde_json::to_value(a).unwrap();
                    v["enabled"] = json!(enabled(db, &a.id));
                    v["verified"] = json!(proof_for(db, &a.id).is_ok());
                    v["config_hash"] = json!(a.hash());
                    v["chat_id"] = db
                        .query_row(
                            "SELECT chat_id FROM leases WHERE agent_id=?",
                            [&a.id],
                            |r| r.get::<_, String>(0),
                        )
                        .ok()
                        .map_or(Value::Null, Value::String);
                    v["lease_epoch"] = json!(native_leases::native_lease_epoch(db,&a.id)?);
                    Ok::<Value,String>(v)
                })
                .collect::<Result<Vec<_>,String>>()?;
            Ok(json!({"agents":rows}))
}

fn run(db: &mut Connection, request: Request) -> Result<Value, String> {
    let tx = db.transaction().map_err(|e| e.to_string())?;
    let mut event = None;
    let out = match request {
        Request::List => snapshot(&tx)?,
        Request::Save { agent: a } => {
            a.validate()?;
            qualification::reject_owner_edit(&tx,&a.id)?;
            if enabled(&tx, &a.id) {
                return Err("Disable this agent before changing its configuration.".into());
            }
            tx.execute("INSERT INTO agents VALUES(?,?,0) ON CONFLICT(id) DO UPDATE SET record=excluded.record",params![a.id,serde_json::to_string(&a).unwrap()]).map_err(|e|e.to_string())?;
            event = Some(("save", json!(&a)));
            json!({"saved":true,"agent":a,"enabled":false})
        }
        Request::Remove { id } => {
            qualification::reject_owner_edit(&tx,&id)?;
            if enabled(&tx, &id) {
                return Err("Disable this agent before removing it.".into());
            }
            tx.execute("DELETE FROM leases WHERE agent_id=?", [&id])
                .map_err(|e| e.to_string())?;
            tx.execute("DELETE FROM preferences WHERE agent_id=?", [&id])
                .map_err(|e| e.to_string())?;
            tx.execute("DELETE FROM unverified_configurations WHERE agent_id=?",[&id]).map_err(|e|e.to_string())?;
            tx.execute("DELETE FROM agents WHERE id=?", [&id])
                .map_err(|e| e.to_string())?;
            event = Some(("remove", json!({"id":id})));
            json!({"removed":true,"chats_preserved":true})
        }
        Request::Enable { id, enabled: on } => {
            let a = selection(&tx, std::slice::from_ref(&id))?.remove(0);
            tx.execute("UPDATE agents SET enabled=? WHERE id=?", params![on, id])
                .map_err(|e| e.to_string())?;
            event = Some(("enabled", json!({"id":id,"enabled":on})));
            json!({"saved":true,"enabled":on})
        }
        Request::EnableChecked { id, expected_config_hash, expected_proof_sha256 } => {
            let a=selection(&tx,std::slice::from_ref(&id))?.remove(0);
            if a.hash()!=expected_config_hash {return Err("The selected configuration changed before activation.".into());}
            // Qualification remains diagnostic; owner Enable authorizes this exact configuration.
            let _ = expected_proof_sha256;
            tx.execute("UPDATE agents SET enabled=1 WHERE id=?",[&id]).map_err(|e|e.to_string())?;
            event=Some(("enabled",json!({"id":id,"enabled":true,"config_hash":expected_config_hash,"proof_sha256":expected_proof_sha256})));
            json!({"saved":true,"enabled":true})
        }
        Request::DisableChecked { id, expected_config_hash } => {
            let a=selection(&tx,std::slice::from_ref(&id))?.remove(0);
            if a.hash()!=expected_config_hash {return Err("The selected configuration changed before disabling it.".into());}
            tx.execute("UPDATE agents SET enabled=0 WHERE id=?",[&id]).map_err(|e|e.to_string())?;
            event=Some(("enabled",json!({"id":id,"enabled":false,"config_hash":expected_config_hash})));
            json!({"saved":true,"enabled":false})
        }
        Request::Plan {
            ids,
            devices,
            costs,
            ram_available_mib,
            minimum_context,
            ram_by_host,
            reserve_mib,
        } => plan_shared_with_reserve(
            &selection(&tx, &ids)?,
            &devices,
            &costs,
            ram_available_mib,
            minimum_context,
            &ram_by_host,
            reserve_mib,
        )?,
        Request::Verify {
            ids,
            evidence,
            min_free_mib,
            successful_turns,
            source_commit,
            runtime_fingerprints,
        } => {
            let selected = selection(&tx, &ids)?;
            let reserve = owner_reserve(&tx, &selected)?;
            if min_free_mib < reserve
                || successful_turns < selected.len() as u32
                || evidence.is_empty()
                || !PathBuf::from(&evidence).is_absolute()
                || source_commit.len() != 40
                || !source_commit.bytes().all(|v| v.is_ascii_hexdigit())
                || runtime_fingerprints.is_empty()
                || runtime_fingerprints.iter().any(String::is_empty)
            {
                return Err(format!(
                    "Verification needs retained full-platform turns and the owner-selected {reserve} MiB free VRAM reserve."
                ));
            }
            let configs = selected
                .iter()
                .map(|a| (a.id.clone(), json!(a.hash())))
                .collect::<BTreeMap<_, _>>();
            let id = hash(&json!(&configs));
            let p = json!({"id":id,"agents":configs,"configuration":selected,"evidence":evidence,"min_free_mib":min_free_mib,"reserve_mib":reserve,"successful_turns":successful_turns,"source_commit":source_commit,"runtime_fingerprints":runtime_fingerprints});
            tx.execute(
                "INSERT OR REPLACE INTO proofs VALUES(?,?,?)",
                params![id, p.to_string(), now() as i64],
            )
            .map_err(|e| e.to_string())?;
            for a in &selected {
                tx.execute("DELETE FROM unverified_configurations WHERE agent_id=?",[&a.id]).map_err(|e|e.to_string())?;
                tx.execute(
                    "INSERT OR REPLACE INTO preferences VALUES(?,?)",
                    params![a.id, id],
                )
                .map_err(|e| e.to_string())?;
            }
            event = Some(("verify", p.clone()));
            p
        }
        Request::Proof { id } => proof_for(&tx, &id)?,
        Request::Prefer { ids, proof_id } => {
            let selected = selection(&tx, &ids)?;
            let text = tx
                .query_row("SELECT record FROM proofs WHERE id=?", [&proof_id], |r| {
                    r.get::<_, String>(0)
                })
                .map_err(|_| "Capacity proof not found")?;
            let p: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
            if !valid_proof(&p, &agents(&tx)?)
                || selected.iter().any(|a| p["agents"].get(&a.id).is_none())
            {
                return Err(
                    "This capacity result no longer matches the saved configuration.".into(),
                );
            }
            for a in selected {
                tx.execute(
                    "INSERT OR REPLACE INTO preferences VALUES(?,?)",
                    params![a.id, proof_id],
                )
                .map_err(|e| e.to_string())?;
            }
            json!({"selected":true,"proof_id":proof_id})
        }
        Request::Lease { id, chat_id, expected_config_hash } => {
            qualification::reject_owner_edit(&tx,&id)?;
            if let Some(expected) = expected_config_hash {
                let selected = selection(&tx, std::slice::from_ref(&id))?.remove(0);
                if selected.hash() != expected {
                    return Err("The selected agent configuration changed before lease admission.".into());
                }
            }
            if !enabled(&tx, &id) {
                return Err("This agent is disabled. Enable it in Connectors first.".into());
            }
            if !uuid::Uuid::parse_str(&chat_id)
                .is_ok_and(|v| v.get_version_num() == 4 && v.to_string() == chat_id)
            {
                return Err("Invalid chat identity".into());
            }
            let prior = tx
                .query_row("SELECT chat_id FROM leases WHERE agent_id=?", [&id], |r| {
                    r.get::<_, String>(0)
                })
                .ok();
            if prior.is_some_and(|s| s != chat_id) {
                return Err("This agent is working in another chat. Queue there or choose an available agent.".into());
            }
            native_leases::next_legacy_lease_epoch(&tx,&id,&chat_id)?;
            tx.execute(
                "INSERT OR REPLACE INTO leases VALUES(?,?)",
                params![id, chat_id],
            )
            .map_err(|e| e.to_string())?;
            json!({"leased":true})
        }
        Request::Release { id, chat_id } => {
            qualification::reject_owner_edit(&tx,&id)?;
            tx.execute(
                "DELETE FROM leases WHERE agent_id=? AND chat_id=?",
                params![id, chat_id],
            )
            .map_err(|e| e.to_string())?;
            json!({"released":true})
        }
    };
    if let Some((action, v)) = event {
        tx.execute(
            "INSERT INTO events(action,record) VALUES(?,?)",
            params![action, v.to_string()],
        )
        .map_err(|e| e.to_string())?;
    }
    tx.commit().map_err(|e| e.to_string())?;
    Ok(out)
}

/// Apply one bounded owner slot request. Saving and planning never start inference.
pub fn execute(root: &Path, input: &[u8]) -> Result<Value, String> {
    if input.len() > 1_048_576 {
        return Err("Request too large".into());
    }
    let request: Request = serde_json::from_slice(input).map_err(|e| e.to_string())?;
    run(&mut open(&root.to_path_buf())?, request)
}

/// Trusted Setup may propose a new Off slot, but must never upsert another
/// connection's slot after a concurrent creator wins the same short ID.
pub(crate) fn create_slot_if_absent(root:&Path,record:Value)->Result<Value,String>{
    let agent:Agent=serde_json::from_value(record).map_err(|e|e.to_string())?;agent.validate()?;
    let mut db=open(&root.to_path_buf())?;let tx=db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|e|e.to_string())?;
    let occupied:i64=tx.query_row("SELECT (SELECT count(*) FROM agents WHERE id=?1)+(SELECT count(*) FROM leases WHERE agent_id=?1)+(SELECT count(*) FROM qualification_leases WHERE agent_id=?1)",[&agent.id],|row|row.get(0)).map_err(|e|e.to_string())?;
    if occupied!=0{return Err("This short slot ID was already saved/reserved; no existing configuration was replaced".into());}
    tx.execute("INSERT INTO agents(id,record,enabled) VALUES(?,?,0)",params![agent.id,serde_json::to_string(&agent).map_err(|e|e.to_string())?]).map_err(|e|e.to_string())?;
    tx.execute("INSERT INTO events(action,record) VALUES('setup_create',?)",[serde_json::to_string(&agent).map_err(|e|e.to_string())?]).map_err(|e|e.to_string())?;
    tx.commit().map_err(|e|e.to_string())?;
    Ok(json!({"agent":agent,"config_hash":agent.hash(),"enabled":false,"verified":false}))
}

/// Lifecycle-only admission: the retained configuration and exact measured
/// proof are checked in the same transaction that enables the selected slot.
pub(crate) fn enable_if_current(root:&Path,id:&str,expected_config_hash:local_ai_core::Sha256Digest,expected_proof_sha256:local_ai_core::Sha256Digest)->Result<Value,String>{
    run(&mut open(&root.to_path_buf())?,Request::EnableChecked{id:id.into(),expected_config_hash:expected_config_hash.to_string(),expected_proof_sha256:expected_proof_sha256.to_string()})
}
pub(crate) fn disable_if_current(root:&Path,id:&str,expected_config_hash:local_ai_core::Sha256Digest)->Result<Value,String>{
    run(&mut open(&root.to_path_buf())?,Request::DisableChecked{id:id.into(),expected_config_hash:expected_config_hash.to_string()})
}

/// Observe the existing owner registry without initializing state, changing
/// permissions, enabling a slot or publishing a qualification proof. Missing
/// storage is explicit; malformed or unsafe existing storage is an error.
pub fn inspect_readonly(root: &Path) -> Result<Option<Value>, String> {
    retry_moving_observation(|| inspect_readonly_once(root))
}

// Only an explicitly observed changing snapshot can be retried. Every attempt
// opens the original root again and repeats all custody/schema/config checks;
// an unavailable or unsafe registry never becomes an empty successful result.
fn retry_moving_observation<T>(mut observe:impl FnMut()->Result<T,String>)->Result<T,String> {
    for attempt in 0..4 {
        match observe() {
            Err(error) if matches!(error.as_str(),
                "Agent registry WAL snapshot is changing; retry this observation" |
                "Agent registry changed during observation; retry from its current state" |
                "Agent registry WAL changed during observation; retry from its current state") && attempt<3 => {
                    std::thread::sleep(std::time::Duration::from_millis(2u64<<attempt));
                },
            result=>return result,
        }
    }
    unreachable!("The final snapshot result is always returned")
}

fn inspect_readonly_once(root: &Path) -> Result<Option<Value>, String> {
    let metadata = match std::fs::symlink_metadata(root) {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    if !metadata.is_dir() || metadata.file_type().is_symlink()
        || !local_ai_host::is_canonical_path(root).map_err(|e|e.to_string())?
        || !local_ai_host::private_fs::is_owner_private(root).map_err(|e|e.to_string())? {
        return Err("Agent registry is not its owner-private canonical directory".into());
    }
    let path=root.join("agents.db");
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink()=>{},
        Ok(_)=>return Err("Agent registry database is unsafe".into()),
        Err(error) if error.kind()==std::io::ErrorKind::NotFound=>return Ok(None),
        Err(error)=>return Err(error.to_string()),
    }
    let directory=local_ai_host::filesystem::Root::open(root).map_err(|e|e.to_string())?;
    let (_,state)=directory.open_read("agents.db").map_err(|e|e.to_string())?;
    if state.links!=1 || !local_ai_host::private_fs::is_owner_private(&path).map_err(|e|e.to_string())? {
        return Err("Agent registry database is unsafe".into());
    }
    let wal=root.join("agents.db-wal");
    let shm=root.join("agents.db-shm");
    let has_wal=wal.try_exists().map_err(|e|e.to_string())?;
    let has_shm=shm.try_exists().map_err(|e|e.to_string())?;
    // SHM is only SQLite's disposable index. It can remain after a clean WAL
    // checkpoint/close, particularly on Windows. With no WAL, immutable reading
    // uses only the database; an orphan SHM is neither data nor a changing read.
    // A real WAL still requires its existing index for this read-only path.
    if has_wal && !has_shm {return Err("Agent registry WAL snapshot is changing; retry this observation".into());}
    let sidecar_identity=if has_wal {
        let (_,wal_state)=directory.open_read("agents.db-wal").map_err(|e|e.to_string())?;
        let (_,shm_state)=directory.open_read("agents.db-shm").map_err(|e|e.to_string())?;
        // SQLite owns these transient files; link count is not a registry admission condition.
        Some((wal_state,shm_state))
    } else {None};
    // A clean immutable snapshot never initializes WAL/SHM. An existing WAL
    // snapshot uses its existing index and is checked again before returning.
    let uri=readonly_uri(&path,!has_wal)?;
    let mut db=Connection::open_with_flags(&uri,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI).map_err(|e|e.to_string())?;
    db.busy_timeout(std::time::Duration::from_secs(10)).map_err(|e|e.to_string())?;
    let tx=db.transaction().map_err(|e|e.to_string())?;
    // Avoid the historical display fallbacks hiding malformed SQLite values.
    {
        let mut rows=tx.prepare("SELECT id,record,enabled FROM agents").map_err(|e|e.to_string())?;
        for row in rows.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,i64>(2)?))).map_err(|e|e.to_string())? {
            let (id,record,enabled)=row.map_err(|e|e.to_string())?;
            let agent:Agent=serde_json::from_str(&record).map_err(|e|e.to_string())?;
            agent.validate()?;
            if agent.id!=id || !matches!(enabled,0|1) {return Err("Invalid retained agent record".into());}
        }
        let mut proofs=tx.prepare("SELECT record FROM proofs").map_err(|e|e.to_string())?;
        for record in proofs.query_map([],|r|r.get::<_,String>(0)).map_err(|e|e.to_string())? {
            // Semantic eligibility remains the exact historical proof_for /
            // group_proof algorithm, including incomplete old candidates.
            let _:Value=serde_json::from_str(&record.map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
        }
        tx.prepare("SELECT agent_id,chat_id FROM leases").map_err(|e|e.to_string())?;
        tx.prepare("SELECT agent_id,proof_id FROM preferences").map_err(|e|e.to_string())?;
    }
    let result=snapshot(&tx)?;
    tx.commit().map_err(|e|e.to_string())?;
    let (_,after)=directory.open_read("agents.db").map_err(|e|e.to_string())?;
    if state!=after || wal.try_exists().map_err(|e|e.to_string())?!=has_wal || shm.try_exists().map_err(|e|e.to_string())?!=has_shm {
        return Err("Agent registry changed during observation; retry from its current state".into());
    }
    if let Some((old_wal,old_shm))=sidecar_identity {
        let (_,new_wal)=directory.open_read("agents.db-wal").map_err(|e|e.to_string())?;
        let (_,new_shm)=directory.open_read("agents.db-shm").map_err(|e|e.to_string())?;
        if !same_readonly_wal(old_wal,new_wal) || (old_shm.device,old_shm.inode,old_shm.links)!=(new_shm.device,new_shm.inode,new_shm.links) {
            return Err("Agent registry WAL changed during observation; retry from its current state".into());
        }
    }
    Ok(Some(result))
}

fn same_readonly_wal(mut before:local_ai_host::filesystem::FileState,
    mut after:local_ai_host::filesystem::FileState)->bool {
    // An actual Windows read-only WAL observation changed only ChangeTime;
    // identity, length and LastWriteTime stayed equal. ChangeTime is mutable
    // metadata, not a claim that SQLite snapshot contents changed. Keep every
    // other original custody/content stamp, including mtime and link count.
    before.changed_seconds=0;before.changed_nanoseconds=0;
    after.changed_seconds=0;after.changed_nanoseconds=0;
    before==after
}

fn readonly_uri(path:&Path,immutable:bool)->Result<String,String> {
    #[cfg(windows)]
    let path=local_ai_host::shell_path(path).map_err(|e|e.to_string())?;
    let text=path.to_str().ok_or("Agent registry path is not Unicode")?;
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
    #[test]
    fn readonly_clean_database_accepts_leftover_shm_without_mutation() {
        let temp=tempfile::tempdir().unwrap();
        let root=temp.path().join("registry");
        let mut db=open(&root).unwrap();
        run(&mut db,Request::Save{agent:agent("M1",98304)}).unwrap();
        let shm_bytes=std::fs::read(root.join("agents.db-shm")).unwrap();
        drop(db);
        assert!(!root.join("agents.db-wal").exists());
        std::fs::write(root.join("agents.db-shm"),&shm_bytes).unwrap();
        let before=std::fs::read(root.join("agents.db")).unwrap();
        let result=inspect_readonly(&root).unwrap().unwrap();
        assert_eq!(result["agents"][0]["id"],"M1");
        assert_eq!(std::fs::read(root.join("agents.db")).unwrap(),before);
        assert_eq!(std::fs::read(root.join("agents.db-shm")).unwrap(),shm_bytes);
        assert!(!root.join("agents.db-wal").exists());
    }
    #[test]
    fn readonly_observation_retries_only_explicit_motion_and_returns_the_final_real_result() {
        for moving in ["Agent registry WAL snapshot is changing; retry this observation","Agent registry changed during observation; retry from its current state","Agent registry WAL changed during observation; retry from its current state"] {
            let mut calls=0;
            let result=retry_moving_observation(||{calls+=1;if calls<3 {Err(moving.into())}else{Ok("actual fresh snapshot")}});
            assert_eq!(result.unwrap(),"actual fresh snapshot");assert_eq!(calls,3);
            let mut calls=0;
            let result=retry_moving_observation::<()>(||{calls+=1;Err(moving.into())});
            assert_eq!(result.unwrap_err(),moving);assert_eq!(calls,4);
        }
        for unsafe_error in ["Agent registry is not its owner-private canonical directory","Agent registry database is unsafe","Invalid retained agent record","database is locked","The system cannot find the file specified."] {
            let mut calls=0;
            assert_eq!(retry_moving_observation::<()>(||{calls+=1;Err(unsafe_error.into())}).unwrap_err(),unsafe_error);
            assert_eq!(calls,1,"A custody, configuration or unrelated I/O error must not be retried");
        }
    }
    #[test]
    fn readonly_sqlite_sidecar_link_count_does_not_block_registry() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("registry");
        let mut db = open(&root).unwrap();
        run(&mut db, Request::Save { agent: agent("M1", 98304) }).unwrap();
        let wal = root.join("agents.db-wal");
        let shm = root.join("agents.db-shm");
        assert!(wal.exists() && shm.exists());
        std::fs::hard_link(&wal, root.join("wal-test-link")).unwrap();
        std::fs::hard_link(&shm, root.join("shm-test-link")).unwrap();
        let snapshot = inspect_readonly(&root).unwrap().unwrap();
        assert_eq!(snapshot["agents"][0]["id"], "M1");
        assert_eq!(snapshot["agents"][0]["enabled"], false);
        drop(db);
    }

    #[test]
    fn readonly_wal_change_time_is_not_a_content_change_but_other_stamps_are() {
        let original=local_ai_host::filesystem::FileState {
            device:1,inode:2,size:28872,mode:0o100644,links:1,unix_owner:None,
            modified_seconds:1_800_000_000,modified_nanoseconds:100,
            changed_seconds:1_800_000_000,changed_nanoseconds:189241700,
        };
        let mut changed=original;changed.changed_nanoseconds=197242800;
        assert!(same_readonly_wal(original,changed));
        changed.changed_seconds+=1;assert!(same_readonly_wal(original,changed));
        for field in 0..8 {
            let mut altered=changed;
            match field {
                0=>altered.device+=1,1=>altered.inode+=1,2=>altered.size+=1,
                3=>altered.mode^=0o200,4=>altered.links+=1,5=>altered.unix_owner=Some(7),
                6=>altered.modified_seconds+=1,_=>altered.modified_nanoseconds+=1,
            }
            assert!(!same_readonly_wal(original,altered),"changed field {field}");
        }
    }
    fn agent(id: &str, ctx: u32) -> Agent {
        Agent {
            id: id.into(),
            connection_id: "local-pc".into(),
            gpu: "GPU-123".into(),
            profile: "qwen".into(),
            context_tokens: ctx,
            role: worker(),
            temporary: false,
        }
    }
    fn cost() -> Cost {
        Cost {
            profile: "qwen".into(),
            weights_mib: 14000,
            fixed_mib: 500,
            kv_bytes_per_token: 20000,
            per_sequence_mib: 100,
            host_cache_mib: 2048,
            uniform_context: true,
            max_context: 131072,
            max_sequences: 8,
            identity: "measured-profile".into(),
            resident_mib: 0,
            reference_sequences: 0,
            token_capacity: 0,
        }
    }
    #[test]
    fn discovery_and_saving_never_enable_or_lease() {
        let t = tempfile::tempdir().unwrap();
        let mut db = open(&t.path().to_path_buf()).unwrap();
        run(
            &mut db,
            Request::Save {
                agent: agent("D1", 75776),
            },
        )
        .unwrap();
        let v = run(&mut db, Request::List).unwrap();
        assert_eq!(v["agents"][0]["enabled"], false);
        assert_eq!(v["agents"][0]["verified"], false);
        assert!(
            run(
                &mut db,
                Request::Enable {
                    id: "D1".into(),
                    enabled: true
                }
            )
            .is_ok()
        );
        let view=run(&mut db,Request::List).unwrap();
        assert_eq!(view["agents"][0]["enabled"],true);
        assert_eq!(view["agents"][0]["verified"],false);
    }
    #[test]
    fn aggregate_memory_and_uniform_max_are_accounted() {
        let agents = vec![agent("D1", 75776), agent("D2", 131072)];
        let d = Device {
            connection_id: "local-pc".into(),
            gpu: "GPU-123".into(),
            total_mib: 20480,
            available_mib: 20480,
            host_key: String::new(),
        };
        let p = plan(&agents, &[d], &[cost()], 10000, minimum()).unwrap();
        assert_eq!(p["groups"][0]["engine_kv_tokens"], 262144);
        assert_eq!(p["devices"][0]["fits"], false);
        assert_eq!(p["verified"], false);
    }
    #[test]
    fn advisory_draft_estimate_shares_weights_preserves_mixed_context_and_owner_reserve() {
        let mut c=cost();c.uniform_context=false;
        let agents=vec![agent("D1",75776),agent("D2",131072)];
        let d=Device{connection_id:"local-pc".into(),gpu:"GPU-123".into(),total_mib:22000,available_mib:22000,host_key:String::new()};
        let low=plan_shared_with_reserve(&agents,std::slice::from_ref(&d),std::slice::from_ref(&c),32000,minimum(),&BTreeMap::new(),1024).unwrap();
        let high=plan_shared_with_reserve(&agents,&[d],&[c],32000,minimum(),&BTreeMap::new(),8192).unwrap();
        assert_eq!(low["groups"].as_array().unwrap().len(),1);
        assert_eq!(low["groups"][0]["engine_kv_tokens"],206848);
        assert_eq!(low["devices"][0]["estimated_used_mib"],18646);
        assert_eq!(low["status"],"estimated_fit");
        assert_eq!(high["status"],"does_not_fit");
        assert_eq!(high["devices"][0]["reserve_mib"],8192);
        assert_eq!(high["inference_started"],false);
        assert!(plan_shared_with_reserve(&agents,&[],&[],32000,minimum(),&BTreeMap::new(),100).is_err());
    }
    #[test]
    fn different_models_add_weights_instead_of_sharing() {
        let mut other = agent("D2", 75776);
        other.profile = "daisy".into();
        let mut c = cost();
        c.profile = "daisy".into();
        let d = Device {
            connection_id: "local-pc".into(),
            gpu: "GPU-123".into(),
            total_mib: 20480,
            available_mib: 20480,
            host_key: String::new(),
        };
        let p = plan(
            &[agent("D1", 75776), other],
            &[d],
            &[cost(), c],
            32000,
            minimum(),
        )
        .unwrap();
        assert_eq!(p["groups"].as_array().unwrap().len(), 2);
        assert_eq!(p["status"], "does_not_fit");
    }
    #[test]
    fn ids_context_and_roles_are_bounded() {
        for id in ["D", "d1", "D123", "LONG-ID", "D-"] {
            assert!(agent(id, 75776).validate().is_err());
        }
        assert!(agent("D1", 74000).validate().is_err());
        assert!(agent("P12", 75776).validate().is_ok());
    }
    #[test]
    fn proof_requires_reserve_and_full_platform_turns() {
        let t = tempfile::tempdir().unwrap();
        let mut db = open(&t.path().to_path_buf()).unwrap();
        run(
            &mut db,
            Request::Save {
                agent: agent("D1", 75776),
            },
        )
        .unwrap();
        assert!(
            run(
                &mut db,
                Request::Verify {
                    ids: vec!["D1".into()],
                    evidence: std::env::temp_dir()
                        .join("native-proof")
                        .to_string_lossy()
                        .into_owned(),
                    min_free_mib: 1023,
                    successful_turns: 1,
                    source_commit: "a".repeat(40),
                    runtime_fingerprints: vec!["exact".into()]
                }
            )
            .is_err()
        );
    }
    #[test]
    fn modified_configuration_invalidates_old_proof() {
        let t = tempfile::tempdir().unwrap();
        let mut db = open(&t.path().to_path_buf()).unwrap();
        run(
            &mut db,
            Request::Save {
                agent: agent("D1", 75776),
            },
        )
        .unwrap();
        run(
            &mut db,
            Request::Verify {
                ids: vec!["D1".into()],
                evidence: std::env::temp_dir()
                    .join("native-proof")
                    .to_string_lossy()
                    .into_owned(),
                min_free_mib: 1200,
                successful_turns: 1,
                source_commit: "a".repeat(40),
                runtime_fingerprints: vec!["exact".into()],
            },
        )
        .unwrap();
        assert!(proof_for(&db, "D1").is_ok());
        run(
            &mut db,
            Request::Save {
                agent: agent("D1", 131072),
            },
        )
        .unwrap();
        assert!(proof_for(&db, "D1").is_err());
    }
    fn verify(db: &mut Connection, ids: Vec<String>) -> Value {
        run(
            db,
            Request::Verify {
                successful_turns: ids.len() as u32,
                ids,
                evidence: std::env::temp_dir()
                    .join("native-proof")
                    .to_string_lossy()
                    .into_owned(),
                min_free_mib: 1200,
                source_commit: "a".repeat(40),
                runtime_fingerprints: vec!["exact".into()],
            },
        )
        .unwrap()
    }
    #[test]
    fn owner_invalidation_never_falls_back_to_historical_proof_and_removed_ids_stay_reserved() {
        let t=tempfile::tempdir().unwrap();let path=t.path().canonicalize().unwrap();
        let mut db=open(&path).unwrap();run(&mut db,Request::Save{agent:agent("D1",75776)}).unwrap();
        verify(&mut db,vec!["D1".into()]);assert!(proof_for(&db,"D1").is_ok());
        let config:local_ai_core::Sha256Digest=agent("D1",75776).hash().parse().unwrap();drop(db);
        invalidate_configurations(&path,&[("D1".into(),config)],"topology changed").unwrap();
        let mut db=open(&path).unwrap();assert!(proof_for(&db,"D1").is_err());
        assert!(run(&mut db,Request::Enable{id:"D1".into(),enabled:true}).is_ok());
        verify(&mut db,vec!["D1".into()]);assert!(proof_for(&db,"D1").is_ok());
        assert!(run(&mut db,Request::Remove{id:"D1".into()}).unwrap_err().contains("Disable"));
        run(&mut db,Request::Enable{id:"D1".into(),enabled:false}).unwrap();
        run(&mut db,Request::Remove{id:"D1".into()}).unwrap();drop(db);
        let ids=reserved_short_ids_readonly(&path).unwrap();assert!(ids.contains("D1"));
        assert!(inspect_readonly(&path).unwrap().unwrap()["agents"].as_array().unwrap().is_empty());
    }
    #[test]
    fn explicit_owner_reserve_is_scoped_and_retained() {
        let t = tempfile::tempdir().unwrap();
        let mut db = open(&t.path().to_path_buf()).unwrap();
        run(
            &mut db,
            Request::Save {
                agent: agent("D1", 110592),
            },
        )
        .unwrap();
        std::fs::write(
            t.path().join("resource-budgets.json"),
            r#"{"local-pc":{"GPU-123":896}}"#,
        )
        .unwrap();
        let proof = run(
            &mut db,
            Request::Verify {
                ids: vec!["D1".into()],
                evidence: std::env::temp_dir()
                    .join("native-proof")
                    .to_string_lossy()
                    .into_owned(),
                min_free_mib: 940,
                successful_turns: 1,
                source_commit: "a".repeat(40),
                runtime_fingerprints: vec!["exact".into()],
            },
        )
        .unwrap();
        assert_eq!(proof["min_free_mib"], 940);
        assert_eq!(proof["reserve_mib"], 896);
        let mut other = agent("D2", 110592);
        other.gpu = "other".into();
        assert_eq!(owner_reserve(&db, &[other]).unwrap(), 1024);
    }
    #[test]
    fn editing_independent_gpu_preserves_shared_pod_validation() {
        let t = tempfile::tempdir().unwrap();
        let mut db = open(&t.path().to_path_buf()).unwrap();
        let mut p1 = agent("P1", 75776);
        p1.connection_id = "pod".into();
        let mut p2 = p1.clone();
        p2.id = "P2".into();
        for a in [agent("D1", 65536), p1.clone(), p2.clone()] {
            run(&mut db, Request::Save { agent: a }).unwrap();
        }
        verify(&mut db, vec!["D1".into(), "P1".into(), "P2".into()]);
        run(
            &mut db,
            Request::Save {
                agent: agent("D1", 112640),
            },
        )
        .unwrap();
        assert!(proof_for(&db, "D1").is_err());
        let proof = proof_for(&db, "P1").unwrap();
        assert_eq!(proof["agents"].as_object().unwrap().len(), 2);
        assert!(proof_for(&db, "P2").is_ok());
        p2.context_tokens = 131072;
        run(&mut db, Request::Save { agent: p2 }).unwrap();
        assert!(proof_for(&db, "P1").is_err());
        assert!(proof_for(&db, "P2").is_err());
    }
    #[test]
    fn different_profiles_on_same_gpu_remain_validation_coupled() {
        let t = tempfile::tempdir().unwrap();
        let mut db = open(&t.path().to_path_buf()).unwrap();
        let mut other = agent("D2", 75776);
        other.profile = "other-model".into();
        for a in [agent("D1", 65536), other.clone()] {
            run(&mut db, Request::Save { agent: a }).unwrap();
        }
        verify(&mut db, vec!["D1".into(), "D2".into()]);
        other.context_tokens = 131072;
        run(&mut db, Request::Save { agent: other }).unwrap();
        assert!(proof_for(&db, "D1").is_err());
    }
    #[test]
    fn owner_capacity_choice_and_one_chat_lease_are_retained() {
        let t = tempfile::tempdir().unwrap();
        let mut db = open(&t.path().to_path_buf()).unwrap();
        for id in ["D1", "D2"] {
            run(
                &mut db,
                Request::Save {
                    agent: agent(id, 75776),
                },
            )
            .unwrap();
        }
        let single = verify(&mut db, vec!["D1".into()]);
        verify(&mut db, vec!["D1".into(), "D2".into()]);
        run(
            &mut db,
            Request::Prefer {
                ids: vec!["D1".into()],
                proof_id: single["id"].as_str().unwrap().into(),
            },
        )
        .unwrap();
        assert_eq!(
            proof_for(&db, "D1").unwrap()["agents"]
                .as_object()
                .unwrap()
                .len(),
            1
        );
        run(
            &mut db,
            Request::Enable {
                id: "D1".into(),
                enabled: true,
            },
        )
        .unwrap();
        let first = "01234567-89ab-4def-8123-456789abcdef".to_string();
        let second = "12345678-9abc-4def-8123-456789abcdef".to_string();
        run(
            &mut db,
            Request::Lease {
                    expected_config_hash: None,
                id: "D1".into(),
                chat_id: first.clone(),
            },
        )
        .unwrap();
        assert!(
            run(
                &mut db,
                Request::Lease {
                    expected_config_hash: None,
                    id: "D1".into(),
                    chat_id: second.clone()
                }
            )
            .is_err()
        );
        run(
            &mut db,
            Request::Release {
                id: "D1".into(),
                chat_id: first,
            },
        )
        .unwrap();
        run(
            &mut db,
            Request::Lease {
                    expected_config_hash: None,
                id: "D1".into(),
                chat_id: second,
            },
        )
        .unwrap();
        run(
            &mut db,
            Request::Enable {
                id: "D1".into(),
                enabled: false,
            },
        )
        .unwrap();
        assert!(
            run(
                &mut db,
                Request::Lease {
                    expected_config_hash: None,
                    id: "D1".into(),
                    chat_id: "01234567-89ab-4def-8123-456789abcdef".into()
                }
            )
            .is_err()
        );
    }
    #[test]
    fn shared_ram_is_counted_per_physical_host_and_gpu_reserve_per_device() {
        let first = agent("D1", 75776);
        let mut second = agent("D2", 75776);
        second.gpu = "GPU-456".into();
        let devices = vec![
            Device {
                connection_id: "local-pc".into(),
                gpu: first.gpu.clone(),
                total_mib: 24576,
                available_mib: 24576,
                host_key: "pc".into(),
            },
            Device {
                connection_id: "local-pc".into(),
                gpu: second.gpu.clone(),
                total_mib: 24576,
                available_mib: 24576,
                host_key: "pc".into(),
            },
        ];
        let p = plan_shared(
            &[first, second],
            &devices,
            &[cost()],
            64000,
            minimum(),
            &BTreeMap::from([("pc".into(), 5000)]),
        )
        .unwrap();
        assert_eq!(p["devices"].as_array().unwrap().len(), 2);
        assert_eq!(p["host_cache_by_host"]["pc"], 4096);
        assert_eq!(p["ram_fits"], false);
    }
    #[test]
    fn pooled_kv_capacity_is_independent_of_already_resident_vram() {
        let mut c = cost();
        c.uniform_context = false;
        c.resident_mib = 22500;
        c.reference_sequences = 2;
        c.token_capacity = 160000;
        let d = Device {
            connection_id: "local-pc".into(),
            gpu: "GPU-123".into(),
            total_mib: 24576,
            available_mib: 24576,
            host_key: String::new(),
        };
        let p = plan(
            &[agent("P1", 75776), agent("P2", 75776)],
            std::slice::from_ref(&d),
            std::slice::from_ref(&c),
            16000,
            minimum(),
        )
        .unwrap();
        assert_eq!(p["status"], "estimated_fit");
        let p = plan(
            &[agent("P1", 131072), agent("P2", 75776)],
            &[d],
            &[c],
            16000,
            minimum(),
        )
        .unwrap();
        assert_eq!(p["status"], "does_not_fit");
    }
}
