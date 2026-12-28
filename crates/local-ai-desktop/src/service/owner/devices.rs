//! Owner-selected device pairing. Device credentials authorize scoped peer
//! routes only; they are never the native owner's master bearer credential.
use super::OwnerApi;
use local_ai_core::Sha256Digest;
use local_ai_host::private_fs;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{io, path::{Path, PathBuf}, time::Duration};
use subtle::ConstantTimeEq;

#[path = "devices/transport.rs"]
mod transport;
#[path = "devices/bundle.rs"]
pub(in crate::service) mod bundle;
#[path = "devices/listener.rs"]
pub(in crate::service) mod listener;
#[path = "devices/model_export.rs"]
pub(in crate::service) mod model_export;

#[path = "devices/connector_relay.rs"]
pub(in crate::service) mod connector_relay;
#[path = "devices/connection_setup.rs"]
mod connection_setup;
#[path = "devices/setup_jobs.rs"]
mod setup_jobs;
#[path = "devices/software.rs"]
mod software;

type Reply = (u16, Value);
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Copy, Default, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub(in crate::service) struct DevicePermissions {
    pub remote_inference: bool,
    pub execution_control: bool,
    pub owner_manage: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub software_updates: bool,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredPeer {
    id: String,
    host_id: String,
    name: String,
    endpoint: Option<String>,
    revision: u64,
    enabled: bool,
    granted: DevicePermissions,
    available: DevicePermissions,
    incoming_sha256: Option<Sha256Digest>,
    outgoing_credential: Option<String>,
}
impl StoredPeer {
    fn public(&self) -> Value {
        json!({"id":self.id,"host_id":self.host_id,"name":self.name,
            "endpoint":self.endpoint,"revision":self.revision,"enabled":self.enabled,
            "granted":self.granted,"available":self.available,
            "incoming_paired":self.incoming_sha256.is_some(),
            "outgoing_paired":self.outgoing_credential.is_some()})
    }
}

// This package is returned only by explicit owner pairing. It must not be
// placed in logs, snapshots or the model's prompt.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PairPackage {
    version: u16,
    host_id: String,
    name: String,
    endpoint: String,
    recipient_host_id: String,
    permissions: DevicePermissions,
    credential: String,
}

struct DeviceStore { db: Connection, root: PathBuf }
impl DeviceStore {
    fn open(control_root: &Path) -> Result<Self> {
        let root = control_root.join("device-sharing");
        if !root.exists() { private_fs::create_directory(&root)?; }
        let root = root.canonicalize()?;
        let path = root.join("devices.sqlite3");
        if !path.exists() { private_fs::create_file(&path, false)?.sync_all()?; }
        let db = Connection::open(path)?;
        db.busy_timeout(Duration::from_secs(3))?;
        db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS identity(key TEXT PRIMARY KEY,value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS peers(id TEXT PRIMARY KEY,host TEXT UNIQUE NOT NULL,record TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS software_progress(peer TEXT PRIMARY KEY,record TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS transfers(id TEXT PRIMARY KEY,record TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS fences(chat TEXT PRIMARY KEY,transfer_id TEXT NOT NULL);")?;
        Ok(Self { db, root })
    }
    fn identity(&self, host_id: &str) -> Result<Value> {
        let get = |key| self.db.query_row("SELECT value FROM identity WHERE key=?", [key], |r| r.get::<_,String>(0)).optional();
        Ok(json!({"host_id":host_id,"name":get("name")?.unwrap_or_else(||host_id.into()),
            "endpoint":get("endpoint")?,"listen":get("listen")?.and_then(|v|serde_json::from_str::<Value>(&v).ok()),"transport":"explicit_paired_devices",
            "automatic_sync":false,"independent_projects_chats_memory":true}))
    }
    fn peers(&self) -> Result<Vec<StoredPeer>> {
        let mut statement = self.db.prepare("SELECT record FROM peers ORDER BY host")?;
        statement.query_map([], |row| row.get::<_, String>(0))?
            .map(|row| Ok(serde_json::from_str(&row?)?)).collect()
    }
    fn peer(&self, id: &str) -> Result<StoredPeer> {
        let raw: String = self.db.query_row("SELECT record FROM peers WHERE id=?", [id], |row| row.get(0))?;
        Ok(serde_json::from_str(&raw)?)
    }
    fn save(&self, peer: &StoredPeer) -> Result<()> {
        self.db.execute("INSERT INTO peers VALUES(?1,?2,?3) ON CONFLICT(id) DO UPDATE SET host=excluded.host,record=excluded.record",
            params![peer.id, peer.host_id, serde_json::to_string(peer)?])?;
        Ok(())
    }
    fn snapshot(&self, host_id: &str) -> Result<Value> {
        Ok(json!({"identity":self.identity(host_id)?,"devices":self.peers()?.iter().map(StoredPeer::public).collect::<Vec<_>>(),
            "memory_sharing":"selected records only; existing memory sync remains available",
            "remote_starts_automatic":false}))
    }
}

#[derive(Deserialize)]
#[serde(tag="action",rename_all="snake_case",deny_unknown_fields)]
enum Request {
    Identity { name: String, endpoint: String },
    Invite { peer_host_id: String, peer_name: String, permissions: DevicePermissions },
    ImportPair { package: PairPackage },
    Update { id: String, name: Option<String>, permissions: Option<DevicePermissions>, enabled: Option<bool> },
    Remove { id: String },
    Probe { id: String },
    Send { id: String, route: String, request: Value },
    Listen { address: Option<std::net::SocketAddr> },
    ModelCatalog { peer_id: String },
    OpenPeer { id: String },
    StageSoftware { id: String },
}

pub(in crate::service) struct DeviceAuthorization {
    pub peer_id: String,
    pub peer_host_id: String,
    pub permissions: DevicePermissions,
}

impl OwnerApi {
    pub(in crate::service) fn devices_control(&self, method: &str, body: &[u8]) -> Reply {
        if let Some(reply) = self.device_bundle_control(method, body) { return reply; }
        let result = (|| -> Result<Value> {
            let store = DeviceStore::open(&self.control_root)?;
            if method == "GET" {
                let mut snapshot=store.snapshot(&self.host_id)?;
                snapshot["inference_claims"]=self.device_inference_claims_snapshot();
                snapshot["listener"]=self.device_listener.status();
                snapshot["software_updates"]=software::outgoing(&store)?;
                snapshot["incoming_software"]=json!(software::incoming(&store)?);
                return Ok(snapshot);
            }
            if method != "POST" { return Err("Use GET or POST for device controls".into()); }
            let request: Request = serde_json::from_slice(body)?;
            match request {
                Request::Identity { name, endpoint } => {
                    label(&name)?; let endpoint = endpoint_url(&endpoint)?;
                    store.db.execute("INSERT INTO identity VALUES('name',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[name])?;
                    store.db.execute("INSERT INTO identity VALUES('endpoint',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[endpoint])?;
                }
                Request::Invite { peer_host_id, peer_name, permissions } => {
                    label(&peer_host_id)?; label(&peer_name)?;
                    if peer_host_id == self.host_id { return Err("Choose another device, not this device".into()); }
                    let identity = store.identity(&self.host_id)?;
                    let endpoint = identity["endpoint"].as_str().ok_or("Set this device's reachable address before pairing")?.to_owned();
                    let mut peer = store.peers()?.into_iter().find(|p| p.host_id == peer_host_id).unwrap_or_else(||StoredPeer {
                        id:uuid::Uuid::now_v7().to_string(),host_id:peer_host_id.clone(),name:peer_name.clone(),endpoint:None,
                        revision:0,enabled:true,granted:Default::default(),available:Default::default(),incoming_sha256:None,outgoing_credential:None});
                    let mut random = [0_u8;32]; getrandom::fill(&mut random).map_err(io::Error::other)?;
                    let credential = Sha256Digest::from_bytes(random).to_string();
                    peer.incoming_sha256=Some(Sha256Digest::hash(credential.as_bytes()));
                    peer.granted=permissions; peer.name=peer_name; peer.enabled=true; peer.revision+=1;
                    store.save(&peer)?;
                    return Ok(json!({"snapshot":store.snapshot(&self.host_id)?,"pair_package":PairPackage {
                        version:1,host_id:self.host_id.clone(),name:identity["name"].as_str().unwrap_or(&self.host_id).into(),
                        endpoint,recipient_host_id:peer_host_id,permissions,credential},"delivery":"not_observed"}));
                }
                Request::ImportPair { package } => {
                    if package.version != 1 || package.recipient_host_id != self.host_id || package.host_id == self.host_id {
                        return Err("Pair package belongs to a different selected device".into());
                    }
                    label(&package.name)?; label(&package.host_id)?; credential(&package.credential)?;
                    let endpoint=endpoint_url(&package.endpoint)?;
                    let mut peer=store.peers()?.into_iter().find(|p|p.host_id==package.host_id).unwrap_or_else(||StoredPeer {
                        id:uuid::Uuid::now_v7().to_string(),host_id:package.host_id.clone(),name:package.name.clone(),endpoint:None,
                        revision:0,enabled:true,granted:Default::default(),available:Default::default(),incoming_sha256:None,outgoing_credential:None});
                    peer.endpoint=Some(endpoint);peer.outgoing_credential=Some(package.credential);peer.available=package.permissions;
                    peer.revision+=1;store.save(&peer)?;
                }
                Request::Update { id, name, permissions, enabled } => {
                    let mut peer=store.peer(&id)?;
                    if let Some(name)=name {label(&name)?;peer.name=name;}
                    if let Some(permissions)=permissions {peer.granted=permissions;}
                    if let Some(enabled)=enabled {peer.enabled=enabled;}
                    peer.revision+=1;store.save(&peer)?;
                    if !peer.enabled || !peer.granted.remote_inference {
                        let cleanup=self.device_inference_release_peer_claims(&peer.id)
                            .unwrap_or_else(|error|json!({"error":error.to_string()}));
                        return Ok(json!({"snapshot":store.snapshot(&self.host_id)?,"claim_cleanup":cleanup}));
                    }
                }
                Request::Remove { id } => {
                    // Removing a pairing never removes projects, chats or files.
                    store.db.execute("DELETE FROM peers WHERE id=?",[&id])?;
                    let cleanup=self.device_inference_release_peer_claims(&id)
                        .unwrap_or_else(|error|json!({"error":error.to_string()}));
                    return Ok(json!({"snapshot":store.snapshot(&self.host_id)?,"claim_cleanup":cleanup}));
                }
                Request::Probe { id } => {
                    let mut peer=store.peer(&id)?;
                    let remote=transport::call(&peer,"status",&json!({}))?;
                    if remote["host_id"]!=peer.host_id {return Err("The paired endpoint responded as a different device; no permission metadata was changed".into());}
                    peer.available=serde_json::from_value(remote["permissions"].clone())?;peer.revision+=1;store.save(&peer)?;
                    return Ok(json!({"device":peer.public(),"remote":remote}));
                }
                Request::ModelCatalog { peer_id } => {
                    return self.paired_device_models(&peer_id);
                }
                Request::StageSoftware { id } => return self.stage_peer_software(&store, &id),
                Request::OpenPeer { id } => {
                    let peer=store.peer(&id)?;
                    if !peer.enabled || (!peer.available.execution_control && !peer.available.owner_manage) {
                        return Err("This paired device has not granted workspace access".into());
                    }
                    let token=peer.outgoing_credential.as_deref().ok_or("Import this peer's invitation first")?;
                    let endpoint=endpoint_url(peer.endpoint.as_deref().ok_or("Paired device address is unavailable")?)?;
                    return Ok(json!({"url":format!("{endpoint}/#device_connect={token}"),"sensitive":true,"model_started":false}));
                }
                Request::Send { id, route, request } => {
                    let peer=store.peer(&id)?;
                    return transport::call(&peer,&route,&request);
                }
                Request::Listen { address } => {
                    self.device_listener.configure(address)?;
                    store.db.execute("INSERT INTO identity VALUES('listen',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        [serde_json::to_string(&address)?])?;
                }
            }
            store.snapshot(&self.host_id)
        })();
        response(result)
    }

    pub(in crate::service) fn device_peer_authorized(&self, token: &str) -> std::result::Result<DeviceAuthorization, Reply> {
        let lookup=(|| -> Result<DeviceAuthorization> {
            credential(token)?;
            let wanted=Sha256Digest::hash(token.as_bytes());
            let store=DeviceStore::open(&self.control_root)?;
            for peer in store.peers()? {
                if peer.enabled && peer.incoming_sha256.as_ref().is_some_and(|sha|bool::from(sha.as_bytes().ct_eq(wanted.as_bytes()))) {
                    return Ok(DeviceAuthorization{peer_id:peer.id,peer_host_id:peer.host_id,permissions:peer.granted});
                }
            }
            Err("Device credential is unavailable or revoked".into())
        })();
        lookup.map_err(|_|(401,json!({"error":"Device credential is unavailable or revoked"})))
    }

    pub(in crate::service) fn device_peer_control(&self, method: &str, route: &str, token: &str, body: &[u8]) -> Reply {
        let authorization=match self.device_peer_authorized(token) {Ok(value)=>value,Err(error)=>return error};
        let suffix=route.strip_prefix("/api/device-peer/").unwrap_or("");
        if method=="POST" && suffix=="status" {
            return (200,json!({"host_id":self.host_id,"permissions":authorization.permissions,
                "automatic_sync":false,"remote_starts_automatic":false}));
        }
        if method=="POST" && suffix=="software" {
            return self.receive_peer_software(&authorization, body);
        }
        if method=="POST" && suffix=="models" {
            return response(self.device_model_export(&authorization));
        }
        if let Some(reply)=self.device_bundle_peer(method,suffix,&authorization,body) {return reply;}
        // Explicit routing only. A peer with owner_manage still cannot create
        // pairings, change grants, or fall through to arbitrary owner APIs.
        if suffix=="control" && method=="POST" && authorization.permissions.execution_control {
            let request:Value=match serde_json::from_slice(body){Ok(value)=>value,Err(_)=>return(422,json!({"error":"Invalid device command"}))};
            let target=request["route"].as_str().unwrap_or("");
            if !matches!(target,"/api/messages"|"/api/prompt-queue"|"/api/pause"|"/api/resume"|"/api/stop") {
                return (403,json!({"error":"This peer command is not an execution control"}));
            }
            let encoded=match serde_json::to_vec(&request["request"]){Ok(value)=>value,Err(_)=>return(422,json!({"error":"Invalid device command"}))};
            return self.chat_control("POST",target,&encoded);
        }
        if suffix=="owner" && method=="POST" && authorization.permissions.owner_manage {
            let request:Value=match serde_json::from_slice(body){Ok(value)=>value,Err(_)=>return(422,json!({"error":"Invalid device owner command"}))};
            let target=request["route"].as_str().unwrap_or("");
            let method=request["method"].as_str().unwrap_or("POST");
            if !matches!(method,"GET"|"POST") {return(403,json!({"error":"Unsupported device owner method"}));}
            let encoded=serde_json::to_vec(&request["request"]).unwrap_or_default();
            return match target {
                "/api/native/owner"=>self.dispatch(method,&encoded),
                "/api/settings"=>self.model_settings_control(method,target,&encoded)
                    .unwrap_or((404,json!({"error":"Unknown model settings operation"}))),
                "/api/connections"|"/api/agents"=>self.connection_control(method,target,&encoded),
                "/api/library"|"/api/memory"=>self.library_control(method,target,&encoded),
                _=>(403,json!({"error":"This peer owner route is not granted; pairing and credentials stay local"})),
            };
        }
        (403,json!({"error":"This device has not granted the requested operation"}))
    }
}

fn label(value: &str) -> Result<()> {
    if value.trim().is_empty() || value.len()>192 || value.chars().any(char::is_control) {return Err("Use a short nonempty device label".into());}
    Ok(())
}
fn credential(value: &str) -> Result<()> {
    if value.len()!=64 || !value.bytes().all(|b|b.is_ascii_hexdigit()) {return Err("Invalid device credential".into());}
    Ok(())
}
fn endpoint_url(value: &str) -> Result<String> {
    let value=value.trim().trim_end_matches('/');
    let uri:ureq::http::Uri=value.parse()?;
    if !matches!(uri.scheme_str(),Some("http"|"https")) || uri.host().is_none()
        || uri.authority().is_some_and(|authority|authority.as_str().contains('@'))
        || uri.path_and_query().is_some_and(|path|!matches!(path.as_str(),""|"/")) {
        return Err("Use this device's HTTP(S) address and port without a path or embedded credentials".into());
    }
    Ok(value.into())
}
fn response(result: Result<Value>) -> Reply {
    match result {Ok(value)=>(200,value),Err(error)=>(422,json!({"error":error.to_string()}))}
}

#[cfg(test)]
#[path="devices/tests.rs"]
mod tests;
