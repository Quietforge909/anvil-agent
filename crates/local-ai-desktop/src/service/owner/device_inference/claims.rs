use super::*;
use crate::{
    native_launch_authority::NativeLaunchLease,
    owner_ui_registry::{ChatRecord, ChatTarget, RecordState},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::Write as _,
    path::PathBuf,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

pub(super) struct RemoteClaim {
    pub peer_id: String,
    pub peer_host_id: String,
    pub session_id: String,
    pub agent_id: String,
    pub closed: AtomicBool,
    pub chat: ChatRecord,
    pub lease: Mutex<Option<NativeLaunchLease>>,
    pub operation: Mutex<()>,
}
fn technical_chat_id(peer:&str,host:&str,session:&str)->String{
    let mut bytes=b"local-ai.remote-inference-session.v1\0".to_vec();
    for part in [peer,host,session]{bytes.extend_from_slice(&(part.len() as u64).to_be_bytes());bytes.extend_from_slice(part.as_bytes());}
    let hash=local_ai_core::Sha256Digest::hash(&bytes);let mut id=[0;16];id.copy_from_slice(&hash.as_bytes()[..16]);id[6]=(id[6]&15)|64;id[8]=(id[8]&63)|128;
    uuid::Uuid::from_bytes(id).to_string()
}
type Claims = BTreeMap<(PathBuf, String), Arc<RemoteClaim>>;
fn claim_creation() -> &'static Mutex<()> {
    static CREATE: Mutex<()> = Mutex::new(());
    &CREATE
}
fn claims() -> &'static Mutex<Claims> {
    static CLAIMS: OnceLock<Mutex<Claims>> = OnceLock::new();
    CLAIMS.get_or_init(|| Mutex::new(BTreeMap::new()))
}
fn lock<T>(value: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    value
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
impl RemoteClaim {
    pub fn recheck(&self) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::other("Remote inference claim is closing"));
        }
        lock(&self.lease)
            .as_ref()
            .ok_or_else(|| io::Error::other("Remote inference claim has been released"))?
            .recheck(&self.chat, false)
    }
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ClaimJournal {
    version: u16,
    id: String,
    peer_id: String,
    peer_host_id: String,
    session_id: String,
    agent_id: String,
    connection_id: String,
    chat: ChatRecord,
    selection: crate::native_launch_authority::NativeLaunchSelection,
}
impl OwnerApi {
    fn remote_inference_provider(&self,connection:&str)->Result<bool,Reply> {
        let(_,connectors)=self.native_control_roots()?;
        super::super::connections::remote_connection(&connectors,connection).map_err(|e|(503,json!({"error":e.to_string()})))
    }
    fn claim_directory(&self) -> PathBuf {
        self.control_root.join("device-inference-claims")
    }
    fn claim_records(&self) -> io::Result<Vec<ClaimJournal>> {
        let directory = self.claim_directory();
        if !directory.try_exists()? {
            return Ok(Vec::new());
        }
        if fs::symlink_metadata(&directory)?.file_type().is_symlink() {
            return Err(io::Error::other("Remote inference claim custody changed"));
        }
        let mut records = Vec::new();
        for item in fs::read_dir(directory)? {
            let item = item?;
            if item.path().extension().is_none_or(|e| e != "json") {
                continue;
            }
            let metadata = fs::symlink_metadata(item.path())?;
            if !metadata.is_file()
                || metadata.file_type().is_symlink()
                || metadata.len() > 1024 * 1024
                || !local_ai_host::private_fs::is_owner_private(&item.path())?
            {
                return Err(io::Error::other("Invalid remote inference claim record"));
            }
            let record: ClaimJournal = serde_json::from_slice(&fs::read(item.path())?)?;
            if record.version != 1
                || record.chat.id != technical_chat_id(&record.peer_id,&record.peer_host_id,&record.session_id)
                || record.chat.agent_id != record.agent_id
                || record.chat.host_id != self.host_id
                || item.file_name() != std::ffi::OsString::from(format!("{}.json", record.id))
                || !uuid::Uuid::parse_str(&record.id)
                    .is_ok_and(|v| v.get_version_num() == 4 && v.to_string() == record.id)
            {
                return Err(io::Error::other("Remote inference claim identity changed"));
            }
            records.push(record);
        }
        Ok(records)
    }
    fn save_claim_record(&self, record: &ClaimJournal) -> io::Result<()> {
        let directory = self.claim_directory();
        if !directory.try_exists()? {
            local_ai_host::private_fs::create_directory(&directory)?;
        }
        let mut file = local_ai_host::private_fs::create_file(
            &directory.join(format!("{}.json", record.id)),
            false,
        )?;
        file.write_all(&serde_json::to_vec(record)?)?;
        file.sync_all()
    }
    fn remove_claim_record(&self, id: &str) -> io::Result<()> {
        let path = self.claim_directory().join(format!("{id}.json"));
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
    fn recover_inference_claims(&self, peer_id: &str) -> io::Result<Vec<Value>> {
        let mut errors = Vec::new();
        for record in self
            .claim_records()?
            .into_iter()
            .filter(|r| r.peer_id == peer_id)
        {
            let key = (self.control_root.clone(), record.id.clone());
            let mut all = lock(claims());
            if all.contains_key(&key) {
                continue;
            }
            let restored = (|| -> io::Result<_> {
                let model = record
                    .chat
                    .model
                    .clone()
                    .ok_or_else(|| io::Error::other("Remote claim has no retained model"))?;
                let authority = NativeLaunchAuthority::select(
                    record.selection.clone(),
                    self.host_id.clone(),
                    record.agent_id.clone(),
                    record.connection_id.clone(),
                    model,
                )?;
                authority.acquire(&record.chat, false)
            })();
            match restored {
    Ok(lease)=>{all.insert(key,Arc::new(RemoteClaim{closed:AtomicBool::new(false),peer_id:record.peer_id,peer_host_id:record.peer_host_id,session_id:record.session_id,agent_id:record.agent_id,chat:record.chat,lease:Mutex::new(Some(lease)),operation:Mutex::new(())}));},
    Err(e)=>errors.push(json!({"claim_id":record.id,"peer_id":record.peer_id,"agent_id":record.agent_id,"recovery_error":e.to_string()})),
   }
        }
        Ok(errors)
    }
    fn release_retained_claim(&self, record: &ClaimJournal) -> Reply {
        // Canonical epoch release is scoped to the journal's exact technical session;
        // profile changes or a later owner assignment never cause another lease to
        // be released. No command or generation is started during cleanup.
        let result = (|| -> io::Result<()> {
            if let crate::native_launch_authority::NativeLaunchSelection::Registered {
                registry_root,
                agent_id,
                ..
            } = &record.selection
            {
                if let Some(snapshot) =
                    crate::agents::inspect_readonly(registry_root).map_err(io::Error::other)?
                {
                    if let Some(row) = snapshot["agents"].as_array().and_then(|rows| {
                        rows.iter()
                            .find(|r| r["id"] == *agent_id && r["chat_id"] == record.chat.id)
                    }) {
                        let epoch = row["lease_epoch"].as_u64().ok_or_else(|| {
                            io::Error::other("Retained remote epoch is unavailable")
                        })?;
                        crate::agents::release_native_lease(
                            registry_root,
                            agent_id,
                            &record.chat.id,
                            epoch,
                        )
                        .map_err(io::Error::other)?;
                    }
                }
            }
            self.remove_claim_record(&record.id)
        })();
        result.map_or_else(
            |e| (409, json!({"error":e.to_string(),"claim_id":record.id})),
            |_| {
                (
                    200,
                    json!({"released":true,"claim_id":record.id,"retained_cleanup":true}),
                )
            },
        )
    }
}
impl OwnerApi {
    pub(super) fn device_inference_session_control(
        &self,
        auth: &DeviceAuthorization,
        body: &[u8],
    ) -> Option<Reply> {
        let value: Value = serde_json::from_slice(body).ok()?;
        match value["action"].as_str()? {
            "prepare" => Some(self.prepare_remote_inference(auth, &value)),
            "claim" => Some(self.claim_remote_inference(auth, &value)),
            "release" => Some(self.release_remote_inference(auth, &value)),
            _ => None,
        }
    }
    fn prepare_remote_inference(&self, auth: &DeviceAuthorization, value: &Value) -> Reply {
        let result = (|| -> Result<Value, Reply> {
            if !auth.permissions.remote_inference {
                return Err((
                    403,
                    json!({"error":"Remote inference is not enabled for this device"}),
                ));
            }
            let id = value["agent_id"]
                .as_str()
                .ok_or((422, json!({"error":"Choose an inference agent"})))?;
            let ingress = self
                .chat_ingress()
                .ok_or((503, json!({"error":"No inference connector is attached"})))?;
            let agent = ingress
                .coordinator
                .logical_agents()
                .map_err(|e| (503, json!({"error":e.to_string()})))?
                .into_iter()
                .find(|a| a.agent_id == id)
                .ok_or((404, json!({"error":"Select a configured source agent"})))?;
            let selection = agent
                .launch_authority
                .clone()
                .ok_or((409, json!({"error":"Selected source agent is not enabled"})))?;
            let crate::native_launch_authority::NativeLaunchSelection::Registered {
                expected_config_hash,
                ..
            } = &selection
            else {
                return Err((
                    409,
                    json!({"error":"Choose a configured shared source slot"}),
                ));
            };
            let config = *expected_config_hash;
            let connection=agent.connection_id.clone().unwrap_or_else(||ingress.connection_id.clone());
            let authority = NativeLaunchAuthority::select(
                selection,
                self.host_id.clone(),
                agent.agent_id.clone(),
                agent
                    .connection_id
                    .clone()
                    .unwrap_or_else(|| ingress.connection_id.clone()),
                agent.model.clone(),
            )
            .map_err(|e| (409, json!({"error":e.to_string()})))?;
            if !authority
                .inspect()
                .map_err(|e| (409, json!({"error":e.to_string()})))?
                .enabled()
            {
                return Err((
                    409,
                    json!({"error":"Enable the selected source agent first"}),
                ));
            }
            if self.remote_inference_provider(&connection)? {
                // SSH/paired engines are owned by their existing connector
                // Setup, exactly as normal chat activation. Observe the same
                // authorized native health route; never create a local service.
                let probe=self.device_inference_prepare(auth,&serde_json::to_vec(&json!({"agent_id":id,"method":"GET","path":"/health","body":""})).map_err(|e|(503,json!({"error":e.to_string()})))?)?;
                let mut response=Vec::new();probe.forward(&mut response).map_err(|e|(503,json!({"error":format!("Source remote inference health is unavailable: {e}"),"request_forwarded":false})))?;
                let line=response.split(|byte|*byte==b'\n').next().unwrap_or_default();let line=std::str::from_utf8(line).unwrap_or("");let mut fields=line.split_whitespace();
                if !matches!(fields.next(),Some("HTTP/1.0"|"HTTP/1.1")) || fields.next()!=Some("200") {
                    return Err((503,json!({"error":"The existing remote inference connector is not ready","ready":false,"models_started":false})));
                }
                return Ok(json!({"ready":true,"agent_id":id,"source":"existing_remote_connector","models_started":false,"tools_worker_started":false,"goal_created":false}));
            }
            let service = self.agent_activation_service().ok_or((
                503,
                json!({"error":"Source managed model activation is unavailable"}),
            ))?;
            if let Some(job_id) = value["activation_job_id"].as_str() {
                let snapshot = service
                    .snapshot()
                    .map_err(|e| (503, json!({"error":e.to_string()})))?;
                let job=snapshot["jobs"].as_array().and_then(|jobs|jobs.iter().find(|job|job["id"]==job_id&&job["ids"].as_array().is_some_and(|ids|ids.iter().any(|agent|agent==id)))).ok_or((409,json!({"error":"The selected source activation observation is no longer available"})))?;
                if matches!(
                    job["status"].as_str(),
                    Some("failed" | "cancelled" | "needs_attention")
                ) {
                    return Err((
                        409,
                        json!({"error":"Source model activation stopped before readiness","activation":job,"activation_failed":true}),
                    ));
                }
            }
            let activation = service
                .ensure_activation(id, config)
                .map_err(|e| (409, json!({"error":e.to_string(),"activation_failed":true})))?;
            let response = json!({"ready":activation["ready"]==true,"activation":activation,"agent_id":id,"retry_after_ms":500,"startup_deadline_ms":null,"tools_worker_started":false,"goal_created":false});
            if response["ready"] != true {
                return Err((202, response));
            }
            Ok(response)
        })();
        result.map_or_else(|e| e, |value| (200, value))
    }
    fn claim_remote_inference(&self, auth: &DeviceAuthorization, value: &Value) -> Reply {
        let result = (|| -> Result<Value, Reply> {
            if !auth.permissions.remote_inference {
                return Err((
                    403,
                    json!({"error":"Remote inference is not enabled for this device"}),
                ));
            }
            self.recover_inference_claims(&auth.peer_id)
                .map_err(|e| (409, json!({"error":e.to_string()})))?;
            let _creation = lock(claim_creation());
            let session = value["session_id"]
                .as_str()
                .filter(|s| {
                    uuid::Uuid::parse_str(s)
                        .is_ok_and(|id| id.get_version_num() == 4 && id.to_string() == *s)
                })
                .ok_or((422, json!({"error":"Use a canonical remote session UUID"})))?;
            let agent_id = value["agent_id"]
                .as_str()
                .ok_or((422, json!({"error":"Choose an inference agent"})))?;
            let ingress = self
                .chat_ingress()
                .ok_or((503, json!({"error":"No inference connector is attached"})))?;
            let agent = ingress
                .coordinator
                .logical_agents()
                .map_err(|_| (503, json!({"error":"Inference agents are unavailable"})))?
                .into_iter()
                .find(|a| a.agent_id == agent_id)
                .ok_or((404, json!({"error":"Select a configured inference agent"})))?;
            let selection = agent.launch_authority.clone().ok_or((
                409,
                json!({"error":"Selected inference agent is not enabled"}),
            ))?;
            // Owner-default lacks the canonical registered-slot transaction. Register a
            // shared agent through existing settings rather than bypass its ownership.
            if !matches!(
                selection,
                crate::native_launch_authority::NativeLaunchSelection::Registered { .. }
            ) {
                return Err((
                    409,
                    json!({"error":"Choose a configured shared agent slot"}),
                ));
            }
            let connection_id = agent
                .connection_id
                .clone()
                .unwrap_or_else(|| ingress.connection_id.clone());
            let authority = NativeLaunchAuthority::select(
                selection.clone(),
                self.host_id.clone(),
                agent.agent_id.clone(),
                connection_id.clone(),
                agent.model.clone(),
            )
            .map_err(|e| (409, json!({"error":e.to_string()})))?;
            let all = lock(claims());
            let retained = all
                .iter()
                .find(|((root, _), held)| {
                    root == &self.control_root
                        && held.peer_id == auth.peer_id
                        && held.peer_host_id == auth.peer_host_id
                        && held.session_id == session
                        && held.agent_id == agent_id
                })
                .map(|((_, id), held)| (id.clone(), held.clone()));
            drop(all);
            if let Some((claim_id, held)) = retained {
                held.recheck()
                    .map_err(|e| (409, json!({"error":e.to_string()})))?;
                if self.agent_activation_service().is_some() || self.remote_inference_provider(&connection_id)? {
                    let (status, prepared) = self.prepare_remote_inference(auth, value);
                    if status != 200 {
                        return Err((status, prepared));
                    }
                }
                return Ok(
                    json!({"claim_id":claim_id,"agent_id":agent_id,"session_id":session,"claimed":true,"model_started":false}),
                );
            }
            if self
                .registry
                .lock()
                .map_err(|_| (503, json!({"error":"Owner metadata unavailable"})))?
                .chat(&technical_chat_id(&auth.peer_id,&auth.peer_host_id,session))
                .is_ok()
            {
                return Err((
                    409,
                    json!({"error":"Remote session identity collides with an owner chat"}),
                ));
            }
            let chat = ChatRecord {
                id: technical_chat_id(&auth.peer_id,&auth.peer_host_id,session),
                short_id: String::new(),
                name: "Paired device inference session".into(),
                host_id: self.host_id.clone(),
                agent_id: agent_id.into(),
                conversation_id: local_ai_core::ConversationId::new(),
                target: ChatTarget::General {
                    working_directory: ingress.general_working_directory.clone(),
                    index_id: local_ai_core::ProjectId::new(),
                },
                model: Some(agent.model),
                preferences: None,
                core_binding: None,
                created_ms: crate::native_activity::observed_now_ms(),
                last_user_send_ms: None,
                last_user_send_sequence: None,
                revision: 1,
                state: RecordState::Active,
            };
            authority.inspect_for_chat(&chat, false).map_err(|e| {
                (
                    409,
                    json!({"error":e.to_string(),"owner_switch_required":true}),
                )
            })?;
            if self.agent_activation_service().is_some() || self.remote_inference_provider(&connection_id)? {
                let (status, prepared) = self.prepare_remote_inference(auth, value);
                if status != 200 {
                    return Err((status, prepared));
                }
            }
            let claim_id = uuid::Uuid::new_v4().to_string();
            let journal = ClaimJournal {
                version: 1,
                id: claim_id.clone(),
                peer_id: auth.peer_id.clone(),
                peer_host_id: auth.peer_host_id.clone(),
                session_id: session.into(),
                agent_id: agent_id.into(),
                connection_id,
                chat: chat.clone(),
                selection,
            };
            self.save_claim_record(&journal)
                .map_err(|e| (503, json!({"error":e.to_string()})))?;
            let lease=authority.acquire(&chat,false).map_err(|e|{let _=self.remove_claim_record(&claim_id);(409,json!({"error":e.to_string(),"slot_owned_elsewhere":true,"owner_switch_required":true}))})?;
            lock(claims()).insert(
                (self.control_root.clone(), claim_id.clone()),
                Arc::new(RemoteClaim {
                    closed: AtomicBool::new(false),
                    peer_id: auth.peer_id.clone(),
                    peer_host_id: auth.peer_host_id.clone(),
                    session_id: session.into(),
                    agent_id: agent_id.into(),
                    chat,
                    lease: Mutex::new(Some(lease)),
                    operation: Mutex::new(()),
                }),
            );
            Ok(
                json!({"claim_id":claim_id,"agent_id":agent_id,"session_id":session,"claimed":true,"model_started":false}),
            )
        })();
        result.map_or_else(|e| e, |v| (200, v))
    }
    pub(super) fn inference_claim(
        &self,
        auth: &DeviceAuthorization,
        id: &str,
        agent: &str,
    ) -> Result<Arc<RemoteClaim>, Reply> {
        let claim = lock(claims())
            .get(&(self.control_root.clone(), id.into()))
            .cloned()
            .ok_or((
                409,
                json!({"error":"Reconnect this inference session before sending requests","code":"inference_claim_unavailable","request_forwarded":false}),
            ))?;
        if claim.peer_id != auth.peer_id
            || claim.peer_host_id != auth.peer_host_id
            || claim.agent_id != agent
        {
            return Err((
                403,
                json!({"error":"Inference claim belongs to another paired device or agent"}),
            ));
        }
        claim
            .recheck()
            .map_err(|e| (409, json!({"error":e.to_string()})))?;
        Ok(claim)
    }
    fn release_remote_inference(&self, auth: &DeviceAuthorization, value: &Value) -> Reply {
        let Some(id) = value["claim_id"].as_str() else {
            return (422, json!({"error":"Name the inference claim to release"}));
        };
        let claim = lock(claims())
            .get(&(self.control_root.clone(), id.into()))
            .cloned();
        let Some(claim) = claim else {
            return match self.claim_records() {
                Ok(records) => match records.into_iter().find(|r| r.id == id) {
                    Some(record)
                        if record.peer_id == auth.peer_id
                            && record.peer_host_id == auth.peer_host_id =>
                    {
                        self.release_retained_claim(&record)
                    }
                    Some(_) => (
                        403,
                        json!({"error":"Inference claim belongs to another paired device"}),
                    ),
                    None => (200, json!({"released":false,"already_absent":true})),
                },
                Err(e) => (409, json!({"error":e.to_string()})),
            };
        };
        if claim.peer_id != auth.peer_id || claim.peer_host_id != auth.peer_host_id {
            return (
                403,
                json!({"error":"Inference claim belongs to another paired device"}),
            );
        }
        self.release_inference_claim(id, &claim)
    }
    fn release_inference_claim(&self, id: &str, claim: &RemoteClaim) -> Reply {
        claim.closed.store(true, Ordering::Release);
        let Ok(_operation) = claim.operation.try_lock() else {
            return (
                409,
                json!({"error":"Inference request is still streaming; release after its terminal boundary","busy":true}),
            );
        };
        let mut lease = lock(&claim.lease);
        if let Some(held) = lease.take() {
            if let Err(e) = held.release_on_terminal() {
                return (409, json!({"error":e.to_string(),"release_uncertain":true}));
            }
        } else if let Ok(records) = self.claim_records() {
            if let Some(record) = records.into_iter().find(|r| r.id == id) {
                let reply = self.release_retained_claim(&record);
                if reply.0 >= 300 {
                    return reply;
                }
            }
        }
        drop(lease);
        lock(claims()).remove(&(self.control_root.clone(), id.into()));
        if let Err(e) = self.remove_claim_record(id) {
            return (409, json!({"error":e.to_string(),"lease_released":true}));
        }
        (200, json!({"claim_id":id,"released":true}))
    }
    pub(in crate::service) fn device_inference_claims_snapshot(&self) -> Value {
        // Observation never acquires a slot or revives a disabled/revoked peer.
        let records = self.claim_records();
        let all = lock(claims());
        let mut rows=all.iter().filter(|((root,_),_)|root==&self.control_root).map(|((_,id),c)|json!({"claim_id":id,"peer_id":c.peer_id,"peer_host_id":c.peer_host_id,"agent_id":c.agent_id,"session_id":c.session_id,"active_request":c.operation.try_lock().is_err(),"claimed":lock(&c.lease).is_some()})).collect::<Vec<_>>();
        let mut errors = Vec::new();
        match records {
            Ok(records) => {
                for record in records {
                    if !all.contains_key(&(self.control_root.clone(), record.id.clone())) {
                        rows.push(json!({"claim_id":record.id,"peer_id":record.peer_id,"peer_host_id":record.peer_host_id,"agent_id":record.agent_id,"session_id":record.session_id,"active_request":false,"retained_only":true,"needs_reconnect_or_owner_release":true}));
                    }
                }
            }
            Err(e) => errors.push(json!({"error":e.to_string()})),
        }
        json!({"recovery_errors":errors,"remote_inference_claims":rows})
    }
    pub(in crate::service) fn device_inference_release_peer_claims(
        &self,
        peer_id: &str,
    ) -> io::Result<Value> {
        let records = self.claim_records()?;
        let selected = lock(claims())
            .iter()
            .filter(|((root, _), c)| root == &self.control_root && c.peer_id == peer_id)
            .map(|((_, id), c)| (id.clone(), c.clone()))
            .collect::<Vec<_>>();
        let processed = selected
            .iter()
            .map(|(id, _)| id.clone())
            .collect::<std::collections::BTreeSet<_>>();
        let mut results = Vec::new();
        for (id, c) in selected {
            let (status, value) = self.release_inference_claim(&id, &c);
            results.push(json!({"status":status,"result":value}));
        }
        for record in records
            .into_iter()
            .filter(|r| r.peer_id == peer_id && !processed.contains(&r.id))
        {
            if lock(claims()).contains_key(&(self.control_root.clone(), record.id.clone())) {
                continue;
            }
            let (status, value) = self.release_retained_claim(&record);
            results.push(json!({"status":status,"result":value}));
        }
        Ok(json!({"claims":results}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        agents,
        owner_ui_registry::{ModelProfileReference, OwnerUiRegistry},
    };
    use local_ai_core::{ConversationId, ProjectId, Sha256Digest};
    #[test]
    fn persistent_remote_claim_uses_canonical_slot_and_does_not_release_busy_stream() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let control = root.join("control");
        let metadata = root.join("metadata");
        let platform = root.join("platform");
        let agents_root = root.join("agents");
        let project = root.join("project");
        for path in [&control, &metadata, &platform, &agents_root, &project] {
            local_ai_host::private_fs::create_directory(path).unwrap();
        }
        let owner = OwnerApi::new(
            OwnerUiRegistry::open(&metadata, &platform, "source-device").unwrap(),
            "source-device".into(),
            platform,
            control,
        );
        let save = json!({"action":"save","agent":{"id":"W1","connection_id":"connection","gpu":"GPU-fixture","profile":"fixture-model","context_tokens":65536,"role":"worker","temporary":false}});
        agents::execute(&agents_root, &serde_json::to_vec(&save).unwrap()).unwrap();
        let db = rusqlite::Connection::open(agents_root.join("agents.db")).unwrap();
        db.execute("UPDATE agents SET enabled=1 WHERE id='W1'", [])
            .unwrap();
        drop(db);
        let row = agents::inspect_readonly(&agents_root).unwrap().unwrap()["agents"][0].clone();
        let model = ModelProfileReference {
            profile_id: "fixture-model".into(),
            context_tokens: 65536,
            manifest_sha256: Some(Sha256Digest::hash(b"synthetic current profile")),
        };
        let selection = crate::native_launch_authority::NativeLaunchSelection::Registered {
            registry_root: agents_root,
            agent_id: "W1".into(),
            expected_config_hash: serde_json::from_value(row["config_hash"].clone()).unwrap(),
        };
        let authority = NativeLaunchAuthority::select(
            selection.clone(),
            "source-device".into(),
            "W1".into(),
            "connection".into(),
            model.clone(),
        )
        .unwrap();
        let session_id = uuid::Uuid::new_v4().to_string();
        let chat = ChatRecord {
            id: technical_chat_id("paired-laptop","laptop",&session_id),
            short_id: String::new(),
            name: "Technical remote inference".into(),
            host_id: "source-device".into(),
            agent_id: "W1".into(),
            conversation_id: ConversationId::new(),
            target: ChatTarget::General {
                working_directory: project,
                index_id: ProjectId::new(),
            },
            model: Some(model),
            preferences: None,
            core_binding: None,
            created_ms: 1,
            last_user_send_ms: None,
            last_user_send_sequence: None,
            revision: 1,
            state: RecordState::Active,
        };
        let lease = authority.acquire(&chat, false).unwrap();
        let claim_id = uuid::Uuid::new_v4().to_string();
        owner
            .save_claim_record(&ClaimJournal {
                version: 1,
                id: claim_id.clone(),
                peer_id: "paired-laptop".into(),
                peer_host_id: "laptop".into(),
                session_id: session_id.clone(),
                agent_id: "W1".into(),
                connection_id: "connection".into(),
                chat: chat.clone(),
                selection,
            })
            .unwrap();
        let held = Arc::new(RemoteClaim {
            closed: AtomicBool::new(false),
            peer_id: "paired-laptop".into(),
            peer_host_id: "laptop".into(),
            session_id,
            agent_id: "W1".into(),
            chat: chat.clone(),
            lease: Mutex::new(Some(lease)),
            operation: Mutex::new(()),
        });
        lock(claims()).insert((owner.control_root.clone(), claim_id.clone()), held.clone());
        let auth = DeviceAuthorization {
            peer_id: "paired-laptop".into(),
            peer_host_id: "laptop".into(),
            permissions: super::super::super::devices::DevicePermissions {
                remote_inference: true,
                ..Default::default()
            },
        };
        assert!(owner.inference_claim(&auth, &claim_id, "W1").is_ok());
        // Simulate losing only the service process/map: the canonical slot lease is
        // still in SQLite, and the private technical journal recovers it exactly.
        lock(claims()).remove(&(owner.control_root.clone(), claim_id.clone()));
        drop(held);
        assert!(
            owner
                .recover_inference_claims("paired-laptop")
                .unwrap()
                .is_empty()
        );
        let held = owner
            .inference_claim(&auth, &claim_id, "W1")
            .unwrap_or_else(|e| panic!("{e:?}"));
        let foreign = DeviceAuthorization {
            peer_id: "other".into(),
            peer_host_id: "other-host".into(),
            permissions: auth.permissions,
        };
        assert!(matches!(
            owner.inference_claim(&foreign, &claim_id, "W1"),
            Err((403, _))
        ));
        let mut competing = chat.clone();
        competing.id = uuid::Uuid::new_v4().to_string();
        assert!(authority.acquire(&competing, false).is_err());
        let streaming = held.operation.lock().unwrap();
        let result = owner
            .device_inference_release_peer_claims("paired-laptop")
            .unwrap();
        assert_eq!(result["claims"][0]["status"], 409);
        assert!(
            held.recheck().is_err(),
            "Closing peer must not start queued inference"
        );
        drop(streaming);
        assert_eq!(
            owner
                .release_remote_inference(&auth, &json!({"claim_id":claim_id}))
                .0,
            200
        );
        assert!(owner.inference_claim(&auth, &claim_id, "W1").is_err());
        authority
            .acquire(&competing, false)
            .unwrap()
            .release_on_terminal()
            .unwrap();
        assert!(
            owner
                .registry
                .lock()
                .unwrap()
                .chats(true)
                .unwrap()
                .is_empty(),
            "Technical inference session must not appear as an owner chat"
        );
    }
}

#[cfg(test)]
#[path="remote_provider_tests.rs"]
mod remote_provider_tests;
