//! Explicit, resumable device copies. Exported chats stay paused, immutable
//! evidence is included, and imports never start a model. This is not sync.
use super::*;
use crate::owner_ui_registry::{ChatRecord, ProjectRecord};
use base64::Engine;
use std::{
    collections::BTreeSet,
    fs,
    io::{Read, Seek, SeekFrom, Write},
    path::Component,
};

#[path = "bundle/provenance.rs"]
mod provenance;

const CHUNK_BYTES: usize = 384 * 1024;
const MAX_MANIFEST: u64 = 16 * 1024 * 1024;
const MAX_FILES: usize = 100_000;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(in crate::service) enum TransferMode {
    Copy,
    Handoff,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::service) struct MemorySelection {
    pub project: String,
    pub id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::service) struct TransferSelection {
    pub project_id: Option<String>,
    #[serde(default)]
    pub chat_ids: Vec<String>,
    #[serde(default)]
    pub goals: bool,
    #[serde(default)]
    pub attachments: bool,
    #[serde(default)]
    pub memory: Vec<MemorySelection>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::service) struct PortableChat {
    pub record: ChatRecord,
    pub projection: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::service) struct PortableFile {
    pub blob_id: String,
    /// project/<relative path> or chats/<selected chat ID>/<relative path>.
    pub path: String,
    pub bytes: u64,
    pub sha256: Sha256Digest,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::service) struct PortableBundleManifest {
    pub version: u16,
    pub id: String,
    pub source_host: String,
    pub source_state_root: PathBuf,
    pub mode: TransferMode,
    pub selection: TransferSelection,
    pub project: Option<ProjectRecord>,
    pub chats: Vec<PortableChat>,
    pub files: Vec<PortableFile>,
    pub memory: Vec<crate::persistent_memory::Entry>,
    pub excluded: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize)]
struct TransferRecord {
    id: String,
    direction: String,
    state: String,
    peer_id: Option<String>,
    manifest_bytes: u64,
    manifest_sha256: Sha256Digest,
    source_host: String,
    #[serde(default)]
    result: Option<Value>,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Transfers {},
    ExportBundle {
        id: String,
        mode: TransferMode,
        selection: TransferSelection,
    },
    SendBundle {
        id: String,
        peer_id: String,
    },
    ImportBundle {
        id: String,
        destination: PathBuf,
        #[serde(default)]
        unique_folder: bool,
        #[serde(default)]
        skip_conflicting_memory: bool,
    },
    CancelHandoff {
        id: String,
    },
}

pub(in crate::service) fn payload_path(stage: &Path, file: &PortableFile) -> PathBuf {
    stage.join("payload").join(&file.blob_id)
}
fn id(value: &str) -> Result<()> {
    if !uuid::Uuid::parse_str(value).is_ok_and(|v| v.to_string() == value) {
        return Err("Use a canonical transfer/file ID".into());
    }
    Ok(())
}
fn directory(path: &Path) -> Result<()> {
    if !path.exists() {
        private_fs::create_directory(path)?;
    }
    if fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err("Transfer directory cannot be a filesystem link".into());
    }
    Ok(())
}
fn validate_path(path: &str) -> Result<()> {
    if path.is_empty()
        || path.contains('\\')
        || path.contains(':')
        || path.contains('\0')
        || path.split('/').any(|part| matches!(part, "" | "." | ".."))
        || Path::new(path)
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err("Bundle file path is not a relative source path".into());
    }
    Ok(())
}
fn save_record(store: &DeviceStore, record: &TransferRecord) -> Result<()> {
    store.db.execute(
        "INSERT INTO transfers VALUES(?1,?2) ON CONFLICT(id) DO UPDATE SET record=excluded.record",
        params![record.id, serde_json::to_string(record)?],
    )?;
    Ok(())
}
fn record(store: &DeviceStore, key: &str) -> Result<TransferRecord> {
    id(key)?;
    let raw: String =
        store
            .db
            .query_row("SELECT record FROM transfers WHERE id=?", [key], |r| {
                r.get(0)
            })?;
    Ok(serde_json::from_str(&raw)?)
}
fn stage(store: &DeviceStore, direction: &str, key: &str) -> Result<PathBuf> {
    id(key)?;
    let base = store.root.join(if direction == "outgoing" {
        "exports"
    } else {
        "imports"
    });
    directory(&base)?;
    let path = base.join(key);
    directory(&path)?;
    directory(&path.join("payload"))?;
    Ok(path)
}
fn read_manifest(path: &Path) -> Result<PortableBundleManifest> {
    let bytes = fs::read(path.join("manifest.json"))?;
    if bytes.len() as u64 > MAX_MANIFEST {
        return Err("Transfer manifest exceeds its bound".into());
    }
    let manifest: PortableBundleManifest = serde_json::from_slice(&bytes)?;
    validate_manifest(&manifest)?;
    Ok(manifest)
}
fn validate_manifest(manifest: &PortableBundleManifest) -> Result<()> {
    id(&manifest.id)?;
    label(&manifest.source_host)?;
    if manifest.version != 1 || manifest.files.len() > MAX_FILES {
        return Err("Unsupported or oversized device bundle".into());
    }
    let selected: BTreeSet<_> = manifest
        .chats
        .iter()
        .map(|chat| chat.record.id.as_str())
        .collect();
    if selected.len() != manifest.chats.len()
        || selected
            != manifest
                .selection
                .chat_ids
                .iter()
                .map(String::as_str)
                .collect()
    {
        return Err("Bundle chats differ from the explicit selection".into());
    }
    if manifest.project.as_ref().map(|p| &p.id) != manifest.selection.project_id.as_ref() {
        return Err("Bundle project differs from selection".into());
    }
    let mut blobs = BTreeSet::new();
    let mut paths = BTreeSet::new();
    for file in &manifest.files {
        id(&file.blob_id)?;
        validate_path(&file.path)?;
        if !blobs.insert(&file.blob_id) || !paths.insert(&file.path) {
            return Err("Bundle has duplicate file identities".into());
        }
        if let Some(path) = file.path.strip_prefix("project/") {
            if manifest.project.is_none() {
                return Err("Bundle includes unselected project data".into());
            }
            validate_path(path)?;
        } else if let Some(path) = file.path.strip_prefix("chats/") {
            let (chat, path) = path
                .split_once('/')
                .ok_or("Bundle chat file lacks relative path")?;
            if !selected.contains(chat) {
                return Err("Bundle includes an unselected chat".into());
            }
            validate_path(path)?;
        } else {
            return Err("Bundle file is outside selected project/chats".into());
        }
    }
    if !manifest.selection.attachments
        && manifest
            .files
            .iter()
            .any(|f| f.path.split('/').any(|c| c == "attachment-uploads"))
    {
        return Err("Bundle includes unselected attachments".into());
    }
    let selected_memory: BTreeSet<_> = manifest
        .selection
        .memory
        .iter()
        .map(|m| m.id.as_str())
        .collect();
    if manifest
        .memory
        .iter()
        .any(|entry| !selected_memory.contains(entry.id.as_str()))
    {
        return Err("Bundle includes memory outside the explicit selected records".into());
    }
    Ok(())
}

impl OwnerApi {
    pub(in crate::service) fn device_chat_resume_allowed(&self, chat_id: &str) -> io::Result<()> {
        let path = self.control_root.join("device-sharing/devices.sqlite3");
        if !path.try_exists()? {
            return Ok(());
        }
        let db = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|error| {
            io::Error::other(format!(
                "Saved transfer state could not be opened for {chat_id}: {error}"
            ))
        })?;
        let transfer: Option<String> = db
            .query_row(
                "SELECT transfer_id FROM fences WHERE chat=?",
                [chat_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|error| {
                io::Error::other(format!(
                    "Saved transfer fence could not be read for {chat_id}: {error}"
                ))
            })?;
        if transfer.is_some() {
            return Err(io::Error::other(
                "This chat is paused for a selected device copy/handoff; finish or explicitly cancel that transfer before starting it here",
            ));
        }
        Ok(())
    }

    pub(super) fn device_bundle_control(&self, method: &str, body: &[u8]) -> Option<Reply> {
        if method != "POST" {
            return None;
        }
        let value: Value = serde_json::from_slice(body).ok()?;
        if !matches!(
            value["action"].as_str(),
            Some(
                "transfers" | "export_bundle" | "send_bundle" | "import_bundle" | "cancel_handoff"
            )
        ) {
            return None;
        }
        Some(response((|| -> Result<Value> {
            let request: Request = serde_json::from_value(value)?;
            let store = DeviceStore::open(&self.control_root)?;
            match request {
                Request::Transfers {} => transfer_snapshot(&store),
                Request::ExportBundle {
                    id: key,
                    mode,
                    selection,
                } => self.device_export(&store, &key, mode, selection),
                Request::SendBundle { id: key, peer_id } => {
                    let mut transfer = record(&store, &key)?;
                    if transfer.direction != "outgoing" || transfer.state == "cancelled" {
                        return Err("Choose an exported outgoing bundle".into());
                    }
                    if transfer.state == "sending" {
                        return Ok(json!({"transfer":transfer}));
                    }
                    store.peer(&peer_id)?;
                    transfer.state = "sending".into();
                    transfer.peer_id = Some(peer_id.clone());
                    save_record(&store, &transfer)?;
                    let control = self.control_root.clone();
                    let id = key.clone();
                    let started=std::thread::Builder::new().name("selected-device-copy".into()).spawn(move||{
                        let result=(|| -> Result<()> {let store=DeviceStore::open(&control)?;send_bundle(&store,&id,&peer_id)?;Ok(())})();
                        if let Err(error)=result && let Ok(store)=DeviceStore::open(&control) && let Ok(mut transfer)=record(&store,&id) {
                            transfer.state="interrupted".into();transfer.result=Some(json!({"error":error.to_string(),"retry":"Send the same bundle to resume retained bytes"}));let _=save_record(&store,&transfer);
                        }
                    });
                    if let Err(error) = started {
                        transfer.state = "interrupted".into();
                        transfer.result = Some(json!({"error":error.to_string()}));
                        save_record(&store, &transfer)?;
                        return Err(error.into());
                    }
                    Ok(json!({"transfer":transfer,"background":true}))
                }
                Request::ImportBundle {
                    id: key,
                    destination,
                    unique_folder,
                    skip_conflicting_memory,
                } => {
                    let mut transfer = record(&store, &key)?;
                    if transfer.direction != "incoming"
                        || !matches!(
                            transfer.state.as_str(),
                            "ready" | "imported_pending_memory" | "imported"
                        )
                    {
                        return Err("Wait for the complete selected bundle before importing".into());
                    }
                    let staging = stage(&store, "incoming", &key)?;
                    let manifest = read_manifest(&staging)?;
                    if !destination.is_absolute() {
                        return Err("Choose an absolute destination folder".into());
                    }
                    let destination = if unique_folder {
                        destination.join(format!(
                            "{}-{}",
                            manifest
                                .project
                                .as_ref()
                                .map_or("Imported", |p| p.name.as_str())
                                .chars()
                                .map(|c| if c.is_ascii_alphanumeric() || c == '-' {
                                    c
                                } else {
                                    '_'
                                })
                                .collect::<String>(),
                            &key[..8]
                        ))
                    } else {
                        destination
                    };
                    let result = if matches!(
                        transfer.state.as_str(),
                        "imported_pending_memory" | "imported"
                    ) {
                        let result = transfer
                            .result
                            .clone()
                            .ok_or("Imported destination receipt unavailable")?;
                        let saved = result["destination"]
                            .as_str()
                            .ok_or("Imported destination path unavailable")?;
                        if Path::new(saved).canonicalize()? != destination.canonicalize()? {
                            return Err("This transfer was already imported to another destination; its files were not replayed".into());
                        }
                        if transfer.state == "imported" {
                            return Ok(
                                json!({"transfer":transfer,"result":result,"model_started":false,"already_imported":true}),
                            );
                        }
                        result
                    } else {
                        let result =
                            self.device_import_relocation(&manifest, &staging, &destination)?;
                        transfer.state = "imported_pending_memory".into();
                        transfer.result = Some(result.clone());
                        save_record(&store, &transfer)?;
                        result
                    };
                    let memory_report = match import_memory(
                        self,
                        &manifest,
                        skip_conflicting_memory,
                    ) {
                        Ok(report) => report,
                        Err(error) => {
                            return Ok(
                                json!({"transfer":transfer,"result":result,"memory_error":error.to_string(),"retry":"Retry import with this same transfer ID; copied files will not be replayed","model_started":false}),
                            );
                        }
                    };
                    if memory_report["conflicts"]
                        .as_array()
                        .is_some_and(|rows| !rows.is_empty())
                    {
                        let mut pending = result.clone();
                        pending["memory_report"] = memory_report.clone();
                        transfer.result = Some(pending);
                        save_record(&store, &transfer)?;
                        return Ok(
                            json!({"transfer":transfer,"result":result,"memory_report":memory_report,"memory_pending":true,"message":"Files and chats are imported; selected memory conflicts remain staged. Review target records in Memory, or explicitly skip conflicts on retry. No target memory was replaced.","model_started":false}),
                        );
                    }
                    let mut result = result;
                    result["memory_report"] = memory_report;
                    transfer.state = "imported".into();
                    transfer.result = Some(result.clone());
                    save_record(&store, &transfer)?;
                    Ok(json!({"transfer":transfer,"result":result,"model_started":false}))
                }
                Request::CancelHandoff { id: key } => {
                    let mut transfer = record(&store, &key)?;
                    if transfer.direction != "outgoing" {
                        return Err("Only the source desktop can cancel a handoff".into());
                    }
                    if transfer.state == "sending" {
                        return Err(
                            "Let the in-progress copy settle before cancelling its source handoff"
                                .into(),
                        );
                    }
                    if let Some(peer_id) = &transfer.peer_id {
                        let peer = store.peer(peer_id)?;
                        let receipt = transport::call(&peer, "bundle/receipt", &json!({"id":key}))?;
                        if receipt["state"] == "imported" {
                            return Err("Destination already imported this handoff; pause it there before moving work back".into());
                        }
                    }
                    transfer.state = "cancelled".into();
                    save_record(&store, &transfer)?;
                    store
                        .db
                        .execute("DELETE FROM fences WHERE transfer_id=?", [&key])?;
                    Ok(json!({"transfer":transfer,"source_chats_remain_paused":true}))
                }
            }
        })()))
    }

    fn device_export(
        &self,
        store: &DeviceStore,
        key: &str,
        mode: TransferMode,
        selection: TransferSelection,
    ) -> Result<Value> {
        id(key)?;
        if let Ok(existing) = record(store, key) {
            return Ok(json!({"transfer":existing}));
        }
        if selection.project_id.is_none()
            && selection.chat_ids.is_empty()
            && selection.memory.is_empty()
        {
            return Err("Select project, chats or memories to copy".into());
        }
        let mut chats = Vec::new();
        let mut pause_requested = Vec::new();
        for chat_id in &selection.chat_ids {
            let (status, projection) = self.chat_read("GET", &format!("/api/chat/{chat_id}"));
            if status != 200 {
                return Err(format!("Selected chat {chat_id} is unavailable").into());
            }
            if projection["active"] == true {
                let (status, result) = self.chat_control(
                    "POST",
                    "/api/pause",
                    &serde_json::to_vec(&json!({"chat_id":chat_id}))?,
                );
                if status >= 300 {
                    return Err(format!("Could not pause selected chat: {result}").into());
                }
                pause_requested.push(chat_id.clone());
                continue;
            }
            if projection["error"].is_string()
                || projection["activity"].as_array().is_some_and(|rows| {
                    rows.iter().any(|r| {
                        matches!(
                            r["status"].as_str(),
                            Some("prepared" | "running" | "started")
                        )
                    })
                })
            {
                return Err(format!(
                    "Reconcile pending work in {chat_id} before handoff; no effect was replayed"
                )
                .into());
            }
            if !selection.goals && !projection["durable_goal"].is_null() {
                return Err("Selected chat has a durable goal; include durable work and recovery evidence when exporting it".into());
            }
            let record = self
                .registry
                .lock()
                .map_err(|_| "Chat metadata unavailable")?
                .chat(chat_id)?;
            chats.push(PortableChat { record, projection });
        }
        if !pause_requested.is_empty() {
            return Ok(
                json!({"id":key,"state":"pausing","chat_ids":pause_requested,"retry_same_selection_after_settled":true,"copied":false}),
            );
        }
        let _gate = self
            .ingress_gate
            .lock()
            .map_err(|_| "Owner lifecycle unavailable")?;
        let project = selection
            .project_id
            .as_ref()
            .map(|id| -> Result<ProjectRecord> {
                Ok(self
                    .registry
                    .lock()
                    .map_err(|_| "Project metadata unavailable")?
                    .project(id)?)
            })
            .transpose()?;
        if let Some(project) = &project {
            if chats.iter().any(|chat|!matches!(&chat.record.target,crate::owner_ui_registry::ChatTarget::Project{project_id,..} if project_id==&project.id)) {return Err("Selected chats must belong to the selected project".into());}
        }
        let staging = stage(store, "outgoing", key)?;
        let mut manifest = PortableBundleManifest {
            version: 1,
            id: key.into(),
            source_host: self.host_id.clone(),
            source_state_root: self.platform_root.clone(),
            mode,
            selection,
            project,
            chats,
            files: Vec::new(),
            memory: Vec::new(),
            excluded: Vec::new(),
        };
        let preparing = TransferRecord {
            id: key.into(),
            direction: "outgoing".into(),
            state: "preparing".into(),
            peer_id: None,
            manifest_bytes: 0,
            manifest_sha256: Sha256Digest::hash(b"preparing"),
            source_host: self.host_id.clone(),
            result: None,
        };
        save_record(store, &preparing)?;
        for chat in &manifest.chats {
            self.device_chat_resume_allowed(&chat.record.id)?;
            store.db.execute(
                "INSERT INTO fences(chat,transfer_id) VALUES(?1,?2)",
                params![chat.record.id, key],
            )?;
        }
        // A selected parent folder must not accidentally package native
        // control credentials, pair tokens or configured vault master keys.
        // Ordinary owner project files (including its own named config files)
        // remain selected; these are exact retained runtime paths only.
        let mut private_paths = vec![self.control_root.canonicalize()?];
        if let Some(roster) = self.runtime_roster() {
            for agent in roster.agents.values() {
                if let crate::native_worker_vault::NativeVaultSelection::OwnerPrivateFile {
                    path,
                    ..
                } = &agent.vault
                {
                    if path.try_exists()? {
                        private_paths.push(path.canonicalize()?);
                    }
                }
            }
        }
        if let Some(project) = &manifest.project {
            snapshot_tree(
                &project.root.clone(),
                &project.root.clone(),
                "project",
                &staging,
                &mut manifest.files,
                &mut manifest.excluded,
                true,
                true,
                &private_paths,
            )?;
        }
        for chat in &manifest.chats {
            let root = self
                .registry
                .lock()
                .map_err(|_| "Chat metadata unavailable")?
                .chat_resource_root(&chat.record.id)?;
            if root.exists() {
                snapshot_tree(
                    &root,
                    &root,
                    &format!("chats/{}", chat.record.id),
                    &staging,
                    &mut manifest.files,
                    &mut manifest.excluded,
                    false,
                    manifest.selection.attachments,
                    &private_paths,
                )?;
            }
            provenance::snapshot(&self.platform_root, &chat.record, &staging, &mut manifest.files)?;
        }
        if !manifest.selection.memory.is_empty() {
            let binding = self.selected_library()?;
            let library = crate::persistent_memory::Store::open_with_short_references(
                &binding.root,
                binding.short_references,
            )?;
            for selected in &mut manifest.selection.memory {
                let canonical = library.canonical_id(&selected.id)?;
                let entry = library
                    .list(&selected.project, None, false)?
                    .into_iter()
                    .find(|entry| entry.id == canonical)
                    .ok_or("Selected memory record is unavailable in its scope")?;
                selected.id = canonical;
                if !manifest.memory.iter().any(|prior| prior.id == entry.id) {
                    manifest.memory.push(entry);
                }
            }
        }
        validate_manifest(&manifest)?;
        let bytes = serde_json::to_vec(&manifest)?;
        if bytes.len() as u64 > MAX_MANIFEST {
            return Err(
                "Selected manifest exceeds 16 MiB; split this copy into explicit batches".into(),
            );
        }
        write_new(&staging.join("manifest.json"), &bytes)?;
        let transfer = TransferRecord {
            id: key.into(),
            direction: "outgoing".into(),
            state: "exported".into(),
            peer_id: None,
            manifest_bytes: bytes.len() as u64,
            manifest_sha256: Sha256Digest::hash(&bytes),
            source_host: self.host_id.clone(),
            result: None,
        };
        save_record(store, &transfer)?;
        if mode == TransferMode::Copy {
            store
                .db
                .execute("DELETE FROM fences WHERE transfer_id=?", [key])?;
        }
        Ok(
            json!({"transfer":transfer,"files":manifest.files.len(),"bytes":manifest.files.iter().map(|f|f.bytes).sum::<u64>(),"excluded":manifest.excluded,"chats_paused":true,"model_started":false}),
        )
    }

    pub(super) fn device_bundle_peer(
        &self,
        method: &str,
        suffix: &str,
        authorization: &DeviceAuthorization,
        body: &[u8],
    ) -> Option<Reply> {
        if !suffix.starts_with("bundle/") {
            return None;
        }
        if method != "POST" || !authorization.permissions.owner_manage {
            return Some((
                403,
                json!({"error":"This device has not granted selected data transfer management"}),
            ));
        }
        Some(response((|| -> Result<Value> {
            let value: Value = serde_json::from_slice(body)?;
            let key = value["id"].as_str().ok_or("Missing transfer ID")?;
            id(key)?;
            let store = DeviceStore::open(&self.control_root)?;
            if suffix == "bundle/begin" {
                if let Ok(existing) = record(&store, key) {
                    if existing.peer_id.as_deref() != Some(&authorization.peer_id) {
                        return Err("Transfer belongs to another paired device".into());
                    }
                    return receipt(&store, &existing);
                }
                let bytes = value["manifest_bytes"]
                    .as_u64()
                    .ok_or("Missing manifest byte count")?;
                if bytes == 0 || bytes > MAX_MANIFEST {
                    return Err("Invalid manifest byte count".into());
                }
                let sha = value["manifest_sha256"]
                    .as_str()
                    .ok_or("Missing manifest identity")?
                    .parse()?;
                let transfer = TransferRecord {
                    id: key.into(),
                    direction: "incoming".into(),
                    state: "receiving".into(),
                    peer_id: Some(authorization.peer_id.clone()),
                    manifest_bytes: bytes,
                    manifest_sha256: sha,
                    source_host: authorization.peer_host_id.clone(),
                    result: None,
                };
                stage(&store, "incoming", key)?;
                save_record(&store, &transfer)?;
                return receipt(&store, &transfer);
            }
            let mut transfer = record(&store, key)?;
            if transfer.direction != "incoming"
                || transfer.peer_id.as_deref() != Some(&authorization.peer_id)
            {
                return Err("Transfer belongs to another paired device".into());
            }
            let staging = stage(&store, "incoming", key)?;
            match suffix {
                "bundle/chunk" => {
                    if transfer.state != "receiving" {
                        return Err("This transfer no longer accepts bytes".into());
                    }
                    let blob = value["blob_id"].as_str().ok_or("Missing blob ID")?;
                    let bytes = base64::engine::general_purpose::STANDARD
                        .decode(value["bytes"].as_str().ok_or("Missing chunk bytes")?)?;
                    if bytes.is_empty() || bytes.len() > CHUNK_BYTES {
                        return Err("Invalid transfer chunk length".into());
                    }
                    let offset = value["offset"].as_u64().ok_or("Missing chunk offset")?;
                    let (path, maximum) = if blob == "manifest" {
                        (staging.join("manifest.part"), transfer.manifest_bytes)
                    } else {
                        let manifest = read_manifest(&staging)?;
                        let file = manifest
                            .files
                            .iter()
                            .find(|f| f.blob_id == blob)
                            .ok_or("Blob was not selected in this transfer")?;
                        (payload_path(&staging, file), file.bytes)
                    };
                    receive_chunk(&path, offset, &bytes, maximum)?;
                    Ok(json!({"id":key,"blob_id":blob,"received":fs::metadata(path)?.len()}))
                }
                "bundle/manifest" => {
                    let bytes = fs::read(staging.join("manifest.part"))?;
                    if bytes.len() as u64 != transfer.manifest_bytes
                        || Sha256Digest::hash(&bytes) != transfer.manifest_sha256
                    {
                        return Err("Manifest transfer is incomplete or changed".into());
                    }
                    let manifest: PortableBundleManifest = serde_json::from_slice(&bytes)?;
                    validate_manifest(&manifest)?;
                    if manifest.id != key || manifest.source_host != authorization.peer_host_id {
                        return Err("Manifest does not belong to this paired source device".into());
                    }
                    if !staging.join("manifest.json").exists() {
                        write_new(&staging.join("manifest.json"), &bytes)?;
                    }
                    receipt(&store, &transfer)
                }
                "bundle/finish" => {
                    let manifest = read_manifest(&staging)?;
                    for file in &manifest.files {
                        let path = payload_path(&staging, file);
                        if !path.exists() && file.bytes == 0 {
                            write_new(&path, b"")?;
                        }
                        if fs::metadata(&path)?.len() != file.bytes
                            || digest_file(&path)? != file.sha256
                        {
                            return Err(
                                format!("Transfer file is incomplete: {}", file.path).into()
                            );
                        }
                    }
                    transfer.state = "ready".into();
                    save_record(&store, &transfer)?;
                    receipt(&store, &transfer)
                }
                "bundle/receipt" => receipt(&store, &transfer),
                _ => Err("Unknown device bundle route".into()),
            }
        })()))
    }
}

fn transfer_snapshot(store: &DeviceStore) -> Result<Value> {
    let mut q = store
        .db
        .prepare("SELECT record FROM transfers ORDER BY id DESC")?;
    let records = q
        .query_map([], |r| r.get::<_, String>(0))?
        .map(|row| Ok(serde_json::from_str::<TransferRecord>(&row?)?))
        .collect::<Result<Vec<_>>>()?;
    Ok(json!({"transfers":records,"automatic_sync":false}))
}
pub(super) fn recover_device_transfers(store: &DeviceStore) -> Result<()> {
    let mut q = store.db.prepare("SELECT record FROM transfers")?;
    let records = q
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    drop(q);
    for raw in records {
        let mut transfer: TransferRecord = serde_json::from_str(&raw)?;
        if transfer.state == "sending" {
            transfer.state = "interrupted".into();
            transfer.result = Some(
                json!({"error":"The source service restarted during transfer","retry":"Send this same bundle to resume its retained bytes"}),
            );
            save_record(store, &transfer)?;
        }
    }
    Ok(())
}
fn receipt(store: &DeviceStore, transfer: &TransferRecord) -> Result<Value> {
    let staging = stage(store, &transfer.direction, &transfer.id)?;
    let mut blobs = serde_json::Map::new();
    if let Ok(manifest) = read_manifest(&staging) {
        for file in manifest.files {
            blobs.insert(
                file.blob_id.clone(),
                json!(
                    fs::metadata(payload_path(&staging, &file))
                        .map(|m| m.len())
                        .unwrap_or(0)
                ),
            );
        }
    }
    Ok(
        json!({"id":transfer.id,"state":transfer.state,"manifest_received":fs::metadata(staging.join("manifest.part")).map(|m|m.len()).unwrap_or(0),"manifest_ready":staging.join("manifest.json").is_file(),"received":blobs,"result":transfer.result}),
    )
}
fn send_bundle(store: &DeviceStore, key: &str, peer_id: &str) -> Result<Value> {
    let mut transfer = record(store, key)?;
    if transfer.direction != "outgoing" || transfer.state == "cancelled" {
        return Err("Choose an exported bundle".into());
    }
    let peer = store.peer(peer_id)?;
    let staging = stage(store, "outgoing", key)?;
    transfer.peer_id = Some(peer_id.into());
    save_record(store, &transfer)?;
    let mut remote = transport::call(
        &peer,
        "bundle/begin",
        &json!({"id":key,"manifest_bytes":transfer.manifest_bytes,"manifest_sha256":transfer.manifest_sha256}),
    )?;
    if remote["state"] == "imported" || remote["state"] == "ready" {
        transfer.state = if remote["state"] == "imported" {
            "imported"
        } else {
            "sent"
        }
        .into();
        transfer.result = Some(remote.clone());
        save_record(store, &transfer)?;
        return Ok(remote);
    }
    if remote["manifest_ready"] != true {
        send_file(
            &peer,
            key,
            "manifest",
            &staging.join("manifest.json"),
            remote["manifest_received"].as_u64().unwrap_or(0),
        )?;
        remote = transport::call(&peer, "bundle/manifest", &json!({"id":key}))?;
    }
    let manifest = read_manifest(&staging)?;
    for file in &manifest.files {
        send_file(
            &peer,
            key,
            &file.blob_id,
            &payload_path(&staging, file),
            remote["received"][&file.blob_id].as_u64().unwrap_or(0),
        )?;
    }
    let completed = transport::call(&peer, "bundle/finish", &json!({"id":key}))?;
    transfer.state = "sent".into();
    save_record(store, &transfer)?;
    Ok(completed)
}
fn send_file(peer: &StoredPeer, key: &str, blob: &str, path: &Path, mut offset: u64) -> Result<()> {
    let mut file = fs::File::open(path)?;
    if offset > file.metadata()?.len() {
        return Err("Peer reported an invalid transfer offset".into());
    }
    file.seek(SeekFrom::Start(offset))?;
    let mut chunk = vec![0; CHUNK_BYTES];
    loop {
        let count = file.read(&mut chunk)?;
        if count == 0 {
            break;
        }
        let result = transport::call(
            peer,
            "bundle/chunk",
            &json!({"id":key,"blob_id":blob,"offset":offset,"bytes":base64::engine::general_purpose::STANDARD.encode(&chunk[..count])}),
        )?;
        offset += count as u64;
        if result["received"].as_u64() != Some(offset) {
            return Err("Peer did not retain the exact selected chunk".into());
        }
    }
    Ok(())
}
pub(super) fn receive_chunk(path: &Path, offset: u64, bytes: &[u8], maximum: u64) -> Result<()> {
    if offset.saturating_add(bytes.len() as u64) > maximum {
        return Err("Transfer chunk exceeds declared file length".into());
    }
    if !path.exists() {
        write_new(path, b"")?;
    }
    if fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err("Transfer file cannot be a filesystem link".into());
    }
    let mut file = fs::OpenOptions::new().read(true).write(true).open(path)?;
    let length = file.metadata()?.len();
    if offset < length {
        if offset + bytes.len() as u64 > length {
            return Err("Overlapping transfer chunk is incomplete".into());
        }
        file.seek(SeekFrom::Start(offset))?;
        let mut previous = vec![0; bytes.len()];
        file.read_exact(&mut previous)?;
        if previous != bytes {
            return Err("A repeated transfer chunk changed".into());
        }
        return Ok(());
    }
    if offset != length {
        return Err("Resume transfer at the last retained byte".into());
    }
    file.seek(SeekFrom::End(0))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = private_fs::create_file(path, false)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
fn digest_file(path: &Path) -> Result<Sha256Digest> {
    use sha2::Digest;
    let mut hash = sha2::Sha256::new();
    let mut file = fs::File::open(path)?;
    let mut bytes = vec![0; 256 * 1024];
    loop {
        let n = file.read(&mut bytes)?;
        if n == 0 {
            break;
        }
        hash.update(&bytes[..n]);
    }
    Ok(Sha256Digest::from_bytes(hash.finalize().into()))
}
fn snapshot_tree(
    root: &Path,
    current: &Path,
    prefix: &str,
    staging: &Path,
    files: &mut Vec<PortableFile>,
    excluded: &mut Vec<String>,
    project: bool,
    attachments: bool,
    private_paths: &[PathBuf],
) -> Result<()> {
    let unity = current.join("Assets").is_dir()
        && current.join("ProjectSettings/ProjectVersion.txt").is_file();
    let mut entries = fs::read_dir(current)?.collect::<std::result::Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let source = entry.path();
        let metadata = fs::symlink_metadata(&source)?;
        let relative = source
            .strip_prefix(root)?
            .components()
            .map(|c| c.as_os_str().to_str().ok_or("Non-Unicode transfer path"))
            .collect::<std::result::Result<Vec<_>, _>>()?
            .join("/");
        let name = entry.file_name().to_string_lossy().to_string();
        if private_paths.iter().any(|path| source.starts_with(path)) {
            excluded.push(format!(
                "{prefix}/{relative} (native runtime credentials/control)"
            ));
            continue;
        }
        if metadata.file_type().is_symlink() {
            excluded.push(format!("{prefix}/{relative} (link)"));
            continue;
        }
        let generated = metadata.is_dir()
            && project
            && ([".git", "node_modules", ".venv", "__pycache__", "target"]
                .contains(&name.as_str())
                || (unity
                    && ["Library", "Temp", "Logs"]
                        .iter()
                        .any(|v| name.eq_ignore_ascii_case(v))));
        if generated
            || (!project && device_runtime_vault_file(&relative))
            || (!project && current == root && name == "device-selection-provenance")
            || (!attachments && name == "attachment-uploads")
            || (!project && (name.ends_with(".lock") || name.ends_with(".pending")))
        {
            excluded.push(format!("{prefix}/{relative}"));
            continue;
        }
        if metadata.is_dir() {
            snapshot_tree(
                root,
                &source,
                prefix,
                staging,
                files,
                excluded,
                project,
                attachments,
                private_paths,
            )?;
            continue;
        }
        if !metadata.is_file() {
            return Err("Transfer source is not a regular file".into());
        }
        if files.len() >= MAX_FILES {
            return Err(
                "Selected bundle exceeds the file bound; split the explicit selection".into(),
            );
        }
        let is_sidecar = ["-wal", "-shm", "-journal"].iter().any(|suffix| {
            name.strip_suffix(suffix)
                .is_some_and(|base| sqlite_file(&current.join(base)))
        });
        if is_sidecar {
            excluded.push(format!(
                "{prefix}/{relative} (SQLite backup includes committed data)"
            ));
            continue;
        }
        let blob_id = uuid::Uuid::now_v7().to_string();
        let dest = staging.join("payload").join(&blob_id);
        let mut input = fs::File::open(&source)?;
        let mut header = [0; 16];
        let n = input.read(&mut header)?;
        if n == 16 && &header == b"SQLite format 3\0" {
            private_fs::create_file(&dest, false)?;
            let source_db =
                Connection::open_with_flags(&source, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            let mut target_db = Connection::open(&dest)?;
            rusqlite::backup::Backup::new(&source_db, &mut target_db)?.run_to_completion(
                128,
                Duration::from_millis(10),
                None,
            )?;
        } else {
            input.seek(SeekFrom::Start(0))?;
            let mut output = private_fs::create_file(&dest, false)?;
            io::copy(&mut input, &mut output)?;
            output.sync_all()?;
            let after = input.metadata()?;
            if metadata.len() != after.len() || metadata.modified()? != after.modified()? {
                return Err(format!("Source changed during selected copy: {relative}").into());
            }
        }
        files.push(PortableFile {
            blob_id,
            path: format!("{prefix}/{relative}"),
            bytes: fs::metadata(&dest)?.len(),
            sha256: digest_file(&dest)?,
        });
    }
    Ok(())
}
fn sqlite_file(path: &Path) -> bool {
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut header = [0; 16];
    file.read_exact(&mut header).is_ok() && &header == b"SQLite format 3\0"
}
fn memory_lineage(entry: &crate::persistent_memory::Entry) -> BTreeSet<String> {
    let mut ids = BTreeSet::from([entry.id.clone()]);
    let mut source = &entry.source;
    for _ in 0..16 {
        let prior = &source["source_record"];
        let Some(id) = prior["id"].as_str() else {
            break;
        };
        ids.insert(id.into());
        source = &prior["source"];
    }
    ids
}
fn same_memory_text(a: &str, b: &str) -> bool {
    a.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
        == b.split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase()
}
fn memory_conflict<'a>(
    entries: &'a [crate::persistent_memory::Entry],
    incoming: &crate::persistent_memory::Entry,
) -> Option<&'a crate::persistent_memory::Entry> {
    let incoming_ids = memory_lineage(incoming);
    entries.iter().find(|target| {
        target.kind == incoming.kind
            && (incoming.kind == crate::persistent_memory::Kind::Personal
                || target.project == incoming.project)
            && !incoming_ids.is_disjoint(&memory_lineage(target))
            && (!same_memory_text(&target.text, &incoming.text)
                || target.status != incoming.status
                || target.sources != incoming.sources)
    })
}
fn import_memory(
    owner: &OwnerApi,
    manifest: &PortableBundleManifest,
    skip_conflicts: bool,
) -> Result<Value> {
    if manifest.memory.is_empty() {
        return Ok(json!({"added":[],"matched":[],"conflicts":[],"skipped":[]}));
    }
    let binding = owner.selected_library()?;
    let library = crate::persistent_memory::Store::open_with_short_references(
        &binding.root,
        binding.short_references,
    )?;
    let (mut added, mut matched, mut conflicts, mut skipped) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for entry in &manifest.memory {
        let entries = library.list(&entry.project, Some(&entry.kind), true)?;
        let conflict = memory_conflict(&entries, entry);
        if conflict.is_some() || entry.status != "active" {
            let report = json!({"source_id":entry.id,"source_text":entry.text,"source_status":entry.status,"target":conflict,"reason":if entry.status!="active"{"The source record is retired; no active fact was recreated"}else{"A known target identity has different content, status or sources"},"review":"Memory settings"});
            if skip_conflicts {
                skipped.push(report);
            } else {
                conflicts.push(report);
            }
            continue;
        }
        let scope = crate::persistent_memory::Scope {
            project: entry.project.clone(),
            chat: format!("device-copy:{}", manifest.id),
            source: json!({"kind":"owner","device_bundle":manifest.id,"source_host":manifest.source_host,"source_record":entry}),
        };
        let result = library.write_selected(
            &scope,
            &format!("device-copy:{}:{}", manifest.id, entry.id),
            entry.kind.clone(),
            crate::persistent_memory::Mode::Add,
            None,
            &entry.text,
            &entry.sources,
            jiff::Timestamp::now().as_millisecond(),
        )?;
        let row = json!({"source_id":entry.id,"target_id":result["id"],"status":result["status"]});
        if result["status"] == "already_exists" {
            matched.push(row);
        } else {
            added.push(row);
        }
    }
    Ok(
        json!({"added":added,"matched":matched,"conflicts":conflicts,"skipped":skipped,"target_memories_replaced":false,"source_bundle_preserved":true}),
    )
}

#[cfg(test)]
mod memory_copy_tests {
    use super::*;
    use crate::persistent_memory::{Entry, Kind};
    fn entry(id: &str, text: &str) -> Entry {
        Entry {
            id: id.into(),
            revision: 1,
            kind: Kind::Knowledge,
            project: "project-A".into(),
            text: text.into(),
            status: "active".into(),
            source: json!({"kind":"owner"}),
            sources: vec![],
            updated_ms: 1,
        }
    }
    #[test]
    fn repeat_copy_and_return_handoff_find_the_original_identity_without_guessing_semantics() {
        let source = entry("original", "Exact useful finding");
        let mut copied = entry("new-destination-id", "Exact useful finding");
        copied.source = json!({"source_record":source});
        let values = vec![copied.clone()];
        assert!(memory_conflict(&values, &source).is_none());
        copied.text = "Owner corrected finding".into();
        let values = vec![copied.clone()];
        assert_eq!(
            memory_conflict(&values, &source).unwrap().id,
            "new-destination-id"
        );
        let values = vec![source.clone()];
        assert_eq!(memory_conflict(&values, &copied).unwrap().id, "original");
        let unrelated = entry("another-independent-id", "Different finding");
        assert!(memory_conflict(&[unrelated], &source).is_none());
    }
    #[test]
    fn retired_or_source_changed_known_memory_requires_owner_review() {
        let source = entry("same-id", "value");
        let mut retired = source.clone();
        retired.status = "retired".into();
        assert!(memory_conflict(&[retired], &source).is_some());
        let mut revised = source.clone();
        revised.sources.push("https://example.test/revised".into());
        assert!(memory_conflict(&[source], &revised).is_some());
    }
}

// These exact per-Core runtime vaults belong to a device key, never to the
// portable chat. Project files with identical names remain owner content.
fn device_runtime_vault_file(relative: &str) -> bool {
    let Some(name) = relative.strip_prefix("core/tool-runtime/") else { return false; };
    let name = ["-wal", "-shm", "-journal"].into_iter().find_map(|suffix| name.strip_suffix(suffix)).unwrap_or(name);
    if name == "credentials.sqlite3" { return true; }
    name.strip_prefix("device-credentials-").and_then(|s|s.strip_suffix(".sqlite3"))
        .is_some_and(|digest|digest.len()==64 && digest.bytes().all(|b|b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

#[cfg(test)]
#[path = "bundle/device_vault_tests.rs"]
mod device_vault_tests;
