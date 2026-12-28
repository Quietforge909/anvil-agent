//! Owner storage inspection. Listing removal is distinct from retained-data
//! deletion. Permanent cleanup is explicit and limited to exclusive chat roots.
#[path="storage/purge.rs"]
mod purge;
use super::OwnerApi;
use crate::owner_ui_registry::{ChatRecord, ChatTarget};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs, io, path::Path, time::UNIX_EPOCH};

const CACHE_FILES: &[&str] = &["activity-index.sqlite", "activity-index.sqlite-wal", "activity-index.sqlite-shm"];

#[derive(Default, Serialize)]
struct Usage {
    logical_bytes: u64,
    file_count: u64,
    latest_modified_ms: Option<u64>,
    skipped_entries: u64,
    cache_bytes: u64,
}

fn linked(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)] {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 { return true; }
    }
    metadata.file_type().is_symlink()
}

/// Metadata-only traversal: never follows links or reads/hashes payload bytes.
fn measure(root: &Path) -> Usage {
    let mut usage = Usage::default();
    let mut directories = vec![root.to_path_buf()];
    while let Some(directory) = directories.pop() {
        let Ok(metadata) = fs::symlink_metadata(&directory) else { continue; };
        if linked(&metadata) || !metadata.is_dir() { usage.skipped_entries += 1; continue; }
        let entries = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(_) => { usage.skipped_entries += 1; continue; }
        };
        for entry in entries {
            let Ok(entry) = entry else { usage.skipped_entries += 1; continue; };
            let path = entry.path();
            // Windows directory enumeration already carries each entry's
            // metadata. Reuse it instead of opening every path again.
            let Ok(metadata) = entry.metadata() else { usage.skipped_entries += 1; continue; };
            if linked(&metadata) { usage.skipped_entries += 1; continue; }
            if metadata.is_dir() { directories.push(path); continue; }
            if !metadata.is_file() { usage.skipped_entries += 1; continue; }
            usage.file_count += 1;
            usage.logical_bytes = usage.logical_bytes.saturating_add(metadata.len());
            if path.parent() == Some(root) && CACHE_FILES.iter().any(|name| entry.file_name() == *name) {
                usage.cache_bytes = usage.cache_bytes.saturating_add(metadata.len());
            }
            if let Some(ms) = metadata.modified().ok().and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                .and_then(|time| u64::try_from(time.as_millis()).ok()) {
                usage.latest_modified_ms = Some(usage.latest_modified_ms.map_or(ms, |old| old.max(ms)));
            }
        }
    }
    usage
}

#[derive(Deserialize)]
#[serde(tag="action", rename_all="snake_case", deny_unknown_fields)]
enum StorageRequest {
    Archive { chat_id: String, revision: u64, archived: bool },
    Delete { chat_ids: Vec<String> },
    ClearCache { chat_ids: Vec<String> },
    Purge { chat_ids: Vec<String> },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyDelete { chat_ids: Vec<String>, #[serde(default)] include_files: bool }

fn valid_selection(ids: &[String]) -> bool {
    !ids.is_empty() && ids.len() <= 250 && ids.iter().all(|id| !id.is_empty() && id.len() <= 192)
}

impl OwnerApi {
    fn storage_worker(&self, chat: &ChatRecord) -> Value {
        let mut worker = json!({"active":false,"can_stop":false,"phase":"not_attached"});
        self.apply_worker_projection(chat, &mut worker);
        worker
    }

    pub(in crate::service) fn storage_request(&self, method: &str, body: &[u8]) -> (u16, Value) {
        if method == "GET" { return self.storage_snapshot(); }
        if method != "POST" { return (405,json!({"error":"Use GET or POST for storage"})); }
        let Ok(request) = serde_json::from_slice::<StorageRequest>(body) else {
            return (422,json!({"error":"Invalid storage request"}));
        };
        match request {
            StorageRequest::Archive { chat_id, revision, archived } => {
                self.dispatch("POST", &serde_json::to_vec(&json!({"action":"chat_archive","id":chat_id,"revision":revision,"archived":archived})).unwrap())
            }
            StorageRequest::Delete { chat_ids } => self.storage_remove_listings(chat_ids),
            StorageRequest::ClearCache { chat_ids } => self.storage_clear_cache(chat_ids),
            StorageRequest::Purge { chat_ids } => self.storage_purge(chat_ids),
        }
    }

    pub(in crate::service) fn storage_delete_chats(&self, body: &[u8]) -> (u16, Value) {
        let Ok(request) = serde_json::from_slice::<LegacyDelete>(body) else {
            return (422,json!({"error":"Invalid chat selection"}));
        };
        let (status, mut value) = self.storage_remove_listings(request.chat_ids);
        if request.include_files {
            value["notice"] = json!("Chat listings removed. Saved history, evidence and project files remain; full retained-data cleanup is not connected.");
        }
        (status,value)
    }

    fn storage_snapshot(&self) -> (u16, Value) {
        let (chats, projects, roots) = {
            let Ok(registry) = self.registry.lock() else { return (503,json!({"error":"Storage metadata unavailable"})); };
            let Ok(chats) = registry.chats(true) else { return (503,json!({"error":"Saved chats unavailable"})); };
            let projects = registry.projects(true).unwrap_or_default();
            let roots = chats.iter().filter_map(|chat| registry.chat_resource_root(&chat.id).ok().map(|root|(chat.id.clone(),root))).collect::<BTreeMap<_,_>>();
            (chats,projects,roots)
        };
        let mut measured = BTreeMap::new();
        let mut rows = Vec::new();
        for chat in &chats {
            let Some(root) = roots.get(&chat.id) else { continue; };
            let usage = measured.entry(root.clone()).or_insert_with(|| measure(root));
            // Keep the internal retired identity, but a fully purged chat is
            // no longer saved storage and must not reappear after Refresh.
            if chat.state==crate::owner_ui_registry::RecordState::Deleted
                && usage.file_count==0 && usage.skipped_entries==0 {continue;}
            let worker = self.storage_worker(chat);
            let project = match &chat.target {
                ChatTarget::General { .. } => "General".to_owned(),
                ChatTarget::Project { project_id, .. } => projects.iter().find(|p|p.id==*project_id)
                    .map_or_else(||"Saved project".into(),|p|p.name.clone()),
            };
            let shared = chats.iter().filter(|other| other.id!=chat.id && other.conversation_id==chat.conversation_id).count();
            rows.push(json!({"id":chat.id,"conversation_id":chat.conversation_id,"name":chat.name,"revision":chat.revision,"state":chat.state,
                "agent_id":chat.agent_id,"project":project,"created_ms":chat.created_ms,
                "last_user_send_ms":chat.last_user_send_ms,"usage":usage,"shared_root_references":shared,
                "active":worker["active"],"phase":worker["phase"],"can_select_data":worker["can_stop"]!=true,"can_purge":worker["can_stop"]!=true && shared==0,"can_clear_cache":worker["can_stop"]!=true && shared==0,
                "export_url":format!("/api/chat/{}/files/transcript",chat.id),
                "retained_data_preserved":true}));
        }
        let bytes = measured.values().map(|usage|usage.logical_bytes).sum::<u64>();
        let cache = measured.values().map(|usage|usage.cache_bytes).sum::<u64>();
        (200,json!({"host_id":self.host_id,"chats":rows,"logical_bytes":bytes,"cache_bytes":cache,
            "measurement":"Logical file sizes from metadata; shared chat roots counted once. Not allocated disk space.",
            "measured_at_ms":crate::native_activity::observed_now_ms(),"retained_data_delete_available":true,
            "notice":"Archive and Remove from list preserve history and project files. Clear cache removes only rebuildable activity indexes. Permanent delete removes exclusive inactive chat data; project files, models and shared references are preserved."}))
    }

    fn storage_remove_listings(&self, ids: Vec<String>) -> (u16, Value) {
        if !valid_selection(&ids) { return (422,json!({"error":"Select 1–250 saved chats"})); }
        let mut deleted=Vec::new();let mut missing=Vec::new();let mut busy=Vec::new();let mut failures=Vec::new();
        for id in ids {
            let chat=self.registry.lock().ok().and_then(|registry|registry.chat(&id).ok());
            let Some(chat)=chat else {
                match self.local_chat_bridge.delete_chat_if_inactive(&id) {
                    super::local_chat_bridge::DeleteChatResult::Active => busy.push(id),
                    super::local_chat_bridge::DeleteChatResult::Deleted => deleted.push(id),
                    super::local_chat_bridge::DeleteChatResult::Missing => missing.push(id),
                }
                continue;
            };
            if self.storage_worker(&chat)["can_stop"]==true {busy.push(id);continue;}
            let (status,value)=self.dispatch("POST",&serde_json::to_vec(&json!({"action":"chat_delete","id":id,"revision":chat.revision})).unwrap());
            if status==200 {deleted.push(id)} else {failures.push(json!({"id":id,"error":value["error"]}));}
        }
        (200,json!({"deleted":deleted,"missing":missing,"busy":busy,"failures":failures,
            "files_removed":false,"removed_logical_bytes":0,"retained_data_preserved":true,
            "notice":"Removed chat listings only. Saved history, evidence, memories and project files remain."}))
    }

    fn storage_clear_cache(&self, ids: Vec<String>) -> (u16, Value) {
        if !valid_selection(&ids) { return (422,json!({"error":"Select 1–250 saved chats"})); }
        let Ok(_gate)=self.ingress_gate.lock() else {return(503,json!({"error":"Storage lifecycle unavailable"}))};
        let mut removed_bytes=0u64;let mut removed_files=0u64;let mut skipped=Vec::new();
        for id in ids {
            let selection={let Ok(registry)=self.registry.lock() else {continue};
                registry.chat(&id).ok().and_then(|chat|registry.chat_resource_root(&id).ok().map(|root|{
                    let shared=registry.chats(true).unwrap_or_default().iter().any(|other|other.id!=id&&other.conversation_id==chat.conversation_id);
                    (chat,root,shared)}))};
            let Some((chat,root,shared))=selection else {skipped.push(json!({"id":id,"reason":"Chat unavailable"}));continue};
            if shared || self.storage_worker(&chat)["can_stop"]==true {skipped.push(json!({"id":id,"reason":if shared{"Another saved chat references this index"}else{"Chat is working"}}));continue;}
            self.activities.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&id);
            self.live_cursors.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&id);
            match remove_activity_cache(&root) {
                Ok((bytes,files,errors))=>{
                    removed_bytes=removed_bytes.saturating_add(bytes);removed_files+=files;
                    for error in errors {skipped.push(json!({"id":id,"reason":error}));}
                }
                Err(error)=>skipped.push(json!({"id":id,"reason":format!("Cache remains in use or unavailable: {error}")})),
            }
        }
        (200,json!({"removed_logical_bytes":removed_bytes,"removed_files":removed_files,"skipped":skipped,
            "retained_data_preserved":true,"notice":"Only rebuildable activity indexes removed. History, tool evidence, attachments, models, project files and memories remain."}))
    }
}

fn remove_activity_cache(root: &Path) -> io::Result<(u64,u64,Vec<String>)> {
    let metadata=match fs::symlink_metadata(root){Ok(metadata)=>metadata,Err(e)if e.kind()==io::ErrorKind::NotFound=>return Ok((0,0,vec![])),Err(e)=>return Err(e)};
    if linked(&metadata)||!metadata.is_dir(){return Err(io::Error::other("Chat root is not an ordinary directory"));}
    // Keep descriptor-rooted ancestor custody while removing only exact cache
    // basenames. No request-supplied filesystem path is cleanup authority.
    let pinned=local_ai_host::filesystem::Root::open(root)?;
    let mut removed_bytes=0u64;let mut removed_files=0u64;let mut errors=Vec::new();
    for name in CACHE_FILES {
        let path=pinned.path().join(name);
        let metadata=match fs::symlink_metadata(&path){Ok(metadata)=>metadata,Err(e)if e.kind()==io::ErrorKind::NotFound=>continue,Err(e)=>{errors.push(format!("{name}: {e}"));continue;}};
        if linked(&metadata)||!metadata.is_file(){errors.push(format!("{name}: not an ordinary cache file"));continue;}
        match fs::remove_file(path) {
            Ok(())=>{removed_bytes=removed_bytes.saturating_add(metadata.len());removed_files+=1;}
            Err(error)=>errors.push(format!("{name}: {error}")),
        }
    }
    Ok((removed_bytes,removed_files,errors))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn measurement_and_cleanup_keep_history_evidence_and_project_payloads() {
        let temp=tempfile::tempdir().unwrap();let root=temp.path();
        fs::create_dir(root.join("core")).unwrap();
        fs::write(root.join("core/history.sqlite"),b"retained history").unwrap();
        fs::write(root.join("activity-index.sqlite"),b"rebuildable").unwrap();
        fs::write(root.join("owner-note.txt"),b"owner data").unwrap();
        let before=measure(root);assert_eq!(before.file_count,3);assert_eq!(before.cache_bytes,11);
        assert_eq!(remove_activity_cache(root).unwrap(),(11,1,vec![]));
        assert_eq!(fs::read(root.join("core/history.sqlite")).unwrap(),b"retained history");
        assert_eq!(fs::read(root.join("owner-note.txt")).unwrap(),b"owner data");
        assert_eq!(measure(root).logical_bytes,before.logical_bytes-11);
    }
    #[test]
    fn empty_selection_or_external_path_fields_are_not_cleanup_authority() {
        assert!(!valid_selection(&[]));assert!(!valid_selection(&vec!["x".into();251]));
        assert!(serde_json::from_value::<StorageRequest>(json!({"action":"clear_cache","chat_ids":["C1"],"path":"C:/"})).is_err());
        assert!(serde_json::from_value::<StorageRequest>(json!({"action":"delete","chat_ids":["C1"],"purge":true})).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn locked_cache_bytes_are_not_reported_as_removed() {
        use std::os::windows::fs::OpenOptionsExt;
        let temp=tempfile::tempdir().unwrap();let root=temp.path();
        fs::write(root.join("activity-index.sqlite"),b"locked").unwrap();
        fs::write(root.join("activity-index.sqlite-wal"),b"free").unwrap();
        let lock=fs::OpenOptions::new().read(true).share_mode(1|2)
            .open(root.join("activity-index.sqlite")).unwrap();
        let (bytes,files,errors)=remove_activity_cache(root).unwrap();
        assert_eq!((bytes,files),(4,1));assert_eq!(errors.len(),1);
        assert!(root.join("activity-index.sqlite").exists());
        assert!(!root.join("activity-index.sqlite-wal").exists());drop(lock);
    }
}
