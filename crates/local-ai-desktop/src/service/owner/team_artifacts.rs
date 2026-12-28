//! Read-only generated-file projection from verified native tool observations.
//! A browser chooses an observation identity, never a filesystem path. Downloads
//! verify retained bytes or the exact current project receipt before returning.
use super::super::OwnerApi;
use crate::{
    native_activity::{ActivityRow, ActivityScope, NativeActivityStore},
    owner_ui_registry::{ChatRecord, RecordState},
};
use local_ai_core::{SessionId, Sha256Digest};
use local_ai_store::EvidenceStore;
use serde_json::{Value, json};
use std::sync::Arc;
type Reply = (u16, Value);
type Result<T> = std::result::Result<T, Reply>;
const MAX_DOWNLOAD: u64 = 64 * 1024 * 1024;
const MAX_RECEIPT: u64 = 32 * 1024 * 1024;
fn fail(code: u16, message: &str) -> Reply {
    (code, json!({"error":message}))
}
pub(in crate::service) struct GeneratedFileDownload {
    pub bytes: Vec<u8>,
    pub name: String,
    pub sha256: Sha256Digest,
}
#[derive(Clone)]
struct Receipt {
    path: local_ai_tools::ProjectPath,
    sha256: Sha256Digest,
    bytes: u64,
}
fn receipt(value: &Value, path_key: &str) -> Option<Receipt> {
    let raw = value[path_key].as_str()?;
    if raw.chars().any(char::is_control) || raw.contains(':') {
        return None;
    }
    Some(Receipt {
        path: local_ai_tools::ProjectPath::parse(raw).ok()?,
        sha256: value
            .get("content_sha256")
            .or_else(|| value.get("sha256"))?
            .as_str()?
            .parse()
            .ok()?,
        bytes: value.get("bytes").or_else(|| value.get("size"))?.as_u64()?,
    })
}
fn receipts(tool: &str, output: &Value) -> Vec<Receipt> {
    match tool {
        "file.write" => output["writes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|v| v["status"] == "committed")
            .filter_map(|v| {
                let r = receipt(v.pointer("/publication/file_receipt")?, "path")?;
                (v["path"].as_str() == Some(r.path.as_str())
                    && v["content_sha256"]
                        .as_str()
                        .and_then(|v| v.parse::<Sha256Digest>().ok())
                        == Some(r.sha256))
                .then_some(r)
            })
            .take(256)
            .collect(),
        "file.patch" | "file.edit" | "file.replace" | "draft.commit" => {
            receipt(output.get("file_receipt").unwrap_or(output), "path")
                .into_iter()
                .collect()
        }
        "artifact.import" => receipt(&output["destination"], "path")
            .into_iter()
            .collect(),
        "mcp.libreoffice.document_2ecreate" | "mcp.libreoffice.presentation_2ecreate"
            if output["is_error"] == false =>
        {
            receipt(&output["structured_content"], "output_path")
                .into_iter()
                .collect()
        }
        _ => Vec::new(),
    }
}
struct Context {
    chat: ChatRecord,
    activity: Arc<NativeActivityStore>,
    evidence: EvidenceStore,
}
impl OwnerApi {
    fn artifact_context(&self, id: &str) -> Result<Option<Context>> {
        let registry = self
            .registry
            .lock()
            .map_err(|_| fail(503, "Native chat custody unavailable"))?;
        let chat = registry
            .chat(id)
            .map_err(|_| fail(404, "Saved chat not found"))?;
        if chat.host_id != self.host_id || chat.state == RecordState::Deleted {
            return Err(fail(404, "Saved chat not found"));
        }
        let root = registry
            .chat_resource_root(id)
            .map_err(|_| fail(503, "Saved chat custody unavailable"))?;
        let core = registry
            .chat_core_root(id)
            .map_err(|_| fail(503, "Saved chat custody unavailable"))?;
        drop(registry);
        // No Core and no activity is an actually empty metadata-only chat.
        if !core.exists() {
            return Ok(None);
        }
        let evidence = EvidenceStore::open_existing(core.join("evidence"), MAX_DOWNLOAD)
            .map_err(|_| fail(409, "Saved file evidence could not be verified"))?;
        let attached = self
            .activities
            .lock()
            .map_err(|_| fail(503, "Saved activity unavailable"))?
            .get(id)
            .cloned();
        let activity = if let Some(activity) = attached {
            activity
        } else {
            let session = chat
                .core_binding
                .as_ref()
                .and_then(|c| c.session.as_ref())
                .ok_or_else(|| fail(409, "Saved file activity scope is not attached"))?;
            Arc::new(
                NativeActivityStore::open_existing(
                    &root,
                    ActivityScope {
                        host_id: chat.host_id.clone(),
                        agent_id: chat.agent_id.clone(),
                        conversation_id: chat.conversation_id,
                        session_id: SessionId::from_uuid(chat.conversation_id.as_uuid()),
                        task_id: session.task_id,
                        workbench_id: session.workbench_id,
                    },
                    &evidence,
                )
                .map_err(|_| fail(409, "Retained file activity could not be verified"))?,
            )
        };
        let scope = activity.scope();
        if scope.host_id != chat.host_id
            || scope.agent_id != chat.agent_id
            || scope.conversation_id != chat.conversation_id
            || activity.chat_root() != root
        {
            return Err(fail(409, "Saved file activity belongs to another chat"));
        }
        Ok(Some(Context {
            chat,
            activity,
            evidence,
        }))
    }
    pub(in crate::service) fn verified_chat_activity(&self,id:&str)->Result<Option<Arc<NativeActivityStore>>> {
        let(chat,_)=self.selected_chat(id)?;
        // An if-let scrutinee temporary would keep this mutex through its
        // body, reversing register_activity's owner-registry/map lock order.
        let attached={self.activities.lock().map_err(|_|fail(503,"Activity registry unavailable"))?.get(id).cloned()};
        if let Some(activity)=attached{
            let root=self.registry.lock().map_err(|_|fail(503,"Chat registry unavailable"))?.chat_resource_root(id).map_err(|_|fail(409,"Chat custody unavailable"))?;
            let scope=activity.scope();
            if scope.host_id!=chat.host_id||scope.agent_id!=chat.agent_id||scope.conversation_id!=chat.conversation_id||activity.chat_root()!=root{return Err(fail(409,"Activity belongs to another chat"));}
            return Ok(Some(activity));
        }
        Ok(self.artifact_context(id)?.map(|context|context.activity))
    }
    /// Bounded receipt page, not an invented completed-task file inventory.
    pub(in crate::service) fn generated_files(
        &self,
        id: &str,
        before: Option<u64>,
    ) -> Result<Value> {
        let Some(context) = self.artifact_context(id)? else {
            return Ok(json!({"files":[],"files_available":true,"files_has_older":false}));
        };
        let indexed = context
            .activity
            .generated_file_history(before, 100)
            .map_err(|_| fail(409, "Generated file receipt index could not be verified"))?;
        let files_indexed = indexed.is_some();
        let page = match indexed {
            Some(page) => page,
            None => context.activity.history(before, 100).map_err(|_| {
                fail(
                    409,
                    "Legacy generated file receipt page could not be verified",
                )
            })?,
        };
        let mut files = Vec::new();
        let mut consumed = 0usize;
        let mut cursor = None;
        for row in &page.events {
            // Keep normal status payloads small. A single verified batched write
            // stays intact, and the next page resumes before the last consumed
            // observation so no file from a completed batch is lost.
            if files.len() >= 200 {
                break;
            }
            for (index, receipt) in observed_receipts(&context, row)?.into_iter().enumerate() {
                let source = row
                    .source_sha256
                    .ok_or_else(|| fail(409, "Generated file receipt has no retained source"))?;
                files.push(json!({"id":format!("a{}-{index}-{source}",row.ordinal),"path":receipt.path,"name":receipt.path.as_str().rsplit('/').next().unwrap_or("download"),"size":receipt.bytes,"sha256":receipt.sha256,"source_ordinal":row.ordinal,"source_sha256":source,"receipt_verified":true,"availability":"verify_on_download","transport_limit_bytes":MAX_DOWNLOAD}));
            }
            consumed += 1;
            cursor = Some(row.ordinal);
        }
        let has_older = page.has_older || consumed < page.events.len();
        Ok(
            json!({"files":files,"files_available":true,"files_has_older":has_older,"files_cursor":cursor,"files_indexed":files_indexed,"files_scope":if files_indexed {"Verified committed receipts across retained indexed file observations"}else{"Legacy activity index: bounded receipt page; older activity can be loaded without repairing saved state"}}),
        )
    }
    pub(in crate::service) fn generated_files_control(&self, method: &str, route: &str) -> Reply {
        if method != "GET" {
            return fail(405, "Use GET for generated-file pages");
        }
        let (path, query) = route.split_once('?').unwrap_or((route, ""));
        let Some(id) = path
            .strip_prefix("/api/chat/")
            .and_then(|p| p.strip_suffix("/files"))
        else {
            return fail(404, "Generated file page not found");
        };
        if !uuid::Uuid::parse_str(id).is_ok_and(|v| v.to_string() == id) {
            return fail(400, "Invalid saved chat identity");
        }
        let before = if query.is_empty() {
            None
        } else {
            let Some(raw) = query.strip_prefix("before=").filter(|v| {
                v.len() <= 20 && !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit())
            }) else {
                return fail(400, "Invalid generated file cursor");
            };
            let Ok(value) = raw.parse::<u64>() else {
                return fail(400, "Invalid generated file cursor");
            };
            if value == 0 || value > i64::MAX as u64 || value.to_string() != raw {
                return fail(400, "Invalid generated file cursor");
            }
            Some(value)
        };
        self.generated_files(id, before)
            .map_or_else(|e| e, |v| (200, v))
    }
    pub(in crate::service) fn generated_file_download(
        &self,
        route: &str,
    ) -> Result<GeneratedFileDownload> {
        let (chat_id, ordinal, index, expected) =
            address(route).ok_or_else(|| fail(404, "Generated file identity not found"))?;
        let context = self
            .artifact_context(chat_id)?
            .ok_or_else(|| fail(404, "No generated file receipts in this saved chat"))?;
        let page = context
            .activity
            .history(ordinal.checked_add(1), 1)
            .map_err(|_| fail(409, "Generated file observation could not be verified"))?;
        let row = page
            .events
            .first()
            .filter(|r| r.ordinal == ordinal && r.source_sha256 == Some(expected))
            .ok_or_else(|| fail(404, "Generated file receipt not found in this chat"))?;
        let receipt = observed_receipts(&context, row)?
            .into_iter()
            .nth(index)
            .ok_or_else(|| fail(404, "Generated file receipt entry not found"))?;
        if receipt.bytes > MAX_DOWNLOAD {
            return Err(fail(
                413,
                "This file exceeds the native desktop download transport limit of 64 MiB",
            ));
        }
        let bytes = match context.evidence.read_verified(
            receipt.sha256,
            receipt.bytes,
            MAX_DOWNLOAD,
        ) {
            Ok(bytes) => bytes,
            Err(_) => {
                // Some admitted tools retain exact receipt custody with project
                // bytes. Never substitute changed bytes or follow browser paths.
                let files = local_ai_tools::NativeProjectFilesystem::open_read_only(
                    context.chat.target.root(),
                    MAX_DOWNLOAD as usize,
                    128,
                )
                .map_err(|_| fail(409, "Generated file project custody changed"))?;
                let read = files.read_file_bytes(&receipt.path).map_err(|_| {
                    fail(
                        409,
                        "Generated file bytes are no longer available from their verified receipt",
                    )
                })?;
                if read.content.len() as u64 != receipt.bytes
                    || Sha256Digest::hash(&read.content) != receipt.sha256
                {
                    return Err(fail(
                        409,
                        "Generated file changed after its retained receipt; no replacement was downloaded",
                    ));
                }
                read.content
            }
        };
        Ok(GeneratedFileDownload {
            name: receipt
                .path
                .as_str()
                .rsplit('/')
                .next()
                .unwrap_or("download")
                .into(),
            sha256: receipt.sha256,
            bytes,
        })
    }
}
fn observed_receipts(context: &Context, row: &ActivityRow) -> Result<Vec<Receipt>> {
    // Batched writes can retain individually committed files alongside another
    // entry's failure. Their nested publication receipts remain authoritative;
    // an overall failed action must not hide those completed effects.
    if row.status != "passed" && row.tool != "file.write" {
        return Ok(Vec::new());
    }
    if row.status != "passed" && row.source_sha256.is_none() {
        return Ok(Vec::new());
    }
    if !matches!(
        row.tool.as_str(),
        "file.write"
            | "file.patch"
            | "file.edit"
            | "file.replace"
            | "draft.commit"
            | "artifact.import"
            | "mcp.libreoffice.document_2ecreate"
            | "mcp.libreoffice.presentation_2ecreate"
    ) {
        return Ok(Vec::new());
    }
    let source = row.source_sha256.ok_or_else(|| {
        fail(
            409,
            "Generated file observation is missing retained source evidence",
        )
    })?;
    let size = std::fs::symlink_metadata(context.evidence.object_path(source))
        .map_err(|_| fail(409, "Generated file source evidence is unavailable"))?
        .len();
    let bytes = context
        .evidence
        .read_verified(source, size, MAX_RECEIPT)
        .map_err(|_| fail(409, "Generated file source evidence changed"))?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| fail(409, "Generated file source receipt is invalid"))?;
    let output = if value.get("output").is_some() {
        &value["output"]
    } else {
        &value["disposition"]["result"]
    };
    Ok(receipts(&row.tool, output))
}
/// Existing desktop download URL with an opaque, source-bound file identity.
/// No query, path, digest-only blob access or alternate chat can select a file.
pub(in crate::service) fn address(route: &str) -> Option<(&str, u64, usize, Sha256Digest)> {
    if route.contains('?') {
        return None;
    }
    let parts = route
        .strip_prefix("/api/chat/")?
        .split('/')
        .collect::<Vec<_>>();
    if parts.len() != 3 || parts[1] != "files" {
        return None;
    }
    let chat = uuid::Uuid::parse_str(parts[0]).ok()?;
    if chat.to_string() != parts[0] {
        return None;
    }
    let mut identity = parts[2].strip_prefix('a')?.split('-');
    let ordinal = identity.next()?.parse::<u64>().ok()?;
    let index = identity.next()?.parse::<usize>().ok()?;
    let sha = identity.next()?.parse::<Sha256Digest>().ok()?;
    if ordinal == 0 || ordinal == u64::MAX || index >= 256 || identity.next().is_some() {
        return None;
    }
    Some((parts[0], ordinal, index, sha))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn activity_registration_and_verified_reads_progress_concurrently() {
        use crate::owner_ui_registry::{NewChat,OwnerUiRegistry,SelectTarget};
        use local_ai_core::{TaskId,WorkbenchId};
        use std::sync::{Barrier,mpsc};
        use std::time::Duration;
        let temp=tempfile::tempdir().unwrap();let base=temp.path().canonicalize().unwrap();
        for name in ["platform","metadata","project"] {local_ai_host::private_fs::create_directory(&base.join(name)).unwrap();}
        let platform=base.join("platform");
        let mut registry=OwnerUiRegistry::open(&base.join("metadata"),&platform,"H1").unwrap();
        let chat=registry.create_chat(NewChat{id:uuid::Uuid::new_v4().to_string(),name:"Activity lock regression".into(),host_id:"H1".into(),agent_id:"D1".into(),target:SelectTarget::General(base.join("project")),conversation_id:None,model:None,created_ms:1}).unwrap();
        let root=registry.chat_resource_root(&chat.id).unwrap();
        for path in [platform.join("tool-runtime"),platform.join("tool-runtime/chats"),root.clone()] {local_ai_host::private_fs::create_directory(&path).unwrap();}
        let evidence=EvidenceStore::open(base.join("evidence")).unwrap();
        let activity=Arc::new(NativeActivityStore::open(&root,ActivityScope{host_id:"H1".into(),agent_id:"D1".into(),conversation_id:chat.conversation_id,session_id:SessionId::new(),task_id:TaskId::new(),workbench_id:WorkbenchId::new()},&evidence).unwrap());
        let api=Arc::new(OwnerApi::new(registry,"H1".into(),platform,base.join("control")));
        api.register_activity(&chat.id,activity.clone()).unwrap();
        let barrier=Arc::new(Barrier::new(5));let(tx,rx)=mpsc::channel();let mut threads=vec![];
        for index in 0..4 {
            let api=api.clone();let activity=activity.clone();let id=chat.id.clone();let barrier=barrier.clone();let tx=tx.clone();
            threads.push(std::thread::spawn(move||{
                barrier.wait();
                for _ in 0..128 {
                    if index%2==0 {api.register_activity(&id,activity.clone()).unwrap();}
                    else {assert!(Arc::ptr_eq(&api.verified_chat_activity(&id).unwrap().unwrap(),&activity));}
                    std::thread::yield_now();
                }
                tx.send(()).unwrap();
            }));
        }
        barrier.wait();
        // Never join deadlocked workers before the bounded assertion reports
        // the lock-order regression. Each test owns its independent registries.
        for _ in 0..4 {rx.recv_timeout(Duration::from_secs(10)).expect("Activity reads/registration must not acquire registry and map in reverse order");}
        for thread in threads {thread.join().unwrap();}
        api.registry.lock().unwrap().delete_chat(&chat.id,chat.revision).unwrap();
        assert_eq!(api.verified_chat_activity(&chat.id).err().unwrap().0,404,"Cached handles never bypass retirement");
    }
    #[test]
    fn real_retained_native_writer_shape_requires_committed_nested_publication_receipts() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/native-generated-file-write-receipt.json"
        ))
        .unwrap();
        let output = &fixture["output"];
        let files = receipts("file.write", output);
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].path.as_str(), "native-file.txt");
        assert_eq!(files[0].bytes, 20);
        assert_eq!(files[1].bytes, 13);
        let mut changed = output.clone();
        changed["writes"][0]["status"] = json!("staged");
        assert_eq!(receipts("file.write", &changed).len(), 1);
        changed = output.clone();
        changed["writes"][0]["publication"]["file_receipt"]["path"] = json!("unrelated.txt");
        assert_eq!(receipts("file.write", &changed).len(), 1);
        assert!(receipts("file.read", output).is_empty());
    }
}
