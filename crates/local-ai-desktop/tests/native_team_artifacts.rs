#![cfg(windows)]
//! Real native filesystem receipt/evidence + HTTP download integration. The
//! owner-authored activity wrapper is explicit component evidence, not model
//! output or a successful completed task. No inference or application launches.
use local_ai_core::*;
use local_ai_desktop::{
    cumulative_agent_session::CumulativeAgentSessionScope, native_activity::*,
    owner_ui_registry::*, service::NativeService,
};
use local_ai_store::EvidenceStore;
use local_ai_tools::{FileWriteRequest, NativeProjectFilesystem, ProjectPath};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    sync::Arc,
    thread,
};
struct Http {
    address: SocketAddr,
    token: String,
    thread: Option<thread::JoinHandle<()>>,
}
impl Http {
    fn new(root: &Path, platform: &Path) -> Self {
        let service = NativeService::bind(root, "127.0.0.1:0".parse().unwrap())
            .unwrap()
            .with_owner_registry(platform, "artifact-host")
            .unwrap();
        let address = service.descriptor().address;
        let token = service.owner_token().into();
        Self {
            address,
            token,
            thread: Some(thread::spawn(move || service.serve().unwrap())),
        }
    }
    fn raw(&self, method: &str, route: &str, body: &Value) -> (u16, String, Vec<u8>) {
        let bytes = if method == "GET" {
            Vec::new()
        } else {
            serde_json::to_vec(body).unwrap()
        };
        let mut socket = TcpStream::connect(self.address).unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(15)))
            .unwrap();
        write!(socket,"{method} {route} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\nContent-Type: application/json\r\n\r\n",self.address,self.token,bytes.len()).unwrap();
        socket.write_all(&bytes).unwrap();
        let mut raw = Vec::new();
        socket.read_to_end(&mut raw).unwrap();
        let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let headers = String::from_utf8(raw[..split].to_vec()).unwrap();
        let code = headers.split_whitespace().nth(1).unwrap().parse().unwrap();
        (code, headers, raw[split + 4..].to_vec())
    }
    fn get(&self, route: &str) -> (u16, Value) {
        let (code, _, bytes) = self.raw("GET", route, &Value::Null);
        (code, serde_json::from_slice(&bytes).unwrap())
    }
}
impl Drop for Http {
    fn drop(&mut self) {
        if self.thread.is_some() {
            assert_eq!(self.raw("POST", "/api/native/exit", &json!({})).0, 200);
            self.thread.take().unwrap().join().unwrap();
        }
    }
}
struct Fixture {
    temp: tempfile::TempDir,
    root: PathBuf,
    platform: PathBuf,
    project: PathBuf,
    chat: ChatRecord,
    activity: Arc<NativeActivityStore>,
    evidence: EvidenceStore,
    team: String,
}
fn fixture() -> Fixture {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("service");
    let platform = temp.path().join("platform");
    let project = temp.path().join("real generated project Ω");
    for p in [&root, &platform, &project, &root.join("owner-ui")] {
        local_ai_host::private_fs::create_directory(p).unwrap();
    }
    let mut registry =
        OwnerUiRegistry::open(&root.join("owner-ui"), &platform, "artifact-host").unwrap();
    let chat = registry
        .create_chat(NewChat {
            id: uuid::Uuid::new_v4().to_string(),
            name: "Actual native artifacts; no model".into(),
            host_id: "artifact-host".into(),
            agent_id: "D1".into(),
            target: SelectTarget::General(project.clone()),
            conversation_id: None,
            model: None,
            created_ms: 1,
        })
        .unwrap();
    let scope = CumulativeAgentSessionScope {
        owner_id: OwnerId::new(),
        workbench_id: WorkbenchId::new(),
        task_id: TaskId::new(),
        plan_id: PlanId::new(),
        plan_revision: 1,
        plan_integrity_sha256: Sha256Digest::hash(b"explicit component scope; no model"),
        node_id: PlanNodeId::new(),
    };
    let chat = registry
        .bind_existing_core(
            &chat.id,
            chat.revision,
            CoreBinding {
                conversation_id: chat.conversation_id,
                source_project_id: None,
                session: Some(scope.clone()),
            },
        )
        .unwrap();
    let chat_root = registry.chat_resource_root(&chat.id).unwrap();
    let core = registry.chat_core_root(&chat.id).unwrap();
    for p in [
        platform.join("tool-runtime"),
        platform.join("tool-runtime/chats"),
        chat_root.clone(),
        core.clone(),
    ] {
        local_ai_host::private_fs::create_directory(&p).unwrap();
    }
    let evidence = EvidenceStore::open(core.join("evidence")).unwrap();
    let activity = Arc::new(
        NativeActivityStore::open(
            &chat_root,
            ActivityScope {
                host_id: "artifact-host".into(),
                agent_id: "D1".into(),
                conversation_id: chat.conversation_id,
                session_id: SessionId::from_uuid(chat.conversation_id.as_uuid()),
                task_id: scope.task_id,
                workbench_id: scope.workbench_id,
            },
            &evidence,
        )
        .unwrap(),
    );
    let team = uuid::Uuid::new_v4().to_string();
    local_ai_desktop::teams::execute(&root.join("teams/teams.sqlite3"),&serde_json::to_vec(&json!({"action":"create","id":team,"name":"Real native receipt exports","project":"General","folder":project,"members":[{"agent_id":"D1","chat_id":chat.id}]})).unwrap()).unwrap();
    Fixture {
        temp,
        root,
        platform,
        project,
        chat,
        activity,
        evidence,
        team,
    }
}
fn record_actual_receipt(f: &Fixture, tool: &str, receipt: Value) -> u64 {
    record_actual_receipt_status(f, tool, receipt, "passed")
}
fn record_actual_receipt_status(f: &Fixture, tool: &str, receipt: Value, status: &str) -> u64 {
    let call = ToolCallProposal {
        call_id: MessageId::new(),
        name: tool.into(),
        arguments: json!({"component_scope":"The real native filesystem operation already produced this receipt; no model was invoked"}),
    };
    let mut output = receipt;
    output["status"] = json!(status);
    let source=f.evidence.put_bytes(&serde_json::to_vec(&json!({"version":1,"component_scope":"owner-authored wrapper for actual native file effect, never a fabricated model or task success","model_proposal":call,"model_turn_id":null,"disposition":{"kind":"controller_result","result":output}})).unwrap()).unwrap();
    f.activity
        .controller_exchange(&call, None, source.sha256, 2)
        .unwrap()
}

#[test]
fn native_generated_receipts_download_exact_bytes_after_cold_reopen_and_reject_changed_project_bytes()
 {
    let f = fixture();
    let fs = NativeProjectFilesystem::open(&f.project, 1024 * 1024, 128).unwrap();
    let first = fs
        .replace_text(&FileWriteRequest {
            operation_id: ActionId::new(),
            path: ProjectPath::parse("native-report.txt").unwrap(),
            expected_sha256: None,
            text: "Actual native generated report Ω\n".into(),
        })
        .unwrap();
    let retained = fs
        .retain_file(&first.path, &f.evidence, 1024 * 1024)
        .unwrap();
    assert_eq!(retained.content_sha256, first.sha256);
    record_actual_receipt(&f, "file.patch", serde_json::to_value(&first).unwrap());
    let second = fs
        .replace_text(&FileWriteRequest {
            operation_id: ActionId::new(),
            path: ProjectPath::parse("current-only.txt").unwrap(),
            expected_sha256: None,
            text: "Exact current-project receipt\n".into(),
        })
        .unwrap();
    record_actual_receipt(&f, "file.patch", serde_json::to_value(&second).unwrap());
    let quarantine = f.temp.path().join("actual offline quarantine");
    local_ai_host::private_fs::create_directory(&quarantine).unwrap();
    local_ai_host::private_fs::create_directory(&quarantine.join("sha256")).unwrap();
    let imports = local_ai_tools::ArtifactImportManager::open(
        local_ai_tools::ArtifactImportProfile {
            version: 1,
            quarantine_root: quarantine.clone(),
            maximum_import_bytes: 1024 * 1024,
        },
        &fs,
    )
    .unwrap();
    let import_bytes = b"Actual native offline import receipt\n";
    let import_sha = Sha256Digest::hash(import_bytes);
    let bucket = quarantine.join("sha256").join(&import_sha.to_string()[..2]);
    std::fs::create_dir_all(&bucket).unwrap();
    std::fs::write(bucket.join(import_sha.to_string()), import_bytes).unwrap();
    let imported = imports
        .import(
            ActionId::new(),
            &local_ai_tools::ArtifactImportRequest {
                sha256: import_sha,
                expected_bytes: import_bytes.len() as u64,
                destination: ProjectPath::parse("imported-report.txt").unwrap(),
                expected_destination_sha256: None,
            },
            3,
        )
        .unwrap();
    record_actual_receipt(
        &f,
        "artifact.import",
        serde_json::to_value(&imported).unwrap(),
    );
    let partial = fs
        .replace_text(&FileWriteRequest {
            operation_id: ActionId::new(),
            path: ProjectPath::parse("committed-before-batch-error.txt").unwrap(),
            expected_sha256: None,
            text: "This completed effect remains visible when another entry fails\n".into(),
        })
        .unwrap();
    record_actual_receipt_status(
        &f,
        "file.write",
        json!({"complete":false,"errors":[{"error":"Explicit component-only failed sibling entry"}],"writes":[{"status":"committed","path":partial.path,"content_sha256":partial.sha256,"publication":{"file_receipt":partial}}]}),
        "failed",
    );
    // A long sequence of ordinary actions must not hide older file outputs.
    for _ in 0..130 {
        record_actual_receipt(&f, "catalog.explore", json!({"matches":[]}));
    }
    let service = Http::new(&f.root, &f.platform);
    let (code, detail) = service.get(&format!("/api/team/{}", f.team));
    assert_eq!(code, 200, "{detail}");
    let files = detail["participants"][0]["task"]["files"]
        .as_array()
        .unwrap();
    assert_eq!(files.len(), 4);
    assert_eq!(detail["participants"][0]["task"]["files_indexed"], true);
    assert_eq!(detail["participants"][0]["task"]["files_has_older"], false);
    let (code, page) = service.get(&format!("/api/chat/{}/files", f.chat.id));
    assert_eq!(code, 200, "{page}");
    assert_eq!(page["files"].as_array().unwrap().len(), 4);
    let partial_id = files
        .iter()
        .find(|r| r["path"] == "committed-before-batch-error.txt")
        .unwrap()["id"]
        .as_str()
        .unwrap();
    assert_eq!(
        service
            .raw(
                "GET",
                &format!("/api/chat/{}/files/{partial_id}", f.chat.id),
                &Value::Null
            )
            .0,
        200,
        "A sibling failure must not hide a verified committed batch publication"
    );
    for suffix in [
        "?before=0",
        "?before=01",
        "?before=1&before=2",
        "?path=secret",
        "?before=18446744073709551615",
    ] {
        assert_eq!(
            service
                .get(&format!("/api/chat/{}/files{suffix}", f.chat.id))
                .0,
            400
        );
    }
    let import_id = files
        .iter()
        .find(|r| r["path"] == "imported-report.txt")
        .unwrap()["id"]
        .as_str()
        .unwrap();
    assert_eq!(
        service
            .raw(
                "GET",
                &format!("/api/chat/{}/files/{import_id}", f.chat.id),
                &Value::Null
            )
            .2,
        import_bytes
    );
    let first_id = files
        .iter()
        .find(|r| r["path"] == "native-report.txt")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let second_id = files
        .iter()
        .find(|r| r["path"] == "current-only.txt")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let url = format!("/api/chat/{}/files/{first_id}", f.chat.id);
    let (code, headers, bytes) = service.raw("GET", &url, &Value::Null);
    assert_eq!(code, 200, "{}", String::from_utf8_lossy(&bytes));
    assert_eq!(Sha256Digest::hash(&bytes), first.sha256);
    assert!(headers.contains("Cache-Control: no-store"));
    assert!(headers.contains(&first.sha256.to_string()));
    std::fs::write(
        f.project.join("native-report.txt"),
        b"changed project file must not replace retained bytes",
    )
    .unwrap();
    assert_eq!(service.raw("GET", &url, &Value::Null).2, bytes);
    let current_url = format!("/api/chat/{}/files/{second_id}", f.chat.id);
    assert_eq!(service.raw("GET", &current_url, &Value::Null).0, 200);
    std::fs::write(f.project.join("current-only.txt"), b"changed").unwrap();
    assert_eq!(service.raw("GET", &current_url, &Value::Null).0, 409);
    assert_ne!(
        service
            .raw(
                "GET",
                &format!("/api/chat/{}/files/../../owner.txt", f.chat.id),
                &Value::Null
            )
            .0,
        200
    );
    assert_eq!(
        service
            .raw(
                "GET",
                &format!(
                    "/api/chat/{}/files/a1-0-{}",
                    f.chat.id,
                    Sha256Digest::hash(b"wrong source")
                ),
                &Value::Null
            )
            .0,
        404
    );
    let index = f.activity.chat_root().join("activity-index.sqlite");
    let before = std::fs::read(&index).unwrap();
    drop(service);
    let reopened = Http::new(&f.root, &f.platform);
    assert_eq!(reopened.raw("GET", &url, &Value::Null).2, bytes);
    assert_eq!(
        std::fs::read(&index).unwrap(),
        before,
        "Cold generated-file reads must not rewrite the activity index"
    );
    let mut registry =
        OwnerUiRegistry::open(&f.root.join("owner-ui"), &f.platform, "artifact-host").unwrap();
    assert_eq!(registry.chats(false).unwrap().len(), 1);
    let other = registry
        .create_chat(NewChat {
            id: uuid::Uuid::new_v4().to_string(),
            name: "Other chat keeps separate artifact custody".into(),
            host_id: "artifact-host".into(),
            agent_id: "D2".into(),
            target: SelectTarget::General(f.project.clone()),
            conversation_id: None,
            model: None,
            created_ms: 4,
        })
        .unwrap();
    assert_eq!(
        reopened
            .raw(
                "GET",
                &format!("/api/chat/{}/files/{first_id}", other.id),
                &Value::Null
            )
            .0,
        404,
        "An artifact source ID is scoped to its original saved chat"
    );
    let db = rusqlite::Connection::open(&index).unwrap();
    db.execute("DELETE FROM metadata WHERE key='generation'", [])
        .unwrap();
    assert_eq!(reopened.raw("GET", &url, &Value::Null).0, 409);
    assert_eq!(
        db.query_row(
            "SELECT COUNT(*) FROM metadata WHERE key='generation'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0,
        "Read-only reopen must reject missing generation without silently repairing it"
    );
    assert!(!f.root.join("not-opened-key").exists());
    let _ = &f.temp;
}
