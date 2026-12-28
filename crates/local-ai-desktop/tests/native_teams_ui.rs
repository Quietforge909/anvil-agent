#![cfg(any(
    windows,
    all(target_os = "linux", feature = "native-attached-inference")
))]
//! Native HTTP/team/mail component effects with a factory that rejects all work.
//! No model, GPU, browser, installed shell or owner data is selected by this test.
use local_ai_core::{ProfileId, Sha256Digest};
use local_ai_desktop::{
    native_chat_coordinator::*, native_chat_startup::*, native_runtime_profile::*,
    native_session_policy::NativeSessionPolicy, native_worker_vault::NativeVaultSelection,
    owner_ui_registry::*, service::*,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};
struct Running {
    address: SocketAddr,
    token: String,
    worker: Option<thread::JoinHandle<()>>,
    starts: Arc<AtomicUsize>,
}
impl Running {
    fn new(root: &Path, platform: &Path, project: &Path) -> Self {
        let service = NativeService::bind(root, "127.0.0.1:0".parse().unwrap())
            .unwrap()
            .with_owner_registry(platform, "native-team-host")
            .unwrap();
        for id in ["D1", "D2"] {
            local_ai_desktop::agents::execute(&root.join("agents"),&serde_json::to_vec(&json!({"action":"save","agent":{"id":id,"connection_id":"pc","gpu":format!("fixture-{id}"),"profile":"synthetic-not-invoked","context_tokens":65536,"role":if id=="D1"{"manager"}else{"worker"}}})).unwrap()).unwrap();
        }
        let model = ModelProfileReference {
            profile_id: "synthetic-not-invoked".into(),
            context_tokens: 65536,
            manifest_sha256: Some(Sha256Digest::hash(b"synthetic-not-invoked")),
        };
        let mut agents = BTreeMap::new();
        for id in ["D1", "D2"] {
            let selected = NativeSelectedProfile {
                id: "synthetic-not-invoked".into(),
                manifest_sha256: Sha256Digest::hash(b"synthetic-not-invoked"),
                manifest_path: root.join("not-invoked-profile.json"),
            };
            let evidence = NativeSupportingEvidence {
                path: root.join("not-invoked.json"),
                sha256: Sha256Digest::hash(b"not-invoked"),
            };
            agents.insert(
                id.into(),
                NativeChatStartupAgent {
                    agent_id: id.into(),
                    connection_id: Some("pc".into()),
                    launch_authority: None,
                    logical_profile_id: ProfileId::new(),
                    model: model.clone(),
                    selected_profile: selected.clone(),
                    behavior_profile: selected,
                    runtime_manifest: evidence.clone(),
                    inference_recipe: evidence,
                    approved_capabilities: vec![],
                    remaining_attempts: 1,
                    idle_poll_interval_ms: 50,
                    resources: NativeStartupResources {
                        memory: NativeStartupMemory::Disabled,
                        skills: NativeStartupSkills::Disabled,
                        vector: None,
                        catalog_ranking: NativeStartupRanking::Disabled,
                        source_discovery: NativeStartupSources::Disabled,
                        communication: NativeStartupCommunication::OwnerRouted {
                            scopes: vec![NativeProjectScope {
                                source_project_id: None,
                                scope: "General".into(),
                            }],
                        },
                        session_policy: NativeSessionPolicy::accepted(),
                        thinking_preference: None,
                        thinking_shares: Default::default(),
                        desktop: NativeStartupDesktop::PendingProvider,
                    },
                    vault: NativeVaultSelection::OwnerPrivateFile {
                        platform_identity_sha256: Sha256Digest::hash(b"synthetic-team-test"),
                        path: root.join("not-opened-key"),
                    },
                },
            );
        }
        let starts = Arc::new(AtomicUsize::new(0));
        let calls = starts.clone();
        let factory = move |_: &NativeChatWorkerStartRequest| {
            calls.fetch_add(1, Ordering::SeqCst);
            Err(std::io::Error::other(
                "Explicit no-inference team component fixture",
            ))
        };
        let coordinator = Arc::new(
            NativeChatCoordinator::new(
                "native-team-host".into(),
                platform.to_path_buf(),
                Arc::new(factory),
            )
            .unwrap(),
        );
        let service = service
            .with_chat_ingress(NativeChatIngressBinding {
                coordinator,
                initial_agent_id: "D1".into(),
                initial_model: model,
                general_working_directory: project.to_path_buf(),
                owner_iana_zone: "America/Phoenix".into(),
                initial_access: OwnerAccessMode::Limited,
                initial_thinking: OwnerThinkingEffort::High,
                connection_id: "pc".into(),
                owner_library: None,
                runtime_roster: Some(Arc::new(NativeOwnerRuntimeRoster {
                    default_agent_id: "D1".into(),
                    agents,
                    startup_source: None,
                    agent_services: Default::default(),
                })),
            })
            .unwrap();
        let address = service.descriptor().address;
        let token = service.owner_token().to_string();
        let worker = Some(thread::spawn(move || service.serve().unwrap()));
        Self {
            address,
            token,
            worker,
            starts,
        }
    }
    fn call(&self, method: &str, route: &str, value: Option<Value>) -> (u16, Value) {
        let bytes = value
            .map(|v| serde_json::to_vec(&v).unwrap())
            .unwrap_or_default();
        let mut s = TcpStream::connect(self.address).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(15)))
            .unwrap();
        write!(s,"{method} {route} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",self.address,self.token,bytes.len()).unwrap();
        s.write_all(&bytes).unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).unwrap();
        let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let code = std::str::from_utf8(&raw[..split])
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (code, serde_json::from_slice(&raw[split + 4..]).unwrap())
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        if self.worker.is_some() {
            assert_eq!(
                self.call("POST", "/api/native/exit", Some(json!({}))).0,
                200
            );
            self.worker.take().unwrap().join().unwrap();
        }
    }
}
fn prepare() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("service");
    let platform = t.path().join("platform");
    let project = t.path().join("shared project Ω");
    for p in [&platform, &project] {
        local_ai_host::private_fs::create_directory(p).unwrap();
    }
    std::fs::write(project.join("owner.txt"), b"retained owner bytes").unwrap();
    (t, root, platform, project)
}

#[test]
fn team_ui_creates_one_native_shared_project_and_preserves_unread_mail_without_starting_models() {
    let (_t, root, platform, project) = prepare();
    let server = Running::new(&root, &platform, &project);
    let (code, connector) = server.call("GET", "/api/connector", None);
    assert_eq!(code, 200, "{connector}");
    let choices = connector["native_agents"].as_array().unwrap();
    assert_eq!(choices.len(), 2);
    for id in ["D1", "D2"] {
        let choice = choices.iter().find(|a| a["id"] == id).unwrap();
        assert_eq!(choice["connection_id"], "pc");
        assert_eq!(choice["model"]["profile_id"], "synthetic-not-invoked");
        assert_eq!(choice["model"]["context_tokens"], 65536);
    }
    assert_eq!(
        server.starts.load(Ordering::SeqCst),
        0,
        "Connector roster reads never prepare a worker"
    );
    let team = uuid::Uuid::new_v4().to_string();
    let create = json!({"action":"create","id":team,"name":"Native component team","project":"General","members":[{"agent_id":"D1","chat_id":null},{"agent_id":"D2","chat_id":null}]});
    let (code, saved) = server.call("POST", "/api/teams", Some(create));
    assert_eq!(code, 200, "{saved}");
    let registry =
        OwnerUiRegistry::open(&root.join("owner-ui"), &platform, "native-team-host").unwrap();
    let rows = saved["members"].as_array().unwrap();
    let mut chats = Vec::new();
    let mut database = None;
    for row in rows {
        let chat = registry.chat(row["chat_id"].as_str().unwrap()).unwrap();
        assert_eq!(chat.target.root(), project.canonicalize().unwrap());
        assert!(chat.core_binding.is_none());
        let route =
            local_ai_desktop::native_communication_enrollment::retained_native_communication_route(
                &platform, &chat,
            )
            .unwrap()
            .unwrap();
        if let Some(old) = &database {
            assert_eq!(old, &route.scope.database);
        }
        database = Some(route.scope.database);
        chats.push(chat);
    }
    let database = database.unwrap();
    // Explicit synthetic broker availability only; agent execution stays disabled.
    for id in ["D1", "D2"] {
        local_ai_desktop::communication::administer(
            &database,
            &json!({"action":"state","id":id,"state":"available","enabled":true}),
        )
        .unwrap();
    }
    let sent=local_ai_desktop::communication::send_at(&database,"D1","synthetic-team-mail-1",&json!({"to":["D2"],"kind":"request","message":"Review the shared owner.txt; report evidence."})).unwrap();
    assert_eq!(sent["receipts"][0]["status"], "queued");
    assert_eq!(sent["receipts"][0]["delivered"], false);
    let (code, detail) = server.call("GET", &format!("/api/team/{team}"), None);
    assert_eq!(code, 200, "{detail}");
    assert_eq!(detail["participants"].as_array().unwrap().len(), 2);
    assert_eq!(detail["communications"].as_array().unwrap().len(), 1);
    assert!(detail["communications"][0]["delivered_turn"].is_null());
    let again = server.call("GET", &format!("/api/team/{team}"), None).1;
    assert!(
        again["communications"][0]["delivered_turn"].is_null(),
        "An owner read must never acknowledge model delivery"
    );
    local_ai_desktop::communication::send_at(&database,"D2","synthetic-team-ack-1",&json!({"to":["D1"],"kind":"update","reply_to":sent["message_id"],"message":"Acknowledged: checking the shared file before making changes."})).unwrap();
    let ack = server.call("GET", &format!("/api/team/{team}"), None).1;
    assert_eq!(ack["communications"].as_array().unwrap().len(), 2);
    assert!(
        ack["communications"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["reply_to"].is_string())
    );
    let message = uuid::Uuid::new_v4().to_string();
    let post = json!({"action":"post","id":team,"message_id":message,"text":"Owner-authenticated offline message","to":["D2"]});
    let first = server.call("POST", "/api/teams", Some(post.clone()));
    assert_eq!(first.0, 200, "{first:?}");
    let second = server.call("POST", "/api/teams", Some(post));
    assert_eq!(second.0, 200);
    assert_eq!(second.1["messages"].as_array().unwrap().len(), 1);
    assert_ne!(
        second.1["messages"][0]["deliveries"][0]["status"],
        "submitted"
    );
    assert_eq!(server.starts.load(Ordering::SeqCst), 0);
    assert_eq!(
        std::fs::read(project.join("owner.txt")).unwrap(),
        b"retained owner bytes"
    );
    for chat in chats {
        assert!(!registry.chat_core_root(&chat.id).unwrap().exists());
    }
    assert_eq!(server.call("POST","/api/teams",Some(json!({"action":"receipt","id":team,"message_id":message,"agent_id":"D2","status":"submitted","detail":"forged"}))).0,422);
    assert_eq!(server.call("POST","/api/teams",Some(json!({"action":"team_start","id":team,"policies":[{"agent_id":"D2","allowed":true,"config_hash":"0".repeat(64)}]}))).0,422);
    assert!(
        registry
            .chats(false)
            .unwrap()
            .iter()
            .all(|c| c.core_binding.is_none())
    );
}

#[test]
fn team_ui_rejects_browser_selected_folder_and_unknown_project_before_creating_chats() {
    let (t, root, platform, project) = prepare();
    let server = Running::new(&root, &platform, &project);
    let other = t.path().join("unselected folder");
    std::fs::create_dir(&other).unwrap();
    for (scope, folder) in [
        ("General", other.to_string_lossy().into_owned()),
        ("arbitrary-browser-project", String::new()),
    ] {
        let request = json!({"action":"create","id":uuid::Uuid::new_v4(),"name":"Invalid scope","project":scope,"folder":folder,"members":[{"agent_id":"D1"}]});
        assert!(matches!(
            server.call("POST", "/api/teams", Some(request)).0,
            409 | 422
        ));
    }
    assert_eq!(server.call("GET", "/api/teams", None).1["teams"], json!([]));
    let registry =
        OwnerUiRegistry::open(&root.join("owner-ui"), &platform, "native-team-host").unwrap();
    assert!(registry.chats(false).unwrap().is_empty());
    assert_eq!(server.starts.load(Ordering::SeqCst), 0);
    assert!(!platform.join("tool-runtime").exists());
    assert_eq!(
        server
            .call(
                "POST",
                "/api/teams",
                Some(json!({"action":"remove","id":uuid::Uuid::new_v4(),"scope":"files"}))
            )
            .0,
        409
    );
}

#[test]
fn pending_outbox_recovers_old_pending_receipts_in_bounded_order_without_retrying_errors() {
    let t = tempfile::tempdir().unwrap();
    let path = t.path().join("teams.sqlite3");
    let team = uuid::Uuid::new_v4().to_string();
    let run = |value: Value| {
        local_ai_desktop::teams::execute(&path, &serde_json::to_vec(&value).unwrap()).unwrap()
    };
    run(
        json!({"action":"create","id":team,"name":"Bounded recovery","project":"General","folder":"","members":[{"agent_id":"D1","chat_id":uuid::Uuid::new_v4()}]}),
    );
    let mut ids = Vec::new();
    for i in 0..70 {
        let id = uuid::Uuid::new_v4().to_string();
        run(
            json!({"action":"post","id":team,"message_id":id,"text":format!("message-{i}"),"to":["D1"]}),
        );
        if i != 0 && i != 35 && i != 69 {
            run(
                json!({"action":"receipt","id":team,"message_id":id,"agent_id":"D1","status":if i==1{"error"}else{"submitted"},"detail":"retained evidence"}),
            );
        }
        ids.push(id);
    }
    let first = local_ai_desktop::teams::pending_outbox(&path, &team, 2).unwrap();
    let messages = first["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0]["id"], ids[0]);
    assert_eq!(messages[1]["id"], ids[35]);
    for m in messages {
        run(
            json!({"action":"receipt","id":team,"message_id":m["id"],"agent_id":"D1","status":"queued","detail":"accepted"}),
        );
    }
    let next = local_ai_desktop::teams::pending_outbox(&path, &team, 2).unwrap();
    assert_eq!(next["messages"].as_array().unwrap().len(), 1);
    assert_eq!(next["messages"][0]["id"], ids[69]);
    assert!(local_ai_desktop::teams::pending_outbox(&path, &team, 65).is_err());
}
