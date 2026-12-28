//! Actual native service transport/state effects. These are not frontend or
//! full-platform model admission: only migrated state control routes run here.
use local_ai_desktop::service::{NativeService, ServiceDescriptor};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{Shutdown, SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread::{self, JoinHandle},
    time::Duration,
};

struct Running {
    descriptor: ServiceDescriptor,
    token: String,
    worker: Option<JoinHandle<()>>,
}

#[cfg(windows)]
#[test]
#[ignore = "Explicit native Windows runtime"]
fn native_owner_exit_cancels_jobs_while_maintenance_update_preserves_them() {
    use local_ai_core::{ActionAttemptId,ConversationId,Sha256Digest};
    use local_ai_tools::process::{PinnedExecutable,WindowsAccessMode,WindowsProcessRequest,WindowsShell,
        native_windows::{WindowsProcessManager,WindowsProcessProfile}};
    for update in [false,true] {
        let temp=tempfile::tempdir().unwrap();
        let platform=temp.path().join("platform");let work=temp.path().join("work");
        for p in [&platform,&work] {local_ai_host::private_fs::create_directory(p).unwrap();}
        let root=temp.path().join("service");
        let mut server=Running::with_owner(&root,&platform);
        let saved=server.call("POST","/api/native/owner",Some(&json!({"action":"chat_create","id":"stop-jobs","name":"Owner job lifecycle","agent_id":"D1","target":{"kind":"general","working_directory":work}}))).1;
        let conversation:ConversationId=serde_json::from_value(saved["chat"]["conversation_id"].clone()).unwrap();
        let chat_root=platform.join("tool-runtime/chats").join(conversation.to_string());
        std::fs::create_dir_all(&chat_root).unwrap();
        for p in [platform.join("tool-runtime"),platform.join("tool-runtime/chats"),chat_root.clone()] {local_ai_host::private_fs::restrict(&p).unwrap();}
        let pin=|name:&str,key:&str| {let path=PathBuf::from(std::env::var_os(key).expect("explicit native test runtime"));PinnedExecutable{name:name.into(),sha256:Sha256Digest::hash(&std::fs::read(&path).unwrap()),path}};
        let manager=WindowsProcessManager::new(WindowsProcessProfile{version:1,chat_id:conversation,mode:WindowsAccessMode::Full,
            workspace_root:Some(work.clone()),state_root:chat_root.join("durable-processes"),evidence_root:chat_root.join("evidence"),
            worker:pin("worker","LOCAL_AI_NATIVE_WINDOWS_WORKER"),supervisor:pin("supervisor","LOCAL_AI_NATIVE_PROCESS_SUPERVISOR"),
            shells:vec![],project_access:None,maximum_timeout_ms:90_000}).unwrap();
        local_ai_store::EvidenceStore::open(manager.profile().evidence_root.clone()).unwrap();
        let attempt=ActionAttemptId::new();
        manager.start(attempt,1,WindowsProcessRequest{shell:WindowsShell::Powershell,
            command:"Write-Output READY; Start-Sleep -Seconds 60".into(),working_directory:".".into(),timeout_ms:90_000}).unwrap();
        let body=if update {json!({"mode":"update"})} else {json!({})};
        assert_eq!(server.call("POST","/api/native/exit",Some(&body)).0,200);
        server.worker.take().unwrap().join().unwrap();
        let observation=manager.observe(attempt).unwrap();
        if update {
            assert!(observation.output.is_none(),"maintenance update stopped the job");
            manager.cancel(attempt).unwrap();
            let start=std::time::Instant::now();
            while manager.observe(attempt).unwrap().output.is_none() {
                assert!(start.elapsed()<Duration::from_secs(15));thread::sleep(Duration::from_millis(25));
            }
        } else {
            assert_eq!(observation.output.unwrap()["termination"],"cancelled");
            let receipt:Value=serde_json::from_slice(&std::fs::read(root.join("owned-jobs-exit.json")).unwrap()).unwrap();
            assert_eq!(receipt["complete"],true,"{receipt}");
        }
    }
}

#[test]
fn native_chat_startup_requires_complete_pins_before_publishing_a_service() {
    let temp=tempfile::tempdir().unwrap();
    let base=temp.path().canonicalize().unwrap();
    let platform=base.join("platform");
    local_ai_host::private_fs::create_directory(&platform).unwrap();
    let startup=base.join("missing-startup.json");
    for case in 0..4 {
        let state=base.join(format!("rejected-service-{case}"));
        let mut args=vec![std::ffi::OsString::from("--state-root"),state.as_os_str().to_owned()];
        if case != 2 {
            args.extend(["--platform-state-root".into(),platform.as_os_str().to_owned(),"--execution-host-id".into(),"desktop-one".into()]);
        }
        if case != 1 { args.extend(["--chat-startup".into(),startup.as_os_str().to_owned()]); }
        if case != 0 { args.extend(["--chat-startup-sha256".into(),"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()]); }
        let output=Command::new(env!("CARGO_BIN_EXE_local-ai-desktop-backend")).args(args).output().unwrap();
        assert!(!output.status.success(),"invalid startup case {case} was admitted");
        assert!(!state.exists(),"invalid startup published service state in case {case}");
        assert_eq!(std::fs::read_dir(&platform).unwrap().count(),0,"invalid startup created Core or model state");
    }
}

#[test]
fn native_frontend_metadata_uses_saved_host_projects_and_never_starts_a_worker() {
    let temp=tempfile::tempdir().unwrap();
    let platform=temp.path().join("platform");
    let project=temp.path().join("owner project");
    for path in [&platform,&project] {local_ai_host::private_fs::create_directory(path).unwrap();}
    std::fs::write(project.join("owner.txt"),b"preserve real owner bytes").unwrap();
    let server=Running::with_owner(&temp.path().join("service"),&platform);
    assert_eq!(call(server.descriptor.address,None,"GET","/api/connector",b"","").0,401);
    let created=server.call("POST","/api/native/owner",Some(&json!({"action":"project_create","id":"native-project","name":"Native project","root":project}))).1;
    assert_eq!(created["project"]["name"],"Native project");
    let chat=server.call("POST","/api/native/owner",Some(&json!({"action":"chat_create","id":"native-chat","name":"Saved chat","agent_id":"D1","target":{"kind":"project","id":"native-project"}}))).1;
    let (code,metadata)=server.call("GET","/api/connector",None);
    assert_eq!(code,200,"{metadata}");
    assert_eq!(metadata["native_desktop"],true);
    assert_eq!(metadata["execution_host_id"],"desktop-one");
    assert_eq!(metadata["runner_ready"],false);
    assert_eq!(metadata["projects"][0]["id"],"native-project");
    assert_eq!(metadata["chats"][0]["project"],"native-project");
    assert!(metadata["chats"][0]["memory_project"].is_null(),"No library is configured; display names cannot become memory scopes");
    assert_eq!(metadata["chats"][0]["execution_project_name"],"Native project");
    assert_eq!(metadata["chats"][0]["execution_project_root"],created["project"]["root"]);
    assert_eq!(server.call("GET","/api/chat/native-chat/history",None).1["messages"],json!([]));
    assert_eq!(std::fs::read_dir(&platform).unwrap().count(),0,"Reading an empty chat must not create Core, an evidence store, or model state");
    assert_eq!(server.call("POST","/api/native/owner",Some(&json!({"action":"project_retire","id":"native-project","revision":1}))).0,200);
    let retired=server.call("GET","/api/connector",None).1;
    assert_eq!(retired["projects"],json!([]));
    assert_eq!(retired["chats"][0]["project"],"General");
    assert_eq!(retired["chats"][0]["execution_project_root"],created["project"]["root"],"Removing a sidebar project must not silently retarget saved execution");
    assert_eq!(server.call("POST","/api/native/owner",Some(&json!({"action":"chat_delete","id":"native-chat","revision":chat["chat"]["revision"]}))).0,200);
    let deleted=server.call("GET","/api/connector",None).1;
    assert_eq!(deleted["chats"],json!([]));
    assert_eq!(deleted["deleted_chats"],json!(["native-chat"]));
    assert_eq!(server.call("GET","/api/chat/native-chat/history",None).0,404);
    assert_eq!(std::fs::read(project.join("owner.txt")).unwrap(),b"preserve real owner bytes");
}

#[test]
fn native_http_history_pages_live_core_without_opening_a_second_controller_or_erasing_on_error() {
    use local_ai_core::{OwnerId,ProfileId,ConversationId,BranchId,MessageId,InboxEntryId};
    use local_ai_memory::{MemoryStore,ConversationCreate,ContextScope,MessageRole,NewMessage};
    use local_ai_desktop::owner_ui_registry::{OwnerUiRegistry,CoreBinding};
    let temp=tempfile::tempdir().unwrap();
    let platform=temp.path().join("platform");
    let source=temp.path().join("source");
    let service=temp.path().join("service");
    for path in [&platform,&source] {local_ai_host::private_fs::create_directory(path).unwrap();}
    let saved;
    {
        let server=Running::with_owner(&service,&platform);
        saved=server.call("POST","/api/native/owner",Some(&json!({"action":"chat_create","id":"history-chat","name":"Native history","agent_id":"D1","target":{"kind":"general","working_directory":source}}))).1["chat"].clone();
    }
    let conversation:ConversationId=serde_json::from_value(saved["conversation_id"].clone()).unwrap();
    let branch=BranchId::new();
    let mut registry=OwnerUiRegistry::open(&service.join("owner-ui"),&platform,"desktop-one").unwrap();
    let root=registry.chat_core_root("history-chat").unwrap();
    std::fs::create_dir_all(&root).unwrap();
    for path in [&platform,&platform.join("tool-runtime"),&platform.join("tool-runtime/chats"),&root.parent().unwrap().to_path_buf(),&root] {local_ai_host::private_fs::restrict(path).unwrap();}
    let mut writer=MemoryStore::open(root.join("memory.db"),1).unwrap();
    let scope=ContextScope{owner_id:OwnerId::new(),profile_id:Some(ProfileId::new()),project_id:None,conversation_id:Some(conversation)};
    writer.create_conversation(&ConversationCreate{conversation_id:conversation,initial_branch_id:branch,scope,temporary:false,contribution_enabled:false,created_at_ms:1}).unwrap();
    let _evidence=local_ai_store::EvidenceStore::open(root.join("evidence")).unwrap();
    let mut ids=vec![];
    for n in 0..40 {
        let message=NewMessage{message_id:MessageId::new(),conversation_id:conversation,branch_id:branch,role:MessageRole::Owner,content:format!("Actual retained owner message {n}"),occurred_at_ms:n+2,parent_message_id:None,retry_of_message_id:None,edit_of_message_id:None};
        writer.enqueue_owner_message(&message,InboxEntryId::new(),"America/Phoenix",1).unwrap();ids.push(message.message_id);
    }
    registry.bind_existing_core("history-chat",1,CoreBinding{conversation_id:conversation,source_project_id:None,session:None}).unwrap();
    drop(registry);
    let server=Running::with_owner(&service,&platform);
    let (code,page)=server.call("GET","/api/chat/history-chat/history",None);
    assert_eq!(code,200,"{page}");
    assert_eq!(page["messages"].as_array().unwrap().len(),30);
    assert_eq!(page["messages"][0]["position"],10);
    assert_eq!(page["messages"][0]["role"],"user");
    assert_eq!(page["messages"][0]["text"],"Actual retained owner message 10");
    let older=server.call("GET",&format!("/api/chat/history-chat/history?before={}",ids[10]),None);
    assert_eq!(older.0,200,"{}",older.1);
    assert_eq!(older.1["messages"].as_array().unwrap().len(),10);
    assert_eq!(older.1["has_older"],false);
    assert_eq!(server.call("GET","/api/chat/history-chat/history?before=13",None).0,400);
    assert_eq!(server.call("GET",&format!("/api/chat/history-chat/history?at={}",MessageId::new()),None).0,409);
    assert_eq!(server.call("GET","/api/chat/history-chat",None).1["messages"],page["messages"]);
    assert_eq!(writer.visible_message_page(conversation,branch,None,500).unwrap().messages.len(),40);
    #[cfg(any(windows, all(target_os="linux",feature="native-attached-inference")))]
    {
        // The existing Files download URL exports all verified retained rows,
        // independently of the thirty-message UI window and without a writer.
        let route="/api/chat/history-chat/files/transcript";
        let fetch=|token:Option<&str>| {
            let mut socket=TcpStream::connect(server.descriptor.address).unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
            let auth=token.map(|t|format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
            write!(socket,"GET {route} HTTP/1.1\r\nHost: {}\r\n{auth}\r\n",server.descriptor.address).unwrap();
            let mut bytes=Vec::new();socket.read_to_end(&mut bytes).unwrap();
            let at=bytes.windows(4).position(|w|w==b"\r\n\r\n").unwrap();
            (String::from_utf8(bytes[..at].to_vec()).unwrap(),bytes[at+4..].to_vec())
        };
        assert!(fetch(None).0.starts_with("HTTP/1.1 401"));
        let (headers,bytes)=fetch(Some(&server.token));
        assert!(headers.starts_with("HTTP/1.1 200"),"{headers}: {}",String::from_utf8_lossy(&bytes));
        assert!(headers.contains("Cache-Control: no-store"));
        assert!(headers.contains(&format!("X-Local-AI-SHA256: {}",local_ai_core::Sha256Digest::hash(&bytes))));
        let expected=format!("# Native history\n\n{}",(0..40).map(|n|format!("## You\n\nActual retained owner message {n}\n\n")).collect::<String>());
        assert_eq!(bytes,expected.as_bytes());
        assert_eq!(writer.visible_message_page(conversation,branch,None,500).unwrap().messages.len(),40);
    }
    // Existing unbound state is a recoverable error, never an empty success.
    let orphan=server.call("POST","/api/native/owner",Some(&json!({"action":"chat_create","id":"orphan-chat","name":"Unbound core","agent_id":"D1","target":{"kind":"general","working_directory":source}}))).1["chat"].clone();
    let orphan_core=platform.join("tool-runtime/chats").join(orphan["conversation_id"].as_str().unwrap()).join("core");
    std::fs::create_dir_all(&orphan_core).unwrap();
    assert_eq!(server.call("GET","/api/chat/orphan-chat/history",None).0,409);
}

#[test]
fn memory_sync_is_explicit_authenticated_and_bound_to_the_execution_desktop() {
    use local_ai_desktop::{
        native_memory_sync_owner::OwnerMemorySyncBinding,
        persistent_memory::synchronization::ExecutionDesktopLibrary,
    };
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("service");
    let platform = temp.path().join("platform");
    let library = temp.path().join("selected-library");
    for path in [&platform, &library] {
        local_ai_host::private_fs::create_directory(path).unwrap();
    }
    let binding = OwnerMemorySyncBinding {
        authority: ExecutionDesktopLibrary {
            owner_id: local_ai_core::OwnerId::new(),
            domain_id: uuid::Uuid::now_v7(),
            execution_desktop_id: uuid::Uuid::now_v7(),
        },
        execution_host_id: "desktop-one".into(),
        library_root: library.clone(),
    };
    // Reject a model/other execution host before touching the selected library.
    let wrong = NativeService::bind(&state, "127.0.0.1:0".parse().unwrap())
        .unwrap()
        .with_owner_registry(&platform, "desktop-one")
        .unwrap();
    let mut foreign = binding.clone();
    foreign.execution_host_id = "pod-one".into();
    assert!(wrong.with_memory_sync(foreign).is_err());
    assert!(!library.join("library.db").exists());
    for pass in 0..2 {
        let service = NativeService::bind(&state, "127.0.0.1:0".parse().unwrap())
            .unwrap()
            .with_owner_registry(&platform, "desktop-one")
            .unwrap()
            .with_owner_library(local_ai_desktop::service::NativeOwnerLibraryBinding {root:library.canonicalize().unwrap(),short_references:false,project_scopes:Default::default()})
            .unwrap()
            .with_memory_sync(binding.clone())
            .unwrap();
        let server = Running {
            descriptor: service.descriptor().clone(),
            token: service.owner_token().to_owned(),
            worker: Some(thread::spawn(move || service.serve().unwrap())),
        };
        let route = "/api/native/memory-sync";
        assert_eq!(
            call(server.descriptor.address, None, "GET", route, b"", "").0,
            401
        );
        assert_eq!(
            call(
                server.descriptor.address,
                Some(&server.token),
                "POST",
                route,
                br#"{"action":"enroll"}"#,
                "Origin: https://untrusted.example\r\n"
            )
            .0,
            403
        );
        let (code, status) = server.call("GET", route, None);
        assert_eq!(code, 200, "{status}");
        assert_eq!(status["enrolled"], pass == 1);
        if pass == 0 {
            assert!(
                !library.join("library.db").exists(),
                "Status reads must not enroll a library"
            );
            assert_eq!(
                server
                    .call("POST", route, Some(&json!({"action":"enroll"})))
                    .0,
                200
            );
        }
        assert_eq!(
            server.call("GET", "/api/native/status", None).1["memory_sync_available"],
            true
        );
        assert_eq!(
            server
                .call(
                    "POST",
                    "/api/native/memory-sync/apply",
                    Some(&json!({"untrusted":"not an envelope"}))
                )
                .0,
            409
        );
        assert_eq!(
            server.call("GET", "/api/native/memory-sync-extra", None).0,
            503
        );
    }
}

#[test]
fn memory_sync_private_startup_config_joins_only_the_selected_agent_library() {
    use local_ai_desktop::{native_memory_sync_owner::OwnerMemorySyncStartup,persistent_memory::synchronization::ExecutionDesktopLibrary,service::NativeOwnerLibraryBinding,native_runtime_profile::NativeSupportingEvidence};
    use local_ai_core::{OwnerId,Sha256Digest};
    let temp=tempfile::tempdir().unwrap();let base=temp.path().canonicalize().unwrap();let platform=base.join("platform");let library=base.join("selected");let unrelated=base.join("unrelated");let private=base.join("config");
    for path in [&platform,&library,&unrelated,&private]{local_ai_host::private_fs::create_directory(path).unwrap();}
    let authority=ExecutionDesktopLibrary {owner_id:OwnerId::new(),domain_id:uuid::Uuid::now_v7(),execution_desktop_id:uuid::Uuid::now_v7()};
    let make=|name:&str,root:&Path|{let path=private.join(name);let bytes=serde_json::to_vec(&OwnerMemorySyncStartup {version:1,authority:authority.clone(),execution_host_id:"desktop-one".into(),library_root:root.canonicalize().unwrap()}).unwrap();let mut file=local_ai_host::private_fs::create_file(&path,false).unwrap();file.write_all(&bytes).unwrap();drop(file);NativeSupportingEvidence {path:path.canonicalize().unwrap(),sha256:Sha256Digest::hash(&bytes)}};
    let selected=make("selected.json",&library);let foreign=make("foreign.json",&unrelated);
    let service=|name:&str|NativeService::bind(&base.join(name),"127.0.0.1:0".parse().unwrap()).unwrap().with_owner_registry(&platform,"desktop-one").unwrap().with_owner_library(NativeOwnerLibraryBinding {root:library.canonicalize().unwrap(),short_references:false,project_scopes:Default::default()}).unwrap();
    assert!(service("foreign-service").with_memory_sync_from_pin(&foreign).is_err());
    let mut stale=selected.clone();stale.sha256=Sha256Digest::hash(b"stale");assert!(service("stale-service").with_memory_sync_from_pin(&stale).is_err());
    assert!(!library.join("library.db").exists()&&!unrelated.join("library.db").exists());
    for pass in 0..2 {
        let runtime=service("selected-service").with_memory_sync_from_pin(&selected).unwrap();
        let server=Running {descriptor:runtime.descriptor().clone(),token:runtime.owner_token().to_owned(),worker:Some(thread::spawn(move||runtime.serve().unwrap()))};
        assert_eq!(server.call("GET","/api/native/status",None).1["bindings"]["memory_sync_startup_sha256"],serde_json::to_value(selected.sha256).unwrap());
        let(code,status)=server.call("GET","/api/native/memory-sync",None);assert_eq!(code,200);assert_eq!(status["enrolled"],pass==1);
        if pass==0 {assert!(!library.join("library.db").exists());assert_eq!(server.call("POST","/api/native/memory-sync",Some(&json!({"action":"enroll"}))).0,200);}
    }
    assert!(!unrelated.join("library.db").exists());
}

#[test]
fn shipped_memory_sync_flags_require_complete_explicit_startup_selection() {
    let temp=tempfile::tempdir().unwrap();let state=temp.path().join("state");
    for extra in [vec!["--memory-sync","missing.json"],vec!["--memory-sync-sha256","aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]] {
        let output=Command::new(env!("CARGO_BIN_EXE_local-ai-desktop-backend")).args(["--state-root",state.to_str().unwrap()]).args(extra).output().unwrap();
        assert!(!output.status.success());assert!(!state.exists(),"Incomplete sync startup must fail before service publication");
    }
}

#[test]
fn schedule_owner_routes_persist_across_native_service_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("native-state");
    let id = "00000000-0000-4000-8000-000000000001";
    {
        let server = Running::start(&state);
        let request = json!({"action":"save","schedule":{"id":id,"name":"Owner task","prompt":"Keep this editable","project":"General","trigger":"daily","timezone":"America/Phoenix","missed":"catch-up","enabled":false,"time":"10:00"}});
        let (status, saved) = server.call("POST", "/api/native/schedules", Some(&request));
        assert_eq!(status, 200);
        assert_eq!(saved["schedules"][0]["id"], id);
        let (status, queued) = server.call(
            "POST",
            "/api/native/schedules",
            Some(&json!({"action":"run","id":id})),
        );
        assert_eq!(status, 200);
        assert_eq!(queued["schedules"][0]["active_run"]["status"], "queued");
        assert!(
            queued["schedules"][0]["active_run"]
                .get("payload")
                .is_none()
        );
        assert_eq!(
            server
                .call(
                    "POST",
                    "/api/native/schedules",
                    Some(&json!({"action":"run","id":id}))
                )
                .0,
            422
        );
        assert_eq!(
            server.call("GET", "/healthz", None).1["platform_ready"],
            false
        );
        assert_eq!(server.call("GET", "/api/connector", None).0, 503);
    }
    {
        let server = Running::start(&state);
        let (status, saved) = server.call("GET", "/api/native/schedules", None);
        assert_eq!(status, 200);
        assert_eq!(saved["schedules"][0]["active_run"]["status"], "queued");
        let (status, paused) = server.call(
            "POST",
            "/api/native/schedules",
            Some(&json!({"action":"pause","id":id})),
        );
        assert_eq!(status, 200);
        assert_eq!(
            paused["schedules"][0]["recent_runs"][0]["status"],
            "skipped"
        );
        assert_eq!(
            server
                .call(
                    "POST",
                    "/api/native/schedules",
                    Some(&json!({"action":"delete","id":id}))
                )
                .1["schedules"],
            json!([])
        );
    }
}

#[test]
fn native_schedule_ui_routes_bind_registered_projects_without_creating_work() {
    let tmp = tempfile::tempdir().unwrap();
    let service_root = tmp.path().join("service");
    let platform = tmp.path().join("platform");
    let project = tmp.path().join("project");
    local_ai_host::private_fs::create_directory(&platform).unwrap();
    std::fs::create_dir(&project).unwrap();
    std::fs::write(project.join("keep.txt"), "owner bytes").unwrap();
    let id = uuid::Uuid::new_v4().to_string();
    let schedule = json!({"id":id,"name":"Owner schedule","prompt":"Check the project","project":"linked-project","trigger":"once","timezone":"UTC","missed":"catch-up","enabled":true,"time":"10:00","date":"2099-12-01"});
    {
        let server = Running::with_owner(&service_root, &platform);
        assert_eq!(server.call("POST", "/api/schedules", Some(&schedule)).0, 422);
        let (status, value) = server.call("POST", "/api/native/owner", Some(&json!({"action":"project_create","id":"linked-project","name":"Display name","root":project})));
        assert_eq!(status, 200, "{value}");
        let (status, saved) = server.call("POST", "/api/schedules", Some(&schedule));
        assert_eq!(status, 200, "{saved}");
        assert_eq!(saved["schedules"][0]["project"], "linked-project");
        assert_eq!(saved["scheduler_ready"], false, "Metadata is not a running model");
        assert_eq!(server.call("GET", "/api/schedules", None).1["schedules"], saved["schedules"]);
        assert_eq!(server.call("POST", "/api/schedules/action", Some(&json!({"id":id,"action":"run"}))).0, 200);
        assert_eq!(server.call("POST", "/api/schedules/action", Some(&json!({"id":id,"action":"run"}))).0, 422);
        assert_eq!(server.call("POST", "/api/schedules/action", Some(&json!({"id":id,"action":"pause"}))).0, 200);
        let list = server.call("GET", "/api/schedules", None).1;
        assert_eq!(list["schedules"][0]["recent_runs"][0]["status"], "skipped");
        assert_eq!(list["schedules"][0]["enabled"], false);
        let mut bad = schedule.clone(); bad["root"] = json!(project);
        assert_eq!(server.call("POST", "/api/schedules", Some(&bad)).0, 422);
        bad = schedule.clone(); bad["project"] = json!("Portfolio");
        assert_eq!(server.call("POST", "/api/schedules", Some(&bad)).0, 422, "A legacy name cannot authorize an unregistered native folder");
        assert_eq!(call(server.descriptor.address, None, "POST", "/api/schedules", &serde_json::to_vec(&schedule).unwrap(), "").0, 401);
        assert!(!platform.join("tool-runtime").exists());
    }
    let server = Running::with_owner(&service_root, &platform);
    assert_eq!(server.call("GET", "/api/schedules", None).1["schedules"][0]["id"], id);
    assert_eq!(server.call("POST", "/api/schedules/action", Some(&json!({"id":id,"action":"enable"}))).0, 200);
    assert_eq!(server.call("POST", "/api/schedules/action", Some(&json!({"id":id,"action":"delete"}))).0, 200);
    assert_eq!(server.call("GET", "/api/schedules", None).1["schedules"], json!([]));
    assert_eq!(std::fs::read(project.join("keep.txt")).unwrap(), b"owner bytes");
}

#[cfg(any(windows, all(target_os="linux", feature="native-attached-inference")))]
#[test]
fn native_scheduler_clock_uses_owner_ingress_and_retains_failed_preparation_without_replay() {
    use local_ai_desktop::{native_chat_coordinator::{NativeChatCoordinator, NativeChatWorkerStartRequest}, native_chat_worker::NativeChatWorkerConfig,
        owner_ui_registry::{ModelProfileReference, OwnerAccessMode, OwnerThinkingEffort}, service::NativeChatIngressBinding};
    use std::sync::{Arc, Mutex};
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("service"); let platform = tmp.path().join("platform"); let project = tmp.path().join("owner-files");
    local_ai_host::private_fs::create_directory(&platform).unwrap(); std::fs::create_dir(&project).unwrap();
    let platform = platform.canonicalize().unwrap();
    let calls = Arc::new(Mutex::new(Vec::new())); let captured = calls.clone();
    let factory = Arc::new(move |request:&NativeChatWorkerStartRequest| -> std::io::Result<NativeChatWorkerConfig> {
        captured.lock().unwrap().push(json!({"chat":request.chat,"first":request.first_message,"request":request.initial_request_id,"queue":request.queue_database}));
        Err(std::io::Error::other("Explicit synthetic preparation failure; no model or tool may be invoked"))
    });
    let coordinator = Arc::new(NativeChatCoordinator::new("desktop-one".into(), platform.clone(), factory).unwrap());
    let service = NativeService::bind(&root,"127.0.0.1:0".parse().unwrap()).unwrap().with_owner_registry(&platform,"desktop-one").unwrap()
        .with_chat_ingress(NativeChatIngressBinding{coordinator,initial_agent_id:"D1".into(),initial_model:ModelProfileReference{profile_id:"synthetic-not-invoked".into(),context_tokens:65536,manifest_sha256:Some(local_ai_core::Sha256Digest::hash(b"synthetic-not-invoked"))},general_working_directory:project.clone(),owner_iana_zone:"America/Phoenix".into(),initial_access:OwnerAccessMode::Limited,initial_thinking:OwnerThinkingEffort::High,connection_id:"synthetic-not-invoked".into(),owner_library:None,runtime_roster:None}).unwrap();
    let server = Running{descriptor:service.descriptor().clone(),token:service.owner_token().to_owned(),worker:Some(thread::spawn(move||service.serve().unwrap()))};
    let id = uuid::Uuid::new_v4().to_string();
    assert_eq!(server.call("GET","/api/connector",None).1["schedules_available"],true);
    let (status, value) = server.call("POST","/api/schedules",Some(&json!({"id":id,"name":"Clock test","prompt":"An ordinary scheduled prompt","project":"General","trigger":"once","timezone":"UTC","missed":"catch-up","enabled":true,"time":"10:00","date":"2099-12-01"})));
    assert_eq!(status,200,"{value}");
    assert_eq!(server.call("POST","/api/schedules/action",Some(&json!({"id":id,"action":"run"}))).0,200);
    let until=std::time::Instant::now()+Duration::from_secs(15);
    let run = loop {
        let list=server.call("GET","/api/schedules",None).1;
        let run=&list["schedules"][0]["recent_runs"][0];
        if run["status"]=="failed" {break run.clone();}
        assert!(std::time::Instant::now()<until,"Scheduler failed to settle its explicit test failure: {list}");
        thread::sleep(Duration::from_millis(50));
    };
    let run_id=run["id"].as_str().unwrap();
    let captured=calls.lock().unwrap();assert_eq!(captured.len(),1);assert_eq!(captured[0]["chat"]["id"],run_id);
    assert_eq!(captured[0]["request"],run_id);assert_eq!(captured[0]["first"]["durable_authorized"],false);
    assert_eq!(captured[0]["chat"]["target"]["kind"],"general");drop(captured);
    let registry=server.call("GET","/api/native/owner",None).1;assert_eq!(registry["chats"].as_array().unwrap().len(),1);
    let (status, queue)=server.call("POST","/api/prompt-queue",Some(&json!({"action":"list","chat_id":run_id})));
    assert_eq!(status,200,"{queue}");assert_eq!(queue["prompt_queue"].as_array().unwrap().len(),1);
    let core=platform.join("tool-runtime/chats").join(registry["chats"][0]["conversation_id"].as_str().unwrap()).join("core");
    assert!(!core.exists(),"Preparation failure cannot create a model task");
    // Waiting through another tick is a bounded scheduler observation, not an owner task cutoff.
    thread::sleep(Duration::from_millis(1150));assert_eq!(calls.lock().unwrap().len(),1);
}

impl Running {
    #[cfg(any(windows,all(target_os="linux",feature="native-attached-inference")))]
    fn with_upload_runtime(root:&Path,platform:&Path,working:&Path,calls:std::sync::Arc<std::sync::atomic::AtomicUsize>)->Self {
        use local_ai_desktop::{native_chat_coordinator::{NativeChatCoordinator,NativeChatWorkerStartRequest},native_chat_worker::NativeChatWorkerConfig,
            owner_ui_registry::{ModelProfileReference,OwnerAccessMode,OwnerThinkingEffort},service::NativeChatIngressBinding};
        let factory=std::sync::Arc::new(move|_:&NativeChatWorkerStartRequest|->std::io::Result<NativeChatWorkerConfig>{calls.fetch_add(1,std::sync::atomic::Ordering::SeqCst);Err(std::io::Error::other("Upload tests must not start inference"))});
        let coordinator=std::sync::Arc::new(NativeChatCoordinator::new("desktop-one".into(),platform.canonicalize().unwrap(),factory).unwrap());
        let service=NativeService::bind(root,"127.0.0.1:0".parse().unwrap()).unwrap().with_owner_registry(platform,"desktop-one").unwrap()
            .with_chat_ingress(NativeChatIngressBinding{coordinator,initial_agent_id:"D1".into(),initial_model:ModelProfileReference{profile_id:"synthetic-not-invoked".into(),context_tokens:65536,manifest_sha256:Some(local_ai_core::Sha256Digest::hash(b"synthetic-not-invoked"))},general_working_directory:working.to_owned(),owner_iana_zone:"America/Phoenix".into(),initial_access:OwnerAccessMode::Limited,initial_thinking:OwnerThinkingEffort::High,connection_id:"synthetic-not-invoked".into(),owner_library:None,runtime_roster:None}).unwrap();
        Self{descriptor:service.descriptor().clone(),token:service.owner_token().to_owned(),worker:Some(thread::spawn(move||service.serve().unwrap()))}
    }
    fn with_library(root: &Path, platform: &Path, library: local_ai_desktop::service::NativeOwnerLibraryBinding) -> Self {
        let service = NativeService::bind(root, "127.0.0.1:0".parse().unwrap()).unwrap()
            .with_owner_registry(platform, "desktop-one").unwrap().with_owner_library(library).unwrap();
        let token = service.owner_token().to_owned();
        let descriptor = service.descriptor().clone();
        Self { descriptor, token, worker: Some(thread::spawn(move || service.serve().unwrap())) }
    }
    fn start(root: &Path) -> Self {
        let service = NativeService::bind(root, "127.0.0.1:0".parse().unwrap()).unwrap();
        let token = service.owner_token().to_owned();
        let descriptor = service.descriptor().clone();
        let worker = Some(thread::spawn(move || service.serve().unwrap()));
        Self {
            descriptor,
            token,
            worker,
        }
    }
    fn call(&self, method: &str, route: &str, body: Option<&Value>) -> (u16, Value) {
        call(
            self.descriptor.address,
            Some(&self.token),
            method,
            route,
            &body
                .map(|v| serde_json::to_vec(v).unwrap())
                .unwrap_or_default(),
            "",
        )
    }

    fn with_owner(root: &Path, platform: &Path) -> Self {
        let service = NativeService::bind(root, "127.0.0.1:0".parse().unwrap()).unwrap()
            .with_owner_registry(platform, "desktop-one").unwrap();
        let token = service.owner_token().to_owned();
        let descriptor = service.descriptor().clone();
        let worker = Some(thread::spawn(move || service.serve().unwrap()));
        Self { descriptor, token, worker }
    }
}

#[cfg(any(windows,all(target_os="linux",feature="native-attached-inference")))]
#[test]
fn native_upload_http_streams_chat_bound_files_before_first_message_without_inference() {
    use std::sync::{Arc,atomic::{AtomicUsize,Ordering}};
    let tmp=tempfile::tempdir().unwrap();let platform=tmp.path().join("platform");let working=tmp.path().join("owner-files");
    local_ai_host::private_fs::create_directory(&platform).unwrap();std::fs::create_dir(&working).unwrap();
    let calls=Arc::new(AtomicUsize::new(0));let server=Running::with_upload_runtime(&tmp.path().join("service"),&platform,&working,calls.clone());
    let chat=uuid::Uuid::new_v4().to_string();let upload=uuid::Uuid::new_v4().to_string();
    let prepared=server.call("POST","/api/attachment-chat",Some(&json!({"chat_id":chat,"name":"Owner files","project_id":null,"agent_id":"D1"})));
    assert_eq!(prepared.0,200,"{}",prepared.1);assert_eq!(prepared.1["model_started"],false);
    assert_eq!(prepared.1["message_receipt_resolution_ready"],true);
    let route=format!("/api/chat/{chat}/attachments/{upload}");let body=vec![b'Z';2*1024*1024];
    let (status,_,response)=binary_call(server.descriptor.address,Some(&server.token),"PUT",&format!("{route}?name=notes+caf%C3%A9.txt"),&body,None,"");
    assert_eq!(status,201,"{}",String::from_utf8_lossy(&response));let receipt:Value=serde_json::from_slice(&response).unwrap();
    assert_eq!(receipt["name"],"notes café.txt");assert_eq!(receipt["sha256"],local_ai_core::Sha256Digest::hash(&body).to_string());
    assert_eq!(server.call("GET",&format!("/api/chat/{chat}"),None).1["pending_attachments"][0],receipt);
    let (status,headers,download)=binary_call(server.descriptor.address,Some(&server.token),"GET",&route,b"",None,"");
    assert_eq!(status,200);assert_eq!(download,body);assert!(headers.contains("Content-Type: application/octet-stream"));
    assert!(headers.contains("filename*=UTF-8''"));assert!(headers.contains("X-Local-AI-SHA256:"));
    assert_eq!(binary_call(server.descriptor.address,Some(&server.token),"GET",&format!("{route}/preview"),b"",None,"").0,415);
    let other=uuid::Uuid::new_v4().to_string();assert_eq!(server.call("POST","/api/attachment-chat",Some(&json!({"chat_id":other,"name":"Other","project_id":null}))).0,200);
    assert_eq!(binary_call(server.descriptor.address,Some(&server.token),"GET",&format!("/api/chat/{other}/attachments/{upload}"),b"",None,"").0,404);
    let image=uuid::Uuid::new_v4().to_string();let image_route=format!("/api/chat/{chat}/attachments/{image}");let png=b"\x89PNG\r\n\x1a\ncontainer-test";
    assert_eq!(binary_call(server.descriptor.address,Some(&server.token),"PUT",&format!("{image_route}?name=image.png"),png,None,"").0,201);
    let (status,headers,bytes)=binary_call(server.descriptor.address,Some(&server.token),"GET",&format!("{image_route}/preview"),b"",None,"");
    assert_eq!(status,200);assert_eq!(bytes,png);assert!(headers.contains("Content-Type: image/png"));
    assert_eq!(binary_call(server.descriptor.address,Some(&server.token),"DELETE",&route,b"",None,"").0,200);
    assert_eq!(binary_call(server.descriptor.address,Some(&server.token),"GET",&route,b"",None,"").0,404);
    assert_eq!(binary_call(server.descriptor.address,Some(&server.token),"PUT",&format!("{route}?name=notes+caf%C3%A9.txt"),b"retry",None,"").0,422);
    let cid=prepared.1["conversation_id"].as_str().unwrap();let root=platform.join("tool-runtime/chats").join(cid);
    assert!(!root.join("core").exists());assert!(!root.join("owner-inputs").exists());assert_eq!(std::fs::read_dir(&working).unwrap().count(),0);
    assert_eq!(calls.load(Ordering::SeqCst),0);assert_eq!(server.call("GET","/api/connector",None).1["attachments_available"],true);
    assert_eq!(server.call("GET",&format!("/api/chat/{chat}"),None).1["attachments_available"],true);
    let selected=server.call("GET",&format!("/api/chat/{chat}"),None).1["native_agent_selection"].clone();
    assert_eq!(selected["id"],"D1");assert_eq!(selected["configured"],true);
    assert_eq!(selected["model"]["profile_id"],"synthetic-not-invoked");
}

#[cfg(any(windows,all(target_os="linux",feature="native-attached-inference")))]
#[test]
fn native_upload_http_rejects_unauthorized_incomplete_and_oversized_bodies_without_receipts() {
    use std::sync::{Arc,atomic::{AtomicUsize,Ordering}};
    let tmp=tempfile::tempdir().unwrap();let platform=tmp.path().join("platform");let working=tmp.path().join("owner-files");
    local_ai_host::private_fs::create_directory(&platform).unwrap();std::fs::create_dir(&working).unwrap();
    let calls=Arc::new(AtomicUsize::new(0));let server=Running::with_upload_runtime(&tmp.path().join("service"),&platform,&working,calls.clone());
    let chat=uuid::Uuid::new_v4().to_string();let upload=uuid::Uuid::new_v4().to_string();let route=format!("/api/chat/{chat}/attachments/{upload}");
    assert_eq!(server.call("POST","/api/attachment-chat",Some(&json!({"chat_id":chat,"name":"Upload rejection","project_id":null}))).0,200);
    let put=format!("{route}?name=input.txt");
    assert_eq!(binary_call(server.descriptor.address,None,"PUT",&put,b"x",None,"").0,401);
    assert_eq!(binary_call(server.descriptor.address,Some(&server.token),"PUT",&put,b"x",None,"Origin: https://untrusted.example\r\n").0,403);
    assert_eq!(binary_call(server.descriptor.address,Some(&server.token),"PUT",&put,b"",Some(64*1024*1024+1),"").0,413);
    assert_eq!(binary_call(server.descriptor.address,Some(&server.token),"PUT",&put,b"short",Some(100),"").0,422);
    assert_eq!(binary_call(server.descriptor.address,Some(&server.token),"GET",&route,b"",None,"").0,404);
    assert_eq!(binary_call(server.descriptor.address,Some(&server.token),"PUT",&put,b"correct",None,"").0,201);
    assert_eq!(binary_call(server.descriptor.address,Some(&server.token),"PUT",&format!("{route}?name=other.txt"),b"correct",None,"").0,422);
    assert_eq!(calls.load(Ordering::SeqCst),0);
}

#[cfg(any(windows,all(target_os="linux",feature="native-attached-inference")))]
#[test]
fn native_attachment_message_admission_preserves_raw_prompt_and_request_bound_files_after_failed_preparation() {
    use std::sync::{Arc,atomic::{AtomicUsize,Ordering}};
    let tmp=tempfile::tempdir().unwrap();let platform=tmp.path().join("platform");let working=tmp.path().join("owner-files");
    local_ai_host::private_fs::create_directory(&platform).unwrap();std::fs::create_dir(&working).unwrap();
    let calls=Arc::new(AtomicUsize::new(0));let server=Running::with_upload_runtime(&tmp.path().join("service"),&platform,&working,calls.clone());
    let chat=uuid::Uuid::new_v4().to_string();let upload=uuid::Uuid::new_v4().to_string();
    let prepared=server.call("POST","/api/attachment-chat",Some(&json!({"chat_id":chat,"name":"New chat","project_id":null})));
    assert_eq!(prepared.0,200);let cid=prepared.1["conversation_id"].as_str().unwrap();let root=platform.join("tool-runtime/chats").join(cid);
    let route=format!("/api/chat/{chat}/attachments/{upload}");
    assert_eq!(binary_call(server.descriptor.address,Some(&server.token),"PUT",&format!("{route}?name=owner.txt"),b"owner data",None,"").0,201);
    let id=uuid::Uuid::new_v4().to_string();let raw="\r\n  Read the attached Ω document.\n";
    let request=json!({"chat_id":chat,"id":id,"text":raw,"attachments":[upload],"create_goal":false,"thinking_effort":"high"});
    let result=server.call("POST","/api/messages",Some(&request));assert_eq!(result.0,200,"{}",result.1);
    assert_eq!(result.1["accepted"],true);assert!(result.1["worker_start_error"].is_string());
    assert_eq!(calls.load(Ordering::SeqCst),1);
    let registry=local_ai_desktop::owner_ui_registry::OwnerUiRegistry::open(&tmp.path().join("service/owner-ui"),&platform,"desktop-one").unwrap();
    let saved=registry.chat(&chat).unwrap();
    assert_eq!(saved.name,"Read the attached Ω document.");
    let accepted=local_ai_desktop::native_prompt_inbox::accepted_owner_prompt(&root,&saved,&id).unwrap().unwrap();
    assert_eq!(accepted.prompt.text,raw);assert_eq!(accepted.prompt.attachments,vec![upload.clone()]);assert!(!accepted.durable_authorized);
    let store=local_ai_desktop::native_attachments::AttachmentStore::open(&root,&saved).unwrap();
    let receipt=store.published_for(&id,&accepted.prompt.attachments).unwrap();assert_eq!(receipt.len(),1);
    assert_eq!(std::fs::read(root.join("owner-inputs").join(&receipt[0].path)).unwrap(),b"owner data");
    assert!(store.published_for(&uuid::Uuid::new_v4().to_string(),&accepted.prompt.attachments).is_err());
    assert_eq!(binary_call(server.descriptor.address,Some(&server.token),"DELETE",&route,b"",None,"").0,409);
    let conflict=json!({"chat_id":chat,"id":id,"text":"Changed request","attachments":[],"create_goal":false,"thinking_effort":"high"});
    assert_eq!(server.call("POST","/api/messages",Some(&conflict)).0,409);
    assert!(!root.join("core").exists());assert_eq!(std::fs::read_dir(&working).unwrap().count(),0);
}

fn binary_call(address:SocketAddr,token:Option<&str>,method:&str,route:&str,body:&[u8],declared:Option<usize>,extra:&str)->(u16,String,Vec<u8>){
    let mut client=TcpStream::connect(address).unwrap();client.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let auth=token.map_or(String::new(),|token|format!("Authorization: Bearer {token}\r\n"));
    let mime=if method=="PUT"{"application/octet-stream"}else{"application/json"};
    let header=format!("{method} {route} HTTP/1.1\r\nHost: {address}\r\n{auth}Content-Type: {mime}\r\nContent-Length: {}\r\n{extra}\r\n",declared.unwrap_or(body.len()));
    client.write_all(header.as_bytes()).unwrap();client.write_all(body).unwrap();client.shutdown(Shutdown::Write).unwrap();
    let mut response=Vec::new();if let Err(error)=client.read_to_end(&mut response){assert!(matches!(error.kind(),std::io::ErrorKind::ConnectionReset|std::io::ErrorKind::ConnectionAborted));}
    let split=response.windows(4).position(|bytes|bytes==b"\r\n\r\n").expect("Complete response headers");
    let headers=String::from_utf8(response[..split].to_vec()).unwrap();let status=headers.split_whitespace().nth(1).unwrap().parse().unwrap();
    let length:usize=headers.lines().find_map(|line|line.strip_prefix("Content-Length: ")).unwrap().parse().unwrap();
    let body=response[split+4..].to_vec();assert_eq!(body.len(),length);(status,headers,body)
}

#[test]
fn native_memory_settings_use_the_agent_library_preserve_scope_and_survive_restart() {
    use local_ai_desktop::{owner_ui_registry::{NewProject, OwnerUiRegistry}, persistent_memory::{Store, Kind}, service::NativeOwnerLibraryBinding};
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("service");
    let platform = temp.path().join("platform");
    let library = temp.path().join("shared-library");
    let project = temp.path().join("owner-files");
    for path in [&platform, &library, &project] { local_ai_host::private_fs::create_directory(path).unwrap(); }
    std::fs::write(project.join("keep.txt"), "Owner data").unwrap();
    {
        let server = Running::with_owner(&root, &platform);
        assert_eq!(server.call("GET", "/api/library", None).0, 503);
        assert_eq!(server.call("GET", "/api/connector", None).1["shared_memory_available"], false);
    }
    let source;
    {
        let mut registry = OwnerUiRegistry::open(&root.join("owner-ui"), &platform, "desktop-one").unwrap();
        source = registry.create_project(NewProject{id:"friendly-project".into(), name:"Display name".into(),
            host_id:"desktop-one".into(), root:project.clone(), source_project_id:None}).unwrap().source_project_id;
    }
    let binding = NativeOwnerLibraryBinding { root: library.canonicalize().unwrap(), short_references:true,
        project_scopes: [("General".into(), "General".into()), (source.to_string(), "original project café".into())].into() };
    let personal;
    let knowledge;
    {
        let server = Running::with_library(&root, &platform, binding.clone());
        let connector = server.call("GET", "/api/connector", None).1;
        assert_eq!(connector["shared_memory_available"], true);
        assert_eq!(connector["platform_ready"], false, "One connected route is not full qualification");
        let request = json!({"action":"save","kind":"personal","project":"ignored-personal-project","text":"Prefers amber icons","request_id":"personal-request"});
        let (status, saved) = server.call("POST", "/api/library", Some(&request));
        assert_eq!(status, 200, "{saved}");
        personal = saved["saved"][0].clone();
        assert!(personal["id"].as_str().unwrap().starts_with('P'));
        assert_eq!(server.call("POST", "/api/library", Some(&request)).1, saved, "Retry must not add a second fact");
        let (status, saved) = server.call("POST", "/api/library", Some(&json!({"action":"save","kind":"knowledge","project":"friendly-project","text":"A verified project finding","sources":["https://example.invalid/fixture"],"request_id":"knowledge-request"})));
        assert_eq!(status, 200, "{saved}");
        knowledge = saved["saved"][0].clone();
        assert_eq!(saved["project"], "original project café");
        assert_eq!(server.call("GET", "/api/library?kind=knowledge&project=other", None).1["saved"], json!([]));
        assert_eq!(server.call("GET", "/api/library?kind=knowledge&project=original+project+caf%C3%A9", None).1["saved"][0], knowledge);
        let (status, edited) = server.call("POST", "/api/memory", Some(&json!({"action":"edit","id":personal["id"],"revision":personal["revision"],"text":"Prefers orange and blue icons","request_id":"personal-edit"})));
        assert_eq!(status, 200, "{edited}");
        assert_eq!(edited["saved"][0]["revision"], 2);
        assert_eq!(server.call("POST", "/api/memory", Some(&json!({"action":"edit","id":personal["id"],"revision":1,"text":"stale","request_id":"stale-edit"}))).0, 409);
        assert_eq!(server.call("GET", "/api/library?kind=personal&project=unrelated", None).1["saved"][0]["text"], "Prefers orange and blue icons");
        // Existing agent readers see the same canonical records and short IDs.
        let store = Store::open_with_short_references(&binding.root, true).unwrap();
        let entries = store.list("original project café", Some(&Kind::Knowledge), false).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(store.public_id(&entries[0]).unwrap(), knowledge["id"].as_str().unwrap());
        assert_eq!(store.list("other-agent-project", Some(&Kind::Personal), false).unwrap()[0].text, "Prefers orange and blue icons");
        drop(store);
        assert_eq!(server.call("GET", "/api/library?project=a&project=b", None).0, 400);
        assert_eq!(server.call("GET", "/api/library?project=%FF", None).0, 400);
        assert_eq!(server.call("POST", "/api/library", Some(&json!({"action":"import_legacy","root":project}))).0, 422);
        assert_eq!(server.call("POST", "/api/library", Some(&json!({"action":"save","root":project,"text":"no"}))).0, 422);
        assert_eq!(server.call("POST", "/api/memory", Some(&json!({"action":"list","kind":"knowledge"}))).0, 422);
        assert_eq!(call(server.descriptor.address, None, "GET", "/api/library", b"", "").0, 401);
        assert_eq!(call(server.descriptor.address, Some(&server.token), "GET", "/api/library", b"", "Origin: https://untrusted.example\r\n").0, 403);
        assert_eq!(server.call("POST", "/api/native/owner", Some(&json!({"action":"project_retire","id":"friendly-project","revision":1}))).0, 200);
        assert_eq!(server.call("GET", "/api/library?kind=knowledge&project=friendly-project", None).1["saved"][0], knowledge);
        assert_eq!(std::fs::read(project.join("keep.txt")).unwrap(), b"Owner data");
        assert!(!platform.join("tool-runtime").exists(), "Owner Settings must not start model/Core work");
    }
    {
        let server = Running::with_library(&root, &platform, binding.clone());
        let saved = server.call("GET", "/api/library?kind=knowledge&project=original+project+caf%C3%A9", None).1;
        assert_eq!(saved["saved"][0], knowledge);
        let (status, forgotten) = server.call("POST", "/api/library", Some(&json!({"action":"forget","kind":"knowledge","project":"friendly-project","id":knowledge["id"],"revision":knowledge["revision"],"request_id":"forget-knowledge"})));
        assert_eq!(status, 200, "{forgotten}");
        assert_eq!(forgotten["saved"], json!([]));
        let store = Store::open_with_short_references(&binding.root, true).unwrap();
        assert!(store.list("original project café", Some(&Kind::Knowledge), false).unwrap().is_empty());
        assert_eq!(store.list("original project café", Some(&Kind::Knowledge), true).unwrap().len(), 1, "Forget retains revision/tombstone history");
    }
}

#[test]
fn native_activity_http_uses_verified_chat_receipts_and_rechecks_deletion() {
    use local_ai_core::{MessageId, ModelTurnId, SessionId, TaskId, ToolCallProposal, WorkbenchId};
    use local_ai_desktop::{native_activity::{ActivityScope, NativeActivityStore}, owner_ui_registry::{NewChat, OwnerUiRegistry, SelectTarget}};
    use std::sync::Arc;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("service");
    let platform = temp.path().join("platform");
    let project = temp.path().join("project");
    for path in [&root, &platform, &project] { local_ai_host::private_fs::create_directory(path).unwrap(); }
    let metadata = root.join("owner-ui");
    local_ai_host::private_fs::create_directory(&metadata).unwrap();
    let mut registry = OwnerUiRegistry::open(&metadata, &platform, "desktop-one").unwrap();
    let chat = registry.create_chat(NewChat {id:"activity-chat".into(), name:"Actual activity".into(), host_id:"desktop-one".into(), agent_id:"D1".into(), target:SelectTarget::General(project.clone()), model:None, conversation_id:None, created_ms:1000}).unwrap();
    let chat_root = registry.chat_resource_root(&chat.id).unwrap();
    for path in [platform.join("tool-runtime"), platform.join("tool-runtime/chats"), chat_root.clone()] {
        local_ai_host::private_fs::create_directory(&path).unwrap();
    }
    let evidence = local_ai_store::EvidenceStore::open(chat_root.join("evidence")).unwrap();
    let scope = ActivityScope {host_id:chat.host_id.clone(), agent_id:chat.agent_id.clone(), conversation_id:chat.conversation_id, session_id:SessionId::new(), task_id:TaskId::new(), workbench_id:WorkbenchId::new()};
    let activity = Arc::new(NativeActivityStore::open(&chat_root, scope.clone(), &evidence).unwrap());
    let proposal = ToolCallProposal {call_id:MessageId::new(),name:"skill".into(),arguments:json!({"operation":"inspect"})};
    let turn = Some(ModelTurnId::new());
    let ordinal = activity.started(&proposal, turn, 1001).unwrap();
    let receipt = evidence.put_bytes(&serde_json::to_vec(&json!({"version":1,"model_proposal":proposal,"model_turn_id":turn,"disposition":{"kind":"controller_result","result":{"status":"loaded","name":"example"}}})).unwrap()).unwrap();
    activity.controller_exchange(&proposal, turn, receipt.sha256, 1002).unwrap();
    drop(registry);
    let service = NativeService::bind(&root,"127.0.0.1:0".parse().unwrap()).unwrap().with_owner_registry(&platform,"desktop-one").unwrap();
    assert!(service.register_chat_activity("unknown", activity.clone()).is_err());
    let other = temp.path().join("other-chat");
    local_ai_host::private_fs::create_directory(&other).unwrap();
    let misplaced = Arc::new(NativeActivityStore::open(&other, scope, &evidence).unwrap());
    assert!(service.register_chat_activity(&chat.id, misplaced).is_err());
    let activity_registry = service.chat_activity_registry().unwrap();
    let token = service.owner_token().to_owned();
    let descriptor = service.descriptor().clone();
    let server = Running {descriptor,token,worker:Some(thread::spawn(move ||service.serve().unwrap()))};
    let query = json!({"action":"history","chat_id":chat.id,"before":null,"limit":30});
    assert_eq!(server.call("POST","/api/native/activity",Some(&query)).0,503);
    activity_registry.register(&chat.id,activity.clone()).unwrap();
    let detail_native=server.call("POST","/api/native/activity",Some(&json!({"action":"detail","chat_id":chat.id,"ordinal":ordinal})));
    let detail_get=server.call("GET",&format!("/api/chat/{}/activity/{ordinal}",chat.id),None);assert_eq!(detail_get.0,200);let mut projected=detail_get.1.clone();assert_eq!(projected["ordinal"],ordinal);projected.as_object_mut().unwrap().remove("ordinal");assert_eq!(projected,detail_native.1);
    assert_eq!(server.call("GET",&format!("/api/chat/{}/activity/0",chat.id),None).0,400);
    assert_eq!(server.call("GET",&format!("/api/chat/{}/live?debug_thinking=1",chat.id),None).0,200);
    let body = serde_json::to_vec(&query).unwrap();
    assert_eq!(call(server.descriptor.address,None,"POST","/api/native/activity",&body,"").0,401);
    assert_eq!(call(server.descriptor.address,Some(&server.token),"POST","/api/native/activity",&body,"Origin: https://untrusted.example\r\n").0,403);
    let (status, history) = server.call("POST","/api/native/activity",Some(&query));
    assert_eq!(status,200,"{history}");
    assert_eq!(history["events"].as_array().unwrap().len(),1);
    assert_eq!(history["events"][0]["status"],"loaded");
    assert_eq!(server.call("POST","/api/native/activity",Some(&json!({"action":"detail","chat_id":chat.id,"ordinal":ordinal}))).0,200);
    assert_eq!(server.call("POST","/api/native/activity",Some(&json!({"action":"history","chat_id":chat.id,"before":null,"limit":30,"root":other}))).0,422);
    let phase = activity.begin_phase("research",None).unwrap();
    assert_eq!(server.call("POST","/api/native/activity",Some(&json!({"action":"phase","chat_id":chat.id}))).1["phase"]["activity"],"research");
    drop(phase);
    assert_eq!(server.call("POST","/api/native/activity",Some(&json!({"action":"phase","chat_id":chat.id}))).1["phase"],Value::Null);
    assert_eq!(server.call("POST","/api/native/owner",Some(&json!({"action":"chat_delete","id":chat.id,"revision":chat.revision}))).0,200);
    assert_eq!(server.call("POST","/api/native/activity",Some(&query)).0,404);
    assert!(activity_registry.register(&chat.id,activity.clone()).is_err());
    assert!(evidence.object_path(receipt.sha256).exists(),"Deleting metadata must not erase retained evidence");
    drop(server);
}

#[test]
fn native_owner_http_metadata_survives_restart_without_creating_goals_or_deleting_owner_files() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("service");
    let platform = temp.path().join("platform");
    let project = temp.path().join("owner project café");
    local_ai_host::private_fs::create_directory(&platform).unwrap();
    std::fs::create_dir(&project).unwrap();
    std::fs::write(project.join("owner.txt"), "preserve me").unwrap();
    let general_id;
    {
        let server = Running::with_owner(&root, &platform);
        let (status, empty) = server.call("GET", "/api/native/owner", None);
        assert_eq!(status, 200);
        assert_eq!(empty["chats"], json!([]));
        let request = json!({"action":"project_create","id":"owner-project","name":"Owner project","root":project});
        let (status, saved) = server.call("POST", "/api/native/owner", Some(&request));
        assert_eq!(status, 200, "{saved}");
        assert_eq!(saved["project"]["revision"], 1);
        let (status, chat) = server.call("POST", "/api/native/owner", Some(&json!({
            "action":"chat_create","id":"general-chat","name":"General work","agent_id":"D1",
            "target":{"kind":"general","working_directory":project},
        })));
        assert_eq!(status, 200, "{chat}");
        assert_eq!(chat["chat"]["target"]["kind"], "general");
        assert_eq!(chat["chat"]["core_binding"], Value::Null);
        general_id = chat["chat"]["conversation_id"].clone();
        assert_eq!(std::fs::read_dir(&platform).unwrap().count(), 0,
            "Metadata creation must not initialize goals, messages, workbenches or tool directories");
        let (status, renamed) = server.call("POST", "/api/native/owner", Some(&json!({
            "action":"chat_rename","id":"general-chat","revision":1,"name":"Saved name",
        })));
        assert_eq!(status, 200);
        assert_eq!(renamed["chat"]["revision"], 2);
        assert_eq!(server.call("POST", "/api/native/owner", Some(&json!({
            "action":"chat_rename","id":"general-chat","revision":1,"name":"Stale edit",
        }))).0, 409);
    }
    {
        let server = Running::with_owner(&root, &platform);
        let saved = server.call("GET", "/api/native/owner", None).1;
        assert_eq!(saved["chats"][0]["name"], "Saved name");
        assert_eq!(saved["chats"][0]["conversation_id"], general_id);
        let (status, removed) = server.call("POST", "/api/native/owner", Some(&json!({
            "action":"chat_delete","id":"general-chat","revision":2,
        })));
        assert_eq!(status, 200, "{removed}");
        assert_eq!(removed["cleanup_completed"], false);
        assert_eq!(removed["cleanup"]["owner_project_files_deleted"], false);
        assert_eq!(removed["cleanup"]["conversation_id"], general_id);
        assert_eq!(server.call("GET", "/api/native/owner", None).1["chats"], json!([]));
        assert_eq!(server.call("POST", "/api/native/owner", Some(&json!({
            "action":"chat_create","id":"general-chat","name":"Resurrected","agent_id":"D1",
            "target":{"kind":"general","working_directory":project},
        }))).0, 409);
        assert_eq!(std::fs::read(project.join("owner.txt")).unwrap(), b"preserve me");
        assert_eq!(std::fs::read_dir(&platform).unwrap().count(), 0);
    }
}

#[test]
fn native_owner_metadata_rejects_unauthenticated_cross_origin_and_unknown_mutations_without_effects() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("service");
    let platform = temp.path().join("platform");
    local_ai_host::private_fs::create_directory(&platform).unwrap();
    let server = Running::with_owner(&root, &platform);
    let body = serde_json::to_vec(&json!({"action":"project_create","id":"unwanted","name":"Unwanted","root":temp.path()})).unwrap();
    assert_eq!(call(server.descriptor.address, None, "POST", "/api/native/owner", &body, "").0, 401);
    assert_eq!(call(server.descriptor.address, Some(&server.token), "POST", "/api/native/owner", &body, "Origin: https://another.example\r\n").0, 403);
    assert_eq!(server.call("POST", "/api/native/owner", Some(&json!({"action":"snapshot","extra":"must reject"}))).0, 422);
    assert_eq!(server.call("POST", "/api/native/owner", Some(&json!({"action":"start_goal"}))).0, 422);
    let saved = server.call("GET", "/api/native/owner", None).1;
    assert_eq!(saved["projects"], json!([]));
    assert_eq!(saved["chats"], json!([]));
    assert!(!saved.to_string().contains(&server.token));
}

#[test]
fn native_explicit_exit_is_private_and_instance_bound_without_blocking_a_new_owner_start() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("service");
    let first = Running::start(&root);
    let first_instance = first.descriptor.instance_id.clone();
    let token = first.token.clone();
    assert_eq!(first.call("POST", "/api/native/exit", Some(&json!({"extra":true}))).0, 422);
    assert_eq!(call(first.descriptor.address, None, "POST", "/api/native/exit", b"{}", "").0, 401);
    assert!(!root.join("native-service-exit.json").exists());
    // Both windows observe the same service; reading does not request an exit.
    assert_eq!(first.call("GET", "/api/native/status", None).1["exiting"], false);
    assert!(!root.join("native-service-exit.json").exists());
    drop(first);
    let retained_bytes = std::fs::read(root.join("native-service-exit.json")).unwrap();
    let retained: local_ai_desktop::service::ServiceExitRecord = serde_json::from_slice(&retained_bytes).unwrap();
    assert_eq!(retained.instance_id, first_instance);
    assert_eq!(retained.service, "local-ai-native-desktop-candidate");
    assert_eq!(retained.protocol_version, 1);
    assert!(retained.requested_at_ms > 0);
    assert!(!String::from_utf8(retained_bytes).unwrap().contains(&token));
    assert!(local_ai_host::private_fs::is_owner_private(&root.join("native-service-exit.json")).unwrap());
    let second = Running::start(&root);
    assert_ne!(second.descriptor.instance_id, retained.instance_id);
    assert_eq!(second.call("GET", "/api/native/status", None).1["exiting"], false);
    // The old marker records old owner intent; it is not a startup veto.
    let after: local_ai_desktop::service::ServiceExitRecord = serde_json::from_slice(
        &std::fs::read(root.join("native-service-exit.json")).unwrap()).unwrap();
    assert_eq!(after, retained);
}

#[test]
fn native_owner_status_reports_verified_bindings_only_to_authenticated_clients() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("service");
    let platform = temp.path().join("platform");
    local_ai_host::private_fs::create_directory(&platform).unwrap();
    let running = Running::with_owner(&root, &platform);
    assert_eq!(call(running.descriptor.address, None, "GET", "/api/native/status", b"", "").0, 401);
    let (status, body) = running.call("GET", "/api/native/status", None);
    assert_eq!(status, 200);
    assert_eq!(body["bindings"]["service_state_root"], serde_json::to_value(root.canonicalize().unwrap()).unwrap());
    assert_eq!(body["bindings"]["platform_state_root"], serde_json::to_value(platform.canonicalize().unwrap()).unwrap());
    assert_eq!(body["bindings"]["execution_host_id"], "desktop-one");
    assert_eq!(body["bindings"]["assets_root"], Value::Null);
    assert_eq!(body["platform_ready"], false);
    assert_eq!(body["inference_started"], false);
    assert!(!body.to_string().contains(&running.token));
}

#[test]
fn native_owner_preferences_persist_without_starting_work_and_reject_stale_or_invalid_edits() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("service");
    let platform = temp.path().join("platform");
    let working = temp.path().join("owner general directory");
    local_ai_host::private_fs::create_directory(&platform).unwrap();
    std::fs::create_dir(&working).unwrap();
    let conversation;
    {
        let server = Running::with_owner(&root, &platform);
        let (status, saved) = server.call("POST", "/api/native/owner", Some(&json!({
            "action":"chat_create","id":"owner-preferences","name":"Owner preferences","agent_id":"D1",
            "target":{"kind":"general","working_directory":working},
        })));
        assert_eq!(status, 200);
        assert!(saved["chat"].get("preferences").is_none(), "Historical records retain their omitted inheritance default");
        conversation = saved["chat"]["conversation_id"].clone();
        let (status, updated) = server.call("POST", "/api/native/owner", Some(&json!({
            "action":"chat_preferences","id":"owner-preferences","revision":1,
            "preferences":{"access":"full","thinking_effort":"high"},
        })));
        assert_eq!(status, 200, "{updated}");
        assert_eq!(updated["applies_at"], "next_safe_boundary");
        assert_eq!(updated["chat"]["preferences"]["access"], "full");
        assert_eq!(updated["chat"]["revision"], 2);
        assert_eq!(updated["chat"]["conversation_id"], conversation);
        for (revision, preferences, expected) in [
            (1, json!({"access":"limited"}), 409),
            (2, json!({"access":"admin"}), 422),
            (2, json!({"thinking_effort":"unbounded"}), 422),
            (2, json!({"extra":"must reject"}), 422),
        ] {
            assert_eq!(server.call("POST", "/api/native/owner", Some(&json!({
                "action":"chat_preferences","id":"owner-preferences","revision":revision,
                "preferences":preferences,
            }))).0, expected);
        }
        assert_eq!(std::fs::read_dir(&platform).unwrap().count(), 0);
        assert_eq!(std::fs::read_dir(&working).unwrap().count(), 0);
    }
    let server = Running::with_owner(&root, &platform);
    let saved = server.call("GET", "/api/native/owner", None).1;
    assert_eq!(saved["chats"][0]["preferences"], json!({"access":"full","thinking_effort":"high"}));
    assert_eq!(saved["chats"][0]["conversation_id"], conversation);
    let (status, inherited) = server.call("POST", "/api/native/owner", Some(&json!({
        "action":"chat_preferences","id":"owner-preferences","revision":2,"preferences":{},
    })));
    assert_eq!(status, 200);
    assert_eq!(inherited["chat"]["preferences"], json!({}));
    let (status, compatible) = server.call("POST", "/api/native/owner", Some(&json!({
        "action":"chat_preferences","id":"owner-preferences","revision":3,
        "preferences":{"access":"limited","thinking_effort":"max"},
    })));
    assert_eq!(status, 200);
    assert_eq!(compatible["chat"]["preferences"], json!({"access":"limited","thinking_effort":"xhigh"}));
    assert_eq!(std::fs::read_dir(&platform).unwrap().count(), 0);
}

impl Drop for Running {
    fn drop(&mut self) {
        if self.worker.is_none() {return;}
        let _ = self.call("POST", "/api/native/exit", Some(&json!({})));
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn raw(address: SocketAddr, request: &[u8]) -> (u16, Value) {
    let mut client = TcpStream::connect_timeout(&address, Duration::from_secs(5)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    client.write_all(request).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    decode(&mut client)
}

fn decode(client: &mut TcpStream) -> (u16, Value) {
    let mut response = Vec::new();
    // A rejected unconsumed body may cause a TCP reset after the response.
    // The complete Content-Length response is still required below.
    if let Err(error) = client.read_to_end(&mut response) {
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
        ));
    }
    let split = response.windows(4).position(|p| p == b"\r\n\r\n").unwrap();
    let headers = std::str::from_utf8(&response[..split]).unwrap();
    let status = headers.split_whitespace().nth(1).unwrap().parse().unwrap();
    let length: usize = headers
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .unwrap()
        .parse()
        .unwrap();
    assert!(headers.contains("Connection: close"));
    assert!(headers.contains("Cache-Control: no-store"));
    assert!(!headers.contains("Access-Control-Allow-Origin"));
    assert_eq!(response[split + 4..].len(), length);
    (
        status,
        serde_json::from_slice(&response[split + 4..]).unwrap(),
    )
}

fn call(
    address: SocketAddr,
    token: Option<&str>,
    method: &str,
    route: &str,
    body: &[u8],
    extra: &str,
) -> (u16, Value) {
    let auth = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let mut request = format!("{method} {route} HTTP/1.1\r\nHost: {address}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\n{extra}\r\n", body.len()).into_bytes();
    request.extend_from_slice(body);
    raw(address, &request)
}

fn candidate_root(parent: &tempfile::TempDir) -> PathBuf {
    parent.path().join("native state café")
}

#[test]
fn native_service_reuses_state_and_key_without_claiming_full_platform_or_starting_inference() {
    let parent = tempfile::tempdir().unwrap();
    let root = candidate_root(&parent);
    let first = Running::start(&root);
    let (code, health) = call(first.descriptor.address, None, "GET", "/healthz", b"", "");
    assert_eq!(code, 200);
    assert_eq!(health["platform_ready"], false);
    assert!(!health.to_string().contains(&first.token));
    let (code, status) = first.call("GET", "/api/native/status", None);
    assert_eq!(code, 200);
    assert_eq!(status["inference_started"], false);
    assert_eq!(status["execution_os"], std::env::consts::OS);
    assert_eq!(first.call("GET", "/api/connector", None).0, 503);
    let save = json!({"action":"save","agent":{"id":"D1","connection_id":"pc",
        "gpu":"GPU-1","profile":"accepted-fixture","context_tokens":75_776,"role":"manager"}});
    assert_eq!(first.call("POST", "/api/native/agents", Some(&save)).0, 200);
    let key = first.token.clone();
    let instance = first.descriptor.instance_id.clone();
    let metadata: Value =
        serde_json::from_slice(&std::fs::read(root.join("native-service.json")).unwrap()).unwrap();
    assert_eq!(metadata["instance_id"], instance);
    assert!(!metadata.to_string().contains(&key));
    assert!(local_ai_host::private_fs::is_owner_private(&root.join("native-service.key")).unwrap());
    drop(first);
    let second = Running::start(&root);
    assert_eq!(second.token, key);
    assert_ne!(second.descriptor.instance_id, instance);
    let agents = second.call("GET", "/api/native/agents", None).1;
    assert_eq!(agents["agents"].as_array().unwrap().len(), 1);
    assert_eq!(agents["agents"][0]["id"], "D1");
    assert_eq!(agents["agents"][0]["enabled"], false);
}

#[test]
fn native_service_single_owner_survives_window_clients_and_failed_second_start() {
    let parent = tempfile::tempdir().unwrap();
    let root = candidate_root(&parent);
    let running = Running::start(&root);
    assert!(NativeService::bind(&root, "127.0.0.1:0".parse().unwrap()).is_err());
    for _ in 0..3 {
        // Independent windows disconnecting do not own the backend lifetime.
        assert_eq!(running.call("GET", "/api/native/status", None).0, 200);
    }
    assert_eq!(
        running
            .call("POST", "/api/native/exit", Some(&json!({"extra":true})))
            .0,
        422
    );
    assert_eq!(running.call("GET", "/api/native/status", None).0, 200);
}

#[test]
fn authentication_origin_host_and_framing_errors_have_no_state_effects() {
    let parent = tempfile::tempdir().unwrap();
    let root = candidate_root(&parent);
    let running = Running::start(&root);
    let address = running.descriptor.address;
    let body = br#"{"action":"list"}"#;
    for token in [None, Some("bad")] {
        assert_eq!(
            call(address, token, "POST", "/api/native/agents", body, "").0,
            401
        );
    }
    assert_eq!(
        call(
            address,
            Some(&running.token),
            "POST",
            "/api/native/agents",
            body,
            "Origin: http://evil.invalid\r\n"
        )
        .0,
        403
    );
    assert_eq!(
        call(
            address,
            Some(&running.token),
            "POST",
            "/api/native/agents",
            body,
            "Authorization: Bearer duplicate\r\n"
        )
        .0,
        400
    );
    for extra in [
        "Content-Length: 17\r\n",
        "Transfer-Encoding: chunked\r\n",
        "Expect: 100-continue\r\n",
    ] {
        assert_eq!(
            call(
                address,
                Some(&running.token),
                "POST",
                "/api/native/agents",
                body,
                extra
            )
            .0,
            400
        );
    }
    let base = format!(
        "POST /api/native/agents HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\n",
        running.token
    );
    assert_eq!(
        raw(
            address,
            format!("{base}Content-Length: 1048577\r\n\r\n").as_bytes()
        )
        .0,
        413
    );
    assert_eq!(
        raw(
            address,
            format!("{base}Content-Length: 100\r\n\r\n{{\"action\":\"list\"}}").as_bytes()
        )
        .0,
        400
    );
    assert_eq!(
        call(
            address,
            Some(&running.token),
            "POST",
            "/api/native/agents",
            b"[]",
            ""
        )
        .0,
        400
    );
    assert_eq!(
        raw(
            address,
            b"GET /healthz HTTP/1.1\r\nHost: attacker.invalid\r\n\r\n"
        )
        .0,
        421
    );
    assert!(!root.join("agents").exists());
    assert!(!root.join("connectors").exists());
}

#[test]
fn fragmented_request_executes_only_after_complete_body_and_retains_original_json() {
    let parent = tempfile::tempdir().unwrap();
    let root = candidate_root(&parent);
    let running = Running::start(&root);
    let address = running.descriptor.address;
    let body = br#"{"action":"save","connector":{"id":"pc","name":"Native PC","kind":"local","role":"worker","configuration":{}}}"#;
    let headers = format!(
        "POST /api/native/connections HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        running.token,
        body.len()
    );
    let mut client = TcpStream::connect(address).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    client.write_all(headers.as_bytes()).unwrap();
    client.write_all(&body[..body.len() - 1]).unwrap();
    thread::sleep(Duration::from_millis(30));
    assert!(!root.join("connectors").exists());
    client.write_all(&body[body.len() - 1..]).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    assert_eq!(decode(&mut client).0, 200);
    let actual = running.call("GET", "/api/native/connections", None).1;
    let direct =
        local_ai_desktop::connectors::execute(&root.join("connectors"), br#"{"action":"list"}"#)
            .unwrap();
    assert_eq!(actual, direct);
    assert_eq!(actual["connections"][0]["name"], "Native PC");
}

#[test]
fn concurrent_clients_share_native_transactions_and_team_replays_do_not_duplicate() {
    let parent = tempfile::tempdir().unwrap();
    let root = candidate_root(&parent);
    let running = Running::start(&root);
    let team = "a0000000-0000-4000-8000-000000000001";
    let chat = "b0000000-0000-4000-8000-000000000001";
    let create = json!({"action":"create","id":team,"name":"Shared native team",
        "project":"General","folder":"","members":[{"agent_id":"D1","chat_id":chat}]});
    assert_eq!(
        running.call("POST", "/api/native/teams", Some(&create)).0,
        200
    );
    let workers: Vec<_> = (1..=8)
        .map(|n| {
            let address = running.descriptor.address;
            let token = running.token.clone();
            thread::spawn(move || {
                let message = format!("c0000000-0000-4000-8000-{n:012}");
                let body = serde_json::to_vec(&json!({"action":"post","id":team,
                "message_id":message,"text":format!("Item {n}"),"to":["D1"]}))
                .unwrap();
                for _ in 0..2 {
                    let response = call(
                            address,
                            Some(&token),
                            "POST",
                            "/api/native/teams",
                            &body,
                            ""
                        );
                    assert_eq!(response.0, 200, "team post response: {}", response.1);
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    let (status, read) = running.call(
        "POST",
        "/api/native/teams",
        Some(&json!({"action":"read","id":team})),
    );
    assert_eq!(status, 200);
    assert_eq!(read["messages"].as_array().unwrap().len(), 8);
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn forced_process_termination_releases_os_ownership_and_preserves_committed_state() {
    let parent = tempfile::tempdir().unwrap();
    let root = candidate_root(&parent);
    let mut command = Command::new(env!("CARGO_BIN_EXE_local-ai-desktop-backend"));
    command
        .arg("--state-root")
        .arg(&root)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let mut child = ChildGuard(command.spawn().unwrap());
    let mut line = String::new();
    BufReader::new(child.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let descriptor: ServiceDescriptor = serde_json::from_str(&line).unwrap();
    let key = std::fs::read_to_string(root.join("native-service.key")).unwrap();
    assert!(!line.contains(&key));
    let body = br#"{"action":"save","connector":{"id":"pc","name":"Before crash","kind":"local","role":"worker","configuration":{}}}"#;
    assert_eq!(
        call(
            descriptor.address,
            Some(&key),
            "POST",
            "/api/native/connections",
            body,
            ""
        )
        .0,
        200
    );
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    let next = Running::start(&root);
    assert_eq!(next.token, key);
    assert_ne!(next.descriptor.instance_id, descriptor.instance_id);
    assert_eq!(
        next.call("GET", "/api/native/connections", None).1["connections"][0]["name"],
        "Before crash"
    );
}

#[test]
fn startup_rejects_nonlocal_binding_bad_credentials_and_public_or_relative_state() {
    let parent = tempfile::tempdir().unwrap();
    let root = candidate_root(&parent);
    assert!(NativeService::bind(&root, "0.0.0.0:0".parse().unwrap()).is_err());
    assert!(!root.exists());
    assert!(
        NativeService::bind(Path::new("relative-state"), "127.0.0.1:0".parse().unwrap()).is_err()
    );
    let running = Running::start(&root);
    drop(running);
    std::fs::write(root.join("native-service.key"), b"broken").unwrap();
    assert!(NativeService::bind(&root, "127.0.0.1:0".parse().unwrap()).is_err());
    assert_eq!(
        std::fs::read(root.join("native-service.key")).unwrap(),
        b"broken"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let public = parent.path().join("public-state");
        std::fs::create_dir(&public).unwrap();
        std::fs::set_permissions(&public, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(NativeService::bind(&public, "127.0.0.1:0".parse().unwrap()).is_err());
        assert_eq!(
            std::fs::metadata(public).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }
}

#[test]
fn ui_client_state_survives_backend_origin_change_without_creating_chat_authority() {
 let temp=tempfile::tempdir().unwrap();let state=temp.path().join("client-service");let platform=temp.path().join("client-platform");local_ai_host::private_fs::create_directory(&platform).unwrap();
 let packet=json!({"version":1,"main":{"drafts":[{"id":"saved-chat","local_id":"browser-local","local_only":false,"project":"native:project","text":"unsent owner draft","edited_at_ms":123}],"view":{"project":"native:project","selected_chats":[["native:project","saved-chat"]],"page":"chat","tab":"main-tab","work_width":360.0,"work_collapsed":false,"focus":false}},"team":null});
 let first;
 {let server=Running::with_owner(&state,&platform);first=server.descriptor.address;
  assert_eq!(server.call("GET","/api/native/status",None).1["client_state_available"],true);
  assert_eq!(server.call("GET","/api/native/client-state",None).1,json!({"revision":0,"packet":null}));
  let request=json!({"expected_revision":0,"packet":packet});
  assert_eq!(server.call("POST","/api/native/client-state",Some(&request)).0,200);
  let stale=server.call("POST","/api/native/client-state",Some(&request));assert_eq!(stale.0,409);assert_eq!(stale.1["current"]["packet"],packet);
  let mut missing=packet.clone();missing.as_object_mut().unwrap().remove("team");assert_eq!(server.call("POST","/api/native/client-state",Some(&json!({"expected_revision":1,"packet":missing}))).0,422);
  let mut invalid=packet.clone();invalid["token"]=json!("excluded");assert_eq!(server.call("POST","/api/native/client-state",Some(&json!({"expected_revision":1,"packet":invalid}))).0,422);
  let mut oversized=packet.clone();oversized["main"]["drafts"][0]["text"]=json!("x".repeat(256*1024+1));assert_eq!(server.call("POST","/api/native/client-state",Some(&json!({"expected_revision":1,"packet":oversized}))).0,422);
  let mut wrong=packet.clone();wrong["main"]["drafts"][0]["edited_at_ms"]=json!("123");assert_eq!(server.call("POST","/api/native/client-state",Some(&json!({"expected_revision":1,"packet":wrong}))).0,422);
  assert_eq!(server.call("GET","/api/native/owner",None).1["chats"],json!([]));
 }
 {let server=Running::with_owner(&state,&platform);assert_ne!(server.descriptor.address,first,"Actual new ephemeral HTTP origin");
  let saved=server.call("GET","/api/native/client-state",None);assert_eq!(saved.0,200);assert_eq!(saved.1,json!({"revision":1,"packet":packet}));
  assert_eq!(server.call("GET","/api/native/owner",None).1["chats"],json!([]));
  assert_eq!(server.call("GET","/api/native/status",None).1["inference_started"],false);
 }
}
