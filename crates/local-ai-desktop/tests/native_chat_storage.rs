//! Actual concurrent core journals and owner registry paths. This is storage/
//! ownership evidence, not a replacement for concurrent model/UI admission.
use local_ai_core::{
    ControllerConfig, ConversationId, OperationConfig, PlanId, PlanNodeId,
    PlatformConfig, ProjectId, Sha256Digest, StateConfig, TaskId, WorkbenchId,
};
use local_ai_desktop::{
    cumulative_agent_session::CumulativeAgentSessionScope,
    execution_context::{DesktopExecutionContext, DesktopProjectTarget},
    owner_ui_registry::{NewChat, NewProject, OwnerUiRegistry, SelectTarget},
    platform::{CumulativePlatform, CumulativePlatformError},
};
use local_ai_host::private_fs;
use std::{fs, path::{Path, PathBuf}, sync::mpsc, thread, time::Duration};

fn private(path: &Path) {
    if !path.exists() { private_fs::create_directory(path).unwrap(); }
    assert!(private_fs::is_owner_private(path).unwrap());
}
fn prepare_core(app: &Path, conversation: ConversationId) -> PathBuf {
    let mut path = app.to_path_buf();
    for name in ["tool-runtime".to_owned(), "chats".into(), conversation.to_string(), "core".into()] {
        path.push(name);
        private(&path);
    }
    path.canonicalize().unwrap()
}
fn config(root: PathBuf) -> PlatformConfig {
    PlatformConfig {
        format_version:1,
        operation:OperationConfig { offline_by_default:true, automatic_cloud_fallback:false },
        state:StateConfig { directory:root },
        controller:ControllerConfig {
            sqlite_busy_timeout_ms:5_000, max_event_json_bytes:1024*1024,
            max_evidence_bytes:1024*1024*1024,
        },
    }
}
fn scope(platform: &CumulativePlatform) -> CumulativeAgentSessionScope {
    CumulativeAgentSessionScope {
        owner_id:platform.owner_authority().owner_id,
        workbench_id:WorkbenchId::new(), task_id:TaskId::new(), plan_id:PlanId::new(),
        plan_revision:1, plan_integrity_sha256:Sha256Digest::hash(b"context storage fixture"),
        node_id:PlanNodeId::new(),
    }
}

#[test]
fn owner_chat_paths_are_lazy_and_core_journals_can_run_concurrently_on_one_shared_project() {
    let temp = tempfile::tempdir().unwrap();
    let app = temp.path().join("desktop");
    let metadata = temp.path().join("registry");
    let project = temp.path().join("shared owner project");
    for path in [&app, &metadata, &project] { private(path); }
    fs::write(project.join("project-only.txt"), b"original project").unwrap();
    let mut registry = OwnerUiRegistry::open(&metadata, &app, "pc").unwrap();
    let project_record = registry.create_project(NewProject {
        id:"owner-project".into(), host_id:"pc".into(), name:"Owner project".into(),
        root:project.clone(), source_project_id:None,
    }).unwrap();
    let mut chats = Vec::new();
    for (id, agent) in [("first-chat", "D1"), ("second-chat", "P91")] {
        let chat = registry.create_chat(NewChat {
            id:id.into(), name:id.into(), host_id:"pc".into(), agent_id:agent.into(),
            target:SelectTarget::Project(project_record.id.clone()),
            conversation_id:None, model:None, created_ms:1,
        }).unwrap();
        assert!(!registry.chat_resource_root(id).unwrap().exists());
        assert!(!registry.chat_core_root(id).unwrap().exists());
        chats.push(chat);
    }
    let (ready, arrivals) = mpsc::channel();
    let mut releases = Vec::new();
    let mut workers = Vec::new();
    for chat in &chats {
        let core = prepare_core(&app, chat.conversation_id);
        assert_eq!(core, registry.chat_core_root(&chat.id).unwrap());
        let request = config(core);
        let (app, project, agent, conversation, index, ready) = (
            app.clone(), project.clone(), chat.agent_id.clone(), chat.conversation_id,
            project_record.source_project_id, ready.clone(),
        );
        let (release, resume) = mpsc::channel();
        releases.push(release);
        workers.push(thread::spawn(move || {
            let platform = CumulativePlatform::open_owner_monitored(&request, 10).unwrap();
            platform.verify().unwrap();
            let context = DesktopExecutionContext::for_owned_chat(
                "pc".into(), agent, conversation, scope(&platform),
                DesktopProjectTarget::Project { project_id:index, root:project }, &app,
            ).unwrap();
            assert_eq!(platform.profile().state_root, context.platform_state_root());
            assert_eq!(platform.layout().memory.parent().unwrap(), context.platform_state_root());
            assert_eq!(context.paths().root().join("core"), context.platform_state_root());
            assert_eq!(context.desktop_state_root(), app.canonicalize().unwrap());
            assert!(context.uses_owned_chat_core());
            assert!(matches!(CumulativePlatform::open_owner_monitored(&request, 11),
                Err(CumulativePlatformError::LockUnavailable)));
            // Both independent journals stay live at this rendezvous. No global
            // application lock is borrowed and no model permit is fabricated.
            ready.send(()).unwrap();
            resume.recv_timeout(Duration::from_secs(30)).unwrap();
            context.verify_roots().unwrap();
            assert_eq!(fs::read(context.target().root().join("project-only.txt")).unwrap(), b"peer edit");
            (context, platform.identity().clone())
        }));
    }
    drop(ready);
    for _ in 0..2 { arrivals.recv_timeout(Duration::from_secs(30)).unwrap(); }
    fs::write(project.join("project-only.txt"), b"peer edit").unwrap();
    for release in releases { release.send(()).unwrap(); }
    let (a, aid) = workers.remove(0).join().unwrap();
    let (b, bid) = workers.remove(0).join().unwrap();
    assert_eq!(a.target().root(), b.target().root());
    assert_eq!(a.desktop_state_root(), b.desktop_state_root());
    assert_ne!(a.platform_state_root(), b.platform_state_root());
    assert_ne!(a.paths().root(), b.paths().root());
    assert_ne!(aid.profile_sha256, bid.profile_sha256);
    assert_eq!(fs::read_dir(&project).unwrap().count(), 1, "No private project copy or tool state inside owner files");
    let reopened = CumulativePlatform::open_owner_monitored(&config(a.platform_state_root().into()), 12).unwrap();
    assert_eq!(reopened.identity(), &aid);
    assert!(registry.chat(&chats[0].id).unwrap().core_binding.is_none(), "Opening storage alone did not bind/start a model task");
}

#[test]
fn owned_chat_context_does_not_create_missing_storage_or_invent_a_project_for_general() {
    let temp = tempfile::tempdir().unwrap();
    let app = temp.path().join("desktop");
    let general = temp.path().join("general working directory");
    private(&app); private(&general);
    let conversation = ConversationId::new();
    let core = prepare_core(&app, conversation);
    let platform = CumulativePlatform::open_owner_monitored(&config(core), 1).unwrap();
    let target = DesktopProjectTarget::General { index_id:ProjectId::new(), working_directory:general.clone() };
    let context = DesktopExecutionContext::for_owned_chat(
        "pc".into(), "D1".into(), conversation, scope(&platform), target.clone(), &app,
    ).unwrap();
    assert!(matches!(context.target(), DesktopProjectTarget::General { .. }));
    assert_eq!(context.target().root(), general.canonicalize().unwrap());
    let absent = ConversationId::new();
    assert!(DesktopExecutionContext::for_owned_chat(
        "pc".into(), "P91".into(), absent, scope(&platform), target, &app,
    ).is_err());
    assert!(!app.join("tool-runtime/chats").join(absent.to_string()).exists());
    assert_eq!(fs::read_dir(&general).unwrap().count(), 0);
    assert!(context.paths().owner_inputs().starts_with(context.paths().root()));
    assert!(!context.paths().owner_inputs().starts_with(context.platform_state_root()));
}
