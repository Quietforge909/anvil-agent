//! Real private SQLite/native filesystem checks. No inference or UI mock stores.
use local_ai_core::{
    ConversationId, OwnerId, PlanId, PlanNodeId, Sha256Digest, TaskId, WorkbenchId,
};
use local_ai_desktop::owner_ui_registry::*;
use local_ai_desktop::{
    cumulative_agent_session::CumulativeAgentSessionScope,
    execution_context::{DesktopExecutionContext, DesktopProjectTarget},
};
use local_ai_host::private_fs;
use std::path::PathBuf;

struct Fixture {
    _temp: tempfile::TempDir,
    registry: PathBuf,
    platform: PathBuf,
    project: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let registry = temp.path().join("registry");
        let platform = temp.path().join("platform");
        let project = temp.path().join("owner project \u{03a9}");
        for path in [&registry, &platform, &project] {
            private_fs::create_directory(path).unwrap();
        }
        Self {
            _temp: temp,
            registry,
            platform,
            project,
        }
    }
    fn open(&self) -> OwnerUiRegistry {
        OwnerUiRegistry::open(&self.registry, &self.platform, "desktop-one").unwrap()
    }
    fn new_project(&self, id: &str) -> NewProject {
        NewProject {
            id: id.into(),
            host_id: "desktop-one".into(),
            name: "Original owner project".into(),
            root: self.project.clone(),
            source_project_id: None,
        }
    }
    fn chat(&self, id: &str, time: i64) -> NewChat {
        NewChat {
            id: id.into(),
            name: format!("Chat {id}"),
            host_id: "desktop-one".into(),
            agent_id: "D1".into(),
            target: SelectTarget::General(self.project.clone()),
            conversation_id: None,
            model: None,
            created_ms: time,
        }
    }
}
fn scope() -> CumulativeAgentSessionScope {
    CumulativeAgentSessionScope {
        owner_id: OwnerId::new(),
        workbench_id: WorkbenchId::new(),
        task_id: TaskId::new(),
        plan_id: PlanId::new(),
        plan_revision: 1,
        plan_integrity_sha256: Sha256Digest::hash(b"existing plan"),
        node_id: PlanNodeId::new(),
    }
}

#[test]
fn projects_crud_restart_keeps_existing_chat_root_and_creates_no_git_or_core_work() {
    let f = Fixture::new();
    std::fs::write(f.project.join("owner.txt"), b"preserve owner work").unwrap();
    let mut registry = f.open();
    let project = registry.create_project(f.new_project("Portfolio")).unwrap();
    let mut request = f.chat("legacy-external-chat", 10);
    request.target = SelectTarget::Project(project.id.clone());
    let chat = registry.create_chat(request).unwrap();
    assert!(chat.core_binding.is_none());
    assert!(chat.model.is_none());
    assert!(!f.project.join(".git").exists());
    assert!(!f.platform.join("tool-runtime").exists());
    let new_root = f._temp.path().join("other owner folder");
    private_fs::create_directory(&new_root).unwrap();
    let changed = registry
        .update_project(&project.id, project.revision, "Renamed project", &new_root)
        .unwrap();
    assert_eq!(changed.revision, 2);
    assert_eq!(
        registry.chat(&chat.id).unwrap().target.root(),
        f.project.canonicalize().unwrap()
    );
    assert!(matches!(
        registry.update_project(&project.id, 1, "Stale edit", &f.project),
        Err(RegistryError::Conflict)
    ));
    drop(registry);
    let mut registry = f.open();
    assert_eq!(registry.project("Portfolio").unwrap(), changed);
    assert_eq!(registry.chat(&chat.id).unwrap(), chat);
    let retired = registry
        .retire_project("Portfolio", changed.revision)
        .unwrap();
    assert_eq!(retired.state, RecordState::Deleted);
    assert!(registry.projects(false).unwrap().is_empty());
    assert!(matches!(
        registry.create_project(f.new_project("Portfolio")),
        Err(RegistryError::Deleted)
    ));
    assert_eq!(
        std::fs::read(f.project.join("owner.txt")).unwrap(),
        b"preserve owner work"
    );
    assert!(new_root.is_dir());
    let db = rusqlite::Connection::open(f.registry.join("owner-ui.sqlite3")).unwrap();
    let mut q = db
        .prepare("SELECT name FROM sqlite_master WHERE type='table'")
        .unwrap();
    let tables = q
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .collect::<Vec<_>>();
    for forbidden in ["messages", "goals", "conversations", "model_turns"] {
        assert!(!tables.iter().any(|name| name == forbidden));
    }
}

#[test]
fn only_explicit_user_send_changes_order_with_idempotent_request_identity() {
    let f = Fixture::new();
    let mut registry = f.open();
    let a = registry.create_chat(f.chat("older", 10)).unwrap();
    let b = registry.create_chat(f.chat("newer", 20)).unwrap();
    assert_eq!(registry.chats(false).unwrap()[0].id, b.id);
    registry.chat(&a.id).unwrap(); // selection/read has no write path
    let renamed = registry
        .rename_chat(&a.id, a.revision, "Selected old chat")
        .unwrap();
    assert_eq!(registry.chats(false).unwrap()[0].id, b.id);
    let sent = registry
        .record_user_send(&a.id, "owner-request-1", 30)
        .unwrap();
    assert_eq!(
        registry
            .record_user_send(&a.id, "owner-request-1", 30)
            .unwrap(),
        sent
    );
    assert!(matches!(
        registry.record_user_send(&b.id, "owner-request-1", 30),
        Err(RegistryError::Conflict)
    ));
    assert!(matches!(
        registry.record_user_send(&a.id, "owner-request-1", 31),
        Err(RegistryError::Conflict)
    ));
    assert_eq!(registry.chats(false).unwrap()[0].id, a.id);
    let older_arrival = registry
        .record_user_send(&a.id, "owner-request-2", 25)
        .unwrap();
    assert_eq!(older_arrival.last_user_send_ms, Some(30));
    registry
        .record_user_send(&b.id, "clock-moved-back", 5)
        .unwrap();
    assert_eq!(registry.chats(false).unwrap()[0].id, b.id);
    let older_arrival = registry
        .record_user_send(&a.id, "latest-owner-send", 0)
        .unwrap();
    assert_eq!(registry.chats(false).unwrap()[0].id, a.id);
    let archived = registry
        .archive_chat(&a.id, older_arrival.revision, true)
        .unwrap();
    assert_eq!(registry.chats(false).unwrap().len(), 1);
    let active = registry
        .archive_chat(&a.id, archived.revision, false)
        .unwrap();
    assert_eq!(registry.chats(false).unwrap()[0], active);
    assert_eq!(renamed.last_user_send_ms, None);
    drop(registry);
    assert_eq!(
        f.open().chats(false).unwrap()[0].last_user_send_ms,
        Some(30)
    );
}

#[test]
fn external_ids_short_refs_core_binding_and_existing_desktop_custody_stay_distinct() {
    let f = Fixture::new();
    let mut registry = f.open();
    let first = registry
        .create_chat(f.chat("legacy-uuid-preserved", 10))
        .unwrap();
    assert_eq!(
        registry
            .create_chat(f.chat("legacy-uuid-preserved", 10))
            .unwrap(),
        first
    );
    let second = registry.create_chat(f.chat(&first.short_id, 20)).unwrap();
    assert_eq!(registry.chat(&first.short_id).unwrap(), second);
    assert_eq!(
        registry.resolve_short_id(&first.short_id).unwrap(),
        Some(("chat".into(), first.id.clone()))
    );
    assert_ne!(first.short_id, second.short_id);
    let mut duplicate = f.chat("other-external", 30);
    duplicate.conversation_id = Some(first.conversation_id);
    assert!(matches!(
        registry.create_chat(duplicate),
        Err(RegistryError::Conflict)
    ));
    let session = scope();
    let binding = CoreBinding {
        conversation_id: first.conversation_id,
        source_project_id: None,
        session: Some(session.clone()),
    };
    let bound = registry
        .bind_existing_core(&first.id, first.revision, binding.clone())
        .unwrap();
    let context = DesktopExecutionContext::new(
        "desktop-one".into(),
        "D1".into(),
        first.conversation_id,
        session,
        DesktopProjectTarget::General {
            index_id: first.target.index_id(),
            working_directory: f.project.clone(),
        },
        &f.platform,
    )
    .unwrap();
    assert_eq!(
        registry.chat_resource_root(&first.id).unwrap(),
        context.paths().root()
    );
    assert!(matches!(bound.target, ChatTarget::General { .. }));
    assert!(registry.projects(true).unwrap().is_empty());
    let mut wrong = binding.clone();
    wrong.conversation_id = ConversationId::new();
    assert!(matches!(
        registry.bind_existing_core(&first.id, bound.revision, wrong),
        Err(RegistryError::Conflict)
    ));
    let mut wrong = binding.clone();
    wrong.source_project_id = Some(local_ai_core::ProjectId::new());
    assert!(matches!(
        registry.bind_existing_core(&first.id, bound.revision, wrong),
        Err(RegistryError::Conflict)
    ));
    let mut wrong = binding;
    wrong.session = None;
    assert!(matches!(
        registry.bind_existing_core(&first.id, bound.revision, wrong),
        Err(RegistryError::Conflict)
    ));
}

#[test]
fn deletion_tombstone_returns_exact_pending_cleanup_without_touching_project_or_memory() {
    let f = Fixture::new();
    let mut registry = f.open();
    let chat = registry.create_chat(f.chat("delete-me", 10)).unwrap();
    let project_file = f.project.join("important.txt");
    std::fs::write(&project_file, b"owner project data").unwrap();
    let memory_root = f._temp.path().join("personal memory");
    private_fs::create_directory(&memory_root).unwrap();
    let saved=local_ai_desktop::persistent_memory_admin::operate(&memory_root,&serde_json::json!({"action":"save","kind":"personal","text":"Owner fact remains","request_id":"owner-fact"}),10).unwrap();
    let root = registry.chat_resource_root(&chat.id).unwrap();
    let path = root.join("owner-inputs/attachments/upload.bin");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, b"uploaded bytes").unwrap();
    let resource = OwnedChatResource {
        kind: OwnedResourceKind::Attachments,
        path: path.clone(),
    };
    registry
        .register_resource(&chat.id, resource.clone())
        .unwrap();
    registry
        .register_cleanup_link(
            &chat.id,
            CleanupLink::CommunicationPeer {
                peer_id: "D1".into(),
            },
        )
        .unwrap();
    assert!(
        registry
            .register_resource(
                &chat.id,
                OwnedChatResource {
                    kind: OwnedResourceKind::Attachments,
                    path: project_file.clone()
                }
            )
            .is_err()
    );
    assert!(
        registry
            .register_resource(
                &chat.id,
                OwnedChatResource {
                    kind: OwnedResourceKind::Attachments,
                    path: root.join("owner-inputs/attachments/../../../escape")
                }
            )
            .is_err()
    );
    let plan = registry.delete_chat(&chat.id, chat.revision).unwrap();
    assert_eq!(plan.resources, vec![resource]);
    assert_eq!(plan.chat_resource_root, root);
    assert!(
        !plan.cleanup_completed
            && !plan.owner_project_files_deleted
            && !plan.personal_memory_deleted
    );
    assert_eq!(std::fs::read(&path).unwrap(), b"uploaded bytes");
    assert_eq!(std::fs::read(project_file).unwrap(), b"owner project data");
    let recalled = local_ai_desktop::persistent_memory_admin::operate(
        &memory_root,
        &serde_json::json!({"action":"list","kind":"personal"}),
        20,
    )
    .unwrap();
    assert_eq!(saved["saved"], recalled["saved"]);
    drop(registry);
    let mut registry = f.open();
    assert!(registry.chats(false).unwrap().is_empty());
    assert_eq!(registry.delete_chat(&chat.id, 0).unwrap(), plan);
    assert!(matches!(
        registry.create_chat(f.chat("delete-me", 10)),
        Err(RegistryError::Deleted)
    ));
    let fresh = registry.create_chat(f.chat("new-chat", 40)).unwrap();
    assert_ne!(fresh.short_id, chat.short_id);
    assert_eq!(
        registry.resolve_short_id(&chat.short_id).unwrap(),
        Some(("chat".into(), chat.id))
    );
}

#[test]
fn foreign_hosts_root_aliases_identity_collisions_and_unsafe_database_are_rejected() {
    let f = Fixture::new();
    let mut registry = f.open();
    let mut foreign = f.new_project("foreign");
    foreign.host_id = "other-host".into();
    assert!(matches!(
        registry.create_project(foreign),
        Err(RegistryError::Invalid)
    ));
    let mut foreign = f.chat("foreign", 10);
    foreign.host_id = "other-host".into();
    assert!(matches!(
        registry.create_chat(foreign),
        Err(RegistryError::Invalid)
    ));
    let mut general = f.new_project("General");
    general.name = "Fake General project".into();
    assert!(matches!(
        registry.create_project(general),
        Err(RegistryError::Invalid)
    ));
    let child = f.project.join("child");
    std::fs::create_dir(&child).unwrap();
    let mut alias = f.new_project("alias");
    alias.root = child.join("..");
    assert!(matches!(
        registry.create_project(alias),
        Err(RegistryError::Invalid)
    ));
    let p = registry.create_project(f.new_project("first")).unwrap();
    let mut duplicate = f.new_project("second");
    duplicate.source_project_id = Some(p.source_project_id);
    assert!(matches!(
        registry.create_project(duplicate),
        Err(RegistryError::Conflict)
    ));
    assert!(OwnerUiRegistry::open(&f.registry, &f.platform, "another-host").is_err());
    let other_platform = f._temp.path().join("different platform");
    private_fs::create_directory(&other_platform).unwrap();
    assert!(OwnerUiRegistry::open(&f.registry, &other_platform, "desktop-one").is_err());
    drop(registry);
    let database = f.registry.join("owner-ui.sqlite3");
    let alias = f.registry.join("database-hardlink");
    std::fs::hard_link(&database, &alias).unwrap();
    assert!(OwnerUiRegistry::open(&f.registry, &f.platform, "desktop-one").is_err());
    std::fs::remove_file(alias).unwrap();
    assert!(private_fs::is_owner_private(&database).unwrap());
}
