mod support;
use support::excluded_link as symlink;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use std::{
    fs,
    io::Write as _,
    path::Path,
};

use local_ai_core::{
    ConversationId, OwnerId, ProfileId, ProjectId, Sha256Digest, WorkspaceGrantId,
};
use local_ai_project::{
    ProjectCatalog, ProjectIndexLimits, WorkspaceGrantError, WorkspaceGrantIndexState,
    WorkspaceGrantRegistration, WorkspaceGrantReplacement, WorkspaceGrantStatus,
    WorkspaceGrantStore,
};

const T0: &str = "2026-08-27T08:00:00Z";
const T1: &str = "2026-08-27T08:01:00Z";
const T2: &str = "2026-08-27T08:02:00Z";
const T3: &str = "2026-08-27T08:03:00Z";

struct Fixture {
    temporary: tempfile::TempDir,
    root: std::path::PathBuf,
    state: std::path::PathBuf,
    catalog_state: std::path::PathBuf,
    owner_id: OwnerId,
    profile_id: ProfileId,
    project_id: ProjectId,
    grant_id: WorkspaceGrantId,
}

impl Fixture {
    fn new() -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("source");
        let state = temporary.path().join("grant-state");
        let catalog_state = temporary.path().join("catalog.db");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("lib.rs"), "pub fn answer() -> u32 { 42 }\n").unwrap();
        Self {
            temporary,
            root,
            state,
            catalog_state,
            owner_id: OwnerId::new(),
            profile_id: ProfileId::new(),
            project_id: ProjectId::new(),
            grant_id: WorkspaceGrantId::new(),
        }
    }

    fn registration(&self) -> WorkspaceGrantRegistration {
        WorkspaceGrantRegistration {
            grant_id: self.grant_id,
            owner_id: self.owner_id,
            profile_id: self.profile_id,
            project_id: self.project_id,
            name: "exact external project".into(),
            root_path: self.root.clone(),
            registered_at: T0.into(),
        }
    }

    fn catalog(&self) -> ProjectCatalog {
        let mut catalog = ProjectCatalog::open(
            &self.catalog_state,
            self.project_id,
            &self.root,
            ProjectIndexLimits::default(),
            T0,
        )
        .unwrap();
        catalog.refresh(T0).unwrap();
        catalog
    }
}

fn ready(fixture: &Fixture) -> (WorkspaceGrantStore, ProjectCatalog, Sha256Digest) {
    let mut store = WorkspaceGrantStore::open(&fixture.state, &[]).unwrap();
    store.register(fixture.registration()).unwrap();
    store
        .begin_index(fixture.grant_id, fixture.owner_id, T1)
        .unwrap();
    let catalog = fixture.catalog();
    let revision = catalog
        .current_snapshot()
        .unwrap()
        .unwrap()
        .workspace_revision;
    store
        .complete_index_from_catalog(fixture.grant_id, fixture.owner_id, &catalog, T2)
        .unwrap();
    (store, catalog, revision)
}

#[test]
fn plain_non_git_directory_has_durable_scoped_lifecycle() {
    let fixture = Fixture::new();
    assert!(!fixture.root.join(".git").exists());
    let (mut store, catalog, revision) = ready(&fixture);
    let first_conversation = ConversationId::new();
    let second_conversation = ConversationId::new();

    let attached = store
        .attach(
            fixture.grant_id,
            fixture.owner_id,
            fixture.profile_id,
            first_conversation,
            T3,
        )
        .unwrap();
    assert_eq!(attached.status, WorkspaceGrantStatus::Active);
    assert_eq!(attached.index_state, WorkspaceGrantIndexState::Ready);
    assert_eq!(attached.attached_conversations, [first_conversation]);
    assert!(attached.definition.read_only);
    assert!(attached.definition.untrusted);
    assert!(!attached.definition.grants_capability);

    let authority = store
        .authorize_project_read(
            fixture.grant_id,
            fixture.owner_id,
            fixture.profile_id,
            first_conversation,
            revision,
            &catalog,
        )
        .unwrap();
    assert!(authority.read_only);
    assert!(authority.untrusted);
    assert!(!authority.grants_capability);
    assert_eq!(authority.workspace_revision, revision);

    assert!(matches!(
        store.authorize_project_read(
            fixture.grant_id,
            fixture.owner_id,
            fixture.profile_id,
            second_conversation,
            revision,
            &catalog,
        ),
        Err(WorkspaceGrantError::NotAuthorized)
    ));
    assert!(matches!(
        store.attach(
            fixture.grant_id,
            fixture.owner_id,
            ProfileId::new(),
            second_conversation,
            T3,
        ),
        Err(WorkspaceGrantError::ScopeMismatch)
    ));

    store
        .detach(
            fixture.grant_id,
            fixture.owner_id,
            fixture.profile_id,
            first_conversation,
            T3,
        )
        .unwrap();
    assert!(
        store
            .attached(fixture.owner_id, fixture.profile_id, first_conversation)
            .is_empty()
    );
    let revoked = store
        .revoke(fixture.grant_id, fixture.owner_id, T3)
        .unwrap();
    assert_eq!(revoked.status, WorkspaceGrantStatus::Revoked);
    assert!(revoked.attached_conversations.is_empty());
    assert!(matches!(
        store.attach(
            fixture.grant_id,
            fixture.owner_id,
            fixture.profile_id,
            first_conversation,
            T3,
        ),
        Err(WorkspaceGrantError::Revoked)
    ));
    store.integrity_check().unwrap();

    let reopened = WorkspaceGrantStore::open(&fixture.state, &[]).unwrap();
    assert_eq!(reopened.get(fixture.grant_id).unwrap(), revoked);
    reopened.integrity_check().unwrap();
}

#[test]
fn multiple_ready_roots_can_be_attached_to_one_conversation() {
    let temporary = tempfile::tempdir().unwrap();
    let state = temporary.path().join("state");
    let owner_id = OwnerId::new();
    let profile_id = ProfileId::new();
    let conversation_id = ConversationId::new();
    let mut store = WorkspaceGrantStore::open(&state, &[]).unwrap();

    for index in 0..2 {
        let root = temporary.path().join(format!("project-{index}"));
        let catalog_state = temporary.path().join(format!("catalog-{index}.db"));
        fs::create_dir(&root).unwrap();
        fs::write(
            root.join("main.rs"),
            format!("fn main() {{ println!(\"{index}\"); }}\n"),
        )
        .unwrap();
        let grant_id = WorkspaceGrantId::new();
        let project_id = ProjectId::new();
        store
            .register(WorkspaceGrantRegistration {
                grant_id,
                owner_id,
                profile_id,
                project_id,
                name: format!("project {index}"),
                root_path: root.clone(),
                registered_at: T0.into(),
            })
            .unwrap();
        store.begin_index(grant_id, owner_id, T1).unwrap();
        let mut catalog = ProjectCatalog::open(
            catalog_state,
            project_id,
            root,
            ProjectIndexLimits::default(),
            T0,
        )
        .unwrap();
        catalog.refresh(T0).unwrap();
        store
            .complete_index_from_catalog(grant_id, owner_id, &catalog, T2)
            .unwrap();
        store
            .attach(grant_id, owner_id, profile_id, conversation_id, T3)
            .unwrap();
    }

    assert_eq!(
        store.attached(owner_id, profile_id, conversation_id).len(),
        2
    );
    store.integrity_check().unwrap();
}

#[test]
fn interrupted_index_recovers_as_typed_failure_and_can_retry() {
    let fixture = Fixture::new();
    let mut store = WorkspaceGrantStore::open(&fixture.state, &[]).unwrap();
    store.register(fixture.registration()).unwrap();
    store
        .begin_index(fixture.grant_id, fixture.owner_id, T1)
        .unwrap();
    drop(store);

    let mut reopened = WorkspaceGrantStore::open(&fixture.state, &[]).unwrap();
    assert_eq!(reopened.recover_interrupted(T2).unwrap(), 1);
    let failed = reopened.get(fixture.grant_id).unwrap();
    assert_eq!(failed.index_state, WorkspaceGrantIndexState::Failed);
    assert_eq!(failed.failure_count, 1);
    assert_eq!(
        failed.last_failure_kind.as_deref(),
        Some("controller_restart_interrupted_index")
    );

    reopened
        .begin_index(fixture.grant_id, fixture.owner_id, T2)
        .unwrap();
    let catalog = fixture.catalog();
    reopened
        .complete_index_from_catalog(fixture.grant_id, fixture.owner_id, &catalog, T3)
        .unwrap();
    assert_eq!(
        reopened.get(fixture.grant_id).unwrap().index_state,
        WorkspaceGrantIndexState::Ready
    );
    reopened.integrity_check().unwrap();
}

#[test]
fn stale_revision_and_replaced_root_identity_fail_closed() {
    let fixture = Fixture::new();
    let (mut store, mut catalog, revision) = ready(&fixture);
    let conversation_id = ConversationId::new();
    store
        .attach(
            fixture.grant_id,
            fixture.owner_id,
            fixture.profile_id,
            conversation_id,
            T3,
        )
        .unwrap();

    fs::write(
        fixture.root.join("lib.rs"),
        "pub fn answer() -> u32 { 43 }\n",
    )
    .unwrap();
    catalog.refresh(T3).unwrap();
    assert!(matches!(
        store.authorize_project_read(
            fixture.grant_id,
            fixture.owner_id,
            fixture.profile_id,
            conversation_id,
            revision,
            &catalog,
        ),
        Err(WorkspaceGrantError::Catalog(_))
    ));

    drop(catalog);
    let moved = fixture.root.with_extension("old");
    fs::rename(&fixture.root, &moved).unwrap();
    fs::create_dir(&fixture.root).unwrap();
    fs::write(
        fixture.root.join("lib.rs"),
        "pub fn answer() -> u32 { 42 }\n",
    )
    .unwrap();
    let replacement_catalog = ProjectCatalog::open(
        &fixture.catalog_state,
        fixture.project_id,
        &fixture.root,
        ProjectIndexLimits::default(),
        T0,
    )
    .unwrap();
    assert!(matches!(
        store.authorize_project_read(
            fixture.grant_id,
            fixture.owner_id,
            fixture.profile_id,
            conversation_id,
            revision,
            &replacement_catalog,
        ),
        Err(WorkspaceGrantError::RootIdentityChanged)
    ));
}

#[test]
#[allow(clippy::too_many_lines)] // One complete publication/reindex/restart contract.
fn published_directory_replacement_is_atomic_resumable_and_reindexed_before_use() {
    let fixture = Fixture::new();
    let (mut store, catalog, old_revision) = ready(&fixture);
    let conversation_id = ConversationId::new();
    store
        .attach(
            fixture.grant_id,
            fixture.owner_id,
            fixture.profile_id,
            conversation_id,
            T3,
        )
        .unwrap();
    drop(catalog);

    let rollback = fixture.root.with_extension("publication-rollback");
    fs::rename(&fixture.root, &rollback).unwrap();
    fs::create_dir(&fixture.root).unwrap();
    fs::write(
        fixture.root.join("lib.rs"),
        "pub fn answer() -> u32 { 43 }\n",
    )
    .unwrap();

    let replacement_grant_id = WorkspaceGrantId::new();
    let publication_receipt_sha256 = Sha256Digest::hash(b"exact publication receipt");
    let request = WorkspaceGrantReplacement {
        previous_grant_id: fixture.grant_id,
        replacement: WorkspaceGrantRegistration {
            grant_id: replacement_grant_id,
            owner_id: fixture.owner_id,
            profile_id: fixture.profile_id,
            project_id: fixture.project_id,
            name: "exact external project".into(),
            root_path: fixture.root.clone(),
            registered_at: T3.into(),
        },
        publication_receipt_sha256,
        replaced_at: T3.into(),
    };
    let replaced = store.replace_after_publication(request.clone()).unwrap();
    assert_eq!(replaced.previous.status, WorkspaceGrantStatus::Revoked);
    assert_eq!(replaced.previous.replaced_by, Some(replacement_grant_id));
    assert!(replaced.previous.attached_conversations.is_empty());
    assert_eq!(replaced.replacement.replaces, Some(fixture.grant_id));
    assert_eq!(
        replaced.replacement.replacement_evidence_sha256,
        Some(publication_receipt_sha256)
    );
    assert_eq!(
        replaced.replacement.index_state,
        WorkspaceGrantIndexState::NotIndexed
    );
    assert_eq!(replaced.inherited_conversations, [conversation_id]);

    let mut replacement_catalog = ProjectCatalog::open(
        &fixture.catalog_state,
        fixture.project_id,
        &fixture.root,
        ProjectIndexLimits::default(),
        T3,
    )
    .unwrap();
    replacement_catalog.refresh(T3).unwrap();
    let new_revision = replacement_catalog
        .current_snapshot()
        .unwrap()
        .unwrap()
        .workspace_revision;
    assert_ne!(new_revision, old_revision);
    assert!(matches!(
        store.authorize_project_read(
            replacement_grant_id,
            fixture.owner_id,
            fixture.profile_id,
            conversation_id,
            new_revision,
            &replacement_catalog,
        ),
        Err(WorkspaceGrantError::NotAuthorized)
    ));

    store
        .begin_index(replacement_grant_id, fixture.owner_id, T3)
        .unwrap();
    store
        .complete_index_from_catalog(
            replacement_grant_id,
            fixture.owner_id,
            &replacement_catalog,
            T3,
        )
        .unwrap();
    let authority = store
        .authorize_project_read(
            replacement_grant_id,
            fixture.owner_id,
            fixture.profile_id,
            conversation_id,
            new_revision,
            &replacement_catalog,
        )
        .unwrap();
    assert_eq!(authority.workspace_revision, new_revision);

    drop(store);
    let mut reopened = WorkspaceGrantStore::open(&fixture.state, &[]).unwrap();
    let replay = reopened.replace_after_publication(request.clone()).unwrap();
    assert_eq!(
        replay.replacement.index_state,
        WorkspaceGrantIndexState::Ready
    );
    assert_eq!(replay.inherited_conversations, [conversation_id]);
    reopened.integrity_check().unwrap();

    let mut conflicting = request;
    conflicting.publication_receipt_sha256 = Sha256Digest::hash(b"different publication");
    assert!(matches!(
        reopened.replace_after_publication(conflicting),
        Err(WorkspaceGrantError::GrantReplacementConflict(id))
            if id == replacement_grant_id
    ));
}

#[test]
fn replacement_requires_a_new_inode_and_the_same_approved_scope() {
    let fixture = Fixture::new();
    let (mut store, _catalog, _) = ready(&fixture);
    let replacement = WorkspaceGrantReplacement {
        previous_grant_id: fixture.grant_id,
        replacement: WorkspaceGrantRegistration {
            grant_id: WorkspaceGrantId::new(),
            owner_id: fixture.owner_id,
            profile_id: fixture.profile_id,
            project_id: fixture.project_id,
            name: "exact external project".into(),
            root_path: fixture.root.clone(),
            registered_at: T3.into(),
        },
        publication_receipt_sha256: Sha256Digest::hash(b"publication"),
        replaced_at: T3.into(),
    };
    assert!(matches!(
        store.replace_after_publication(replacement.clone()),
        Err(WorkspaceGrantError::RootIdentityUnchanged)
    ));

    let moved = fixture.root.with_extension("old");
    fs::rename(&fixture.root, &moved).unwrap();
    fs::create_dir(&fixture.root).unwrap();
    fs::write(fixture.root.join("lib.rs"), "replacement\n").unwrap();
    let mut wrong_scope = replacement;
    wrong_scope.replacement.project_id = ProjectId::new();
    assert!(matches!(
        store.replace_after_publication(wrong_scope),
        Err(WorkspaceGrantError::ReplacementScopeMismatch)
    ));
}

#[test]
fn unsafe_root_file_and_identity_conflict_are_rejected() {
    let fixture = Fixture::new();
    let mut store =
        WorkspaceGrantStore::open(&fixture.state, std::slice::from_ref(&fixture.root)).unwrap();
    assert!(matches!(
        store.register(fixture.registration()),
        Err(WorkspaceGrantError::ForbiddenRoot(_))
    ));

    let file = fixture.temporary.path().join("one.txt");
    fs::write(&file, "one").unwrap();
    let mut file_registration = fixture.registration();
    file_registration.root_path = file;
    file_registration.grant_id = WorkspaceGrantId::new();
    let mut open_store =
        WorkspaceGrantStore::open(fixture.temporary.path().join("other-state"), &[]).unwrap();
    assert!(matches!(
        open_store.register(file_registration),
        Err(WorkspaceGrantError::DirectoryRequired(_))
    ));

    let link = fixture.temporary.path().join("source-link");
    symlink(&fixture.root, &link).unwrap();
    let mut link_registration = fixture.registration();
    link_registration.root_path = link;
    link_registration.grant_id = WorkspaceGrantId::new();
    assert!(matches!(
        open_store.register(link_registration),
        Err(WorkspaceGrantError::UnsafeRoot(_))
    ));

    let registration = fixture.registration();
    let first = open_store.register(registration.clone()).unwrap();
    assert_eq!(open_store.register(registration).unwrap(), first);
    let mut conflicting = fixture.registration();
    conflicting.name = "different definition".into();
    assert!(matches!(
        open_store.register(conflicting),
        Err(WorkspaceGrantError::GrantIdentityConflict(_))
    ));
}

#[test]
fn torn_or_permission_broadened_journal_cannot_reopen() {
    let fixture = Fixture::new();
    let mut store = WorkspaceGrantStore::open(&fixture.state, &[]).unwrap();
    store.register(fixture.registration()).unwrap();
    drop(store);
    let journal = fixture.state.join("workspace-grants.jsonl");
    let mut file = fs::OpenOptions::new().append(true).open(&journal).unwrap();
    file.write_all(b"{\"torn\":").unwrap();
    file.sync_all().unwrap();
    assert!(WorkspaceGrantStore::open(&fixture.state, &[]).is_err());

    let safe = fixture.temporary.path().join("permission-state");
    let mut store = WorkspaceGrantStore::open(&safe, &[]).unwrap();
    let mut registration = fixture.registration();
    registration.grant_id = WorkspaceGrantId::new();
    store.register(registration).unwrap();
    drop(store);
    let unsafe_journal = safe.join("workspace-grants.jsonl");
    #[cfg(unix)]
    {
        let mut permissions = fs::metadata(&unsafe_journal).unwrap().permissions();
        permissions.set_mode(0o644);
        fs::set_permissions(&unsafe_journal, permissions).unwrap();
    }
    #[cfg(windows)]
    assert!(std::process::Command::new("icacls.exe").arg(&unsafe_journal)
        .args(["/grant", "*S-1-1-0:R"]).output().unwrap().status.success());
    assert!(matches!(
        WorkspaceGrantStore::open(&safe, &[]),
        Err(WorkspaceGrantError::UnsafeJournal)
    ));
}

#[test]
fn state_directory_inside_granted_root_is_rejected() {
    let fixture = Fixture::new();
    let state = fixture.root.join(".local-ai-state");
    let mut store = WorkspaceGrantStore::open(&state, &[]).unwrap();
    assert!(matches!(
        store.register(fixture.registration()),
        Err(WorkspaceGrantError::ForbiddenRoot(_))
    ));
    assert!(Path::new(&state).is_dir());
}
