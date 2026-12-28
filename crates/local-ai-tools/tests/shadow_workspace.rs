#![cfg(target_os = "linux")]

use local_ai_core::{
    ActionId, AttachmentId, ConversationId, OwnerId, ProfileId, ProjectId, Sha256Digest,
    WorkspaceGrantId,
};
use local_ai_project::{
    ProjectCatalog, ProjectIndexLimits, WorkspaceGrantRegistration, WorkspaceGrantStore,
};
use local_ai_tools::{
    ShadowCandidateSource, ShadowWorkspaceError, ShadowWorkspaceManager, ShadowWorkspaceProfile,
};
use std::{
    fs,
    os::unix::fs::{PermissionsExt as _, symlink},
    path::PathBuf,
};

const T0: &str = "2026-08-28T12:00:00Z";
const T1: &str = "2026-08-28T12:01:00Z";
const T2: &str = "2026-08-28T12:02:00Z";
const T3: &str = "2026-08-28T12:03:00Z";

struct Fixture {
    _temporary: tempfile::TempDir,
    source: PathBuf,
    state: PathBuf,
    grant_state: PathBuf,
    catalog_state: PathBuf,
    owner_id: OwnerId,
    profile_id: ProfileId,
    project_id: ProjectId,
    grant_id: WorkspaceGrantId,
    conversation_id: ConversationId,
}

impl Fixture {
    fn new() -> Self {
        let temporary = tempfile::tempdir().expect("temporary root");
        let source = temporary.path().join("owner-project");
        let state = temporary.path().join("hidden-shadow-state");
        let grant_state = temporary.path().join("grant-state");
        let catalog_state = temporary.path().join("catalog.sqlite");
        fs::create_dir(&source).expect("owner source");
        fs::create_dir(source.join("src")).expect("source directory");
        fs::create_dir(source.join("scripts")).expect("scripts directory");
        fs::create_dir(source.join("target")).expect("generated directory");
        fs::write(source.join("src/lib.rs"), "pub fn answer() -> u32 { 42 }\n")
            .expect("Rust source");
        fs::write(source.join("scripts/check.sh"), "#!/bin/sh\nexit 0\n").expect("script");
        fs::set_permissions(
            source.join("scripts/check.sh"),
            fs::Permissions::from_mode(0o755),
        )
        .expect("executable source mode");
        fs::write(source.join(".env"), "TOKEN=must-not-copy\n").expect("secret fixture");
        fs::write(source.join("target/output.txt"), "generated\n").expect("generated fixture");
        symlink("src/lib.rs", source.join("linked.rs")).expect("symlink fixture");
        Self {
            _temporary: temporary,
            source,
            state,
            grant_state,
            catalog_state,
            owner_id: OwnerId::new(),
            profile_id: ProfileId::new(),
            project_id: ProjectId::new(),
            grant_id: WorkspaceGrantId::new(),
            conversation_id: ConversationId::new(),
        }
    }

    fn manager(&self) -> ShadowWorkspaceManager {
        ShadowWorkspaceManager::open(ShadowWorkspaceProfile {
            version: 1,
            state_root: self.state.clone(),
            maximum_files: 128,
            maximum_file_bytes: 1024 * 1024,
            maximum_total_bytes: 4 * 1024 * 1024,
        })
        .expect("shadow manager")
    }

    fn ready(&self) -> (WorkspaceGrantStore, ProjectCatalog, Sha256Digest) {
        let mut catalog = ProjectCatalog::open(
            &self.catalog_state,
            self.project_id,
            &self.source,
            ProjectIndexLimits::default(),
            T0,
        )
        .expect("catalog");
        let revision = catalog
            .refresh(T0)
            .expect("catalog refresh")
            .current_workspace_revision;
        let mut grants = WorkspaceGrantStore::open(&self.grant_state, &[]).expect("grant store");
        grants
            .register(WorkspaceGrantRegistration {
                grant_id: self.grant_id,
                owner_id: self.owner_id,
                profile_id: self.profile_id,
                project_id: self.project_id,
                name: "owner-selected folder".to_owned(),
                root_path: self.source.clone(),
                registered_at: T0.to_owned(),
            })
            .expect("register folder");
        grants
            .begin_index(self.grant_id, self.owner_id, T1)
            .expect("begin index");
        grants
            .complete_index_from_catalog(self.grant_id, self.owner_id, &catalog, T2)
            .expect("complete index");
        grants
            .attach(
                self.grant_id,
                self.owner_id,
                self.profile_id,
                self.conversation_id,
                T3,
            )
            .expect("attach folder");
        (grants, catalog, revision)
    }

    fn create(
        &self,
        manager: &ShadowWorkspaceManager,
        grants: &WorkspaceGrantStore,
        catalog: &ProjectCatalog,
        revision: Sha256Digest,
        candidate_id: ActionId,
    ) -> Result<local_ai_tools::ShadowCandidateReceipt, ShadowWorkspaceError> {
        manager.create_from_directory_grant(
            grants,
            catalog,
            candidate_id,
            self.grant_id,
            self.owner_id,
            self.profile_id,
            self.conversation_id,
            revision,
            1_788_000_000_000,
        )
    }
}

#[test]
fn plain_folder_becomes_restart_verified_hidden_candidate_without_owner_git_or_mutation() {
    let fixture = Fixture::new();
    assert!(!fixture.source.join(".git").exists());
    let source_before = fs::read(fixture.source.join("src/lib.rs")).expect("source before");
    let source_mode_before = fs::metadata(fixture.source.join("scripts/check.sh"))
        .expect("source mode before")
        .permissions()
        .mode();
    let (grants, catalog, revision) = fixture.ready();
    let manager = fixture.manager();
    let candidate_id = ActionId::new();
    let receipt = fixture
        .create(&manager, &grants, &catalog, revision, candidate_id)
        .expect("materialize folder");

    assert!(!receipt.owner_content_mutated);
    assert!(!receipt.workspace_path.starts_with(&fixture.source));
    assert!(receipt.workspace_path.starts_with(&fixture.state));
    assert_eq!(
        fs::read(receipt.workspace_path.join("src/lib.rs")).expect("candidate Rust source"),
        source_before
    );
    assert_eq!(
        fs::metadata(receipt.workspace_path.join("scripts/check.sh"))
            .expect("candidate script")
            .permissions()
            .mode()
            & 0o7777,
        0o700
    );
    assert!(!receipt.workspace_path.join(".env").exists());
    assert!(!receipt.workspace_path.join("target").exists());
    assert!(!receipt.workspace_path.join("linked.rs").exists());
    assert!(receipt.files.iter().any(|file| {
        file.path == "scripts/check.sh"
            && file.source_mode & 0o111 != 0
            && file.candidate_mode == 0o700
    }));
    let ShadowCandidateSource::DirectoryGrant {
        workspace_revision,
        exclusion_count,
        ..
    } = &receipt.source
    else {
        panic!("directory source")
    };
    assert_eq!(*workspace_revision, revision);
    assert!(*exclusion_count >= 3);
    assert_eq!(
        fs::read(fixture.source.join("src/lib.rs")).expect("source after"),
        source_before
    );
    assert_eq!(
        fs::metadata(fixture.source.join("scripts/check.sh"))
            .expect("source mode after")
            .permissions()
            .mode(),
        source_mode_before
    );
    assert!(!fixture.source.join(".git").exists());

    let reopened = fixture.manager();
    let verified = reopened
        .open_candidate(candidate_id)
        .expect("restart verification");
    assert_eq!(verified.integrity_sha256, receipt.integrity_sha256);
    let replayed = fixture
        .create(&reopened, &grants, &catalog, revision, candidate_id)
        .expect("idempotent replay");
    assert_eq!(replayed, verified);
}

#[test]
fn changed_source_never_publishes_a_shadow_candidate() {
    let fixture = Fixture::new();
    let (grants, catalog, revision) = fixture.ready();
    fs::write(
        fixture.source.join("src/lib.rs"),
        "pub fn answer() -> u32 { 7 }\n",
    )
    .expect("change owner source");
    let manager = fixture.manager();
    let candidate_id = ActionId::new();
    assert!(
        fixture
            .create(&manager, &grants, &catalog, revision, candidate_id,)
            .is_err()
    );
    assert!(
        !fixture
            .state
            .join("candidates")
            .join(format!("candidate-{candidate_id}"))
            .exists()
    );
}

#[test]
fn attachment_intake_is_content_bound_and_restart_verified() {
    let fixture = Fixture::new();
    let manager = fixture.manager();
    let candidate_id = ActionId::new();
    let attachment_id = AttachmentId::new();
    let payload = b"fn main() {}\n";
    let digest = Sha256Digest::hash(payload);
    let receipt = manager
        .create_from_attachment(
            candidate_id,
            attachment_id,
            "src/main.rs",
            payload,
            digest,
            false,
            1_788_000_000_000,
        )
        .expect("attachment candidate");
    assert_eq!(
        fs::read(receipt.workspace_path.join("src/main.rs")).expect("attachment bytes"),
        payload
    );
    assert!(matches!(
        receipt.source,
        ShadowCandidateSource::Attachment {
            attachment_id: observed,
            object_sha256: observed_digest,
        } if observed == attachment_id && observed_digest == digest
    ));
    assert_eq!(
        fixture
            .manager()
            .open_candidate(candidate_id)
            .expect("restart attachment"),
        receipt
    );

    assert!(matches!(
        manager.create_from_attachment(
            ActionId::new(),
            AttachmentId::new(),
            "../escape",
            payload,
            digest,
            false,
            1,
        ),
        Err(ShadowWorkspaceError::InvalidRelativePath)
    ));
    assert!(matches!(
        manager.create_from_attachment(
            ActionId::new(),
            AttachmentId::new(),
            "main.rs",
            payload,
            Sha256Digest::hash(b"different"),
            false,
            1,
        ),
        Err(ShadowWorkspaceError::InvalidAttachment)
    ));
}

#[test]
fn candidate_tampering_and_identity_reuse_fail_closed() {
    let fixture = Fixture::new();
    let manager = fixture.manager();
    let candidate_id = ActionId::new();
    let payload = b"original\n";
    let receipt = manager
        .create_from_attachment(
            candidate_id,
            AttachmentId::new(),
            "input.txt",
            payload,
            Sha256Digest::hash(payload),
            false,
            1,
        )
        .expect("candidate");
    fs::write(receipt.workspace_path.join("input.txt"), "tampered\n").expect("tamper candidate");
    assert!(matches!(
        manager.open_candidate(candidate_id),
        Err(ShadowWorkspaceError::CandidateChanged)
    ));

    let second_id = ActionId::new();
    let first_attachment = AttachmentId::new();
    manager
        .create_from_attachment(
            second_id,
            first_attachment,
            "one.txt",
            b"one",
            Sha256Digest::hash(b"one"),
            false,
            1,
        )
        .expect("first identity");
    assert!(matches!(
        manager.create_from_attachment(
            second_id,
            AttachmentId::new(),
            "two.txt",
            b"two",
            Sha256Digest::hash(b"two"),
            false,
            2,
        ),
        Err(ShadowWorkspaceError::CandidateIdentityConflict)
    ));
}

#[test]
fn complete_profile_rejects_unsupported_input_and_checks_empty_directories_on_reopen() {
    let fixture = Fixture::new();
    let (grants, catalog, revision) = fixture.ready();
    let mut profile = fixture.manager().profile().clone();
    profile.version = 2;
    let manager = ShadowWorkspaceManager::open(profile).unwrap();
    let candidate = ActionId::new();
    assert!(
        fixture
            .create(&manager, &grants, &catalog, revision, candidate)
            .is_err()
    );
    assert!(
        !manager
            .profile()
            .state_root
            .join("candidates")
            .join(format!("candidate-{candidate}"))
            .exists()
    );
    fs::remove_file(fixture.source.join("linked.rs")).unwrap();
    fs::create_dir(fixture.source.join("empty")).unwrap();
    fs::create_dir(fixture.source.join(".git")).unwrap();
    fs::write(fixture.source.join(".git/index"), b"git-index-cache-v1").unwrap();
    fs::set_permissions(
        fixture.source.join("empty"),
        fs::Permissions::from_mode(0o750),
    )
    .unwrap();
    let receipt = fixture
        .create(&manager, &grants, &catalog, revision, candidate)
        .unwrap();
    assert_eq!(receipt.version, 2);
    assert_eq!(receipt.directories.as_ref().unwrap()["empty"], 0o750);
    assert!(receipt.protected_directories.contains_key(".git"));
    assert_eq!(receipt.protected_files[0].path, ".git/index");
    assert!(!receipt.workspace_path.join(".git").exists());
    assert_eq!(
        fs::read(receipt.workspace_path.join(".env")).unwrap(),
        fs::read(fixture.source.join(".env")).unwrap()
    );
    fs::write(fixture.source.join(".git/index"), b"git-index-cache-v2").unwrap();
    assert_eq!(manager.open_candidate(candidate).unwrap(), receipt);
    fs::set_permissions(
        receipt.workspace_path.join("empty"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    assert!(matches!(
        manager.open_candidate(candidate),
        Err(ShadowWorkspaceError::CandidateChanged)
    ));
    fs::set_permissions(
        receipt.workspace_path.join("empty"),
        fs::Permissions::from_mode(0o750),
    )
    .unwrap();
    fs::create_dir(receipt.workspace_path.join("unrecorded-empty")).unwrap();
    assert!(matches!(
        manager.open_candidate(candidate),
        Err(ShadowWorkspaceError::CandidateChanged)
    ));
}

#[test]
fn complete_profile_attachment_keeps_its_original_content_bound_contract() {
    let fixture = Fixture::new();
    let mut profile = fixture.manager().profile().clone();
    profile.version = 2;
    let manager = ShadowWorkspaceManager::open(profile).unwrap();
    let bytes = [0, 128, 255];
    let candidate = ActionId::new();
    let attachment = AttachmentId::new();
    let receipt = manager
        .create_from_attachment(
            candidate,
            attachment,
            "assets/design.dcp",
            &bytes,
            Sha256Digest::hash(&bytes),
            false,
            1,
        )
        .unwrap();
    assert_eq!(receipt.directories.as_ref().unwrap()["assets"], 0o700);
    assert_eq!(
        fs::read(receipt.workspace_path.join("assets/design.dcp")).unwrap(),
        bytes
    );
    assert_eq!(
        manager
            .create_from_attachment(
                candidate,
                attachment,
                "assets/design.dcp",
                &bytes,
                Sha256Digest::hash(&bytes),
                false,
                1
            )
            .unwrap(),
        receipt
    );
    assert!(
        manager
            .create_from_attachment(
                ActionId::new(),
                attachment,
                "bad.dcp",
                b"wrong",
                Sha256Digest::hash(&bytes),
                false,
                1
            )
            .is_err()
    );
}

#[test]
fn complete_profile_rejects_cataloged_source_drift_under_an_old_revision() {
    let fixture = Fixture::new();
    let (grants, catalog, revision) = fixture.ready();
    fs::write(
        fixture.source.join("src/lib.rs"),
        "pub fn answer() -> u32 { 7 }\n",
    )
    .unwrap();
    fs::remove_file(fixture.source.join("linked.rs")).unwrap();
    let mut profile = fixture.manager().profile().clone();
    profile.version = 2;
    let manager = ShadowWorkspaceManager::open(profile).unwrap();
    let candidate = ActionId::new();

    assert!(
        fixture
            .create(&manager, &grants, &catalog, revision, candidate)
            .is_err()
    );
    assert!(
        !manager
            .profile()
            .state_root
            .join("candidates")
            .join(format!("candidate-{candidate}"))
            .exists()
    );
}
