#![cfg(target_os = "linux")]

use local_ai_controller::{RepositorySnapshot, RepositorySnapshotLimits};
use local_ai_core::{ActionId, CompletionCandidateId, Sha256Digest, WorkbenchId};
use local_ai_store::EvidenceStore;
use local_ai_tools::{
    LinuxProjectFilesystem, WorkspacePublicationError, WorkspacePublicationManager,
    WorkspacePublicationProfile, WorkspacePublicationRequest, WorkspaceRollbackPolicy,
    repository::{capture_repository_snapshot, write_repository_snapshot},
};
use std::{fs, os::unix::fs::PermissionsExt as _, path::Path};

const LIMITS: RepositorySnapshotLimits = RepositorySnapshotLimits {
    max_files: 64,
    max_entries: 128,
    max_file_bytes: 1024 * 1024,
    max_total_bytes: 4 * 1024 * 1024,
};

struct Fixture {
    root: tempfile::TempDir,
    destination: std::path::PathBuf,
    state_root: std::path::PathBuf,
    evidence: EvidenceStore,
    preimage: RepositorySnapshot,
    postimage: RepositorySnapshot,
    request: WorkspacePublicationRequest,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let destination = root.path().join("owner-project");
        fs::create_dir(&destination).unwrap();
        fs::set_permissions(&destination, fs::Permissions::from_mode(0o750)).unwrap();
        fs::create_dir(destination.join("src")).unwrap();
        fs::set_permissions(destination.join("src"), fs::Permissions::from_mode(0o750)).unwrap();
        fs::write(
            destination.join("src/lib.rs"),
            "pub fn value() -> u32 { 1 }\n",
        )
        .unwrap();
        fs::write(destination.join("old.bin"), [0, 1, 2, 3]).unwrap();
        fs::set_permissions(
            destination.join("old.bin"),
            fs::Permissions::from_mode(0o640),
        )
        .unwrap();

        let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
        let preimage = snapshot(&destination, &evidence);
        let candidate = root.path().join("accepted-candidate");
        fs::create_dir(&candidate).unwrap();
        fs::create_dir(candidate.join("src")).unwrap();
        fs::create_dir(candidate.join("empty")).unwrap();
        fs::set_permissions(candidate.join("src"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(candidate.join("empty"), fs::Permissions::from_mode(0o711)).unwrap();
        fs::write(
            candidate.join("src/lib.rs"),
            "pub fn value() -> u32 { 2 }\n",
        )
        .unwrap();
        fs::write(candidate.join("new.bin"), [255, 0, 128]).unwrap();
        fs::set_permissions(candidate.join("new.bin"), fs::Permissions::from_mode(0o660)).unwrap();
        let postimage = snapshot(&candidate, &evidence);
        let verification_evidence_sha256 = evidence
            .put_bytes(b"unchanged verifier pass")
            .unwrap()
            .sha256;
        let owner_approval_sha256 = evidence
            .put_bytes(b"owner approved this exact publication")
            .unwrap()
            .sha256;
        let request = WorkspacePublicationRequest {
            publication_id: ActionId::new(),
            workbench_id: WorkbenchId::new(),
            completion_candidate_id: CompletionCandidateId::new(),
            candidate_revision_sha256: Sha256Digest::hash(b"accepted candidate revision"),
            verification_evidence_sha256,
            owner_approval_sha256,
            rollback_policy: WorkspaceRollbackPolicy::RetainUntilExplicitOwnerAction,
            destination: destination.clone(),
            prepared_at_ms: 1_800_000_000_000,
        };
        let state_root = root.path().join("publication-state");
        Self {
            root,
            destination,
            state_root,
            evidence,
            preimage,
            postimage,
            request,
        }
    }

    fn profile(&self) -> WorkspacePublicationProfile {
        WorkspacePublicationProfile {
            version: 1,
            state_root: self.state_root.clone(),
            maximum_files: LIMITS.max_files,
            maximum_entries: LIMITS.max_entries,
            maximum_file_bytes: LIMITS.max_file_bytes,
            maximum_total_bytes: LIMITS.max_total_bytes,
        }
    }

    fn manager(&self) -> WorkspacePublicationManager {
        WorkspacePublicationManager::open(self.profile()).unwrap()
    }

    fn root_path(&self) -> &Path {
        self.root.path()
    }
}

fn snapshot(root: &Path, evidence: &EvidenceStore) -> RepositorySnapshot {
    let filesystem = LinuxProjectFilesystem::open_read_only(
        root,
        usize::try_from(LIMITS.max_file_bytes).unwrap(),
        LIMITS.max_entries,
    )
    .unwrap();
    capture_repository_snapshot(&filesystem, evidence, LIMITS, |_| true).unwrap()
}

#[test]
#[allow(clippy::too_many_lines)] // One prepare/publish/replay/restart contract.
fn exact_publication_is_idempotent_and_retains_the_preimage_for_rollback() {
    let fixture = Fixture::new();
    let manager = fixture.manager();
    assert!(
        manager
            .pending_publications(&fixture.evidence)
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        WorkspacePublicationManager::open(fixture.profile()),
        Err(WorkspacePublicationError::LockUnavailable)
    ));
    let prepared = manager
        .prepare(
            &fixture.evidence,
            &fixture.request,
            &fixture.preimage,
            &fixture.postimage,
        )
        .unwrap();
    assert_eq!(
        fs::read_to_string(fixture.destination.join("src/lib.rs")).unwrap(),
        "pub fn value() -> u32 { 1 }\n"
    );
    assert_eq!(
        fs::read_to_string(prepared.intent.rollback_path.join("src/lib.rs")).unwrap(),
        "pub fn value() -> u32 { 2 }\n"
    );
    assert_eq!(
        manager
            .prepare(
                &fixture.evidence,
                &fixture.request,
                &fixture.preimage,
                &fixture.postimage,
            )
            .unwrap(),
        prepared
    );
    assert_eq!(
        manager.pending_publications(&fixture.evidence).unwrap(),
        vec![prepared.intent.clone()]
    );

    let receipt = manager
        .publish(
            &fixture.evidence,
            fixture.request.publication_id,
            fixture.request.prepared_at_ms + 1,
        )
        .unwrap();
    assert!(!receipt.reconciled_after_exchange);
    assert!(receipt.rollback_retained);
    assert_eq!(
        receipt.rollback_policy,
        WorkspaceRollbackPolicy::RetainUntilExplicitOwnerAction
    );
    assert_eq!(
        fs::read_to_string(fixture.destination.join("src/lib.rs")).unwrap(),
        "pub fn value() -> u32 { 2 }\n"
    );
    assert_eq!(
        fs::read_to_string(receipt.rollback_path.join("src/lib.rs")).unwrap(),
        "pub fn value() -> u32 { 1 }\n"
    );
    assert_eq!(
        fs::metadata(&fixture.destination)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o750
    );
    assert_eq!(
        fs::metadata(&receipt.rollback_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o750
    );
    assert_eq!(
        manager
            .publish(
                &fixture.evidence,
                fixture.request.publication_id,
                fixture.request.prepared_at_ms + 99,
            )
            .unwrap(),
        receipt
    );
    assert!(
        manager
            .pending_publications(&fixture.evidence)
            .unwrap()
            .is_empty()
    );
    drop(manager);

    let restarted = fixture.manager();
    assert!(
        restarted
            .pending_publications(&fixture.evidence)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        restarted
            .open_receipt(&fixture.evidence, fixture.request.publication_id)
            .unwrap(),
        receipt
    );
    assert_eq!(
        restarted
            .prepare(
                &fixture.evidence,
                &fixture.request,
                &fixture.preimage,
                &fixture.postimage,
            )
            .unwrap(),
        prepared
    );
    let mut changed = fixture.request.clone();
    changed.owner_approval_sha256 = fixture
        .evidence
        .put_bytes(b"different publication approval")
        .unwrap()
        .sha256;
    assert!(matches!(
        restarted.prepare(
            &fixture.evidence,
            &changed,
            &fixture.preimage,
            &fixture.postimage,
        ),
        Err(WorkspacePublicationError::ChangedReplay)
    ));
}

#[test]
fn restart_reconciles_an_exchange_that_happened_before_the_receipt() {
    let fixture = Fixture::new();
    let manager = fixture.manager();
    let prepared = manager
        .prepare(
            &fixture.evidence,
            &fixture.request,
            &fixture.preimage,
            &fixture.postimage,
        )
        .unwrap();
    drop(manager);

    let mut destination = LinuxProjectFilesystem::open(
        &fixture.destination,
        usize::try_from(LIMITS.max_file_bytes).unwrap(),
        LIMITS.max_entries,
    )
    .unwrap();
    let staged = LinuxProjectFilesystem::open(
        &prepared.intent.rollback_path,
        usize::try_from(LIMITS.max_file_bytes).unwrap(),
        LIMITS.max_entries,
    )
    .unwrap();
    destination.exchange_root(staged).unwrap();

    let restarted = fixture.manager();
    assert_eq!(
        restarted.pending_publications(&fixture.evidence).unwrap(),
        vec![prepared.intent.clone()]
    );
    let receipt = restarted
        .publish(
            &fixture.evidence,
            fixture.request.publication_id,
            fixture.request.prepared_at_ms + 2,
        )
        .unwrap();
    assert!(receipt.reconciled_after_exchange);
    assert_eq!(
        snapshot(&fixture.destination, &fixture.evidence),
        fixture.postimage
    );
    assert_eq!(
        snapshot(&receipt.rollback_path, &fixture.evidence),
        fixture.preimage
    );
}

#[test]
fn restart_recovers_intent_with_or_without_the_prepared_staging_marker() {
    for keep_staging in [false, true] {
        let fixture = Fixture::new();
        let manager = fixture.manager();
        let preparation = manager
            .prepare(
                &fixture.evidence,
                &fixture.request,
                &fixture.preimage,
                &fixture.postimage,
            )
            .unwrap();
        fs::remove_file(preparation.intent.entry_path.join("prepared.json")).unwrap();
        if !keep_staging {
            fs::remove_dir_all(&preparation.intent.rollback_path).unwrap();
        }
        drop(manager);

        let restarted = fixture.manager();
        let recovered = restarted
            .prepare(
                &fixture.evidence,
                &fixture.request,
                &fixture.preimage,
                &fixture.postimage,
            )
            .unwrap();
        assert_eq!(recovered.intent, preparation.intent);
        assert_eq!(
            snapshot(&recovered.intent.rollback_path, &fixture.evidence),
            fixture.postimage
        );
        let receipt = restarted
            .publish(
                &fixture.evidence,
                fixture.request.publication_id,
                fixture.request.prepared_at_ms + 1,
            )
            .unwrap();
        assert_eq!(
            snapshot(&fixture.destination, &fixture.evidence),
            fixture.postimage
        );
        assert_eq!(
            snapshot(&receipt.rollback_path, &fixture.evidence),
            fixture.preimage
        );
    }
}

#[test]
fn destination_drift_blocks_exchange_until_the_exact_preimage_is_restored() {
    let fixture = Fixture::new();
    let manager = fixture.manager();
    let prepared = manager
        .prepare(
            &fixture.evidence,
            &fixture.request,
            &fixture.preimage,
            &fixture.postimage,
        )
        .unwrap();
    fs::write(
        fixture.destination.join("src/lib.rs"),
        "owner changed the source\n",
    )
    .unwrap();
    assert!(matches!(
        manager.publish(
            &fixture.evidence,
            fixture.request.publication_id,
            fixture.request.prepared_at_ms + 1,
        ),
        Err(WorkspacePublicationError::SnapshotChanged)
    ));
    assert_eq!(
        fs::read_to_string(prepared.intent.rollback_path.join("src/lib.rs")).unwrap(),
        "pub fn value() -> u32 { 2 }\n"
    );
    fs::write(
        fixture.destination.join("src/lib.rs"),
        "pub fn value() -> u32 { 1 }\n",
    )
    .unwrap();
    let receipt = manager
        .publish(
            &fixture.evidence,
            fixture.request.publication_id,
            fixture.request.prepared_at_ms + 2,
        )
        .unwrap();
    assert_eq!(
        snapshot(&fixture.destination, &fixture.evidence),
        fixture.postimage
    );
    assert_eq!(
        snapshot(&receipt.rollback_path, &fixture.evidence),
        fixture.preimage
    );
}

#[test]
fn corrupt_postimage_evidence_never_creates_an_intent_or_staging_path() {
    let fixture = Fixture::new();
    let corrupt = fixture.postimage.files()[0].content_sha256;
    fs::write(fixture.evidence.object_path(corrupt), b"corrupt").unwrap();
    let manager = fixture.manager();
    assert!(
        manager
            .prepare(
                &fixture.evidence,
                &fixture.request,
                &fixture.preimage,
                &fixture.postimage,
            )
            .is_err()
    );
    assert!(
        !fixture
            .state_root
            .join("publications")
            .join(format!("publication-{}", fixture.request.publication_id))
            .exists()
    );
    let rollback = fixture.destination.parent().unwrap().join(format!(
        ".local-ai-publication-{}",
        fixture.request.publication_id
    ));
    assert!(!rollback.exists());
    assert_eq!(
        snapshot(&fixture.destination, &fixture.evidence),
        fixture.preimage
    );
}

#[test]
fn prepared_replay_detects_rollback_tampering_before_any_exchange() {
    let fixture = Fixture::new();
    let manager = fixture.manager();
    let prepared = manager
        .prepare(
            &fixture.evidence,
            &fixture.request,
            &fixture.preimage,
            &fixture.postimage,
        )
        .unwrap();
    fs::write(
        prepared.intent.rollback_path.join("src/lib.rs"),
        "tampered staged postimage\n",
    )
    .unwrap();
    assert!(matches!(
        manager.prepare(
            &fixture.evidence,
            &fixture.request,
            &fixture.preimage,
            &fixture.postimage,
        ),
        Err(WorkspacePublicationError::SnapshotChanged)
    ));
    assert_eq!(
        fs::read_to_string(fixture.destination.join("src/lib.rs")).unwrap(),
        "pub fn value() -> u32 { 1 }\n"
    );
    assert!(matches!(
        manager.open_receipt(&fixture.evidence, fixture.request.publication_id),
        Err(WorkspacePublicationError::PublicationPending)
    ));
}

#[test]
fn identical_preimage_bytes_under_a_different_inode_do_not_authorize_exchange() {
    let fixture = Fixture::new();
    let manager = fixture.manager();
    let prepared = manager
        .prepare(
            &fixture.evidence,
            &fixture.request,
            &fixture.preimage,
            &fixture.postimage,
        )
        .unwrap();
    let displaced = fixture.root_path().join("displaced-owner-project");
    fs::rename(&fixture.destination, &displaced).unwrap();
    fs::create_dir(&fixture.destination).unwrap();
    write_repository_snapshot(&fixture.destination, &fixture.preimage, &fixture.evidence).unwrap();
    fs::set_permissions(&fixture.destination, fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(
        snapshot(&fixture.destination, &fixture.evidence),
        fixture.preimage
    );
    assert!(matches!(
        manager.publish(
            &fixture.evidence,
            fixture.request.publication_id,
            fixture.request.prepared_at_ms + 1,
        ),
        Err(WorkspacePublicationError::AmbiguousPublication)
    ));
    assert_eq!(
        snapshot(&prepared.intent.rollback_path, &fixture.evidence),
        fixture.postimage
    );
    assert!(displaced.exists());
}

#[test]
fn tampered_immutable_intent_fails_closed_without_touching_the_destination() {
    let fixture = Fixture::new();
    let manager = fixture.manager();
    let prepared = manager
        .prepare(
            &fixture.evidence,
            &fixture.request,
            &fixture.preimage,
            &fixture.postimage,
        )
        .unwrap();
    let intent_path = prepared.intent.entry_path.join("intent.json");
    let mut bytes = fs::read(&intent_path).unwrap();
    let changed = bytes.iter_mut().find(|byte| **byte == b'1').unwrap();
    *changed = b'2';
    fs::write(intent_path, bytes).unwrap();
    assert!(
        manager
            .publish(
                &fixture.evidence,
                fixture.request.publication_id,
                fixture.request.prepared_at_ms + 1,
            )
            .is_err()
    );
    assert_eq!(
        fs::read_to_string(fixture.destination.join("src/lib.rs")).unwrap(),
        "pub fn value() -> u32 { 1 }\n"
    );
    assert_eq!(
        snapshot(&prepared.intent.rollback_path, &fixture.evidence),
        fixture.postimage
    );
}

#[test]
fn equal_preimage_and_postimage_still_use_inode_state_for_exact_replay() {
    let fixture = Fixture::new();
    let manager = fixture.manager();
    let preparation = manager
        .prepare(
            &fixture.evidence,
            &fixture.request,
            &fixture.preimage,
            &fixture.preimage,
        )
        .unwrap();
    let receipt = manager
        .publish(
            &fixture.evidence,
            fixture.request.publication_id,
            fixture.request.prepared_at_ms + 1,
        )
        .unwrap();
    assert!(!receipt.reconciled_after_exchange);
    assert_eq!(
        snapshot(&fixture.destination, &fixture.evidence),
        fixture.preimage
    );
    assert_eq!(
        snapshot(&preparation.intent.rollback_path, &fixture.evidence),
        fixture.preimage
    );
    assert_eq!(
        manager
            .publish(
                &fixture.evidence,
                fixture.request.publication_id,
                fixture.request.prepared_at_ms + 2,
            )
            .unwrap(),
        receipt
    );
}
