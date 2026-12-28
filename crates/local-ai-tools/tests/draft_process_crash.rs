use local_ai_core::{ActionId, DraftId, Sha256Digest, TaskId};
use local_ai_store::{DraftStatus, DraftStore, EvidenceStore};
use local_ai_tools::{
    DraftLimits, DraftManager, DraftManagerError, FileImportRequest, NativeProjectFilesystem,
    ProjectPath, WorkspaceRevisionProvider,
};
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::fs::{self, File};
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::tempdir;

const CRASH_FIXTURE_ENV: &str = "LOCAL_AI_DRAFT_CRASH_FIXTURE";

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum CrashMode {
    ObjectSynced,
    TargetPublished,
}

#[derive(Debug, Deserialize, Serialize)]
struct CrashFixture {
    mode: CrashMode,
    project_root: PathBuf,
    evidence_root: PathBuf,
    database: PathBuf,
    marker: PathBuf,
    draft_id: DraftId,
    publication_action: ActionId,
    content: String,
}

struct FixtureRevision(Cell<Sha256Digest>);

impl FixtureRevision {
    fn new(value: Sha256Digest) -> Self {
        Self(Cell::new(value))
    }

    fn set(&self, value: Sha256Digest) {
        self.0.set(value);
    }
}

impl WorkspaceRevisionProvider for FixtureRevision {
    fn current_workspace_revision(&self) -> Result<Sha256Digest, DraftManagerError> {
        Ok(self.0.get())
    }
}

fn request(name: &str) -> Sha256Digest {
    Sha256Digest::hash(name.as_bytes())
}

fn write_synced_marker(path: &Path) {
    let mut marker = File::create(path).expect("create crash marker");
    marker.write_all(b"ready").expect("write crash marker");
    marker.sync_all().expect("sync crash marker");
}

fn park_until_killed() -> ! {
    loop {
        thread::park();
    }
}

#[test]
fn crash_worker() {
    let Some(fixture_path) = std::env::var_os(CRASH_FIXTURE_ENV) else {
        return;
    };
    let fixture: CrashFixture =
        serde_json::from_slice(&fs::read(fixture_path).expect("read crash fixture"))
            .expect("decode crash fixture");
    let evidence = EvidenceStore::open(&fixture.evidence_root).expect("open child evidence");
    match fixture.mode {
        CrashMode::ObjectSynced => {
            evidence
                .put_bytes(fixture.content.as_bytes())
                .expect("synchronize orphan object");
        }
        CrashMode::TargetPublished => {
            let store = DraftStore::open(&fixture.database, 1).expect("open child draft store");
            let head = store
                .get(fixture.draft_id)
                .expect("load child draft")
                .expect("child draft exists");
            let mut bytes = Vec::with_capacity(
                usize::try_from(head.accepted_bytes).expect("accepted bytes fit usize"),
            );
            for chunk in store.chunks(head.draft_id).expect("load child chunks") {
                bytes.extend_from_slice(
                    &evidence
                        .read_verified(chunk.evidence_sha256, chunk.byte_count, 8 * 1024 * 1024)
                        .expect("verify child chunk"),
                );
            }
            assert_eq!(
                u64::try_from(bytes.len()).expect("published length"),
                head.accepted_bytes
            );
            assert_eq!(Sha256Digest::hash(&bytes), head.content_sha256);
            let filesystem =
                NativeProjectFilesystem::open(&fixture.project_root, 8 * 1024 * 1024, 128)
                    .expect("open child filesystem");
            filesystem
                .import_file(
                    &FileImportRequest {
                        operation_id: fixture.publication_action,
                        path: ProjectPath::parse(head.path).expect("child path"),
                        expected_sha256: head.preimage_sha256,
                        source_sha256: head.content_sha256,
                        source_bytes: head.accepted_bytes,
                    },
                    bytes.as_slice(),
                )
                .expect("publish before kill");
        }
    }
    write_synced_marker(&fixture.marker);
    park_until_killed();
}

fn spawn_crash_worker(fixture_path: &Path) -> Child {
    Command::new(std::env::current_exe().expect("current test executable"))
        .args(["--exact", "crash_worker", "--nocapture"])
        .env(CRASH_FIXTURE_ENV, fixture_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn crash worker")
}

fn kill_after_marker(mut child: Child, marker: &Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if marker.exists() {
            break;
        }
        if let Some(status) = child.try_wait().expect("poll crash worker") {
            panic!("crash worker exited before marker: {status}");
        }
        assert!(Instant::now() < deadline, "crash worker marker timed out");
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(fs::read(marker).expect("read marker"), b"ready");
    child.kill().expect("terminate exact crash worker");
    let status = child.wait().expect("reap crash worker");
    #[cfg(unix)]
    assert_eq!(status.signal(), Some(9));
    #[cfg(windows)]
    assert!(!status.success());
}

#[test]
#[allow(clippy::too_many_lines)]
fn real_process_kills_preserve_unsettled_object_and_reconcile_exact_publication() {
    let directory = tempdir().expect("temporary directory");
    let project = directory.path().join("project");
    let control = directory.path().join("control");
    let evidence_root = control.join("evidence");
    let database = control.join("drafts.db");
    fs::create_dir(&project).expect("project");
    fs::create_dir(&control).expect("control");
    let filesystem =
        NativeProjectFilesystem::open(&project, 8 * 1024 * 1024, 128).expect("filesystem");
    let evidence = EvidenceStore::open(&evidence_root).expect("evidence");
    let revision = FixtureRevision::new(request("crash revision"));
    let task_id = TaskId::new();
    let content = "durable bytes published only through exact recovery\n";
    let staged = {
        let mut store = DraftStore::open(&database, 1).expect("draft store");
        let mut manager = DraftManager::new(
            task_id,
            &mut store,
            &evidence,
            &filesystem,
            &revision,
            DraftLimits::default(),
        )
        .expect("manager");
        let begun = manager
            .begin(
                ActionId::new(),
                request("crash begin"),
                &ProjectPath::parse("crash.txt").expect("path"),
                100,
            )
            .expect("begin")
            .draft;
        manager
            .append(
                ActionId::new(),
                request("crash append"),
                begun.draft_id,
                begun.version,
                0,
                begun.base_workspace_revision,
                content,
                200,
            )
            .expect("append")
            .draft
    };

    let orphan_content = "object synchronized before SQLite settlement";
    let orphan_marker = control.join("object-synced.marker");
    let orphan_fixture_path = control.join("object-crash.json");
    let orphan_fixture = CrashFixture {
        mode: CrashMode::ObjectSynced,
        project_root: project.clone(),
        evidence_root: evidence_root.clone(),
        database: database.clone(),
        marker: orphan_marker.clone(),
        draft_id: staged.draft_id,
        publication_action: ActionId::new(),
        content: orphan_content.into(),
    };
    fs::write(
        &orphan_fixture_path,
        serde_json::to_vec(&orphan_fixture).expect("encode object fixture"),
    )
    .expect("write object fixture");
    kill_after_marker(spawn_crash_worker(&orphan_fixture_path), &orphan_marker);
    let orphan_digest = Sha256Digest::hash(orphan_content.as_bytes());
    evidence
        .verify(orphan_digest)
        .expect("orphan survived kill");
    let reopened = DraftStore::open(&database, 1).expect("reopen after object kill");
    assert_eq!(
        reopened.get(staged.draft_id).expect("head").expect("draft"),
        staged
    );
    assert_eq!(reopened.chunks(staged.draft_id).expect("chunks").len(), 1);
    assert!(
        fs::read_dir(evidence_root.join("staging"))
            .expect("evidence staging")
            .next()
            .is_none()
    );
    drop(reopened);

    let publication_action = ActionId::new();
    let publication_marker = control.join("target-published.marker");
    let publication_fixture_path = control.join("publication-crash.json");
    let publication_fixture = CrashFixture {
        mode: CrashMode::TargetPublished,
        project_root: project.clone(),
        evidence_root: evidence_root.clone(),
        database: database.clone(),
        marker: publication_marker.clone(),
        draft_id: staged.draft_id,
        publication_action,
        content: String::new(),
    };
    fs::write(
        &publication_fixture_path,
        serde_json::to_vec(&publication_fixture).expect("encode publication fixture"),
    )
    .expect("write publication fixture");
    kill_after_marker(
        spawn_crash_worker(&publication_fixture_path),
        &publication_marker,
    );
    assert_eq!(
        fs::read_to_string(project.join("crash.txt")).expect("published target"),
        content
    );
    let mut reopened = DraftStore::open(&database, 1).expect("reopen after publication kill");
    assert_eq!(
        reopened
            .get(staged.draft_id)
            .expect("head")
            .expect("draft")
            .status,
        DraftStatus::Open
    );
    let mut manager = DraftManager::new(
        task_id,
        &mut reopened,
        &evidence,
        &filesystem,
        &revision,
        DraftLimits::default(),
    )
    .expect("reconciliation manager");
    let reconciled = manager
        .reconcile_commit(
            publication_action,
            request("publication commit"),
            staged.draft_id,
            staged.version,
            staged.base_workspace_revision,
            300,
        )
        .expect("reconcile published bytes");
    assert!(reconciled.reconciled_after_publication);
    assert!(!reconciled.workspace_mutated);
    assert_eq!(reconciled.draft.status, DraftStatus::Committed);
    assert!(
        fs::read_dir(&project)
            .expect("project listing")
            .all(|entry| !entry
                .expect("project entry")
                .file_name()
                .to_string_lossy()
                .starts_with(".local-ai-"))
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn concurrent_readers_observe_only_old_or_complete_new_files_and_no_temporary_leaks() {
    let directory = tempdir().expect("temporary directory");
    let project = directory.path().join("project");
    let control = directory.path().join("control");
    fs::create_dir(&project).expect("project");
    fs::create_dir(&control).expect("control");
    let old = "A".repeat(512 * 1024);
    let new = "B".repeat(512 * 1024);
    let target = project.join("atomic.txt");
    fs::write(&target, &old).expect("old target");
    let filesystem = NativeProjectFilesystem::open(&project, 1024 * 1024, 128).expect("filesystem");
    let evidence = EvidenceStore::open(control.join("evidence")).expect("evidence");
    let mut store = DraftStore::open(control.join("drafts.db"), 1).expect("draft store");
    let revision = FixtureRevision::new(request("atomic revision zero"));
    let limits = DraftLimits {
        max_chunk_bytes: 1024 * 1024,
        max_recovered_chunk_bytes: 4 * 1024,
        max_draft_bytes: 1024 * 1024,
        max_inspect_bytes: 16 * 1024,
        replay_conflict_prefix_bytes: 512,
    };
    let mut manager = DraftManager::new(
        TaskId::new(),
        &mut store,
        &evidence,
        &filesystem,
        &revision,
        limits,
    )
    .expect("manager");

    let stop = Arc::new(AtomicBool::new(false));
    let reader_stop = Arc::clone(&stop);
    let reader_target = target.clone();
    let reader_old = old.as_bytes().to_vec();
    let reader_new = new.clone().into_bytes();
    let reader = thread::spawn(move || {
        let mut samples = 0_u64;
        while !reader_stop.load(Ordering::Acquire) {
            let observed = fs::read(&reader_target).map_err(|error| error.to_string())?;
            if observed != reader_old && observed != reader_new {
                return Err("reader observed a partial or foreign target".to_owned());
            }
            samples = samples.saturating_add(1);
        }
        Ok::<u64, String>(samples)
    });

    for iteration in 0_i64..20 {
        let content = if iteration % 2 == 0 {
            new.as_str()
        } else {
            old.as_str()
        };
        let begun = manager
            .begin(
                ActionId::new(),
                request(&format!("atomic begin {iteration}")),
                &ProjectPath::parse("atomic.txt").expect("path"),
                1000 + iteration * 10,
            )
            .expect("begin")
            .draft;
        let staged = manager
            .append(
                ActionId::new(),
                request(&format!("atomic append {iteration}")),
                begun.draft_id,
                begun.version,
                0,
                begun.base_workspace_revision,
                content,
                1001 + iteration * 10,
            )
            .expect("append")
            .draft;
        let committed = manager
            .commit(
                ActionId::new(),
                request(&format!("atomic commit {iteration}")),
                staged.draft_id,
                staged.version,
                staged.base_workspace_revision,
                1002 + iteration * 10,
            )
            .expect("commit");
        assert!(committed.workspace_mutated);
        revision.set(request(&format!("atomic revision {}", iteration + 1)));
    }
    stop.store(true, Ordering::Release);
    let samples = reader
        .join()
        .expect("reader join")
        .expect("atomic reader result");
    assert!(samples > 20);
    assert_eq!(fs::read(&target).expect("final target"), old.as_bytes());
    assert!(
        fs::read_dir(&project)
            .expect("project listing")
            .all(|entry| !entry
                .expect("project entry")
                .file_name()
                .to_string_lossy()
                .starts_with(".local-ai-"))
    );
    assert_eq!(store.integrity_check().expect("draft integrity"), "ok");
}
