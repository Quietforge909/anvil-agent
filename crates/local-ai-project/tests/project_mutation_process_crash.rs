#[cfg(unix)]
use std::os::unix::{fs::OpenOptionsExt, process::ExitStatusExt};

use std::{
    fs::{self, File},
    io::Write as _,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use local_ai_core::{ActionId, ProjectId};
use local_ai_project::{ProjectCatalog, ProjectIndexLimits, ProjectMutationStatus};
use serde::{Deserialize, Serialize};
use tempfile::tempdir;

const CRASH_FIXTURE_ENV: &str = "LOCAL_AI_PROJECT_MUTATION_CRASH_FIXTURE";
const TIME_1: &str = "2026-08-24T16:00:00-07:00";
const TIME_2: &str = "2026-08-24T16:01:00-07:00";

#[derive(Debug, Deserialize, Serialize)]
struct CrashFixture {
    project_root: PathBuf,
    state_path: PathBuf,
    project_id: ProjectId,
    action_id: ActionId,
    target: String,
    marker: PathBuf,
    content: String,
}

fn atomic_publish(root: &Path, target: &str, content: &[u8]) {
    let temporary = root.join(".project-intelligence-crash-publish");
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)] options.mode(0o644);
    let mut file = options.open(&temporary).expect("create atomic fixture object");
    file.write_all(content).expect("write fixture object");
    file.sync_all().expect("sync fixture object");
    drop(file);
    fs::rename(&temporary, root.join(target)).expect("publish fixture object");
    local_ai_host::private_fs::sync_directory(root).expect("sync project directory");
}

fn synced_marker(path: &Path) {
    let mut file = File::create(path).expect("create marker");
    file.write_all(b"published").expect("write marker");
    file.sync_all().expect("sync marker");
}

#[test]
fn crash_worker() {
    let Some(fixture_path) = std::env::var_os(CRASH_FIXTURE_ENV) else {
        return;
    };
    let fixture: CrashFixture =
        serde_json::from_slice(&fs::read(fixture_path).expect("read fixture"))
            .expect("decode fixture");
    let catalog = ProjectCatalog::open(
        &fixture.state_path,
        fixture.project_id,
        &fixture.project_root,
        ProjectIndexLimits::default(),
        TIME_1,
    )
    .expect("open child catalog");
    let ticket = catalog
        .load_mutation_ticket(fixture.action_id)
        .expect("load child ticket")
        .expect("child ticket exists");
    assert_eq!(ticket.status, ProjectMutationStatus::Prepared);
    assert_eq!(ticket.path, fixture.target);
    drop(catalog);
    atomic_publish(
        &fixture.project_root,
        &fixture.target,
        fixture.content.as_bytes(),
    );
    synced_marker(&fixture.marker);
    loop {
        thread::park();
    }
}

fn spawn_worker(fixture: &Path) -> Child {
    Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", "crash_worker", "--nocapture"])
        .env(CRASH_FIXTURE_ENV, fixture)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn worker")
}

fn kill_after_marker(mut child: Child, marker: &Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !marker.exists() {
        if let Some(status) = child.try_wait().expect("poll worker") {
            panic!("worker exited before publication marker: {status}");
        }
        assert!(Instant::now() < deadline, "publication marker timed out");
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(fs::read(marker).expect("marker"), b"published");
    child.kill().expect("SIGKILL worker");
    let status = child.wait().expect("reap worker");
    #[cfg(unix)]
    assert_eq!(status.signal(), Some(9));
    #[cfg(windows)]
    assert!(!status.success());
}

#[test]
fn sigkill_after_publication_reconciles_one_exact_current_snapshot() {
    let directory = tempdir().expect("temporary directory");
    let project = directory.path().join("project");
    let control = directory.path().join("control");
    fs::create_dir(&project).expect("project");
    fs::create_dir(&control).expect("control");
    fs::write(project.join("base.rs"), "pub fn base() {}\n").expect("base source");
    let state_path = control.join("project.sqlite3");
    let project_id = ProjectId::new();
    let action_id = ActionId::new();
    let mut catalog = ProjectCatalog::open(
        &state_path,
        project_id,
        &project,
        ProjectIndexLimits::default(),
        TIME_1,
    )
    .expect("catalog");
    catalog.refresh(TIME_1).expect("initial refresh");
    catalog
        .prepare_mutation(action_id, "published.rs", TIME_1)
        .expect("prepare mutation");
    drop(catalog);

    let marker = control.join("published.marker");
    let fixture_path = control.join("crash-fixture.json");
    let content = "pub fn survived_sigkill() {}\n";
    let fixture = CrashFixture {
        project_root: project.clone(),
        state_path: state_path.clone(),
        project_id,
        action_id,
        target: "published.rs".into(),
        marker: marker.clone(),
        content: content.into(),
    };
    fs::write(
        &fixture_path,
        serde_json::to_vec(&fixture).expect("encode fixture"),
    )
    .expect("write fixture");
    kill_after_marker(spawn_worker(&fixture_path), &marker);
    assert_eq!(
        fs::read_to_string(project.join("published.rs")).expect("published target"),
        content
    );

    let mut reopened = ProjectCatalog::open(
        &state_path,
        project_id,
        &project,
        ProjectIndexLimits::default(),
        TIME_2,
    )
    .expect("reopen catalog");
    assert!(reopened.current_snapshot().is_err());
    let receipts = reopened
        .reconcile_pending_mutations(TIME_2)
        .expect("reconcile pending mutation");
    assert_eq!(receipts.len(), 1);
    let receipt = &receipts[0];
    assert_eq!(receipt.ticket.action_id, action_id);
    assert_eq!(receipt.ticket.status, ProjectMutationStatus::Refreshed);
    assert!(receipt.workspace_mutated);
    assert!(receipt.project_context_current);
    assert!(receipt.reconciled_after_interruption);
    assert!(receipt.created_paths.contains(&"published.rs".into()));
    let snapshot = reopened
        .current_snapshot()
        .expect("load reconciled snapshot")
        .expect("snapshot");
    assert!(snapshot.files.iter().any(|file| {
        file.path == "published.rs"
            && file.content_sha256 == local_ai_core::Sha256Digest::hash(content.as_bytes())
    }));
    assert!(
        reopened
            .reconcile_pending_mutations(TIME_2)
            .expect("idempotent reconciliation")
            .is_empty()
    );
    reopened.integrity_check().expect("catalog integrity");
    assert!(!project.read_dir().expect("project listing").any(|entry| {
        entry
            .expect("entry")
            .file_name()
            .to_string_lossy()
            .starts_with(".project-intelligence-crash")
    }));
}
