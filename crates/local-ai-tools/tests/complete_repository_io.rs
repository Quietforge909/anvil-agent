#![cfg(any(target_os = "linux", windows))]

use local_ai_controller::RepositorySnapshotLimits;
use local_ai_store::EvidenceStore;
use local_ai_tools::{
    NativeProjectFilesystem as LinuxProjectFilesystem,
    repository::{capture_repository_snapshot, write_repository_snapshot},
};
#[cfg(target_os = "linux")]
use std::os::unix::fs::{PermissionsExt, symlink};
#[cfg(windows)]
use std::os::windows::fs::symlink_file as symlink;
use std::{collections::BTreeMap, fs, path::Path};
#[cfg(target_os = "linux")]
fn set_mode(path: impl AsRef<Path>, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}
#[cfg(windows)]
fn set_mode(path: impl AsRef<Path>, mode: u32) {
    let path = path.as_ref();
    let mut permissions = fs::metadata(path).unwrap().permissions();
    permissions.set_readonly(mode & 0o222 == 0);
    fs::set_permissions(path, permissions).unwrap();
}
#[cfg(target_os = "linux")]
fn native_directory_mode(mode: u32) -> u32 {
    mode
}
#[cfg(windows)]
fn native_directory_mode(_mode: u32) -> u32 {
    0o755
}
#[cfg(target_os = "linux")]
fn native_file_mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}
#[cfg(windows)]
fn native_file_mode(path: &Path) -> u32 {
    if fs::metadata(path).unwrap().permissions().readonly() {
        0o444
    } else {
        0o644
    }
}
#[cfg(target_os = "linux")]
fn expected_file_mode(mode: u32) -> u32 {
    mode
}
#[cfg(windows)]
fn expected_file_mode(mode: u32) -> u32 {
    if mode & 0o222 == 0 { 0o444 } else { 0o644 }
}

const LIMITS: RepositorySnapshotLimits = RepositorySnapshotLimits {
    max_files: 32,
    max_entries: 64,
    max_file_bytes: 1024 * 1024,
    max_total_bytes: 4 * 1024 * 1024,
};

#[test]
fn complete_repository_round_trip_preserves_bytes_modes_directories_and_authority() {
    let source = tempfile::tempdir().unwrap();
    fs::create_dir(source.path().join("src")).unwrap();
    fs::create_dir(source.path().join("empty")).unwrap();
    fs::create_dir(source.path().join("empty/nested")).unwrap();
    set_mode(source.path().join("src"), 0o750);
    set_mode(source.path().join("empty"), 0o711);
    set_mode(source.path().join("empty/nested"), 0o700);
    fs::write(source.path().join("src/main.rs"), b"fn main() {}\n").unwrap();
    fs::write(source.path().join("artifact.bin"), [0, 255, 128, 10]).unwrap();
    set_mode(source.path().join("src/main.rs"), 0o640);
    set_mode(source.path().join("artifact.bin"), 0o660);

    let evidence_root = tempfile::tempdir().unwrap();
    let evidence = EvidenceStore::open(evidence_root.path().join("evidence")).unwrap();
    let source_filesystem = LinuxProjectFilesystem::open(source.path(), 1024 * 1024, 64).unwrap();
    let snapshot = capture_repository_snapshot(&source_filesystem, &evidence, LIMITS, |path| {
        path == "src/main.rs"
    })
    .unwrap();

    assert_eq!(snapshot.directories()["src"], native_directory_mode(0o750));
    assert_eq!(
        snapshot.directories()["empty"],
        native_directory_mode(0o711)
    );
    assert_eq!(
        snapshot.directories()["empty/nested"],
        native_directory_mode(0o700)
    );
    let authority = snapshot
        .files()
        .iter()
        .map(|file| (file.path.clone(), file.writable))
        .collect::<BTreeMap<_, _>>();
    assert!(!authority["artifact.bin"]);
    assert!(authority["src/main.rs"]);

    let destination = tempfile::tempdir().unwrap();
    write_repository_snapshot(destination.path(), &snapshot, &evidence).unwrap();
    assert_eq!(
        fs::read(destination.path().join("artifact.bin")).unwrap(),
        [0, 255, 128, 10]
    );
    assert_eq!(
        native_file_mode(&destination.path().join("artifact.bin")),
        expected_file_mode(0o660)
    );
    assert!(destination.path().join("empty/nested").is_dir());

    let destination_filesystem =
        LinuxProjectFilesystem::open(destination.path(), 1024 * 1024, 64).unwrap();
    let recaptured =
        capture_repository_snapshot(&destination_filesystem, &evidence, LIMITS, |path| {
            authority.get(path).copied().unwrap_or(false)
        })
        .unwrap();
    assert_eq!(recaptured, snapshot);
    assert_eq!(recaptured.sha256(), snapshot.sha256());
}

#[test]
fn corrupt_retained_object_cannot_publish_a_candidate_file() {
    let source = tempfile::tempdir().unwrap();
    fs::write(source.path().join("artifact.bin"), [1, 2, 3, 4]).unwrap();
    let evidence_root = tempfile::tempdir().unwrap();
    let evidence = EvidenceStore::open(evidence_root.path().join("evidence")).unwrap();
    let filesystem = LinuxProjectFilesystem::open(source.path(), 1024, 16).unwrap();
    let snapshot = capture_repository_snapshot(&filesystem, &evidence, LIMITS, |_| true).unwrap();
    let artifact = &snapshot.files()[0];
    fs::write(evidence.object_path(artifact.content_sha256), [9, 9, 9, 9]).unwrap();

    let destination = tempfile::tempdir().unwrap();
    assert!(write_repository_snapshot(destination.path(), &snapshot, &evidence).is_err());
    assert!(!destination.path().join("artifact.bin").exists());
    assert_eq!(fs::read_dir(destination.path()).unwrap().count(), 0);
}

#[test]
fn complete_capture_rejects_links_instead_of_dereferencing_them() {
    let source = tempfile::tempdir().unwrap();
    fs::write(source.path().join("actual.txt"), "retained").unwrap();
    if let Err(error) = symlink("actual.txt", source.path().join("alias.txt")) {
        #[cfg(windows)]
        if error.raw_os_error() == Some(1314) {
            eprintln!("Windows token cannot create symlinks; link case unexercised");
            return;
        }
        panic!("symlink fixture failed: {error}");
    }
    let evidence_root = tempfile::tempdir().unwrap();
    let evidence = EvidenceStore::open(evidence_root.path().join("evidence")).unwrap();
    let filesystem = LinuxProjectFilesystem::open(source.path(), 1024, 16).unwrap();

    assert!(capture_repository_snapshot(&filesystem, &evidence, LIMITS, |_| true).is_err());
}

#[cfg(windows)]
#[test]
fn native_windows_round_trip_preserves_unicode_binary_empty_files_and_readonly() {
    let source = tempfile::tempdir().unwrap();
    let destination = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    fs::create_dir(source.path().join("sources Ω")).unwrap();
    fs::create_dir(source.path().join("empty Ω")).unwrap();
    fs::write(
        source.path().join("sources Ω/程序🌟.bin"),
        [0, 255, 128, 10],
    )
    .unwrap();
    fs::write(source.path().join("empty.txt"), []).unwrap();
    let source_readonly = source.path().join("readonly.txt");
    fs::write(&source_readonly, b"retained readonly").unwrap();
    set_mode(&source_readonly, 0o444);
    let evidence = EvidenceStore::open(state.path().join("evidence")).unwrap();
    let filesystem = LinuxProjectFilesystem::open(source.path(), 1024 * 1024, 64).unwrap();
    let snapshot = capture_repository_snapshot(&filesystem, &evidence, LIMITS, |path| {
        path != "readonly.txt"
    })
    .unwrap();
    write_repository_snapshot(destination.path(), &snapshot, &evidence).unwrap();
    let destination_readonly = destination.path().join("readonly.txt");
    assert!(
        fs::metadata(&destination_readonly)
            .unwrap()
            .permissions()
            .readonly()
    );
    assert_eq!(
        fs::read(destination.path().join("sources Ω/程序🌟.bin")).unwrap(),
        [0, 255, 128, 10]
    );
    assert_eq!(fs::read(destination.path().join("empty.txt")).unwrap(), b"");
    assert!(destination.path().join("empty Ω").is_dir());
    let filesystem = LinuxProjectFilesystem::open(destination.path(), 1024 * 1024, 64).unwrap();
    let recaptured = capture_repository_snapshot(&filesystem, &evidence, LIMITS, |path| {
        path != "readonly.txt"
    })
    .unwrap();
    assert_eq!(recaptured, snapshot);
    assert_eq!(recaptured.sha256(), snapshot.sha256());
    set_mode(&source_readonly, 0o644);
    set_mode(&destination_readonly, 0o644);
}

#[cfg(windows)]
#[test]
fn native_windows_snapshot_detects_real_byte_and_readonly_drift() {
    let source = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let path = source.path().join("file.bin");
    fs::write(&path, b"one").unwrap();
    let evidence = EvidenceStore::open(state.path().join("evidence")).unwrap();
    let filesystem = LinuxProjectFilesystem::open(source.path(), 1024, 16).unwrap();
    let first = capture_repository_snapshot(&filesystem, &evidence, LIMITS, |_| true).unwrap();
    fs::write(&path, b"two").unwrap();
    let second = capture_repository_snapshot(&filesystem, &evidence, LIMITS, |_| true).unwrap();
    assert_ne!(first.sha256(), second.sha256());
    set_mode(&path, 0o444);
    let third = capture_repository_snapshot(&filesystem, &evidence, LIMITS, |_| true).unwrap();
    assert_ne!(second.sha256(), third.sha256());
    assert_eq!(third.files()[0].mode, 0o100444);
    set_mode(&path, 0o644);
}

#[cfg(windows)]
#[test]
fn native_windows_rejects_unrepresented_posix_modes_before_materialization() {
    let source = tempfile::tempdir().unwrap();
    let destination = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    fs::write(source.path().join("tool"), b"tool").unwrap();
    let evidence = EvidenceStore::open(state.path().join("evidence")).unwrap();
    let filesystem = LinuxProjectFilesystem::open(source.path(), 1024, 16).unwrap();
    let snapshot = capture_repository_snapshot(&filesystem, &evidence, LIMITS, |_| true).unwrap();
    let mut files = snapshot.files().to_vec();
    files[0].mode = 0o100755;
    let executable =
        local_ai_controller::RepositorySnapshot::new(files, snapshot.directories().clone(), LIMITS)
            .unwrap();
    let error = write_repository_snapshot(destination.path(), &executable, &evidence).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(fs::read_dir(destination.path()).unwrap().count(), 0);
}

#[test]
#[ignore = "explicit native repository raw-effect evidence; no inference"]
fn native_repository_effects_evidence() {
    let Some(parent) = std::env::var_os("LOCAL_AI_NATIVE_REPOSITORY_EVIDENCE_ROOT") else {
        return;
    };
    let root = std::path::PathBuf::from(parent)
        .join(format!("native-repository-{}", uuid::Uuid::now_v7()));
    local_ai_host::private_fs::create_directory(&root).unwrap();
    let source = root.join("source");
    let destination = root.join("destination");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&destination).unwrap();
    for name in ["empty Ω", "sources Ω"] {
        fs::create_dir(source.join(name)).unwrap();
        set_mode(source.join(name), 0o755);
    }
    fs::write(source.join("sources Ω/data🌟.bin"), [0, 255, 128, 10]).unwrap();
    fs::write(source.join("empty.txt"), b"").unwrap();
    fs::write(source.join("readonly.txt"), b"retained readonly bytes").unwrap();
    for name in ["sources Ω/data🌟.bin", "empty.txt"] {
        set_mode(source.join(name), 0o644);
    }
    set_mode(source.join("readonly.txt"), 0o444);
    let evidence = EvidenceStore::open(root.join("evidence")).unwrap();
    let filesystem = LinuxProjectFilesystem::open(&source, 1024 * 1024, 64).unwrap();
    let snapshot = capture_repository_snapshot(&filesystem, &evidence, LIMITS, |path| {
        path != "readonly.txt"
    })
    .unwrap();
    write_repository_snapshot(&destination, &snapshot, &evidence).unwrap();
    let destination_fs = LinuxProjectFilesystem::open(&destination, 1024 * 1024, 64).unwrap();
    let recaptured = capture_repository_snapshot(&destination_fs, &evidence, LIMITS, |path| {
        path != "readonly.txt"
    })
    .unwrap();
    assert_eq!(snapshot, recaptured);
    assert_eq!(snapshot.sha256(), recaptured.sha256());
    fs::write(
        root.join("snapshot.json"),
        serde_json::to_vec(&snapshot).unwrap(),
    )
    .unwrap();
    fs::write(
        root.join("recaptured.json"),
        serde_json::to_vec(&recaptured).unwrap(),
    )
    .unwrap();
    fs::write(
        root.join("readback.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "scope":"native repository component only; not full platform/UI/model qualification",
            "execution_os":std::env::consts::OS,"snapshot_sha256":snapshot.sha256(),
            "files":snapshot.files().len(),"directories":snapshot.directories().len(),
            "inference_dispatched":false,"installed_state_changed":false
        }))
        .unwrap(),
    )
    .unwrap();
    println!("Native repository evidence: {}", root.display());
}
