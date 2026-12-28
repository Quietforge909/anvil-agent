#![cfg(windows)]

use local_ai_core::{ActionId, Sha256Digest};
use local_ai_tools::{
    FileImportRequest, FileWriteRequest, FilesystemError, NativeProjectFilesystem, ProjectPath,
};
use std::{
    fs,
    io::{self, Read},
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

fn path(name: &str) -> ProjectPath {
    ProjectPath::parse(name).unwrap()
}
fn write(name: &str, text: &str, previous: Option<&[u8]>) -> FileWriteRequest {
    FileWriteRequest {
        operation_id: ActionId::new(),
        path: path(name),
        text: text.into(),
        expected_sha256: previous.map(Sha256Digest::hash),
    }
}
fn filesystem(root: &Path) -> NativeProjectFilesystem {
    NativeProjectFilesystem::open(root, 1024 * 1024, 128).unwrap()
}

#[test]
fn windows_scope_checks_follow_native_case_rules_and_reject_device_and_stream_names() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("Résumé")).unwrap();
    fs::write(root.path().join("Résumé/private.txt"), b"keep").unwrap();
    let files =
        NativeProjectFilesystem::open_protected(root.path(), 1024, 128, vec![path("Résumé")])
            .unwrap();
    assert!(matches!(
        files.replace_text(&write("RÉSUMÉ/private.txt", "bad", Some(b"keep"))),
        Err(FilesystemError::WriteOutsideScope)
    ));
    assert_eq!(
        fs::read(root.path().join("Résumé/private.txt")).unwrap(),
        b"keep"
    );
    for name in [
        "NUL",
        "nul.txt",
        "COM1.bin",
        "LPT²",
        "nested/CON",
        "data.txt:stream",
        "C:escape",
        "tail.",
        "tail ",
        "a?b",
    ] {
        if ProjectPath::parse(name).is_err() { continue; }
        assert!(
            matches!(
                files.replace_text(&write(name, "bad", None)),
                Err(FilesystemError::InvalidPath)
            ),
            "{name}"
        );
    }
    assert!(!root.path().join("nested").exists());
    let files =
        NativeProjectFilesystem::open_scoped(root.path(), 1024, 128, vec![path("source")]).unwrap();
    files
        .replace_text(&write("SOURCE/good.txt", "ok", None))
        .unwrap();
    assert!(matches!(
        files.replace_text(&write("source2/bad.txt", "bad", None)),
        Err(FilesystemError::WriteOutsideScope)
    ));
}

#[test]
fn native_backslash_paths_use_the_same_integrity_contract() {
    let root = tempfile::tempdir().unwrap();
    let files = NativeProjectFilesystem::open(root.path(), 1024, 128).unwrap();
    files.replace_text(&write(r"Assets\Audio\notes.txt", "first", None)).unwrap();
    assert_eq!(fs::read(root.path().join("Assets/Audio/notes.txt")).unwrap(), b"first");
    assert!(files.replace_text(&write("Assets/Audio/notes.txt", "wrong", Some(b"stale"))).is_err());
    assert_eq!(fs::read(root.path().join("Assets/Audio/notes.txt")).unwrap(), b"first");
    files.replace_text(&write("Assets/Audio/notes.txt", "second", Some(b"first"))).unwrap();
    assert_eq!(fs::read(root.path().join("Assets/Audio/notes.txt")).unwrap(), b"second");
}

#[test]
fn native_short_name_alias_cannot_bypass_a_protected_directory() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("ProtectedDirectoryLongName")).unwrap();
    // Static CMD syntax, with the fixture directory passed as current_dir;
    // no host path is interpolated into shell text.
    let result = std::process::Command::new("cmd.exe")
        .current_dir(root.path())
        .args([
            "/D",
            "/C",
            "for %I in (ProtectedDirectoryLongName) do @echo %~sI",
        ])
        .output()
        .unwrap();
    assert!(result.status.success());
    let output = String::from_utf8(result.stdout).unwrap();
    let name = Path::new(output.trim())
        .file_name()
        .unwrap()
        .to_str()
        .unwrap();
    if name.eq_ignore_ascii_case("ProtectedDirectoryLongName") {
        eprintln!("8.3 fixture unavailable: this volume does not generate a short alias");
        return;
    }
    let files = NativeProjectFilesystem::open_protected(
        root.path(),
        1024,
        128,
        vec![path("ProtectedDirectoryLongName")],
    )
    .unwrap();
    assert!(matches!(
        files.replace_text(&write(&format!("{name}/new.txt"), "bad", None)),
        Err(FilesystemError::WriteOutsideScope)
    ));
    assert!(
        !root
            .path()
            .join("ProtectedDirectoryLongName/new.txt")
            .exists()
    );
    eprintln!("8.3 protected-scope alias fixture exercised");
}

#[test]
fn native_nested_binary_import_rolls_back_only_its_new_empty_parents() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("keep")).unwrap();
    let files = filesystem(root.path());
    let bytes = b"\x00\xff\x80\n";
    let mut request = FileImportRequest {
        operation_id: ActionId::new(),
        path: path("keep/new/deep/value.bin"),
        expected_sha256: None,
        source_sha256: Sha256Digest::hash(bytes),
        source_bytes: bytes.len() as u64,
    };
    assert!(matches!(
        files.import_file(&request, &b"bad"[..]),
        Err(FilesystemError::SourceLengthMismatch { .. })
    ));
    assert!(root.path().join("keep").is_dir());
    assert!(!root.path().join("keep/new").exists());
    request.operation_id = ActionId::new();
    let receipt = files.import_file(&request, &bytes[..]).unwrap();
    assert!(receipt.created);
    assert_eq!(files.read_file_bytes(&request.path).unwrap().content, bytes);
    assert!(matches!(
        files.read_text(&request.path),
        Err(FilesystemError::NonUtf8File)
    ));
    let evidence_root = tempfile::tempdir().unwrap();
    let evidence =
        local_ai_store::EvidenceStore::open(evidence_root.path().join("evidence")).unwrap();
    let retained = files.retain_file(&request.path, &evidence, 1024).unwrap();
    assert_eq!(retained.content_sha256, Sha256Digest::hash(bytes));
    let imported = FileImportRequest {
        operation_id: ActionId::new(),
        path: path("copy.bin"),
        ..request
    };
    files.import_evidence(&imported, &evidence).unwrap();
    assert_eq!(fs::read(root.path().join("copy.bin")).unwrap(), bytes);
}

#[test]
fn native_failed_creation_limit_removes_only_new_empty_directories() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("existing")).unwrap();
    let files = filesystem(root.path());
    let nested = format!(
        "existing/{}/out",
        (0..65)
            .map(|i| format!("d{i}"))
            .collect::<Vec<_>>()
            .join("/")
    );
    assert!(matches!(
        files.replace_text(&write(&nested, "bad", None)),
        Err(FilesystemError::DirectoryCreationLimit { maximum: 64 })
    ));
    assert_eq!(
        fs::read_dir(root.path().join("existing")).unwrap().count(),
        0
    );
}

struct ConcurrentEdit {
    target: PathBuf,
    sent: bool,
}
impl Read for ConcurrentEdit {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.sent {
            return Ok(0);
        }
        self.sent = true;
        fs::write(&self.target, b"external update")?;
        buffer[..3].copy_from_slice(b"new");
        Ok(3)
    }
}
#[test]
fn native_import_rechecks_stale_preimage_before_publication() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("value.txt");
    fs::write(&target, b"old").unwrap();
    let files = filesystem(root.path());
    let request = FileImportRequest {
        operation_id: ActionId::new(),
        path: path("value.txt"),
        expected_sha256: Some(Sha256Digest::hash(b"old")),
        source_sha256: Sha256Digest::hash(b"new"),
        source_bytes: 3,
    };
    assert!(matches!(
        files.import_file(
            &request,
            ConcurrentEdit {
                target: target.clone(),
                sent: false
            }
        ),
        Err(FilesystemError::StaleFile)
    ));
    assert_eq!(fs::read(target).unwrap(), b"external update");
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
}

#[test]
fn native_replace_retains_recovery_bytes_on_sharing_failure() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("value.txt");
    fs::write(&target, b"old").unwrap();
    let files = filesystem(root.path());
    // FILE_SHARE_READ denies rename/delete while permitting the preimage read.
    let locked = fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&target)
        .unwrap();
    let request = write("value.txt", "new", Some(b"old"));
    assert!(files.replace_text(&request).is_err());
    assert_eq!(fs::read(&target).unwrap(), b"old");
    assert_eq!(
        fs::read(
            root.path()
                .join(format!(".local-ai-write-{}", request.operation_id))
        )
        .unwrap(),
        b"new"
    );
    assert!(
        root.path()
            .join(format!(".local-ai-backup-{}", request.operation_id))
            .exists()
    );
    drop(locked);
    // A new receipt identity can proceed; old ambiguous effects remain retained.
    files
        .replace_text(&write("value.txt", "next", Some(b"old")))
        .unwrap();
    assert_eq!(fs::read(target).unwrap(), b"next");
}

#[test]
fn native_replace_never_overwrites_existing_recovery_backup() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("value.txt"), b"old").unwrap();
    let files = filesystem(root.path());
    let request = write("value.txt", "new", Some(b"old"));
    let backup = root
        .path()
        .join(format!(".local-ai-backup-{}", request.operation_id));
    fs::write(&backup, b"retained recovery").unwrap();
    assert!(matches!(
        files.replace_text(&request),
        Err(FilesystemError::CreateConflict)
    ));
    assert_eq!(fs::read(backup).unwrap(), b"retained recovery");
    assert_eq!(fs::read(root.path().join("value.txt")).unwrap(), b"old");
    assert!(
        !root
            .path()
            .join(format!(".local-ai-write-{}", request.operation_id))
            .exists()
    );
}

#[test]
fn native_replace_preserves_private_acl_creation_time_and_alternate_streams() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("value.txt");
    fs::write(&target, b"old").unwrap();
    let stream = PathBuf::from(format!("{}:retained-metadata", target.display()));
    fs::write(&stream, b"retained stream").unwrap();
    local_ai_host::private_fs::restrict(&target).unwrap();
    let created = fs::metadata(&target).unwrap().created().unwrap();
    let files = filesystem(root.path());
    files
        .replace_text(&write("value.txt", "new", Some(b"old")))
        .unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"new");
    assert_eq!(fs::read(stream).unwrap(), b"retained stream");
    assert_eq!(fs::metadata(&target).unwrap().created().unwrap(), created);
    assert!(local_ai_host::private_fs::is_owner_private(&target).unwrap());
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
}

#[test]
fn native_junction_escape_is_rejected_for_reads_and_writes() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("value.txt"), b"outside").unwrap();
    let link = root.path().join("linked");
    let result = std::process::Command::new("cmd.exe")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(&link)
        .arg(outside.path())
        .output()
        .unwrap();
    assert!(result.status.success());
    let files = filesystem(root.path());
    assert!(matches!(
        files.read_text(&path("linked/value.txt")),
        Err(FilesystemError::ResolutionRejected)
    ));
    assert!(
        files
            .replace_text(&write("linked/value.txt", "bad", Some(b"outside")))
            .is_err()
    );
    assert!(
        files
            .replace_text(&write("linked/new.txt", "bad", None))
            .is_err()
    );
    assert_eq!(
        fs::read(outside.path().join("value.txt")).unwrap(),
        b"outside"
    );
    assert!(!outside.path().join("new.txt").exists());
    drop(files);
    fs::remove_dir(link).unwrap();
}
