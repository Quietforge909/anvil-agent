#![cfg(windows)]

use local_ai_core::{ActionId, Sha256Digest};
use local_ai_tools::{
    ArtifactImportError, ArtifactImportManager, ArtifactImportProfile, ArtifactImportRequest,
    NativeProjectFilesystem, OfficeQaError, ProjectPath, verify_office_render_evidence,
};
use std::{fs, os::windows::process::CommandExt, path::Path, process::Command};

fn junction(link: &Path, destination: &Path) {
    let command = std::env::var_os("SystemRoot").unwrap();
    let output = Command::new(Path::new(&command).join("System32").join("cmd.exe"))
        .args(["/d", "/c", "mklink", "/J"])
        .arg(link)
        .arg(destination)
        .creation_flags(0x0800_0000)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "junction fixture: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn native_import_rejects_junction_bucket_without_publishing_outside_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project café ☕");
    let quarantine = temp.path().join("quarantine");
    let outside = temp.path().join("outside");
    fs::create_dir(&project).unwrap();
    fs::create_dir_all(quarantine.join("sha256")).unwrap();
    fs::create_dir(&outside).unwrap();
    let content = b"quarantine must not traverse a junction";
    let sha = Sha256Digest::hash(content);
    let encoded = sha.to_hex();
    fs::write(outside.join(&encoded), content).unwrap();
    junction(&quarantine.join("sha256").join(&encoded[..2]), &outside);
    let filesystem = NativeProjectFilesystem::open(&project, 4096, 100).unwrap();
    let manager = ArtifactImportManager::open(
        ArtifactImportProfile {
            version: 1,
            quarantine_root: quarantine,
            maximum_import_bytes: 4096,
        },
        &filesystem,
    )
    .unwrap();
    let request = ArtifactImportRequest {
        sha256: sha,
        expected_bytes: u64::try_from(content.len()).unwrap(),
        destination: ProjectPath::parse("payload.bin").unwrap(),
        expected_destination_sha256: None,
    };
    assert!(matches!(
        manager.import(ActionId::new(), &request, 1000),
        Err(ArtifactImportError::InvalidObject)
    ));
    assert!(!project.join("payload.bin").exists());
    assert_eq!(fs::read(outside.join(encoded)).unwrap(), content);
}

#[test]
fn native_office_evidence_rejects_junction_and_hardlinked_manifest() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    let outside = temp.path().join("outside");
    fs::create_dir(&project).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("manifest.json"), b"{}").unwrap();
    junction(&project.join("linked"), &outside);
    assert!(matches!(
        verify_office_render_evidence(
            &project,
            "linked/manifest.json",
            Sha256Digest::hash(b"{}"),
            Sha256Digest::hash(b"generator")
        ),
        Err(OfficeQaError::SymlinkForbidden)
    ));
    fs::create_dir(project.join("hardlinked")).unwrap();
    fs::hard_link(
        outside.join("manifest.json"),
        project.join("hardlinked/manifest.json"),
    )
    .unwrap();
    assert!(matches!(
        verify_office_render_evidence(
            &project,
            "hardlinked/manifest.json",
            Sha256Digest::hash(b"{}"),
            Sha256Digest::hash(b"generator")
        ),
        Err(OfficeQaError::InvalidRegularFile)
    ));
    assert_eq!(fs::read(outside.join("manifest.json")).unwrap(), b"{}");
}
