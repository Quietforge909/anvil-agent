#![cfg(any(target_os = "linux", windows))]

use local_ai_core::Sha256Digest;
use local_ai_tools::{
    OfficeArtifactFormat, OfficeQaError, OfficeRenderFile, OfficeRenderManifest,
    OfficeRenderedPage, OfficeVisualApproval, OfficeVisualApprovalRequest, OfficeVisualDecision,
    verify_office_render_evidence,
};
#[cfg(target_os = "linux")]
use std::os::unix::fs::symlink;
use std::{fs, path::Path};

fn png(width: u32, height: u32, marker: u8) -> Vec<u8> {
    let mut bytes = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
    bytes.extend_from_slice(&width.to_be_bytes());
    bytes.extend_from_slice(&height.to_be_bytes());
    bytes.extend_from_slice(&[marker; 32]);
    bytes
}

fn write_fixture(
    root: &Path,
    output_directory: &str,
    artifact: &[u8],
) -> (Sha256Digest, Sha256Digest) {
    fs::write(root.join("artifact.docx"), artifact).expect("artifact");
    let output = root.join(output_directory);
    fs::create_dir(&output).expect("render directory");
    let pdf = b"%PDF-1.7 exact fixture";
    let page_one = png(1_200, 1_600, 1);
    let page_two = png(1_200, 1_600, 2);
    fs::write(output.join("rendered.pdf"), pdf).expect("PDF");
    fs::write(output.join("page-001.png"), &page_one).expect("page one");
    fs::write(output.join("page-002.png"), &page_two).expect("page two");
    let renderer_sha256 = Sha256Digest::hash(b"pinned renderer");
    let manifest = OfficeRenderManifest {
        version: 1,
        spec_version: 1,
        input_path: "artifact.docx".into(),
        format: OfficeArtifactFormat::Docx,
        artifact_sha256: Sha256Digest::hash(artifact),
        output_directory: output_directory.into(),
        render_dpi: 144,
        libreoffice_version: "LibreOffice fixture".into(),
        renderer_version: "pdftoppm fixture".into(),
        renderer_sha256,
        pdf: OfficeRenderFile {
            path: "rendered.pdf".into(),
            bytes: u64::try_from(pdf.len()).expect("PDF length"),
            sha256: Sha256Digest::hash(pdf),
        },
        pages: vec![
            OfficeRenderedPage {
                index: 1,
                path: "page-001.png".into(),
                bytes: u64::try_from(page_one.len()).expect("page length"),
                sha256: Sha256Digest::hash(&page_one),
                width: 1_200,
                height: 1_600,
            },
            OfficeRenderedPage {
                index: 2,
                path: "page-002.png".into(),
                bytes: u64::try_from(page_two.len()).expect("page length"),
                sha256: Sha256Digest::hash(&page_two),
                width: 1_200,
                height: 1_600,
            },
        ],
    };
    let manifest_bytes = serde_json::to_vec(&manifest).expect("manifest JSON");
    let manifest_sha256 = Sha256Digest::hash(&manifest_bytes);
    fs::write(output.join("manifest.json"), manifest_bytes).expect("manifest");
    (manifest_sha256, renderer_sha256)
}

#[test]
fn exact_render_requires_independent_hash_bound_approval_and_invalidates_on_rebuild() {
    let workspace = tempfile::tempdir().expect("workspace");
    let artifact = b"exact editable Office artifact";
    let (manifest_sha256, _renderer) = write_fixture(workspace.path(), "render-one", artifact);
    let generator = Sha256Digest::hash(b"generator identity");
    let verified = verify_office_render_evidence(
        workspace.path(),
        "render-one/manifest.json",
        manifest_sha256,
        generator,
    )
    .expect("exact render verifies");
    assert_eq!(verified.manifest.pages.len(), 2);

    let approval = OfficeVisualApproval::admit(
        &verified,
        OfficeVisualApprovalRequest {
            version: 1,
            artifact_sha256: verified.manifest.artifact_sha256,
            render_manifest_sha256: verified.manifest_sha256,
            criteria_sha256: Sha256Digest::hash(b"no clipping, overlap, or missing pages"),
            generator_identity_sha256: verified.generator_identity_sha256,
            renderer_identity_sha256: verified.renderer_identity_sha256,
            reviewer_identity_sha256: Sha256Digest::hash(b"independent reviewer"),
            decision: OfficeVisualDecision::Approved,
            findings: vec!["All required pages are legible".into()],
            reviewed_at_ms: 10,
        },
    )
    .expect("independent approval");
    assert!(approval.accepts_current(&verified));

    fs::remove_file(workspace.path().join("artifact.docx")).expect("replace artifact fixture");
    let (rebuilt_manifest_sha256, _renderer) =
        write_fixture(workspace.path(), "render-two", artifact);
    let rebuilt = verify_office_render_evidence(
        workspace.path(),
        "render-two/manifest.json",
        rebuilt_manifest_sha256,
        generator,
    )
    .expect("rebuilt render verifies");
    assert!(!approval.accepts_current(&rebuilt));
}

#[test]
fn generator_or_renderer_cannot_approve_its_own_render() {
    let workspace = tempfile::tempdir().expect("workspace");
    let (manifest_sha256, _renderer) = write_fixture(workspace.path(), "render", b"artifact");
    let generator = Sha256Digest::hash(b"generator");
    let verified = verify_office_render_evidence(
        workspace.path(),
        "render/manifest.json",
        manifest_sha256,
        generator,
    )
    .expect("render verifies");
    let request = |reviewer_identity_sha256| OfficeVisualApprovalRequest {
        version: 1,
        artifact_sha256: verified.manifest.artifact_sha256,
        render_manifest_sha256: verified.manifest_sha256,
        criteria_sha256: Sha256Digest::hash(b"criteria"),
        generator_identity_sha256: verified.generator_identity_sha256,
        renderer_identity_sha256: verified.renderer_identity_sha256,
        reviewer_identity_sha256,
        decision: OfficeVisualDecision::Approved,
        findings: Vec::new(),
        reviewed_at_ms: 10,
    };
    assert!(matches!(
        OfficeVisualApproval::admit(&verified, request(generator)),
        Err(OfficeQaError::ReviewerNotIndependent)
    ));
    assert!(matches!(
        OfficeVisualApproval::admit(&verified, request(verified.renderer_identity_sha256)),
        Err(OfficeQaError::ReviewerNotIndependent)
    ));
}

#[test]
fn changed_missing_extra_or_symlinked_render_evidence_fails_closed() {
    let workspace = tempfile::tempdir().expect("workspace");
    let (manifest_sha256, _renderer) = write_fixture(workspace.path(), "changed", b"artifact");
    fs::write(workspace.path().join("changed/page-002.png"), b"tampered").expect("tampered page");
    assert!(matches!(
        verify_office_render_evidence(
            workspace.path(),
            "changed/manifest.json",
            manifest_sha256,
            Sha256Digest::hash(b"generator"),
        ),
        Err(OfficeQaError::RenderHashMismatch | OfficeQaError::InvalidPng)
    ));

    let extra_workspace = tempfile::tempdir().expect("workspace");
    let (extra_manifest, _renderer) = write_fixture(extra_workspace.path(), "extra", b"artifact");
    fs::write(extra_workspace.path().join("extra/unlisted.txt"), b"extra").expect("extra");
    assert!(matches!(
        verify_office_render_evidence(
            extra_workspace.path(),
            "extra/manifest.json",
            extra_manifest,
            Sha256Digest::hash(b"generator"),
        ),
        Err(OfficeQaError::UnexpectedRenderEntry)
    ));

    #[cfg(target_os = "linux")]
    {
        let symlink_workspace = tempfile::tempdir().expect("workspace");
        let (symlink_manifest, _renderer) =
            write_fixture(symlink_workspace.path(), "symlink", b"artifact");
        let page = symlink_workspace.path().join("symlink/page-001.png");
        fs::remove_file(&page).expect("remove page");
        symlink("page-002.png", &page).expect("symlink page");
        assert!(matches!(
            verify_office_render_evidence(
                symlink_workspace.path(),
                "symlink/manifest.json",
                symlink_manifest,
                Sha256Digest::hash(b"generator"),
            ),
            Err(OfficeQaError::SymlinkForbidden)
        ));
    }
}
