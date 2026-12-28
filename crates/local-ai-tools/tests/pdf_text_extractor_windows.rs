#![cfg(windows)]
//! Actual native Poppler qualification; no substituted parser or model run.
use local_ai_core::Sha256Digest;
use local_ai_research::PdfTextExtractor;
use local_ai_store::EvidenceStore;
use local_ai_tools::process::WindowsAccessMode;
use local_ai_tools::{
    PinnedExecutable, RuntimeTreeLimits, WINDOWS_PDF_TEXT_EXTRACTOR_PROFILE_VERSION,
    WindowsPdfTextExecutionReceipt, WindowsPdfTextExtractor, WindowsPdfTextExtractorProfile,
    measure_runtime_tree,
};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

fn minimal_pdf(text: &str) -> Vec<u8> {
    assert!(
        text.bytes()
            .all(|byte| byte.is_ascii() && !matches!(byte, b'(' | b')' | b'\\'))
    );
    let stream = format!("BT /F1 12 Tf 72 720 Td ({text}) Tj ET\n");
    let objects=["<< /Type /Catalog /Pages 2 0 R >>".to_owned(),"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_owned(),"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>".to_owned(),"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_owned(),format!("<< /Length {} >>\nstream\n{stream}endstream",stream.len())];
    let mut bytes = b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let mut offsets = Vec::new();
    for (index, object) in objects.iter().enumerate() {
        offsets.push(bytes.len());
        bytes.extend_from_slice(format!("{} 0 obj\n{object}\nendobj\n", index + 1).as_bytes());
    }
    let xref = bytes.len();
    bytes.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
    bytes.extend_from_slice(b"0000000000 65535 f \n");
    for offset in offsets {
        bytes.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    bytes.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    bytes
}
fn profile(scratch: &Path) -> WindowsPdfTextExtractorProfile {
    let root = PathBuf::from(
        std::env::var_os("LOCAL_AI_NATIVE_PDF_RUNTIME")
            .expect("explicit verified Poppler Windows bundle root"),
    );
    let runtime = root.join("runtime/poppler-26.09.0").canonicalize().unwrap();
    let parser = runtime
        .join("Library/bin/pdftotext.exe")
        .canonicalize()
        .unwrap();
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("artifact-manifest.json")).unwrap()).unwrap();
    WindowsPdfTextExtractorProfile {
        version: WINDOWS_PDF_TEXT_EXTRACTOR_PROFILE_VERSION,
        mode: WindowsAccessMode::Full,
        extractor_revision: "poppler-pdftotext-26.09.0-windows-conda-forge-full-v1".into(),
        poppler_version: "26.09.0".into(),
        artifact_url: manifest["url"].as_str().unwrap().into(),
        artifact_sha256: manifest["archive_sha256_readback"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap(),
        build_commit: manifest["commit"].as_str().unwrap().into(),
        parser: PinnedExecutable {
            name: "pdftotext".into(),
            path: parser.clone(),
            sha256: Sha256Digest::hash(&fs::read(parser).unwrap()),
        },
        runtime_tree: measure_runtime_tree(&runtime, RuntimeTreeLimits::default()).unwrap(),
        scratch_root: scratch.canonicalize().unwrap(),
        fixed_environment: BTreeMap::from([(
            "SystemRoot".into(),
            std::env::var("SystemRoot").unwrap(),
        )]),
        timeout_ms: 20_000,
        terminate_grace_ms: 500,
        maximum_pdf_bytes: 16 * 1024 * 1024,
        maximum_text_bytes: 32 * 1024 * 1024,
        maximum_diagnostic_bytes: 64 * 1024,
    }
}
fn last(
    extractor: &WindowsPdfTextExtractor<'_>,
    evidence: &EvidenceStore,
) -> WindowsPdfTextExecutionReceipt {
    let sha = extractor.last_execution_receipt_sha256().unwrap().unwrap();
    let object = evidence.verify(sha).unwrap();
    serde_json::from_slice(&fs::read(object.path).unwrap()).unwrap()
}
#[test]
#[ignore = "explicit verified Poppler Windows26.09.0 runtime; actual native parser"]
fn native_poppler_extracts_utf8_with_exact_receipts_and_preserves_failure_semantics() {
    let root = if let Some(parent) = std::env::var_os("LOCAL_AI_NATIVE_PDF_EVIDENCE_ROOT") {
        tempfile::Builder::new()
            .prefix("native-pdf-")
            .tempdir_in(parent)
            .unwrap()
    } else {
        tempfile::tempdir().unwrap()
    };
    let scratch = root.path().join("scratch \u{03a9}");
    fs::create_dir(&scratch).unwrap();
    let evidence =
        EvidenceStore::open_with_limit(root.path().join("evidence"), 64 * 1024 * 1024).unwrap();
    let extractor = WindowsPdfTextExtractor::new(profile(&scratch), &evidence).unwrap();
    extractor.runtime_receipt().verify().unwrap();
    let input = minimal_pdf("Gate 3 isolated PDF works.");
    let result = extractor.extract_text(&input).unwrap();
    assert_eq!(result.text, "Gate 3 isolated PDF works.\n\n");
    let success = last(&extractor, &evidence);
    assert!(success.passed);
    assert_eq!(success.input_sha256, Sha256Digest::hash(&input));
    assert_eq!(
        success.extracted_text_sha256,
        Some(Sha256Digest::hash(result.text.as_bytes()))
    );
    assert_eq!(success.process.execution_host, "windows");
    assert_eq!(success.process.mode, WindowsAccessMode::Full);
    assert_eq!(success.process.exit_code, Some(0));
    assert_eq!(
        success.process.arguments[..5],
        ["-enc", "UTF-8", "-nopgbrk", "-eol", "unix"]
    );
    assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0);
    let failure = extractor.extract_text(b"%PDF-1.7\nnot a PDF").unwrap_err();
    assert_eq!(failure.code, "pdftotext_failed");
    let failed = last(&extractor, &evidence);
    assert!(!failed.passed);
    assert_ne!(failed.process.exit_code, Some(0));
    assert!(failed.extracted_text_sha256.is_none());
    assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0);
    let mut changed = extractor.runtime_receipt().clone();
    changed.configuration_sha256 = Sha256Digest::from_bytes([0; 32]);
    assert!(changed.verify().is_err());
    if std::env::var_os("LOCAL_AI_NATIVE_PDF_EVIDENCE_ROOT").is_some() {
        fs::write(root.path().join("input.pdf"), &input).unwrap();
        fs::write(root.path().join("text.txt"), result.text.as_bytes()).unwrap();
        for (name, value) in [
            (
                "runtime.json",
                serde_json::to_value(extractor.runtime_receipt()).unwrap(),
            ),
            ("success.json", serde_json::to_value(success).unwrap()),
            ("failure.json", serde_json::to_value(failed).unwrap()),
        ] {
            fs::write(
                root.path().join(name),
                serde_json::to_vec_pretty(&value).unwrap(),
            )
            .unwrap();
        }
        println!(
            "Native PDF actual-parser evidence: {}",
            root.keep().display()
        );
    }
}
#[test]
#[ignore = "explicit verified Poppler Windows26.09.0 runtime; actual native parser bounds"]
fn native_poppler_input_output_limits_and_runtime_identity_are_exact() {
    let root = tempfile::tempdir().unwrap();
    let scratch = root.path().join("scratch");
    fs::create_dir(&scratch).unwrap();
    let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
    let mut limited = profile(&scratch);
    limited.maximum_text_bytes = 8;
    let extractor = WindowsPdfTextExtractor::new(limited, &evidence).unwrap();
    assert_eq!(
        extractor.extract_text(b"").unwrap_err().code,
        "pdf_input_limit"
    );
    assert!(extractor.last_execution_receipt_sha256().unwrap().is_none());
    assert_eq!(
        extractor
            .extract_text(&minimal_pdf(
                "This extraction intentionally exceeds eight bytes."
            ))
            .unwrap_err()
            .code,
        "pdf_output_limit"
    );
    let receipt = last(&extractor, &evidence);
    assert!(!receipt.passed);
    assert!(receipt.process.stdout.truncated);
    assert_eq!(receipt.process.stdout.retained_bytes, 8);
    assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0);
    let mut invalid = profile(&scratch);
    invalid.parser.sha256 = Sha256Digest::from_bytes([0; 32]);
    assert!(WindowsPdfTextExtractor::new(invalid, &evidence).is_err());
    let mut limited = profile(&scratch);
    limited.mode = WindowsAccessMode::Limited;
    assert!(WindowsPdfTextExtractor::new(limited, &evidence).is_err());
}
