#![cfg(target_os = "linux")]

use local_ai_core::Sha256Digest;
use local_ai_isolation::{LandlockAbi, SeccompProfile};
use local_ai_research::PdfTextExtractor;
use local_ai_store::EvidenceStore;
use local_ai_tools::{
    LINUX_PDF_TEXT_EXTRACTOR_PROFILE_VERSION, LinuxPdfTextExtractor, LinuxPdfTextExtractorProfile,
    PdfCgroupLimits, PinnedExecutable, ProcessSandboxProfile, RuntimeTreeLimits,
    measure_runtime_tree,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

fn executable(name: &str, path: &Path) -> PinnedExecutable {
    let path = path.canonicalize().expect("canonical executable");
    PinnedExecutable {
        name: name.into(),
        sha256: Sha256Digest::hash(&fs::read(&path).expect("read executable")),
        path,
    }
}

fn minimal_pdf(text: &str) -> Vec<u8> {
    assert!(
        text.bytes()
            .all(|byte| byte.is_ascii() && !matches!(byte, b'(' | b')' | b'\\'))
    );
    let stream = format!("BT /F1 12 Tf 72 720 Td ({text}) Tj ET\n");
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R >>".to_owned(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_owned(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>".to_owned(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_owned(),
        format!("<< /Length {} >>\nstream\n{stream}endstream", stream.len()),
    ];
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

fn profile(scratch: &Path, helper: &Path) -> LinuxPdfTextExtractorProfile {
    let runtime_root = std::env::var_os("LOCAL_AI_POPPLER_RUNTIME").map_or_else(
        || PathBuf::from("/home/user/.local/share/local-ai/runtimes/poppler-26.09.0-pdftotext"),
        PathBuf::from,
    );
    let runtime_root = runtime_root.canonicalize().expect("Poppler runtime");
    let runtime_tree = measure_runtime_tree(&runtime_root, RuntimeTreeLimits::default())
        .expect("measure Poppler runtime");
    let helper = helper.canonicalize().expect("sandbox helper");
    let mut root_symlinks = BTreeMap::new();
    for path in ["/bin", "/sbin", "/lib", "/lib64"] {
        let destination = PathBuf::from(path);
        if let Ok(target) = fs::read_link(&destination) {
            root_symlinks.insert(destination, target);
        }
    }
    let gate = executable("pdf-gate", &helper);
    LinuxPdfTextExtractorProfile {
        version: LINUX_PDF_TEXT_EXTRACTOR_PROFILE_VERSION,
        extractor_revision:
            "poppler-pdftotext-26.09.0+freetype-2.14.3+poppler-data-0.4.12-minimal-v1".into(),
        poppler_source_sha256: "8059eadb6805340768f138c465b57f8164c92b4a0773c37ef031ea6c0d987b2e"
            .parse()
            .unwrap(),
        poppler_signing_fingerprint: "CA262C6C83DE4D2FB28A332A3A6A4DB839EAA6D7".into(),
        freetype_source_sha256: "36bc4f1cc413335368ee656c42afca65c5a3987e8768cc28cf11ba775e785a5f"
            .parse()
            .unwrap(),
        freetype_signing_fingerprint: "E30674707856409FF1948010BE6C3AAC63AD8E3F".into(),
        poppler_data_source_sha256:
            "c835b640a40ce357e1b83666aabd95edffa24ddddd49b8daff63adb851cdab74"
                .parse()
                .unwrap(),
        runtime_root: runtime_root.clone(),
        runtime_tree: runtime_tree.clone(),
        systemd_run: executable("systemd-run", Path::new("/usr/bin/systemd-run")),
        process: ProcessSandboxProfile {
            version: 1,
            bubblewrap: executable("bubblewrap", Path::new("/usr/bin/bwrap")),
            sandbox_helper: executable("local-ai-sandbox", &helper),
            programs: BTreeMap::from([
                ("pdf-gate".into(), gate),
                (
                    "pdf-loader".into(),
                    executable("pdf-loader", &runtime_root.join("lib/ld-linux-x86-64.so.2")),
                ),
                (
                    "pdftotext".into(),
                    executable("pdftotext", &runtime_root.join("bin/pdftotext")),
                ),
            ]),
            pinned_runtime_trees: vec![runtime_tree],
            workspace_root: scratch.canonicalize().expect("scratch root"),
            read_only_roots: vec![
                PathBuf::from("/usr"),
                PathBuf::from("/etc/ld.so.cache"),
                PathBuf::from("/proc"),
                PathBuf::from("/dev/null"),
                PathBuf::from("/dev/urandom"),
                helper.parent().expect("helper parent").to_owned(),
                runtime_root,
            ],
            additional_writable_roots: Vec::new(),
            root_symlinks,
            fixed_environment: BTreeMap::from([
                ("HOME".into(), "/tmp/home".into()),
                ("LC_ALL".into(), "C.UTF-8".into()),
                ("TMPDIR".into(), "/tmp".into()),
                ("TZ".into(), "UTC".into()),
            ]),
            landlock_abi: LandlockAbi::V4,
            seccomp_profile: SeccompProfile::InferenceOfflineV1,
            maximum_timeout_ms: 30_000,
            terminate_grace_ms: 500,
            maximum_stdout_bytes: 32 * 1024 * 1024 + 4 * 1024,
            maximum_stderr_bytes: 1024 * 1024,
        },
        gate_program: "pdf-gate".into(),
        loader_program: "pdf-loader".into(),
        parser_program: "pdftotext".into(),
        cgroup: PdfCgroupLimits {
            memory_high_bytes: 128 * 1024 * 1024,
            memory_max_bytes: 256 * 1024 * 1024,
            memory_swap_max_bytes: 0,
            tasks_max: 16,
            cpu_weight: None,
        },
        timeout_ms: 20_000,
        readiness_timeout_ms: 10_000,
        maximum_pdf_bytes: 16 * 1024 * 1024,
        maximum_text_bytes: 32 * 1024 * 1024,
    }
}

#[test]
#[ignore = "explicit live user-systemd cgroup, Bubblewrap, Landlock, seccomp, and signed Poppler runtime qualification"]
fn signed_poppler_extracts_only_after_effective_isolation_receipts() {
    let root = tempfile::tempdir().expect("test root");
    let scratch = root.path().join("scratch");
    fs::create_dir(&scratch).expect("scratch root");
    let evidence = EvidenceStore::open_with_limit(root.path().join("evidence"), 64 * 1024 * 1024)
        .expect("evidence store");
    let helper = std::env::var_os("LOCAL_AI_SANDBOX_HELPER").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/local-ai-sandbox"),
        PathBuf::from,
    );
    let extractor =
        LinuxPdfTextExtractor::new(profile(&scratch, &helper), &evidence).expect("open adapter");
    extractor
        .runtime_receipt()
        .verify()
        .expect("runtime receipt");

    let mut invalid_receipt = extractor.runtime_receipt().clone();
    invalid_receipt.template_process_configuration_sha256 = Sha256Digest::from_bytes([0; 32]);
    assert!(invalid_receipt.verify().is_err());
    let mut invalid_receipt = extractor.runtime_receipt().clone();
    invalid_receipt.template_process_isolation_profile_sha256 = Sha256Digest::from_bytes([0; 32]);
    assert!(invalid_receipt.verify().is_err());

    let result = extractor
        .extract_text(&minimal_pdf("Gate 3 isolated PDF works."))
        .expect("extract minimal PDF");
    assert!(result.text.contains("Gate 3 isolated PDF works."));
    assert!(
        result
            .extractor_revision
            .contains("poppler-pdftotext-26.09.0")
    );
    let first = extractor
        .last_execution_receipt_sha256()
        .expect("execution state")
        .expect("execution receipt");
    evidence.verify(first).expect("retained execution receipt");
    assert_eq!(fs::read_dir(&scratch).expect("scratch listing").count(), 0);

    let failure = extractor
        .extract_text(b"%PDF-1.7\nnot a PDF")
        .expect_err("malformed PDF must fail");
    assert_eq!(failure.code, "pdftotext_failed");
    let second = extractor
        .last_execution_receipt_sha256()
        .expect("execution state")
        .expect("failed execution receipt");
    assert_ne!(first, second);
    evidence.verify(second).expect("retained failure receipt");
    assert_eq!(fs::read_dir(&scratch).expect("scratch listing").count(), 0);
}

#[test]
#[ignore = "explicit live isolated qualification against an exact Poppler test-corpus commit"]
fn signed_poppler_isolated_difficult_corpus() {
    let corpus = std::env::var_os("LOCAL_AI_POPPLER_TEST_CORPUS")
        .map(PathBuf::from)
        .expect("set LOCAL_AI_POPPLER_TEST_CORPUS to the exact Poppler test checkout");
    let corpus = corpus.canonicalize().expect("canonical test corpus");

    let root = tempfile::tempdir().expect("test root");
    let scratch = root.path().join("scratch");
    fs::create_dir(&scratch).expect("scratch root");
    let evidence = EvidenceStore::open_with_limit(root.path().join("evidence"), 64 * 1024 * 1024)
        .expect("evidence store");
    let helper = std::env::var_os("LOCAL_AI_SANDBOX_HELPER").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/local-ai-sandbox"),
        PathBuf::from,
    );
    let extractor =
        LinuxPdfTextExtractor::new(profile(&scratch, &helper), &evidence).expect("open adapter");

    let successes = [
        (
            "tests/text.pdf",
            "9fac4cf9ac688f067ee38ddddcf9f237d4f6adf29601672e4ef1765c63997880",
            "e85175d9ec67ecd744a25790548f59a9c9e09b46e2d42e0dae410f9180f5cfa0",
        ),
        (
            "tests/encoding.pdf",
            "576e32f6152db219428990d13d1afcff9d4a90a291e253d1ddc6aa147f1a9888",
            "cf783a6cb2d5fb0cc2ffbfb0271fadc52b57f491854da90c8004f55b23db9805",
        ),
        (
            "unittestcases/WithActualText.pdf",
            "44fba5399b25815571d6a366fe371dc89ada97fb3e804803f04037fc27f77237",
            "52f6e45cb7a36d781353338dfe520834835fa8ff18930b273d92bdcbba2cf333",
        ),
        (
            "unittestcases/pdf20-utf8-test.pdf",
            "066cac85038db27cb85b923eb2fbdffb4c76e94bf2f4d21cc952af94b40e71fe",
            "c47c00a8e19060335522cbe08e8875cbc94ab3164c84d18c3d10a1738f254add",
        ),
        (
            "unittestcases/russian.pdf",
            "cf7f3725933ec39e1ae18b70ac49b022a26bad915b6886959fda45767b6a2a97",
            "3496f4f399a2c368e9feed4264c4fb989946ce6b5da80b3f7b6ac77637421565",
        ),
    ];
    for (relative, input_sha256, expected_text_sha256) in successes {
        let bytes = fs::read(corpus.join(relative)).expect("read corpus PDF");
        assert_eq!(Sha256Digest::hash(&bytes).to_string(), input_sha256);
        let extracted = extractor.extract_text(&bytes).expect("extract corpus PDF");
        assert_eq!(
            Sha256Digest::hash(extracted.text.as_bytes()).to_string(),
            expected_text_sha256,
            "unexpected exact text for {relative}"
        );
        let receipt = extractor
            .last_execution_receipt_sha256()
            .expect("execution state")
            .expect("execution receipt");
        evidence.verify(receipt).expect("retained success receipt");
        assert_eq!(fs::read_dir(&scratch).expect("scratch listing").count(), 0);
    }

    let failures = [
        (
            "unittestcases/PasswordEncrypted.pdf",
            "88c1905662c040028ba83ac27b226321b56ff74ea481e8efec2a3134ef02e732",
        ),
        (
            "unittestcases/encrypted-256.pdf",
            "7a635c97843a4d1d074acdc14895ff97a2cb375fa569f8ded1b7a74120e7147a",
        ),
    ];
    for (relative, input_sha256) in failures {
        let bytes = fs::read(corpus.join(relative)).expect("read encrypted corpus PDF");
        assert_eq!(Sha256Digest::hash(&bytes).to_string(), input_sha256);
        let failure = extractor
            .extract_text(&bytes)
            .expect_err("encrypted PDF without a password must be rejected");
        assert_eq!(failure.code, "pdftotext_failed");
        let receipt = extractor
            .last_execution_receipt_sha256()
            .expect("execution state")
            .expect("failure receipt");
        evidence.verify(receipt).expect("retained failure receipt");
        assert_eq!(fs::read_dir(&scratch).expect("scratch listing").count(), 0);
    }
}
