#![cfg(any(target_os = "linux", windows))]

use local_ai_core::ActionId;
use local_ai_tools::{
    DownloadManager, DownloadProfile, DownloadRequest, SystemResolver, UreqDownloadTransport,
};

#[test]
#[ignore = "requires owner-authorized public HTTPS egress"]
fn exact_address_https_transport_streams_an_immutable_rfc() {
    let root = tempfile::tempdir().expect("download root");
    let manager = DownloadManager::open(
        DownloadProfile {
            version: 1,
            quarantine_root: root.path().join("quarantine"),
            allowed_domains: vec!["rfc-editor.org".into()],
            maximum_artifact_bytes: 2 * 1024 * 1024,
            maximum_redirects: 4,
            maximum_header_bytes: 64 * 1024,
            dns_timeout_ms: 5000,
            connect_timeout_ms: 10_000,
            response_timeout_ms: 20_000,
            body_timeout_ms: 30_000,
            total_timeout_ms: 60_000,
            checkpoint_interval_bytes: 64 * 1024,
        },
        SystemResolver,
        UreqDownloadTransport,
    )
    .expect("download manager");
    let receipt = manager
        .download(
            ActionId::new(),
            &DownloadRequest {
                url: "https://www.rfc-editor.org/rfc/rfc9110.txt".into(),
                purpose: "immutable RFC transport qualification".into(),
                max_bytes: 2 * 1024 * 1024,
                expected_bytes: None,
                expected_sha256: None,
            },
            1,
            &mut || false,
        )
        .expect("HTTPS download");
    eprintln!("{}", serde_json::to_string(&receipt).expect("receipt JSON"));
    assert!(receipt.observed_bytes > 100_000);
    assert!(receipt.final_url.starts_with("https://"));
    assert_eq!(receipt.transport_identity, "ureq/3.4.0+rustls");
    assert_eq!(
        std::fs::metadata(&receipt.quarantine_path)
            .expect("quarantine object")
            .len(),
        receipt.observed_bytes
    );
    if let Some(directory) = std::env::var_os("LOCAL_AI_NATIVE_ARTIFACT_EVIDENCE_ROOT") {
        let directory = std::path::PathBuf::from(directory);
        std::fs::create_dir_all(&directory).expect("evidence directory");
        let bytes = std::fs::read(&receipt.quarantine_path).expect("retained public RFC bytes");
        assert_eq!(local_ai_core::Sha256Digest::hash(&bytes), receipt.sha256);
        std::fs::write(directory.join("rfc9110.txt"), bytes).expect("retain RFC");
        std::fs::write(
            directory.join("receipt.json"),
            serde_json::to_vec_pretty(&receipt).unwrap(),
        )
        .expect("retain public download receipt");
    }
}
