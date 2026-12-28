#![cfg(windows)]

use local_ai_browser::{
    BrowserButton, BrowserCommand, BrowserEngine, BrowserEngineIdentity, BrowserManagerProfile,
    BrowserNetworkScope, BrowserSessionManager, BrowserSessionRequest, BrowserStateMode,
    BrowserWaitUntil, PlaywrightProcessConfig, PlaywrightProcessEngine,
    PlaywrightProcessEngineError, playwright_adapter_bundle_sha256,
};
use local_ai_core::{BrowserSessionId, Sha256Digest};
use local_ai_store::EvidenceStore;
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    thread,
};

fn artifact(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(name).expect("explicit native test artifact"))
}

fn digest(path: &Path) -> Sha256Digest {
    Sha256Digest::hash(&std::fs::read(path).unwrap())
}

#[test]
#[ignore = "requires explicit admitted Windows Python, Playwright, Chromium and adapter artifacts"]
fn native_browser_retains_capture_download_and_releases_runtime_for_restart() {
    let python = artifact("LOCAL_AI_PLAYWRIGHT_PYTHON");
    let adapter = artifact("LOCAL_AI_PLAYWRIGHT_ADAPTER");
    let browser = artifact("LOCAL_AI_PLAYWRIGHT_BROWSER");
    let temporary = tempfile::tempdir().unwrap();
    let runtime = temporary.path().join("runtime");
    let downloads = temporary.path().join("downloads");
    std::fs::create_dir(&runtime).unwrap();
    std::fs::create_dir(&downloads).unwrap();
    let config = PlaywrightProcessConfig {
        control_environment: BTreeMap::new(),
        expected_python_sha256: digest(&python),
        python_executable: python,
        expected_adapter_script_sha256: digest(&adapter),
        adapter_script: adapter,
        browser_executable: browser.clone(),
        runtime_state_root: runtime,
        download_staging_root: downloads.clone(),
        maximum_line_bytes: 4 * 1024 * 1024,
        maximum_screenshot_bytes: 4 * 1024 * 1024,
        startup_timeout_ms: 30_000,
        scope_control_timeout_ms: 5_000,
    };
    let identity = BrowserEngineIdentity {
        adapter_name: "playwright-python-process".into(),
        adapter_version: std::env::var("LOCAL_AI_PLAYWRIGHT_ADAPTER_VERSION").unwrap(),
        adapter_sha256: playwright_adapter_bundle_sha256(
            config.expected_python_sha256,
            config.expected_adapter_script_sha256,
        ),
        runtime_name: "chromium".into(),
        runtime_version: std::env::var("LOCAL_AI_PLAYWRIGHT_BROWSER_VERSION").unwrap(),
        runtime_sha256: digest(&browser),
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}/", listener.local_addr().unwrap());
    // This finite fixture serves exactly the page and download requested below.
    let server = thread::spawn(move || {
        let mut downloads_served = 0;
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut request = [0; 8192];
            let count = stream.read(&mut request).unwrap();
            let download = String::from_utf8_lossy(&request[..count]).starts_with("GET /download ");
            let (headers, body) = if download {
                downloads_served += 1;
                (
                    "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"native.txt\"\r\n",
                    "verified native download",
                )
            } else {
                (
                    "Content-Type: text/html; charset=utf-8\r\n",
                    "<title>Native browser</title><h1>Native qualification</h1><a href='/download' download>Download evidence</a>",
                )
            };
            write!(
                stream,
                "HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            if downloads_served == 1 {
                break;
            }
        }
    });
    let scope = BrowserNetworkScope::ExactOrigins {
        origins: vec![origin.clone()],
    };
    let profile = BrowserManagerProfile {
        version: 1,
        engine: identity.clone(),
        download_staging_root: downloads,
        authorized_network_scope: scope.clone(),
        maximum_sessions: 1,
        maximum_actions_per_session: 12,
        maximum_timeout_ms: 30_000,
        maximum_snapshot_bytes: 1024 * 1024,
        maximum_model_snapshot_bytes: 32 * 1024,
        maximum_screenshot_bytes: 4 * 1024 * 1024,
        maximum_download_bytes: 1024 * 1024,
        maximum_state_bytes: 1024 * 1024,
    };
    let mut engine = PlaywrightProcessEngine::deferred(identity.clone(), config.clone());
    assert_eq!(engine.process_id(), None);
    assert!(!engine.is_live());
    let evidence = EvidenceStore::open(temporary.path().join("evidence")).unwrap();
    let mut manager = BrowserSessionManager::new(engine, &evidence, profile).unwrap();
    let id = BrowserSessionId::new();
    manager
        .start(
            &BrowserSessionRequest {
                browser_session_id: id,
                network_scope: scope,
                state_mode: BrowserStateMode::Disposable,
                headless: true,
                viewport_width: 1280,
                viewport_height: 720,
            },
            100,
        )
        .unwrap();
    assert!(manager.supervised_process_is_live());
    assert!(matches!(
        PlaywrightProcessEngine::spawn(identity.clone(), config.clone()),
        Err(PlaywrightProcessEngineError::RuntimeLocked)
    ));
    let navigated = manager
        .execute(
            id,
            &BrowserCommand::Navigate {
                url: origin,
                wait_until: BrowserWaitUntil::Load,
            },
        )
        .unwrap();
    assert!(
        navigated
            .snapshot
            .semantic_snapshot
            .text
            .contains("Native qualification")
    );
    let captured = manager
        .execute(id, &BrowserCommand::Capture { full_page: false })
        .unwrap();
    assert!(captured.snapshot.screenshot_evidence_sha256.is_some());
    let aria = std::fs::read_to_string(
        evidence.object_path(captured.snapshot.aria_snapshot_evidence_sha256),
    )
    .unwrap();
    let line = aria
        .lines()
        .find(|line| line.contains("Download evidence") && line.contains("[ref="))
        .unwrap();
    let reference = line
        .split("[ref=")
        .nth(1)
        .unwrap()
        .split(']')
        .next()
        .unwrap();
    let downloaded = manager
        .execute(
            id,
            &BrowserCommand::Click {
                expected_snapshot_sha256: captured.snapshot.snapshot_sha256,
                element_ref: reference.into(),
                button: BrowserButton::Left,
                click_count: 1,
                expect_download: true,
            },
        )
        .unwrap();
    assert_eq!(downloaded.downloads.len(), 1);
    assert_eq!(
        std::fs::read(evidence.object_path(downloaded.downloads[0].evidence_sha256)).unwrap(),
        b"verified native download"
    );
    manager.close(id, 200).unwrap();
    drop(manager);
    server.join().unwrap();
    let mut restarted = PlaywrightProcessEngine::spawn(identity, config)
        .expect("runtime lock released and restart works");
    assert!(restarted.is_live());
    assert!(restarted.terminate());
}
