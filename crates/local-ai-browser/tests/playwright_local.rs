#![cfg(unix)]

use local_ai_browser::{
    BrowserButton, BrowserCommand, BrowserEngine, BrowserEngineIdentity, BrowserInput,
    BrowserManagerProfile, BrowserNetworkScope, BrowserSessionManager, BrowserSessionManagerError,
    BrowserSessionRequest, BrowserSnapshotTrust, BrowserStateMode, BrowserWaitUntil,
    PlaywrightProcessConfig, PlaywrightProcessEngine, PlaywrightProcessEngineError,
    playwright_adapter_bundle_sha256,
};
use local_ai_core::{BrowserSessionId, Sha256Digest};
use local_ai_store::EvidenceStore;
use local_ai_vault::{CredentialMaterial, CredentialVault, SecretValue, VaultMasterKey};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[test]
#[ignore = "requires exact Playwright/Chromium paths and a live user-systemd manager"]
#[allow(clippy::too_many_lines)]
fn exact_playwright_adapter_drives_local_semantic_page() {
    let python = required_path("LOCAL_AI_PLAYWRIGHT_PYTHON");
    let adapter = required_path("LOCAL_AI_PLAYWRIGHT_ADAPTER");
    let browser = required_path("LOCAL_AI_PLAYWRIGHT_BROWSER");
    let runtime_version = std::env::var("LOCAL_AI_PLAYWRIGHT_BROWSER_VERSION")
        .expect("LOCAL_AI_PLAYWRIGHT_BROWSER_VERSION");
    let state = tempfile::tempdir().expect("state");
    let runtime = state.path().join("runtime");
    let downloads = state.path().join("downloads");
    std::fs::create_dir(&runtime).expect("runtime");
    std::fs::create_dir(&downloads).expect("downloads");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let python_sha256 = file_sha256(&python);
    let adapter_sha256 = file_sha256(&adapter);
    let identity = BrowserEngineIdentity {
        adapter_name: "playwright-python-process".into(),
        adapter_version: "1.62.0".into(),
        adapter_sha256: playwright_adapter_bundle_sha256(python_sha256, adapter_sha256),
        runtime_name: "chromium".into(),
        runtime_version,
        runtime_sha256: file_sha256(&browser),
    };
    let mut engine_config = process_config(
        python,
        python_sha256,
        adapter,
        adapter_sha256,
        browser,
        runtime,
        downloads.clone(),
        30_000,
    );
    let headed = std::env::var_os("LOCAL_AI_PLAYWRIGHT_TEST_HEADED").is_some();
    if headed {
        for name in ["DISPLAY", "XAUTHORITY"] {
            engine_config.control_environment.insert(name.into(), std::env::var(name).expect("explicit owner display selector"));
        }
    }
    let engine = PlaywrightProcessEngine::spawn(identity.clone(), engine_config.clone())
        .expect("exact adapter handshake");
    let server = LocalFixtureServer::start();
    let manager_profile = BrowserManagerProfile {
        version: 1,
        engine: identity.clone(),
        download_staging_root: downloads,
        authorized_network_scope: BrowserNetworkScope::ExactOrigins {
            origins: vec![server.origin.clone()],
        },
        maximum_sessions: 1,
        maximum_actions_per_session: 12,
        maximum_timeout_ms: 30_000,
        maximum_snapshot_bytes: 1024 * 1024,
        maximum_model_snapshot_bytes: 32 * 1024,
        maximum_screenshot_bytes: 4 * 1024 * 1024,
        maximum_download_bytes: 1024 * 1024,
        maximum_state_bytes: 1024 * 1024,
    };
    let mut manager =
        BrowserSessionManager::new(engine, &evidence, manager_profile.clone()).expect("manager");
    let session_id = BrowserSessionId::new();
    assert_eq!(manager.visible_browsing_configured(),Some(headed || !cfg!(target_os="linux")));
    let opened = manager
        .start(
            &BrowserSessionRequest {
                browser_session_id: session_id,
                network_scope: BrowserNetworkScope::ExactOrigins {
                    origins: vec![server.origin.clone()],
                },
                state_mode: BrowserStateMode::Disposable,
                headless: !headed,
                viewport_width: 1280,
                viewport_height: 720,
            },
            100,
        )
        .expect("start");
    assert_eq!(opened.initial_snapshot.url.display_url, "about:blank");
    assert!(opened.initial_snapshot.access.is_none());
    assert!(!manager.session_availability()[0].has_element_refs);
    let malformed = BrowserCommand::Click {
        expected_snapshot_sha256:opened.initial_snapshot.snapshot_sha256,
        element_ref:"ref=e2".into(), button:BrowserButton::Left, click_count:1, expect_download:false,
    };
    assert!(matches!(manager.execute(session_id,&malformed),Err(local_ai_browser::BrowserSessionManagerError::InvalidElementReference)));
    assert!(manager.session_availability()[0].refresh_requested);
    let mut navigated = manager
        .execute(
            session_id,
            &BrowserCommand::Navigate {
                url: format!("{}project", server.origin),
                wait_until: BrowserWaitUntil::Load,
            },
        )
        .expect("navigate");
    assert_eq!(navigated.snapshot.access.as_ref().unwrap().http_status,200);
    let available = manager.session_availability();
    assert!(available[0].has_element_refs);
    assert!(!available[0].refresh_requested);
    assert_eq!(available[0].current_snapshot_sha256,navigated.snapshot.snapshot_sha256);
    assert_eq!(
        navigated.snapshot.semantic_snapshot.trust,
        BrowserSnapshotTrust::UntrustedWebContent
    );
    assert!(
        navigated
            .snapshot
            .semantic_snapshot
            .text
            .contains("Run qualification")
    );
    assert_eq!(
        navigated
            .redirect_chain
            .iter()
            .map(|url| url.display_url.clone())
            .collect::<Vec<_>>(),
        vec![format!("{}project", server.origin)]
    );
    assert!(!navigated.snapshot.semantic_snapshot.truncated);
    let aria = std::fs::read_to_string(
        evidence.object_path(navigated.snapshot.aria_snapshot_evidence_sha256),
    )
    .expect("retained semantic snapshot");
    assert!(aria.contains("Run qualification"));
    let retained = manager.execute(session_id, &BrowserCommand::ReadText {
        expected_snapshot_sha256: navigated.snapshot.snapshot_sha256,
        offset_bytes: 0, query: Some("Run qualification".into()),
    }).expect("read verified retained browser text");
    assert!(retained.snapshot.semantic_snapshot.text.contains("Run qualification"));
    assert_eq!(retained.snapshot.snapshot_sha256, navigated.snapshot.snapshot_sha256);
    assert_eq!(retained.snapshot.semantic_snapshot.text_window.unwrap().query_matched, Some(true));
    let stale = BrowserCommand::Click {
        expected_snapshot_sha256:opened.initial_snapshot.snapshot_sha256,
        element_ref:"e2".into(), button:BrowserButton::Left, click_count:1, expect_download:false,
    };
    assert!(matches!(manager.execute(session_id,&stale),Err(local_ai_browser::BrowserSessionManagerError::StaleSnapshot {..})));
    assert!(manager.session_availability()[0].refresh_requested);
    navigated = manager.execute(session_id,&BrowserCommand::Observe).expect("refresh after rejected snapshot");
    assert!(!manager.session_availability()[0].refresh_requested);
    for full_page in [false, true] {
        let captured = manager
            .execute(session_id, &BrowserCommand::Capture { full_page })
            .expect("explicit capture");
        let png = std::fs::read(
            evidence.object_path(
                captured
                    .snapshot
                    .screenshot_evidence_sha256
                    .expect("PNG identity"),
            ),
        )
        .expect("PNG bytes");
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(
            u32::from_be_bytes(png[16..20].try_into().expect("PNG width")),
            1280
        );
        assert!(u32::from_be_bytes(png[20..24].try_into().expect("PNG height")) >= 720);
        assert!(
            captured
                .snapshot
                .semantic_snapshot
                .text
                .contains("Run qualification")
        );
        navigated = captured;
    }
    let short_code_ref = semantic_ref(&aria, "textbox \"PIN\"");
    let mut vault = CredentialVault::create_with_key(
        state.path().join("credentials.sqlite3"),
        VaultMasterKey::from_bytes([0xB1; 32]),
    )
    .expect("credential vault");
    let credential = vault
        .put(
            "local-fixture.invalid",
            "real Playwright credential-fill qualification",
            &CredentialMaterial::new(BTreeMap::from([
                (
                    "password".into(),
                    SecretValue::new(b"playwright-vault-secret".to_vec()).expect("secret"),
                ),
                (
                    "short_code".into(),
                    SecretValue::new(b"22".to_vec()).expect("short secret"),
                ),
            ]))
            .expect("material"),
            110,
        )
        .expect("credential");
    let handle = vault
        .issue_handle(
            credential.credential_id,
            "playwright-python-process",
            "browser.fill",
            120,
            1_000,
            2,
        )
        .expect("credential handle");
    let short_filled = manager
        .execute_with_vault(
            session_id,
            &BrowserCommand::Fill {
                expected_snapshot_sha256: navigated.snapshot.snapshot_sha256,
                element_ref: short_code_ref,
                input: BrowserInput::SecretHandle {
                    handle_id: handle.handle_id,
                    field: "short_code".into(),
                },
            },
            &mut vault,
            125,
        )
        .expect("fill short secret without corrupting semantic refs");
    assert_eq!(short_filled.snapshot.screenshot_sha256, None);
    let short_filled_aria = std::fs::read_to_string(
        evidence.object_path(short_filled.snapshot.aria_snapshot_evidence_sha256),
    )
    .expect("short-secret semantic snapshot");
    assert!(short_filled_aria.contains("[REDACTED]"));
    let password_ref = semantic_ref(&short_filled_aria, "textbox \"Password\"");
    let filled = manager
        .execute_with_vault(
            session_id,
            &BrowserCommand::Fill {
                expected_snapshot_sha256: short_filled.snapshot.snapshot_sha256,
                element_ref: password_ref,
                input: BrowserInput::SecretHandle {
                    handle_id: handle.handle_id,
                    field: "password".into(),
                },
            },
            &mut vault,
            130,
        )
        .expect("fill from scoped vault handle");
    assert_eq!(filled.snapshot.screenshot_sha256, None);
    let filled_aria = std::fs::read_to_string(
        evidence.object_path(filled.snapshot.aria_snapshot_evidence_sha256),
    )
    .expect("filled semantic snapshot");
    assert!(!filled_aria.contains("playwright-vault-secret"));
    let authenticate_ref = semantic_ref(&filled_aria, "button \"Authenticate\"");
    let authenticated = manager
        .execute(
            session_id,
            &BrowserCommand::Click {
                expected_snapshot_sha256: filled.snapshot.snapshot_sha256,
                element_ref: authenticate_ref,
                button: BrowserButton::Left,
                click_count: 1,
                expect_download: false,
            },
        )
        .expect("authenticate with filled secret");
    assert_eq!(authenticated.snapshot.title, "Authenticated");
    assert_eq!(authenticated.snapshot.screenshot_sha256, None);
    let authenticated_aria = std::fs::read_to_string(
        evidence.object_path(authenticated.snapshot.aria_snapshot_evidence_sha256),
    )
    .expect("authenticated semantic snapshot");
    assert!(!authenticated_aria.contains("playwright-vault-secret"));
    let button_ref = semantic_ref(&authenticated_aria, "button \"Run qualification\"");
    let clicked = manager
        .execute(
            session_id,
            &BrowserCommand::Click {
                expected_snapshot_sha256: authenticated.snapshot.snapshot_sha256,
                element_ref: button_ref,
                button: BrowserButton::Left,
                click_count: 1,
                expect_download: false,
            },
        )
        .expect("click exact semantic ref");
    assert_eq!(clicked.snapshot.title, "Clicked");
    let clicked_aria = std::fs::read_to_string(
        evidence.object_path(clicked.snapshot.aria_snapshot_evidence_sha256),
    )
    .expect("clicked semantic snapshot");
    let download_ref = semantic_ref(&clicked_aria, "link \"Download fixture\"");
    let downloaded = manager
        .execute(
            session_id,
            &BrowserCommand::Click {
                expected_snapshot_sha256: clicked.snapshot.snapshot_sha256,
                element_ref: download_ref,
                button: BrowserButton::Left,
                click_count: 1,
                expect_download: true,
            },
        )
        .expect("download through exact semantic ref");
    assert_eq!(downloaded.downloads.len(), 1);
    assert_eq!(downloaded.snapshot.screenshot_sha256, None);
    assert_eq!(downloaded.downloads[0].suggested_filename, "fixture.bin");
    assert_eq!(downloaded.downloads[0].bytes, 27);
    evidence
        .verify(downloaded.downloads[0].evidence_sha256)
        .expect("retained download");
    let downloaded_aria = std::fs::read_to_string(
        evidence.object_path(downloaded.snapshot.aria_snapshot_evidence_sha256),
    )
    .expect("post-download semantic snapshot");
    let leak_ref = semantic_ref(&downloaded_aria, "button \"Leak URL\"");
    let leak_error = manager
        .execute(
            session_id,
            &BrowserCommand::Click {
                expected_snapshot_sha256: downloaded.snapshot.snapshot_sha256,
                element_ref: leak_ref,
                button: BrowserButton::Left,
                click_count: 1,
                expect_download: false,
            },
        )
        .expect_err("secret-bearing URL evidence must be rejected");
    assert!(matches!(
        &leak_error,
        BrowserSessionManagerError::Engine(error) if error.code == "sensitive_url_output"
    ));
    assert!(!leak_error.to_string().contains("playwright-vault-secret"));
    manager.close(session_id, 200).expect("close");

    let blank_state = br#"{"cookies":[],"origins":[]}"#;
    let state_credential = vault
        .put(
            "local-fixture.invalid",
            "real Playwright persistent-state qualification",
            &CredentialMaterial::new(BTreeMap::from([(
                "storage_state_json".into(),
                SecretValue::new(blank_state.to_vec()).expect("blank state"),
            )]))
            .expect("state material"),
            300,
        )
        .expect("state credential");
    let first_state_handle = vault
        .issue_handle(
            state_credential.credential_id,
            "playwright-python-process",
            "browser.state",
            310,
            2_000,
            2,
        )
        .expect("first state handle");
    let first_state_session = BrowserSessionId::new();
    let first_state_opened = manager
        .start_with_vault(
            &BrowserSessionRequest {
                browser_session_id: first_state_session,
                network_scope: BrowserNetworkScope::ExactOrigins {
                    origins: vec![server.origin.clone()],
                },
                state_mode: BrowserStateMode::Persistent {
                    state_handle_id: first_state_handle.handle_id,
                    field: "storage_state_json".into(),
                },
                headless: true,
                viewport_width: 1280,
                viewport_height: 720,
            },
            &mut vault,
            320,
        )
        .expect("open first persistent session");
    assert_eq!(first_state_opened.initial_snapshot.screenshot_sha256, None);
    let state_page = manager
        .execute(
            first_state_session,
            &BrowserCommand::Navigate {
                url: format!("{}project", server.origin),
                wait_until: BrowserWaitUntil::Load,
            },
        )
        .expect("navigate state fixture");
    let state_aria = std::fs::read_to_string(
        evidence.object_path(state_page.snapshot.aria_snapshot_evidence_sha256),
    )
    .expect("state semantic snapshot");
    let set_state_ref = semantic_ref(&state_aria, "button \"Set session\"");
    let state_set = manager
        .execute(
            first_state_session,
            &BrowserCommand::Click {
                expected_snapshot_sha256: state_page.snapshot.snapshot_sha256,
                element_ref: set_state_ref,
                button: BrowserButton::Left,
                click_count: 1,
                expect_download: false,
            },
        )
        .expect("set cookie and local storage");
    assert_eq!(state_set.snapshot.title, "State Set");
    let first_state_closed = manager
        .close_with_vault(first_state_session, &mut vault, 330)
        .expect("persist first browser state");
    assert_eq!(first_state_closed.persisted_state_version, Some(2));
    drop(manager);
    drop(vault);

    let engine = PlaywrightProcessEngine::spawn(identity, engine_config)
        .expect("restart exact adapter before persistent-state restore");
    let mut manager = BrowserSessionManager::new(engine, &evidence, manager_profile)
        .expect("restart browser manager");
    let mut vault = CredentialVault::open_with_key(
        state.path().join("credentials.sqlite3"),
        VaultMasterKey::from_bytes([0xB1; 32]),
    )
    .expect("reopen credential vault");

    let second_state_handle = vault
        .issue_handle(
            state_credential.credential_id,
            "playwright-python-process",
            "browser.state",
            340,
            2_000,
            2,
        )
        .expect("second state handle");
    let second_state_session = BrowserSessionId::new();
    manager
        .start_with_vault(
            &BrowserSessionRequest {
                browser_session_id: second_state_session,
                network_scope: BrowserNetworkScope::ExactOrigins {
                    origins: vec![server.origin.clone()],
                },
                state_mode: BrowserStateMode::Persistent {
                    state_handle_id: second_state_handle.handle_id,
                    field: "storage_state_json".into(),
                },
                headless: true,
                viewport_width: 1280,
                viewport_height: 720,
            },
            &mut vault,
            350,
        )
        .expect("restore second persistent session");
    let restored_page = manager
        .execute(
            second_state_session,
            &BrowserCommand::Navigate {
                url: format!("{}project", server.origin),
                wait_until: BrowserWaitUntil::Load,
            },
        )
        .expect("navigate restored state fixture");
    let restored_aria = std::fs::read_to_string(
        evidence.object_path(restored_page.snapshot.aria_snapshot_evidence_sha256),
    )
    .expect("restored semantic snapshot");
    let check_state_ref = semantic_ref(&restored_aria, "button \"Check session\"");
    let checked = manager
        .execute(
            second_state_session,
            &BrowserCommand::Click {
                expected_snapshot_sha256: restored_page.snapshot.snapshot_sha256,
                element_ref: check_state_ref,
                button: BrowserButton::Left,
                click_count: 1,
                expect_download: false,
            },
        )
        .expect("check restored cookie and local storage");
    assert_eq!(checked.snapshot.title, "State Restored");
    assert_eq!(checked.snapshot.screenshot_sha256, None);
    let second_state_closed = manager
        .close_with_vault(second_state_session, &mut vault, 360)
        .expect("rotate restored state");
    assert_eq!(second_state_closed.persisted_state_version, Some(3));
    drop(manager);
    server.stop();
}

#[test]
#[ignore = "requires exact Playwright/Chrome paths and owner-authorized public Google egress"]
#[allow(clippy::too_many_lines)]
fn google_account_signup_read_only_preflight() {
    const GOOGLE_ACCOUNTS_ORIGIN: &str = "https://accounts.google.com";
    const SIGNUP_URL: &str = "https://accounts.google.com/signup";

    let root = PathBuf::from(
        std::env::var_os("LOCAL_AI_GOOGLE_PREFLIGHT_ROOT").expect("LOCAL_AI_GOOGLE_PREFLIGHT_ROOT"),
    );
    std::fs::create_dir(&root).expect("new retained preflight root");
    let evidence = EvidenceStore::open(root.join("evidence")).expect("evidence");
    let (identity, mut manager) = google_browser_manager(&root, &evidence, 1);
    let session_id = BrowserSessionId::new();
    let opened_at_ms = unix_time_ms();
    let opened = manager
        .start(
            &BrowserSessionRequest {
                browser_session_id: session_id,
                network_scope: BrowserNetworkScope::ExactOrigins {
                    origins: vec![GOOGLE_ACCOUNTS_ORIGIN.into()],
                },
                state_mode: BrowserStateMode::Disposable,
                headless: true,
                viewport_width: 1280,
                viewport_height: 900,
            },
            opened_at_ms,
        )
        .expect("start read-only Google preflight");
    let navigated = manager
        .execute(
            session_id,
            &BrowserCommand::Navigate {
                url: SIGNUP_URL.into(),
                wait_until: BrowserWaitUntil::DomContentLoaded,
            },
        )
        .expect("navigate to public signup page");
    let semantic = &navigated.snapshot.semantic_snapshot.text;
    let query_values_not_retained = !navigated.snapshot.url.display_url.contains(['?', '#'])
        && navigated
            .redirect_chain
            .iter()
            .all(|url| !url.display_url.contains(['?', '#']))
        && semantic
            .lines()
            .filter(|line| line.contains("- /url: "))
            .all(|line| !line.contains(['?', '#']));
    let checks = BTreeMap::from([
        (
            "disposable_state",
            opened.state_mode == BrowserStateMode::Disposable,
        ),
        (
            "exact_origin_ceiling",
            opened.network_scope
                == BrowserNetworkScope::ExactOrigins {
                    origins: vec![GOOGLE_ACCOUNTS_ORIGIN.into()],
                },
        ),
        (
            "final_url_is_google_accounts",
            navigated
                .snapshot
                .url
                .display_url
                .starts_with("https://accounts.google.com/"),
        ),
        ("no_dialogs", navigated.dialogs.is_empty()),
        ("no_downloads", navigated.downloads.is_empty()),
        ("query_values_not_retained", query_values_not_retained),
        ("read_only_single_action", navigated.sequence == 1),
        (
            "signup_semantics_present",
            semantic.contains("Create a Google Account")
                || semantic.contains("Create your Google Account"),
        ),
        (
            "untrusted_web_content",
            navigated.snapshot.semantic_snapshot.trust == BrowserSnapshotTrust::UntrustedWebContent,
        ),
    ]);
    let closed = manager
        .close(session_id, unix_time_ms())
        .expect("close read-only Google preflight");
    let no_active_sessions = manager.active_sessions() == 0;
    drop(manager);
    let passed = checks.values().all(|passed| *passed) && no_active_sessions;
    let receipt = serde_json::json!({
        "status": if passed { "passed" } else { "failed" },
        "evidence_label": "MEASURED",
        "scope": "read-only public Google account-signup preflight through the exact Rust-owned action-browser boundary; no fields, credentials, clicks, or submissions",
        "observed_at_ms": unix_time_ms(),
        "source": {
            "signup_url": SIGNUP_URL,
            "allowed_origins": [GOOGLE_ACCOUNTS_ORIGIN],
        },
        "engine": identity,
        "opened": opened,
        "navigation": navigated,
        "close": closed,
        "checks": checks,
        "no_active_sessions": no_active_sessions,
    });
    let receipt_path = root.join("receipt.json");
    let mut receipt_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&receipt_path)
        .expect("new retained receipt");
    receipt_file
        .write_all(&serde_json::to_vec_pretty(&receipt).expect("receipt JSON"))
        .expect("write retained receipt");
    receipt_file.sync_all().expect("sync retained receipt");
    assert!(passed, "Google read-only preflight failed: {receipt:#}");
}

#[test]
#[ignore = "requires explicit owner authorization, exact Playwright/Chrome, and public Google egress"]
#[allow(clippy::too_many_lines)]
fn google_account_signup_owner_authorized_name_step() {
    const AUTHORIZATION: &str = "I_AUTHORIZE_GOOGLE_SIGNUP_NAME_STEP";
    const GOOGLE_ACCOUNTS_ORIGIN: &str = "https://accounts.google.com";
    const GOOGLE_SCRIPT_ORIGIN: &str = "https://www.gstatic.com";
    const SIGNUP_URL: &str = "https://accounts.google.com/signup";

    assert_eq!(
        std::env::var("LOCAL_AI_GOOGLE_NAME_STEP_AUTHORIZATION").as_deref(),
        Ok(AUTHORIZATION),
        "exact owner authorization is required"
    );
    let first_name = std::env::var("LOCAL_AI_GOOGLE_FIRST_NAME")
        .expect("LOCAL_AI_GOOGLE_FIRST_NAME must be supplied outside model-visible arguments");
    let last_name = std::env::var("LOCAL_AI_GOOGLE_LAST_NAME")
        .expect("LOCAL_AI_GOOGLE_LAST_NAME must be supplied outside model-visible arguments");
    assert!(!first_name.trim().is_empty() && !last_name.trim().is_empty());
    let root = PathBuf::from(
        std::env::var_os("LOCAL_AI_GOOGLE_NAME_STEP_ROOT").expect("LOCAL_AI_GOOGLE_NAME_STEP_ROOT"),
    );
    std::fs::create_dir(&root).expect("new retained name-step root");
    let evidence = EvidenceStore::open(root.join("evidence")).expect("evidence");
    let (identity, mut manager) = google_browser_manager(&root, &evidence, 12);
    let vault_path = root.join("transient-owner-input.sqlite3");
    let mut vault = CredentialVault::create_with_key(
        &vault_path,
        VaultMasterKey::generate().expect("OS-random transient vault key"),
    )
    .expect("transient owner-input vault");
    let credential = vault
        .put(
            "accounts.google.com",
            "owner-authorized transient Google signup name step",
            &CredentialMaterial::new(BTreeMap::from([
                (
                    "first_name".into(),
                    SecretValue::new(first_name.as_bytes().to_vec()).expect("first name"),
                ),
                (
                    "last_name".into(),
                    SecretValue::new(last_name.as_bytes().to_vec()).expect("last name"),
                ),
            ]))
            .expect("owner input material"),
            unix_time_ms(),
        )
        .expect("encrypted owner input");
    let handle_issued_at_ms = unix_time_ms();
    let handle = vault
        .issue_handle(
            credential.credential_id,
            "playwright-python-process",
            "browser.fill",
            handle_issued_at_ms,
            handle_issued_at_ms
                .checked_add(60_000)
                .expect("handle expiry fits i64"),
            2,
        )
        .expect("two-use scoped name handle");
    let session_id = BrowserSessionId::new();
    let opened = manager
        .start(
            &BrowserSessionRequest {
                browser_session_id: session_id,
                network_scope: BrowserNetworkScope::ExactOrigins {
                    origins: vec![GOOGLE_ACCOUNTS_ORIGIN.into(), GOOGLE_SCRIPT_ORIGIN.into()],
                },
                state_mode: BrowserStateMode::Disposable,
                headless: true,
                viewport_width: 1280,
                viewport_height: 900,
            },
            unix_time_ms(),
        )
        .expect("start owner-authorized Google name step");
    let navigated = manager
        .execute(
            session_id,
            &BrowserCommand::Navigate {
                url: SIGNUP_URL.into(),
                wait_until: BrowserWaitUntil::DomContentLoaded,
            },
        )
        .expect("navigate to Google signup");
    let first_name_ref = semantic_ref(
        &navigated.snapshot.semantic_snapshot.text,
        "textbox \"First name\"",
    );
    let first_filled = manager
        .execute_with_vault(
            session_id,
            &BrowserCommand::Fill {
                expected_snapshot_sha256: navigated.snapshot.snapshot_sha256,
                element_ref: first_name_ref,
                input: BrowserInput::SecretHandle {
                    handle_id: handle.handle_id,
                    field: "first_name".into(),
                },
            },
            &mut vault,
            unix_time_ms(),
        )
        .expect("vault-backed first-name fill");
    let last_name_ref = semantic_ref(
        &first_filled.snapshot.semantic_snapshot.text,
        "textbox \"Last name (optional)\"",
    );
    let last_filled = manager
        .execute_with_vault(
            session_id,
            &BrowserCommand::Fill {
                expected_snapshot_sha256: first_filled.snapshot.snapshot_sha256,
                element_ref: last_name_ref,
                input: BrowserInput::SecretHandle {
                    handle_id: handle.handle_id,
                    field: "last_name".into(),
                },
            },
            &mut vault,
            unix_time_ms(),
        )
        .expect("vault-backed last-name fill");
    let next_ref = semantic_ref(
        &last_filled.snapshot.semantic_snapshot.text,
        "button \"Next\"",
    );
    let clicked = manager
        .execute(
            session_id,
            &BrowserCommand::Click {
                expected_snapshot_sha256: last_filled.snapshot.snapshot_sha256,
                element_ref: next_ref,
                button: BrowserButton::Left,
                click_count: 1,
                expect_download: false,
            },
        )
        .expect("click toward owner-information boundary");
    let mut post_click_observations = vec![clicked];
    for _ in 0..8 {
        let current = post_click_observations
            .last()
            .expect("post-click observation");
        if is_google_owner_information_boundary(&current.snapshot.semantic_snapshot.text) {
            break;
        }
        thread::sleep(Duration::from_millis(250));
        post_click_observations.push(
            manager
                .execute(session_id, &BrowserCommand::Observe)
                .expect("poll Google transition authoritatively"),
        );
    }
    let advanced = post_click_observations
        .last()
        .expect("final post-click observation");
    let next_semantic = &advanced.snapshot.semantic_snapshot.text;
    let post_pii_receipts =
        serde_json::to_vec(&(&first_filled, &last_filled, &post_click_observations))
            .expect("post-PII receipts JSON");
    let pii_not_in_receipts = [post_pii_receipts].iter().all(|bytes| {
        [first_name.as_bytes(), last_name.as_bytes()]
            .iter()
            .all(|pii| !bytes.windows(pii.len()).any(|window| window == *pii))
    });
    let checks = BTreeMap::from([
        (
            "transition_observations_bounded",
            (4..=12).contains(&advanced.sequence),
        ),
        (
            "stopped_at_owner_information_boundary",
            is_google_owner_information_boundary(next_semantic),
        ),
        (
            "no_dialogs",
            post_click_observations
                .iter()
                .all(|receipt| receipt.dialogs.is_empty()),
        ),
        (
            "no_downloads",
            post_click_observations
                .iter()
                .all(|receipt| receipt.downloads.is_empty()),
        ),
        ("pii_not_in_receipts", pii_not_in_receipts),
        (
            "post_pii_screenshots_suppressed",
            first_filled.snapshot.screenshot_sha256.is_none()
                && last_filled.snapshot.screenshot_sha256.is_none()
                && post_click_observations
                    .iter()
                    .all(|receipt| receipt.snapshot.screenshot_sha256.is_none()),
        ),
    ]);
    let closed = manager
        .close(session_id, unix_time_ms())
        .expect("close before owner-only information");
    let no_active_sessions = manager.active_sessions() == 0;
    drop(manager);
    vault
        .revoke(credential.credential_id, credential.version, unix_time_ms())
        .expect("revoke transient owner input");
    drop(vault);
    remove_sqlite_files(&vault_path);
    let transient_vault_removed = !vault_path.exists();
    let passed =
        checks.values().all(|passed| *passed) && no_active_sessions && transient_vault_removed;
    let receipt = serde_json::json!({
        "status": if passed { "passed" } else { "failed" },
        "evidence_label": "MEASURED",
        "scope": "owner-authorized Google signup name step through vault-backed fills; stopped and closed before birthday, gender, username, password, phone, CAPTCHA, terms, or account creation",
        "observed_at_ms": unix_time_ms(),
        "source": {
            "signup_url": SIGNUP_URL,
            "allowed_origins": [GOOGLE_ACCOUNTS_ORIGIN, GOOGLE_SCRIPT_ORIGIN],
            "owner_authorization": AUTHORIZATION,
        },
        "engine": identity,
        "opened": opened,
        "navigation": navigated,
        "first_fill": first_filled,
        "last_fill": last_filled,
        "post_click_observations": post_click_observations,
        "close": closed,
        "checks": checks,
        "no_active_sessions": no_active_sessions,
        "transient_vault_removed": transient_vault_removed,
    });
    let receipt_bytes = serde_json::to_vec_pretty(&receipt).expect("receipt JSON");
    for pii in [first_name.as_bytes(), last_name.as_bytes()] {
        assert!(!receipt_bytes.windows(pii.len()).any(|window| window == pii));
    }
    let mut receipt_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join("receipt.json"))
        .expect("new retained name-step receipt");
    receipt_file
        .write_all(&receipt_bytes)
        .expect("write name-step receipt");
    receipt_file.sync_all().expect("sync name-step receipt");
    assert!(
        passed,
        "Google owner-authorized name step failed: {receipt:#}"
    );
}

#[test]
#[ignore = "requires explicit owner authorization, exact Playwright/Chrome, and public Google egress"]
#[allow(clippy::too_many_lines)]
fn google_account_signup_owner_authorized_basic_information_step() {
    const AUTHORIZATION: &str = "I_AUTHORIZE_GOOGLE_SIGNUP_BASIC_INFORMATION_STEP";
    const GOOGLE_ACCOUNTS_ORIGIN: &str = "https://accounts.google.com";
    const GOOGLE_SCRIPT_ORIGIN: &str = "https://www.gstatic.com";
    const SIGNUP_URL: &str = "https://accounts.google.com/signup";

    assert_eq!(
        std::env::var("LOCAL_AI_GOOGLE_BASIC_STEP_AUTHORIZATION").as_deref(),
        Ok(AUTHORIZATION),
        "exact owner authorization is required"
    );
    let first_name = required_owner_input("LOCAL_AI_GOOGLE_FIRST_NAME");
    let last_name = required_owner_input("LOCAL_AI_GOOGLE_LAST_NAME");
    let birth_day = required_owner_input("LOCAL_AI_GOOGLE_BIRTH_DAY");
    let birth_year = required_owner_input("LOCAL_AI_GOOGLE_BIRTH_YEAR");
    let month_label = required_owner_input("LOCAL_AI_GOOGLE_BIRTH_MONTH_LABEL");
    let gender_label = required_owner_input("LOCAL_AI_GOOGLE_GENDER_LABEL");
    assert!(
        (1..=31).contains(&birth_day.parse::<u8>().expect("numeric birth day")),
        "birth day is outside its bounded range"
    );
    assert!(
        (1900..=2100).contains(&birth_year.parse::<u16>().expect("numeric birth year")),
        "birth year is outside its bounded range"
    );
    let receipt_root = PathBuf::from(
        std::env::var_os("LOCAL_AI_GOOGLE_BASIC_STEP_ROOT")
            .expect("LOCAL_AI_GOOGLE_BASIC_STEP_ROOT"),
    );
    std::fs::create_dir(&receipt_root).expect("new retained basic-step root");
    let ephemeral = tempfile::Builder::new()
        .prefix("local-ai-google-sensitive-")
        .tempdir()
        .expect("ephemeral sensitive browser root");
    let ephemeral_path = ephemeral.path().to_path_buf();
    let evidence = EvidenceStore::open(ephemeral.path().join("evidence")).expect("evidence");
    let (identity, mut manager) = google_browser_manager(ephemeral.path(), &evidence, 40);
    let vault_path = ephemeral.path().join("transient-owner-input.sqlite3");
    let mut vault = CredentialVault::create_with_key(
        &vault_path,
        VaultMasterKey::generate().expect("OS-random transient vault key"),
    )
    .expect("transient owner-input vault");
    let credential = vault
        .put(
            "accounts.google.com",
            "owner-authorized transient Google signup basic-information step",
            &CredentialMaterial::new(BTreeMap::from([
                (
                    "first_name".into(),
                    SecretValue::new(first_name.as_bytes().to_vec()).expect("first name"),
                ),
                (
                    "last_name".into(),
                    SecretValue::new(last_name.as_bytes().to_vec()).expect("last name"),
                ),
                (
                    "birth_day".into(),
                    SecretValue::new(birth_day.as_bytes().to_vec()).expect("birth day"),
                ),
                (
                    "birth_year".into(),
                    SecretValue::new(birth_year.as_bytes().to_vec()).expect("birth year"),
                ),
            ]))
            .expect("owner input material"),
            unix_time_ms(),
        )
        .expect("encrypted owner input");
    let handle_issued_at_ms = unix_time_ms();
    let handle = vault
        .issue_handle(
            credential.credential_id,
            "playwright-python-process",
            "browser.fill",
            handle_issued_at_ms,
            handle_issued_at_ms
                .checked_add(120_000)
                .expect("handle expiry fits i64"),
            4,
        )
        .expect("four-use scoped owner-input handle");

    let session_id = BrowserSessionId::new();
    let _opened = manager
        .start(
            &BrowserSessionRequest {
                browser_session_id: session_id,
                network_scope: BrowserNetworkScope::ExactOrigins {
                    origins: vec![GOOGLE_ACCOUNTS_ORIGIN.into(), GOOGLE_SCRIPT_ORIGIN.into()],
                },
                state_mode: BrowserStateMode::Disposable,
                headless: true,
                viewport_width: 1280,
                viewport_height: 900,
            },
            unix_time_ms(),
        )
        .expect("start owner-authorized Google basic-information step");
    let navigated = manager
        .execute(
            session_id,
            &BrowserCommand::Navigate {
                url: SIGNUP_URL.into(),
                wait_until: BrowserWaitUntil::DomContentLoaded,
            },
        )
        .expect("navigate to Google signup");
    let first_name_ref = semantic_ref(
        &navigated.snapshot.semantic_snapshot.text,
        "textbox \"First name\"",
    );
    let first_filled = manager
        .execute_with_vault(
            session_id,
            &BrowserCommand::Fill {
                expected_snapshot_sha256: navigated.snapshot.snapshot_sha256,
                element_ref: first_name_ref,
                input: BrowserInput::SecretHandle {
                    handle_id: handle.handle_id,
                    field: "first_name".into(),
                },
            },
            &mut vault,
            unix_time_ms(),
        )
        .expect("vault-backed first-name fill");
    let last_name_ref = semantic_ref(
        &first_filled.snapshot.semantic_snapshot.text,
        "textbox \"Last name (optional)\"",
    );
    let last_filled = manager
        .execute_with_vault(
            session_id,
            &BrowserCommand::Fill {
                expected_snapshot_sha256: first_filled.snapshot.snapshot_sha256,
                element_ref: last_name_ref,
                input: BrowserInput::SecretHandle {
                    handle_id: handle.handle_id,
                    field: "last_name".into(),
                },
            },
            &mut vault,
            unix_time_ms(),
        )
        .expect("vault-backed last-name fill");
    let name_next_ref = semantic_ref(
        &last_filled.snapshot.semantic_snapshot.text,
        "button \"Next\"",
    );
    let mut observations = vec![first_filled, last_filled];
    let mut current = manager
        .execute(
            session_id,
            &BrowserCommand::Click {
                expected_snapshot_sha256: observations
                    .last()
                    .expect("last name receipt")
                    .snapshot
                    .snapshot_sha256,
                element_ref: name_next_ref,
                button: BrowserButton::Left,
                click_count: 1,
                expect_download: false,
            },
        )
        .expect("advance to basic information");
    observations.push(current.clone());
    for _ in 0..12 {
        if is_google_owner_information_boundary(&current.snapshot.semantic_snapshot.text) {
            break;
        }
        thread::sleep(Duration::from_millis(250));
        current = manager
            .execute(session_id, &BrowserCommand::Observe)
            .expect("poll basic-information transition");
        observations.push(current.clone());
    }
    assert!(
        is_google_owner_information_boundary(&current.snapshot.semantic_snapshot.text),
        "Google did not reach the basic-information step"
    );

    let month_ref = semantic_ref(
        &current.snapshot.semantic_snapshot.text,
        "combobox \"Month\"",
    );
    current = manager
        .execute(
            session_id,
            &BrowserCommand::Click {
                expected_snapshot_sha256: current.snapshot.snapshot_sha256,
                element_ref: month_ref,
                button: BrowserButton::Left,
                click_count: 1,
                expect_download: false,
            },
        )
        .expect("open owner-authorized birth-month choices");
    observations.push(current.clone());
    let month_option_ref = semantic_ref(
        &current.snapshot.semantic_snapshot.text,
        &format!("option \"{month_label}\""),
    );
    current = manager
        .execute(
            session_id,
            &BrowserCommand::Click {
                expected_snapshot_sha256: current.snapshot.snapshot_sha256,
                element_ref: month_option_ref,
                button: BrowserButton::Left,
                click_count: 1,
                expect_download: false,
            },
        )
        .expect("choose owner-authorized birth month");
    observations.push(current.clone());
    let day_ref = semantic_ref(&current.snapshot.semantic_snapshot.text, "textbox \"Day\"");
    current = manager
        .execute_with_vault(
            session_id,
            &BrowserCommand::Fill {
                expected_snapshot_sha256: current.snapshot.snapshot_sha256,
                element_ref: day_ref,
                input: BrowserInput::SecretHandle {
                    handle_id: handle.handle_id,
                    field: "birth_day".into(),
                },
            },
            &mut vault,
            unix_time_ms(),
        )
        .expect("vault-backed birth-day fill");
    observations.push(current.clone());
    let year_ref = semantic_ref(&current.snapshot.semantic_snapshot.text, "textbox \"Year\"");
    current = manager
        .execute_with_vault(
            session_id,
            &BrowserCommand::Fill {
                expected_snapshot_sha256: current.snapshot.snapshot_sha256,
                element_ref: year_ref,
                input: BrowserInput::SecretHandle {
                    handle_id: handle.handle_id,
                    field: "birth_year".into(),
                },
            },
            &mut vault,
            unix_time_ms(),
        )
        .expect("vault-backed birth-year fill");
    observations.push(current.clone());
    let gender_ref = semantic_ref(
        &current.snapshot.semantic_snapshot.text,
        "combobox \"Gender\"",
    );
    current = manager
        .execute(
            session_id,
            &BrowserCommand::Press {
                expected_snapshot_sha256: current.snapshot.snapshot_sha256,
                element_ref: Some(gender_ref),
                key: "ArrowDown".into(),
            },
        )
        .expect("open owner-authorized gender choices");
    observations.push(current.clone());
    let gender_option_ref = semantic_ref(
        &current.snapshot.semantic_snapshot.text,
        &format!("option \"{gender_label}\""),
    );
    current = manager
        .execute(
            session_id,
            &BrowserCommand::Click {
                expected_snapshot_sha256: current.snapshot.snapshot_sha256,
                element_ref: gender_option_ref,
                button: BrowserButton::Left,
                click_count: 1,
                expect_download: false,
            },
        )
        .expect("choose owner-authorized gender");
    observations.push(current.clone());
    let basic_next_ref = semantic_ref(&current.snapshot.semantic_snapshot.text, "button \"Next\"");
    current = manager
        .execute(
            session_id,
            &BrowserCommand::Click {
                expected_snapshot_sha256: current.snapshot.snapshot_sha256,
                element_ref: basic_next_ref,
                button: BrowserButton::Left,
                click_count: 1,
                expect_download: false,
            },
        )
        .expect("advance to post-basic-information checkpoint");
    observations.push(current.clone());
    for _ in 0..12 {
        if is_google_username_boundary(
            &current.snapshot.url.display_url,
            &current.snapshot.semantic_snapshot.text,
        ) {
            break;
        }
        thread::sleep(Duration::from_millis(250));
        current = manager
            .execute(session_id, &BrowserCommand::Observe)
            .expect("poll post-basic-information transition");
        observations.push(current.clone());
    }
    let reached_username_boundary = is_google_username_boundary(
        &current.snapshot.url.display_url,
        &current.snapshot.semantic_snapshot.text,
    );
    let no_dialogs = observations
        .iter()
        .all(|receipt| receipt.dialogs.is_empty());
    let no_downloads = observations
        .iter()
        .all(|receipt| receipt.downloads.is_empty());
    let post_secret_screenshots_suppressed = observations
        .iter()
        .all(|receipt| receipt.snapshot.screenshot_sha256.is_none());
    let actions_completed = current.sequence;
    let final_boundary_url_sha256 = current.snapshot.url.full_url_sha256;
    let closed = manager
        .close(session_id, unix_time_ms())
        .expect("close at post-basic-information checkpoint");
    let no_active_sessions = manager.active_sessions() == 0;
    drop(manager);
    vault
        .revoke(credential.credential_id, credential.version, unix_time_ms())
        .expect("revoke transient owner input");
    drop(vault);
    drop(evidence);
    drop(ephemeral);
    let sensitive_state_removed = !ephemeral_path.exists();

    let checks = BTreeMap::from([
        ("reached_username_boundary", reached_username_boundary),
        ("no_dialogs", no_dialogs),
        ("no_downloads", no_downloads),
        (
            "post_secret_screenshots_suppressed",
            post_secret_screenshots_suppressed,
        ),
        ("no_active_sessions", no_active_sessions),
        ("sensitive_state_removed", sensitive_state_removed),
        (
            "bounded_action_count",
            (8..=40).contains(&actions_completed) && closed.actions_completed == actions_completed,
        ),
    ]);
    let passed = checks.values().all(|passed| *passed);
    let receipt = serde_json::json!({
        "status": if passed { "passed" } else { "failed" },
        "evidence_label": "MEASURED",
        "scope": "owner-authorized Google signup basic-information step; stopped and closed before username selection, password, phone, CAPTCHA, terms, or account creation",
        "source": {
            "signup_origin": GOOGLE_ACCOUNTS_ORIGIN,
            "allowed_origins": [GOOGLE_ACCOUNTS_ORIGIN, GOOGLE_SCRIPT_ORIGIN],
            "owner_authorization": AUTHORIZATION,
        },
        "engine": identity,
        "actions_completed": actions_completed,
        "final_boundary_url_sha256": final_boundary_url_sha256,
        "checks": checks,
        "sensitive_action_evidence": "destroyed after bounded in-memory verification",
    });
    let receipt_bytes = serde_json::to_vec_pretty(&receipt).expect("receipt JSON");
    for owner_value in [
        &first_name,
        &last_name,
        &birth_year,
        &month_label,
        &gender_label,
    ] {
        assert!(
            !receipt_bytes
                .windows(owner_value.len())
                .any(|window| window == owner_value.as_bytes()),
            "owner value escaped into retained receipt"
        );
    }
    let mut receipt_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(receipt_root.join("receipt.json"))
        .expect("new retained basic-step receipt");
    receipt_file
        .write_all(&receipt_bytes)
        .expect("write basic-step receipt");
    receipt_file.sync_all().expect("sync basic-step receipt");
    assert!(passed, "Google basic-information step did not pass");
}

fn required_owner_input(variable: &str) -> String {
    let value = std::env::var(variable).unwrap_or_else(|_| panic!("{variable} is required"));
    assert!(!value.trim().is_empty(), "{variable} must not be empty");
    value
}

fn is_google_username_boundary(display_url: &str, semantic_snapshot: &str) -> bool {
    display_url.contains("username")
        || display_url.contains("emailselection")
        || semantic_snapshot.contains("Choose your Gmail address")
        || semantic_snapshot.contains("Choose your email address")
        || semantic_snapshot.contains("Create your own Gmail address")
        || semantic_snapshot.contains("textbox \"Username\"")
}

fn is_google_owner_information_boundary(semantic_snapshot: &str) -> bool {
    semantic_snapshot.contains("Basic information")
        || semantic_snapshot.contains("birthday")
        || semantic_snapshot.contains("Gender")
}

fn remove_sqlite_files(path: &Path) {
    for candidate in [
        path.to_path_buf(),
        path.with_file_name(format!(
            "{}-wal",
            path.file_name().expect("vault file name").to_string_lossy()
        )),
        path.with_file_name(format!(
            "{}-shm",
            path.file_name().expect("vault file name").to_string_lossy()
        )),
    ] {
        if candidate.exists() {
            std::fs::remove_file(candidate).expect("remove transient owner-input vault file");
        }
    }
}

fn google_browser_manager<'a>(
    root: &Path,
    evidence: &'a EvidenceStore,
    maximum_actions_per_session: u64,
) -> (
    BrowserEngineIdentity,
    BrowserSessionManager<'a, PlaywrightProcessEngine>,
) {
    const GOOGLE_ACCOUNTS_ORIGIN: &str = "https://accounts.google.com";
    const GOOGLE_FONT_ORIGIN: &str = "https://fonts.gstatic.com";
    const GOOGLE_SCRIPT_ORIGIN: &str = "https://www.gstatic.com";

    let python = required_path("LOCAL_AI_PLAYWRIGHT_PYTHON");
    let adapter = required_path("LOCAL_AI_PLAYWRIGHT_ADAPTER");
    let browser = required_path("LOCAL_AI_PLAYWRIGHT_BROWSER");
    let runtime_version = std::env::var("LOCAL_AI_PLAYWRIGHT_BROWSER_VERSION")
        .expect("LOCAL_AI_PLAYWRIGHT_BROWSER_VERSION");
    let runtime = root.join("runtime");
    let downloads = root.join("downloads");
    std::fs::create_dir(&runtime).expect("runtime");
    std::fs::create_dir(&downloads).expect("downloads");
    let python_sha256 = file_sha256(&python);
    let adapter_sha256 = file_sha256(&adapter);
    let browser_sha256 = file_sha256(&browser);
    let identity = BrowserEngineIdentity {
        adapter_name: "playwright-python-process".into(),
        adapter_version: "1.62.0".into(),
        adapter_sha256: playwright_adapter_bundle_sha256(python_sha256, adapter_sha256),
        runtime_name: "chromium".into(),
        runtime_version,
        runtime_sha256: browser_sha256,
    };
    let engine = PlaywrightProcessEngine::spawn(
        identity.clone(),
        process_config(
            python,
            python_sha256,
            adapter,
            adapter_sha256,
            browser,
            runtime,
            downloads.clone(),
            30_000,
        ),
    )
    .expect("exact adapter handshake");
    let manager = BrowserSessionManager::new(
        engine,
        evidence,
        BrowserManagerProfile {
            version: 1,
            engine: identity.clone(),
            download_staging_root: downloads,
            authorized_network_scope: BrowserNetworkScope::ExactOrigins {
                origins: vec![
                    GOOGLE_ACCOUNTS_ORIGIN.into(),
                    GOOGLE_SCRIPT_ORIGIN.into(),
                    GOOGLE_FONT_ORIGIN.into(),
                ],
            },
            maximum_sessions: 1,
            maximum_actions_per_session,
            maximum_timeout_ms: 30_000,
            maximum_snapshot_bytes: 1024 * 1024,
            maximum_model_snapshot_bytes: 32 * 1024,
            maximum_screenshot_bytes: 4 * 1024 * 1024,
            maximum_download_bytes: 1024 * 1024,
            maximum_state_bytes: 1024 * 1024,
        },
    )
    .expect("manager");
    (identity, manager)
}

#[test]
#[ignore = "requires exact Python/browser paths and a live user-systemd manager"]
fn timed_out_adapter_reaps_its_process_group_descendant() {
    let python = required_path("LOCAL_AI_PLAYWRIGHT_PYTHON");
    let browser = required_path("LOCAL_AI_PLAYWRIGHT_BROWSER");
    let state = tempfile::tempdir().expect("state");
    let runtime = state.path().join("runtime");
    let downloads = state.path().join("downloads");
    std::fs::create_dir(&runtime).expect("runtime");
    std::fs::create_dir(&downloads).expect("downloads");
    let marker = state.path().join("escaped-descendant.txt");
    let marker_literal =
        serde_json::to_string(marker.to_str().expect("UTF-8 marker")).expect("marker JSON literal");
    let child_code = format!(
        "import pathlib,time;time.sleep(2);pathlib.Path({marker_literal}).write_text('escaped')"
    );
    let child_code_literal = serde_json::to_string(&child_code).expect("child code literal");
    let script = state.path().join("timeout_adapter.py");
    std::fs::write(
        &script,
        format!(
            "import subprocess,sys,time\nsubprocess.Popen([sys.executable,'-c',{child_code_literal}])\nsys.stdin.readline()\ntime.sleep(30)\n"
        ),
    )
    .expect("fixture adapter");
    let script = script.canonicalize().expect("fixture adapter path");
    let python_sha256 = file_sha256(&python);
    let script_sha256 = file_sha256(&script);
    let identity = BrowserEngineIdentity {
        adapter_name: "timeout-fixture".into(),
        adapter_version: "fixture".into(),
        adapter_sha256: playwright_adapter_bundle_sha256(python_sha256, script_sha256),
        runtime_name: "unlaunched-browser-fixture".into(),
        runtime_version: "fixture".into(),
        runtime_sha256: file_sha256(&browser),
    };
    let result = PlaywrightProcessEngine::spawn(
        identity,
        process_config(
            python,
            python_sha256,
            script,
            script_sha256,
            browser,
            runtime,
            downloads,
            100,
        ),
    );
    assert!(matches!(
        result,
        Err(PlaywrightProcessEngineError::Handshake(error))
            if error.code == "adapter_timeout"
    ));
    thread::sleep(Duration::from_millis(1_200));
    assert!(
        !marker.exists(),
        "timed-out descendant escaped process group"
    );
}

#[test]
#[ignore = "worker invoked only by the parent-death integration cell"]
fn playwright_parent_death_worker() {
    let Some(root) = std::env::var_os("LOCAL_AI_BROWSER_PDEATH_ROOT").map(PathBuf::from) else {
        return;
    };
    let python = required_path("LOCAL_AI_PLAYWRIGHT_PYTHON");
    let adapter = required_path("LOCAL_AI_PLAYWRIGHT_ADAPTER");
    let browser = required_path("LOCAL_AI_PLAYWRIGHT_BROWSER");
    let runtime_version = std::env::var("LOCAL_AI_PLAYWRIGHT_BROWSER_VERSION")
        .expect("LOCAL_AI_PLAYWRIGHT_BROWSER_VERSION");
    let runtime = root.join("runtime");
    let downloads = root.join("downloads");
    let python_sha256 = file_sha256(&python);
    let adapter_sha256 = file_sha256(&adapter);
    let identity = BrowserEngineIdentity {
        adapter_name: "playwright-python-process".into(),
        adapter_version: "1.62.0".into(),
        adapter_sha256: playwright_adapter_bundle_sha256(python_sha256, adapter_sha256),
        runtime_name: "chromium".into(),
        runtime_version,
        runtime_sha256: file_sha256(&browser),
    };
    let mut engine = PlaywrightProcessEngine::spawn(
        identity,
        process_config(
            python,
            python_sha256,
            adapter,
            adapter_sha256,
            browser,
            runtime,
            downloads,
            30_000,
        ),
    )
    .expect("start parent-death browser engine");
    let wrapper_pid = engine.process_id().expect("scope launcher identity");
    engine
        .start(
            &BrowserSessionRequest {
                browser_session_id: BrowserSessionId::new(),
                network_scope: BrowserNetworkScope::ExactOrigins {
                    origins: vec!["http://127.0.0.1:9/".into()],
                },
                state_mode: BrowserStateMode::Disposable,
                headless: true,
                viewport_width: 800,
                viewport_height: 600,
            },
            None,
            30_000,
        )
        .expect("start live Chrome context");
    let scope_unit = engine.scope_unit().to_owned();
    let mut pids = scope_processes(&scope_unit);
    if !pids.contains(&wrapper_pid) {
        pids.push(wrapper_pid);
    }
    assert!(
        pids.len() >= 3,
        "scope must contain adapter and browser tree"
    );
    let marker = root.join("parent-death-ready.json");
    let pending = root.join("parent-death-ready.pending");
    let mut file = File::create(&pending).expect("create parent-death marker");
    file.write_all(
        &serde_json::to_vec(&serde_json::json!({
            "scope_unit": scope_unit,
            "pids": pids,
        }))
        .expect("parent-death marker JSON"),
    )
    .expect("write parent-death marker");
    file.sync_all().expect("sync parent-death marker");
    std::fs::rename(&pending, &marker).expect("publish parent-death marker");
    File::open(&root)
        .expect("open parent-death marker directory")
        .sync_all()
        .expect("sync parent-death marker directory");
    thread::sleep(Duration::from_mins(5));
    drop(engine);
}

#[test]
#[ignore = "requires exact Playwright/Chromium paths and a live user-systemd manager"]
fn controller_sigkill_cleans_the_complete_browser_scope() {
    let state = tempfile::tempdir().expect("parent-death state");
    std::fs::create_dir(state.path().join("runtime")).expect("runtime");
    std::fs::create_dir(state.path().join("downloads")).expect("downloads");
    let marker = state.path().join("parent-death-ready.json");
    let mut child = std::process::Command::new(
        std::env::current_exe().expect("current browser test executable"),
    )
    .args([
        "--exact",
        "playwright_parent_death_worker",
        "--ignored",
        "--nocapture",
    ])
    .env("LOCAL_AI_BROWSER_PDEATH_ROOT", state.path())
    .spawn()
    .expect("spawn parent-death worker");
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !marker.exists() {
        if let Some(status) = child.try_wait().expect("poll parent-death worker") {
            panic!("parent-death worker exited before marker: {status}");
        }
        assert!(
            std::time::Instant::now() < deadline,
            "parent-death worker did not publish its live process tree"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&marker).expect("read parent-death marker"))
            .expect("decode parent-death marker");
    let scope_unit = value["scope_unit"].as_str().expect("scope unit").to_owned();
    let pids = value["pids"]
        .as_array()
        .expect("process identities")
        .iter()
        .map(|value| {
            u32::try_from(value.as_u64().expect("numeric process identity"))
                .expect("process identity fits u32")
        })
        .collect::<Vec<_>>();
    assert!(!pids.is_empty());
    child.kill().expect("SIGKILL browser owner");
    let status = child.wait().expect("reap browser owner");
    assert!(!status.success());

    let cleanup_deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let all_gone = pids
            .iter()
            .all(|pid| !Path::new(&format!("/proc/{pid}")).exists());
        if scope_is_inactive(&scope_unit) && all_gone {
            break;
        }
        if std::time::Instant::now() >= cleanup_deadline {
            let _ = std::process::Command::new("/usr/bin/systemctl")
                .args(["--user", "stop", &scope_unit])
                .status();
            panic!("controller SIGKILL left browser scope or descendants alive");
        }
        thread::sleep(Duration::from_millis(10));
    }

    let python = required_path("LOCAL_AI_PLAYWRIGHT_PYTHON");
    let adapter = required_path("LOCAL_AI_PLAYWRIGHT_ADAPTER");
    let browser = required_path("LOCAL_AI_PLAYWRIGHT_BROWSER");
    let python_sha256 = file_sha256(&python);
    let adapter_sha256 = file_sha256(&adapter);
    let reopened = PlaywrightProcessEngine::spawn(
        BrowserEngineIdentity {
            adapter_name: "playwright-python-process".into(),
            adapter_version: "1.62.0".into(),
            adapter_sha256: playwright_adapter_bundle_sha256(python_sha256, adapter_sha256),
            runtime_name: "chromium".into(),
            runtime_version: std::env::var("LOCAL_AI_PLAYWRIGHT_BROWSER_VERSION")
                .expect("browser version"),
            runtime_sha256: file_sha256(&browser),
        },
        process_config(
            python,
            python_sha256,
            adapter,
            adapter_sha256,
            browser,
            state.path().join("runtime"),
            state.path().join("downloads"),
            30_000,
        ),
    )
    .expect("restart exact browser engine after owner death");
    assert_eq!(reopened.scope_unit(), scope_unit);
    drop(reopened);
    assert!(scope_is_inactive(&scope_unit));
}

fn scope_processes(scope_unit: &str) -> Vec<u32> {
    let output = std::process::Command::new("/usr/bin/systemctl")
        .args([
            "--user",
            "show",
            scope_unit,
            "--property=ControlGroup",
            "--value",
        ])
        .output()
        .expect("inspect browser scope cgroup");
    assert!(output.status.success());
    let relative = String::from_utf8(output.stdout)
        .expect("UTF-8 cgroup")
        .trim()
        .trim_start_matches('/')
        .to_owned();
    assert!(!relative.is_empty());
    let mut pids = Vec::new();
    collect_cgroup_processes(&Path::new("/sys/fs/cgroup").join(relative), &mut pids);
    pids.sort_unstable();
    pids.dedup();
    pids
}

fn collect_cgroup_processes(directory: &Path, output: &mut Vec<u32>) {
    let processes = std::fs::read_to_string(directory.join("cgroup.procs"))
        .expect("read browser cgroup processes");
    output.extend(
        processes
            .lines()
            .map(|line| line.parse::<u32>().expect("numeric cgroup process")),
    );
    for entry in std::fs::read_dir(directory).expect("read browser cgroup") {
        let entry = entry.expect("browser cgroup entry");
        if entry
            .file_type()
            .expect("browser cgroup entry type")
            .is_dir()
        {
            collect_cgroup_processes(&entry.path(), output);
        }
    }
}

fn scope_is_inactive(scope_unit: &str) -> bool {
    let output = std::process::Command::new("/usr/bin/systemctl")
        .args([
            "--user",
            "show",
            scope_unit,
            "--property=ActiveState",
            "--value",
        ])
        .output()
        .expect("inspect browser scope state");
    output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "inactive"
}

fn required_path(name: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("{name}")));
    path.canonicalize().expect("canonical admitted path")
}

#[allow(clippy::too_many_arguments)] // Exact paths and digests stay adjacent in live fixtures.
fn process_config(
    python_executable: PathBuf,
    expected_python_sha256: Sha256Digest,
    adapter_script: PathBuf,
    expected_adapter_script_sha256: Sha256Digest,
    browser_executable: PathBuf,
    runtime_state_root: PathBuf,
    download_staging_root: PathBuf,
    startup_timeout_ms: u64,
) -> PlaywrightProcessConfig {
    let setpriv_executable = PathBuf::from("/usr/bin/setpriv")
        .canonicalize()
        .expect("setpriv executable");
    let systemd_run_executable = PathBuf::from("/usr/bin/systemd-run")
        .canonicalize()
        .expect("systemd-run executable");
    let systemctl_executable = PathBuf::from("/usr/bin/systemctl")
        .canonicalize()
        .expect("systemctl executable");
    PlaywrightProcessConfig {
        expected_setpriv_sha256: file_sha256(&setpriv_executable),
        setpriv_executable,
        expected_systemd_run_sha256: file_sha256(&systemd_run_executable),
        systemd_run_executable,
        expected_systemctl_sha256: file_sha256(&systemctl_executable),
        systemctl_executable,
        control_environment: BTreeMap::from([
            (
                "DBUS_SESSION_BUS_ADDRESS".into(),
                std::env::var("DBUS_SESSION_BUS_ADDRESS").expect("user-systemd D-Bus address"),
            ),
            (
                "XDG_RUNTIME_DIR".into(),
                std::env::var("XDG_RUNTIME_DIR").expect("user-systemd runtime directory"),
            ),
        ]),
        python_executable,
        expected_python_sha256,
        adapter_script,
        expected_adapter_script_sha256,
        browser_executable,
        runtime_state_root,
        download_staging_root,
        maximum_line_bytes: 4 * 1024 * 1024,
        maximum_screenshot_bytes: 4 * 1024 * 1024,
        startup_timeout_ms,
        scope_control_timeout_ms: 5_000,
    }
}

fn file_sha256(path: &Path) -> Sha256Digest {
    let mut file = File::open(path).expect("admitted file");
    let mut hasher = Sha256::new();
    let mut bytes = vec![0_u8; 64 * 1024];
    loop {
        let count = file.read(&mut bytes).expect("hash read");
        if count == 0 {
            break;
        }
        hasher.update(&bytes[..count]);
    }
    Sha256Digest::from_bytes(hasher.finalize().into())
}

fn unix_time_ms() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before Unix epoch")
            .as_millis(),
    )
    .expect("Unix time fits i64")
}

fn semantic_ref(snapshot: &str, label: &str) -> String {
    let line = snapshot
        .lines()
        .find(|line| line.contains(label))
        .unwrap_or_else(|| panic!("semantic label missing: {label}\n{snapshot}"));
    let start = line.find("[ref=").expect("semantic ref start") + 5;
    let rest = &line[start..];
    let end = rest.find([']', ' ']).unwrap_or(rest.len());
    rest[..end].to_owned()
}

struct LocalFixtureServer {
    origin: String,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl LocalFixtureServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("fixture listener");
        listener.set_nonblocking(true).expect("nonblocking");
        let address = listener.local_addr().expect("fixture address");
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            let body = concat!(
                "<!doctype html><html><head><title>Fixture</title>",
                "<script src='/fixture.js'></script></head><body>",
                "<main><h1>Local qualification</h1>",
                "<label>PIN <input id='pin' aria-label='PIN'></label>",
                "<label>Password <input id='password' type='password' aria-label='Password'></label>",
                "<button type='button' onclick=\"document.title=document.querySelector('#password').value===",
                "'playwright-vault-secret'?'Authenticated':'Rejected'\">Authenticate</button>",
                "<button onclick=\"this.textContent='Clicked';document.title='Clicked'\">",
                "Run qualification</button>",
                "<button type='button' onclick=\"location.hash=document.querySelector('#password').value\">",
                "Leak URL</button>",
                "<button type='button' onclick=\"document.cookie='session=fixture-state-cookie-123; Path=/';",
                "localStorage.setItem('owner','fixture-local-state-456');document.title='State Set'\">",
                "Set session</button>",
                "<button type='button' onclick=\"document.title=document.cookie.includes('fixture-state-cookie-123')&&",
                "localStorage.getItem('owner')==='fixture-local-state-456'?'State Restored':'State Missing'\">",
                "Check session</button>",
                "<a href=\"/artifact.bin\" download>Download fixture</a>",
                "</main></body></html>"
            );
            while !worker_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let mut request = [0_u8; 4096];
                        let count = stream.read(&mut request).unwrap_or(0);
                        if request[..count].starts_with(b"GET /artifact.bin ") {
                            let artifact = b"local browser download test";
                            let headers = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=fixture.bin\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                artifact.len()
                            );
                            let _ = stream.write_all(headers.as_bytes());
                            let _ = stream.write_all(artifact);
                        } else if request[..count].starts_with(b"GET /fixture.js ") {
                            let script = b"globalThis.fixtureScriptLoaded=true;";
                            let response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                script.len()
                            );
                            let _ = stream.write_all(response.as_bytes());
                            let _ = stream.write_all(script);
                        } else {
                            let response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = stream.write_all(response.as_bytes());
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            origin: format!("http://{address}/"),
            stop,
            thread: Some(worker),
        }
    }

    fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.thread.take() {
            worker.join().expect("fixture server join");
        }
    }
}

impl Drop for LocalFixtureServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.thread.take() {
            let _ = worker.join();
        }
    }
}
