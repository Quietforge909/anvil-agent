use local_ai_browser::{
    BrowserCommand, BrowserEngine, BrowserEngineFailure, BrowserEngineIdentity,
    BrowserManagerProfile, BrowserNetworkScope, BrowserSessionManager, BrowserSessionRequest,
    BrowserStateMode, RawBrowserAction, RawBrowserSession, RawBrowserSnapshot,
};
use local_ai_controller::{
    ActionProposal, ActionStatus, Controller, ControllerError, ToolExecutor,
};
use local_ai_core::{
    ActionId, BrowserSessionId, CapabilityGrant, CapabilityName, CapabilitySet, CorrelationId,
    EgressPolicy, GrantBudget, IdempotencyKey, Locality, ProducerIdentity, ResourceId,
    ResourceScope, RetrySafety, SessionId, Sha256Digest, ToolSchemaLimits,
};
use local_ai_store::{EvidenceStore, Ledger};
use local_ai_tools::{
    BROWSER_ACTION_TOOL, BROWSER_CAPTURE_TOOL, BROWSER_CLICK_TOOL, BROWSER_NAVIGATE_TOOL,
    BROWSER_SESSION_CLOSE_TOOL, BROWSER_SESSION_START_TOOL, BrowserActionToolExecutor,
    BrowserCloseToolExecutor, BrowserSemanticToolExecutor, BrowserStartToolExecutor,
    BrowserToolIdentity, QualificationState, ToolCatalog, ToolHealth, ToolHealthState, ToolName,
    ToolVersion, browser_tool_registrations,
};
use local_ai_vault::{CredentialMaterial, CredentialVault, SecretValue, VaultMasterKey};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

struct InterruptAfterCompletedEffect<E> {
    inner: E,
}

impl<E: ToolExecutor> ToolExecutor for InterruptAfterCompletedEffect<E> {
    type Error = std::io::Error;

    fn execute(
        &mut self,
        proposal: &ActionProposal,
    ) -> Result<local_ai_controller::ActionObservation, Self::Error> {
        self.inner
            .execute(proposal)
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        Err(std::io::Error::other(
            "controller interruption after browser effect completion",
        ))
    }
}

struct FixtureBrowser {
    identity: BrowserEngineIdentity,
    execute_calls: Rc<RefCell<usize>>,
    resolved_secrets: Rc<RefCell<Vec<Option<Vec<u8>>>>>,
    restored_states: Rc<RefCell<Vec<Option<Vec<u8>>>>>,
    exported_state: Vec<u8>,
}

impl BrowserEngine for FixtureBrowser {
    fn identity(&self) -> &BrowserEngineIdentity {
        &self.identity
    }

    fn start(
        &mut self,
        _request: &BrowserSessionRequest,
        restored_state: Option<&SecretValue>,
        _timeout_ms: u64,
    ) -> Result<RawBrowserSession, BrowserEngineFailure> {
        self.restored_states
            .borrow_mut()
            .push(restored_state.map(|state| state.expose().to_vec()));
        Ok(RawBrowserSession {
            engine_session_handle: "fixture-session".into(),
            initial_snapshot: snapshot("about:blank", "- document"),
        })
    }

    fn execute(
        &mut self,
        _engine_session_handle: &str,
        command: &BrowserCommand,
        resolved_secret: Option<&SecretValue>,
        _timeout_ms: u64,
    ) -> Result<RawBrowserAction, BrowserEngineFailure> {
        *self.execute_calls.borrow_mut() += 1;
        self.resolved_secrets
            .borrow_mut()
            .push(resolved_secret.map(|secret| secret.expose().to_vec()));
        let mut snapshot = snapshot(
            "https://example.com/project",
            "- document:\n  - heading \"Project\" [ref=h1]",
        );
        if matches!(command, BrowserCommand::Capture { .. }) {
            snapshot.screenshot_png = Some(b"\x89PNG\r\n\x1a\nfixture".to_vec());
        }
        Ok(RawBrowserAction {
            elapsed_ms: 17,
            snapshot,
            redirect_chain: vec!["https://example.com/project".into()],
            blocked_origins: Vec::new(),
            downloads: Vec::new(),
            dialogs: Vec::new(),
        })
    }

    fn close(
        &mut self,
        _engine_session_handle: &str,
        _timeout_ms: u64,
    ) -> Result<(), BrowserEngineFailure> {
        Ok(())
    }

    fn export_state(
        &mut self,
        _engine_session_handle: &str,
        _timeout_ms: u64,
    ) -> Result<SecretValue, BrowserEngineFailure> {
        SecretValue::new(self.exported_state.clone()).map_err(|error| BrowserEngineFailure {
            code: "fixture_state".into(),
            message: error.to_string(),
            recoverable: false,
        })
    }
}

fn snapshot(url: &str, aria_snapshot: &str) -> RawBrowserSnapshot {
    RawBrowserSnapshot {
        page_response: None,
        page_id: "page-1".into(),
        url: url.into(),
        title: "Fixture".into(),
        aria_snapshot: aria_snapshot.into(),
        screenshot_png: None,
    }
}

fn engine_identity() -> BrowserEngineIdentity {
    BrowserEngineIdentity {
        adapter_name: "fixture-playwright".into(),
        adapter_version: "1.62.0".into(),
        adapter_sha256: Sha256Digest::hash(b"fixture browser adapter"),
        runtime_name: "fixture-chromium".into(),
        runtime_version: "1".into(),
        runtime_sha256: Sha256Digest::hash(b"fixture chromium"),
    }
}

fn grant(name: &str) -> CapabilityGrant {
    CapabilityGrant {
        name: CapabilityName::parse(name).expect("capability"),
        scope: ResourceScope::Exact(
            ResourceId::parse("browser:session/fixture").expect("resource"),
        ),
        budget: GrantBudget {
            max_calls: Some(10),
            max_bytes: Some(1024 * 1024),
            expires_at_ms: Some(10_000),
        },
    }
}

fn pin(
    catalog: &ToolCatalog,
    manager: &BrowserSessionManager<'_, FixtureBrowser>,
    tool: &str,
    action_id: ActionId,
    input: &Value,
    required_grant: CapabilityGrant,
    isolation_sha256: Sha256Digest,
) -> local_ai_tools::PinnedToolAttempt {
    let search = catalog
        .search(&local_ai_tools::ToolSearchRequest {
            query: tool.into(),
            required_capabilities: vec![required_grant.name.clone()],
            max_results: 5,
        })
        .expect("search");
    catalog
        .pin_attempt(
            search.catalog_revision,
            &ToolName::parse(tool).expect("tool name"),
            action_id,
            input,
            vec![required_grant],
            manager.profile_sha256(),
            isolation_sha256,
        )
        .expect("pin")
}

fn proposal(
    action_id: ActionId,
    session_id: SessionId,
    correlation_id: CorrelationId,
    tool: &str,
    input: Value,
    required_grant: CapabilityGrant,
) -> ActionProposal {
    ActionProposal {
        action_id,
        session_id,
        correlation_id,
        idempotency_key: IdempotencyKey::new(),
        retry_safety: RetrySafety::RequiresReconciliation,
        action_kind: tool.into(),
        required_grant,
        input,
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn browser_tools_run_through_catalog_controller_and_retained_snapshot_identity() {
    check_browser_tools(false);
}

#[test]
fn platform_issued_browser_id_supports_navigation_and_precise_invalid_id_feedback() {
    check_browser_tools(true);
}

#[allow(clippy::too_many_lines)]
fn check_browser_tools(automatic_session_id: bool) {
    let state_root = tempfile::tempdir().expect("state");
    let downloads = state_root.path().join("downloads");
    std::fs::create_dir(&downloads).expect("downloads");
    let evidence = EvidenceStore::open(state_root.path().join("evidence")).expect("evidence");
    let execute_calls = Rc::new(RefCell::new(0));
    let resolved_secrets = Rc::new(RefCell::new(Vec::new()));
    let restored_states = Rc::new(RefCell::new(Vec::new()));
    let exported_state = br#"{"cookies":[{"name":"session","value":"controller-cookie-secret","domain":"example.com","path":"/","expires":-1,"httpOnly":true,"secure":true,"sameSite":"Lax"}],"origins":[]}"#.to_vec();
    let engine = FixtureBrowser {
        identity: engine_identity(),
        execute_calls: Rc::clone(&execute_calls),
        resolved_secrets: Rc::clone(&resolved_secrets),
        restored_states: Rc::clone(&restored_states),
        exported_state: exported_state.clone(),
    };
    let mut manager = BrowserSessionManager::new(
        engine,
        &evidence,
        BrowserManagerProfile {
            version: 1,
            engine: engine_identity(),
            download_staging_root: downloads,
            authorized_network_scope: BrowserNetworkScope::ExactOrigins {
                origins: vec!["https://example.com/".into()],
            },
            maximum_sessions: 2,
            maximum_actions_per_session: 100,
            maximum_timeout_ms: 30_000,
            maximum_snapshot_bytes: 1024 * 1024,
            maximum_model_snapshot_bytes: 32 * 1024,
            maximum_screenshot_bytes: 1024 * 1024,
            maximum_download_bytes: 1024 * 1024,
            maximum_state_bytes: 1024 * 1024,
        },
    )
    .expect("manager");
    let identity = BrowserToolIdentity {
        version: ToolVersion::parse("1.0.0").expect("version"),
        adapter_revision: "rust-browser-session-manager-v1".into(),
        adapter_sha256: Sha256Digest::hash(b"browser tool adapter"),
        qualification: QualificationState::Qualified,
        qualification_evidence_sha256: Some(Sha256Digest::hash(b"fixture qualification")),
        health: ToolHealth {
            state: ToolHealthState::Available,
            checked_at_ms: 100,
            detail: "fixture available".into(),
        },
    };
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    for registration in browser_tool_registrations(&identity, &manager).expect("registrations") {
        catalog.register(registration).expect("register");
    }
    let start_grant = grant(BROWSER_SESSION_START_TOOL);
    let action_grant = grant(BROWSER_ACTION_TOOL);
    let navigate_grant = grant(BROWSER_NAVIGATE_TOOL);
    let capture_grant = grant(BROWSER_CAPTURE_TOOL);
    let click_grant = grant(BROWSER_CLICK_TOOL);
    let close_grant = grant(BROWSER_SESSION_CLOSE_TOOL);
    let mut controller = Controller::new(
        Ledger::open(state_root.path().join("ledger.db"), 1).expect("ledger"),
        CapabilitySet::new([
            start_grant.clone(),
            action_grant.clone(),
            navigate_grant.clone(),
            capture_grant.clone(),
            click_grant.clone(),
            close_grant.clone(),
        ]),
        ProducerIdentity {
            adapter: "browser-controller-fixture".into(),
            implementation_version: "1".into(),
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::OwnerAuthorizedSession,
        },
    );
    let isolation_sha256 = Sha256Digest::hash(b"browser isolation fixture");
    let session_id = SessionId::new();
    let correlation_id = CorrelationId::new();
    let start_action_id = ActionId::new();
    let browser_session_id = if automatic_session_id {
        BrowserSessionId::from_uuid(start_action_id.as_uuid())
    } else {
        BrowserSessionId::new()
    };

    let mut start_input = serde_json::to_value(BrowserSessionRequest {
        browser_session_id,
        network_scope: BrowserNetworkScope::ExactOrigins {
            origins: vec!["https://example.com/".into()],
        },
        state_mode: BrowserStateMode::Disposable,
        headless: true,
        viewport_width: 1280,
        viewport_height: 720,
    })
    .expect("start JSON");
    if automatic_session_id {
        start_input
            .as_object_mut()
            .unwrap()
            .remove("browser_session_id");
        let mut invalid_input = start_input.clone();
        invalid_input["browser_session_id"] = json!("7f3a9c2e-4b1d-4e5a-9c6f-8d2b1a0e5c3f");
        let invalid_action_id = ActionId::new();
        let invalid_attempt = pin(
            &catalog,
            &manager,
            BROWSER_SESSION_START_TOOL,
            invalid_action_id,
            &invalid_input,
            start_grant.clone(),
            isolation_sha256,
        );
        let invalid = proposal(
            invalid_action_id,
            session_id,
            correlation_id,
            BROWSER_SESSION_START_TOOL,
            invalid_input,
            start_grant.clone(),
        );
        let mut executor = BrowserStartToolExecutor::new(
            &mut manager,
            &evidence,
            &catalog,
            invalid_attempt,
            isolation_sha256,
            199,
        );
        let failed = controller.run(&invalid, &mut executor, 199).unwrap();
        assert_eq!(failed.observation.status, ActionStatus::Failed);
        assert_eq!(
            failed.observation.output["error_code"],
            "invalid_browser_session_id"
        );
        assert!(
            failed.observation.output["message"]
                .as_str()
                .unwrap()
                .contains("Omit browser_session_id")
        );
        assert_eq!(
            manager.active_sessions(),
            0,
            "Invalid explicit ID must not create a browser"
        );
    }
    let start_attempt = pin(
        &catalog,
        &manager,
        BROWSER_SESSION_START_TOOL,
        start_action_id,
        &start_input,
        start_grant.clone(),
        isolation_sha256,
    );
    let start = proposal(
        start_action_id,
        session_id,
        correlation_id,
        BROWSER_SESSION_START_TOOL,
        start_input,
        start_grant.clone(),
    );
    let start_receipt = {
        let mut executor = BrowserStartToolExecutor::new(
            &mut manager,
            &evidence,
            &catalog,
            start_attempt,
            isolation_sha256,
            200,
        );
        controller
            .run(&start, &mut executor, 200)
            .expect("settled start")
    };
    assert_eq!(start_receipt.observation.status, ActionStatus::Passed);
    assert_eq!(
        start_receipt.observation.output["browser_session_id"],
        json!(browser_session_id)
    );
    assert!(browser_session_id.is_v7());
    assert_eq!(
        start_receipt.observation.output["initial_snapshot"]["semantic_snapshot"]["trust"],
        "untrusted_web_content"
    );
    assert_eq!(
        start_receipt.observation.output["initial_snapshot"]["semantic_snapshot"]["text"],
        "- document"
    );
    let initial_snapshot = serde_json::from_value::<Sha256Digest>(
        start_receipt.observation.output["initial_snapshot"]["snapshot_sha256"].clone(),
    )
    .expect("snapshot identity");

    let stale_input = json!({
        "browser_session_id": browser_session_id,
        "expected_snapshot_sha256": Sha256Digest::hash(b"stale snapshot"),
        "element_ref": "e1",
        "button": "left",
        "click_count": 1,
        "expect_download": false
    });
    let stale_action_id = ActionId::new();
    let stale_attempt = pin(
        &catalog,
        &manager,
        BROWSER_CLICK_TOOL,
        stale_action_id,
        &stale_input,
        click_grant.clone(),
        isolation_sha256,
    );
    let stale_action = proposal(
        stale_action_id,
        session_id,
        correlation_id,
        BROWSER_CLICK_TOOL,
        stale_input,
        click_grant.clone(),
    );
    let stale_receipt = {
        let mut executor = BrowserSemanticToolExecutor::click(
            &mut manager,
            &evidence,
            &catalog,
            stale_attempt,
            isolation_sha256,
        );
        controller
            .run(&stale_action, &mut executor, 210)
            .expect("settled stale action")
    };
    assert_eq!(stale_receipt.observation.status, ActionStatus::Failed);
    assert_eq!(
        stale_receipt.observation.output["error_code"],
        "stale_snapshot"
    );
    assert_eq!(*execute_calls.borrow(), 0);

    let navigate_input = json!({
        "browser_session_id": browser_session_id,
        "url": "https://example.com/project",
        "wait_until": "load"
    });
    let navigate_action_id = ActionId::new();
    let navigate_attempt = pin(
        &catalog,
        &manager,
        BROWSER_NAVIGATE_TOOL,
        navigate_action_id,
        &navigate_input,
        navigate_grant.clone(),
        isolation_sha256,
    );
    let navigate = proposal(
        navigate_action_id,
        session_id,
        correlation_id,
        BROWSER_NAVIGATE_TOOL,
        navigate_input,
        navigate_grant.clone(),
    );
    let navigated = {
        let mut executor = BrowserSemanticToolExecutor::navigate(
            &mut manager,
            &evidence,
            &catalog,
            navigate_attempt,
            isolation_sha256,
        );
        controller
            .run(&navigate, &mut executor, 220)
            .expect("settled navigation")
    };
    assert_eq!(navigated.observation.status, ActionStatus::Passed);
    assert_eq!(
        serde_json::from_value::<Sha256Digest>(
            navigated.observation.output["prior_snapshot_sha256"].clone()
        )
        .expect("prior snapshot"),
        initial_snapshot
    );
    assert_eq!(*execute_calls.borrow(), 1);
    evidence
        .verify(
            navigated
                .observation
                .evidence_sha256
                .expect("action evidence"),
        )
        .expect("retained action receipt");

    let mut vault = CredentialVault::create_with_key(
        state_root.path().join("credentials.sqlite3"),
        VaultMasterKey::from_bytes([0xA1; 32]),
    )
    .expect("credential vault");
    let credential = vault
        .put(
            "example.com",
            "controller browser login",
            &CredentialMaterial::new(BTreeMap::from([(
                "password".into(),
                SecretValue::new(b"controller-fixture-secret".to_vec()).expect("secret"),
            )]))
            .expect("credential material"),
            221,
        )
        .expect("credential");
    let handle = vault
        .issue_handle(
            credential.credential_id,
            "fixture-playwright",
            "browser.fill",
            222,
            1_000,
            1,
        )
        .expect("credential handle");
    let current_snapshot = serde_json::from_value::<Sha256Digest>(
        navigated.observation.output["snapshot"]["snapshot_sha256"].clone(),
    )
    .expect("current snapshot");
    let fill_input = json!({
        "browser_session_id": browser_session_id,
        "command": {
            "kind": "fill",
            "expected_snapshot_sha256": current_snapshot,
            "element_ref": "password",
            "input": {
                "source": "secret_handle",
                "handle_id": handle.handle_id,
                "field": "password"
            }
        }
    });
    let fill_action_id = ActionId::new();
    let fill_attempt = pin(
        &catalog,
        &manager,
        BROWSER_ACTION_TOOL,
        fill_action_id,
        &fill_input,
        action_grant.clone(),
        isolation_sha256,
    );
    let fill = proposal(
        fill_action_id,
        session_id,
        correlation_id,
        BROWSER_ACTION_TOOL,
        fill_input,
        action_grant,
    );
    let filled = {
        let mut executor = BrowserActionToolExecutor::new_with_vault(
            &mut manager,
            &mut vault,
            &evidence,
            &catalog,
            fill_attempt,
            isolation_sha256,
            223,
        );
        controller
            .run(&fill, &mut executor, 223)
            .expect("settled credential fill")
    };
    assert_eq!(filled.observation.status, ActionStatus::Passed);
    assert_eq!(*execute_calls.borrow(), 2);
    assert_eq!(
        *resolved_secrets.borrow(),
        vec![None, Some(b"controller-fixture-secret".to_vec())]
    );
    assert!(
        !serde_json::to_vec(&filled.observation)
            .expect("observation JSON")
            .windows(b"controller-fixture-secret".len())
            .any(|window| window == b"controller-fixture-secret")
    );

    let capture_input = json!({"browser_session_id": browser_session_id});
    let capture_id = ActionId::new();
    let capture_attempt = pin(
        &catalog,
        &manager,
        BROWSER_CAPTURE_TOOL,
        capture_id,
        &capture_input,
        capture_grant.clone(),
        isolation_sha256,
    );
    let capture_proposal = proposal(
        capture_id,
        session_id,
        correlation_id,
        BROWSER_CAPTURE_TOOL,
        capture_input,
        capture_grant,
    );
    let captured = {
        let mut executor = BrowserSemanticToolExecutor::capture(
            &mut manager,
            &evidence,
            &catalog,
            capture_attempt,
            isolation_sha256,
        );
        controller
            .run(&capture_proposal, &mut executor, 229)
            .expect("capture action")
    };
    assert_eq!(captured.observation.status, ActionStatus::Passed);
    let png = serde_json::from_value::<Sha256Digest>(
        captured.observation.output["snapshot"]["screenshot_evidence_sha256"].clone(),
    )
    .expect("image identity");
    evidence.verify(png).expect("retained PNG");

    let close_input = json!({"browser_session_id": browser_session_id});
    let close_action_id = ActionId::new();
    let close_attempt = pin(
        &catalog,
        &manager,
        BROWSER_SESSION_CLOSE_TOOL,
        close_action_id,
        &close_input,
        close_grant.clone(),
        isolation_sha256,
    );
    let close = proposal(
        close_action_id,
        session_id,
        correlation_id,
        BROWSER_SESSION_CLOSE_TOOL,
        close_input,
        close_grant.clone(),
    );
    let closed = {
        let mut executor = BrowserCloseToolExecutor::new(
            &mut manager,
            &evidence,
            &catalog,
            close_attempt,
            isolation_sha256,
            230,
        );
        controller
            .run(&close, &mut executor, 230)
            .expect("settled close")
    };
    assert_eq!(closed.observation.status, ActionStatus::Passed);
    assert_eq!(closed.observation.output["actions_completed"], 3);
    assert_eq!(manager.active_sessions(), 0);

    let blank_state = br#"{"cookies":[],"origins":[]}"#;
    let state_credential = vault
        .put(
            "example.com",
            "controller persistent browser state",
            &CredentialMaterial::new(BTreeMap::from([(
                "storage_state_json".into(),
                SecretValue::new(blank_state.to_vec()).expect("blank state"),
            )]))
            .expect("state material"),
            240,
        )
        .expect("state credential");
    let state_handle = vault
        .issue_handle(
            state_credential.credential_id,
            "fixture-playwright",
            "browser.state",
            241,
            2_000,
            2,
        )
        .expect("state handle");
    let persistent_browser_session_id = BrowserSessionId::new();
    let persistent_start_input = serde_json::to_value(BrowserSessionRequest {
        browser_session_id: persistent_browser_session_id,
        network_scope: BrowserNetworkScope::ExactOrigins {
            origins: vec!["https://example.com/".into()],
        },
        state_mode: BrowserStateMode::Persistent {
            state_handle_id: state_handle.handle_id,
            field: "storage_state_json".into(),
        },
        headless: true,
        viewport_width: 1280,
        viewport_height: 720,
    })
    .expect("persistent start JSON");
    let persistent_start_action_id = ActionId::new();
    let persistent_start_attempt = pin(
        &catalog,
        &manager,
        BROWSER_SESSION_START_TOOL,
        persistent_start_action_id,
        &persistent_start_input,
        start_grant.clone(),
        isolation_sha256,
    );
    let persistent_start = proposal(
        persistent_start_action_id,
        session_id,
        correlation_id,
        BROWSER_SESSION_START_TOOL,
        persistent_start_input,
        start_grant,
    );
    let persistent_opened = {
        let mut executor = BrowserStartToolExecutor::new_with_vault(
            &mut manager,
            &mut vault,
            &evidence,
            &catalog,
            persistent_start_attempt,
            isolation_sha256,
            242,
        );
        controller
            .run(&persistent_start, &mut executor, 242)
            .expect("settled persistent start")
    };
    assert_eq!(persistent_opened.observation.status, ActionStatus::Passed);
    assert_eq!(
        *restored_states.borrow(),
        vec![None, Some(blank_state.to_vec())]
    );

    let persistent_close_input = json!({
        "browser_session_id": persistent_browser_session_id
    });
    let persistent_close_action_id = ActionId::new();
    let persistent_close_attempt = pin(
        &catalog,
        &manager,
        BROWSER_SESSION_CLOSE_TOOL,
        persistent_close_action_id,
        &persistent_close_input,
        close_grant.clone(),
        isolation_sha256,
    );
    let persistent_close = proposal(
        persistent_close_action_id,
        session_id,
        correlation_id,
        BROWSER_SESSION_CLOSE_TOOL,
        persistent_close_input,
        close_grant,
    );
    let persistent_closed = {
        let mut executor = BrowserCloseToolExecutor::new_with_vault(
            &mut manager,
            &mut vault,
            &evidence,
            &catalog,
            persistent_close_attempt,
            isolation_sha256,
            243,
        );
        controller
            .run(&persistent_close, &mut executor, 243)
            .expect("settled persistent close")
    };
    assert_eq!(persistent_closed.observation.status, ActionStatus::Passed);
    assert_eq!(
        persistent_closed.observation.output["persisted_state_version"],
        2
    );
    assert!(
        !serde_json::to_vec(&persistent_closed.observation)
            .expect("persistent close observation")
            .windows(b"controller-cookie-secret".len())
            .any(|window| window == b"controller-cookie-secret")
    );
    assert_eq!(manager.active_sessions(), 0);
}

#[test]
#[allow(clippy::too_many_lines)] // Keep one interruption/reconciliation/replay lifecycle visible.
fn unproven_browser_start_is_quarantined_without_reexecution_and_replays_failure() {
    check_unproven_browser_start(false);
}

#[test]
fn platform_issued_browser_id_is_stable_during_interruption_recovery_and_replay() {
    check_unproven_browser_start(true);
}

#[allow(clippy::too_many_lines)]
fn check_unproven_browser_start(automatic_session_id: bool) {
    let state_root = tempfile::tempdir().expect("state");
    let downloads = state_root.path().join("downloads");
    std::fs::create_dir(&downloads).expect("downloads");
    let evidence = EvidenceStore::open(state_root.path().join("evidence")).expect("evidence");
    let execute_calls = Rc::new(RefCell::new(0));
    let resolved_secrets = Rc::new(RefCell::new(Vec::new()));
    let restored_states = Rc::new(RefCell::new(Vec::new()));
    let engine = FixtureBrowser {
        identity: engine_identity(),
        execute_calls,
        resolved_secrets,
        restored_states,
        exported_state: br#"{"cookies":[],"origins":[]}"#.to_vec(),
    };
    let mut manager = BrowserSessionManager::new(
        engine,
        &evidence,
        BrowserManagerProfile {
            version: 1,
            engine: engine_identity(),
            download_staging_root: downloads,
            authorized_network_scope: BrowserNetworkScope::ExactOrigins {
                origins: vec!["https://example.com/".into()],
            },
            maximum_sessions: 2,
            maximum_actions_per_session: 100,
            maximum_timeout_ms: 30_000,
            maximum_snapshot_bytes: 1024 * 1024,
            maximum_model_snapshot_bytes: 32 * 1024,
            maximum_screenshot_bytes: 1024 * 1024,
            maximum_download_bytes: 1024 * 1024,
            maximum_state_bytes: 1024 * 1024,
        },
    )
    .expect("manager");
    let identity = BrowserToolIdentity {
        version: ToolVersion::parse("1.0.0").expect("version"),
        adapter_revision: "rust-browser-session-manager-v1".into(),
        adapter_sha256: Sha256Digest::hash(b"browser tool adapter"),
        qualification: QualificationState::Qualified,
        qualification_evidence_sha256: Some(Sha256Digest::hash(b"fixture qualification")),
        health: ToolHealth {
            state: ToolHealthState::Available,
            checked_at_ms: 100,
            detail: "fixture available".into(),
        },
    };
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    for registration in browser_tool_registrations(&identity, &manager).expect("registrations") {
        catalog.register(registration).expect("register");
    }
    let start_grant = grant(BROWSER_SESSION_START_TOOL);
    let mut controller = Controller::new(
        Ledger::open(state_root.path().join("ledger.db"), 1).expect("ledger"),
        CapabilitySet::new([start_grant.clone()]),
        ProducerIdentity {
            adapter: "browser-interruption-fixture".into(),
            implementation_version: "1".into(),
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::OwnerAuthorizedSession,
        },
    );
    let isolation_sha256 = Sha256Digest::hash(b"browser interruption isolation fixture");
    let action_id = ActionId::new();
    let browser_session_id = if automatic_session_id {
        BrowserSessionId::from_uuid(action_id.as_uuid())
    } else {
        BrowserSessionId::new()
    };
    let mut input = serde_json::to_value(BrowserSessionRequest {
        browser_session_id,
        network_scope: BrowserNetworkScope::ExactOrigins {
            origins: vec!["https://example.com/".into()],
        },
        state_mode: BrowserStateMode::Disposable,
        headless: true,
        viewport_width: 1280,
        viewport_height: 720,
    })
    .expect("start input");
    if automatic_session_id {
        input.as_object_mut().unwrap().remove("browser_session_id");
    }
    let attempt = pin(
        &catalog,
        &manager,
        BROWSER_SESSION_START_TOOL,
        action_id,
        &input,
        start_grant.clone(),
        isolation_sha256,
    );
    let action = proposal(
        action_id,
        SessionId::new(),
        CorrelationId::new(),
        BROWSER_SESSION_START_TOOL,
        input,
        start_grant,
    );

    let error = {
        let inner = BrowserStartToolExecutor::new(
            &mut manager,
            &evidence,
            &catalog,
            attempt.clone(),
            isolation_sha256,
            200,
        );
        let mut interrupted = InterruptAfterCompletedEffect { inner };
        controller
            .run(&action, &mut interrupted, 200)
            .expect_err("controller must retain a running action")
    };
    assert!(matches!(error, ControllerError::Executor(_)));
    assert_eq!(manager.active_sessions(), 1);

    let recovered = {
        let mut reconciler = BrowserStartToolExecutor::new(
            &mut manager,
            &evidence,
            &catalog,
            attempt.clone(),
            isolation_sha256,
            200,
        );
        controller
            .reconcile_action(action_id, &mut reconciler, 201)
            .expect("fail-closed browser reconciliation")
    };
    assert!(recovered.reconciler_was_called);
    assert_eq!(recovered.observation.status, ActionStatus::Failed);
    assert_eq!(
        recovered.observation.output["error_code"],
        "interrupted_effect_unproven"
    );
    assert_eq!(
        recovered.observation.output["recovery"]["disposition"],
        "context_closed"
    );
    assert_eq!(manager.active_sessions(), 0);

    let replay = {
        let mut executor = BrowserStartToolExecutor::new(
            &mut manager,
            &evidence,
            &catalog,
            attempt,
            isolation_sha256,
            202,
        );
        controller
            .run(&action, &mut executor, 202)
            .expect("settled reconciliation replay")
    };
    assert!(!replay.executor_was_called);
    assert_eq!(replay.observation, recovered.observation);
}
