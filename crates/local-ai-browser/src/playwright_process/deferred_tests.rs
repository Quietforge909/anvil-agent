use super::*;
use crate::{BrowserInterruptionRecoveryDisposition, BrowserManagerProfile, BrowserNetworkScope,
    BrowserSessionManager};
use local_ai_core::BrowserSessionId;
use local_ai_store::EvidenceStore;

fn declared(root: &Path) -> (BrowserEngineIdentity, PlaywrightProcessConfig) {
    let python_sha = Sha256Digest::hash(b"declared Python");
    let adapter_sha = Sha256Digest::hash(b"declared adapter");
    let identity = BrowserEngineIdentity { adapter_name:"playwright-python-process".into(),
        adapter_version:"fixture-v1".into(),
        adapter_sha256:playwright_adapter_bundle_sha256(python_sha,adapter_sha),
        runtime_name:"chromium".into(),runtime_version:"fixture-v1".into(),
        runtime_sha256:Sha256Digest::hash(b"declared browser") };
    let config = PlaywrightProcessConfig {
        #[cfg(unix)] setpriv_executable:root.join("missing-setpriv"),
        #[cfg(unix)] expected_setpriv_sha256:Sha256Digest::hash(b"setpriv"),
        #[cfg(unix)] systemd_run_executable:root.join("missing-systemd-run"),
        #[cfg(unix)] expected_systemd_run_sha256:Sha256Digest::hash(b"systemd-run"),
        #[cfg(unix)] systemctl_executable:root.join("missing-systemctl"),
        #[cfg(unix)] expected_systemctl_sha256:Sha256Digest::hash(b"systemctl"),
        control_environment: {
            #[cfg(unix)] { BTreeMap::from([("DBUS_SESSION_BUS_ADDRESS".into(),"unix:path=/fixture".into()),("XDG_RUNTIME_DIR".into(),"/fixture".into())]) }
            #[cfg(not(unix))] { BTreeMap::new() }
        },
        python_executable:root.join("missing-python.exe"),expected_python_sha256:python_sha,
        adapter_script:root.join("missing-adapter.py"),expected_adapter_script_sha256:adapter_sha,
        browser_executable:root.join("missing-browser.exe"),runtime_state_root:root.join("runtime"),
        download_staging_root:root.join("downloads"),maximum_line_bytes:4096,
        maximum_screenshot_bytes:4096,startup_timeout_ms:1000,scope_control_timeout_ms:1000,
    };
    (identity,config)
}

#[test]
fn unused_deferred_browser_neither_starts_nor_claims_health() {
    let temp=tempfile::tempdir().unwrap();let (identity,config)=declared(temp.path());
    let mut engine=PlaywrightProcessEngine::deferred(identity.clone(),config.clone());
    assert_eq!(engine.identity(),&identity);assert!(engine.is_deferred());
    assert!(!engine.is_live());assert_eq!(engine.process_id(),None);
    assert!(!config.runtime_state_root.exists());assert!(!config.download_staging_root.exists());
    drop(engine);assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(),0);
}

#[test]
fn first_use_reports_missing_helper_without_poisoning_deferred_registration() {
    let temp=tempfile::tempdir().unwrap();let (identity,config)=declared(temp.path());
    let mut engine=PlaywrightProcessEngine::deferred(identity,config);
    for _ in 0..2 {
        let error=engine.request("health",&json!({}),100).unwrap_err();
        assert_eq!(error.code,"adapter_startup");assert!(error.recoverable);
        assert!(error.message.contains("Browser helper could not start"));
        assert!(engine.is_deferred());assert!(!engine.is_live());assert_eq!(engine.process_id(),None);
    }
    assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(),0);
}

#[test]
fn explicit_termination_prevents_a_deferred_launch() {
    let temp=tempfile::tempdir().unwrap();let (identity,config)=declared(temp.path());
    let mut engine=PlaywrightProcessEngine::deferred(identity,config);
    assert!(engine.terminate());assert!(!engine.is_deferred());
    assert_eq!(engine.request("health",&json!({}),100).unwrap_err().code,"adapter_unavailable");
    assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(),0);
}

#[test]
fn missing_browser_does_not_block_manager_or_quarantine_an_unstarted_adapter() {
    let temp=tempfile::tempdir().unwrap();let root=temp.path().canonicalize().unwrap();
    let (identity,mut config)=declared(&root);std::fs::create_dir(&config.download_staging_root).unwrap();
    config.download_staging_root=config.download_staging_root.canonicalize().unwrap();
    let engine=PlaywrightProcessEngine::deferred(identity.clone(),config.clone());
    let evidence=EvidenceStore::open(root.join("evidence")).unwrap();
    let profile=BrowserManagerProfile {version:1,engine:identity,download_staging_root:config.download_staging_root,
        authorized_network_scope:BrowserNetworkScope::PublicInternet,maximum_sessions:4,
        maximum_actions_per_session:100,maximum_timeout_ms:1000,maximum_snapshot_bytes:4096,
        maximum_model_snapshot_bytes:2048,maximum_screenshot_bytes:4096,maximum_download_bytes:4096,
        maximum_state_bytes:4096};
    let mut manager=BrowserSessionManager::new(engine,&evidence,profile).unwrap();
    assert!(!manager.supervised_process_is_live());
    let observed=manager.quarantine_interrupted_session(BrowserSessionId::new());
    assert_eq!(observed.disposition,BrowserInterruptionRecoveryDisposition::SessionNotPresent);
    assert_eq!(observed.quarantined_session_count,0);assert!(!observed.engine_was_live);
    // No runtime lock/process was created merely by registration or recovery.
    assert!(!config.runtime_state_root.exists());
}

#[cfg(windows)]
#[test]
fn deferred_first_use_still_checks_exact_executable_bytes() {
    let temp=tempfile::tempdir().unwrap();let root=temp.path().canonicalize().unwrap();
    let (identity,mut config)=declared(&root);let python=root.join("python.exe");
    std::fs::write(&python,b"changed Python bytes").unwrap();config.python_executable=python;
    let mut engine=PlaywrightProcessEngine::deferred(identity,config);
    let error=engine.request("health",&json!({}),100).unwrap_err();
    assert_eq!(error.code,"adapter_startup");assert!(error.message.contains("hash"),"{}",error.message);
    assert_eq!(engine.process_id(),None);assert!(!root.join("runtime").exists());
}
