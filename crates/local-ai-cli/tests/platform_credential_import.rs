#![cfg(target_os = "linux")]

use local_ai_cli::platform::{
    CumulativeCredentialImportDisposition, CumulativeCredentialImportVaultOpening,
    CumulativeCredentialMasterKeySource, CumulativeOpenRouterCredentialImportRequest,
    CumulativePlatform, CumulativePlatformError,
};
use local_ai_controller::ControllerError;
use local_ai_core::{
    ActionId, ControllerConfig, CorrelationId, IdempotencyKey, OperationConfig, PlatformConfig,
    SessionId, StateConfig,
};
use local_ai_store::LedgerError;
use local_ai_vault::{CredentialVault, OwnerPrivateFileMasterKeyProvider, VaultMasterKey};
use std::{
    fs::{self, File, OpenOptions},
    io::Write as _,
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    process::Command,
};

const T0: i64 = 1_788_919_200_000;
const FIXTURE_KEY: &[u8] = b"sk-or-v1-platform-route-fixture-abcdefghijklmnopqrstuvwxyz012345";

fn config(state_root: PathBuf) -> PlatformConfig {
    PlatformConfig {
        format_version: 1,
        operation: OperationConfig {
            offline_by_default: true,
            automatic_cloud_fallback: false,
        },
        state: StateConfig {
            directory: state_root,
        },
        controller: ControllerConfig {
            sqlite_busy_timeout_ms: 5_000,
            max_event_json_bytes: 1024 * 1024,
            max_evidence_bytes: 1024 * 1024 * 1024,
        },
    }
}

fn stage(root: &Path, name: &str) -> PathBuf {
    let inbox = root.join("owner-secret-inbox");
    fs::create_dir_all(&inbox).expect("create owner inbox");
    fs::set_permissions(&inbox, fs::Permissions::from_mode(0o700)).expect("private inbox");
    let source = inbox.join(name);
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&source)
        .expect("stage fixture key");
    file.write_all(FIXTURE_KEY).expect("write fixture key");
    file.sync_all().expect("sync fixture key");
    File::open(&inbox)
        .expect("open inbox")
        .sync_all()
        .expect("sync inbox");
    source
}

struct KeyringCleanup {
    entry: keyring::Entry,
}

impl KeyringCleanup {
    fn for_platform(platform_identity_sha256: local_ai_core::Sha256Digest) -> Self {
        let account = format!("platform-{platform_identity_sha256}");
        let entry = keyring::Entry::new("local-ai-platform.vault-master-key.v1", &account)
            .expect("open test keyring entry");
        Self { entry }
    }
}

impl Drop for KeyringCleanup {
    fn drop(&mut self) {
        let _ = self.entry.delete_credential();
    }
}

fn assert_tree_excludes_secret(root: &Path, secret: &[u8]) {
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        for entry in fs::read_dir(&path).expect("read state directory") {
            let entry = entry.expect("read state entry");
            let metadata = fs::symlink_metadata(entry.path()).expect("state entry metadata");
            if metadata.is_dir() {
                pending.push(entry.path());
            } else if metadata.is_file() {
                let bytes = fs::read(entry.path()).expect("read state file");
                assert!(
                    !bytes.windows(secret.len()).any(|window| window == secret),
                    "platform state retained the synthetic credential in plaintext"
                );
            }
        }
    }
}

fn write_config(path: &Path, state_root: &Path) {
    fs::write(
        path,
        format!(
            r#"format_version = 1

[operation]
offline_by_default = true
automatic_cloud_fallback = false

[state]
directory = "{}"

[controller]
sqlite_busy_timeout_ms = 5000
max_event_json_bytes = 1048576
max_evidence_bytes = 1073741824
"#,
            state_root.display()
        ),
    )
    .expect("write platform config");
}

#[test]
#[allow(clippy::too_many_lines)] // Keep prepare, import, replay, and reopen in one audit sequence.
fn shipped_cli_imports_staged_key_once_and_replays_without_exposing_secret() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let state_root = parent.path().join("state");
    let config = config(state_root.clone());
    let platform =
        CumulativePlatform::open_owner_monitored(&config, T0).expect("open cumulative platform");
    let owner_id = platform.owner_authority().owner_id;
    let platform_identity_sha256 = platform.identity().integrity_sha256;
    drop(platform);

    let source = stage(parent.path(), "openrouter-api-key.pending");
    let key_directory = parent.path().join("platform-keys");
    fs::create_dir(&key_directory).expect("create key directory");
    fs::set_permissions(&key_directory, fs::Permissions::from_mode(0o700))
        .expect("private key directory");
    let key_path = key_directory.join("vault-master-key.bin");
    let config_path = parent.path().join("platform.toml");
    write_config(&config_path, &state_root);
    let request_path = parent.path().join("openrouter-import.json");
    let prepare = Command::new(env!("CARGO_BIN_EXE_local-ai"))
        .args([
            "prepare-openrouter-credential-import",
            config_path.to_str().expect("UTF-8 config path"),
            source.to_str().expect("UTF-8 staged-source path"),
            request_path.to_str().expect("UTF-8 request path"),
        ])
        .output()
        .expect("run shipped prepare command");
    assert!(
        prepare.status.success(),
        "prepare command failed: {}",
        String::from_utf8_lossy(&prepare.stderr)
    );
    let prepare_output: serde_json::Value =
        serde_json::from_slice(&prepare.stdout).expect("parse prepare output");
    assert_eq!(prepare_output["status"], "prepared");
    assert_eq!(prepare_output["request"]["owner_id"], owner_id.to_string());
    assert!(
        source.exists(),
        "request preparation must not consume the key"
    );
    assert_eq!(
        fs::symlink_metadata(&request_path)
            .expect("request metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let arguments = [
        "import-openrouter-credential",
        config_path.to_str().expect("UTF-8 config path"),
        request_path.to_str().expect("UTF-8 request path"),
        "--master-key",
        key_path.to_str().expect("UTF-8 master-key path"),
    ];
    let execute = || {
        Command::new(env!("CARGO_BIN_EXE_local-ai"))
            .args(arguments)
            .output()
            .expect("run shipped import command")
    };
    let first = execute();
    assert!(
        first.status.success(),
        "import command failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(
        !first
            .stdout
            .windows(FIXTURE_KEY.len())
            .any(|window| window == FIXTURE_KEY)
    );
    assert!(
        !first
            .stderr
            .windows(FIXTURE_KEY.len())
            .any(|window| window == FIXTURE_KEY)
    );
    let first_output: serde_json::Value =
        serde_json::from_slice(&first.stdout).expect("parse import output");
    assert_eq!(first_output["status"], "imported");
    assert_eq!(first_output["disposition"], "executed");
    assert!(!source.exists());

    let replay = execute();
    assert!(
        replay.status.success(),
        "replay command failed: {}",
        String::from_utf8_lossy(&replay.stderr)
    );
    let replay_output: serde_json::Value =
        serde_json::from_slice(&replay.stdout).expect("parse replay output");
    assert_eq!(replay_output["disposition"], "replayed");
    assert_eq!(
        replay_output["evidence_sha256"],
        first_output["evidence_sha256"]
    );

    let reopened = CumulativePlatform::open_owner_monitored(&config, T0 + 2)
        .expect("reopen cumulative platform");
    reopened.verify().expect("verify cumulative platform");
    let resolution = OwnerPrivateFileMasterKeyProvider::load_or_initialize(
        platform_identity_sha256,
        &key_path,
        true,
    )
    .expect("reload platform master key");
    let vault = CredentialVault::open_with_key(
        state_root.join("tool-runtime/credentials.sqlite3"),
        resolution.key,
    )
    .expect("open cumulative vault");
    assert_eq!(vault.list().expect("list imported credentials").len(), 1);
    assert_tree_excludes_secret(&state_root, FIXTURE_KEY);
}

#[test]
fn cumulative_import_executes_once_replays_without_opening_vault_and_rejects_changed_intent() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let source = stage(parent.path(), "openrouter-api-key.pending");
    let state_root = parent.path().join("state");
    let config = config(state_root.clone());
    let mut platform = CumulativePlatform::open(&config, T0).expect("open cumulative platform");
    let request = CumulativeOpenRouterCredentialImportRequest {
        owner_id: platform.owner_authority().owner_id,
        action_id: ActionId::new(),
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        staged_source: source.clone(),
        requested_at_ms: T0 + 1,
    };

    let executed = platform
        .import_openrouter_credential(
            &request,
            CumulativeCredentialImportVaultOpening::InitializeOrResume(VaultMasterKey::from_bytes(
                [0xA3; 32],
            )),
            T0 + 1,
        )
        .expect("execute cumulative credential import");
    assert_eq!(
        executed.disposition,
        CumulativeCredentialImportDisposition::Executed
    );
    executed.evidence.verify().expect("verify import evidence");
    platform
        .evidence()
        .verify(executed.evidence_sha256)
        .expect("verify retained evidence");
    assert!(!source.exists());
    let vault_path = state_root.join("tool-runtime/credentials.sqlite3");
    let vault_metadata = fs::symlink_metadata(&vault_path).expect("vault metadata");
    assert!(vault_metadata.is_file());
    assert_eq!(vault_metadata.nlink(), 1);
    assert_eq!(vault_metadata.permissions().mode() & 0o077, 0);
    assert_tree_excludes_secret(&state_root, FIXTURE_KEY);

    // A deliberately wrong key proves settled replay never opens the vault.
    let replayed = platform
        .import_openrouter_credential(
            &request,
            CumulativeCredentialImportVaultOpening::InitializeOrResume(VaultMasterKey::from_bytes(
                [0xFF; 32],
            )),
            T0 + 2,
        )
        .expect("replay without vault access");
    assert_eq!(
        replayed.disposition,
        CumulativeCredentialImportDisposition::Replayed
    );
    assert_eq!(replayed.evidence, executed.evidence);
    assert_eq!(replayed.evidence_sha256, executed.evidence_sha256);
    assert_eq!(replayed.ledger_event_seq, executed.ledger_event_seq);

    let mut changed = request.clone();
    changed.staged_source = parent
        .path()
        .join("owner-secret-inbox/different-api-key.pending");
    assert!(matches!(
        platform.import_openrouter_credential(
            &changed,
            CumulativeCredentialImportVaultOpening::InitializeOrResume(VaultMasterKey::from_bytes(
                [0xA3; 32]
            ),),
            T0 + 3,
        ),
        Err(CumulativePlatformError::Controller(
            ControllerError::Ledger(LedgerError::IdempotencyConflict { .. })
        ))
    ));
}

#[test]
fn cumulative_owner_private_key_import_reopens_the_same_vault_after_platform_restart() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let state_root = parent.path().join("state");
    let key_directory = parent.path().join("platform-keys");
    fs::create_dir(&key_directory).expect("create key directory");
    fs::set_permissions(&key_directory, fs::Permissions::from_mode(0o700))
        .expect("private key directory");
    let key_path = key_directory.join("vault-master-key.bin");
    let config = config(state_root.clone());
    let mut platform = CumulativePlatform::open(&config, T0).expect("open cumulative platform");
    let source = stage(parent.path(), "openrouter-api-key.pending");
    let request = CumulativeOpenRouterCredentialImportRequest {
        owner_id: platform.owner_authority().owner_id,
        action_id: ActionId::new(),
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        staged_source: source,
        requested_at_ms: T0 + 1,
    };
    let first = platform
        .import_openrouter_credential(
            &request,
            CumulativeCredentialImportVaultOpening::OwnerPrivateFile(key_path.clone()),
            T0 + 1,
        )
        .expect("initialize private master key and import fixture");
    assert!(matches!(
        first.evidence.master_key_source,
        CumulativeCredentialMasterKeySource::OwnerPrivateFile { .. }
    ));
    first.evidence.verify().expect("verify first evidence");
    assert_tree_excludes_secret(&state_root, FIXTURE_KEY);
    drop(platform);

    let second_source = stage(parent.path(), "openrouter-api-key-second.pending");
    let mut reopened =
        CumulativePlatform::open(&config, T0 + 2).expect("reopen cumulative platform");
    let second_request = CumulativeOpenRouterCredentialImportRequest {
        owner_id: reopened.owner_authority().owner_id,
        action_id: ActionId::new(),
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        staged_source: second_source,
        requested_at_ms: T0 + 2,
    };
    let second = reopened
        .import_openrouter_credential(
            &second_request,
            CumulativeCredentialImportVaultOpening::OwnerPrivateFile(key_path.clone()),
            T0 + 2,
        )
        .expect("reload private master key and reopen vault");
    assert!(matches!(
        second.evidence.master_key_source,
        CumulativeCredentialMasterKeySource::OwnerPrivateFile { .. }
    ));
    assert_ne!(
        second.evidence.credential.credential_id,
        first.evidence.credential.credential_id
    );
    assert_tree_excludes_secret(&state_root, FIXTURE_KEY);
    let key_metadata = fs::symlink_metadata(&key_path).expect("key metadata");
    assert_eq!(key_metadata.permissions().mode() & 0o777, 0o600);
    assert_eq!(key_metadata.len(), 32);
}

#[test]
fn cumulative_import_rejects_a_master_key_inside_platform_state_before_source_access() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let state_root = parent.path().join("state");
    let config = config(state_root.clone());
    let mut platform = CumulativePlatform::open(&config, T0).expect("open cumulative platform");
    let source = stage(parent.path(), "openrouter-api-key.pending");
    let request = CumulativeOpenRouterCredentialImportRequest {
        owner_id: platform.owner_authority().owner_id,
        action_id: ActionId::new(),
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        staged_source: source.clone(),
        requested_at_ms: T0 + 1,
    };
    let unsafe_key_path = state_root.join("vault-master-key.bin");

    assert!(matches!(
        platform.import_openrouter_credential(
            &request,
            CumulativeCredentialImportVaultOpening::OwnerPrivateFile(unsafe_key_path.clone()),
            T0 + 1,
        ),
        Err(CumulativePlatformError::InvalidCredentialImport)
    ));
    assert!(source.exists());
    assert!(!unsafe_key_path.exists());
}

#[test]
#[ignore = "requires a live unlocked Freedesktop Secret Service; creates and removes one synthetic platform-bound key"]
fn cumulative_system_keyring_import_reopens_the_same_vault_after_platform_restart() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let state_root = parent.path().join("state");
    let config = config(state_root.clone());
    let mut platform = CumulativePlatform::open(&config, T0).expect("open cumulative platform");
    let _cleanup = KeyringCleanup::for_platform(platform.identity().integrity_sha256);
    let source = stage(parent.path(), "openrouter-api-key.pending");
    let request = CumulativeOpenRouterCredentialImportRequest {
        owner_id: platform.owner_authority().owner_id,
        action_id: ActionId::new(),
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        staged_source: source,
        requested_at_ms: T0 + 1,
    };
    let first = platform
        .import_openrouter_credential(
            &request,
            CumulativeCredentialImportVaultOpening::SystemKeyring,
            T0 + 1,
        )
        .expect("initialize keyring and import fixture");
    assert!(matches!(
        first.evidence.master_key_source,
        CumulativeCredentialMasterKeySource::SystemKeyring { .. }
    ));
    first.evidence.verify().expect("verify first evidence");
    assert_tree_excludes_secret(&state_root, FIXTURE_KEY);
    drop(platform);

    let second_source = stage(parent.path(), "openrouter-api-key-second.pending");
    let mut reopened =
        CumulativePlatform::open(&config, T0 + 2).expect("reopen cumulative platform");
    let second_request = CumulativeOpenRouterCredentialImportRequest {
        owner_id: reopened.owner_authority().owner_id,
        action_id: ActionId::new(),
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        staged_source: second_source,
        requested_at_ms: T0 + 2,
    };
    let second = reopened
        .import_openrouter_credential(
            &second_request,
            CumulativeCredentialImportVaultOpening::SystemKeyring,
            T0 + 2,
        )
        .expect("reload keyring key and reopen vault");
    assert!(matches!(
        second.evidence.master_key_source,
        CumulativeCredentialMasterKeySource::SystemKeyring { .. }
    ));
    assert_ne!(
        second.evidence.credential.credential_id,
        first.evidence.credential.credential_id
    );
    assert_tree_excludes_secret(&state_root, FIXTURE_KEY);
}
