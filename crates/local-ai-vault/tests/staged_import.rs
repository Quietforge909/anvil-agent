mod support;
use local_ai_vault::{
    CredentialImportDisposition, CredentialVault, StagedCredentialImportProfile, VaultError,
    VaultMasterKey,
};
use rusqlite::Connection;
use std::{
    fs,
    io::Write as _,
    path::Path,
};

const FIRST_KEY: &[u8] = b"sk-or-v1-fixture-first-key-abcdefghijklmnopqrstuvwxyz012345";
const SECOND_KEY: &[u8] = b"sk-or-v1-fixture-second-key-abcdefghijklmnopqrstuvwxyz6789";

fn profile() -> StagedCredentialImportProfile {
    StagedCredentialImportProfile {
        service: "openrouter.ai".to_owned(),
        purpose: "hosted model inference".to_owned(),
        field: "api_key".to_owned(),
        minimum_bytes: 32,
        maximum_bytes: 512,
        required_prefix: "sk-or-v1-".to_owned(),
        reject_ascii_control: true,
    }
}

fn private_inbox(root: &Path) -> std::path::PathBuf {
    let inbox = root.join("owner-secret-inbox");
    local_ai_host::private_fs::create_directory(&inbox).expect("private inbox");
    inbox
}

fn stage(path: &Path, secret: &[u8]) {
    let mut file = local_ai_host::private_fs::create_file(path, false).expect("create staged source");
    file.write_all(secret).expect("write staged secret");
    file.sync_all().expect("sync staged secret");
}

fn storage_tree_contains(path: &Path, needle: &[u8]) -> bool {
    fs::read_dir(path.parent().expect("vault parent"))
        .expect("read vault parent")
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("credentials")
        })
        .any(|entry| {
            fs::read(entry.path())
                .is_ok_and(|bytes| bytes.windows(needle.len()).any(|window| window == needle))
        })
}

#[test]
fn staged_secret_is_consumed_encrypted_and_idempotent_while_rotation_remains_possible() {
    let directory = tempfile::tempdir().expect("tempdir");
    let inbox = private_inbox(directory.path());
    let source = inbox.join("openrouter-api-key.pending");
    let vault_path = directory.path().join("credentials.sqlite3");
    let mut vault =
        CredentialVault::create_with_key(&vault_path, VaultMasterKey::from_bytes([0x91; 32]))
            .expect("vault");

    stage(&source, FIRST_KEY);
    let first = vault
        .import_staged_field(&source, &profile(), 100)
        .expect("first import");
    assert_eq!(first.disposition, CredentialImportDisposition::Imported);
    assert!(!source.exists());
    assert!(!inbox.join(".openrouter-api-key.pending.importing").exists());
    assert_eq!(vault.list().expect("list").len(), 1);

    let handle = vault
        .issue_handle(
            first.credential.credential_id,
            "openrouter.chat-completions",
            "model.infer",
            101,
            1_000,
            1,
        )
        .expect("handle");
    let resolved = vault
        .resolve_field(
            handle.handle_id,
            "openrouter.chat-completions",
            "model.infer",
            "api_key",
            102,
        )
        .expect("resolve imported field");
    assert_eq!(resolved.expose(), FIRST_KEY);
    drop(resolved);
    assert!(!storage_tree_contains(&vault_path, FIRST_KEY));

    stage(&source, FIRST_KEY);
    let replay = vault
        .import_staged_field(&source, &profile(), 200)
        .expect("idempotent replay");
    assert_eq!(replay.disposition, CredentialImportDisposition::Replayed);
    assert_eq!(replay.import_id, first.import_id);
    assert_eq!(
        replay.credential.credential_id,
        first.credential.credential_id
    );
    assert_eq!(vault.list().expect("list after replay").len(), 1);
    assert!(!source.exists());

    stage(&source, SECOND_KEY);
    let rotated = vault
        .import_staged_field(&source, &profile(), 300)
        .expect("new credential rotation");
    assert_eq!(rotated.disposition, CredentialImportDisposition::Imported);
    assert_ne!(rotated.import_id, first.import_id);
    assert_ne!(
        rotated.credential.credential_id,
        first.credential.credential_id
    );
    assert_eq!(vault.list().expect("list after rotation").len(), 2);
    assert!(!source.exists());
    assert!(!storage_tree_contains(&vault_path, SECOND_KEY));
}

#[test]
fn staged_source_rejects_links_permissions_and_wrong_format_without_vault_writes() {
    let directory = tempfile::tempdir().expect("tempdir");
    let inbox = private_inbox(directory.path());
    let source = inbox.join("openrouter-api-key.pending");
    let vault_path = directory.path().join("credentials.sqlite3");
    let mut vault =
        CredentialVault::create_with_key(&vault_path, VaultMasterKey::from_bytes([0x92; 32]))
            .expect("vault");

    stage(&source, FIRST_KEY);
    support::make_public(&source, 0o644);
    assert!(matches!(
        vault.import_staged_field(&source, &profile(), 100),
        Err(VaultError::UnsafeStagedSource)
    ));
    assert!(vault.list().expect("empty vault").is_empty());
    fs::remove_file(&source).expect("remove unsafe fixture");

    let target = inbox.join("target");
    stage(&target, FIRST_KEY);
    support::excluded_link(&target, &source);
    assert!(matches!(
        vault.import_staged_field(&source, &profile(), 101),
        Err(VaultError::UnsafeStagedSource)
    ));
    assert!(vault.list().expect("still empty").is_empty());
    support::remove_link(&source);
    fs::remove_file(&target).expect("remove symlink target");

    stage(
        &source,
        b"wrong-provider-fixture-key-abcdefghijklmnopqrstuvwxyz",
    );
    assert!(matches!(
        vault.import_staged_field(&source, &profile(), 102),
        Err(VaultError::UnsafeStagedSource)
    ));
    assert!(vault.list().expect("still empty after format").is_empty());
    assert!(inbox.join(".openrouter-api-key.pending.importing").exists());
}

#[test]
fn version_one_vault_migrates_before_an_append_only_import() {
    let directory = tempfile::tempdir().expect("tempdir");
    let inbox = private_inbox(directory.path());
    let source = inbox.join("openrouter-api-key.pending");
    let vault_path = directory.path().join("credentials.sqlite3");
    drop(
        CredentialVault::create_with_key(&vault_path, VaultMasterKey::from_bytes([0x93; 32]))
            .expect("create current vault"),
    );
    let connection = Connection::open(&vault_path).expect("open fixture database");
    connection
        .execute_batch(
            "DROP TRIGGER credential_operations_no_delete;
             DROP TRIGGER credential_operations_no_update;
             DROP TABLE credential_operations;
             DROP TABLE credential_import_consumptions;
             DROP TABLE credential_imports;
             PRAGMA user_version = 1;",
        )
        .expect("downgrade fixture schema");
    drop(connection);

    stage(&source, FIRST_KEY);
    let mut migrated =
        CredentialVault::open_with_key(&vault_path, VaultMasterKey::from_bytes([0x93; 32]))
            .expect("migrate vault");
    let receipt = migrated
        .import_staged_field(&source, &profile(), 100)
        .expect("import after migration");
    assert_eq!(receipt.disposition, CredentialImportDisposition::Imported);
    assert!(!format!("{receipt:?}").contains("fixture-first-key"));
    drop(migrated);

    let connection = Connection::open(&vault_path).expect("inspect migrated vault");
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .expect("schema version");
    assert_eq!(version, 3);
    assert!(
        connection
            .execute(
                "UPDATE credential_imports SET source_bytes = source_bytes + 1",
                [],
            )
            .is_err()
    );
    assert!(
        connection
            .execute("DELETE FROM credential_import_consumptions", [])
            .is_err()
    );
}

#[test]
fn version_two_vault_migrates_to_immutable_controller_operations() {
    let directory = tempfile::tempdir().expect("tempdir");
    let vault_path = directory.path().join("credentials.sqlite3");
    drop(
        CredentialVault::create_with_key(&vault_path, VaultMasterKey::from_bytes([0x95; 32]))
            .expect("create current vault"),
    );
    let connection = Connection::open(&vault_path).expect("open fixture database");
    connection
        .execute_batch(
            "DROP TRIGGER credential_operations_no_delete;
             DROP TRIGGER credential_operations_no_update;
             DROP TABLE credential_operations;
             PRAGMA user_version = 2;",
        )
        .expect("downgrade fixture schema");
    drop(connection);

    drop(
        CredentialVault::open_with_key(&vault_path, VaultMasterKey::from_bytes([0x95; 32]))
            .expect("migrate version two vault"),
    );
    let connection = Connection::open(&vault_path).expect("inspect migrated vault");
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .expect("schema version");
    assert_eq!(version, 3);
    assert!(
        connection
            .query_row("SELECT count(*) FROM credential_operations", [], |row| {
                row.get::<_, i64>(0)
            })
            .is_ok()
    );
}

#[test]
fn replay_never_reactivates_or_consumes_a_revoked_credential() {
    let directory = tempfile::tempdir().expect("tempdir");
    let inbox = private_inbox(directory.path());
    let source = inbox.join("openrouter-api-key.pending");
    let vault_path = directory.path().join("credentials.sqlite3");
    let mut vault =
        CredentialVault::create_with_key(&vault_path, VaultMasterKey::from_bytes([0x94; 32]))
            .expect("vault");
    stage(&source, FIRST_KEY);
    let first = vault
        .import_staged_field(&source, &profile(), 100)
        .expect("initial import");
    vault
        .revoke(
            first.credential.credential_id,
            first.credential.version,
            200,
        )
        .expect("revoke imported credential");

    stage(&source, FIRST_KEY);
    assert!(matches!(
        vault.import_staged_field(&source, &profile(), 300),
        Err(VaultError::StagedSourceConflict)
    ));
    assert_eq!(vault.list().expect("one revoked credential").len(), 1);
    assert!(inbox.join(".openrouter-api-key.pending.importing").exists());
}
