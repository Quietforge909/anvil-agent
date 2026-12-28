use local_ai_core::{ActionId, Sha256Digest};
use local_ai_vault::{
    CredentialMaterial, CredentialOperationDisposition, CredentialOperationKind, CredentialStatus,
    CredentialVault, SecretValue, VaultError, VaultMasterKey,
};
use rusqlite::{Connection, params};
use std::{collections::BTreeMap, fs, path::Path};

fn material(username: &str, password: &str) -> CredentialMaterial {
    CredentialMaterial::new(BTreeMap::from([
        (
            "password".to_owned(),
            SecretValue::new(password.as_bytes().to_vec()).unwrap(),
        ),
        (
            "username".to_owned(),
            SecretValue::new(username.as_bytes().to_vec()).unwrap(),
        ),
    ]))
    .unwrap()
}

fn assert_material(material: &CredentialMaterial, username: &str, password: &str) {
    assert_eq!(
        material.get("username").unwrap().expose(),
        username.as_bytes()
    );
    assert_eq!(
        material.get("password").unwrap().expose(),
        password.as_bytes()
    );
}

fn file_tree_contains(path: &Path, needle: &[u8]) -> bool {
    let parent = path.parent().unwrap();
    let prefix = path.file_name().unwrap().to_string_lossy();
    fs::read_dir(parent).unwrap().any(|entry| {
        let entry = entry.unwrap();
        entry
            .file_name()
            .to_string_lossy()
            .starts_with(prefix.as_ref())
            && fs::read(entry.path())
                .is_ok_and(|bytes| bytes.windows(needle.len()).any(|window| window == needle))
    })
}

#[test]
fn encrypted_credentials_persist_without_plaintext_and_handles_are_ephemeral() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("credentials.sqlite3");
    let mut vault =
        CredentialVault::create_with_key(&path, VaultMasterKey::from_bytes([0x11; 32])).unwrap();
    let record = vault
        .put(
            "github.com",
            "repository automation",
            &material("owner@example.invalid", "correct-horse-battery-staple"),
            1_000,
        )
        .unwrap();
    let handle = vault
        .issue_handle(
            record.credential_id,
            "browser.playwright",
            "github.login",
            1_100,
            2_100,
            1,
        )
        .unwrap();
    assert_material(
        &vault
            .resolve(
                handle.handle_id,
                "browser.playwright",
                "github.login",
                1_200,
            )
            .unwrap(),
        "owner@example.invalid",
        "correct-horse-battery-staple",
    );
    assert!(matches!(
        vault.resolve(
            handle.handle_id,
            "browser.playwright",
            "github.login",
            1_300
        ),
        Err(VaultError::HandleExhausted)
    ));
    drop(vault);

    assert!(!file_tree_contains(&path, b"owner@example.invalid"));
    assert!(!file_tree_contains(&path, b"correct-horse-battery-staple"));

    let mut reopened =
        CredentialVault::open_with_key(&path, VaultMasterKey::from_bytes([0x11; 32])).unwrap();
    let listed = reopened.list().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0], record);
    assert!(matches!(
        reopened.resolve(
            handle.handle_id,
            "browser.playwright",
            "github.login",
            1_300
        ),
        Err(VaultError::HandleNotFound)
    ));
}

#[test]
fn known_handle_metadata_does_not_consume_or_reactivate_handles() {
    let directory=tempfile::tempdir().unwrap();
    let path=directory.path().join("credentials.sqlite3");
    let mut vault=CredentialVault::create_with_key(&path,VaultMasterKey::from_bytes([0x62;32])).unwrap();
    let record=vault.put("example.invalid","private short-reference fixture",&material("fixture","synthetic-secret"),100).unwrap();
    let handle=vault.issue_handle(record.credential_id,"browser","browser.fill",200,500,1).unwrap();
    assert_eq!(vault.known_handle_ids(),vec![handle.handle_id]);
    assert_eq!(vault.known_handle_ids(),vec![handle.handle_id]);
    assert!(matches!(vault.resolve(handle.handle_id,"other","browser.fill",250),Err(VaultError::HandleScopeMismatch)));
    assert!(matches!(vault.resolve(handle.handle_id,"browser","browser.fill",501),Err(VaultError::HandleExpired)));
    assert_material(&vault.resolve(handle.handle_id,"browser","browser.fill",250).unwrap(),"fixture","synthetic-secret");
    assert_eq!(vault.known_handle_ids(),vec![handle.handle_id]);
    assert!(matches!(vault.resolve(handle.handle_id,"browser","browser.fill",251),Err(VaultError::HandleExhausted)));
    vault.revoke_handle(handle.handle_id).unwrap();
    assert_eq!(vault.known_handle_ids(),vec![handle.handle_id]);
    assert!(vault.resolve(handle.handle_id,"browser","browser.fill",252).is_err());
    vault.revoke(record.credential_id,record.version,300).unwrap();
    assert_eq!(vault.list().unwrap()[0].status,CredentialStatus::Revoked);
    drop(vault);
    let reopened=CredentialVault::open_with_key(path,VaultMasterKey::from_bytes([0x62;32])).unwrap();
    assert!(reopened.known_handle_ids().is_empty());
}

#[test]
fn failed_scope_and_time_checks_do_not_consume_a_handle() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("credentials.sqlite3");
    let mut vault =
        CredentialVault::create_with_key(&path, VaultMasterKey::from_bytes([0x22; 32])).unwrap();
    let record = vault
        .put(
            "example.com",
            "account login",
            &material("owner", "secret"),
            100,
        )
        .unwrap();
    let handle = vault
        .issue_handle(
            record.credential_id,
            "browser",
            "account.login",
            200,
            500,
            1,
        )
        .unwrap();

    assert!(matches!(
        vault.resolve(handle.handle_id, "terminal", "account.login", 250),
        Err(VaultError::HandleScopeMismatch)
    ));
    assert!(matches!(
        vault.resolve(handle.handle_id, "browser", "account.login", 199),
        Err(VaultError::HandleExpired)
    ));
    assert_material(
        &vault
            .resolve(handle.handle_id, "browser", "account.login", 250)
            .unwrap(),
        "owner",
        "secret",
    );
    assert!(matches!(
        vault.resolve(handle.handle_id, "browser", "account.login", 251),
        Err(VaultError::HandleExhausted)
    ));
}

#[test]
fn missing_field_does_not_consume_a_handle_before_exact_field_resolution() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("credentials.sqlite3");
    let mut vault =
        CredentialVault::create_with_key(&path, VaultMasterKey::from_bytes([0x2A; 32])).unwrap();
    let record = vault
        .put(
            "example.com",
            "account login",
            &material("owner", "secret"),
            100,
        )
        .unwrap();
    let handle = vault
        .issue_handle(
            record.credential_id,
            "browser",
            "account.login",
            200,
            500,
            1,
        )
        .unwrap();

    assert!(matches!(
        vault.resolve_field(handle.handle_id, "browser", "account.login", "missing", 250),
        Err(VaultError::CredentialFieldNotFound)
    ));
    assert_eq!(
        vault
            .resolve_field(
                handle.handle_id,
                "browser",
                "account.login",
                "password",
                251
            )
            .unwrap()
            .expose(),
        b"secret"
    );
    assert!(matches!(
        vault.resolve_field(
            handle.handle_id,
            "browser",
            "account.login",
            "password",
            252
        ),
        Err(VaultError::HandleExhausted)
    ));
}

#[test]
fn scoped_handle_can_read_then_atomically_rotate_one_existing_field() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("credentials.sqlite3");
    let mut vault =
        CredentialVault::create_with_key(&path, VaultMasterKey::from_bytes([0x2B; 32])).unwrap();
    let record = vault
        .put(
            "browser-state",
            "persistent browser context",
            &material("owner", "state-v1"),
            100,
        )
        .unwrap();
    let handle = vault
        .issue_handle(
            record.credential_id,
            "browser",
            "browser.state",
            200,
            1_000,
            2,
        )
        .unwrap();
    assert_eq!(
        vault
            .resolve_field(
                handle.handle_id,
                "browser",
                "browser.state",
                "password",
                250
            )
            .unwrap()
            .expose(),
        b"state-v1"
    );
    let rotated = vault
        .replace_field(
            handle.handle_id,
            "browser",
            "browser.state",
            "password",
            SecretValue::new(b"state-v2".to_vec()).unwrap(),
            300,
        )
        .unwrap();
    assert_eq!(rotated.version, 2);
    assert!(matches!(
        vault.replace_field(
            handle.handle_id,
            "browser",
            "browser.state",
            "password",
            SecretValue::new(b"state-v3".to_vec()).unwrap(),
            301
        ),
        Err(VaultError::HandleExhausted)
    ));
    let new_handle = vault
        .issue_handle(
            record.credential_id,
            "browser",
            "browser.state",
            400,
            1_000,
            1,
        )
        .unwrap();
    assert_eq!(
        vault
            .resolve_field(
                new_handle.handle_id,
                "browser",
                "browser.state",
                "password",
                450
            )
            .unwrap()
            .expose(),
        b"state-v2"
    );
}

#[test]
fn rotation_and_revocation_invalidate_existing_handles() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("credentials.sqlite3");
    let mut vault =
        CredentialVault::create_with_key(&path, VaultMasterKey::from_bytes([0x33; 32])).unwrap();
    let first = vault
        .put(
            "example.com",
            "account login",
            &material("owner", "old-secret"),
            100,
        )
        .unwrap();
    let old_handle = vault
        .issue_handle(
            first.credential_id,
            "browser",
            "account.login",
            200,
            2_000,
            2,
        )
        .unwrap();
    let second = vault
        .replace(
            first.credential_id,
            1,
            "example.com",
            "account login",
            &material("owner", "new-secret"),
            300,
        )
        .unwrap();
    assert_eq!(second.version, 2);
    assert!(matches!(
        vault.resolve(old_handle.handle_id, "browser", "account.login", 350),
        Err(VaultError::CredentialChanged)
    ));

    let new_handle = vault
        .issue_handle(
            second.credential_id,
            "browser",
            "account.login",
            400,
            2_000,
            2,
        )
        .unwrap();
    assert_material(
        &vault
            .resolve(new_handle.handle_id, "browser", "account.login", 450)
            .unwrap(),
        "owner",
        "new-secret",
    );
    vault.revoke(second.credential_id, 2, 500).unwrap();
    assert!(matches!(
        vault.resolve(new_handle.handle_id, "browser", "account.login", 550),
        Err(VaultError::CredentialRevoked)
    ));
    let listed = vault.list().unwrap();
    assert_eq!(listed[0].status, CredentialStatus::Revoked);
}

#[test]
fn explicit_handle_revocation_is_immediate() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("credentials.sqlite3");
    let mut vault =
        CredentialVault::create_with_key(&path, VaultMasterKey::from_bytes([0x44; 32])).unwrap();
    let record = vault
        .put(
            "example.com",
            "API access",
            &material("owner", "api-secret"),
            100,
        )
        .unwrap();
    let handle = vault
        .issue_handle(record.credential_id, "http", "api.call", 200, 1_000, 3)
        .unwrap();
    vault.revoke_handle(handle.handle_id).unwrap();
    assert!(matches!(
        vault.resolve(handle.handle_id, "http", "api.call", 300),
        Err(VaultError::HandleNotFound)
    ));
}

#[test]
fn controller_credential_mutations_are_atomic_replayable_and_intent_bound() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("credentials.sqlite3");
    let key = VaultMasterKey::from_bytes([0x4A; 32]);
    let create_action = ActionId::new();
    let create_arguments = Sha256Digest::hash(b"exact create arguments");
    let mut vault = CredentialVault::create_with_key(&path, key).unwrap();
    let (created, disposition) = vault
        .put_once(
            create_action,
            create_arguments,
            "example.com",
            "controller-owned account",
            &material("owner", "generated-secret"),
            1_000,
        )
        .unwrap();
    assert_eq!(disposition, CredentialOperationDisposition::Executed);
    let operation = vault.completed_operation(create_action).unwrap().unwrap();
    assert_eq!(operation.kind, CredentialOperationKind::Generate);
    assert_eq!(operation.arguments_sha256, create_arguments);
    assert_eq!(operation.credential_id, created.credential_id);
    assert_eq!(operation.credential_version, 1);
    drop(vault);

    let mut reopened =
        CredentialVault::open_with_key(&path, VaultMasterKey::from_bytes([0x4A; 32])).unwrap();
    let (replayed, disposition) = reopened
        .put_once(
            create_action,
            create_arguments,
            "example.com",
            "controller-owned account",
            &material("different", "must-not-replace-retained-secret"),
            1_000,
        )
        .unwrap();
    assert_eq!(disposition, CredentialOperationDisposition::Replayed);
    assert_eq!(replayed, created);
    assert!(matches!(
        reopened.put_once(
            create_action,
            Sha256Digest::hash(b"changed arguments"),
            "example.com",
            "controller-owned account",
            &material("owner", "duplicate-secret"),
            1_000,
        ),
        Err(VaultError::CredentialOperationConflict)
    ));
    assert_eq!(reopened.list().unwrap().len(), 1);

    let revoke_action = ActionId::new();
    let revoke_arguments = Sha256Digest::hash(b"exact revoke arguments");
    assert_eq!(
        reopened
            .revoke_once(
                revoke_action,
                revoke_arguments,
                created.credential_id,
                created.version,
                2_000,
            )
            .unwrap(),
        CredentialOperationDisposition::Executed
    );
    drop(reopened);

    let mut reopened =
        CredentialVault::open_with_key(&path, VaultMasterKey::from_bytes([0x4A; 32])).unwrap();
    assert_eq!(
        reopened
            .revoke_once(
                revoke_action,
                revoke_arguments,
                created.credential_id,
                created.version,
                2_000,
            )
            .unwrap(),
        CredentialOperationDisposition::Replayed
    );
    assert_eq!(
        reopened.list().unwrap()[0].status,
        CredentialStatus::Revoked
    );
    drop(reopened);

    let connection = Connection::open(&path).unwrap();
    assert!(
        connection
            .execute(
                "UPDATE credential_operations SET completed_at_ms = completed_at_ms + 1",
                [],
            )
            .is_err()
    );
    assert!(
        connection
            .execute("DELETE FROM credential_operations", [])
            .is_err()
    );
}

#[test]
fn wrong_keys_and_passphrases_are_rejected() {
    let directory = tempfile::tempdir().unwrap();
    let keyed_path = directory.path().join("keyed.sqlite3");
    drop(
        CredentialVault::create_with_key(&keyed_path, VaultMasterKey::from_bytes([0x55; 32]))
            .unwrap(),
    );
    assert!(matches!(
        CredentialVault::open_with_key(&keyed_path, VaultMasterKey::from_bytes([0x56; 32])),
        Err(VaultError::WrongKey)
    ));

    let passphrase_path = directory.path().join("passphrase.sqlite3");
    let passphrase = SecretValue::new(b"long-owner-passphrase".to_vec()).unwrap();
    drop(CredentialVault::create_with_passphrase(&passphrase_path, &passphrase).unwrap());
    drop(CredentialVault::open_with_passphrase(&passphrase_path, &passphrase).unwrap());
    let wrong = SecretValue::new(b"not-the-passphrase".to_vec()).unwrap();
    assert!(matches!(
        CredentialVault::open_with_passphrase(&passphrase_path, &wrong),
        Err(VaultError::WrongKey)
    ));
}

#[test]
fn credential_versions_are_immutable_in_sqlite() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("credentials.sqlite3");
    let mut vault =
        CredentialVault::create_with_key(&path, VaultMasterKey::from_bytes([0x66; 32])).unwrap();
    let record = vault
        .put(
            "example.com",
            "account login",
            &material("owner", "secret"),
            100,
        )
        .unwrap();
    drop(vault);

    let connection = Connection::open(&path).unwrap();
    assert!(
        connection
            .execute(
                "UPDATE credential_versions SET purpose = 'changed' WHERE credential_id = ?1",
                [record.credential_id.to_string()]
            )
            .is_err()
    );
    assert!(
        connection
            .execute(
                "DELETE FROM credential_versions WHERE credential_id = ?1",
                [record.credential_id.to_string()]
            )
            .is_err()
    );
}

#[test]
fn authenticated_metadata_tampering_is_detected() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("credentials.sqlite3");
    let mut vault =
        CredentialVault::create_with_key(&path, VaultMasterKey::from_bytes([0x77; 32])).unwrap();
    let record = vault
        .put(
            "example.com",
            "account login",
            &material("owner", "secret"),
            100,
        )
        .unwrap();
    drop(vault);

    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch("DROP TRIGGER credential_versions_no_update;")
        .unwrap();
    connection
        .execute(
            "UPDATE credential_versions SET purpose = 'forged purpose'
             WHERE credential_id = ?1 AND version = ?2",
            params![record.credential_id.to_string(), 1_i64],
        )
        .unwrap();
    drop(connection);

    let mut reopened =
        CredentialVault::open_with_key(&path, VaultMasterKey::from_bytes([0x77; 32])).unwrap();
    let handle = reopened
        .issue_handle(
            record.credential_id,
            "browser",
            "account.login",
            200,
            1_000,
            1,
        )
        .unwrap();
    assert!(matches!(
        reopened.resolve(handle.handle_id, "browser", "account.login", 300),
        Err(VaultError::InvalidCiphertext)
    ));
}

#[test]
fn secret_debug_output_is_redacted_and_unix_file_is_private() {
    let secret_text = "never-print-this-secret";
    let secret = SecretValue::new(secret_text.as_bytes().to_vec()).unwrap();
    assert!(!format!("{secret:?}").contains(secret_text));
    let material = CredentialMaterial::new(BTreeMap::from([("token".to_owned(), secret)])).unwrap();
    assert!(!format!("{material:?}").contains(secret_text));
    assert_eq!(
        format!("{:?}", VaultMasterKey::from_bytes([0x88; 32])),
        "VaultMasterKey([REDACTED])"
    );

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("credentials.sqlite3");
    drop(CredentialVault::create_with_key(&path, VaultMasterKey::from_bytes([0x88; 32])).unwrap());
      assert!(local_ai_host::private_fs::is_private(&path).unwrap());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
