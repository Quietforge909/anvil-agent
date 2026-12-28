mod support;

use local_ai_core::Sha256Digest;
use local_ai_vault::{
    CredentialVault, MasterKeyDisposition, MasterKeyProviderError,
    OwnerPrivateFileMasterKeyProvider,
};
use std::{
    fs,
    io::Write as _,
    path::Path,
};

fn private_directory(path: &Path) {
    local_ai_host::private_fs::create_directory(path).expect("create private directory");
}

fn platform_identity() -> Sha256Digest {
    Sha256Digest::hash(b"owner-private-master-key-platform-fixture")
}

#[test]
fn owner_private_file_initializes_once_and_reloads_exact_key() {
    let root = tempfile::tempdir().expect("temporary root");
    let key_directory = root.path().join("keys");
    private_directory(&key_directory);
    let key_path = key_directory.join("vault-master-key.bin");

    let created = OwnerPrivateFileMasterKeyProvider::load_or_initialize(
        platform_identity(),
        &key_path,
        false,
    )
    .expect("initialize owner-private key");
    assert_eq!(created.disposition, MasterKeyDisposition::Created);
    created.receipt.verify().expect("verify provider receipt");
    assert_eq!(
        created.receipt,
        OwnerPrivateFileMasterKeyProvider::receipt(platform_identity(), &key_path)
            .expect("derive the same receipt")
    );
    let metadata = fs::symlink_metadata(&key_path).expect("key metadata");
    assert!(metadata.is_file());
    assert!(local_ai_host::private_fs::is_owner_private(&key_path).unwrap());
    assert_eq!(metadata.len(), 32);
    let vault_path = key_directory.join("fixture-vault.sqlite3");
    drop(
        CredentialVault::create_with_key(&vault_path, created.key)
            .expect("create vault with initialized key"),
    );

    let loaded =
        OwnerPrivateFileMasterKeyProvider::load_or_initialize(platform_identity(), &key_path, true)
            .expect("reload owner-private key");
    assert_eq!(loaded.disposition, MasterKeyDisposition::Loaded);
    assert_eq!(loaded.receipt, created.receipt);
    drop(
        CredentialVault::open_with_key(&vault_path, loaded.key)
            .expect("open vault with reloaded exact key"),
    );
}

#[test]
fn missing_key_never_rekeys_an_existing_vault() {
    let root = tempfile::tempdir().expect("temporary root");
    let key_directory = root.path().join("keys");
    private_directory(&key_directory);
    let key_path = key_directory.join("vault-master-key.bin");

    assert_eq!(
        OwnerPrivateFileMasterKeyProvider::load_or_initialize(
            platform_identity(),
            &key_path,
            true,
        )
        .expect_err("missing key must fail"),
        MasterKeyProviderError::MissingForExistingVault
    );
    assert!(!key_path.exists());
}

#[test]
fn interrupted_temporary_file_is_recovered_before_first_publication() {
    let root = tempfile::tempdir().expect("temporary root");
    let key_directory = root.path().join("keys");
    private_directory(&key_directory);
    let key_path = key_directory.join("vault-master-key.bin");
    let temporary = key_directory.join(".vault-master-key.bin.initializing");
    let mut file = local_ai_host::private_fs::create_file(&temporary, false).expect("create interrupted temporary file");
    file.write_all(&[0x41; 7])
        .expect("write interrupted fragment");
    file.sync_all().expect("sync interrupted fragment");

    let resolution = OwnerPrivateFileMasterKeyProvider::load_or_initialize(
        platform_identity(),
        &key_path,
        false,
    )
    .expect("recover and initialize key");
    assert_eq!(resolution.disposition, MasterKeyDisposition::Created);
    assert!(key_path.exists());
    assert!(!temporary.exists());
}

#[test]
fn unsafe_parent_symlink_hardlink_and_path_substitution_fail_closed() {
    let root = tempfile::tempdir().expect("temporary root");
    let unsafe_directory = root.path().join("unsafe");
    fs::create_dir(&unsafe_directory).expect("create unsafe directory");
    support::make_public(&unsafe_directory, 0o755);
    let unsafe_path = unsafe_directory.join("vault-master-key.bin");
    assert_eq!(
        OwnerPrivateFileMasterKeyProvider::receipt(platform_identity(), &unsafe_path)
            .expect_err("world-readable parent must fail"),
        MasterKeyProviderError::UnsafePrivateFile
    );

    let key_directory = root.path().join("keys");
    private_directory(&key_directory);
    let target = key_directory.join("target.bin");
    let mut target_file = local_ai_host::private_fs::create_file(&target, false).expect("create target");
    target_file.write_all(&[0x52; 32]).expect("write target");
    target_file.sync_all().expect("sync target");

    let symlink = key_directory.join("symlink.bin");
    support::excluded_link(&target, &symlink);
    assert_eq!(
        OwnerPrivateFileMasterKeyProvider::load_or_initialize(
            platform_identity(),
            &symlink,
            false,
        )
        .expect_err("symlink must fail"),
        MasterKeyProviderError::UnsafePrivateFile
    );

    let hardlink = key_directory.join("hardlink.bin");
    fs::hard_link(&target, &hardlink).expect("create hardlink");
    assert_eq!(
        OwnerPrivateFileMasterKeyProvider::load_or_initialize(
            platform_identity(),
            &hardlink,
            false,
        )
        .expect_err("hardlink must fail"),
        MasterKeyProviderError::UnsafePrivateFile
    );

    let first_path = key_directory.join("first.bin");
    let second_path = key_directory.join("second.bin");
    let first = OwnerPrivateFileMasterKeyProvider::receipt(platform_identity(), &first_path)
        .expect("first receipt");
    let second = OwnerPrivateFileMasterKeyProvider::receipt(platform_identity(), &second_path)
        .expect("second receipt");
    assert_ne!(first.locator_sha256, second.locator_sha256);
    assert_ne!(first.entry_identity_sha256, second.entry_identity_sha256);
}
