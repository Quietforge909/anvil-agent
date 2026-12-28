#![cfg(any(target_os = "linux", target_os = "windows"))]

use local_ai_core::Sha256Digest;
use local_ai_vault::{MasterKeyProviderError, SystemKeyringMasterKeyProvider};

#[test]
#[ignore = "requires the native OS keyring; performs a read-only unique missing-entry lookup"]
fn live_native_keyring_is_reachable_without_initializing_a_missing_existing_vault_key() {
    let nonce = uuid::Uuid::now_v7();
    let platform_identity_sha256 = Sha256Digest::hash(nonce.as_bytes());
    let result = SystemKeyringMasterKeyProvider::load_or_initialize(platform_identity_sha256, true);
    assert!(
        matches!(result, Err(MasterKeyProviderError::MissingForExistingVault)),
        "read-only missing-entry lookup returned {result:?}"
    );
}
