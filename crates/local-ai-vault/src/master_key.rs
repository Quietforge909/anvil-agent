use crate::VaultMasterKey;
use crate::private_file;
use local_ai_core::Sha256Digest;
use local_ai_host::{filesystem::Root, private_fs};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
};
use thiserror::Error;
use zeroize::Zeroizing;

const RECEIPT_VERSION: u16 = 2;
const KEY_BYTES: usize = 32;
const KEYRING_SERVICE: &str = "local-ai-platform.vault-master-key.v1";
#[cfg(target_os = "linux")]
const SYSTEM_KEYRING_PROVIDER: &str = "freedesktop-secret-service";
const OWNER_PRIVATE_FILE_PROVIDER: &str = "owner-private-file";
const MAX_PRIVATE_KEY_PATH_BYTES: usize = 4 * 1024;

/// Whether this resolution loaded an existing key or created the first key for
/// a platform identity. This is operational state and is not a secret.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MasterKeyDisposition {
    Loaded,
    Created,
}

/// Stable non-secret identity for the operating-system keyring entry. The
/// service/account strings themselves are omitted from ordinary evidence.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MasterKeyProviderReceipt {
    pub version: u16,
    pub provider: String,
    pub platform_identity_sha256: Sha256Digest,
    pub locator_sha256: Sha256Digest,
    pub entry_identity_sha256: Sha256Digest,
}

impl MasterKeyProviderReceipt {
    /// Verify the non-secret receipt without opening the keyring.
    ///
    /// # Errors
    ///
    /// Returns an error when the receipt is not the canonical identity for the
    /// declared platform.
    pub fn verify(&self) -> Result<(), MasterKeyProviderError> {
        let expected = match self.provider.as_str() {
            provider if provider == platform_provider() => {
                system_keyring_receipt(self.platform_identity_sha256)?
            }
            OWNER_PRIVATE_FILE_PROVIDER if self.locator_sha256 != zero_digest() => build_receipt(
                OWNER_PRIVATE_FILE_PROVIDER,
                self.platform_identity_sha256,
                self.locator_sha256,
            )?,
            _ => return Err(MasterKeyProviderError::InvalidReceipt),
        };
        if *self != expected {
            return Err(MasterKeyProviderError::InvalidReceipt);
        }
        Ok(())
    }
}

/// One in-memory master key plus non-secret keyring evidence.
#[derive(Debug)]
pub struct MasterKeyResolution {
    pub key: VaultMasterKey,
    pub receipt: MasterKeyProviderReceipt,
    pub disposition: MasterKeyDisposition,
}

/// Production provider for a platform-bound vault key stored by the native OS
/// credential service. On Linux this is the Freedesktop Secret Service.
pub struct SystemKeyringMasterKeyProvider;

impl SystemKeyringMasterKeyProvider {
    /// Return the deterministic public entry identity without touching the
    /// operating-system credential store.
    ///
    /// # Errors
    ///
    /// Returns an error for a zero platform identity.
    pub fn receipt(
        platform_identity_sha256: Sha256Digest,
    ) -> Result<MasterKeyProviderReceipt, MasterKeyProviderError> {
        system_keyring_receipt(platform_identity_sha256)
    }

    /// Load the exact platform-bound key, or initialize it only when no vault
    /// exists yet. Existing vault bytes with a missing key always fail closed.
    ///
    /// # Errors
    ///
    /// Returns a typed, secret-free error when the OS store is unavailable,
    /// locked, missing, malformed, or does not retain the generated key.
    pub fn load_or_initialize(
        platform_identity_sha256: Sha256Digest,
        vault_exists: bool,
    ) -> Result<MasterKeyResolution, MasterKeyProviderError> {
        let receipt = system_keyring_receipt(platform_identity_sha256)?;
        let account = keyring_account(platform_identity_sha256)?;
        let mut store = SystemKeyringStore::new(KEYRING_SERVICE, &account)?;
        resolve_with_store(&mut store, receipt, vault_exists)
    }
}

/// Development-host provider backed by an explicit owner-private key file.
///
/// This provider is durable across application and host restarts, but it is
/// protected by native ownership and file permissions rather than by a hardware
/// or login-unlocked key store. Its distinct receipt prevents it from being
/// reported as system-keyring custody.
pub struct OwnerPrivateFileMasterKeyProvider;

impl OwnerPrivateFileMasterKeyProvider {
    /// Bind a non-secret receipt to the validated absolute key-file location.
    ///
    /// # Errors
    ///
    /// Returns an error when the platform identity or private location is
    /// invalid.
    pub fn receipt(
        platform_identity_sha256: Sha256Digest,
        path: &Path,
    ) -> Result<MasterKeyProviderReceipt, MasterKeyProviderError> {
        let location = PrivateKeyLocation::validate(path)?;
        private_file_receipt(platform_identity_sha256, &location.path)
    }

    /// Load a platform-bound key, or create it atomically only before the first
    /// vault exists.
    ///
    /// # Errors
    ///
    /// Returns a typed, secret-free error for unsafe paths, contention,
    /// storage failures, missing keys for an existing vault, or malformed key
    /// material.
    pub fn load_or_initialize(
        platform_identity_sha256: Sha256Digest,
        path: &Path,
        vault_exists: bool,
    ) -> Result<MasterKeyResolution, MasterKeyProviderError> {
        let location = PrivateKeyLocation::validate(path)?;
        let receipt = private_file_receipt(platform_identity_sha256, &location.path)?;
        let mut store = OwnerPrivateFileStore::open(location)?;
        resolve_with_store(&mut store, receipt, vault_exists)
    }
}

trait MasterKeyStore {
    fn get(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, MasterKeyProviderError>;
    fn set(&mut self, secret: &[u8]) -> Result<(), MasterKeyProviderError>;
}

struct SystemKeyringStore {
    entry: keyring::Entry,
}

impl SystemKeyringStore {
    fn new(service: &str, account: &str) -> Result<Self, MasterKeyProviderError> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|_| MasterKeyProviderError::StoreUnavailable)?;
        Ok(Self { entry })
    }
}

impl MasterKeyStore for SystemKeyringStore {
    fn get(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, MasterKeyProviderError> {
        match self.entry.get_secret() {
            Ok(secret) => Ok(Some(Zeroizing::new(secret))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err(MasterKeyProviderError::StoreUnavailable),
        }
    }

    fn set(&mut self, secret: &[u8]) -> Result<(), MasterKeyProviderError> {
        self.entry
            .set_secret(secret)
            .map_err(|_| MasterKeyProviderError::StoreUnavailable)
    }
}

struct PrivateKeyLocation {
    path: PathBuf,
    parent_path: PathBuf,
    name: String,
}

impl PrivateKeyLocation {
    fn validate(path: &Path) -> Result<Self, MasterKeyProviderError> {
        if !path.is_absolute()
            || path.as_os_str().as_encoded_bytes().len() > MAX_PRIVATE_KEY_PATH_BYTES
        {
            return Err(MasterKeyProviderError::InvalidPrivateFilePath);
        }
        let parent_path = path
            .parent()
            .ok_or(MasterKeyProviderError::InvalidPrivateFilePath)?
            .to_owned();
        if !std::fs::symlink_metadata(&parent_path)
            .map_err(store_io)?
            .is_dir()
        {
            return Err(MasterKeyProviderError::StoreIo);
        }
        if !local_ai_host::is_canonical_path(&parent_path).map_err(store_io)?
            || !private_fs::is_owner_private(&parent_path).map_err(store_io)?
        {
            return Err(MasterKeyProviderError::UnsafePrivateFile);
        }
        let name = path
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or(MasterKeyProviderError::InvalidPrivateFilePath)?;
        if name.is_empty()
            || name.len() > 180
            || matches!(name, "." | "..")
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(MasterKeyProviderError::InvalidPrivateFilePath);
        }
        Ok(Self {
            path: path.to_owned(),
            parent_path,
            name: name.to_owned(),
        })
    }
}

struct OwnerPrivateFileStore {
    _lock: File,
    parent: Root,
    location: PrivateKeyLocation,
}

impl OwnerPrivateFileStore {
    fn open(location: PrivateKeyLocation) -> Result<Self, MasterKeyProviderError> {
        let parent = Root::open(&location.parent_path).map_err(store_io)?;
        if !private_fs::is_owner_private(parent.path()).map_err(store_io)? {
            return Err(MasterKeyProviderError::UnsafePrivateFile);
        }
        let lock = private_file::lock(&parent, &format!(".{}.lock", location.name))
            .map_err(private_error)?;
        Ok(Self {
            _lock: lock,
            parent,
            location,
        })
    }

    fn read_existing(&self) -> Result<Option<Zeroizing<Vec<u8>>>, MasterKeyProviderError> {
        let (mut file, before) =
            match private_file::open(&self.parent, &self.location.name, KEY_BYTES, KEY_BYTES) {
                Ok(value) => value,
                Err(private_file::Error::Io(error))
                    if error.kind() == std::io::ErrorKind::NotFound =>
                {
                    return Ok(None);
                }
                Err(error) => return Err(private_error(error)),
            };
        let mut bytes = Zeroizing::new(Vec::with_capacity(KEY_BYTES));
        (&mut file)
            .take((KEY_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(store_io)?;
        private_file::verify(&self.parent, &self.location.name, &file, before)
            .map_err(private_error)?;
        if bytes.len() != KEY_BYTES {
            return Err(MasterKeyProviderError::UnsafePrivateFile);
        }
        Ok(Some(bytes))
    }

    fn write_new(&self, secret: &[u8]) -> Result<(), MasterKeyProviderError> {
        if secret.len() != KEY_BYTES {
            return Err(MasterKeyProviderError::InvalidStoredKey);
        }
        let name = format!(".{}.initializing", self.location.name);
        match private_file::open(&self.parent, &name, 0, KEY_BYTES) {
            Ok((file, _)) => {
                drop(file);
                self.parent
                    .remove_child(&name)
                    .map_err(|_| MasterKeyProviderError::StoreIo)?;
                self.parent.sync().map_err(store_io)?;
            }
            Err(private_file::Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            }
            Err(error) => return Err(private_error(error)),
        }
        let mut file = self
            .parent
            .create_private_child(&name, false)
            .map_err(|_| MasterKeyProviderError::StoreIo)?;
        file.write_all(secret).map_err(store_io)?;
        file.sync_all().map_err(store_io)?;
        let (_, snapshot) =
            private_file::open(&self.parent, &name, KEY_BYTES, KEY_BYTES).map_err(private_error)?;
        private_file::verify(&self.parent, &name, &file, snapshot).map_err(private_error)?;
        self.parent
            .rename_child_no_replace(&name, &self.location.name)
            .map_err(|_| MasterKeyProviderError::StoreIo)?;
        self.parent.sync().map_err(store_io)?;
        private_file::open(&self.parent, &self.location.name, KEY_BYTES, KEY_BYTES)
            .map_err(private_error)?;
        Ok(())
    }
}

impl MasterKeyStore for OwnerPrivateFileStore {
    fn get(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, MasterKeyProviderError> {
        self.read_existing()
    }
    fn set(&mut self, secret: &[u8]) -> Result<(), MasterKeyProviderError> {
        self.write_new(secret)
    }
}

fn private_error(error: private_file::Error) -> MasterKeyProviderError {
    match error {
        private_file::Error::Unsafe => MasterKeyProviderError::UnsafePrivateFile,
        private_file::Error::Busy => MasterKeyProviderError::StoreBusy,
        private_file::Error::Io(_) => MasterKeyProviderError::StoreIo,
    }
}

fn resolve_with_store(
    store: &mut impl MasterKeyStore,
    receipt: MasterKeyProviderReceipt,
    vault_exists: bool,
) -> Result<MasterKeyResolution, MasterKeyProviderError> {
    if let Some(secret) = store.get()? {
        return Ok(MasterKeyResolution {
            key: decode_key(&secret)?,
            receipt,
            disposition: MasterKeyDisposition::Loaded,
        });
    }
    if vault_exists {
        return Err(MasterKeyProviderError::MissingForExistingVault);
    }

    let key = VaultMasterKey::generate().map_err(|_| MasterKeyProviderError::EntropyUnavailable)?;
    store.set(key.expose())?;
    let retained = store
        .get()?
        .ok_or(MasterKeyProviderError::StoreVerificationFailed)?;
    if retained.as_slice() != key.expose() {
        return Err(MasterKeyProviderError::StoreVerificationFailed);
    }
    Ok(MasterKeyResolution {
        key,
        receipt,
        disposition: MasterKeyDisposition::Created,
    })
}

fn decode_key(secret: &[u8]) -> Result<VaultMasterKey, MasterKeyProviderError> {
    let bytes: [u8; KEY_BYTES] = secret
        .try_into()
        .map_err(|_| MasterKeyProviderError::InvalidStoredKey)?;
    Ok(VaultMasterKey::from_bytes(bytes))
}

fn system_keyring_receipt(
    platform_identity_sha256: Sha256Digest,
) -> Result<MasterKeyProviderReceipt, MasterKeyProviderError> {
    let account = keyring_account(platform_identity_sha256)?;
    let mut locator = Vec::with_capacity(KEYRING_SERVICE.len() + account.len() + 1);
    locator.extend_from_slice(KEYRING_SERVICE.as_bytes());
    locator.push(0);
    locator.extend_from_slice(account.as_bytes());
    build_receipt(
        platform_provider(),
        platform_identity_sha256,
        Sha256Digest::hash(&locator),
    )
}

fn private_file_receipt(
    platform_identity_sha256: Sha256Digest,
    path: &Path,
) -> Result<MasterKeyProviderReceipt, MasterKeyProviderError> {
    let mut locator = b"local-ai:owner-private-master-key-path:v1\0".to_vec();
    locator.extend_from_slice(path.as_os_str().as_encoded_bytes());
    build_receipt(
        OWNER_PRIVATE_FILE_PROVIDER,
        platform_identity_sha256,
        Sha256Digest::hash(&locator),
    )
}

fn build_receipt(
    provider: &str,
    platform_identity_sha256: Sha256Digest,
    locator_sha256: Sha256Digest,
) -> Result<MasterKeyProviderReceipt, MasterKeyProviderError> {
    if platform_identity_sha256 == zero_digest() || locator_sha256 == zero_digest() {
        return Err(MasterKeyProviderError::InvalidPlatformIdentity);
    }
    let mut identity = b"local-ai:master-key-provider-receipt:v2\0".to_vec();
    identity.extend_from_slice(provider.as_bytes());
    identity.push(0);
    identity.extend_from_slice(platform_identity_sha256.as_bytes());
    identity.extend_from_slice(locator_sha256.as_bytes());
    Ok(MasterKeyProviderReceipt {
        version: RECEIPT_VERSION,
        provider: provider.to_owned(),
        platform_identity_sha256,
        locator_sha256,
        entry_identity_sha256: Sha256Digest::hash(&identity),
    })
}

fn keyring_account(
    platform_identity_sha256: Sha256Digest,
) -> Result<String, MasterKeyProviderError> {
    if platform_identity_sha256 == Sha256Digest::from_bytes([0; 32]) {
        return Err(MasterKeyProviderError::InvalidPlatformIdentity);
    }
    Ok(format!("platform-{platform_identity_sha256}"))
}

const fn platform_provider() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        SYSTEM_KEYRING_PROVIDER
    }
    #[cfg(target_os = "macos")]
    {
        "apple-keychain"
    }
    #[cfg(target_os = "windows")]
    {
        "windows-credential-manager"
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        "unsupported-native-keyring"
    }
}

fn store_io(_: std::io::Error) -> MasterKeyProviderError {
    MasterKeyProviderError::StoreIo
}

fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum MasterKeyProviderError {
    #[error("platform identity is invalid for master-key custody")]
    InvalidPlatformIdentity,
    #[error("master-key provider receipt is invalid")]
    InvalidReceipt,
    #[error("operating-system credential store is unavailable or locked")]
    StoreUnavailable,
    #[error("operating-system master key is missing for an existing vault")]
    MissingForExistingVault,
    #[error("operating-system credential store contains an invalid master key")]
    InvalidStoredKey,
    #[error("operating-system credential store did not retain the generated master key")]
    StoreVerificationFailed,
    #[error("operating-system entropy source could not create a master key")]
    EntropyUnavailable,
    #[error("owner-private master-key path is invalid")]
    InvalidPrivateFilePath,
    #[error("owner-private master-key storage is unsafe")]
    UnsafePrivateFile,
    #[error("master-key storage is busy")]
    StoreBusy,
    #[error("master-key storage operation failed")]
    StoreIo,
}

#[cfg(test)]
mod tests {
    use super::{
        MasterKeyDisposition, MasterKeyProviderError, MasterKeyProviderReceipt, MasterKeyStore,
        resolve_with_store, system_keyring_receipt,
    };
    use local_ai_core::Sha256Digest;
    use zeroize::Zeroizing;

    struct FakeStore {
        secret: Option<Vec<u8>>,
        get_calls: usize,
        set_calls: usize,
        replace_after_set: Option<Vec<u8>>,
    }

    impl FakeStore {
        fn missing() -> Self {
            Self {
                secret: None,
                get_calls: 0,
                set_calls: 0,
                replace_after_set: None,
            }
        }
    }

    impl MasterKeyStore for FakeStore {
        fn get(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, MasterKeyProviderError> {
            self.get_calls += 1;
            Ok(self.secret.clone().map(Zeroizing::new))
        }

        fn set(&mut self, secret: &[u8]) -> Result<(), MasterKeyProviderError> {
            self.set_calls += 1;
            self.secret = Some(
                self.replace_after_set
                    .take()
                    .unwrap_or_else(|| secret.to_vec()),
            );
            Ok(())
        }
    }

    impl FakeStore {
        fn secret(&self) -> Option<&[u8]> {
            self.secret.as_deref()
        }
    }

    fn identity() -> Sha256Digest {
        Sha256Digest::hash(b"platform-master-key-fixture")
    }

    fn receipt() -> MasterKeyProviderReceipt {
        system_keyring_receipt(identity()).expect("provider receipt")
    }

    #[test]
    fn existing_exact_key_is_loaded_without_a_write() {
        let mut store = FakeStore {
            secret: Some(vec![0x31; 32]),
            get_calls: 0,
            set_calls: 0,
            replace_after_set: None,
        };
        let resolution = resolve_with_store(&mut store, receipt(), true).expect("load key");
        assert_eq!(resolution.disposition, MasterKeyDisposition::Loaded);
        assert_eq!(resolution.key.expose(), &[0x31; 32]);
        assert_eq!(store.get_calls, 1);
        assert_eq!(store.set_calls, 0);
        resolution.receipt.verify().expect("verify receipt");
    }

    #[test]
    fn missing_key_never_rekeys_an_existing_vault() {
        let mut store = FakeStore::missing();
        let result = resolve_with_store(&mut store, receipt(), true);
        assert!(matches!(
            result,
            Err(MasterKeyProviderError::MissingForExistingVault)
        ));
        assert_eq!(store.get_calls, 1);
        assert_eq!(store.set_calls, 0);
    }

    #[test]
    fn first_initialization_is_generated_stored_verified_and_reloadable() {
        let mut store = FakeStore::missing();
        let resolution = resolve_with_store(&mut store, receipt(), false).expect("create key");
        assert_eq!(resolution.disposition, MasterKeyDisposition::Created);
        assert_eq!(store.get_calls, 2);
        assert_eq!(store.set_calls, 1);
        assert_eq!(store.secret(), Some(resolution.key.expose().as_slice()));

        let reloaded = resolve_with_store(&mut store, receipt(), true).expect("reload key");
        assert_eq!(reloaded.disposition, MasterKeyDisposition::Loaded);
        assert_eq!(reloaded.key.expose(), resolution.key.expose());
        assert_eq!(store.set_calls, 1);
    }

    #[test]
    fn malformed_or_changed_stored_keys_fail_closed() {
        let mut malformed = FakeStore {
            secret: Some(vec![0x41; 31]),
            get_calls: 0,
            set_calls: 0,
            replace_after_set: None,
        };
        assert!(matches!(
            resolve_with_store(&mut malformed, receipt(), true),
            Err(MasterKeyProviderError::InvalidStoredKey)
        ));

        let mut changed = FakeStore {
            replace_after_set: Some(vec![0x42; 32]),
            ..FakeStore::missing()
        };
        assert!(matches!(
            resolve_with_store(&mut changed, receipt(), false),
            Err(MasterKeyProviderError::StoreVerificationFailed)
        ));
    }

    #[test]
    fn receipt_is_platform_bound_and_zero_identity_is_rejected() {
        let retained = receipt();
        retained.verify().expect("verify receipt");
        let mut altered = retained;
        altered.entry_identity_sha256 = Sha256Digest::hash(b"other-entry");
        assert_eq!(
            altered.verify(),
            Err(MasterKeyProviderError::InvalidReceipt)
        );
        assert!(matches!(
            system_keyring_receipt(Sha256Digest::from_bytes([0; 32])),
            Err(MasterKeyProviderError::InvalidPlatformIdentity)
        ));
    }
}
