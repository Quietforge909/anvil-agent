//! Durable encrypted credentials and short-lived model-visible handles.

mod crypto;
mod master_key;
mod private_file;
mod staged;
mod store;
mod types;

pub use crypto::{PassphraseKdf, VaultMasterKey, derive_master_key};
pub use master_key::{
    MasterKeyDisposition, MasterKeyProviderError, MasterKeyProviderReceipt, MasterKeyResolution,
    OwnerPrivateFileMasterKeyProvider, SystemKeyringMasterKeyProvider,
};
pub use store::CredentialVault;
pub use types::{
    CredentialHandle, CredentialImportDisposition, CredentialImportReceipt, CredentialMaterial,
    CredentialOperationDisposition, CredentialOperationKind, CredentialOperationReceipt,
    CredentialRecord, CredentialStatus, SecretValue, StagedCredentialImportProfile, VaultError,
};
