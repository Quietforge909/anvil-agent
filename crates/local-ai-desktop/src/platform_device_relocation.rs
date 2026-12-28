//! Additive authority binding for an explicitly imported, paused device copy.
//! Original platform/owner identities stay byte-for-byte intact.
use super::*;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
const FILE: &str = "device-platform-relocation.json";
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Relocation {
    version: u16,
    destination_root: PathBuf,
    owner_key: PathBuf,
    authorization_sha256: Sha256Digest,
    original_authority_sha256: Sha256Digest,
    original_identity_sha256: Sha256Digest,
    authority: CumulativeOwnerAuthority,
    identity: CumulativePlatformIdentity,
    authentication: Sha256Digest,
}
fn key(path: &Path) -> Result<Vec<u8>, CumulativePlatformError> {
    validate_private_file(path)?;
    let metadata = fs::metadata(path)?;
    if metadata.len() < 32 || metadata.len() > 4096 {
        return Err(CumulativePlatformError::InvalidOwnerAuthority);
    }
    Ok(fs::read(path)?)
}
fn mac(record: &Relocation) -> Result<Sha256Digest, CumulativePlatformError> {
    let mut unsigned = record.clone();
    unsigned.authentication = zero_digest();
    let mut mac = Hmac::<Sha256>::new_from_slice(&key(&record.owner_key)?)
        .map_err(|_| CumulativePlatformError::InvalidOwnerAuthority)?;
    mac.update(b"local-ai.explicit-device-core-relocation.v1\0");
    mac.update(&serde_json::to_vec(&unsigned)?);
    Ok(Sha256Digest::from_bytes(mac.finalize().into_bytes().into()))
}
fn load(root: &Path) -> Result<Option<Relocation>, CumulativePlatformError> {
    let path = root.join(FILE);
    if !path_entry_exists(&path)? {
        return Ok(None);
    }
    let record: Relocation = read_private_json(&path)?;
    if record.version != 1
        || record.destination_root != root
        || record.owner_key
            != root
                .ancestors()
                .nth(4)
                .ok_or(CumulativePlatformError::InvalidOwnerAuthority)?
                .join("device-import-authority.key")
        || record.authentication != mac(&record)?
        || record.original_authority_sha256
            != Sha256Digest::hash(&fs::read(root.join(OWNER_AUTHORITY_FILE))?)
        || record.original_identity_sha256
            != Sha256Digest::hash(&fs::read(root.join(IDENTITY_FILE))?)
    {
        return Err(CumulativePlatformError::InvalidOwnerAuthority);
    }
    verify_owner_authority(&record.authority)?;
    verify_identity(&record.identity)?;
    verify_owner_identity_pair(&record.authority, &record.identity)?;
    Ok(Some(record))
}
pub(super) fn authority(
    root: &Path,
) -> Result<Option<CumulativeOwnerAuthority>, CumulativePlatformError> {
    Ok(load(root)?.map(|r| r.authority))
}
pub(super) fn identity(
    root: &Path,
) -> Result<Option<CumulativePlatformIdentity>, CumulativePlatformError> {
    Ok(load(root)?.map(|r| r.identity))
}
impl CumulativePlatform {
    /// Device-private credential material is never inherited from a task copy.
    /// Keep any copied ciphertext historical and open the destination provider
    /// against one fresh namespace bound to the verified import authorization.
    pub(crate) fn credential_vault_path(&self)->Result<PathBuf,CumulativePlatformError> {
        Ok(match load(&self.profile.state_root)? {
            Some(relocation)=>self.layout.tool_runtime.join(format!("device-credentials-{}.sqlite3",relocation.authorization_sha256)),
            None=>self.layout.tool_runtime.join("credentials.sqlite3"),
        })
    }
    /// Called only by authenticated owner import/session recovery, never a model
    /// tool. The source hashes must reproduce the accepted profile with only its
    /// state-root changed. Task, semantic owner and historical records survive.
    pub(crate) fn authorize_device_state_relocation(
        config: &PlatformConfig,
        source_root: &Path,
        owner_key: &Path,
        authorization: &[u8],
    ) -> Result<(), CumulativePlatformError> {
        let root = config.state.directory.canonicalize()?;
        if owner_key
            != root
                .ancestors()
                .nth(4)
                .ok_or(CumulativePlatformError::InvalidOwnerAuthority)?
                .join("device-import-authority.key")
        {
            return Err(CumulativePlatformError::InvalidOwnerAuthority);
        }
        let mut profile = profile_from_config(config, root.clone());
        profile.owner_monitored = true;
        let mut layout = CumulativePlatformLayout::for_root(&root);
        layout.project_catalogs = root.join("device-project-catalogs");
        if let Some(existing) = load(&root)? {
            if existing.authorization_sha256 != Sha256Digest::hash(authorization) {
                return Err(CumulativePlatformError::InvalidOwnerAuthority);
            }
            verify_owner_authority_binding(
                &existing.authority,
                digest_json(&profile)?,
                digest_json(&layout)?,
                current_os_principal()?,
            )?;
            return Ok(());
        }
        let raw_authority = fs::read(root.join(OWNER_AUTHORITY_FILE))?;
        let raw_identity = fs::read(root.join(IDENTITY_FILE))?;
        let mut authority: CumulativeOwnerAuthority = serde_json::from_slice(&raw_authority)?;
        let mut identity: CumulativePlatformIdentity = serde_json::from_slice(&raw_identity)?;
        verify_owner_authority(&authority)?;
        verify_identity(&identity)?;
        verify_owner_identity_pair(&authority, &identity)?;
        let mut source_profile = profile.clone();
        source_profile.state_root = source_root.to_path_buf();
        let source_layout = CumulativePlatformLayout::for_root(source_root);
        if authority.platform_profile_sha256 != digest_json(&source_profile)?
            || authority.platform_layout_sha256 != digest_json(&source_layout)?
        {
            return Err(CumulativePlatformError::ChangedProfile);
        }
        verify_identity_binding(
            &identity,
            digest_json(&source_profile)?,
            digest_json(&source_layout)?,
        )?;
        authority.platform_profile_sha256 = digest_json(&profile)?;
        authority.platform_layout_sha256 = digest_json(&layout)?;
        #[cfg(windows)]
        {
            authority.owner_sid = current_os_principal()?;
        }
        #[cfg(target_os = "linux")]
        {
            authority.effective_uid = current_os_principal()?;
        }
        authority.integrity_sha256 = owner_authority_digest(&authority)?;
        identity.profile_sha256 = digest_json(&profile)?;
        identity.layout_sha256 = digest_json(&layout)?;
        identity.integrity_sha256 = identity_digest(&identity)?;
        let mut record = Relocation {
            version: 1,
            destination_root: root.clone(),
            owner_key: owner_key.to_path_buf(),
            authorization_sha256: Sha256Digest::hash(authorization),
            original_authority_sha256: Sha256Digest::hash(&raw_authority),
            original_identity_sha256: Sha256Digest::hash(&raw_identity),
            authority,
            identity,
            authentication: zero_digest(),
        };
        record.authentication = mac(&record)?;
        write_new_private_json(&root.join(FILE), &record)?;
        sync_directory(&root)?;
        Ok(())
    }
}
