//! Opaque native owner/group/DACL evidence for Windows directory publication.
//! SACL auditing/integrity labels are explicitly outside this evidence format.
use super::*;
use local_ai_host::{
    filesystem::{Root, file_state},
    private_fs,
};
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct SecurityEntry {
    directory: bool,
    descriptor_sha256: Sha256Digest,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct SecurityManifest {
    version: u16,
    platform: String,
    includes_sacl: bool,
    snapshot_sha256: Sha256Digest,
    entries: BTreeMap<String, SecurityEntry>,
}
fn expected_paths(snapshot: &RepositorySnapshot) -> BTreeMap<String, bool> {
    let mut paths = BTreeMap::from([(".".into(), true)]);
    for path in snapshot.directories().keys() {
        paths.insert(path.clone(), true);
    }
    for file in snapshot.files() {
        paths.insert(file.path.clone(), false);
    }
    paths
}
fn observe(
    root: &Path,
    snapshot: &RepositorySnapshot,
    evidence: &EvidenceStore,
) -> Result<SecurityManifest, WorkspacePublicationError> {
    let custody = Root::open(root)?;
    let root_id = custody.identity()?;
    let mut entries = BTreeMap::new();
    for (path, directory) in expected_paths(snapshot) {
        let target = if path == "." {
            root.to_path_buf()
        } else {
            crate::ProjectPath::parse(&path).map_err(std::io::Error::other)?;
            root.join(&path)
        };
        let file = private_fs::open_security_file(&target, false)?;
        let before = file_state(&file)?;
        if file.metadata()?.is_dir() != directory || (!directory && !file.metadata()?.is_file()) {
            return Err(WorkspacePublicationError::DestinationChanged);
        }
        let descriptor = private_fs::capture_security_descriptor(&file)?;
        let after = file_state(&file)?;
        if before != after {
            return Err(WorkspacePublicationError::DestinationChanged);
        }
        let retained = evidence.put_bytes(&descriptor)?;
        entries.insert(
            path,
            SecurityEntry {
                directory,
                descriptor_sha256: retained.sha256,
            },
        );
    }
    if custody.identity()?.device != root_id.device || custody.identity()?.inode != root_id.inode {
        return Err(WorkspacePublicationError::DestinationChanged);
    }
    Ok(SecurityManifest {
        version: 1,
        platform: "windows_owner_group_dacl".into(),
        includes_sacl: false,
        snapshot_sha256: snapshot.sha256(),
        entries,
    })
}
fn load(
    evidence: &EvidenceStore,
    sha: Sha256Digest,
    snapshot: &RepositorySnapshot,
) -> Result<SecurityManifest, WorkspacePublicationError> {
    let retained = evidence.verify(sha)?;
    let bytes = evidence.read_verified(sha, retained.bytes, MAX_MANIFEST_BYTES)?;
    let manifest: SecurityManifest = serde_json::from_slice(&bytes)?;
    let actual = manifest
        .entries
        .iter()
        .map(|(p, e)| (p.clone(), e.directory))
        .collect::<BTreeMap<_, _>>();
    if manifest.version != 1
        || manifest.platform != "windows_owner_group_dacl"
        || manifest.includes_sacl
        || manifest.snapshot_sha256 != snapshot.sha256()
        || actual != expected_paths(snapshot)
    {
        return Err(WorkspacePublicationError::IntegrityMismatch);
    }
    Ok(manifest)
}
pub(super) fn capture(
    root: &Path,
    snapshot: &RepositorySnapshot,
    evidence: &EvidenceStore,
) -> Result<Sha256Digest, WorkspacePublicationError> {
    let first = observe(root, snapshot, evidence)?;
    let second = observe(root, snapshot, evidence)?;
    if first != second {
        return Err(WorkspacePublicationError::DestinationChanged);
    }
    let bytes = serde_json::to_vec(&first)?;
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(WorkspacePublicationError::ManifestTooLarge);
    }
    Ok(evidence.put_bytes(&bytes)?.sha256)
}
pub(super) fn verify(
    root: &Path,
    snapshot: &RepositorySnapshot,
    evidence: &EvidenceStore,
    sha: Sha256Digest,
) -> Result<(), WorkspacePublicationError> {
    let expected = load(evidence, sha, snapshot)?;
    if observe(root, snapshot, evidence)? != expected
        || observe(root, snapshot, evidence)? != expected
    {
        return Err(WorkspacePublicationError::DestinationChanged);
    }
    Ok(())
}
fn descriptor(
    evidence: &EvidenceStore,
    entry: &SecurityEntry,
) -> Result<Vec<u8>, WorkspacePublicationError> {
    let retained = evidence.verify(entry.descriptor_sha256)?;
    Ok(evidence.read_verified(entry.descriptor_sha256, retained.bytes, 1024 * 1024)?)
}
fn restore(
    path: &Path,
    entry: &SecurityEntry,
    evidence: &EvidenceStore,
) -> Result<(), WorkspacePublicationError> {
    let file = private_fs::open_security_file(path, true)?;
    private_fs::apply_security_descriptor(&file, &descriptor(evidence, entry)?)?;
    Ok(())
}
/// Restore existing-path descriptors before writing content/creating descendants;
/// genuinely new paths use normal native creation under the restored parent.
/// All effects remain in the staged image; a permission failure cannot alter live.
pub(super) fn materialize(
    root: &Path,
    preimage: &RepositorySnapshot,
    postimage: &RepositorySnapshot,
    evidence: &EvidenceStore,
    pre_security: Sha256Digest,
    profile: &WorkspacePublicationProfile,
) -> Result<Sha256Digest, WorkspacePublicationError> {
    let custody = Root::open(root)?;
    let root = custody.path();
    let old = load(evidence, pre_security, preimage)?;
    restore(
        root,
        old.entries
            .get(".")
            .ok_or(WorkspacePublicationError::IntegrityMismatch)?,
        evidence,
    )?;
    for path in postimage.directories().keys() {
        crate::ProjectPath::parse(path).map_err(std::io::Error::other)?;
        let target = root.join(path);
        let parent = Root::open(
            target
                .parent()
                .ok_or(WorkspacePublicationError::InvalidDestination)?,
        )?;
        if parent.path()
            != target
                .parent()
                .ok_or(WorkspacePublicationError::InvalidDestination)?
        {
            return Err(WorkspacePublicationError::DestinationChanged);
        }
        let child = private_fs::create_inheriting_child(
            &parent,
            target
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or(WorkspacePublicationError::InvalidDestination)?,
            true,
        )?;
        drop(child);
        if let Some(entry) = old.entries.get(path).filter(|entry| entry.directory) {
            restore(&target, entry, evidence)?;
        }
    }
    for file in postimage.files() {
        crate::ProjectPath::parse(&file.path).map_err(std::io::Error::other)?;
        let target = root.join(&file.path);
        let parent = Root::open(
            target
                .parent()
                .ok_or(WorkspacePublicationError::InvalidDestination)?,
        )?;
        if parent.path()
            != target
                .parent()
                .ok_or(WorkspacePublicationError::InvalidDestination)?
        {
            return Err(WorkspacePublicationError::DestinationChanged);
        }
        let mut output = private_fs::create_inheriting_child(
            &parent,
            target
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or(WorkspacePublicationError::InvalidDestination)?,
            false,
        )?;
        if let Some(entry) = old.entries.get(&file.path).filter(|entry| !entry.directory) {
            restore(&target, entry, evidence)?;
        }
        let bytes =
            evidence.read_verified(file.content_sha256, file.bytes, profile.maximum_file_bytes)?;
        output.write_all(&bytes)?;
        output.sync_all()?;
        let mut permissions = output.metadata()?.permissions();
        permissions.set_readonly(file.mode & 0o222 == 0);
        output.set_permissions(permissions)?;
    }
    sync_directory(root)?;
    capture(root, postimage, evidence)
}

const POST_SECURITY_FILE: &str = "windows-postimage-security.json";
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct PostimageSecurity {
    version: u16,
    intent_sha256: Sha256Digest,
    postimage_sha256: Sha256Digest,
    preimage_security_sha256: Sha256Digest,
    postimage_security_sha256: Sha256Digest,
    staged_path: PathBuf,
    staged_identity: DirectoryIdentity,
    integrity_sha256: Sha256Digest,
}
impl ZeroIntegrity for PostimageSecurity {
    fn zero_integrity(&mut self) {
        self.integrity_sha256 = zero_digest();
    }
}
fn post_record(
    intent: &WorkspacePublicationIntent,
    postimage: &RepositorySnapshot,
) -> Result<PostimageSecurity, WorkspacePublicationError> {
    let record = load_record::<PostimageSecurity>(&intent.entry_path.join(POST_SECURITY_FILE))?;
    let parent = intent
        .destination
        .parent()
        .ok_or(WorkspacePublicationError::InvalidDestination)?;
    if record.version != 1
        || record.intent_sha256 != digest_json(intent)?
        || record.postimage_sha256 != postimage.sha256()
        || Some(record.preimage_security_sha256) != intent.native_preimage_security_sha256
        || record.staged_path.parent() != Some(parent)
        || record.integrity_sha256 != record_digest(&record)?
    {
        return Err(WorkspacePublicationError::IntegrityMismatch);
    }
    Ok(record)
}
pub(super) fn post_reference(
    intent: &WorkspacePublicationIntent,
    postimage: &RepositorySnapshot,
    identity: DirectoryIdentity,
) -> Result<Sha256Digest, WorkspacePublicationError> {
    let record = post_record(intent, postimage)?;
    if record.staged_identity != identity {
        return Err(WorkspacePublicationError::IntegrityMismatch);
    }
    Ok(record.postimage_security_sha256)
}
/// The security-ready record precedes namespace publication so a restart cannot
/// bless a byte-identical image whose permissions changed after materialization.
pub(super) fn prepare_postimage(
    intent: &WorkspacePublicationIntent,
    preimage: &RepositorySnapshot,
    postimage: &RepositorySnapshot,
    evidence: &EvidenceStore,
    profile: &WorkspacePublicationProfile,
) -> Result<DirectoryIdentity, WorkspacePublicationError> {
    let pre_security = intent
        .native_preimage_security_sha256
        .ok_or(WorkspacePublicationError::IntegrityMismatch)?;
    verify(&intent.destination, preimage, evidence, pre_security)?;
    let parent = intent
        .destination
        .parent()
        .ok_or(WorkspacePublicationError::InvalidDestination)?;
    let _parent = Root::open(parent)?;
    let path = intent.entry_path.join(POST_SECURITY_FILE);
    if !path_entry_exists(&path)? {
        if path_entry_exists(&intent.rollback_path)? {
            return Err(WorkspacePublicationError::RollbackPathConflict);
        }
        let staging = Builder::new()
            .prefix(".local-ai-publication-staging-")
            .tempdir_in(parent)?;
        private_fs::restrict(staging.path())?;
        let post_security = materialize(
            staging.path(),
            preimage,
            postimage,
            evidence,
            pre_security,
            profile,
        )?;
        capture_exact_twice(staging.path(), evidence, postimage, profile)?;
        verify(staging.path(), postimage, evidence, post_security)?;
        let staged_identity = directory_identity(staging.path())?;
        let staged_path = staging.keep().canonicalize()?;
        let mut record = PostimageSecurity {
            version: 1,
            intent_sha256: digest_json(intent)?,
            postimage_sha256: postimage.sha256(),
            preimage_security_sha256: pre_security,
            postimage_security_sha256: post_security,
            staged_path,
            staged_identity,
            integrity_sha256: zero_digest(),
        };
        record.integrity_sha256 = record_digest(&record)?;
        write_record_once(&path, &serde_json::to_vec(&record)?)?;
    }
    let record = post_record(intent, postimage)?;
    if path_entry_exists(&intent.rollback_path)? {
        if directory_identity(&intent.rollback_path)? != record.staged_identity {
            return Err(WorkspacePublicationError::AmbiguousPublication);
        }
    } else {
        if directory_identity(&record.staged_path)? != record.staged_identity {
            return Err(WorkspacePublicationError::AmbiguousPublication);
        }
        capture_exact_twice(&record.staged_path, evidence, postimage, profile)?;
        verify(
            &record.staged_path,
            postimage,
            evidence,
            record.postimage_security_sha256,
        )?;
        verify(&intent.destination, preimage, evidence, pre_security)?;
        super::super::native_io::rename_no_replace(&record.staged_path, &intent.rollback_path)?;
        sync_directory(parent)?;
    }
    capture_exact_twice(&intent.rollback_path, evidence, postimage, profile)?;
    verify(
        &intent.rollback_path,
        postimage,
        evidence,
        record.postimage_security_sha256,
    )?;
    Ok(record.staged_identity)
}
pub(super) fn verify_pair(
    evidence: &EvidenceStore,
    intent: &WorkspacePublicationIntent,
    prepared: &WorkspacePublicationPrepared,
    preimage: &RepositorySnapshot,
    postimage: &RepositorySnapshot,
    old_path: &Path,
    new_path: &Path,
) -> Result<(), WorkspacePublicationError> {
    let pre = intent
        .native_preimage_security_sha256
        .ok_or(WorkspacePublicationError::IntegrityMismatch)?;
    let post = prepared
        .native_postimage_security_sha256
        .ok_or(WorkspacePublicationError::IntegrityMismatch)?;
    if post_reference(intent, postimage, prepared.rollback_identity)? != post {
        return Err(WorkspacePublicationError::IntegrityMismatch);
    }
    verify(old_path, preimage, evidence, pre)?;
    verify(new_path, postimage, evidence, post)
}
