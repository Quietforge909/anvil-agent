use crate::promotion_journal::{
    BUNDLE_FILE, INTENT_FILE, create_journal_directory, invalid_data, json_line,
    path_exists_no_follow, publish_new_file, read_bounded_regular_file,
    validate_destination_spelling, validate_existing_journal_directory, validate_new_journal_path,
};
use local_ai_core::{ArtifactManifest, Sha256Digest};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::error::Error;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};

const TRANSPORT_METADATA_JOURNAL_FORMAT_VERSION: u16 = 1;
const TRANSPORT_METADATA_INVENTORY_FORMAT_VERSION: u16 = 1;
const TRANSPORT_METADATA_NAME: &str = ".cache";
const MAX_INVENTORY_ENTRIES: usize = 100_000;
const MAX_INVENTORY_PATH_BYTES: usize = 16 * 1024;
const HASH_BUFFER_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum MetadataIntentStatus {
    Prepared,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct MetadataIntent {
    format_version: u16,
    status: MetadataIntentStatus,
    manifest_sha256: Sha256Digest,
    artifact_root: PathBuf,
    source: PathBuf,
    destination: PathBuf,
    prepared_at_ms: i64,
    artifact_root_device_id: u64,
    artifact_root_inode: u64,
    metadata_root_device_id: u64,
    metadata_root_inode: u64,
    destination_parent_device_id: u64,
    destination_parent_inode: u64,
    inventory_sha256: Sha256Digest,
    file_count: usize,
    directory_count: usize,
    total_bytes: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum MetadataBundleStatus {
    Passed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct DurableMetadataBundle {
    format_version: u16,
    status: MetadataBundleStatus,
    intent_sha256: Sha256Digest,
    inventory: MetadataInventory,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum MetadataEntryKind {
    Directory,
    File,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct MetadataEntry {
    path: String,
    kind: MetadataEntryKind,
    device_id: u64,
    inode: u64,
    link_count: u64,
    mode: u32,
    size_bytes: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<Sha256Digest>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct MetadataInventory {
    format_version: u16,
    root_device_id: u64,
    root_inode: u64,
    root_mode: u32,
    file_count: usize,
    directory_count: usize,
    total_bytes: u64,
    entries: Vec<MetadataEntry>,
}

impl MetadataInventory {
    fn digest(&self) -> Result<Sha256Digest, serde_json::Error> {
        Ok(Sha256Digest::hash(&serde_json::to_vec(self)?))
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct MetadataJournalSummary {
    status: &'static str,
    receipt_directory: PathBuf,
    intent: PathBuf,
    intent_sha256: Sha256Digest,
    bundle: PathBuf,
    bundle_sha256: Sha256Digest,
    manifest_sha256: Sha256Digest,
    artifact_root: PathBuf,
    source: PathBuf,
    destination: PathBuf,
    inventory_sha256: Sha256Digest,
    file_count: usize,
    directory_count: usize,
    total_bytes: u64,
}

pub(crate) fn detach_with_journal(
    manifest_path: &Path,
    artifact_root: &Path,
    destination: &Path,
    receipt_directory: &Path,
    prepared_at_ms: i64,
) -> Result<MetadataJournalSummary, Box<dyn Error>> {
    let manifest = load_manifest(manifest_path)?;
    let (intent, inventory) = prepare_journal(
        &manifest,
        artifact_root,
        destination,
        receipt_directory,
        prepared_at_ms,
    )?;
    move_metadata(&intent, &inventory)?;
    commit_bundle(receipt_directory, &manifest, &intent, inventory)
}

pub(crate) fn resume_detach_with_journal(
    manifest_path: &Path,
    receipt_directory: &Path,
) -> Result<MetadataJournalSummary, Box<dyn Error>> {
    let manifest = load_manifest(manifest_path)?;
    validate_existing_journal_directory(receipt_directory)?;
    let intent_path = receipt_directory.join(INTENT_FILE);
    let intent_bytes = read_bounded_regular_file(&intent_path)?;
    let intent: MetadataIntent = serde_json::from_slice(&intent_bytes)?;
    validate_intent(&intent, &manifest)?;
    reject_overlapping_paths(
        &intent.artifact_root,
        &intent.destination,
        receipt_directory,
    )?;
    validate_prepared_destination_parent(
        intent
            .destination
            .parent()
            .ok_or_else(|| invalid_data("metadata destination has no parent"))?,
        &intent,
    )?;

    let bundle_path = receipt_directory.join(BUNDLE_FILE);
    if path_exists_no_follow(&bundle_path)? {
        let bundle_bytes = read_bounded_regular_file(&bundle_path)?;
        let bundle: DurableMetadataBundle = serde_json::from_slice(&bundle_bytes)?;
        validate_bundle(
            &bundle,
            &intent,
            &manifest,
            Sha256Digest::hash(&intent_bytes),
        )?;
        validate_detached_destination(&intent, &bundle.inventory)?;
        return Ok(summary(
            receipt_directory,
            &intent,
            Sha256Digest::hash(&intent_bytes),
            Sha256Digest::hash(&bundle_bytes),
            &bundle.inventory,
        )?);
    }

    let source_exists = path_exists_no_follow(&intent.source)?;
    let destination_exists = path_exists_no_follow(&intent.destination)?;
    let inventory = match (source_exists, destination_exists) {
        (true, false) => {
            validate_artifact_root_identity(&intent)?;
            let observed = scan_metadata_tree(&intent.source)?;
            validate_inventory_against_intent(&observed, &intent)?;
            move_metadata(&intent, &observed)?;
            observed
        }
        (false, true) => {
            validate_artifact_root_identity(&intent)?;
            let observed = scan_metadata_tree(&intent.destination)?;
            validate_inventory_against_intent(&observed, &intent)?;
            observed
        }
        (true, true) => {
            return Err(invalid_data(
                "metadata recovery is ambiguous because source and destination both exist",
            ));
        }
        (false, false) => {
            return Err(invalid_data(
                "metadata recovery is impossible because source and destination are both missing",
            ));
        }
    };
    commit_bundle(receipt_directory, &manifest, &intent, inventory)
}

fn prepare_journal(
    manifest: &ArtifactManifest,
    artifact_root: &Path,
    destination: &Path,
    receipt_directory: &Path,
    prepared_at_ms: i64,
) -> Result<(MetadataIntent, MetadataInventory), Box<dyn Error>> {
    use std::os::unix::fs::MetadataExt as _;

    manifest.validate()?;
    if prepared_at_ms <= 0 {
        return Err(invalid_data("metadata detachment time must be positive"));
    }
    validate_new_journal_path(receipt_directory)?;
    let artifact_metadata = validate_artifact_root(artifact_root)?;
    let source = artifact_root.join(TRANSPORT_METADATA_NAME);
    let source_metadata = validate_metadata_source(&source, artifact_metadata.dev())?;
    validate_destination_spelling(destination)?;
    if path_exists_no_follow(destination)? {
        return Err(invalid_data("metadata destination already exists"));
    }
    let destination_parent = destination
        .parent()
        .ok_or_else(|| invalid_data("metadata destination has no parent"))?;
    let destination_parent_metadata = validate_destination_parent(destination_parent)?;
    if source_metadata.dev() != destination_parent_metadata.dev() {
        return Err(invalid_data(
            "metadata detachment requires source and destination on one filesystem",
        ));
    }
    reject_overlapping_paths(artifact_root, destination, receipt_directory)?;

    let inventory = scan_metadata_tree(&source)?;
    create_journal_directory(receipt_directory)?;
    let intent = MetadataIntent {
        format_version: TRANSPORT_METADATA_JOURNAL_FORMAT_VERSION,
        status: MetadataIntentStatus::Prepared,
        manifest_sha256: manifest.digest()?,
        artifact_root: artifact_root.to_path_buf(),
        source,
        destination: destination.to_path_buf(),
        prepared_at_ms,
        artifact_root_device_id: artifact_metadata.dev(),
        artifact_root_inode: artifact_metadata.ino(),
        metadata_root_device_id: source_metadata.dev(),
        metadata_root_inode: source_metadata.ino(),
        destination_parent_device_id: destination_parent_metadata.dev(),
        destination_parent_inode: destination_parent_metadata.ino(),
        inventory_sha256: inventory.digest()?,
        file_count: inventory.file_count,
        directory_count: inventory.directory_count,
        total_bytes: inventory.total_bytes,
    };
    publish_new_file(receipt_directory, INTENT_FILE, &json_line(&intent)?)?;
    Ok((intent, inventory))
}

fn move_metadata(
    intent: &MetadataIntent,
    expected_inventory: &MetadataInventory,
) -> Result<(), Box<dyn Error>> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    use std::os::unix::fs::MetadataExt as _;

    validate_artifact_root_identity(intent)?;
    if path_exists_no_follow(&intent.destination)? {
        return Err(invalid_data("metadata destination already exists"));
    }
    let source_metadata = validate_metadata_source(&intent.source, intent.artifact_root_device_id)?;
    if source_metadata.dev() != intent.metadata_root_device_id
        || source_metadata.ino() != intent.metadata_root_inode
    {
        return Err(invalid_data("prepared metadata source identity changed"));
    }
    let observed = scan_metadata_tree(&intent.source)?;
    if &observed != expected_inventory {
        return Err(invalid_data(
            "transport metadata changed after the durable intent was prepared",
        ));
    }
    validate_inventory_against_intent(&observed, intent)?;
    sync_metadata_tree(&intent.source, &observed)?;
    if scan_metadata_tree(&intent.source)? != observed {
        return Err(invalid_data(
            "transport metadata changed while it was being synchronized",
        ));
    }

    let source_parent = intent
        .source
        .parent()
        .ok_or_else(|| invalid_data("metadata source has no parent"))?;
    let destination_parent = intent
        .destination
        .parent()
        .ok_or_else(|| invalid_data("metadata destination has no parent"))?;
    validate_prepared_destination_parent(destination_parent, intent)?;
    let source_parent_handle = File::open(source_parent)?;
    let destination_parent_handle = File::open(destination_parent)?;
    renameat_with(
        CWD,
        &intent.source,
        CWD,
        &intent.destination,
        RenameFlags::NOREPLACE,
    )
    .map_err(std::io::Error::from)?;

    let moved_metadata = fs::symlink_metadata(&intent.destination)?;
    if moved_metadata.dev() != intent.metadata_root_device_id
        || moved_metadata.ino() != intent.metadata_root_inode
    {
        return Err(invalid_data(
            "metadata root identity changed across its atomic rename",
        ));
    }
    if scan_metadata_tree(&intent.destination)? != observed {
        return Err(invalid_data(
            "transport metadata changed across its atomic rename",
        ));
    }
    File::open(&intent.destination)?.sync_all()?;
    source_parent_handle.sync_all()?;
    destination_parent_handle.sync_all()?;
    Ok(())
}

fn commit_bundle(
    receipt_directory: &Path,
    manifest: &ArtifactManifest,
    intent: &MetadataIntent,
    inventory: MetadataInventory,
) -> Result<MetadataJournalSummary, Box<dyn Error>> {
    validate_intent(intent, manifest)?;
    validate_detached_destination(intent, &inventory)?;
    let intent_path = receipt_directory.join(INTENT_FILE);
    let intent_bytes = read_bounded_regular_file(&intent_path)?;
    let retained_intent: MetadataIntent = serde_json::from_slice(&intent_bytes)?;
    if &retained_intent != intent {
        return Err(invalid_data(
            "retained metadata intent changed before commit",
        ));
    }
    let intent_sha256 = Sha256Digest::hash(&intent_bytes);
    let bundle = DurableMetadataBundle {
        format_version: TRANSPORT_METADATA_JOURNAL_FORMAT_VERSION,
        status: MetadataBundleStatus::Passed,
        intent_sha256,
        inventory,
    };
    validate_bundle(&bundle, intent, manifest, intent_sha256)?;
    let bundle_bytes = json_line(&bundle)?;
    publish_new_file(receipt_directory, BUNDLE_FILE, &bundle_bytes)?;
    let retained_bundle = read_bounded_regular_file(&receipt_directory.join(BUNDLE_FILE))?;
    if retained_bundle != bundle_bytes {
        return Err(invalid_data(
            "retained metadata bundle differs after publication",
        ));
    }
    Ok(summary(
        receipt_directory,
        intent,
        intent_sha256,
        Sha256Digest::hash(&retained_bundle),
        &bundle.inventory,
    )?)
}

fn validate_intent(
    intent: &MetadataIntent,
    manifest: &ArtifactManifest,
) -> Result<(), Box<dyn Error>> {
    if intent.format_version != TRANSPORT_METADATA_JOURNAL_FORMAT_VERSION
        || intent.status != MetadataIntentStatus::Prepared
        || intent.manifest_sha256 != manifest.digest()?
        || intent.prepared_at_ms <= 0
        || !intent.artifact_root.is_absolute()
        || intent.source != intent.artifact_root.join(TRANSPORT_METADATA_NAME)
        || !intent.destination.is_absolute()
        || intent.artifact_root_device_id == 0
        || intent.artifact_root_inode == 0
        || intent.metadata_root_device_id == 0
        || intent.metadata_root_inode == 0
        || intent.destination_parent_device_id == 0
        || intent.destination_parent_inode == 0
        || intent.file_count == 0
        || intent.directory_count == 0
    {
        return Err(invalid_data(
            "metadata intent does not match the manifest or contract",
        ));
    }
    Ok(())
}

fn validate_bundle(
    bundle: &DurableMetadataBundle,
    intent: &MetadataIntent,
    manifest: &ArtifactManifest,
    retained_intent_sha256: Sha256Digest,
) -> Result<(), Box<dyn Error>> {
    if bundle.format_version != TRANSPORT_METADATA_JOURNAL_FORMAT_VERSION
        || bundle.status != MetadataBundleStatus::Passed
        || bundle.intent_sha256 != retained_intent_sha256
    {
        return Err(invalid_data(
            "metadata bundle does not match its durable intent",
        ));
    }
    validate_intent(intent, manifest)?;
    validate_inventory_against_intent(&bundle.inventory, intent)
}

fn validate_inventory_against_intent(
    inventory: &MetadataInventory,
    intent: &MetadataIntent,
) -> Result<(), Box<dyn Error>> {
    if inventory.format_version != TRANSPORT_METADATA_INVENTORY_FORMAT_VERSION
        || inventory.root_device_id != intent.metadata_root_device_id
        || inventory.root_inode != intent.metadata_root_inode
        || inventory.digest()? != intent.inventory_sha256
        || inventory.file_count != intent.file_count
        || inventory.directory_count != intent.directory_count
        || inventory.total_bytes != intent.total_bytes
    {
        return Err(invalid_data(
            "transport metadata inventory does not match its durable intent",
        ));
    }
    Ok(())
}

fn validate_detached_destination(
    intent: &MetadataIntent,
    inventory: &MetadataInventory,
) -> Result<(), Box<dyn Error>> {
    if path_exists_no_follow(&intent.source)? {
        return Err(invalid_data(
            "metadata source still exists after detachment",
        ));
    }
    let observed = scan_metadata_tree(&intent.destination)?;
    if &observed != inventory {
        return Err(invalid_data(
            "detached transport metadata differs from its inventory",
        ));
    }
    validate_inventory_against_intent(&observed, intent)
}

fn summary(
    receipt_directory: &Path,
    intent: &MetadataIntent,
    intent_sha256: Sha256Digest,
    bundle_sha256: Sha256Digest,
    inventory: &MetadataInventory,
) -> Result<MetadataJournalSummary, serde_json::Error> {
    Ok(MetadataJournalSummary {
        status: "passed",
        receipt_directory: receipt_directory.to_path_buf(),
        intent: receipt_directory.join(INTENT_FILE),
        intent_sha256,
        bundle: receipt_directory.join(BUNDLE_FILE),
        bundle_sha256,
        manifest_sha256: intent.manifest_sha256,
        artifact_root: intent.artifact_root.clone(),
        source: intent.source.clone(),
        destination: intent.destination.clone(),
        inventory_sha256: inventory.digest()?,
        file_count: inventory.file_count,
        directory_count: inventory.directory_count,
        total_bytes: inventory.total_bytes,
    })
}

fn validate_artifact_root(path: &Path) -> Result<fs::Metadata, Box<dyn Error>> {
    let canonical = fs::canonicalize(path)?;
    let metadata = fs::symlink_metadata(path)?;
    if !path.is_absolute()
        || canonical != path
        || !metadata.is_dir()
        || metadata.file_type().is_symlink()
    {
        return Err(invalid_data(
            "artifact root must be an absolute canonical non-symlink directory",
        ));
    }
    Ok(metadata)
}

fn validate_artifact_root_identity(intent: &MetadataIntent) -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::MetadataExt as _;

    let metadata = validate_artifact_root(&intent.artifact_root)?;
    if metadata.dev() != intent.artifact_root_device_id
        || metadata.ino() != intent.artifact_root_inode
    {
        return Err(invalid_data("prepared artifact root identity changed"));
    }
    Ok(())
}

fn validate_destination_parent(path: &Path) -> Result<fs::Metadata, Box<dyn Error>> {
    let metadata = fs::symlink_metadata(path)?;
    if fs::canonicalize(path)? != path || !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(invalid_data(
            "metadata destination parent must be a canonical non-symlink directory",
        ));
    }
    Ok(metadata)
}

fn validate_prepared_destination_parent(
    path: &Path,
    intent: &MetadataIntent,
) -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::MetadataExt as _;

    let metadata = validate_destination_parent(path)?;
    if metadata.dev() != intent.destination_parent_device_id
        || metadata.ino() != intent.destination_parent_inode
    {
        return Err(invalid_data(
            "prepared metadata destination parent identity changed",
        ));
    }
    Ok(())
}

fn validate_metadata_source(
    path: &Path,
    artifact_device_id: u64,
) -> Result<fs::Metadata, Box<dyn Error>> {
    use std::os::unix::fs::MetadataExt as _;

    let canonical = fs::canonicalize(path)?;
    let metadata = fs::symlink_metadata(path)?;
    if canonical != path || !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(invalid_data(
            "transport metadata must be one canonical non-symlink directory",
        ));
    }
    if metadata.dev() != artifact_device_id {
        return Err(invalid_data(
            "transport metadata must share the artifact filesystem",
        ));
    }
    Ok(metadata)
}

fn reject_overlapping_paths(
    artifact_root: &Path,
    destination: &Path,
    receipt_directory: &Path,
) -> Result<(), Box<dyn Error>> {
    if destination.starts_with(artifact_root)
        || artifact_root.starts_with(destination)
        || receipt_directory.starts_with(artifact_root)
        || artifact_root.starts_with(receipt_directory)
        || receipt_directory.starts_with(destination)
        || destination.starts_with(receipt_directory)
    {
        return Err(invalid_data(
            "metadata destination and receipt directory must not overlap each other or the artifact",
        ));
    }
    Ok(())
}

fn scan_metadata_tree(root: &Path) -> Result<MetadataInventory, Box<dyn Error>> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let root_metadata = validate_tree_root(root)?;
    let root_device_id = root_metadata.dev();
    let root_inode = root_metadata.ino();
    let root_mode = root_metadata.permissions().mode();
    if root_device_id == 0 || root_inode == 0 {
        return Err(invalid_data(
            "metadata root has an invalid filesystem identity",
        ));
    }

    let mut pending = vec![root.to_path_buf()];
    let mut entries = Vec::new();
    let mut file_count = 0_usize;
    let mut directory_count = 1_usize;
    let mut total_bytes = 0_u64;
    while let Some(directory) = pending.pop() {
        let mut children = fs::read_dir(&directory)?.collect::<Result<Vec<_>, _>>()?;
        children.sort_by_key(std::fs::DirEntry::file_name);
        for child in children {
            if entries.len() >= MAX_INVENTORY_ENTRIES {
                return Err(invalid_data(
                    "transport metadata inventory exceeds the entry limit",
                ));
            }
            let path = child.path();
            let relative = relative_text(root, &path)?;
            let before = fs::symlink_metadata(&path)?;
            if before.file_type().is_symlink() || before.dev() != root_device_id {
                return Err(invalid_data(
                    "transport metadata contains a link or crossed filesystem boundary",
                ));
            }
            let (kind, sha256) = if before.is_dir() {
                directory_count = directory_count
                    .checked_add(1)
                    .ok_or_else(|| invalid_data("metadata directory count overflow"))?;
                pending.push(path.clone());
                (MetadataEntryKind::Directory, None)
            } else if before.is_file() {
                if before.nlink() != 1 {
                    return Err(invalid_data(
                        "transport metadata contains a multiply-linked file",
                    ));
                }
                let digest = hash_regular_file(&path, &before)?;
                file_count = file_count
                    .checked_add(1)
                    .ok_or_else(|| invalid_data("metadata file count overflow"))?;
                total_bytes = total_bytes
                    .checked_add(before.len())
                    .ok_or_else(|| invalid_data("metadata byte count overflow"))?;
                (MetadataEntryKind::File, Some(digest))
            } else {
                return Err(invalid_data(
                    "transport metadata contains an unsupported file type",
                ));
            };
            let after = fs::symlink_metadata(&path)?;
            if !same_metadata_state(&before, &after) {
                return Err(invalid_data(
                    "transport metadata changed while it was inventoried",
                ));
            }
            entries.push(MetadataEntry {
                path: relative,
                kind,
                device_id: before.dev(),
                inode: before.ino(),
                link_count: before.nlink(),
                mode: before.mode(),
                size_bytes: before.len(),
                modified_seconds: before.mtime(),
                modified_nanoseconds: before.mtime_nsec(),
                changed_seconds: before.ctime(),
                changed_nanoseconds: before.ctime_nsec(),
                sha256,
            });
        }
    }
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(MetadataInventory {
        format_version: TRANSPORT_METADATA_INVENTORY_FORMAT_VERSION,
        root_device_id,
        root_inode,
        root_mode,
        file_count,
        directory_count,
        total_bytes,
        entries,
    })
}

fn validate_tree_root(path: &Path) -> Result<fs::Metadata, Box<dyn Error>> {
    let canonical = fs::canonicalize(path)?;
    let metadata = fs::symlink_metadata(path)?;
    if canonical != path || !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(invalid_data(
            "metadata inventory root must be one canonical non-symlink directory",
        ));
    }
    Ok(metadata)
}

fn hash_regular_file(path: &Path, expected: &fs::Metadata) -> Result<Sha256Digest, Box<dyn Error>> {
    use rustix::fs::{Mode, OFlags, open};

    let descriptor = open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(std::io::Error::from)?;
    let mut file = File::from(descriptor);
    let opened = file.metadata()?;
    if !same_metadata_state(expected, &opened) {
        return Err(invalid_data(
            "transport metadata file changed while it was opened",
        ));
    }
    let mut hasher = Sha256::new();
    let mut observed_bytes = 0_u64;
    let mut buffer = vec![0_u8; HASH_BUFFER_BYTES];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        observed_bytes = observed_bytes
            .checked_add(u64::try_from(count)?)
            .ok_or_else(|| invalid_data("metadata byte count overflow"))?;
        if observed_bytes > expected.len() {
            return Err(invalid_data(
                "transport metadata file grew while it was hashed",
            ));
        }
        hasher.update(&buffer[..count]);
    }
    let after_handle = file.metadata()?;
    let after_path = fs::symlink_metadata(path)?;
    if observed_bytes != expected.len()
        || !same_metadata_state(expected, &after_handle)
        || !same_metadata_state(expected, &after_path)
    {
        return Err(invalid_data(
            "transport metadata file changed while it was hashed",
        ));
    }
    Ok(Sha256Digest::from_bytes(hasher.finalize().into()))
}

fn same_metadata_state(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    left.file_type() == right.file_type()
        && left.dev() == right.dev()
        && left.ino() == right.ino()
        && left.nlink() == right.nlink()
        && left.mode() == right.mode()
        && left.len() == right.len()
        && left.mtime() == right.mtime()
        && left.mtime_nsec() == right.mtime_nsec()
        && left.ctime() == right.ctime()
        && left.ctime_nsec() == right.ctime_nsec()
}

fn relative_text(root: &Path, path: &Path) -> Result<String, Box<dyn Error>> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| invalid_data("metadata path escaped its root"))?;
    let text = relative
        .to_str()
        .ok_or_else(|| invalid_data("metadata path is not valid UTF-8"))?;
    if text.is_empty() || text.len() > MAX_INVENTORY_PATH_BYTES {
        return Err(invalid_data("metadata path is empty or oversized"));
    }
    Ok(text.to_owned())
}

fn sync_metadata_tree(root: &Path, inventory: &MetadataInventory) -> Result<(), Box<dyn Error>> {
    for entry in &inventory.entries {
        if entry.kind == MetadataEntryKind::File {
            sync_inventory_entry(&root.join(&entry.path), entry, false)?;
        }
    }
    let mut directories = inventory
        .entries
        .iter()
        .filter(|entry| entry.kind == MetadataEntryKind::Directory)
        .collect::<Vec<_>>();
    directories.sort_by_key(|entry| std::cmp::Reverse(Path::new(&entry.path).components().count()));
    for entry in directories {
        sync_inventory_entry(&root.join(&entry.path), entry, true)?;
    }
    sync_inventory_root(root, inventory)?;
    Ok(())
}

fn sync_inventory_entry(
    path: &Path,
    expected: &MetadataEntry,
    directory: bool,
) -> Result<(), Box<dyn Error>> {
    use rustix::fs::{Mode, OFlags, open};

    let mut flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    if directory {
        flags |= OFlags::DIRECTORY;
    }
    let descriptor = open(path, flags, Mode::empty()).map_err(std::io::Error::from)?;
    let file = File::from(descriptor);
    let opened = file.metadata()?;
    if !metadata_matches_entry(expected, &opened) {
        return Err(invalid_data(
            "transport metadata entry changed before synchronization",
        ));
    }
    file.sync_all()?;
    let after_handle = file.metadata()?;
    let after_path = fs::symlink_metadata(path)?;
    if !metadata_matches_entry(expected, &after_handle)
        || !metadata_matches_entry(expected, &after_path)
    {
        return Err(invalid_data(
            "transport metadata entry changed while it was synchronized",
        ));
    }
    Ok(())
}

fn sync_inventory_root(root: &Path, inventory: &MetadataInventory) -> Result<(), Box<dyn Error>> {
    use rustix::fs::{Mode, OFlags, open};
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let descriptor = open(
        root,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::DIRECTORY,
        Mode::empty(),
    )
    .map_err(std::io::Error::from)?;
    let directory = File::from(descriptor);
    let matches_root = |metadata: &fs::Metadata| {
        metadata.is_dir()
            && !metadata.file_type().is_symlink()
            && metadata.dev() == inventory.root_device_id
            && metadata.ino() == inventory.root_inode
            && metadata.permissions().mode() == inventory.root_mode
    };
    if !matches_root(&directory.metadata()?) {
        return Err(invalid_data(
            "transport metadata root changed before synchronization",
        ));
    }
    directory.sync_all()?;
    if !matches_root(&directory.metadata()?) || !matches_root(&fs::symlink_metadata(root)?) {
        return Err(invalid_data(
            "transport metadata root changed while it was synchronized",
        ));
    }
    Ok(())
}

fn metadata_matches_entry(expected: &MetadataEntry, metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    let expected_type_matches = match expected.kind {
        MetadataEntryKind::Directory => metadata.is_dir(),
        MetadataEntryKind::File => metadata.is_file(),
    };
    expected_type_matches
        && !metadata.file_type().is_symlink()
        && metadata.dev() == expected.device_id
        && metadata.ino() == expected.inode
        && metadata.nlink() == expected.link_count
        && metadata.mode() == expected.mode
        && metadata.len() == expected.size_bytes
        && metadata.mtime() == expected.modified_seconds
        && metadata.mtime_nsec() == expected.modified_nanoseconds
        && metadata.ctime() == expected.changed_seconds
        && metadata.ctime_nsec() == expected.changed_nanoseconds
}

fn load_manifest(path: &Path) -> Result<ArtifactManifest, Box<dyn Error>> {
    let bytes = read_bounded_regular_file(path)?;
    Ok(ArtifactManifest::from_json(&bytes)?)
}

#[cfg(test)]
mod tests {
    use super::{
        BUNDLE_FILE, DurableMetadataBundle, INTENT_FILE, MetadataIntent, detach_with_journal,
        prepare_journal, read_bounded_regular_file, resume_detach_with_journal,
    };
    use local_ai_core::{
        ARTIFACT_MANIFEST_FORMAT_VERSION, ArtifactManifest, ArtifactManifestEntry,
        ArtifactProvider, ArtifactRepositoryType, ArtifactSource, Sha256Digest,
    };
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    const MODEL_CONTENT: &[u8] = b"tiny exact model fixture";
    const METADATA_CONTENT: &[u8] = b"etag-and-commit-metadata";

    struct Fixture {
        _temporary: tempfile::TempDir,
        artifact_root: PathBuf,
        source: PathBuf,
        destination: PathBuf,
        receipt_directory: PathBuf,
        manifest_path: PathBuf,
        manifest: ArtifactManifest,
    }

    impl Fixture {
        fn new() -> Self {
            let temporary = tempfile::tempdir().expect("temporary directory");
            let root = temporary
                .path()
                .canonicalize()
                .expect("canonical fixture root");
            let artifact_root = root.join("staging");
            let source = artifact_root.join(".cache");
            fs::create_dir_all(source.join("huggingface/download")).expect("metadata directories");
            fs::write(artifact_root.join("model.bin"), MODEL_CONTENT).expect("model file");
            fs::write(
                source.join("huggingface/download/model.bin.metadata"),
                METADATA_CONTENT,
            )
            .expect("metadata file");
            let destination_parent = root.join("transport-parent");
            fs::create_dir(&destination_parent).expect("destination parent");
            let destination = destination_parent.join("transport-metadata");
            let receipt_directory = root.join("receipt");
            let manifest = ArtifactManifest {
                format_version: ARTIFACT_MANIFEST_FORMAT_VERSION,
                source: ArtifactSource {
                    provider: ArtifactProvider::HuggingFaceHub,
                    repository_type: ArtifactRepositoryType::Model,
                    repository: "owner/tiny-model".to_owned(),
                    immutable_revision: "0123456789abcdef0123456789abcdef01234567".to_owned(),
                },
                resolved_at_ms: 1,
                declared_total_bytes: u64::try_from(MODEL_CONTENT.len()).unwrap(),
                files: vec![ArtifactManifestEntry {
                    path: "model.bin".to_owned(),
                    size_bytes: u64::try_from(MODEL_CONTENT.len()).unwrap(),
                    source_blob_id: "0000000000000000000000000000000000000000".to_owned(),
                    expected_sha256: Some(Sha256Digest::hash(MODEL_CONTENT)),
                    xet_hash: None,
                }],
            };
            let manifest_path = root.join("manifest.json");
            fs::write(
                &manifest_path,
                serde_json::to_vec_pretty(&manifest).unwrap(),
            )
            .expect("manifest file");
            Self {
                _temporary: temporary,
                artifact_root,
                source,
                destination,
                receipt_directory,
                manifest_path,
                manifest,
            }
        }

        fn load_intent(&self) -> MetadataIntent {
            serde_json::from_slice(
                &read_bounded_regular_file(&self.receipt_directory.join(INTENT_FILE)).unwrap(),
            )
            .unwrap()
        }

        fn load_bundle(&self) -> DurableMetadataBundle {
            serde_json::from_slice(
                &read_bounded_regular_file(&self.receipt_directory.join(BUNDLE_FILE)).unwrap(),
            )
            .unwrap()
        }
    }

    #[test]
    fn successful_detachment_retains_content_inventory_and_bundle() {
        let fixture = Fixture::new();
        let summary = detach_with_journal(
            &fixture.manifest_path,
            &fixture.artifact_root,
            &fixture.destination,
            &fixture.receipt_directory,
            2,
        )
        .expect("detach metadata");
        assert_eq!(summary.status, "passed");
        assert!(!fixture.source.exists());
        assert_eq!(
            fs::read(
                fixture
                    .destination
                    .join("huggingface/download/model.bin.metadata")
            )
            .unwrap(),
            METADATA_CONTENT
        );
        let bundle = fixture.load_bundle();
        assert_eq!(bundle.inventory.file_count, 1);
        assert_eq!(bundle.inventory.directory_count, 3);
        assert_eq!(
            bundle.inventory.total_bytes,
            u64::try_from(METADATA_CONTENT.len()).unwrap()
        );
    }

    #[test]
    fn receipt_collision_fails_before_metadata_mutation() {
        let fixture = Fixture::new();
        fs::create_dir(&fixture.receipt_directory).unwrap();
        assert!(
            detach_with_journal(
                &fixture.manifest_path,
                &fixture.artifact_root,
                &fixture.destination,
                &fixture.receipt_directory,
                2,
            )
            .is_err()
        );
        assert!(fixture.source.exists());
        assert!(!fixture.destination.exists());
    }

    #[test]
    fn resume_moves_a_prepared_metadata_tree() {
        let fixture = Fixture::new();
        prepare_journal(
            &fixture.manifest,
            &fixture.artifact_root,
            &fixture.destination,
            &fixture.receipt_directory,
            2,
        )
        .expect("prepare journal");
        resume_detach_with_journal(&fixture.manifest_path, &fixture.receipt_directory)
            .expect("resume move");
        assert!(!fixture.source.exists());
        assert!(fixture.destination.exists());
        assert!(fixture.receipt_directory.join(BUNDLE_FILE).is_file());
    }

    #[test]
    fn resume_recovers_after_the_atomic_move() {
        let fixture = Fixture::new();
        prepare_journal(
            &fixture.manifest,
            &fixture.artifact_root,
            &fixture.destination,
            &fixture.receipt_directory,
            2,
        )
        .expect("prepare journal");
        fs::rename(&fixture.source, &fixture.destination).expect("simulate completed rename");
        resume_detach_with_journal(&fixture.manifest_path, &fixture.receipt_directory)
            .expect("recover moved tree");
        assert!(fixture.receipt_directory.join(BUNDLE_FILE).is_file());
    }

    #[test]
    fn resume_publishes_an_exact_pending_bundle() {
        let fixture = Fixture::new();
        detach_with_journal(
            &fixture.manifest_path,
            &fixture.artifact_root,
            &fixture.destination,
            &fixture.receipt_directory,
            2,
        )
        .expect("detach metadata");
        let bundle_path = fixture.receipt_directory.join(BUNDLE_FILE);
        let pending_path = fixture
            .receipt_directory
            .join(format!(".{BUNDLE_FILE}.pending"));
        fs::rename(&bundle_path, &pending_path).unwrap();
        resume_detach_with_journal(&fixture.manifest_path, &fixture.receipt_directory)
            .expect("publish pending bundle");
        assert!(bundle_path.is_file());
        assert!(!pending_path.exists());
    }

    #[test]
    fn changed_intent_is_rejected_without_metadata_mutation() {
        let fixture = Fixture::new();
        prepare_journal(
            &fixture.manifest,
            &fixture.artifact_root,
            &fixture.destination,
            &fixture.receipt_directory,
            2,
        )
        .unwrap();
        let intent_path = fixture.receipt_directory.join(INTENT_FILE);
        let mut value: serde_json::Value =
            serde_json::from_slice(&read_bounded_regular_file(&intent_path).expect("read intent"))
                .unwrap();
        value["metadata_root_inode"] = serde_json::json!(1);
        fs::write(&intent_path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
        assert!(
            resume_detach_with_journal(&fixture.manifest_path, &fixture.receipt_directory).is_err()
        );
        assert!(fixture.source.exists());
        assert!(!fixture.destination.exists());
    }

    #[test]
    fn reformatted_committed_intent_is_rejected() {
        let fixture = Fixture::new();
        detach_with_journal(
            &fixture.manifest_path,
            &fixture.artifact_root,
            &fixture.destination,
            &fixture.receipt_directory,
            2,
        )
        .expect("detach fixture metadata");
        let intent_path = fixture.receipt_directory.join(INTENT_FILE);
        let mut intent_bytes = read_bounded_regular_file(&intent_path).expect("read intent");
        intent_bytes.push(b'\n');
        fs::write(&intent_path, intent_bytes).expect("reformat intent");
        assert!(
            resume_detach_with_journal(&fixture.manifest_path, &fixture.receipt_directory).is_err()
        );
        assert!(fixture.destination.exists());
    }

    #[test]
    fn changed_destination_parent_is_rejected_before_move() {
        let fixture = Fixture::new();
        prepare_journal(
            &fixture.manifest,
            &fixture.artifact_root,
            &fixture.destination,
            &fixture.receipt_directory,
            2,
        )
        .expect("prepare journal");
        let parent = fixture.destination.parent().unwrap();
        let replaced = parent.with_file_name("transport-parent-replaced");
        fs::rename(parent, &replaced).expect("move prepared destination parent");
        fs::create_dir(parent).expect("replace destination parent");
        assert!(
            resume_detach_with_journal(&fixture.manifest_path, &fixture.receipt_directory).is_err()
        );
        assert!(fixture.source.exists());
        assert!(!fixture.destination.exists());
    }

    #[test]
    fn symbolic_link_in_metadata_is_rejected() {
        let fixture = Fixture::new();
        symlink(
            fixture.artifact_root.join("model.bin"),
            fixture.source.join("outside-link"),
        )
        .unwrap();
        assert!(
            detach_with_journal(
                &fixture.manifest_path,
                &fixture.artifact_root,
                &fixture.destination,
                &fixture.receipt_directory,
                2,
            )
            .is_err()
        );
        assert!(fixture.source.exists());
    }

    #[test]
    fn hard_link_in_metadata_is_rejected() {
        let fixture = Fixture::new();
        let original = fixture
            .source
            .join("huggingface/download/model.bin.metadata");
        fs::hard_link(&original, fixture.source.join("metadata-copy")).unwrap();
        assert!(
            detach_with_journal(
                &fixture.manifest_path,
                &fixture.artifact_root,
                &fixture.destination,
                &fixture.receipt_directory,
                2,
            )
            .is_err()
        );
        assert!(fixture.source.exists());
    }

    #[test]
    fn overlapping_receipt_is_rejected() {
        let fixture = Fixture::new();
        let nested_receipt = fixture.artifact_root.join("receipt");
        assert!(
            detach_with_journal(
                &fixture.manifest_path,
                &fixture.artifact_root,
                &fixture.destination,
                &nested_receipt,
                2,
            )
            .is_err()
        );
        assert!(fixture.source.exists());
        assert!(!fixture.destination.exists());
    }

    #[test]
    fn existing_destination_is_never_replaced() {
        let fixture = Fixture::new();
        fs::create_dir(&fixture.destination).unwrap();
        fs::write(fixture.destination.join("owner-data"), b"preserve").unwrap();
        assert!(
            detach_with_journal(
                &fixture.manifest_path,
                &fixture.artifact_root,
                &fixture.destination,
                &fixture.receipt_directory,
                2,
            )
            .is_err()
        );
        assert_eq!(
            fs::read(fixture.destination.join("owner-data")).unwrap(),
            b"preserve"
        );
        assert!(fixture.source.exists());
    }

    #[test]
    fn bundle_revalidation_detects_detached_content_change() {
        let fixture = Fixture::new();
        detach_with_journal(
            &fixture.manifest_path,
            &fixture.artifact_root,
            &fixture.destination,
            &fixture.receipt_directory,
            2,
        )
        .expect("detach metadata");
        fs::write(
            fixture
                .destination
                .join("huggingface/download/model.bin.metadata"),
            b"changed",
        )
        .unwrap();
        assert!(
            resume_detach_with_journal(&fixture.manifest_path, &fixture.receipt_directory).is_err()
        );
        assert_eq!(fixture.load_intent().prepared_at_ms, 2);
    }
}
