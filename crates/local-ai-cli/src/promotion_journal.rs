use local_ai_core::{
    ArtifactManifest, ArtifactPromotionReceipt, ArtifactSnapshotReceipt, Sha256Digest,
    attest_promoted_artifact, finalize_moved_artifact_snapshot, promote_artifact_snapshot,
};
use serde::{Deserialize, Serialize};
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Path, PathBuf};

const PROMOTION_JOURNAL_FORMAT_VERSION: u16 = 1;
const MAX_JOURNAL_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub(crate) const INTENT_FILE: &str = "intent.json";
pub(crate) const BUNDLE_FILE: &str = "bundle.json";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum PromotionIntentStatus {
    Prepared,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct PromotionIntent {
    format_version: u16,
    status: PromotionIntentStatus,
    manifest_sha256: Sha256Digest,
    source: PathBuf,
    destination: PathBuf,
    promoted_at_ms: i64,
    source_device_id: u64,
    source_inode: u64,
    destination_parent_device_id: u64,
    destination_parent_inode: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum PromotionBundleStatus {
    Passed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct DurablePromotionBundle {
    format_version: u16,
    status: PromotionBundleStatus,
    intent_sha256: Sha256Digest,
    snapshot: ArtifactSnapshotReceipt,
    promotion: ArtifactPromotionReceipt,
}

#[derive(Debug, Serialize)]
pub(crate) struct PromotionJournalSummary {
    status: &'static str,
    receipt_directory: PathBuf,
    intent: PathBuf,
    intent_sha256: Sha256Digest,
    bundle: PathBuf,
    bundle_sha256: Sha256Digest,
    destination: PathBuf,
}

pub(crate) fn promote_with_journal(
    manifest_path: &Path,
    source: &Path,
    destination: &Path,
    receipt_directory: &Path,
    promoted_at_ms: i64,
) -> Result<PromotionJournalSummary, Box<dyn Error>> {
    let manifest = load_manifest(manifest_path)?;
    let intent = prepare_journal(
        &manifest,
        source,
        destination,
        receipt_directory,
        promoted_at_ms,
    )?;
    let (snapshot, promotion) =
        promote_artifact_snapshot(source, destination, &manifest, promoted_at_ms)?;
    commit_bundle(receipt_directory, &manifest, &intent, snapshot, promotion)
}

pub(crate) fn resume_with_journal(
    manifest_path: &Path,
    receipt_directory: &Path,
) -> Result<PromotionJournalSummary, Box<dyn Error>> {
    let manifest = load_manifest(manifest_path)?;
    validate_existing_journal_directory(receipt_directory)?;
    let intent_path = receipt_directory.join(INTENT_FILE);
    let intent_bytes = read_bounded_regular_file(&intent_path)?;
    let intent: PromotionIntent = serde_json::from_slice(&intent_bytes)?;
    validate_intent(&intent, &manifest)?;
    reject_overlapping_paths(&intent.source, &intent.destination, receipt_directory)?;
    validate_prepared_destination_parent(&intent)?;

    let bundle_path = receipt_directory.join(BUNDLE_FILE);
    if path_exists_no_follow(&bundle_path)? {
        let bundle_bytes = read_bounded_regular_file(&bundle_path)?;
        let bundle: DurablePromotionBundle = serde_json::from_slice(&bundle_bytes)?;
        validate_bundle(
            &bundle,
            &intent,
            &manifest,
            Sha256Digest::hash(&intent_bytes),
        )?;
        attest_promoted_artifact(
            &intent.destination,
            &manifest,
            &bundle.snapshot,
            &bundle.promotion,
        )?;
        return Ok(summary(
            receipt_directory,
            &intent,
            Sha256Digest::hash(&intent_bytes),
            Sha256Digest::hash(&bundle_bytes),
        ));
    }

    let source_exists = path_exists_no_follow(&intent.source)?;
    let destination_exists = path_exists_no_follow(&intent.destination)?;
    let (snapshot, promotion) = match (source_exists, destination_exists) {
        (true, false) => {
            validate_source_identity(&intent.source, &intent)?;
            promote_artifact_snapshot(
                &intent.source,
                &intent.destination,
                &manifest,
                intent.promoted_at_ms,
            )?
        }
        (false, true) => recover_moved_artifact(&intent, &manifest)?,
        (true, true) => {
            return Err(invalid_data(
                "promotion recovery is ambiguous because source and destination both exist",
            ));
        }
        (false, false) => {
            return Err(invalid_data(
                "promotion recovery is impossible because source and destination are both missing",
            ));
        }
    };
    commit_bundle(receipt_directory, &manifest, &intent, snapshot, promotion)
}

fn prepare_journal(
    manifest: &ArtifactManifest,
    source: &Path,
    destination: &Path,
    receipt_directory: &Path,
    promoted_at_ms: i64,
) -> Result<PromotionIntent, Box<dyn Error>> {
    use std::os::unix::fs::MetadataExt as _;

    manifest.validate()?;
    if promoted_at_ms <= 0 {
        return Err(invalid_data("promotion time must be positive"));
    }
    validate_new_journal_path(receipt_directory)?;
    let canonical_source = fs::canonicalize(source)?;
    let source_metadata = fs::symlink_metadata(source)?;
    if canonical_source != source
        || !source_metadata.is_dir()
        || source_metadata.file_type().is_symlink()
    {
        return Err(invalid_data(
            "promotion source must be an absolute canonical non-symlink directory",
        ));
    }
    validate_destination_spelling(destination)?;
    if path_exists_no_follow(destination)? {
        return Err(invalid_data("promotion destination already exists"));
    }
    reject_overlapping_paths(source, destination, receipt_directory)?;
    let destination_parent = destination
        .parent()
        .ok_or_else(|| invalid_data("promotion destination has no parent"))?;
    let destination_parent_metadata = validate_destination_parent(destination_parent)?;
    if source_metadata.dev() == 0 || source_metadata.ino() == 0 {
        return Err(invalid_data(
            "promotion source has an invalid filesystem identity",
        ));
    }
    if source_metadata.dev() != destination_parent_metadata.dev() {
        return Err(invalid_data(
            "atomic promotion requires source and destination on one filesystem",
        ));
    }

    create_journal_directory(receipt_directory)?;
    let intent = PromotionIntent {
        format_version: PROMOTION_JOURNAL_FORMAT_VERSION,
        status: PromotionIntentStatus::Prepared,
        manifest_sha256: manifest.digest()?,
        source: source.to_path_buf(),
        destination: destination.to_path_buf(),
        promoted_at_ms,
        source_device_id: source_metadata.dev(),
        source_inode: source_metadata.ino(),
        destination_parent_device_id: destination_parent_metadata.dev(),
        destination_parent_inode: destination_parent_metadata.ino(),
    };
    let intent_bytes = json_line(&intent)?;
    publish_new_file(receipt_directory, INTENT_FILE, &intent_bytes)?;
    Ok(intent)
}

fn commit_bundle(
    receipt_directory: &Path,
    manifest: &ArtifactManifest,
    intent: &PromotionIntent,
    snapshot: ArtifactSnapshotReceipt,
    promotion: ArtifactPromotionReceipt,
) -> Result<PromotionJournalSummary, Box<dyn Error>> {
    validate_intent(intent, manifest)?;
    let intent_path = receipt_directory.join(INTENT_FILE);
    let intent_bytes = read_bounded_regular_file(&intent_path)?;
    let retained_intent: PromotionIntent = serde_json::from_slice(&intent_bytes)?;
    if &retained_intent != intent {
        return Err(invalid_data(
            "retained promotion intent changed before commit",
        ));
    }
    let intent_sha256 = Sha256Digest::hash(&intent_bytes);
    let bundle = DurablePromotionBundle {
        format_version: PROMOTION_JOURNAL_FORMAT_VERSION,
        status: PromotionBundleStatus::Passed,
        intent_sha256,
        snapshot,
        promotion,
    };
    validate_bundle(&bundle, intent, manifest, intent_sha256)?;
    attest_promoted_artifact(
        &intent.destination,
        manifest,
        &bundle.snapshot,
        &bundle.promotion,
    )?;
    let bundle_bytes = json_line(&bundle)?;
    publish_new_file(receipt_directory, BUNDLE_FILE, &bundle_bytes)?;
    let retained_bundle = read_bounded_regular_file(&receipt_directory.join(BUNDLE_FILE))?;
    if retained_bundle != bundle_bytes {
        return Err(invalid_data(
            "retained promotion bundle differs after publication",
        ));
    }
    Ok(summary(
        receipt_directory,
        intent,
        intent_sha256,
        Sha256Digest::hash(&retained_bundle),
    ))
}

fn recover_moved_artifact(
    intent: &PromotionIntent,
    manifest: &ArtifactManifest,
) -> Result<(ArtifactSnapshotReceipt, ArtifactPromotionReceipt), Box<dyn Error>> {
    use std::os::unix::fs::MetadataExt as _;

    let destination_metadata = fs::symlink_metadata(&intent.destination)?;
    let canonical_destination = fs::canonicalize(&intent.destination)?;
    if canonical_destination != intent.destination
        || !destination_metadata.is_dir()
        || destination_metadata.file_type().is_symlink()
        || destination_metadata.dev() != intent.source_device_id
        || destination_metadata.ino() != intent.source_inode
    {
        return Err(invalid_data(
            "promoted destination does not preserve the prepared source identity",
        ));
    }
    let (snapshot, promotion) = finalize_moved_artifact_snapshot(
        &intent.source,
        &intent.destination,
        manifest,
        intent.promoted_at_ms,
        intent.source_device_id,
        intent.source_inode,
    )?;
    File::open(
        intent
            .destination
            .parent()
            .ok_or_else(|| invalid_data("promoted destination has no parent"))?,
    )?
    .sync_all()?;
    Ok((snapshot, promotion))
}

fn validate_intent(
    intent: &PromotionIntent,
    manifest: &ArtifactManifest,
) -> Result<(), Box<dyn Error>> {
    if intent.format_version != PROMOTION_JOURNAL_FORMAT_VERSION
        || intent.status != PromotionIntentStatus::Prepared
        || intent.manifest_sha256 != manifest.digest()?
        || intent.promoted_at_ms <= 0
        || !intent.source.is_absolute()
        || !intent.destination.is_absolute()
        || intent.source == intent.destination
        || intent.source_device_id == 0
        || intent.source_inode == 0
        || intent.destination_parent_device_id == 0
        || intent.destination_parent_inode == 0
    {
        return Err(invalid_data(
            "promotion intent does not match the manifest or contract",
        ));
    }
    Ok(())
}

fn validate_bundle(
    bundle: &DurablePromotionBundle,
    intent: &PromotionIntent,
    manifest: &ArtifactManifest,
    retained_intent_sha256: Sha256Digest,
) -> Result<(), Box<dyn Error>> {
    if bundle.format_version != PROMOTION_JOURNAL_FORMAT_VERSION
        || bundle.status != PromotionBundleStatus::Passed
        || bundle.intent_sha256 != retained_intent_sha256
    {
        return Err(invalid_data(
            "promotion bundle does not match its durable intent",
        ));
    }
    bundle
        .promotion
        .validate_against(manifest, &bundle.snapshot)?;
    if bundle.promotion.source != intent.source
        || bundle.promotion.destination != intent.destination
        || bundle.promotion.promoted_at_ms != intent.promoted_at_ms
        || bundle.promotion.root_device_id != intent.source_device_id
        || bundle.promotion.root_inode != intent.source_inode
    {
        return Err(invalid_data(
            "promotion bundle identity differs from its intent",
        ));
    }
    Ok(())
}

fn summary(
    receipt_directory: &Path,
    intent: &PromotionIntent,
    intent_sha256: Sha256Digest,
    bundle_sha256: Sha256Digest,
) -> PromotionJournalSummary {
    PromotionJournalSummary {
        status: "passed",
        receipt_directory: receipt_directory.to_path_buf(),
        intent: receipt_directory.join(INTENT_FILE),
        intent_sha256,
        bundle: receipt_directory.join(BUNDLE_FILE),
        bundle_sha256,
        destination: intent.destination.clone(),
    }
}

fn load_manifest(path: &Path) -> Result<ArtifactManifest, Box<dyn Error>> {
    let bytes = read_bounded_regular_file(path)?;
    Ok(ArtifactManifest::from_json(&bytes)?)
}

pub(crate) fn json_line<T: Serialize>(value: &T) -> Result<Vec<u8>, serde_json::Error> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub(crate) fn read_bounded_regular_file(path: &Path) -> Result<Vec<u8>, Box<dyn Error>> {
    use std::os::unix::fs::MetadataExt as _;

    let before_path = fs::symlink_metadata(path)?;
    if !before_path.is_file()
        || before_path.file_type().is_symlink()
        || before_path.nlink() != 1
        || before_path.len() > MAX_JOURNAL_FILE_BYTES
    {
        return Err(invalid_data(
            "journal input must be a bounded single-link regular non-symlink file",
        ));
    }
    let mut file = File::open(path)?;
    let opened = file.metadata()?;
    if !same_file_state(&before_path, &opened) {
        return Err(invalid_data("journal input changed while it was opened"));
    }
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(MAX_JOURNAL_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len())? > MAX_JOURNAL_FILE_BYTES {
        return Err(invalid_data("journal input exceeds the bounded size"));
    }
    let after_handle = file.metadata()?;
    let after_path = fs::symlink_metadata(path)?;
    if !same_file_state(&before_path, &after_handle)
        || !same_file_state(&before_path, &after_path)
        || u64::try_from(bytes.len())? != before_path.len()
    {
        return Err(invalid_data("journal input changed while it was read"));
    }
    Ok(bytes)
}

fn same_file_state(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    left.is_file()
        && right.is_file()
        && left.dev() == right.dev()
        && left.ino() == right.ino()
        && left.nlink() == right.nlink()
        && left.len() == right.len()
        && left.mtime() == right.mtime()
        && left.mtime_nsec() == right.mtime_nsec()
        && left.ctime() == right.ctime()
        && left.ctime_nsec() == right.ctime_nsec()
}

pub(crate) fn validate_new_journal_path(path: &Path) -> Result<(), Box<dyn Error>> {
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(invalid_data("receipt directory path must be absolute"));
    }
    let parent = path
        .parent()
        .ok_or_else(|| invalid_data("receipt directory has no parent"))?;
    if fs::canonicalize(parent)? != parent {
        return Err(invalid_data("receipt directory parent must be canonical"));
    }
    if path_exists_no_follow(path)? {
        return Err(invalid_data("receipt directory already exists"));
    }
    Ok(())
}

pub(crate) fn validate_existing_journal_directory(path: &Path) -> Result<(), Box<dyn Error>> {
    let metadata = fs::symlink_metadata(path)?;
    if !path.is_absolute()
        || fs::canonicalize(path)? != path
        || !metadata.is_dir()
        || metadata.file_type().is_symlink()
    {
        return Err(invalid_data(
            "receipt directory must be an absolute canonical non-symlink directory",
        ));
    }
    Ok(())
}

pub(crate) fn validate_destination_spelling(destination: &Path) -> Result<(), Box<dyn Error>> {
    if !destination.is_absolute() || destination.file_name().is_none() {
        return Err(invalid_data("promotion destination path must be absolute"));
    }
    let parent = destination
        .parent()
        .ok_or_else(|| invalid_data("promotion destination has no parent"))?;
    if fs::canonicalize(parent)? != parent {
        return Err(invalid_data(
            "promotion destination parent must be canonical",
        ));
    }
    Ok(())
}

fn reject_overlapping_paths(
    source: &Path,
    destination: &Path,
    receipt_directory: &Path,
) -> Result<(), Box<dyn Error>> {
    if receipt_directory.starts_with(source)
        || receipt_directory.starts_with(destination)
        || source.starts_with(receipt_directory)
        || destination.starts_with(receipt_directory)
    {
        return Err(invalid_data(
            "receipt directory must not overlap the source or destination tree",
        ));
    }
    Ok(())
}

fn validate_source_identity(source: &Path, intent: &PromotionIntent) -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::MetadataExt as _;

    let metadata = fs::symlink_metadata(source)?;
    if fs::canonicalize(source)? != source
        || !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.dev() != intent.source_device_id
        || metadata.ino() != intent.source_inode
    {
        return Err(invalid_data("prepared promotion source identity changed"));
    }
    Ok(())
}

fn validate_destination_parent(path: &Path) -> Result<fs::Metadata, Box<dyn Error>> {
    let metadata = fs::symlink_metadata(path)?;
    if fs::canonicalize(path)? != path || !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(invalid_data(
            "promotion destination parent must be a canonical non-symlink directory",
        ));
    }
    Ok(metadata)
}

fn validate_prepared_destination_parent(intent: &PromotionIntent) -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::MetadataExt as _;

    let parent = intent
        .destination
        .parent()
        .ok_or_else(|| invalid_data("promotion destination has no parent"))?;
    let metadata = validate_destination_parent(parent)?;
    if metadata.dev() != intent.destination_parent_device_id
        || metadata.ino() != intent.destination_parent_inode
    {
        return Err(invalid_data(
            "prepared promotion destination parent identity changed",
        ));
    }
    Ok(())
}

pub(crate) fn create_journal_directory(path: &Path) -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::DirBuilderExt as _;

    let parent = path
        .parent()
        .ok_or_else(|| invalid_data("receipt directory has no parent"))?;
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700).create(path)?;
    validate_existing_journal_directory(path)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub(crate) fn publish_new_file(
    directory: &Path,
    final_name: &str,
    bytes: &[u8],
) -> Result<(), Box<dyn Error>> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    use std::os::unix::fs::OpenOptionsExt as _;

    if !matches!(final_name, INTENT_FILE | BUNDLE_FILE) {
        return Err(invalid_data("journal file name is not permitted"));
    }
    validate_existing_journal_directory(directory)?;
    let final_path = directory.join(final_name);
    if path_exists_no_follow(&final_path)? {
        if read_bounded_regular_file(&final_path)? == bytes {
            return Ok(());
        }
        return Err(invalid_data(
            "journal file already exists with different content",
        ));
    }
    let pending_path = directory.join(format!(".{final_name}.pending"));
    if path_exists_no_follow(&pending_path)? {
        if read_bounded_regular_file(&pending_path)? != bytes {
            return Err(invalid_data("pending journal file has different content"));
        }
    } else {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&pending_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    renameat_with(CWD, &pending_path, CWD, &final_path, RenameFlags::NOREPLACE)
        .map_err(std::io::Error::from)?;
    File::open(directory)?.sync_all()?;
    if read_bounded_regular_file(&final_path)? != bytes {
        return Err(invalid_data(
            "published journal file differs from requested bytes",
        ));
    }
    Ok(())
}

pub(crate) fn path_exists_no_follow(path: &Path) -> Result<bool, std::io::Error> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub(crate) fn invalid_data(message: &'static str) -> Box<dyn Error> {
    Box::new(std::io::Error::new(ErrorKind::InvalidData, message))
}

#[cfg(test)]
mod tests {
    use super::{
        BUNDLE_FILE, DurablePromotionBundle, INTENT_FILE, prepare_journal, promote_with_journal,
        read_bounded_regular_file, resume_with_journal,
    };
    use local_ai_core::{
        ARTIFACT_MANIFEST_FORMAT_VERSION, ArtifactManifest, ArtifactManifestEntry,
        ArtifactProvider, ArtifactRepositoryType, ArtifactSource, Sha256Digest,
    };
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::PathBuf;

    const CONTENT: &[u8] = b"tiny exact model fixture";

    struct Fixture {
        _temporary: tempfile::TempDir,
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
            let source = root.join("staging");
            fs::create_dir(&source).expect("source directory");
            fs::write(source.join("model.bin"), CONTENT).expect("fixture model");
            let destination_parent = root.join("artifact-parent");
            fs::create_dir(&destination_parent).expect("destination parent");
            let destination = destination_parent.join("promoted");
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
                declared_total_bytes: u64::try_from(CONTENT.len()).expect("fixture length"),
                files: vec![ArtifactManifestEntry {
                    path: "model.bin".to_owned(),
                    size_bytes: u64::try_from(CONTENT.len()).expect("fixture length"),
                    source_blob_id: "0000000000000000000000000000000000000000".to_owned(),
                    expected_sha256: Some(Sha256Digest::hash(CONTENT)),
                    xet_hash: None,
                }],
            };
            let manifest_path = root.join("manifest.json");
            fs::write(
                &manifest_path,
                serde_json::to_vec_pretty(&manifest).expect("serialize manifest"),
            )
            .expect("write manifest");
            Self {
                _temporary: temporary,
                source,
                destination,
                receipt_directory,
                manifest_path,
                manifest,
            }
        }

        fn load_bundle(&self) -> DurablePromotionBundle {
            let bytes = read_bounded_regular_file(&self.receipt_directory.join(BUNDLE_FILE))
                .expect("read bundle");
            serde_json::from_slice(&bytes).expect("parse bundle")
        }
    }

    #[test]
    fn successful_promotion_retains_linked_intent_and_bundle() {
        let fixture = Fixture::new();
        let summary = promote_with_journal(
            &fixture.manifest_path,
            &fixture.source,
            &fixture.destination,
            &fixture.receipt_directory,
            2,
        )
        .expect("journaled promotion");
        assert_eq!(summary.status, "passed");
        assert!(!fixture.source.exists());
        assert_eq!(
            fs::read(fixture.destination.join("model.bin")).unwrap(),
            CONTENT
        );
        assert!(fixture.receipt_directory.join(INTENT_FILE).is_file());
        assert!(fixture.receipt_directory.join(BUNDLE_FILE).is_file());
        let bundle = fixture.load_bundle();
        bundle
            .promotion
            .validate_against(&fixture.manifest, &bundle.snapshot)
            .expect("linked bundle");
    }

    #[test]
    fn existing_receipt_directory_fails_before_model_mutation() {
        let fixture = Fixture::new();
        fs::create_dir(&fixture.receipt_directory).expect("collision directory");
        let error = promote_with_journal(
            &fixture.manifest_path,
            &fixture.source,
            &fixture.destination,
            &fixture.receipt_directory,
            2,
        )
        .expect_err("receipt collision must fail");
        assert!(error.to_string().contains("already exists"));
        assert_eq!(fs::read(fixture.source.join("model.bin")).unwrap(), CONTENT);
        assert!(!fixture.destination.exists());
    }

    #[test]
    fn resume_promotes_a_prepared_source() {
        let fixture = Fixture::new();
        prepare_journal(
            &fixture.manifest,
            &fixture.source,
            &fixture.destination,
            &fixture.receipt_directory,
            2,
        )
        .expect("prepared journal");
        resume_with_journal(&fixture.manifest_path, &fixture.receipt_directory)
            .expect("resume prepared promotion");
        assert!(!fixture.source.exists());
        assert!(fixture.destination.exists());
        assert!(fixture.receipt_directory.join(BUNDLE_FILE).is_file());
    }

    #[test]
    fn resume_recovers_a_moved_artifact_without_a_false_new_action() {
        use rustix::fs::{CWD, RenameFlags, renameat_with};

        let fixture = Fixture::new();
        let intent = prepare_journal(
            &fixture.manifest,
            &fixture.source,
            &fixture.destination,
            &fixture.receipt_directory,
            2,
        )
        .expect("prepared journal");
        renameat_with(
            CWD,
            &fixture.source,
            CWD,
            &fixture.destination,
            RenameFlags::NOREPLACE,
        )
        .expect("simulate crash after rename");
        assert_ne!(
            fs::metadata(&fixture.destination)
                .expect("moved root")
                .permissions()
                .mode()
                & 0o7777,
            0o500
        );
        assert!(!fixture.receipt_directory.join(BUNDLE_FILE).exists());
        resume_with_journal(&fixture.manifest_path, &fixture.receipt_directory)
            .expect("recover moved promotion");
        assert!(fixture.receipt_directory.join(BUNDLE_FILE).is_file());
        let bundle = fixture.load_bundle();
        assert_eq!(bundle.promotion.root_device_id, intent.source_device_id);
        assert_eq!(bundle.promotion.root_inode, intent.source_inode);
    }

    #[test]
    fn resume_publishes_an_exact_pending_bundle_after_crash() {
        let fixture = Fixture::new();
        promote_with_journal(
            &fixture.manifest_path,
            &fixture.source,
            &fixture.destination,
            &fixture.receipt_directory,
            2,
        )
        .expect("journaled promotion");
        let bundle_path = fixture.receipt_directory.join(BUNDLE_FILE);
        let pending_path = fixture
            .receipt_directory
            .join(format!(".{BUNDLE_FILE}.pending"));
        fs::rename(&bundle_path, &pending_path).expect("simulate pre-publication crash");
        resume_with_journal(&fixture.manifest_path, &fixture.receipt_directory)
            .expect("publish retained pending bundle");
        assert!(bundle_path.is_file());
        assert!(!pending_path.exists());
    }

    #[test]
    fn changed_intent_is_rejected_without_model_mutation() {
        let fixture = Fixture::new();
        prepare_journal(
            &fixture.manifest,
            &fixture.source,
            &fixture.destination,
            &fixture.receipt_directory,
            2,
        )
        .expect("prepared journal");
        let intent_path = fixture.receipt_directory.join(INTENT_FILE);
        let mut value: serde_json::Value =
            serde_json::from_slice(&read_bounded_regular_file(&intent_path).expect("read intent"))
                .expect("parse intent");
        value["source_inode"] = serde_json::json!(1);
        fs::write(&intent_path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
        assert!(resume_with_journal(&fixture.manifest_path, &fixture.receipt_directory).is_err());
        assert!(fixture.source.exists());
        assert!(!fixture.destination.exists());
    }

    #[test]
    fn reformatted_committed_intent_is_rejected() {
        let fixture = Fixture::new();
        promote_with_journal(
            &fixture.manifest_path,
            &fixture.source,
            &fixture.destination,
            &fixture.receipt_directory,
            2,
        )
        .expect("promote fixture");
        let intent_path = fixture.receipt_directory.join(INTENT_FILE);
        let mut intent_bytes = read_bounded_regular_file(&intent_path).expect("read intent");
        intent_bytes.push(b'\n');
        fs::write(&intent_path, intent_bytes).expect("reformat intent");
        assert!(resume_with_journal(&fixture.manifest_path, &fixture.receipt_directory).is_err());
        assert!(fixture.destination.exists());
    }

    #[test]
    fn changed_destination_parent_is_rejected_before_promotion() {
        let fixture = Fixture::new();
        prepare_journal(
            &fixture.manifest,
            &fixture.source,
            &fixture.destination,
            &fixture.receipt_directory,
            2,
        )
        .expect("prepare journal");
        let parent = fixture.destination.parent().unwrap();
        let replaced = parent.with_file_name("artifact-parent-replaced");
        fs::rename(parent, &replaced).expect("move prepared destination parent");
        fs::create_dir(parent).expect("replace destination parent");
        assert!(resume_with_journal(&fixture.manifest_path, &fixture.receipt_directory).is_err());
        assert!(fixture.source.exists());
        assert!(!fixture.destination.exists());
    }

    #[test]
    fn overlapping_receipt_path_is_rejected() {
        let fixture = Fixture::new();
        let nested_receipt = fixture.source.join("receipt");
        assert!(
            promote_with_journal(
                &fixture.manifest_path,
                &fixture.source,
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
    fn linked_journal_input_is_rejected() {
        let fixture = Fixture::new();
        prepare_journal(
            &fixture.manifest,
            &fixture.source,
            &fixture.destination,
            &fixture.receipt_directory,
            2,
        )
        .expect("prepared journal");
        fs::hard_link(
            fixture.receipt_directory.join(INTENT_FILE),
            fixture.receipt_directory.join("intent-copy.json"),
        )
        .expect("hard-linked intent");
        assert!(resume_with_journal(&fixture.manifest_path, &fixture.receipt_directory).is_err());
        assert!(fixture.source.exists());
        assert!(!fixture.destination.exists());
    }
}
