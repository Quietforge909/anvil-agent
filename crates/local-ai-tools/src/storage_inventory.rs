use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, ResolveFlags, Stat, fstat, fstatvfs, openat2, statat,
};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    path::{Path, PathBuf},
};
use thiserror::Error;

pub const STORAGE_INVENTORY_SCHEMA: &str = "local-ai-storage-inventory-v1";

const RESOLVE_INVENTORY: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV);

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageClass {
    Source,
    SourceHistory,
    Model,
    DurableState,
    DurableEvidence,
    EvaluationWorkspace,
    ReproducibleCache,
    Log,
    OwnerData,
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StorageInventoryRoot {
    pub path: PathBuf,
    pub class: StorageClass,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StorageInventoryLimits {
    pub maximum_roots: usize,
    pub maximum_entries: u64,
    pub maximum_depth: usize,
}

impl Default for StorageInventoryLimits {
    fn default() -> Self {
        Self {
            maximum_roots: 32,
            maximum_entries: 2_000_000,
            maximum_depth: 128,
        }
    }
}

impl StorageInventoryLimits {
    fn validate(self) -> Result<Self, StorageInventoryError> {
        if self.maximum_roots == 0
            || self.maximum_roots > 256
            || self.maximum_entries == 0
            || self.maximum_depth == 0
            || self.maximum_depth > 1_024
        {
            return Err(StorageInventoryError::InvalidLimits);
        }
        Ok(self)
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StorageTotals {
    pub regular_files: u64,
    pub directories: u64,
    pub symlinks_skipped: u64,
    pub other_entries: u64,
    pub hard_link_duplicates: u64,
    pub logical_bytes: u64,
    pub unique_allocated_bytes: u64,
}

impl StorageTotals {
    fn add(&mut self, other: &Self) -> Result<(), StorageInventoryError> {
        self.regular_files = checked_add(self.regular_files, other.regular_files)?;
        self.directories = checked_add(self.directories, other.directories)?;
        self.symlinks_skipped = checked_add(self.symlinks_skipped, other.symlinks_skipped)?;
        self.other_entries = checked_add(self.other_entries, other.other_entries)?;
        self.hard_link_duplicates =
            checked_add(self.hard_link_duplicates, other.hard_link_duplicates)?;
        self.logical_bytes = checked_add(self.logical_bytes, other.logical_bytes)?;
        self.unique_allocated_bytes =
            checked_add(self.unique_allocated_bytes, other.unique_allocated_bytes)?;
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StorageRootReport {
    pub path: PathBuf,
    pub class: StorageClass,
    pub device_id: u64,
    pub inode: u64,
    pub filesystem_total_bytes: u64,
    pub filesystem_available_bytes: u64,
    pub totals: StorageTotals,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StorageInventoryReport {
    pub schema: String,
    pub roots: Vec<StorageRootReport>,
    pub totals: StorageTotals,
}

pub fn inspect_storage_roots(
    roots: &[StorageInventoryRoot],
    limits: StorageInventoryLimits,
) -> Result<StorageInventoryReport, StorageInventoryError> {
    let limits = limits.validate()?;
    if roots.is_empty() || roots.len() > limits.maximum_roots {
        return Err(StorageInventoryError::InvalidRootCount);
    }
    let mut canonical = roots
        .iter()
        .map(|root| validate_root(root).map(|path| (path, root.class)))
        .collect::<Result<Vec<_>, _>>()?;
    canonical.sort_by(|left, right| left.0.cmp(&right.0));
    for pair in canonical.windows(2) {
        if pair[1].0.starts_with(&pair[0].0) {
            return Err(StorageInventoryError::OverlappingRoots {
                ancestor: pair[0].0.clone(),
                descendant: pair[1].0.clone(),
            });
        }
    }

    let mut seen_regular_files = BTreeSet::new();
    let mut observed_entries = 0_u64;
    let mut reports = Vec::with_capacity(canonical.len());
    let mut totals = StorageTotals::default();
    for (path, class) in canonical {
        let root = File::open(&path)?;
        let stat = fstat(&root).map_err(errno)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
            return Err(StorageInventoryError::RootNotDirectory(path));
        }
        let filesystem = fstatvfs(&root).map_err(errno)?;
        let fragment_size = filesystem.f_frsize;
        let filesystem_total_bytes = checked_mul(filesystem.f_blocks, fragment_size)?;
        let filesystem_available_bytes = checked_mul(filesystem.f_bavail, fragment_size)?;
        let mut root_totals = StorageTotals {
            directories: 1,
            ..StorageTotals::default()
        };
        scan_directory(
            &root,
            stat.st_dev,
            0,
            limits,
            &mut observed_entries,
            &mut seen_regular_files,
            &mut root_totals,
        )?;
        totals.add(&root_totals)?;
        reports.push(StorageRootReport {
            path,
            class,
            device_id: stat.st_dev,
            inode: stat.st_ino,
            filesystem_total_bytes,
            filesystem_available_bytes,
            totals: root_totals,
        });
    }
    Ok(StorageInventoryReport {
        schema: STORAGE_INVENTORY_SCHEMA.into(),
        roots: reports,
        totals,
    })
}

fn validate_root(root: &StorageInventoryRoot) -> Result<PathBuf, StorageInventoryError> {
    if !root.path.is_absolute() || root.path == Path::new("/") {
        return Err(StorageInventoryError::UnsafeRoot(root.path.clone()));
    }
    let metadata = fs::symlink_metadata(&root.path)?;
    if metadata.file_type().is_symlink() {
        return Err(StorageInventoryError::SymlinkRoot(root.path.clone()));
    }
    let canonical = fs::canonicalize(&root.path)?;
    if canonical != root.path {
        return Err(StorageInventoryError::NonCanonicalRoot {
            supplied: root.path.clone(),
            canonical,
        });
    }
    Ok(root.path.clone())
}

#[allow(clippy::too_many_arguments)]
fn scan_directory(
    directory: &File,
    root_device: u64,
    depth: usize,
    limits: StorageInventoryLimits,
    observed_entries: &mut u64,
    seen_regular_files: &mut BTreeSet<(u64, u64)>,
    totals: &mut StorageTotals,
) -> Result<(), StorageInventoryError> {
    if depth >= limits.maximum_depth {
        return Err(StorageInventoryError::DepthLimit {
            maximum: limits.maximum_depth,
        });
    }
    let mut entries = Dir::read_from(directory).map_err(errno)?;
    while let Some(entry) = entries.read() {
        let entry = entry.map_err(errno)?;
        if matches!(entry.file_name().to_bytes(), b"." | b"..") {
            continue;
        }
        *observed_entries = checked_add(*observed_entries, 1)?;
        if *observed_entries > limits.maximum_entries {
            return Err(StorageInventoryError::EntryLimit {
                maximum: limits.maximum_entries,
            });
        }
        let stat = statat(directory, entry.file_name(), AtFlags::SYMLINK_NOFOLLOW)
            .map_err(map_entry_error)?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => {
                if stat.st_dev != root_device {
                    return Err(StorageInventoryError::CrossFilesystemEntry);
                }
                totals.directories = checked_add(totals.directories, 1)?;
                let child = openat2(
                    directory,
                    entry.file_name(),
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                    RESOLVE_INVENTORY,
                )
                .map_err(map_entry_error)?;
                let child = File::from(child);
                let child_stat = fstat(&child).map_err(errno)?;
                if identity(&child_stat) != identity(&stat) {
                    return Err(StorageInventoryError::EntryChangedDuringScan);
                }
                scan_directory(
                    &child,
                    root_device,
                    depth + 1,
                    limits,
                    observed_entries,
                    seen_regular_files,
                    totals,
                )?;
            }
            FileType::RegularFile => record_regular_file(&stat, seen_regular_files, totals)?,
            FileType::Symlink => {
                totals.symlinks_skipped = checked_add(totals.symlinks_skipped, 1)?;
            }
            _ => totals.other_entries = checked_add(totals.other_entries, 1)?,
        }
    }
    Ok(())
}

fn record_regular_file(
    stat: &Stat,
    seen_regular_files: &mut BTreeSet<(u64, u64)>,
    totals: &mut StorageTotals,
) -> Result<(), StorageInventoryError> {
    totals.regular_files = checked_add(totals.regular_files, 1)?;
    let logical_bytes = u64::try_from(stat.st_size).map_err(|_| StorageInventoryError::Overflow)?;
    totals.logical_bytes = checked_add(totals.logical_bytes, logical_bytes)?;
    if seen_regular_files.insert(identity(stat)) {
        let blocks = u64::try_from(stat.st_blocks).map_err(|_| StorageInventoryError::Overflow)?;
        totals.unique_allocated_bytes =
            checked_add(totals.unique_allocated_bytes, checked_mul(blocks, 512)?)?;
    } else {
        totals.hard_link_duplicates = checked_add(totals.hard_link_duplicates, 1)?;
    }
    Ok(())
}

const fn identity(stat: &Stat) -> (u64, u64) {
    (stat.st_dev, stat.st_ino)
}

fn checked_add(left: u64, right: u64) -> Result<u64, StorageInventoryError> {
    left.checked_add(right)
        .ok_or(StorageInventoryError::Overflow)
}

fn checked_mul(left: u64, right: u64) -> Result<u64, StorageInventoryError> {
    left.checked_mul(right)
        .ok_or(StorageInventoryError::Overflow)
}

fn errno(error: Errno) -> StorageInventoryError {
    StorageInventoryError::Io(std::io::Error::from(error))
}

fn map_entry_error(error: Errno) -> StorageInventoryError {
    if matches!(error, Errno::NOENT | Errno::STALE) {
        StorageInventoryError::EntryChangedDuringScan
    } else if matches!(error, Errno::XDEV | Errno::LOOP) {
        StorageInventoryError::UnsafeEntry
    } else {
        errno(error)
    }
}

#[derive(Debug, Error)]
pub enum StorageInventoryError {
    #[error("storage inventory limits are invalid")]
    InvalidLimits,
    #[error("storage inventory root count is invalid")]
    InvalidRootCount,
    #[error("storage inventory root is unsafe: {0}")]
    UnsafeRoot(PathBuf),
    #[error("storage inventory root is a symbolic link: {0}")]
    SymlinkRoot(PathBuf),
    #[error("storage inventory root is not canonical: {supplied} resolves to {canonical}")]
    NonCanonicalRoot {
        supplied: PathBuf,
        canonical: PathBuf,
    },
    #[error("storage inventory root is not a directory: {0}")]
    RootNotDirectory(PathBuf),
    #[error("storage inventory roots overlap: {ancestor} contains {descendant}")]
    OverlappingRoots {
        ancestor: PathBuf,
        descendant: PathBuf,
    },
    #[error("storage inventory exceeded {maximum} entries")]
    EntryLimit { maximum: u64 },
    #[error("storage inventory exceeded depth {maximum}")]
    DepthLimit { maximum: usize },
    #[error("storage inventory entry crossed a filesystem boundary")]
    CrossFilesystemEntry,
    #[error("storage inventory entry changed during the scan")]
    EntryChangedDuringScan,
    #[error("storage inventory rejected an unsafe entry")]
    UnsafeEntry,
    #[error("storage inventory counter overflowed")]
    Overflow,
    #[error("storage inventory I/O failed: {0}")]
    Io(#[from] std::io::Error),
}
