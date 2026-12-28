#![cfg(target_os = "linux")]

use local_ai_tools::{
    StorageClass, StorageInventoryError, StorageInventoryLimits, StorageInventoryRoot,
    inspect_storage_roots,
};
use std::{fs, os::unix::fs::symlink};
use tempfile::TempDir;

fn root(path: &std::path::Path, class: StorageClass) -> StorageInventoryRoot {
    StorageInventoryRoot {
        path: path.to_owned(),
        class,
    }
}

#[test]
fn explicit_classes_are_measured_without_following_links_or_double_counting_hard_links() {
    let first = TempDir::new().expect("first root");
    let second = TempDir::new().expect("second root");
    fs::create_dir(first.path().join("nested")).expect("nested");
    fs::write(first.path().join("nested/source.rs"), b"12345").expect("source");
    fs::hard_link(
        first.path().join("nested/source.rs"),
        first.path().join("duplicate.rs"),
    )
    .expect("hard link");
    symlink(second.path(), first.path().join("outside-link")).expect("directory link");
    fs::write(second.path().join("model.bin"), b"1234567").expect("model");

    let report = inspect_storage_roots(
        &[
            root(first.path(), StorageClass::Source),
            root(second.path(), StorageClass::Model),
        ],
        StorageInventoryLimits::default(),
    )
    .expect("inventory");

    assert_eq!(report.schema, "local-ai-storage-inventory-v1");
    assert_eq!(report.roots.len(), 2);
    assert_eq!(
        report
            .roots
            .iter()
            .find(|item| item.path == first.path())
            .expect("source root")
            .class,
        StorageClass::Source
    );
    assert_eq!(
        report
            .roots
            .iter()
            .find(|item| item.path == second.path())
            .expect("model root")
            .class,
        StorageClass::Model
    );
    assert_eq!(report.totals.regular_files, 3);
    assert_eq!(report.totals.directories, 3);
    assert_eq!(report.totals.symlinks_skipped, 1);
    assert_eq!(report.totals.hard_link_duplicates, 1);
    assert_eq!(report.totals.logical_bytes, 17);
    assert!(report.totals.unique_allocated_bytes >= 8_192);
}

#[test]
fn unsafe_overlapping_and_bounded_requests_fail_closed() {
    let directory = TempDir::new().expect("root");
    let child = directory.path().join("child");
    fs::create_dir(&child).expect("child");
    symlink(&child, directory.path().join("child-link")).expect("link");

    assert!(matches!(
        inspect_storage_roots(
            &[root(std::path::Path::new("/"), StorageClass::Unknown)],
            StorageInventoryLimits::default(),
        ),
        Err(StorageInventoryError::UnsafeRoot(_))
    ));
    assert!(matches!(
        inspect_storage_roots(
            &[
                root(directory.path(), StorageClass::Source),
                root(&child, StorageClass::ReproducibleCache),
            ],
            StorageInventoryLimits::default(),
        ),
        Err(StorageInventoryError::OverlappingRoots { .. })
    ));
    assert!(matches!(
        inspect_storage_roots(
            &[root(
                &directory.path().join("child-link"),
                StorageClass::Unknown,
            ),],
            StorageInventoryLimits::default(),
        ),
        Err(StorageInventoryError::SymlinkRoot(_))
    ));
    fs::write(child.join("one"), b"1").expect("one");
    fs::write(child.join("two"), b"2").expect("two");
    assert!(matches!(
        inspect_storage_roots(
            &[root(&child, StorageClass::Unknown)],
            StorageInventoryLimits {
                maximum_entries: 1,
                ..StorageInventoryLimits::default()
            },
        ),
        Err(StorageInventoryError::EntryLimit { maximum: 1 })
    ));
}
