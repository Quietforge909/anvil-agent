use super::*;

const TIME: &str = "2026-10-25T00:00:00Z";

struct Fixture {
    source: tempfile::TempDir,
    _state: tempfile::TempDir,
    catalog: ProjectCatalog,
    revision: Sha256Digest,
}

fn fixture() -> Fixture {
    let source = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    fs::write(source.path().join("a.py"), b"ANSWER = 1\n").unwrap();
    let mut catalog = ProjectCatalog::open(
        state.path().join("catalog.sqlite"),
        ProjectId::new(),
        source.path(),
        ProjectIndexLimits::default(),
        TIME,
    )
    .unwrap();
    let revision = catalog.refresh(TIME).unwrap().current_workspace_revision;
    Fixture {
        source,
        _state: state,
        catalog,
        revision,
    }
}

fn snapshot_json(catalog: &ProjectCatalog, snapshot: Sha256Digest) -> String {
    catalog
        .connection
        .query_row(
            "SELECT snapshot_json FROM project_snapshots WHERE snapshot_sha256 = ?1",
            [snapshot.as_bytes().as_slice()],
            |row| row.get(0),
        )
        .unwrap()
}

fn rewrite_snapshot(catalog: &ProjectCatalog, snapshot: Sha256Digest, json: &str, rehash: bool) {
    let external = Connection::open(&catalog.state_path).unwrap();
    external
        .execute_batch("DROP TRIGGER project_snapshots_reject_update")
        .unwrap();
    if rehash {
        external
            .execute(
                "UPDATE project_snapshots SET snapshot_json = ?1, snapshot_json_sha256 = ?2
             WHERE snapshot_sha256 = ?3",
                params![
                    json,
                    Sha256Digest::hash(json.as_bytes()).as_bytes().as_slice(),
                    snapshot.as_bytes().as_slice()
                ],
            )
            .unwrap();
    } else {
        external
            .execute(
                "UPDATE project_snapshots SET snapshot_json = ?1 WHERE snapshot_sha256 = ?2",
                params![json, snapshot.as_bytes().as_slice()],
            )
            .unwrap();
    }
}

#[test]
fn changed_source_is_rejected_after_a_validated_read() {
    let f = fixture();
    let read = f.catalog.require_snapshot_read(f.revision).unwrap();
    f.catalog.verify_snapshot_read(&read, f.revision).unwrap();
    fs::write(f.source.path().join("a.py"), b"ANSWER = 2\n").unwrap();
    assert!(matches!(
        f.catalog.verify_snapshot_read(&read, f.revision),
        Err(ProjectCatalogError::Source(
            ProjectSourceError::RevisionChanged { .. }
        ))
    ));
}

#[test]
fn newly_added_source_is_rejected_after_a_validated_read() {
    let f = fixture();
    let read = f.catalog.require_snapshot_read(f.revision).unwrap();
    fs::write(f.source.path().join("new.py"), b"NEW = 2\n").unwrap();
    assert!(matches!(
        f.catalog.verify_snapshot_read(&read, f.revision),
        Err(ProjectCatalogError::Source(
            ProjectSourceError::RevisionChanged { .. }
        ))
    ));
}

#[test]
fn stale_context_is_rejected_even_when_snapshot_bytes_are_identical() {
    let f = fixture();
    let read = f.catalog.require_snapshot_read(f.revision).unwrap();
    f.catalog.mark_context_stale(TIME).unwrap();
    assert!(matches!(
        f.catalog.verify_snapshot_read(&read, f.revision),
        Err(ProjectCatalogError::ContextStale)
    ));
}

#[test]
fn raw_checksum_corruption_is_detected_after_a_validated_read() {
    let f = fixture();
    let read = f.catalog.require_snapshot_read(f.revision).unwrap();
    let json = snapshot_json(&f.catalog, read.snapshot.snapshot_sha256) + " ";
    rewrite_snapshot(&f.catalog, read.snapshot.snapshot_sha256, &json, false);
    assert!(matches!(
        f.catalog.verify_snapshot_read(&read, f.revision),
        Err(ProjectCatalogError::CorruptSnapshot)
    ));
}

#[test]
fn changed_record_must_pass_semantic_identity_even_with_a_valid_checksum() {
    let f = fixture();
    let read = f.catalog.require_snapshot_read(f.revision).unwrap();
    let mut value: serde_json::Value =
        serde_json::from_str(&snapshot_json(&f.catalog, read.snapshot.snapshot_sha256)).unwrap();
    value["files"][0]["path"] = serde_json::json!("wrong.py");
    rewrite_snapshot(
        &f.catalog,
        read.snapshot.snapshot_sha256,
        &serde_json::to_string(&value).unwrap(),
        true,
    );
    assert!(matches!(
        f.catalog.verify_snapshot_read(&read, f.revision),
        Err(ProjectCatalogError::CorruptSnapshot)
    ));
}

#[test]
fn changed_valid_record_encoding_takes_the_complete_validation_path() {
    let f = fixture();
    let read = f.catalog.require_snapshot_read(f.revision).unwrap();
    let json = snapshot_json(&f.catalog, read.snapshot.snapshot_sha256) + "\n";
    rewrite_snapshot(&f.catalog, read.snapshot.snapshot_sha256, &json, true);
    f.catalog.verify_snapshot_read(&read, f.revision).unwrap();
    assert_eq!(
        f.catalog.require_snapshot(f.revision).unwrap(),
        read.snapshot.as_ref().clone()
    );
}

#[test]
fn refreshed_changed_head_is_rejected_by_the_earlier_read() {
    let mut f = fixture();
    let read = f.catalog.require_snapshot_read(f.revision).unwrap();
    fs::write(f.source.path().join("a.py"), b"ANSWER = 2\n").unwrap();
    let new = f.catalog.refresh("2026-10-25T00:00:01Z").unwrap();
    assert_ne!(new.current_workspace_revision, f.revision);
    assert!(matches!(f.catalog.verify_snapshot_read(&read, f.revision),
        Err(ProjectCatalogError::RevisionMismatch { expected, actual })
        if expected == f.revision && actual == new.current_workspace_revision));
}

#[test]
fn a_read_from_another_project_is_never_reused() {
    let f = fixture();
    let other = fixture();
    let read = f.catalog.require_snapshot_read(f.revision).unwrap();
    assert!(matches!(
        other.catalog.verify_snapshot_read(&read, f.revision),
        Err(ProjectCatalogError::WrongProjectSnapshot)
    ));
}

#[test]
fn the_expected_revision_still_binds_the_reused_read() {
    let f = fixture();
    let read = f.catalog.require_snapshot_read(f.revision).unwrap();
    let different = Sha256Digest::hash(b"a different requested revision");
    assert!(matches!(f.catalog.verify_snapshot_read(&read, different),
        Err(ProjectCatalogError::RevisionMismatch { expected, actual })
        if expected == different && actual == f.revision));
}
