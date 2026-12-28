use super::*;
fn old_core() -> (tempfile::TempDir, MemoryStore, String) {
    let root = tempfile::tempdir().unwrap();
    let mut store = MemoryStore::open(root.path().join("memory.db"), 1).unwrap();
    let c = &mut store.connection;
    c.pragma_update(None, "foreign_keys", "OFF").unwrap();
    let sql: String = c
        .query_row(
            "SELECT sql FROM sqlite_master WHERE name='worker_lease_events'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    c.execute_batch(
        &sql.replacen("worker_lease_events", "worker_lease_events_old", 1)
            .replace(", 'handed_off'", ""),
    )
    .unwrap();
    c.execute_batch("INSERT INTO worker_lease_events_old SELECT * FROM worker_lease_events; DROP TABLE worker_lease_events; ALTER TABLE worker_lease_events_old RENAME TO worker_lease_events; CREATE INDEX worker_lease_events_by_task ON worker_lease_events(task_id,lane,event_seq); CREATE INDEX worker_lease_events_by_lease ON worker_lease_events(lease_id,event_seq); CREATE TRIGGER worker_lease_events_no_update BEFORE UPDATE ON worker_lease_events BEGIN SELECT RAISE(ABORT,'worker lease events are append-only'); END; CREATE TRIGGER worker_lease_events_no_delete BEFORE DELETE ON worker_lease_events BEGIN SELECT RAISE(ABORT,'worker lease events are append-only'); END; DELETE FROM schema_migrations WHERE version=28; PRAGMA user_version=27;").unwrap();
    c.pragma_update(None, "foreign_keys", "ON").unwrap();
    let original = c
        .query_row(
            "SELECT sql FROM sqlite_master WHERE name='worker_lease_events'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    (root, store, original)
}
fn unchanged(c: &Connection, sql: &str) {
    assert_eq!(
        c.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        27
    );
    assert_eq!(
        c.pragma_query_value(None, "foreign_keys", |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        c.query_row(
            "SELECT sql FROM sqlite_master WHERE name='worker_lease_events'",
            [],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        sql
    );
    assert_eq!(
        c.query_row(
            "SELECT count(*) FROM schema_migrations WHERE version=28",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    assert_eq!(
        c.query_row(
            "SELECT count(*) FROM sqlite_master WHERE name='worker_lease_events_v28'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
}
#[test]
fn migration_error_after_table_replacement_rolls_back_and_restores_fk() {
    let (_root, mut store, original) = old_core();
    let c = &mut store.connection;
    // Force a failure at CREATE INDEX, after source DROP/target RENAME inside the transaction.
    c.execute_batch("DROP INDEX worker_lease_events_by_task; CREATE TABLE migration_failure_fixture(marker TEXT); CREATE INDEX worker_lease_events_by_task ON migration_failure_fixture(marker);").unwrap();
    assert!(migrate_worker_handoff(c, 2).is_err());
    unchanged(c, &original);
    c.execute_batch("DROP INDEX worker_lease_events_by_task; CREATE INDEX worker_lease_events_by_task ON worker_lease_events(task_id,lane,event_seq); DROP TABLE migration_failure_fixture;").unwrap();
    migrate_worker_handoff(c, 3).unwrap();
    assert_eq!(
        c.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        28
    );
    assert_eq!(
        c.pragma_query_value(None, "foreign_keys", |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
}
#[test]
fn preexisting_fk_violation_rejects_without_mutation() {
    let (_root, mut store, original) = old_core();
    let c = &mut store.connection;
    c.execute_batch("CREATE TABLE migration_foreign_fixture(id TEXT REFERENCES worker_lease_events(event_id)); PRAGMA foreign_keys=OFF; INSERT INTO migration_foreign_fixture VALUES('missing-event'); PRAGMA foreign_keys=ON;").unwrap();
    assert!(matches!(
        migrate_worker_handoff(c, 2),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    unchanged(c, &original);
}
