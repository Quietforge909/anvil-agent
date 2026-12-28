// Historical fixtures must restore the old table contract, not only user_version.
pub fn restore_v27_worker_events(connection: &rusqlite::Connection) {
    connection
        .pragma_update(None, "foreign_keys", "OFF")
        .unwrap();
    let sql: String = connection
        .query_row(
            "SELECT sql FROM sqlite_master WHERE name='worker_lease_events'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(sql.contains("'handed_off'"));
    connection
        .execute_batch(
            &sql.replacen("worker_lease_events", "worker_lease_events_old", 1)
                .replace(", 'handed_off'", ""),
        )
        .unwrap();
    connection.execute_batch("INSERT INTO worker_lease_events_old SELECT * FROM worker_lease_events; DROP TABLE worker_lease_events; ALTER TABLE worker_lease_events_old RENAME TO worker_lease_events; CREATE INDEX worker_lease_events_by_task ON worker_lease_events(task_id,lane,event_seq); CREATE INDEX worker_lease_events_by_lease ON worker_lease_events(lease_id,event_seq); CREATE TRIGGER worker_lease_events_no_update BEFORE UPDATE ON worker_lease_events BEGIN SELECT RAISE(ABORT,'worker lease events are append-only'); END; CREATE TRIGGER worker_lease_events_no_delete BEFORE DELETE ON worker_lease_events BEGIN SELECT RAISE(ABORT,'worker lease events are append-only'); END;").unwrap();
    connection
        .pragma_update(None, "foreign_keys", "ON")
        .unwrap();
}
