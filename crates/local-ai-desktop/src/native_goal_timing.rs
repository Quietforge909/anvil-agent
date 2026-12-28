//! Presentation-only measured worker time. Never a task cutoff or authority.
//! A new process starts a new interval; downtime and lost crash tails are not
//! guessed. Old goals without complete timing retain an explicit partial flag.
use local_ai_host::{filesystem::Root, private_fs};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::{
    cell::{Cell, RefCell},
    path::Path,
    sync::{Arc, Mutex},
    time::Instant,
};

const FILE: &str = "native-goal-clock.sqlite";
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Interval {
    version: u16,
    run: String,
    ordinal: u64,
    start_ms: i64,
    end_ms: i64,
    measured_ms: u64,
}
struct Sample {
    instant: Instant,
    wall_ms: i64,
    active: bool,
    ordinal: u64,
}
#[derive(Clone)]
pub(crate) struct LiveSample {
    run: String,
    ordinal: u64,
    instant: Instant,
    wall_ms: i64,
}
pub(crate) type ClockObserver = Arc<Mutex<Option<LiveSample>>>;
pub(crate) struct LiveObservation {
    run: String,
    ordinal: u64,
    measured_ms: u64,
    wall_ms: i64,
}
pub(crate) fn live_observation(observer: &ClockObserver) -> Option<LiveObservation> {
    observer.lock().ok()?.as_ref().map(|s| LiveObservation {
        run: s.run.clone(),
        ordinal: s.ordinal,
        measured_ms: s.instant.elapsed().as_millis().min(u64::MAX as u128) as u64,
        wall_ms: s.wall_ms,
    })
}
pub(crate) struct WorkClock {
    db: Connection,
    run: String,
    sample: RefCell<Sample>,
    failed: Cell<bool>,
    observer: RefCell<Option<ClockObserver>>,
}

fn database(root: &Path, write: bool) -> Result<Option<Connection>> {
    let root = Root::open(root)?;
    let path = root.path().join(FILE);
    if !path.try_exists()? {
        if !write {
            return Ok(None);
        }
        root.create_private_child(FILE, false)?.sync_all()?;
    }
    let (_file, stamp) = root.open_read(FILE)?;
    if stamp.links != 1 || !private_fs::is_owner_private(&path)? {
        return Err("Goal timing custody changed".into());
    }
    let db = Connection::open_with_flags(
        path,
        if write {
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
        } else {
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
        },
    )?;
    db.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(Some(db))
}
impl WorkClock {
    pub(crate) fn open(root: &Path, binding: &str, now: i64) -> Result<Self> {
        Self::open_with_binding_alias(root, binding, None, now)
    }
    /// The caller must validate a signed relocation before supplying its exact
    /// original scope. No scope is inferred from stored host names or history.
    pub(crate) fn open_with_binding_alias(root: &Path, binding: &str, validated_original: Option<&str>, now: i64) -> Result<Self> {
        let mut db = database(root, true)?.ok_or("Goal timing database missing")?;
        db.execute_batch("PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS scope(id INTEGER PRIMARY KEY CHECK(id=1),binding TEXT NOT NULL); CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY,started_ms INTEGER NOT NULL,closed INTEGER NOT NULL CHECK(closed IN (0,1))); CREATE TABLE IF NOT EXISTS intervals(run TEXT NOT NULL,ordinal INTEGER NOT NULL,record TEXT NOT NULL,sha256 TEXT NOT NULL,PRIMARY KEY(run,ordinal));")?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute("INSERT OR IGNORE INTO scope VALUES(1,?)", [binding])?;
        let old: String = tx.query_row("SELECT binding FROM scope WHERE id=1", [], |r| r.get(0))?;
        if !matches_binding(&old, binding, validated_original) {
            return Err("Goal timing belongs to another chat/task".into());
        }
        if old != binding {
            tx.execute("UPDATE scope SET binding=? WHERE id=1", [binding])?;
        }
        let run = uuid::Uuid::new_v4().to_string();
        tx.execute("INSERT INTO runs VALUES(?,?,0)", params![run, now])?;
        tx.commit()?;
        Ok(Self {
            db,
            run,
            sample: RefCell::new(Sample {
                instant: Instant::now(),
                wall_ms: now,
                active: false,
                ordinal: 0,
            }),
            failed: Cell::new(false),
            observer: RefCell::new(None),
        })
    }
    pub(crate) fn attach(&self, observer: ClockObserver) {
        *self.observer.borrow_mut() = Some(observer);
    }
    fn notify(&self, sample: Option<LiveSample>) {
        if let Some(observer) = self.observer.borrow().as_ref() {
            if let Ok(mut current) = observer.lock() {
                *current = sample;
            }
        }
    }
    pub(crate) fn observe(&self, active: bool, now: i64) -> Result<()> {
        if self.failed.get() {
            return Err("Goal timing lost a boundary; retained measurements are partial".into());
        }
        let instant = Instant::now();
        let measured = self
            .sample
            .borrow()
            .instant
            .elapsed()
            .as_millis()
            .min(u64::MAX as u128) as u64;
        let result = self.observe_measured(active, now, instant, measured);
        if result.is_err() {
            self.failed.set(true);
            self.sample.borrow_mut().active = false;
            self.notify(None);
        }
        result
    }
    fn observe_measured(
        &self,
        active: bool,
        now: i64,
        instant: Instant,
        measured: u64,
    ) -> Result<()> {
        let mut sample = self.sample.borrow_mut();
        if sample.active {
            let row = Interval {
                version: 1,
                run: self.run.clone(),
                ordinal: sample.ordinal,
                start_ms: sample.wall_ms,
                end_ms: now,
                measured_ms: measured,
            };
            let raw = serde_json::to_string(&row)?;
            self.db.execute(
                "INSERT INTO intervals VALUES(?,?,?,?)",
                params![
                    self.run,
                    i64::try_from(sample.ordinal)?,
                    raw,
                    local_ai_core::Sha256Digest::hash(raw.as_bytes()).to_string()
                ],
            )?;
            sample.ordinal = sample
                .ordinal
                .checked_add(1)
                .ok_or("Goal timing overflow")?;
        }
        sample.instant = instant;
        sample.wall_ms = now;
        sample.active = active;
        self.notify(active.then(|| LiveSample {
            run: self.run.clone(),
            ordinal: sample.ordinal,
            instant,
            wall_ms: now,
        }));
        Ok(())
    }
}
fn matches_binding(stored: &str, current: &str, validated_original: Option<&str>) -> bool {
    stored == current || validated_original == Some(stored)
}
impl Drop for WorkClock {
    fn drop(&mut self) {
        // This closes only this actual worker's measured lifetime. A failed
        // publication stays visibly unclosed; readers never invent its tail.
        if self
            .observe(false, crate::native_activity::observed_now_ms())
            .is_ok()
        {
            let _ = self
                .db
                .execute("UPDATE runs SET closed=1 WHERE id=?", [&self.run]);
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct RecordedTime {
    pub active_ms: u64,
    pub complete: bool,
    pub recorded_from_ms: i64,
}
pub(crate) fn recorded_time(
    root: &Path,
    binding: &str,
    goal_start: i64,
    goal_end: i64,
) -> Result<Option<RecordedTime>> {
    recorded_time_with_live(root, binding, goal_start, goal_end, None)
}
pub(crate) fn recorded_time_with_live(
    root: &Path,
    binding: &str,
    goal_start: i64,
    goal_end: i64,
    live: Option<&LiveObservation>,
) -> Result<Option<RecordedTime>> {
    recorded_time_with_live_binding_alias(root, binding, None, goal_start, goal_end, live)
}
/// Read the exact signed source scope before Resume adopts the destination.
/// This projection never changes scope, runs, intervals, or clock completeness.
pub(crate) fn recorded_time_with_live_binding_alias(
    root: &Path,
    binding: &str,
    validated_original: Option<&str>,
    goal_start: i64,
    goal_end: i64,
    live: Option<&LiveObservation>,
) -> Result<Option<RecordedTime>> {
    let Some(db) = database(root, false)? else {
        return Ok(None);
    };
    // One read snapshot across run lifetimes and intervals while a worker may
    // publish another boundary. This transaction cannot mutate the store.
    let db = db.unchecked_transaction()?;
    let scope: String = db.query_row("SELECT binding FROM scope WHERE id=1", [], |r| r.get(0))?;
    if !matches_binding(&scope, binding, validated_original) {
        return Err("Goal timing belongs to another chat/task".into());
    }
    let first: Option<i64> = db.query_row("SELECT MIN(started_ms) FROM runs", [], |r| r.get(0))?;
    let Some(first) = first else {
        return Err("Goal timing has no worker lifetime".into());
    };
    let open: i64 = db.query_row("SELECT COUNT(*) FROM runs WHERE closed=0", [], |r| r.get(0))?;
    let valid_live = if let Some(live) = live {
        let exists: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM runs WHERE id=? AND closed=0)",
            [&live.run],
            |r| r.get(0),
        )?;
        let last: Option<i64> = db.query_row(
            "SELECT MAX(ordinal) FROM intervals WHERE run=?",
            [&live.run],
            |r| r.get(0),
        )?;
        exists && last.is_none_or(|n| n >= 0 && (n as u64) < live.ordinal)
    } else {
        false
    };
    let mut complete = first <= goal_start && (open == 0 || (open == 1 && valid_live));
    let count: i64 = db.query_row("SELECT COUNT(*) FROM intervals", [], |r| r.get(0))?;
    if count > 1_000_000 {
        return Err("Goal timing exceeds bounded observation size".into());
    }
    let mut statement = db.prepare("SELECT record,sha256 FROM intervals ORDER BY run,ordinal")?;
    let rows = statement.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    let mut active = 0u64;
    for row in rows {
        let (raw, sha) = row?;
        if raw.len() > 2048 || local_ai_core::Sha256Digest::hash(raw.as_bytes()).to_string() != sha
        {
            return Err("Goal timing integrity changed".into());
        }
        let value: Interval = serde_json::from_str(&raw)?;
        if value.version != 1 || value.end_ms < value.start_ms {
            complete = false;
            continue;
        }
        if value.end_ms <= goal_start || value.start_ms >= goal_end {
            continue;
        }
        let length = value.end_ms.saturating_sub(value.start_ms) as u64;
        let overlap = value
            .end_ms
            .min(goal_end)
            .saturating_sub(value.start_ms.max(goal_start)) as u64;
        // A clock adjustment cannot manufacture measured work. Partial wall
        // overlap is apportioned only within an observed monotonic interval.
        let used = if length == 0 {
            0
        } else {
            ((value.measured_ms as u128) * (overlap as u128) / (length as u128))
                .min(u64::MAX as u128) as u64
        };
        active = active.checked_add(used).ok_or("Goal timing overflow")?;
    }
    if valid_live {
        let live = live.unwrap();
        let used = if live.wall_ms >= goal_start && live.wall_ms < goal_end {
            live.measured_ms
        } else {
            live.measured_ms
                .min(goal_end.saturating_sub(goal_start.max(live.wall_ms)).max(0) as u64)
        };
        active = active.checked_add(used).ok_or("Goal timing overflow")?;
    }
    Ok(Some(RecordedTime {
        active_ms: active,
        complete,
        recorded_from_ms: first,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn retained_rows(root:&Path)->(Vec<(String,i64,i64)>,Vec<(String,i64,String,String)>) {
        let db=database(root,false).unwrap().unwrap();
        let runs=db.prepare("SELECT id,started_ms,closed FROM runs ORDER BY id").unwrap()
            .query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap()
            .collect::<std::result::Result<Vec<_>,_>>().unwrap();
        let intervals=db.prepare("SELECT run,ordinal,record,sha256 FROM intervals ORDER BY run,ordinal").unwrap()
            .query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap()
            .collect::<std::result::Result<Vec<_>,_>>().unwrap();
        (runs,intervals)
    }
    fn stored_scope(root:&Path)->String {
        database(root,false).unwrap().unwrap().query_row("SELECT binding FROM scope WHERE id=1",[],|r|r.get(0)).unwrap()
    }
    #[test]
    fn validated_two_hop_relocation_preserves_measured_intervals_without_counting_downtime() {
        let root=tempfile::tempdir().unwrap();private_fs::restrict(root.path()).unwrap();
        let a=WorkClock::open(root.path(),"host-A/chat/task",1000).unwrap();
        a.observe_measured(true,1000,Instant::now(),0).unwrap();
        a.observe_measured(false,2000,Instant::now(),1000).unwrap();drop(a);
        let original=retained_rows(root.path());
        let projected=recorded_time_with_live_binding_alias(root.path(),"host-B/chat/task",Some("host-A/chat/task"),1000,30000,None).unwrap().unwrap();
        assert_eq!(projected.active_ms,1000);
        assert_eq!(stored_scope(root.path()),"host-A/chat/task","read-only projection must not adopt");
        assert_eq!(retained_rows(root.path()),original);
        let b=WorkClock::open_with_binding_alias(root.path(),"host-B/chat/task",Some("host-A/chat/task"),10000).unwrap();
        assert_eq!(stored_scope(root.path()),"host-B/chat/task");
        b.observe_measured(true,11000,Instant::now(),0).unwrap();
        b.observe_measured(false,11500,Instant::now(),500).unwrap();drop(b);
        let second=retained_rows(root.path());
        assert!(original.0.iter().all(|row|second.0.contains(row)));
        assert!(original.1.iter().all(|row|second.1.contains(row)));
        let c=WorkClock::open_with_binding_alias(root.path(),"host-C/chat/task",Some("host-B/chat/task"),20000).unwrap();
        c.observe_measured(true,21000,Instant::now(),0).unwrap();
        c.observe_measured(false,21200,Instant::now(),200).unwrap();drop(c);
        let final_rows=retained_rows(root.path());
        assert!(second.0.iter().all(|row|final_rows.0.contains(row)));
        assert!(second.1.iter().all(|row|final_rows.1.contains(row)));
        assert_eq!(final_rows.0.len(),3);assert_eq!(final_rows.1.len(),3);
        let measured=recorded_time(root.path(),"host-C/chat/task",1000,30000).unwrap().unwrap();
        assert_eq!(measured.active_ms,1700,"unobserved transfer/restart gaps must not be charged");
        assert_eq!(measured.recorded_from_ms,1000);
        assert!(measured.complete);
    }
    #[test]
    fn alias_adoption_is_atomic_and_wrong_binding_or_interval_tampering_still_fails() {
        let root=tempfile::tempdir().unwrap();private_fs::restrict(root.path()).unwrap();
        let clock=WorkClock::open(root.path(),"source",100).unwrap();
        clock.observe_measured(true,100,Instant::now(),0).unwrap();
        clock.observe_measured(false,200,Instant::now(),100).unwrap();drop(clock);
        let before=retained_rows(root.path());
        for alias in [None,Some("foreign")] {
            assert!(WorkClock::open_with_binding_alias(root.path(),"destination",alias,300).is_err());
            assert!(recorded_time_with_live_binding_alias(root.path(),"destination",alias,100,1000,None).is_err());
        }
        assert_eq!(stored_scope(root.path()),"source");assert_eq!(retained_rows(root.path()),before);
        database(root.path(),true).unwrap().unwrap().execute_batch("CREATE TRIGGER reject_new_run BEFORE INSERT ON runs BEGIN SELECT RAISE(ABORT,'injected run publication failure'); END;").unwrap();
        assert!(WorkClock::open_with_binding_alias(root.path(),"destination",Some("source"),300).is_err());
        assert_eq!(stored_scope(root.path()),"source","scope adoption rolls back with run creation");
        assert_eq!(retained_rows(root.path()),before);
        let db=database(root.path(),true).unwrap().unwrap();db.execute_batch("DROP TRIGGER reject_new_run; UPDATE intervals SET record='{}';").unwrap();drop(db);
        assert!(recorded_time_with_live_binding_alias(root.path(),"destination",Some("source"),100,1000,None).unwrap_err().to_string().contains("integrity"));
        database(root.path(),true).unwrap().unwrap().execute("UPDATE scope SET binding='foreign'",[]).unwrap();
        assert!(WorkClock::open_with_binding_alias(root.path(),"destination",Some("source"),300).is_err());
    }
    #[test]
    fn measured_intervals_exclude_idle_and_restart_gaps_and_bound_goal_window() {
        let root = tempfile::tempdir().unwrap();
        private_fs::restrict(root.path()).unwrap();
        let clock = WorkClock::open(root.path(), "scope", 1000).unwrap();
        clock
            .observe_measured(true, 1100, Instant::now(), 100)
            .unwrap();
        clock
            .observe_measured(false, 2100, Instant::now(), 1000)
            .unwrap();
        clock
            .observe_measured(false, 9000, Instant::now(), 6900)
            .unwrap();
        let value = recorded_time(root.path(), "scope", 1600, 8000)
            .unwrap()
            .unwrap();
        assert_eq!(value.active_ms, 500);
        assert!(!value.complete);
        drop(clock);
        let second = WorkClock::open(root.path(), "scope", 20000).unwrap();
        second
            .observe_measured(true, 21000, Instant::now(), 1000)
            .unwrap();
        second
            .observe_measured(false, 22000, Instant::now(), 1000)
            .unwrap();
        assert_eq!(
            recorded_time(root.path(), "scope", 1000, 23000)
                .unwrap()
                .unwrap()
                .active_ms,
            2000
        );
        assert!(recorded_time(root.path(), "foreign", 1000, 23000).is_err());
    }
    #[test]
    fn live_monotonic_sample_ignores_wall_jumps_and_cannot_double_count_a_published_boundary() {
        let root=tempfile::tempdir().unwrap();private_fs::restrict(root.path()).unwrap();
        let clock=WorkClock::open(root.path(),"scope",100).unwrap();
        let observer=Arc::new(Mutex::new(None));clock.attach(observer.clone());
        clock.observe_measured(true,200,Instant::now()-std::time::Duration::from_millis(500),0).unwrap();
        let sample=live_observation(&observer).unwrap();
        let value=recorded_time_with_live(root.path(),"scope",100,1_000_000_000,Some(&sample)).unwrap().unwrap();
        assert!((500..1500).contains(&value.active_ms),"wall jump must not become active time: {}",value.active_ms);
        assert!(value.complete);
        clock.observe_measured(false,1200,Instant::now(),1000).unwrap();
        assert!(live_observation(&observer).is_none());
        let raced=recorded_time_with_live(root.path(),"scope",100,1_000_000_000,Some(&sample)).unwrap().unwrap();
        assert_eq!(raced.active_ms,1000,"an old live sample is already in the durable interval");
    }
    #[test]
    fn lost_publication_boundary_never_becomes_a_complete_clock_or_charges_later_idle() {
        let root = tempfile::tempdir().unwrap();
        private_fs::restrict(root.path()).unwrap();
        let clock = WorkClock::open(root.path(), "scope", 100).unwrap();
        clock.observe(true, 110).unwrap();
        clock.db.execute_batch("CREATE TRIGGER reject_interval BEFORE INSERT ON intervals BEGIN SELECT RAISE(ABORT,'injected timing publication failure'); END;").unwrap();
        assert!(clock.observe(false, 120).is_err());
        clock
            .db
            .execute_batch("DROP TRIGGER reject_interval")
            .unwrap();
        assert!(clock.observe(false, 10000).is_err());
        drop(clock);
        let value = recorded_time(root.path(), "scope", 100, 20000)
            .unwrap()
            .unwrap();
        assert_eq!(value.active_ms, 0);
        assert!(!value.complete);
    }
    #[test]
    fn legacy_and_lost_worker_time_are_explicitly_partial_without_read_side_effects() {
        let root = tempfile::tempdir().unwrap();
        private_fs::restrict(root.path()).unwrap();
        assert!(
            recorded_time(root.path(), "scope", 1, 1000)
                .unwrap()
                .is_none()
        );
        assert!(!root.path().join(FILE).exists());
        let clock = WorkClock::open(root.path(), "scope", 100).unwrap();
        let value = recorded_time(root.path(), "scope", 1, 1000)
            .unwrap()
            .unwrap();
        assert!(!value.complete);
        clock
            .db
            .execute("INSERT INTO runs VALUES('lost-worker',90,0)", [])
            .unwrap();
        assert!(
            !recorded_time(root.path(), "scope", 100, 1000)
                .unwrap()
                .unwrap()
                .complete
        );
        clock
            .db
            .execute(
                "INSERT INTO intervals VALUES('lost-worker',0,'{}','wrong')",
                [],
            )
            .unwrap();
        assert!(recorded_time(root.path(), "scope", 1, 1000).is_err());
    }
}
