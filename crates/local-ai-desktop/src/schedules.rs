//! Desktop-owned schedule state and dispatch. The runner is explicitly supplied
//! by the native runtime; saving a schedule never starts inference on its own.
//! Retains the existing schedules.json shape and persisted launch-intent recovery.
//! Production time comes from the execution desktop's system clock, not the
//! inference host or model text. Each schedule retains its chosen time zone.
mod calendar;

use jiff::Timestamp;
use local_ai_host::{filesystem::Root, private_fs};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
#[cfg(unix)]
use std::io::Write;
use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};
use uuid::Uuid;

const STATE: &str = "schedules.json";
const MAX_STATE: u64 = 32 * 1024 * 1024;
const FIELDS: &[&str] = &[
    "name", "prompt", "project", "trigger", "timezone", "missed", "enabled", "delay", "time",
    "weekday", "date",
];

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn bad(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}
fn active(run: &Value) -> bool {
    matches!(
        run["status"].as_str(),
        Some("queued" | "starting" | "running")
    )
}
fn timestamp(value: &str) -> io::Result<Timestamp> {
    value.parse().map_err(bad)
}
fn stamp(time: Timestamp) -> String {
    time.to_string().trim_end_matches('Z').to_owned() + "+00:00"
}
fn text<'a>(row: &'a Value, field: &str) -> io::Result<&'a str> {
    row[field]
        .as_str()
        .ok_or_else(|| invalid("Invalid saved schedule field"))
}
fn public_run(run: &Value) -> Value {
    let mut run = run.clone();
    if let Some(row) = run.as_object_mut() {
        row.remove("payload");
    }
    run
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ScheduleState {
    pub schedules: indexmap::IndexMap<String, Value>,
    pub runs: Vec<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, Debug)]
pub struct Observation {
    pub phase: String,
    pub active: bool,
    pub can_resume: bool,
    pub active_tool: Option<Value>,
    pub error: Option<String>,
}

/// `None` from observe means authoritative absence of that chat. Transport
/// failures must return Err, never masquerade as absence and trigger replay.
pub trait ScheduleRunner {
    fn busy(&mut self) -> bool;
    fn observe(&mut self, chat: &str) -> Result<Option<Observation>, String>;
    fn launch(&mut self, payload: &Value) -> Result<(), String>;
    fn recover(&mut self, chat: &str) -> Result<(), String>;
}

/// Pinned owner-private directory. One cross-process lock covers read-modify-
/// write and launch intent; no process-global per-agent environment is changed.
pub struct ScheduleStore {
    root: Root,
}

impl ScheduleStore {
    pub fn open(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(invalid("Select an absolute schedule state folder"));
        }
        if !path.exists() {
            let parent = path
                .parent()
                .ok_or_else(|| invalid("Missing schedule state parent"))?;
            if !local_ai_host::is_canonical_path(parent)? {
                return Err(invalid("Invalid schedule state parent"));
            }
            match private_fs::create_directory(path) {
                Ok(()) => (),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
                Err(e) => return Err(e),
            }
        }
        if !local_ai_host::is_canonical_path(path)? || !private_fs::is_owner_private(path)? {
            return Err(invalid("Schedule state must be private and canonical"));
        }
        Ok(Self {
            root: Root::open(path)?,
        })
    }

    fn lock(&self) -> io::Result<File> {
        const NAME: &str = ".schedules.lock";
        match self.root.create_private_child(NAME, false) {
            Ok(f) => f.sync_all()?,
            Err(local_ai_host::filesystem::OpenError::Io(e))
                if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(bad(e)),
        }
        let (file, state) = self.root.open_read(NAME).map_err(bad)?;
        if state.links != 1 || !private_fs::is_owner_private(&self.root.path().join(NAME))? {
            return Err(invalid("Invalid schedule lock"));
        }
        // Windows exclusive locks need a writable handle. Keep the pinned parent
        // and verify identity again after opening that handle.
        #[cfg(windows)]
        let file = {
            use local_ai_host::filesystem::file_state;
            use std::os::windows::fs::OpenOptionsExt;
            let writable = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0x0000_0003) // READ | WRITE; pin the lock identity.
                .open(self.root.path().join(NAME))?;
            let after = file_state(&writable)?;
            if (after.device, after.inode) != (state.device, state.inode) {
                return Err(invalid("Schedule lock changed"));
            }
            drop(file);
            writable
        };
        // Normal contention serializes mutations. A momentarily retained OS
        // handle (including process startup) must not reject a valid update.
        file.lock()?;
        Ok(file)
    }

    fn read(&self) -> io::Result<ScheduleState> {
        let (file, state) = match self.root.open_read(STATE) {
            Ok(pair) => pair,
            Err(local_ai_host::filesystem::OpenError::Io(e))
                if e.kind() == io::ErrorKind::NotFound =>
            {
                return Ok(ScheduleState::default());
            }
            Err(e) => return Err(bad(e)),
        };
        if state.links != 1
            || !u64::try_from(state.size).is_ok_and(|size| size <= MAX_STATE)
            || !private_fs::is_owner_private(&self.root.path().join(STATE))?
        {
            return Err(invalid("Invalid schedule state file"));
        }
        let mut bytes = Vec::new();
        file.take(MAX_STATE + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_STATE {
            return Err(invalid("Schedule state exceeds the read bound"));
        }
        let state: ScheduleState = serde_json::from_slice(&bytes).map_err(bad)?;
        for (id, row) in &state.schedules {
            if row["id"].as_str() != Some(id)
                || !row.is_object()
                || row["enabled"].as_bool().is_none()
            {
                return Err(invalid("Invalid saved schedule"));
            }
        }
        for row in &state.runs {
            if !row.is_object()
                || row["id"].as_str().is_none()
                || row["schedule_id"].as_str().is_none()
                || row["status"].as_str().is_none()
            {
                return Err(invalid("Invalid saved schedule run"));
            }
        }
        Ok(state)
    }

    fn write(&self, state: &ScheduleState) -> io::Result<()> {
        // Validate an existing destination even for replacement; corruption is
        // reported rather than silently resetting or accepting a linked file.
        let _ = self.read()?;
        let bytes = serde_json::to_vec_pretty(state).map_err(bad)?;
        if bytes.len() as u64 > MAX_STATE {
            return Err(invalid("Schedule state exceeds the write bound"));
        }
        #[cfg(windows)]
        {
            crate::private_state::atomic_pointer(&self.root, STATE, &bytes)?;
        }
        #[cfg(unix)]
        {
            let name = format!(".schedule-{}.pending", Uuid::now_v7());
            let result = (|| {
                let mut f = self.root.create_private_child(&name, false).map_err(bad)?;
                f.write_all(&bytes)?;
                f.sync_all()?;
                drop(f);
                std::fs::rename(self.root.path().join(&name), self.root.path().join(STATE))?;
                private_fs::sync_directory(self.root.path())
            })();
            if result.is_err() {
                let _ = self.root.remove_child(&name);
            }
            result?;
        }
        Ok(())
    }

    pub fn snapshot(&self) -> io::Result<ScheduleState> {
        let _lock = self.lock()?;
        self.read()
    }

    /// Extra project names must come from the selected desktop's verified host
    /// links. Empty preserves the original General/Portfolio-only contract.
    pub fn save(&self, raw: &Value, now: Timestamp, linked_projects: &[String]) -> io::Result<()> {
        let _lock = self.lock()?;
        let mut state = self.read()?;
        if let Some(old) = raw["id"].as_str().and_then(|id| state.schedules.get(id))
            && FIELDS.iter().all(|key| old[*key] == raw[*key])
        {
            return Ok(());
        }
        let row = calendar::validate(raw, now, linked_projects)?;
        let id = text(&row, "id")?.to_owned();
        state.schedules.insert(id, row);
        self.write(&state)
    }

    pub fn list(&self) -> io::Result<Vec<Value>> {
        let _lock = self.lock()?;
        let state = self.read()?;
        Ok(state
            .schedules
            .iter()
            .map(|(id, schedule)| {
                let runs: Vec<_> = state
                    .runs
                    .iter()
                    .rev()
                    .filter(|r| r["schedule_id"].as_str() == Some(id))
                    .collect();
                let mut row = schedule.clone();
                row["active_run"] = runs
                    .iter()
                    .find(|r| active(r))
                    .map_or(Value::Null, |r| public_run(r));
                row["recent_runs"] =
                    Value::Array(runs.iter().take(8).map(|r| public_run(r)).collect());
                row
            })
            .collect())
    }

    pub fn action(&self, id: &str, action: &str, now: Timestamp) -> io::Result<()> {
        let _lock = self.lock()?;
        let mut state = self.read()?;
        let schedule = state
            .schedules
            .get(id)
            .ok_or_else(|| invalid("That schedule no longer exists."))?
            .clone();
        let pending = state
            .runs
            .iter()
            .any(|r| r["schedule_id"] == id && active(r));
        match action {
            "run" => {
                if pending {
                    return Err(invalid(
                        "This schedule already has a queued or running job.",
                    ));
                }
                add_run(&mut state, &schedule, now, "queued", "")?;
            }
            "pause" | "delete" => {
                if action == "delete" {
                    state.schedules.shift_remove(id);
                } else {
                    state.schedules.get_mut(id).expect("retained schedule")["enabled"] =
                        json!(false);
                }
                for run in &mut state.runs {
                    if run["schedule_id"] == id && run["status"] == "queued" {
                        run["status"] = json!("skipped");
                        run["reason"] = json!(if action == "delete" {
                            "Schedule removed by owner."
                        } else {
                            "Paused by owner."
                        });
                    }
                }
            }
            "enable" => {
                let next = calendar::occurrences(&schedule, now, 1)?
                    .into_iter()
                    .next()
                    .ok_or_else(|| invalid("Edit this schedule to set a future run."))?;
                let row = state.schedules.get_mut(id).expect("retained schedule");
                row["enabled"] = json!(true);
                row["next_at"] = json!(stamp(next));
            }
            _ => return Err(invalid("Unknown schedule action.")),
        }
        self.write(&state)
    }

    /// `now` is supplied by the desktop runtime from its PC clock. The explicit
    /// parameter also permits deterministic DST/restart/clock-change checks.
    pub fn tick(&self, now: Timestamp, runner: &mut dyn ScheduleRunner) -> io::Result<()> {
        let _lock = self.lock()?;
        let mut state = self.read()?;
        let before = serde_json::to_value(&state).map_err(bad)?;
        queue_due(&mut state, now)?;
        for run in &mut state.runs {
            if !matches!(run["status"].as_str(), Some("starting" | "running")) {
                continue;
            }
            if let Err(e) = update_running(run, now, runner) {
                let message: String = e.chars().take(350).collect();
                if !message.starts_with("Another chat is using") {
                    run["status"] = json!("failed");
                }
                run["reason"] = json!(message);
            }
        }
        let index = state.runs.iter().position(|r| r["status"] == "queued");
        if let Some(index) = index.filter(|_| {
            !state
                .runs
                .iter()
                .any(|r| matches!(r["status"].as_str(), Some("starting" | "running")))
        }) {
            if runner.busy() {
                if state.runs[index]["reason"] == "" {
                    state.runs[index]["reason"] =
                        json!("Waiting for the active chat to release the model.");
                }
            } else {
                let run = &mut state.runs[index];
                run["status"] = json!("starting");
                run["reason"] = json!("");
                run["started_at"] = json!(stamp(now));
                self.write(&state)?; // durable launch intent precedes any effect
                let result = runner.launch(&state.runs[index]["payload"]);
                let run = &mut state.runs[index];
                match result {
                    Ok(()) => run["status"] = json!("running"),
                    Err(e) => {
                        let message: String = e.chars().take(350).collect();
                        run["status"] = json!(if message.starts_with("Another chat is using") {
                            "queued"
                        } else {
                            "failed"
                        });
                        run["reason"] = json!(message);
                    }
                }
            }
        }
        if serde_json::to_value(&state).map_err(bad)? != before {
            self.write(&state)?;
        }
        Ok(())
    }
}

pub fn preview_schedule(
    raw: &Value,
    now: Timestamp,
    linked_projects: &[String],
) -> io::Result<Value> {
    calendar::validate(raw, now, linked_projects)
}

/// Native owner API. The service supplies verified linked projects; clients
/// cannot authorize additional projects by including arbitrary path fields.
pub fn execute(
    root: &Path,
    request: &[u8],
    now: Timestamp,
    linked_projects: &[String],
) -> Result<Value, String> {
    #[derive(Deserialize)]
    #[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
    enum Request {
        List {},
        Save { schedule: Value },
        Run { id: String },
        Pause { id: String },
        Enable { id: String },
        Delete { id: String },
    }
    let request: Request = serde_json::from_slice(request).map_err(|e| e.to_string())?;
    let store = ScheduleStore::open(root).map_err(|e| e.to_string())?;
    match request {
        Request::List {} => (),
        Request::Save { schedule } => store
            .save(&schedule, now, linked_projects)
            .map_err(|e| e.to_string())?,
        Request::Run { id } => store.action(&id, "run", now).map_err(|e| e.to_string())?,
        Request::Pause { id } => store.action(&id, "pause", now).map_err(|e| e.to_string())?,
        Request::Enable { id } => store
            .action(&id, "enable", now)
            .map_err(|e| e.to_string())?,
        Request::Delete { id } => store
            .action(&id, "delete", now)
            .map_err(|e| e.to_string())?,
    }
    Ok(json!({"schedules":store.list().map_err(|e|e.to_string())?}))
}

fn add_run(
    state: &mut ScheduleState,
    schedule: &Value,
    due: Timestamp,
    status: &str,
    reason: &str,
) -> io::Result<()> {
    let id = Uuid::new_v4().to_string();
    let mut run = json!({"id":id,"schedule_id":text(schedule,"id")?,"due":stamp(due),"status":status,"reason":reason});
    if status == "queued" {
        run["payload"] = json!({"chat_id":id,"request_id":id,"name":text(schedule,"name")?,"text":text(schedule,"prompt")?,"schedule_project":text(schedule,"project")?});
    }
    state.runs.push(run);
    Ok(())
}

fn queue_due(state: &mut ScheduleState, now: Timestamp) -> io::Result<()> {
    let ids: Vec<_> = state.schedules.keys().cloned().collect();
    for id in ids {
        let row = &state.schedules[&id];
        if row["enabled"] != true || row["next_at"].is_null() {
            continue;
        }
        let first = timestamp(text(row, "next_at")?)?;
        if first > now {
            continue;
        }
        let due = calendar::occurrences(row, now, -1)?
            .first()
            .copied()
            .unwrap_or(first)
            .max(first);
        let next = calendar::occurrences(row, now, 1)?.first().copied();
        let mut row = row.clone();
        row["next_at"] = next.map_or(Value::Null, |t| json!(stamp(t)));
        let pending = state
            .runs
            .iter()
            .any(|r| r["schedule_id"] == id && active(r));
        if pending {
            add_run(
                state,
                &row,
                due,
                "skipped",
                "A previous occurrence is still pending.",
            )?;
        } else if row["missed"] == "skip"
            && now.as_nanosecond() - due.as_nanosecond() > 60_000_000_000
        {
            add_run(
                state,
                &row,
                due,
                "skipped",
                "The scheduler missed the trigger.",
            )?;
        } else {
            add_run(state, &row, due, "queued", "")?;
        }
        state.schedules.insert(id, row);
    }
    Ok(())
}

fn update_running(
    run: &mut Value,
    now: Timestamp,
    runner: &mut dyn ScheduleRunner,
) -> Result<(), String> {
    let id = text(run, "id").map_err(|e| e.to_string())?.to_owned();
    let Some(observed) = runner.observe(&id)? else {
        if run["status"] == "starting" {
            run["status"] = json!("queued");
            run["reason"] = json!("");
        } else {
            run["status"] = json!("failed");
            run["reason"] = json!("The saved chat is unavailable.");
        }
        return Ok(());
    };
    if observed.phase == "complete" {
        run["status"] = json!("complete");
        run["reason"] = json!("");
        run["finished_at"] = json!(stamp(now));
    } else if observed.phase == "stopped" {
        run["status"] = json!("stopped");
        run["reason"] = json!("Stopped by owner.");
    } else if observed.phase == "waiting_model" && observed.error.is_none() {
        run["status"] = json!("starting");
        run["reason"] = json!("Waiting for the selected model to become ready.");
    } else if observed.active {
        run["status"] = json!("running");
        run["reason"] = json!("");
        run["tool"] = observed.active_tool.unwrap_or(Value::Null);
    } else if (observed.can_resume || (observed.phase == "queued" && run["status"] == "starting"))
        && run["resumed"] != true
    {
        if !runner.busy() {
            runner.recover(&id)?;
            run["status"] = json!("running");
            run["reason"] = json!("");
            run["resumed"] = json!(true);
        }
    } else {
        run["status"] = json!("failed");
        run["reason"] = json!(
            observed
                .error
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "The runner exited.".into())
        );
    }
    Ok(())
}
