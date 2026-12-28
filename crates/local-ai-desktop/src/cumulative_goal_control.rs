//! Task-scoped, model-managed goals and restart-safe one-shot continuation.
//!
//! The owner request, existing plans, sessions and action ledger remain their
//! original records. This store owns only the goal lifecycle and its wake.
//! A waiting transition and checkpoint reference commit in one transaction.

use local_ai_core::{
    ConversationId, GoalId, JobId, MessageId, ModelTurnId, OwnerId, PlanId, PlanNodeId,
    Sha256Digest, TaskId, ToolDefinition, WorkbenchId,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use schemars::{JsonSchema, schema_for};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{fs, path::Path, time::Duration};
use thiserror::Error;

pub const GOAL_TOOLS: [&str; 8] = [
    "goal.create",
    "goal.status",
    "goal.update",
    "goal.resume_after",
    "goal.pause",
    "goal.resume",
    "goal.finish",
    "goal.cancel",
];
const MAX_TEXT: usize = 4096;
const MAX_CRITERIA: usize = 32;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GoalBinding {
    pub owner_id: OwnerId,
    pub owner_goal_id: GoalId,
    pub task_id: TaskId,
    pub conversation_id: ConversationId,
    pub workbench_id: WorkbenchId,
}

/// References to existing durable state, never a duplicate conversation/plan.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GoalCheckpoint {
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub node_id: PlanNodeId,
    pub session_revision: Option<u64>,
    pub session_evidence_sha256: Option<Sha256Digest>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GoalState {
    Working,
    Waiting,
    Paused,
    Completed,
    Cancelled,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GoalRecord {
    pub version: u16,
    pub binding: GoalBinding,
    pub goal_id: GoalId,
    pub revision: u64,
    pub objective: String,
    pub completion_criteria: Vec<String>,
    pub state: GoalState,
    pub checkpoint: GoalCheckpoint,
    pub wake_at_ms: Option<i64>,
    pub wake_generation: u64,
    pub observed_wakes: u64,
    pub job_id: Option<JobId>,
    pub reason: Option<String>,
    pub result: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub last_owner_control_at_ms: Option<i64>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GoalCallIdentity {
    pub model_turn_id: Option<ModelTurnId>,
    pub requested_at_ms: Option<i64>,
    pub call_id: MessageId,
    pub tool: String,
    pub arguments_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GoalCreate {
    #[schemars(length(min = 1, max = MAX_TEXT))]
    pub objective: String,
    #[schemars(length(min = 1, max = MAX_CRITERIA), inner(length(min = 1, max = MAX_TEXT)))]
    pub completion_criteria: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GoalUpdate {
    #[schemars(length(min = 1, max = MAX_TEXT))]
    pub objective: Option<String>,
    #[schemars(length(min = 1, max = MAX_CRITERIA), inner(length(min = 1, max = MAX_TEXT)))]
    pub completion_criteria: Option<Vec<String>>,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GoalResumeAfter {
    #[schemars(
        range(min = 1),
        description = "Seconds from successful scheduling, e.g. 900 for fifteen minutes. This yields the current goal; it does not block a tool call or stop its background job."
    )]
    pub after_seconds: u64,
    #[schemars(length(min = 1, max = MAX_TEXT))]
    pub reason: String,
    /// A reference only; its state must still be observed through job tools.
    pub job_id: Option<JobId>,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GoalReason {
    #[schemars(length(min = 1, max = MAX_TEXT))]
    pub reason: String,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GoalFinish {
    #[schemars(length(min = 1, max = MAX_TEXT), description = "Model-declared result and useful artifact/evidence references. The platform records this statement; it does not independently certify it.")]
    pub result: String,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GoalEmpty {}

#[derive(Clone, Debug)]
pub enum GoalOperation {
    Create(GoalCreate),
    Status,
    Update(GoalUpdate),
    ResumeAfter(GoalResumeAfter),
    Pause(GoalReason),
    Resume,
    Finish(GoalFinish),
    Cancel(GoalReason),
}

impl GoalOperation {
    pub fn parse(name: &str, arguments: Value) -> Result<Self, GoalControlError> {
        Ok(match name {
            "goal.create" => Self::Create(serde_json::from_value(arguments)?),
            "goal.status" => {
                let _: GoalEmpty = serde_json::from_value(arguments)?;
                Self::Status
            }
            "goal.update" => Self::Update(serde_json::from_value(arguments)?),
            "goal.resume_after" => Self::ResumeAfter(serde_json::from_value(arguments)?),
            "goal.pause" => Self::Pause(serde_json::from_value(arguments)?),
            "goal.resume" => {
                let _: GoalEmpty = serde_json::from_value(arguments)?;
                Self::Resume
            }
            "goal.finish" => Self::Finish(serde_json::from_value(arguments)?),
            "goal.cancel" => Self::Cancel(serde_json::from_value(arguments)?),
            _ => return Err(GoalControlError::Invalid("unknown goal control")),
        })
    }
}

#[must_use]
pub fn goal_control_definitions() -> Vec<ToolDefinition> {
    fn definition<T: JsonSchema>(name: &str, description: &str) -> ToolDefinition {
        let mut input_schema = serde_json::to_value(schema_for!(T)).expect("goal schema");
        // Rust's uint64 format is not a JSON Schema validation format. Keep
        // the integer bounds and validate timestamp overflow in the store.
        if let Some(duration) = input_schema
            .get_mut("properties")
            .and_then(|properties| properties.get_mut("after_seconds"))
            .and_then(Value::as_object_mut)
        {
            duration.remove("format");
        }
        ToolDefinition {
            name: name.into(),
            description: description.into(),
            input_schema,
        }
    }
    vec![
        definition::<GoalCreate>(
            "goal.create",
            "Create a durable objective within the owner task and allowance; bind the current chat, plan and checkpoint.",
        ),
        definition::<GoalEmpty>(
            "goal.status",
            "Read the current goal, checkpoint, next wake and model-declared result.",
        ),
        definition::<GoalUpdate>(
            "goal.update",
            "Refine the objective or criteria within the owner task. Use plan tools for execution steps.",
        ),
        definition::<GoalResumeAfter>(
            "goal.resume_after",
            "Atomically save checkpoint and timed wake, then yield. Jobs continue. Foreground chat defers the wake.",
        ),
        definition::<GoalReason>(
            "goal.pause",
            "Pause indefinitely and cancel the wake; requires explicit resume. For a timed wait use resume_after.",
        ),
        definition::<GoalEmpty>(
            "goal.resume",
            "Resume the paused/waiting goal with its same checkpoint, plan, model and remaining allowance.",
        ),
        definition::<GoalFinish>(
            "goal.finish",
            "Finish a nonterminal goal: report completed work, observed checks and unverified requirements. Stops continuation; the result is model-declared.",
        ),
        definition::<GoalReason>(
            "goal.cancel",
            "Cancel this goal and its wake. Use job controls separately to stop background processes.",
        ),
    ]
}

#[must_use]
pub fn is_goal_control(name: &str) -> bool {
    GOAL_TOOLS.contains(&name)
}

/// An explicit desktop choice. Older operator runners have no desktop mode.
#[must_use]
pub fn desktop_goal_authorization() -> Option<bool> {
    crate::owner_intent::authorization()
}

/// Mirrors the store's existing state prerequisites for fresh discovery.
/// An absent snapshot preserves historical pending tool surfaces.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GoalToolAvailability {
    pub state: Option<GoalState>,
}

impl GoalToolAvailability {
    #[must_use]
    pub fn allows(self, name: &str) -> bool {
        if !is_goal_control(name) || name == "goal.status" {
            return true;
        }
        let Some(state) = self.state else {
            return name == "goal.create";
        };
        if name == "goal.create" || matches!(state, GoalState::Completed | GoalState::Cancelled) {
            return false;
        }
        name != "goal.resume_after" || state != GoalState::Paused
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GoalRunDirective {
    Run {
        goal: Option<GoalRecord>,
        woke: bool,
    },
    Foreground {
        goal: Option<GoalRecord>,
    },
    Idle {
        goal: GoalRecord,
    },
}

/// `SQLite` serializes updates across processes. Replay receipts retain the exact
/// response to a call, even when subsequent calls have changed current state.
pub struct GoalControlStore {
    connection: Connection,
    _read_custody: Option<(local_ai_host::filesystem::Root, std::fs::File)>,
}

/// Minimal immutable task/owner scope for a historical executed finish call.
/// Its workbench is verified against the hash-bound record, not today's task.
#[derive(Clone, Copy, Debug)]
pub struct GoalFinishScope {
    pub owner_id: OwnerId,
    pub owner_goal_id: GoalId,
    pub task_id: TaskId,
    pub conversation_id: ConversationId,
}

impl GoalControlStore {
    /// Read one actually committed model finish without opening a writer,
    /// migrating a store, or interpreting unexecuted tool arguments as results.
    pub fn retained_model_finish(
        path: &Path,
        scope: GoalFinishScope,
        expected: &GoalCallIdentity,
    ) -> Result<Option<GoalRecord>, GoalControlError> {
        if expected.tool != "goal.finish" || expected.model_turn_id.is_none() {
            return Err(GoalControlError::Invalid(
                "exact model finish identity required",
            ));
        }
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
            Ok(_) => {}
        }
        let parent = path
            .parent()
            .ok_or(GoalControlError::Invalid("goal parent"))?;
        if !local_ai_host::is_canonical_path(parent)? {
            return Err(GoalControlError::Invalid("canonical goal custody required"));
        }
        let root = local_ai_host::filesystem::Root::open(parent)?;
        let name = path
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or(GoalControlError::Invalid("goal filename"))?;
        let (_file, before) = root.open_read(name).map_err(std::io::Error::other)?;
        if before.links != 1 || !local_ai_host::private_fs::is_owner_private(path)? {
            return Err(GoalControlError::Invalid("private goal store required"));
        }
        let connection = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        connection.busy_timeout(Duration::from_secs(5))?;
        let (_, after) = root.open_read(name).map_err(std::io::Error::other)?;
        if (before.device, before.inode) != (after.device, after.inode) || after.links != 1 {
            return Err(GoalControlError::Invalid("goal store identity changed"));
        }
        let tx = connection.unchecked_transaction()?;
        let row:Option<(String,String)>=tx.query_row(
            "SELECT request,response FROM goal_control_calls WHERE task_id=?1 AND origin=?2 AND call_id=?3",
            params![scope.task_id.to_string(),expected.model_turn_id.unwrap().to_string(),expected.call_id.to_string()],
            |row|Ok((row.get(0)?,row.get(1)?))).optional()?;
        let Some((request, response)) = row else {
            return Ok(None);
        };
        let (binding, identity): (GoalBinding, GoalCallIdentity) = serde_json::from_str(&request)?;
        if identity != *expected
            || binding.owner_id != scope.owner_id
            || binding.owner_goal_id != scope.owner_goal_id
            || binding.task_id != scope.task_id
            || binding.conversation_id != scope.conversation_id
            || !binding.workbench_id.is_v7()
        {
            return Err(GoalControlError::Invalid(
                "retained finish scope or call changed",
            ));
        }
        let response: Value = serde_json::from_str(&response)?;
        if response["status"] != "settled" {
            return Ok(None);
        }
        let goal: GoalRecord = serde_json::from_value(response["goal"].clone())?;
        if goal.binding != binding
            || goal.state != GoalState::Completed
            || goal.result.as_ref().is_none_or(|value| !valid_text(value))
        {
            return Err(GoalControlError::Invalid("retained finish result changed"));
        }
        let (raw, sha): (String, String) = tx.query_row(
            "SELECT record,sha256 FROM goal_control_history WHERE task_id=?1 AND revision=?2",
            params![
                scope.task_id.to_string(),
                i64::try_from(goal.revision)
                    .map_err(|_| GoalControlError::Invalid("goal revision"))?
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if decode_record(&raw, &sha)? != goal {
            return Err(GoalControlError::Invalid(
                "finish result has no exact committed history",
            ));
        }
        tx.commit()?;
        Ok(Some(goal))
    }

    pub fn open(path: &Path) -> Result<Self, GoalControlError> {
        if !path.is_absolute() {
            return Err(GoalControlError::Invalid(
                "absolute goal store path required",
            ));
        }
        let parent = path
            .parent()
            .ok_or(GoalControlError::Invalid("missing parent"))?;
        fs::create_dir_all(parent)?;
        if fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_file()) {
            return Err(GoalControlError::Invalid(
                "goal store must be a regular file",
            ));
        }
        let connection = Connection::open(path)?;
        local_ai_host::private_fs::restrict(path)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.execute_batch(
            "PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS goal_control_state(
                task_id TEXT PRIMARY KEY, record TEXT NOT NULL, sha256 TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS goal_control_calls(
                task_id TEXT NOT NULL, origin TEXT NOT NULL, call_id TEXT NOT NULL,
                request TEXT NOT NULL, response TEXT NOT NULL,
                PRIMARY KEY(task_id,origin,call_id));
            CREATE TABLE IF NOT EXISTS goal_control_history(
                task_id TEXT NOT NULL, revision INTEGER NOT NULL, record TEXT NOT NULL,
                sha256 TEXT NOT NULL, PRIMARY KEY(task_id,revision));",
        )?;
        Ok(Self {
            connection,
            _read_custody: None,
        })
    }

    /// Existing integrity-checked records without schema creation or writer
    /// authority. Used by desktop projections and resumed native owner intent.
    pub fn open_existing(path: &Path) -> Result<Self, GoalControlError> {
        if !path.is_absolute() {
            return Err(GoalControlError::Invalid(
                "absolute goal store path required",
            ));
        }
        let parent = path
            .parent()
            .ok_or(GoalControlError::Invalid("goal parent"))?;
        let root = local_ai_host::filesystem::Root::open(parent)?;
        let name = path
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or(GoalControlError::Invalid("goal filename"))?;
        let (file, before) = root
            .open_read(name)
            .map_err(|_| GoalControlError::Invalid("existing goal custody required"))?;
        if before.links != 1
            || !local_ai_host::private_fs::is_owner_private(&root.path().join(name))?
        {
            return Err(GoalControlError::Invalid("private goal custody required"));
        }
        let connection = Connection::open_with_flags(
            root.path().join(name),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        connection.busy_timeout(Duration::from_millis(500))?;
        let (_, after) = root
            .open_read(name)
            .map_err(|_| GoalControlError::Invalid("goal custody changed"))?;
        if (before.device, before.inode) != (after.device, after.inode) || after.links != 1 {
            return Err(GoalControlError::Invalid("goal custody changed"));
        }
        Ok(Self {
            connection,
            _read_custody: Some((root, file)),
        })
    }

    pub fn load(&self, binding: &GoalBinding) -> Result<Option<GoalRecord>, GoalControlError> {
        load_record(&self.connection, binding)
    }

    /// A new owner conversation may use several tools while the durable
    /// goal is paused/waiting. A yield made during that conversation stops it.
    /// Objective-only updates do not move the original yield boundary.
    pub fn accepts_owner_continuation(
        &mut self,
        binding: &GoalBinding,
        received_at_ms: i64,
    ) -> Result<bool, GoalControlError> {
        if received_at_ms < 0 {
            return Err(GoalControlError::Invalid("invalid owner time"));
        }
        let tx = self.connection.transaction()?;
        let Some(goal) = load_record(&tx, binding)? else {
            return Ok(true);
        };
        if goal.state == GoalState::Working {
            return Ok(true);
        }
        let mut statement=tx.prepare("SELECT record,sha256 FROM goal_control_history WHERE task_id=?1 ORDER BY revision DESC")?;
        let rows = statement.query_map([binding.task_id.to_string()], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut yielded_at = None;
        for row in rows {
            let (raw, sha) = row?;
            let record = decode_record(&raw, &sha)?;
            if record.binding != *binding {
                return Err(GoalControlError::Invalid(
                    "owner continuation scope mismatch",
                ));
            }
            if record.state != goal.state || record.wake_generation != goal.wake_generation {
                break;
            }
            yielded_at = Some(record.updated_at_ms);
        }
        let at = yielded_at.ok_or(GoalControlError::Invalid("goal yield history missing"))?;
        Ok(received_at_ms > at)
    }

    pub fn apply(
        &mut self,
        binding: &GoalBinding,
        checkpoint: &GoalCheckpoint,
        identity: &GoalCallIdentity,
        operation: GoalOperation,
        now_ms: i64,
    ) -> Result<Value, GoalControlError> {
        if now_ms < 0 || checkpoint.plan_revision == 0 || !is_goal_control(&identity.tool) {
            return Err(GoalControlError::Invalid("invalid goal call identity/time"));
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let origin = identity
            .model_turn_id
            .map_or_else(|| "owner".into(), |id| id.to_string());
        let request = serde_json::to_string(&(binding, identity))?;
        let prior: Option<(String, String)> = transaction.query_row(
            "SELECT request,response FROM goal_control_calls WHERE task_id=?1 AND origin=?2 AND call_id=?3",
            params![binding.task_id.to_string(), origin, identity.call_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional()?;
        if let Some((previous, response)) = prior {
            if previous != request {
                return Err(GoalControlError::Invalid(
                    "goal call identity reused with different arguments",
                ));
            }
            return Ok(serde_json::from_str(&response)?);
        }
        let current = load_record(&transaction, binding)?;
        let stale = !matches!(operation, GoalOperation::Status)
            && identity.model_turn_id.is_some()
            && identity
                .requested_at_ms
                .zip(current.as_ref().and_then(|g| g.last_owner_control_at_ms))
                .is_some_and(|(requested, owner)| requested <= owner);
        let mut response = if stale {
            reject(
                "A newer owner control superseded this pending model command; inspect the current goal.",
            )
        } else {
            apply_operation(
                current,
                binding,
                checkpoint,
                operation,
                now_ms,
                identity.model_turn_id.is_none(),
            )?
        };
        if identity.model_turn_id.is_none()
            && let Some(record) = response.0.as_mut()
        {
            record.last_owner_control_at_ms = Some(now_ms.max(record.updated_at_ms));
            response.1 = json!({"status":"settled","goal":record});
        }
        if let Some(record) = &response.0 {
            write_record(&transaction, record)?;
        }
        transaction.execute(
            "INSERT INTO goal_control_calls VALUES(?1,?2,?3,?4,?5)",
            params![
                binding.task_id.to_string(),
                origin,
                identity.call_id.to_string(),
                request,
                serde_json::to_string(&response.1)?
            ],
        )?;
        transaction.commit()?;
        Ok(response.1)
    }

    /// Foreground work takes priority without consuming a due background wake.
    /// The transaction makes duplicate timer delivery a single state transition.
    /// Once working, the ordinary durable runner/turn queue owns dispatch and
    /// interrupted-turn recovery; a timer never replays a project operation.
    pub fn poll(
        &mut self,
        binding: &GoalBinding,
        now_ms: i64,
        foreground_pending: bool,
    ) -> Result<GoalRunDirective, GoalControlError> {
        if now_ms < 0 {
            return Err(GoalControlError::Invalid("invalid poll time"));
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut goal = load_record(&tx, binding)?;
        if foreground_pending {
            return Ok(GoalRunDirective::Foreground { goal });
        }
        let mut woke = false;
        if let Some(record) = &mut goal
            && record.state == GoalState::Waiting
            && record.wake_at_ms.is_some_and(|at| at <= now_ms)
        {
            record.state = GoalState::Working;
            record.wake_at_ms = None;
            record.revision = increment(record.revision)?;
            record.observed_wakes = increment(record.observed_wakes)?;
            record.updated_at_ms = now_ms.max(record.updated_at_ms);
            write_record(&tx, record)?;
            woke = true;
        }
        tx.commit()?;
        Ok(match goal {
            Some(goal) if goal.state != GoalState::Working => GoalRunDirective::Idle { goal },
            goal => GoalRunDirective::Run { goal, woke },
        })
    }

    pub(crate) fn retained_owner_call(
        &self,
        binding: &GoalBinding,
        call: &GoalCallIdentity,
    ) -> Result<Option<Value>, GoalControlError> {
        self.verify()?;
        if call.model_turn_id.is_some() {
            return Err(GoalControlError::Invalid(
                "owner goal intent cannot be a model call",
            ));
        }
        let found:Option<(String,String)>=self.connection.query_row("SELECT request,response FROM goal_control_calls WHERE task_id=?1 AND origin='owner' AND call_id=?2",params![binding.task_id.to_string(),call.call_id.to_string()],|row|Ok((row.get(0)?,row.get(1)?))).optional()?;
        let Some((request, response)) = found else {
            return Ok(None);
        };
        if request != serde_json::to_string(&(binding, call))? {
            return Err(GoalControlError::Invalid(
                "retained owner goal call identity mismatch",
            ));
        }
        Ok(Some(serde_json::from_str(&response)?))
    }

    /// Exact retained owner control that produced this goal revision. Used to
    /// append a real owner edit to the existing desktop FIFO after a restart.
    pub(crate) fn owner_edit_receipt(
        &self,
        goal: &GoalRecord,
    ) -> Result<Option<Value>, GoalControlError> {
        self.verify()?;
        let expected = serde_json::to_value(goal)?;
        let mut query = self.connection.prepare(
            "SELECT request,response FROM goal_control_calls WHERE task_id=? AND origin='owner'",
        )?;
        let rows = query.query_map([goal.binding.task_id.to_string()], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (request, response) = row?;
            let (binding, identity): (GoalBinding, GoalCallIdentity) =
                serde_json::from_str(&request)?;
            let response: Value = serde_json::from_str(&response)?;
            if binding == goal.binding
                && identity.model_turn_id.is_none()
                && matches!(identity.tool.as_str(), "goal.create" | "goal.update")
                && response["status"] == "settled"
                && response["goal"] == expected
            {
                return Ok(Some(
                    serde_json::json!({"binding":binding,"call":identity,"response":response}),
                ));
            }
        }
        Ok(None)
    }

    pub fn verify(&self) -> Result<(), GoalControlError> {
        let physical: String = self
            .connection
            .query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        if physical != "ok" {
            return Err(GoalControlError::Invalid(
                "goal database integrity check failed",
            ));
        }
        let mut heads = std::collections::BTreeMap::<String, GoalRecord>::new();
        let mut statement = self
            .connection
            .prepare("SELECT record,sha256 FROM goal_control_history ORDER BY task_id,revision")?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (record, sha) = row?;
            let record = decode_record(&record, &sha)?;
            let task = record.binding.task_id.to_string();
            match heads.get(&task) {
                Some(previous)
                    if previous.revision.checked_add(1) == Some(record.revision)
                        && previous.binding == record.binding
                        && previous.goal_id == record.goal_id => {}
                None if record.revision == 1 => {}
                _ => {
                    return Err(GoalControlError::Invalid(
                        "goal history revision/binding mismatch",
                    ));
                }
            }
            heads.insert(task, record);
        }
        let mut statement = self
            .connection
            .prepare("SELECT task_id,record,sha256 FROM goal_control_state")?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (task, text, sha) = row?;
            let record = decode_record(&text, &sha)?;
            if heads.remove(&task).as_ref() != Some(&record) {
                return Err(GoalControlError::Invalid(
                    "goal head does not match latest history",
                ));
            }
        }
        if !heads.is_empty() {
            return Err(GoalControlError::Invalid(
                "goal history is missing its current head",
            ));
        }
        Ok(())
    }
}

fn load_record(
    connection: &Connection,
    binding: &GoalBinding,
) -> Result<Option<GoalRecord>, GoalControlError> {
    let row: Option<(String, String)> = connection
        .query_row(
            "SELECT record,sha256 FROM goal_control_state WHERE task_id=?1",
            [binding.task_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    row.map(|(text, sha)| {
        let record = decode_record(&text, &sha)?;
        if &record.binding != binding {
            return Err(GoalControlError::Invalid(
                "goal belongs to another task/chat/owner",
            ));
        }
        Ok(record)
    })
    .transpose()
}

fn decode_record(text: &str, expected: &str) -> Result<GoalRecord, GoalControlError> {
    if Sha256Digest::hash(text.as_bytes()).to_string() != expected {
        return Err(GoalControlError::Invalid("goal state digest mismatch"));
    }
    let record: GoalRecord = serde_json::from_str(text)?;
    if record.version != 1 || (record.state == GoalState::Waiting) != record.wake_at_ms.is_some() {
        return Err(GoalControlError::Invalid("invalid goal/wake state"));
    }
    Ok(record)
}

fn write_record(connection: &Connection, record: &GoalRecord) -> Result<(), GoalControlError> {
    let revision = i64::try_from(record.revision)
        .map_err(|_| GoalControlError::Invalid("goal revision overflow"))?;
    let text = serde_json::to_string(record)?;
    let sha = Sha256Digest::hash(text.as_bytes()).to_string();
    connection.execute(
        "INSERT INTO goal_control_state VALUES(?1,?2,?3)
        ON CONFLICT(task_id) DO UPDATE SET record=excluded.record,sha256=excluded.sha256",
        params![record.binding.task_id.to_string(), text, sha],
    )?;
    connection.execute(
        "INSERT INTO goal_control_history VALUES(?1,?2,?3,?4)",
        params![record.binding.task_id.to_string(), revision, text, sha],
    )?;
    Ok(())
}

fn increment(value: u64) -> Result<u64, GoalControlError> {
    value
        .checked_add(1)
        .ok_or(GoalControlError::Invalid("goal revision overflow"))
}

fn valid_text(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= MAX_TEXT
}
fn valid_criteria(values: &[String]) -> bool {
    !values.is_empty()
        && values.len() <= MAX_CRITERIA
        && values.iter().all(|s| valid_text(s))
        && values.iter().map(String::len).sum::<usize>() <= 8192
}

fn reject(detail: &str) -> (Option<GoalRecord>, Value) {
    (
        None,
        json!({"status":"failed","recoverable":true,"error_code":"goal_control_rejected","detail":detail}),
    )
}

#[allow(clippy::too_many_lines)]
fn apply_operation(
    current: Option<GoalRecord>,
    binding: &GoalBinding,
    checkpoint: &GoalCheckpoint,
    operation: GoalOperation,
    now_ms: i64,
    owner_call: bool,
) -> Result<(Option<GoalRecord>, Value), GoalControlError> {
    if matches!(operation, GoalOperation::Status) {
        return Ok((None, json!({"status":"settled","goal":current})));
    }
    let mut record = if let GoalOperation::Create(request) = &operation {
        if current.is_some() {
            return Ok(reject(
                "A durable goal already exists; use goal.update or goal.resume.",
            ));
        }
        if !valid_text(&request.objective) || !valid_criteria(&request.completion_criteria) {
            return Ok(reject(
                "Supply a bounded objective and at least one useful completion criterion.",
            ));
        }
        GoalRecord {
            version: 1,
            binding: binding.clone(),
            goal_id: GoalId::new(),
            revision: 0,
            objective: request.objective.trim().into(),
            completion_criteria: request.completion_criteria.clone(),
            state: GoalState::Working,
            checkpoint: checkpoint.clone(),
            wake_at_ms: None,
            wake_generation: 0,
            observed_wakes: 0,
            job_id: None,
            reason: None,
            result: None,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            last_owner_control_at_ms: None,
        }
    } else {
        let Some(record) = current else {
            return Ok(reject(
                "Create the current durable goal with goal.create first.",
            ));
        };
        record
    };
    let owner_continues_completed = owner_call
        && record.state == GoalState::Completed
        && matches!(operation, GoalOperation::Resume)
        && now_ms > record.updated_at_ms;
    if matches!(record.state, GoalState::Completed | GoalState::Cancelled)
        && !owner_continues_completed
    {
        return Ok(reject(
            "This goal is terminal. Preserve its result; a new owner task can create another goal.",
        ));
    }
    match operation {
        GoalOperation::Create(_) => (),
        GoalOperation::Status => unreachable!(),
        GoalOperation::Update(request) => {
            if request.objective.is_none() && request.completion_criteria.is_none() {
                return Ok(reject("Supply objective or completion_criteria to update."));
            }
            if request.objective.as_ref().is_some_and(|s| !valid_text(s))
                || request
                    .completion_criteria
                    .as_ref()
                    .is_some_and(|s| !valid_criteria(s))
            {
                return Ok(reject("Invalid objective or completion criteria."));
            }
            if let Some(objective) = request.objective {
                record.objective = objective.trim().into();
            }
            if let Some(criteria) = request.completion_criteria {
                record.completion_criteria = criteria;
            }
        }
        GoalOperation::ResumeAfter(request) => {
            if !valid_text(&request.reason) || request.after_seconds == 0 {
                return Ok(reject("Use a positive after_seconds and a useful reason."));
            }
            if record.state == GoalState::Paused {
                return Ok(reject(
                    "Explicitly resume the paused goal before scheduling automatic work.",
                ));
            }
            let Some(at) = request
                .after_seconds
                .checked_mul(1000)
                .and_then(|v| i64::try_from(v).ok())
                .and_then(|ms| now_ms.checked_add(ms))
            else {
                return Ok(reject(
                    "The requested duration cannot be represented as a wake timestamp.",
                ));
            };
            record.state = GoalState::Waiting;
            record.wake_at_ms = Some(at);
            record.wake_generation = increment(record.wake_generation)?;
            record.job_id = request.job_id;
            record.reason = Some(request.reason);
        }
        GoalOperation::Pause(request) => {
            if !valid_text(&request.reason) {
                return Ok(reject("Supply a bounded reason."));
            }
            record.reason = Some(request.reason);
            record.state = GoalState::Paused;
            record.wake_at_ms = None;
            record.wake_generation = increment(record.wake_generation)?;
        }
        GoalOperation::Cancel(request) => {
            if !valid_text(&request.reason) {
                return Ok(reject("Supply a bounded reason."));
            }
            record.reason = Some(request.reason);
            record.state = GoalState::Cancelled;
            record.wake_at_ms = None;
            record.wake_generation = increment(record.wake_generation)?;
        }
        GoalOperation::Resume => {
            record.state = GoalState::Working;
            record.wake_at_ms = None;
            record.wake_generation = increment(record.wake_generation)?;
            if owner_continues_completed {
                // The previous submitted result remains in hash-bound history.
                // It is not a completion claim for the continued owner work.
                record.result = None;
                record.reason = Some("Owner explicitly continued the submitted task".into());
            }
        }
        GoalOperation::Finish(request) => {
            if !valid_text(&request.result) {
                return Ok(reject("Supply the result and useful evidence references."));
            }
            record.state = GoalState::Completed;
            record.result = Some(request.result);
            record.wake_at_ms = None;
            record.wake_generation = increment(record.wake_generation)?;
        }
    }
    record.revision = increment(record.revision)?;
    record.updated_at_ms = now_ms.max(record.updated_at_ms);
    record.checkpoint = checkpoint.clone();
    let response = json!({"status":"settled","goal":record});
    Ok((Some(record), response))
}

#[derive(Debug, Error)]
pub enum GoalControlError {
    #[error("goal control: {0}")]
    Invalid(&'static str),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (
        tempfile::TempDir,
        GoalControlStore,
        GoalBinding,
        GoalCheckpoint,
    ) {
        let root = tempfile::tempdir().unwrap();
        let store = GoalControlStore::open(&root.path().join("goals.db")).unwrap();
        let binding = GoalBinding {
            owner_id: OwnerId::new(),
            owner_goal_id: GoalId::new(),
            task_id: TaskId::new(),
            conversation_id: ConversationId::new(),
            workbench_id: WorkbenchId::new(),
        };
        let checkpoint = GoalCheckpoint {
            plan_id: PlanId::new(),
            plan_revision: 1,
            node_id: PlanNodeId::new(),
            session_revision: Some(7),
            session_evidence_sha256: Some(Sha256Digest::hash(b"existing session")),
        };
        (root, store, binding, checkpoint)
    }

    fn call(tool: &str, args: &Value) -> GoalCallIdentity {
        GoalCallIdentity {
            model_turn_id: Some(ModelTurnId::new()),
            requested_at_ms: None,
            call_id: MessageId::new(),
            tool: tool.into(),
            arguments_sha256: Sha256Digest::hash(&serde_json::to_vec(args).unwrap()),
        }
    }

    fn apply(
        store: &mut GoalControlStore,
        binding: &GoalBinding,
        cp: &GoalCheckpoint,
        tool: &str,
        args: Value,
        now: i64,
    ) -> Value {
        store
            .apply(
                binding,
                cp,
                &call(tool, &args),
                GoalOperation::parse(tool, args).unwrap(),
                now,
            )
            .unwrap()
    }

    fn create(store: &mut GoalControlStore, binding: &GoalBinding, cp: &GoalCheckpoint) {
        assert_eq!(
            apply(
                store,
                binding,
                cp,
                "goal.create",
                json!({"objective":"Finish the owner task",
            "completion_criteria":["Requested behavior works; existing behavior retained"]}),
                100
            )["status"],
            "settled"
        );
    }

    #[test]
    fn advertised_goal_operations_match_store_prerequisites_in_every_state() {
        let (_root, mut store, binding, checkpoint) = fixture();
        create(&mut store, &binding, &checkpoint);
        let existing = store.load(&binding).unwrap().unwrap();
        for state in [
            None,
            Some(GoalState::Working),
            Some(GoalState::Waiting),
            Some(GoalState::Paused),
            Some(GoalState::Completed),
            Some(GoalState::Cancelled),
        ] {
            for (name, args) in [
                (
                    "goal.create",
                    json!({"objective":"finish work","completion_criteria":["evidence retained"]}),
                ),
                ("goal.status", json!({})),
                ("goal.update", json!({"objective":"updated work"})),
                (
                    "goal.resume_after",
                    json!({"after_seconds":30,"reason":"wait for worker"}),
                ),
                ("goal.pause", json!({"reason":"owner pause"})),
                ("goal.cancel", json!({"reason":"owner cancel"})),
                ("goal.resume", json!({})),
                ("goal.finish", json!({"result":"retained result"})),
            ] {
                let record = state.map(|state| GoalRecord {
                    state,
                    ..existing.clone()
                });
                let (_, response) = apply_operation(
                    record,
                    &binding,
                    &checkpoint,
                    GoalOperation::parse(name, args).unwrap(),
                    200,
                    false,
                )
                .unwrap();
                assert_eq!(
                    GoalToolAvailability { state }.allows(name),
                    response["status"] == "settled",
                    "{state:?} {name}: {response}"
                );
            }
        }
    }

    #[test]
    fn only_a_fresh_owner_resume_continues_a_submitted_goal_without_erasing_history() {
        let (root, mut store, binding, cp) = fixture();
        create(&mut store, &binding, &cp);
        apply(
            &mut store,
            &binding,
            &cp,
            "goal.finish",
            json!({"result":"original submission"}),
            200,
        );
        let submitted = store.load(&binding).unwrap().unwrap();
        assert_eq!(
            apply(&mut store, &binding, &cp, "goal.resume", json!({}), 300)["status"],
            "failed"
        );
        let mut owner = call("goal.resume", &json!({}));
        owner.model_turn_id = None;
        assert_eq!(
            store
                .apply(&binding, &cp, &owner, GoalOperation::Resume, 199)
                .unwrap()["status"],
            "failed"
        );
        // A rejected request remains idempotent; a genuinely new instruction
        // has its own identity and timestamp after the retained submission.
        owner.call_id = MessageId::new();
        let result = store
            .apply(&binding, &cp, &owner, GoalOperation::Resume, 400)
            .unwrap();
        assert_eq!(result["status"], "settled");
        let active = store.load(&binding).unwrap().unwrap();
        assert_eq!(active.state, GoalState::Working);
        assert_eq!(active.goal_id, submitted.goal_id);
        assert_eq!(active.binding, submitted.binding);
        assert_eq!(active.checkpoint, submitted.checkpoint);
        assert_eq!(active.objective, submitted.objective);
        assert_eq!(active.result, None);
        assert_eq!(
            store
                .apply(&binding, &cp, &owner, GoalOperation::Resume, 500)
                .unwrap(),
            result
        );
        assert_eq!(store.load(&binding).unwrap().unwrap(), active);
        let retained: bool = store.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM goal_control_history WHERE record LIKE '%original submission%')",
            [], |row| row.get(0)).unwrap();
        assert!(
            retained,
            "the submitted result must remain in durable history"
        );
        store.verify().unwrap();
        drop(store);
        let mut store = GoalControlStore::open(&root.path().join("goals.db")).unwrap();
        assert_eq!(store.load(&binding).unwrap().unwrap(), active);
        apply(
            &mut store,
            &binding,
            &cp,
            "goal.cancel",
            json!({"reason":"owner cancelled"}),
            600,
        );
        owner.call_id = MessageId::new();
        assert_eq!(
            store
                .apply(&binding, &cp, &owner, GoalOperation::Resume, 700)
                .unwrap()["status"],
            "failed"
        );
    }

    #[test]
    fn owner_conversation_continues_after_tools_but_stops_on_its_own_yield() {
        let (root, mut store, binding, cp) = fixture();
        create(&mut store, &binding, &cp);
        apply(
            &mut store,
            &binding,
            &cp,
            "goal.pause",
            json!({"reason":"Owner pause"}),
            1000,
        );
        assert!(!store.accepts_owner_continuation(&binding, 900).unwrap());
        assert!(store.accepts_owner_continuation(&binding, 1100).unwrap());
        apply(
            &mut store,
            &binding,
            &cp,
            "goal.update",
            json!({"objective":"Revised while paused"}),
            1200,
        );
        let before = store.load(&binding).unwrap();
        drop(store);
        let mut store = GoalControlStore::open(&root.path().join("goals.db")).unwrap();
        assert!(store.accepts_owner_continuation(&binding, 1100).unwrap());
        assert_eq!(store.load(&binding).unwrap(), before);
        apply(
            &mut store,
            &binding,
            &cp,
            "goal.pause",
            json!({"reason":"Pause this owner activation"}),
            1300,
        );
        assert!(!store.accepts_owner_continuation(&binding, 1100).unwrap());
        assert!(store.accepts_owner_continuation(&binding, 1400).unwrap());
        apply(&mut store, &binding, &cp, "goal.resume", json!({}), 1500);
        apply(
            &mut store,
            &binding,
            &cp,
            "goal.resume_after",
            json!({"reason":"Wait","after_seconds":5}),
            1600,
        );
        assert!(!store.accepts_owner_continuation(&binding, 1500).unwrap());
        assert!(store.accepts_owner_continuation(&binding, 1700).unwrap());
        let mut wrong = binding.clone();
        wrong.owner_id = OwnerId::new();
        assert!(store.accepts_owner_continuation(&wrong, 1800).is_err());
        store.verify().unwrap();
    }

    #[test]
    fn wait_reopens_defers_to_chat_and_consumes_due_wake_once() {
        let (root, mut store, binding, cp) = fixture();
        create(&mut store, &binding, &cp);
        let before = store.load(&binding).unwrap().unwrap();
        let result = apply(
            &mut store,
            &binding,
            &cp,
            "goal.resume_after",
            json!({"after_seconds":900,"reason":"Benchmark still running","job_id":null}),
            1000,
        );
        assert_eq!(result["goal"]["wake_at_ms"], 901_000);
        drop(store);
        let mut store = GoalControlStore::open(&root.path().join("goals.db")).unwrap();
        assert!(matches!(
            store.poll(&binding, 900_999, false).unwrap(),
            GoalRunDirective::Idle { .. }
        ));
        assert!(matches!(
            store.poll(&binding, 901_001, true).unwrap(),
            GoalRunDirective::Foreground { .. }
        ));
        assert_eq!(store.load(&binding).unwrap().unwrap().observed_wakes, 0);
        assert!(matches!(
            store.poll(&binding, 901_002, false).unwrap(),
            GoalRunDirective::Run { woke: true, .. }
        ));
        assert!(matches!(
            store.poll(&binding, 901_003, false).unwrap(),
            GoalRunDirective::Run { woke: false, .. }
        ));
        let after = store.load(&binding).unwrap().unwrap();
        assert_eq!(after.goal_id, before.goal_id);
        assert_eq!(after.checkpoint, cp);
        assert_eq!(after.objective, before.objective);
        assert_eq!(after.observed_wakes, 1);
        store.verify().unwrap();
    }

    #[test]
    fn pause_and_cancel_override_due_timer_and_stale_call_replay() {
        let (_root, mut store, binding, cp) = fixture();
        create(&mut store, &binding, &cp);
        let args = json!({"after_seconds":1,"reason":"wait","job_id":null});
        let identity = call("goal.resume_after", &args);
        let waiting = store
            .apply(
                &binding,
                &cp,
                &identity,
                GoalOperation::parse(&identity.tool, args.clone()).unwrap(),
                1000,
            )
            .unwrap();
        apply(
            &mut store,
            &binding,
            &cp,
            "goal.pause",
            json!({"reason":"Owner pause"}),
            2000,
        );
        assert_eq!(
            store
                .apply(
                    &binding,
                    &cp,
                    &identity,
                    GoalOperation::parse(&identity.tool, args).unwrap(),
                    3000
                )
                .unwrap(),
            waiting
        );
        assert!(
            matches!(store.poll(&binding,4000,false).unwrap(),GoalRunDirective::Idle{goal}if goal.state==GoalState::Paused)
        );
        apply(&mut store, &binding, &cp, "goal.resume", json!({}), 5000);
        apply(
            &mut store,
            &binding,
            &cp,
            "goal.cancel",
            json!({"reason":"Owner stop"}),
            6000,
        );
        assert!(
            matches!(store.poll(&binding,9000,false).unwrap(),GoalRunDirective::Idle{goal}if goal.state==GoalState::Cancelled)
        );
    }

    #[test]
    fn failed_receipt_commit_rolls_back_wait_and_checkpoint_together() {
        let (_root, mut store, binding, cp) = fixture();
        create(&mut store, &binding, &cp);
        let before = store.load(&binding).unwrap().unwrap();
        store.connection.execute_batch("CREATE TRIGGER fail_receipt BEFORE INSERT ON goal_control_calls BEGIN SELECT RAISE(ABORT,'injected crash boundary'); END;").unwrap();
        let args = json!({"after_seconds":1,"reason":"wait","job_id":null});
        let mut new_cp = cp.clone();
        new_cp.session_revision = Some(8);
        assert!(
            store
                .apply(
                    &binding,
                    &new_cp,
                    &call("goal.resume_after", &args),
                    GoalOperation::parse("goal.resume_after", args).unwrap(),
                    1000
                )
                .is_err()
        );
        assert_eq!(store.load(&binding).unwrap().unwrap(), before);
    }

    #[test]
    fn two_schedulers_observe_only_one_due_wake_transition() {
        let (root, mut store, binding, cp) = fixture();
        create(&mut store, &binding, &cp);
        apply(
            &mut store,
            &binding,
            &cp,
            "goal.resume_after",
            json!({"after_seconds":1,"reason":"wait"}),
            1000,
        );
        drop(store);
        let mut joins = Vec::new();
        for _ in 0..2 {
            let path = root.path().join("goals.db");
            let binding = binding.clone();
            joins.push(std::thread::spawn(move || {
                GoalControlStore::open(&path)
                    .unwrap()
                    .poll(&binding, 2000, false)
                    .unwrap()
            }));
        }
        let woke = joins
            .into_iter()
            .map(|j| j.join().unwrap())
            .filter(|r| matches!(r, GoalRunDirective::Run { woke: true, .. }))
            .count();
        assert_eq!(woke, 1);
    }

    #[test]
    fn changed_arguments_or_owner_cannot_reuse_retained_call_identity() {
        let (_root, mut store, binding, cp) = fixture();
        let args = json!({"objective":"Original","completion_criteria":["Keep behavior"]});
        let identity = call("goal.create", &args);
        store
            .apply(
                &binding,
                &cp,
                &identity,
                GoalOperation::parse("goal.create", args).unwrap(),
                100,
            )
            .unwrap();
        let mut other = binding.clone();
        other.owner_id = OwnerId::new();
        assert!(
            store
                .apply(&other, &cp, &identity, GoalOperation::Status, 200)
                .is_err()
        );
        let mut changed = identity.clone();
        changed.arguments_sha256 = Sha256Digest::hash(b"changed");
        assert!(
            store
                .apply(&binding, &cp, &changed, GoalOperation::Status, 200)
                .is_err()
        );
        assert!(store.load(&other).is_err());
    }

    #[test]
    fn duration_overflow_is_a_recoverable_result_without_a_partial_wake() {
        let (_root, mut store, binding, cp) = fixture();
        create(&mut store, &binding, &cp);
        let before = store.load(&binding).unwrap().unwrap();
        let result = apply(
            &mut store,
            &binding,
            &cp,
            "goal.resume_after",
            json!({"after_seconds":u64::MAX,"reason":"wait"}),
            1000,
        );
        assert_eq!(result["status"], "failed");
        assert_eq!(store.load(&binding).unwrap().unwrap(), before);
    }
    #[test]
    fn newer_owner_pause_cannot_be_undone_by_an_older_pending_model_resume() {
        let (_root, mut store, binding, cp) = fixture();
        create(&mut store, &binding, &cp);
        let arguments = json!({});
        let mut pending = call("goal.resume", &arguments);
        pending.requested_at_ms = Some(150);
        let reason = json!({"reason":"Owner paused during inference"});
        let mut owner = call("goal.pause", &reason);
        owner.model_turn_id = None;
        store
            .apply(
                &binding,
                &cp,
                &owner,
                GoalOperation::parse("goal.pause", reason).unwrap(),
                200,
            )
            .unwrap();
        let result = store
            .apply(&binding, &cp, &pending, GoalOperation::Resume, 300)
            .unwrap();
        assert_eq!(result["status"], "failed");
        assert_eq!(
            store.load(&binding).unwrap().unwrap().state,
            GoalState::Paused
        );
        store.verify().unwrap();
    }

    #[test]
    fn history_verification_detects_a_head_without_its_latest_revision() {
        let (_root, mut store, binding, cp) = fixture();
        create(&mut store, &binding, &cp);
        apply(
            &mut store,
            &binding,
            &cp,
            "goal.pause",
            json!({"reason":"Pause"}),
            200,
        );
        store
            .connection
            .execute("DELETE FROM goal_control_history WHERE revision=2", [])
            .unwrap();
        assert!(store.verify().is_err());
    }
    #[test]
    fn readonly_finish_requires_executed_call_and_exact_hash_bound_historical_result() {
        let (root, mut store, binding, checkpoint) = fixture();
        let path = root.path().join("goals.db").canonicalize().unwrap();
        let scope = GoalFinishScope {
            owner_id: binding.owner_id,
            owner_goal_id: binding.owner_goal_id,
            task_id: binding.task_id,
            conversation_id: binding.conversation_id,
        };
        let finish = GoalCallIdentity {
            model_turn_id: Some(ModelTurnId::new()),
            requested_at_ms: Some(10),
            call_id: MessageId::new(),
            tool: "goal.finish".into(),
            arguments_sha256: Sha256Digest::hash(b"synthetic committed request"),
        };
        assert!(
            GoalControlStore::retained_model_finish(&path, scope, &finish)
                .unwrap()
                .is_none()
        );
        apply(
            &mut store,
            &binding,
            &checkpoint,
            "goal.create",
            json!({"objective":"fixture","completion_criteria":["done"]}),
            2,
        );
        store
            .apply(
                &binding,
                &checkpoint,
                &finish,
                GoalOperation::Finish(GoalFinish {
                    result: "actual committed synthetic result".into(),
                }),
                11,
            )
            .unwrap();
        assert_eq!(
            GoalControlStore::retained_model_finish(&path, scope, &finish)
                .unwrap()
                .unwrap()
                .result
                .as_deref(),
            Some("actual committed synthetic result")
        );
        let owner_resume = GoalCallIdentity {
            model_turn_id: None,
            requested_at_ms: None,
            call_id: MessageId::new(),
            tool: "goal.resume".into(),
            arguments_sha256: Sha256Digest::hash(b"synthetic owner resume"),
        };
        store
            .apply(
                &binding,
                &checkpoint,
                &owner_resume,
                GoalOperation::Resume,
                20,
            )
            .unwrap();
        assert!(store.load(&binding).unwrap().unwrap().result.is_none());
        assert_eq!(
            GoalControlStore::retained_model_finish(&path, scope, &finish)
                .unwrap()
                .unwrap()
                .state,
            GoalState::Completed
        );
        let mut wrong = finish.clone();
        wrong.arguments_sha256 = Sha256Digest::hash(b"different unexecuted arguments");
        assert!(GoalControlStore::retained_model_finish(&path, scope, &wrong).is_err());
        let mut response:Value=serde_json::from_str(&store.connection.query_row("SELECT response FROM goal_control_calls WHERE task_id=?1 AND origin=?2 AND call_id=?3",params![binding.task_id.to_string(),finish.model_turn_id.unwrap().to_string(),finish.call_id.to_string()],|row|row.get::<_,String>(0)).unwrap()).unwrap();
        response["goal"]["result"] = json!("tampered uncommitted report");
        store.connection.execute("UPDATE goal_control_calls SET response=?1 WHERE task_id=?2 AND origin=?3 AND call_id=?4",params![response.to_string(),binding.task_id.to_string(),finish.model_turn_id.unwrap().to_string(),finish.call_id.to_string()]).unwrap();
        assert!(GoalControlStore::retained_model_finish(&path, scope, &finish).is_err());
    }
}
