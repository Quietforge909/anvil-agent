//! Rebuildable owner activity projection. Core journals and evidence remain authoritative.
use local_ai_controller::ActionObservation;
use local_ai_core::{
    ActionAttemptId, ActionId, ConversationId, MessageId, ModelTurnId, SessionId, Sha256Digest,
    TaskId, ToolCallProposal, WorkbenchId,
};
use local_ai_memory::MemoryStore;
use local_ai_store::EvidenceStore;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    marker::PhantomData,
    path::{Path, PathBuf},
    rc::Rc,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
#[path="native_activity/model_observation.rs"]
mod model_observation;
#[path="native_activity/rejection.rs"]
mod rejection;
#[path="native_activity/browser_capture.rs"]
mod browser_capture;
#[path="native_activity/chat_media.rs"]
mod chat_media;
#[path="native_activity/recovered_arguments.rs"]
mod recovered_arguments;
pub(crate) use model_observation::{NativeLiveBinding,NativeLiveCursor,safe_live_arguments};

#[cfg(windows)]
#[path="native_activity/process_observation.rs"]
mod process_observation;
#[cfg(windows)]
pub(crate) use process_observation::notify_process_binding;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const MAX_RECEIPT: u64 = 32 * 1024 * 1024;
const PAGE_LIMIT: usize = 100;
// Partial ordinal index keeps old generated files visible without scanning every
// process/research event on each UI refresh. Receipts still require source proof.
const FILE_ACTIVITY_FILTER: &str = "json_extract(record,'$.tool') IN ('file.write','file.patch','file.edit','file.replace','draft.commit','artifact.import','mcp.libreoffice.document_2ecreate','mcp.libreoffice.presentation_2ecreate')";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivityScope {
    pub host_id: String,
    pub agent_id: String,
    pub conversation_id: ConversationId,
    pub session_id: SessionId,
    pub task_id: TaskId,
    pub workbench_id: WorkbenchId,
}
impl ActivityScope {
    fn validate(&self) -> Result<()> {
        if self.host_id.is_empty()
            || self.host_id.len() > 128
            || self.agent_id.is_empty()
            || self.agent_id.len() > 8
            || !self.conversation_id.is_v7()
            || !self.session_id.is_v7()
            || !self.task_id.is_v7()
            || !self.workbench_id.is_v7()
        {
            return Err("Invalid activity scope".into());
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservationProof {
    sha256: Sha256Digest,
    action_id: ActionId,
    attempt_id: ActionAttemptId,
    attempt_sha256: Sha256Digest,
    head_sha256: Sha256Digest,
    arguments_sha256: Sha256Digest,
    #[serde(default,skip_serializing_if="Option::is_none")]
    arguments_recovery_sha256: Option<Sha256Digest>,
    tool_name: String,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sources {
    exchange: Option<Sha256Digest>,
    observation: Option<ObservationProof>,
    compaction: Option<Sha256Digest>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    rejection: Option<rejection::RejectionProof>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    ordinal: u64,
    key: String,
    scope: ActivityScope,
    kind: String,
    tool: String,
    #[serde(default)]
    model_tool: Option<String>,
    call_id: Option<MessageId>,
    model_turn_id: Option<ModelTurnId>,
    started_ms: Option<i64>,
    observed_ms: i64,
    revision: u64,
    scope_ended: bool,
    sources: Sources,
    hint: Option<String>,
    hint_label: Option<String>,
}
#[derive(Clone, Debug, Serialize)]
pub struct ActivityRow {
    pub ordinal: u64,
    pub kind: String,
    pub tool: String,
    pub model_tool: Option<String>,
    pub status: String,
    pub category: String,
    pub revision: u64,
    pub call_id: Option<MessageId>,
    pub model_turn_id: Option<ModelTurnId>,
    pub agent_id: String,
    pub started_ms: Option<i64>,
    pub observed_ms: i64,
    pub source_sha256: Option<Sha256Digest>,
}
#[derive(Clone, Debug, Serialize)]
pub struct ActivityPage {
    pub generation: String,
    pub events: Vec<ActivityRow>,
    pub before: Option<u64>,
    pub has_older: bool,
}
#[derive(Clone, Debug, Serialize)]
pub struct ActivityChanges {
    pub generation: String,
    pub events: Vec<ActivityRow>,
    pub after: u64,
    pub has_more: bool,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityStreamKind {
    GeneratedArguments,
    ModelOutput,
    ProcessStdout,
    ProcessStderr,
    CompactionText,
}
#[derive(Clone, Debug, Serialize)]
pub struct ActivityStreamHint {
    pub ordinal: u64,
    pub kind: ActivityStreamKind,
    pub sequence: u64,
    pub source_sequence: u64,
    pub text: String,
    pub observed_ms: i64,
}
#[derive(Clone, Debug, Serialize)]
pub struct ActivityLivePage {
    pub generation: String,
    pub hints: Vec<ActivityStreamHint>,
    pub after: u64,
    pub has_more: bool,
}
#[derive(Clone, Debug, Serialize)]
pub struct ActivityPhase {
    pub activity: String,
    pub tool: Option<String>,
    pub observed_at_ms: i64,
    pub state: &'static str,
}
#[derive(Clone, Debug)]
struct PhaseFrame {
    id: u64,
    phase: ActivityPhase,
}
#[derive(Debug)]
struct LiveState {
    generation: String,
    sequence: u64,
    hints: BTreeMap<(u64, ActivityStreamKind), ActivityStreamHint>,
    phase_sequence: u64,
    phases: Vec<PhaseFrame>,
}
#[derive(Debug)]
pub struct NativeActivityStore {
    root: PathBuf,
    evidence_root: PathBuf,
    evidence: Arc<EvidenceStore>,
    scope: ActivityScope,
    historical_host: Option<String>,
    generation: String,
    live: Mutex<LiveState>,
    last_error: Mutex<Option<String>>,
    read_only: bool,
    #[cfg(windows)] process_request_pins:Mutex<BTreeMap<ActionAttemptId,Sha256Digest>>,
}

impl NativeActivityStore {
    fn imported_scope(root:&Path,scope:&ActivityScope)->Result<Option<crate::service::DeviceRelocation>> {
        // Synthetic activity fixtures may not be chat roots. Only an explicit
        // signed import supplies a historical-host alias.
        if !root.join("device-relocation.json").try_exists()? {return Ok(None)}
        let state=root.ancestors().nth(3).ok_or("Invalid imported activity custody")?;
        let relocation=crate::service::read_device_relocation(root,state)?.ok_or("Missing imported activity authorization")?;
        if !relocation.authorizes_host_alias(&scope.host_id,&relocation.source_chat.host_id,scope.conversation_id){return Err("Imported activity belongs to another destination".into())}
        Ok(Some(relocation))
    }
    #[cfg(test)]
    pub(crate) fn retain_device_capture_fixture(&self,turn:ModelTurnId,png:&[u8])->Result<u64>{
        let image=self.evidence.put_bytes(png)?.sha256;let action=ActionId::new();
        let observation=ActionObservation{action_id:action,status:local_ai_controller::ActionStatus::Passed,summary:"Synthetic retained browser capture for device transfer".into(),output:json!({"browser_session_id":local_ai_core::BrowserSessionId::new(),"snapshot":{"title":"Retained scene","url":{"display_url":"http://127.0.0.1/scene"},"screenshot_bytes":png.len(),"screenshot_sha256":image,"screenshot_evidence_sha256":image}}),evidence_sha256:None};
        let sha=self.evidence.put_bytes(&serde_json::to_vec(&observation)?)?.sha256;let args=self.evidence.put_bytes(b"{}")?.sha256;
        self.upsert(&format!("device-fixture:{action}"),"browser.action","tool",None,Some(turn),10,|record|{record.sources.observation=Some(ObservationProof{sha256:sha,action_id:action,attempt_id:ActionAttemptId::new(),attempt_sha256:Sha256Digest::hash(b"synthetic"),head_sha256:Sha256Digest::hash(b"synthetic"),arguments_sha256:args,arguments_recovery_sha256:None,tool_name:"browser.action".into()});Ok(())})
    }
    fn readable_scope(&self,scope:&ActivityScope)->bool {
        scope.conversation_id==self.scope.conversation_id && scope.task_id==self.scope.task_id && scope.workbench_id==self.scope.workbench_id
            && (scope.host_id==self.scope.host_id || self.historical_host.as_deref()==Some(scope.host_id.as_str()))
    }
    /// Both roots already belong to this selected chat. This never opens a task/model.
    pub fn open(root: &Path, scope: ActivityScope, evidence: &EvidenceStore) -> Result<Self> {
        scope.validate()?;
        let pinned = local_ai_host::filesystem::Root::open(root)?;
        if !local_ai_host::private_fs::is_owner_private(pinned.path())? {
            return Err("Activity root must be owner-private".into());
        }
        let evidence_root = local_ai_host::filesystem::Root::open(evidence.root())?
            .path()
            .to_owned();
        let mut this = Self {
            root: pinned.path().to_owned(),
            evidence_root,
            evidence: Arc::new(evidence.clone()),
            historical_host:Self::imported_scope(pinned.path(),&scope)?.map(|r|r.source_chat.host_id),
            scope,
            generation: String::new(),
            last_error: Mutex::new(None),
            read_only: false,
            #[cfg(windows)] process_request_pins:Mutex::new(BTreeMap::new()),
            live: Mutex::new(LiveState {
                generation: uuid::Uuid::now_v7().to_string(),
                sequence: 0,
                hints: BTreeMap::new(),
                phase_sequence: 0,
                phases: Vec::new(),
            }),
        };
        let path = this.root.join("activity-index.sqlite");
        if path.exists() && std::fs::symlink_metadata(&path)?.file_type().is_symlink() {
            return Err("Unsafe activity index".into());
        }
        let db = Connection::open(&path)?;
        db.busy_timeout(Duration::from_secs(10))?;
        initialize(
            &db,
            "PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);CREATE TABLE IF NOT EXISTS activity(ordinal INTEGER PRIMARY KEY AUTOINCREMENT,key TEXT UNIQUE NOT NULL,record TEXT NOT NULL);CREATE TABLE IF NOT EXISTS changes(sequence INTEGER PRIMARY KEY AUTOINCREMENT,ordinal INTEGER NOT NULL);",
        )?;
        local_ai_host::private_fs::restrict(&path)?;
        let base = json!([
            this.scope.host_id,
            this.scope.conversation_id,
            this.evidence_root
        ])
        .to_string();
        db.execute("INSERT OR IGNORE INTO metadata VALUES('scope',?)", [&base])?;
        let retained: String =
            db.query_row("SELECT value FROM metadata WHERE key='scope'", [], |row| {
                row.get(0)
            })?;
        if retained != base {
            let relocation=Self::imported_scope(&this.root,&this.scope)?.ok_or("Activity index belongs to another host/chat/evidence root")?;
            let source=json!([relocation.source_chat.host_id,relocation.source_chat.conversation_id,relocation.source_chat_root().join("core/evidence")]).to_string();
            if source!=retained{return Err("Imported activity source custody changed".into())}
            db.execute("INSERT OR IGNORE INTO metadata VALUES(?,?)",params![format!("device-source-scope:{}",relocation.transfer_id),retained])?;
            db.execute("UPDATE metadata SET value=? WHERE key='scope'",[&base])?;
        }
        let generation = uuid::Uuid::now_v7().to_string();
        db.execute(
            "INSERT OR IGNORE INTO metadata VALUES('generation',?)",
            [&generation],
        )?;
        this.generation = db.query_row(
            "SELECT value FROM metadata WHERE key='generation'",
            [],
            |row| row.get(0),
        )?;
        // Normal writer initialization performs this rebuildable migration.
        // open_existing and status reads never create or repair this index.
        db.execute_batch(&format!("CREATE INDEX IF NOT EXISTS generated_file_activity ON activity(ordinal) WHERE {FILE_ACTIVITY_FILTER}"))?;
        #[cfg(windows)]
        db.execute_batch("CREATE TABLE IF NOT EXISTS process_observations(attempt TEXT PRIMARY KEY,ordinal INTEGER NOT NULL,record TEXT NOT NULL);CREATE INDEX IF NOT EXISTS process_observations_ordinal ON process_observations(ordinal)")?;
        db.execute_batch("CREATE INDEX IF NOT EXISTS saved_compaction_activity ON activity(ordinal) WHERE json_extract(record,'$.kind')='compaction'")?;
        Ok(this)
    }
    /// Reopen retained observations without initializing or repairing metadata.
    /// The selected chat/evidence roots and generation must already match.
    pub fn open_existing(
        root: &Path,
        scope: ActivityScope,
        evidence: &EvidenceStore,
    ) -> Result<Self> {
        scope.validate()?;
        let pinned = local_ai_host::filesystem::Root::open(root)?;
        if !local_ai_host::private_fs::is_owner_private(pinned.path())? {
            return Err("Activity root must be owner-private".into());
        }
        let (_file, state) = pinned.open_read("activity-index.sqlite")?;
        if state.links != 1
            || !local_ai_host::private_fs::is_owner_private(
                &pinned.path().join("activity-index.sqlite"),
            )?
        {
            return Err("Retained activity custody changed".into());
        }
        let evidence_root = local_ai_host::filesystem::Root::open(evidence.root())?
            .path()
            .to_path_buf();
        let db = Connection::open_with_flags(
            pinned.path().join("activity-index.sqlite"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        db.busy_timeout(Duration::from_millis(500))?;
        let retained: String =
            db.query_row("SELECT value FROM metadata WHERE key='scope'", [], |r| {
                r.get(0)
            })?;
        let imported=Self::imported_scope(pinned.path(),&scope)?;
        if retained != json!([scope.host_id, scope.conversation_id, evidence_root]).to_string() {
            let Some(relocation)=&imported else{return Err("Activity index belongs to another host/chat/evidence root".into())};
            if retained!=json!([relocation.source_chat.host_id,relocation.source_chat.conversation_id,relocation.source_chat_root().join("core/evidence")]).to_string(){return Err("Imported activity source custody changed".into())}
        }
        let generation: String = db.query_row(
            "SELECT value FROM metadata WHERE key='generation'",
            [],
            |r| r.get(0),
        )?;
        if !uuid::Uuid::parse_str(&generation).is_ok_and(|id| id.to_string() == generation) {
            return Err("Retained activity generation is invalid".into());
        }
        Ok(Self {
            root: pinned.path().to_path_buf(),
            evidence_root,
            evidence: Arc::new(evidence.clone()),
            historical_host:imported.map(|r|r.source_chat.host_id),
            scope,
            generation,
            last_error: Mutex::new(None),
            read_only: true,
            #[cfg(windows)] process_request_pins:Mutex::new(BTreeMap::new()),
            live: Mutex::new(LiveState {
                generation: uuid::Uuid::now_v7().to_string(),
                sequence: 0,
                hints: BTreeMap::new(),
                phase_sequence: 0,
                phases: Vec::new(),
            }),
        })
    }
    pub fn begin_phase(self: &Arc<Self>, activity: &str, tool: Option<&str>) -> Result<PhaseGuard> {
        if activity.is_empty() || activity.len() > 64 || tool.is_some_and(|name| name.len() > 128) {
            return Err("Invalid activity phase".into());
        }
        let mut live = self
            .live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        live.phase_sequence += 1;
        let id = live.phase_sequence;
        live.phases.push(PhaseFrame {
            id,
            phase: ActivityPhase {
                activity: activity.into(),
                tool: tool.map(str::to_owned),
                observed_at_ms: observed_now_ms(),
                state: "started",
            },
        });
        Ok(PhaseGuard {
            store: self.clone(),
            id,
            _thread_bound: PhantomData,
        })
    }
    pub fn phase(&self) -> Option<ActivityPhase> {
        self.live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .phases
            .last()
            .map(|frame| frame.phase.clone())
    }
    pub fn last_error(&self) -> Option<String> {
        self.last_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    fn note_error(&self, error: impl std::fmt::Display) {
        *self
            .last_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(short_text(&error.to_string(), 1000));
    }
    /// Observer failure is visible to the owner but never a tool-execution veto.
    pub fn track_call(
        self: &Arc<Self>,
        call: &ToolCallProposal,
        turn: Option<ModelTurnId>,
    ) -> CallGuard {
        self.notify_started(call, turn, observed_now_ms());
        let previous_call=CURRENT_CALL.with(|slot|slot.replace(Some((self.scope.clone(),call.call_id,turn))));
        CallGuard {
            previous_call,
            store: self.clone(),
            call_id: call.call_id,
            tool: call.name.clone(),
            turn,
            _thread_bound: PhantomData,
        }
    }
    pub fn notify_started(&self, call: &ToolCallProposal, turn: Option<ModelTurnId>, at: i64) {
        if let Err(error) = self.started(call, turn, at) {
            self.note_error(error);
        }
    }
    pub fn notify_controller_exchange(
        &self,
        call: &ToolCallProposal,
        turn: Option<ModelTurnId>,
        sha: Sha256Digest,
        at: i64,
    ) {
        if let Err(error) = self.controller_exchange(call, turn, sha, at) {
            self.note_error(error);
        }
    }
    pub fn notify_action_observation(
        &self,
        memory: &MemoryStore,
        attempt: ActionAttemptId,
        at: i64,
    ) {
        if let Err(error) = self.action_observation(memory, attempt, at) {
            self.note_error(error);
        }
    }
    pub fn notify_compaction(
        &self,
        receipt: &crate::platform::CumulativeCpuMemoryMaintenanceReceipt,
        at: i64,
    ) {
        if let Err(error) = self.compaction(receipt, at) {
            self.note_error(error);
        }
    }
    pub fn scope(&self) -> &ActivityScope {
        &self.scope
    }
    /// The already-opened private chat custody root, never a request path.
    pub fn chat_root(&self) -> &Path {
        &self.root
    }
    pub fn enter(self: &Arc<Self>) -> Scope {
        enter(Some(self.clone()))
    }
    fn connect(&self) -> Result<Connection> {
        let root = local_ai_host::filesystem::Root::open(&self.root)?;
        let (_file, _) = root.open_read("activity-index.sqlite")?;
        let db = if self.read_only {
            Connection::open_with_flags(
                root.path().join("activity-index.sqlite"),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )?
        } else {
            Connection::open(root.path().join("activity-index.sqlite"))?
        };
        db.busy_timeout(Duration::from_secs(10))?;
        Ok(db)
    }
    fn read_json(&self, sha: Sha256Digest) -> Result<Value> {
        let root = local_ai_host::filesystem::Root::open(&self.evidence_root)?;
        if root.path() != self.evidence_root {
            return Err("Activity evidence root changed".into());
        }
        let bytes = std::fs::symlink_metadata(self.evidence.object_path(sha))?.len();
        Ok(serde_json::from_slice(&self.evidence.read_verified(
            sha,
            bytes,
            MAX_RECEIPT,
        )?)?)
    }
    fn upsert(
        &self,
        key: &str,
        tool: &str,
        kind: &str,
        call: Option<MessageId>,
        turn: Option<ModelTurnId>,
        at: i64,
        edit: impl FnOnce(&mut Record) -> Result<()>,
    ) -> Result<u64> {
        if at < 0 || tool.is_empty() || tool.len() > 128 || key.len() > 256 {
            return Err("Invalid activity hint".into());
        }
        let mut db = self.connect()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let old: Option<String> = tx
            .query_row("SELECT record FROM activity WHERE key=?", [key], |row| {
                row.get(0)
            })
            .optional()?;
        let mut record = if let Some(raw) = &old {
            serde_json::from_str::<Record>(raw)?
        } else {
            Record {
                ordinal: 0,
                key: key.into(),
                scope: self.scope.clone(),
                kind: kind.into(),
                tool: tool.into(),
                model_tool: None,
                call_id: call,
                model_turn_id: turn,
                started_ms: None,
                observed_ms: at,
                revision: 0,
                scope_ended: false,
                sources: Sources::default(),
                hint: None,
                hint_label: None,
            }
        };
        if record.key != key
            || record.kind != kind
            || record.call_id != call
            || record.model_turn_id != turn
            || record.scope.conversation_id != self.scope.conversation_id
            || record.scope.task_id != self.scope.task_id
            || record.scope.workbench_id != self.scope.workbench_id
        {
            return Err("Changed activity call binding".into());
        }
        edit(&mut record)?;
        // Exact repeats do not allocate rows or a new live cursor.
        if old.as_ref().is_some_and(|raw| {
            serde_json::to_string(&record)
                .as_ref()
                .is_ok_and(|new| new == raw)
        }) {
            return Ok(record.ordinal);
        }
        record.revision += 1;
        record.observed_ms = at;
        if record.ordinal == 0 {
            tx.execute(
                "INSERT INTO activity(key,record) VALUES(?,?)",
                params![key, serde_json::to_string(&record)?],
            )?;
            record.ordinal = u64::try_from(tx.last_insert_rowid())?;
        }
        tx.execute(
            "UPDATE activity SET record=? WHERE ordinal=?",
            params![
                serde_json::to_string(&record)?,
                i64::try_from(record.ordinal)?
            ],
        )?;
        tx.execute(
            "INSERT INTO changes(ordinal) VALUES(?)",
            [i64::try_from(record.ordinal)?],
        )?;
        tx.commit()?;
        Ok(record.ordinal)
    }
    pub fn started(
        &self,
        call: &ToolCallProposal,
        turn: Option<ModelTurnId>,
        at: i64,
    ) -> Result<u64> {
        if !call.call_id.is_v7() || turn.is_some_and(|id| !id.is_v7()) {
            return Err("Invalid activity call identity".into());
        }
        self.upsert(
            &format!("call:{}", call.call_id),
            &call.name,
            "tool",
            Some(call.call_id),
            turn,
            at,
            |record| {
                bind_model_tool(record, &call.name)?;
                record.started_ms.get_or_insert(at);
                Ok(())
            },
        )
    }
    /// End of a Rust scope proves no terminal result. The UI awaits a receipt.
    pub fn scope_ended(
        &self,
        call: &ToolCallProposal,
        turn: Option<ModelTurnId>,
        at: i64,
    ) -> Result<u64> {
        self.upsert(
            &format!("call:{}", call.call_id),
            &call.name,
            "tool",
            Some(call.call_id),
            turn,
            at,
            |record| {
                bind_model_tool(record, &call.name)?;
                record.scope_ended = true;
                Ok(())
            },
        )
    }
    /// This overlay never writes a token-by-token durable log. Caller supplies
    /// the real source sequence; repeats are ignored and raw journals stay authoritative.
    pub fn stream_delta(
        &self,
        ordinal: u64,
        kind: ActivityStreamKind,
        source_sequence: u64,
        text: &str,
        at: i64,
    ) -> Result<()> {
        self.update_stream(ordinal, kind, source_sequence, text, at, true)
    }
    pub fn stream_snapshot(
        &self,
        ordinal: u64,
        kind: ActivityStreamKind,
        source_sequence: u64,
        text: &str,
        at: i64,
    ) -> Result<()> {
        self.update_stream(ordinal, kind, source_sequence, text, at, false)
    }
    fn update_stream(
        &self,
        ordinal: u64,
        kind: ActivityStreamKind,
        source_sequence: u64,
        text: &str,
        at: i64,
        append: bool,
    ) -> Result<()> {
        if at < 0 {
            return Err("Invalid live observation time".into());
        }
        let record = self.record(ordinal)?;
        if record.scope.conversation_id != self.scope.conversation_id
            || record.scope.task_id != self.scope.task_id
        {
            return Err("Live activity belongs to another scope".into());
        }
        let mut live = self
            .live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (ordinal, kind);
        if live
            .hints
            .get(&key)
            .is_some_and(|previous| source_sequence <= previous.source_sequence)
        {
            return Ok(());
        }
        let body = if credential_tool(&record.tool) {
            "[credential stream not projected]".into()
        } else {
            let mut body = if append {
                live.hints
                    .get(&key)
                    .map(|hint| hint.text.clone())
                    .unwrap_or_default()
            } else {
                String::new()
            };
            body.push_str(text);
            tail_text(&body, 16000)
        };
        live.sequence += 1;
        let sequence = live.sequence;
        live.hints.insert(
            key,
            ActivityStreamHint {
                ordinal,
                kind,
                sequence,
                source_sequence,
                text: body,
                observed_ms: at,
            },
        );
        if live.hints.len() > 128 {
            if let Some(oldest) = live
                .hints
                .iter()
                .min_by_key(|(_, hint)| hint.sequence)
                .map(|(key, _)| *key)
            {
                live.hints.remove(&oldest);
            }
        }
        Ok(())
    }
    pub fn live_changes(&self, after: u64, limit: usize) -> Result<ActivityLivePage> {
        if limit == 0 || limit > 100 {
            return Err("Live page limit is 1 through 100".into());
        }
        let live = self
            .live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut hints = live
            .hints
            .values()
            .filter(|hint| hint.sequence > after)
            .cloned()
            .collect::<Vec<_>>();
        hints.sort_by_key(|hint| hint.sequence);
        let has_more = hints.len() > limit;
        hints.truncate(limit);
        let after = hints.last().map_or(after, |hint| hint.sequence);
        Ok(ActivityLivePage {
            generation: live.generation.clone(),
            hints,
            after,
            has_more,
        })
    }
    pub fn controller_exchange(
        &self,
        call: &ToolCallProposal,
        turn: Option<ModelTurnId>,
        sha: Sha256Digest,
        at: i64,
    ) -> Result<u64> {
        let value = self.read_json(sha)?;
        verify_exchange(&value, call, turn)?;
        self.upsert(
            &format!("call:{}", call.call_id),
            &call.name,
            "tool",
            Some(call.call_id),
            turn,
            at,
            |record| {
                if record
                    .sources
                    .exchange
                    .is_some_and(|previous| previous != sha)
                {
                    return Err("Changed controller exchange for the same call".into());
                }
                if record.sources.rejection.is_some() {
                    return Err("A rejected proposal cannot become a controller execution result".into());
                }
                bind_model_tool(record, &call.name)?;
                record.sources.exchange = Some(sha);
                Ok(())
            },
        )
    }
    pub fn action_observation(
        &self,
        memory: &MemoryStore,
        attempt_id: ActionAttemptId,
        at: i64,
    ) -> Result<u64> {
        let attempt = memory.action_attempt(attempt_id)?;
        let head = memory.action_attempt_head(attempt_id)?;
        let origin = attempt
            .model_origin
            .ok_or("Activity needs retained model-call origin")?;
        if memory
            .action_attempt_model_conversation(attempt_id, &self.evidence)?
            .is_some_and(|binding| binding.conversation_id != self.scope.conversation_id)
        {
            return Err("Activity attempt belongs to another conversation".into());
        }
        if !matches!(
            head.state,
            local_ai_memory::ActionAttemptState::Observed
                | local_ai_memory::ActionAttemptState::Verified
                | local_ai_memory::ActionAttemptState::Settled
                | local_ai_memory::ActionAttemptState::Failed
        ) {
            return Err("Activity attempt has no settled observation".into());
        }

        if attempt.task_id != self.scope.task_id || head.attempt_id != attempt_id {
            return Err("Activity attempt belongs to another task".into());
        }
        let sha = head
            .result_sha256
            .ok_or("No retained observation is available")?;
        let observation: ActionObservation = serde_json::from_value(self.read_json(sha)?)?;
        if observation.action_id != attempt.controller_action_id {
            return Err("Activity observation/action mismatch".into());
        }
        let proof = ObservationProof {
            sha256: sha,
            action_id: observation.action_id,
            attempt_id,
            attempt_sha256: attempt.integrity_sha256,
            head_sha256: head.integrity_sha256,
            arguments_sha256: attempt.arguments_sha256,
            arguments_recovery_sha256: origin.output_limited_recovery_evidence_sha256,
            tool_name: attempt.tool_name.clone(),
        };
        self.upsert(
            &format!("call:{}", origin.call_id),
            &attempt.tool_name,
            "tool",
            Some(origin.call_id),
            Some(origin.model_turn_id),
            at,
            |record| {
                if record.sources.rejection.is_some() {
                    return Err("A rejected proposal cannot become an executed action observation".into());
                }
                record.tool = proof.tool_name.clone();
                record.sources.observation = Some(proof);
                Ok(())
            },
        )
    }
    pub fn compaction(
        &self,
        receipt: &crate::platform::CumulativeCpuMemoryMaintenanceReceipt,
        at: i64,
    ) -> Result<Option<u64>> {
        if matches!(
            &receipt.outcome,
            crate::platform::CumulativeCpuMemoryMaintenanceOutcome::NotDue { .. }
                | crate::platform::CumulativeCpuMemoryMaintenanceOutcome::DeferredModelMaintenance { .. }
                | crate::platform::CumulativeCpuMemoryMaintenanceOutcome::StaleSource
        ) {
            return Ok(None);
        }
        let sha = receipt
            .evidence_sha256
            .ok_or("Compaction has no retained receipt")?;
        let mut expected = serde_json::to_value(receipt)?;
        expected["evidence_sha256"] = Value::Null;
        if self.read_json(sha)? != expected || receipt.task_id != self.scope.task_id {
            return Err("Compaction receipt binding changed".into());
        }
        self.upsert(
            &format!("maintenance:{}", receipt.job_id),
            "context.compaction",
            "compaction",
            None,
            Some(receipt.source_model_turn_id),
            at,
            |record| {
                if record
                    .sources
                    .compaction
                    .is_some_and(|previous| previous != sha)
                {
                    return Err("Changed compaction receipt".into());
                }
                record.sources.compaction = Some(sha);
                Ok(())
            },
        )
        .map(Some)
    }
    fn record(&self, ordinal: u64) -> Result<Record> {
        let raw: String = self.connect()?.query_row(
            "SELECT record FROM activity WHERE ordinal=?",
            [i64::try_from(ordinal)?],
            |row| row.get(0),
        )?;
        Ok(serde_json::from_str(&raw)?)
    }
    fn source(&self, record: &Record) -> Result<(String, Value, Value, Option<Sha256Digest>)> {
        if !self.readable_scope(&record.scope) {
            return Err("Activity row belongs to another chat".into());
        }
        let mut arguments = Value::Null;
        if let Some(proof) = &record.sources.rejection {
            return self.rejection_source(record, proof);
        }
        if let Some(sha) = record.sources.exchange {
            let exchange = self.read_json(sha)?;
            let call: ToolCallProposal =
                serde_json::from_value(exchange["model_proposal"].clone())?;
            if Some(call.call_id) != record.call_id
                || Some(call.name.as_str()) != record.model_tool.as_deref()
            {
                return Err("Activity controller reference changed".into());
            }
            verify_exchange(&exchange, &call, record.model_turn_id)?;
            arguments = call.arguments;
        }
        if let Some(proof) = &record.sources.observation {
            let observation: ActionObservation =
                serde_json::from_value(self.read_json(proof.sha256)?)?;
            if observation.action_id != proof.action_id || record.tool != proof.tool_name {
                return Err("Activity observation reference changed".into());
            }
            if arguments.is_null() {
                arguments = self.observation_arguments(record,proof)?;
            }
            let status = serde_json::to_value(observation.status)?
                .as_str()
                .ok_or("Observation status missing")?
                .to_owned();
            return Ok((status, arguments, observation.output, Some(proof.sha256)));
        }
        if let Some(sha) = record.sources.compaction {
            let value = self.read_json(sha)?;
            if value["task_id"] != json!(record.scope.task_id)
                || value["source_model_turn_id"]
                    != json!(record.model_turn_id.ok_or("Compaction turn missing")?)
            {
                return Err("Activity compaction reference changed".into());
            }
            let kind = compaction_outcome_status(&value["outcome"]);
            return Ok((kind.into(), Value::Null, value, Some(sha)));
        }
        if let Some(sha) = record.sources.exchange {
            let value = self.read_json(sha)?;
            let disposition = &value["disposition"];
            let output = disposition["result"].clone();
            let status = if disposition["kind"] == "controller_result" {
                output["status"].as_str().unwrap_or("controller_result")
            } else {
                "prepared"
            };
            return Ok((status.into(), arguments, output, Some(sha)));
        }
        Ok((
            if record.scope_ended {
                "awaiting_receipt"
            } else {
                "running"
            }
            .into(),
            arguments,
            Value::Null,
            None,
        ))
    }
    fn row(&self, record: &Record) -> Result<ActivityRow> {
        let (status, _, _, source_sha256) = self.source(record)?;
        Ok(ActivityRow {
            ordinal: record.ordinal,
            kind: record.kind.clone(),
            tool: record.tool.clone(),
            model_tool: record.model_tool.clone(),
            status,
            category: category(&record.tool).into(),
            revision: record.revision,
            call_id: record.call_id,
            model_turn_id: record.model_turn_id,
            agent_id: record.scope.agent_id.clone(),
            started_ms: record.started_ms,
            observed_ms: record.observed_ms,
            source_sha256,
        })
    }
    pub fn history(&self, before: Option<u64>, limit: usize) -> Result<ActivityPage> {
        if limit == 0 || limit > PAGE_LIMIT {
            return Err("Activity page limit is 1 through 100".into());
        }
        let db = self.connect()?;
        let mut query=db.prepare("SELECT record FROM activity WHERE (?1 IS NULL OR ordinal<?1) ORDER BY ordinal DESC LIMIT ?2")?;
        let records = query
            .query_map(
                params![
                    before.map(i64::try_from).transpose()?,
                    i64::try_from(limit + 1)?
                ],
                |row| row.get::<_, String>(0),
            )?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let has_older = records.len() > limit;
        let events = records
            .into_iter()
            .take(limit)
            .map(|raw| self.row(&serde_json::from_str::<Record>(&raw)?))
            .collect::<Result<Vec<_>>>()?;
        Ok(ActivityPage {
            generation: self.generation.clone(),
            before: events.last().map(|row| row.ordinal),
            events,
            has_older,
        })
    }
    /// Bounded file-producing observation page across the whole retained chat.
    /// None identifies a legacy index; its read-only caller must expose fallback
    /// pagination rather than claiming a complete generated-file inventory.
    pub fn generated_file_history(
        &self,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Option<ActivityPage>> {
        if limit == 0 || limit > PAGE_LIMIT {
            return Err("Activity page limit is 1 through 100".into());
        }
        let db = self.connect()?;
        let indexed: Option<i64> = db
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type='index' AND name='generated_file_activity'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if indexed.is_none() {
            return Ok(None);
        }
        let mut query=db.prepare(&format!("SELECT record FROM activity INDEXED BY generated_file_activity WHERE {FILE_ACTIVITY_FILTER} AND (?1 IS NULL OR ordinal<?1) ORDER BY ordinal DESC LIMIT ?2"))?;
        let records = query
            .query_map(
                params![
                    before.map(i64::try_from).transpose()?,
                    i64::try_from(limit + 1)?
                ],
                |r| r.get::<_, String>(0),
            )?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let has_older = records.len() > limit;
        let events = records
            .into_iter()
            .take(limit)
            .map(|raw| self.row(&serde_json::from_str::<Record>(&raw)?))
            .collect::<Result<Vec<_>>>()?;
        Ok(Some(ActivityPage {
            generation: self.generation.clone(),
            before: events.last().map(|r| r.ordinal),
            events,
            has_older,
        }))
    }
    pub fn changes(&self, after: u64, limit: usize) -> Result<ActivityChanges> {
        if limit == 0 || limit > PAGE_LIMIT {
            return Err("Activity page limit is 1 through 100".into());
        }
        let db = self.connect()?;
        let mut query = db.prepare(
            "SELECT sequence,ordinal FROM changes WHERE sequence>? ORDER BY sequence LIMIT ?",
        )?;
        let entries = query
            .query_map(
                params![i64::try_from(after)?, i64::try_from(limit + 1)?],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let has_more = entries.len() > limit;
        let mut cursor = after;
        let mut rows = BTreeMap::new();
        for (sequence, ordinal) in entries.into_iter().take(limit) {
            let sequence = u64::try_from(sequence)?;
            let ordinal = u64::try_from(ordinal)?;
            cursor = sequence;
            rows.insert(ordinal, self.row(&self.record(ordinal)?)?);
        }
        Ok(ActivityChanges {
            generation: self.generation.clone(),
            events: rows.into_values().collect(),
            after: cursor,
            has_more,
        })
    }
    fn read_text(&self, sha: Sha256Digest, limit: u64) -> Result<String> {
        let _root = local_ai_host::filesystem::Root::open(&self.evidence_root)?;
        let bytes = std::fs::symlink_metadata(self.evidence.object_path(sha))?.len();
        Ok(String::from_utf8(
            self.evidence.read_verified(sha, bytes, limit)?,
        )?)
    }
    pub fn recorded_stream(&self, ordinal: u64, name: &str) -> Result<Vec<u8>> {
        if !matches!(name, "stdout" | "stderr") {
            return Err("Unknown recorded stream".into());
        }
        let record = self.record(ordinal)?;
        if credential_tool(&record.tool) {
            return Err("Credential material is not a downloadable process stream".into());
        }
        let (_, _, output, _) = self.source(&record)?;
        let sha = output[name]["retained_evidence_sha256"]
            .as_str()
            .ok_or("No retained stream object")?
            .parse::<Sha256Digest>()?;
        let bytes = std::fs::symlink_metadata(self.evidence.object_path(sha))?.len();
        Ok(self.evidence.read_verified(sha, bytes, 64 * 1024 * 1024)?)
    }
    pub fn detail_with_communication(
        &self,
        ordinal: u64,
        mail: &crate::communication::CommunicationResources,
    ) -> Result<Value> {
        let mut detail = self.detail(ordinal)?;
        let record = self.record(ordinal)?;
        if record.tool != "communication.send" {
            return Ok(detail);
        }
        mail.verify_session(&record.scope.agent_id, record.scope.conversation_id)?;
        let (_, _, output, _) = self.source(&record)?;
        let observed = record
            .call_id
            .and_then(|id| output["sequence"].as_u64().map(|sequence| (id, sequence)))
            .ok_or("Retained send identity is missing")?;
        match mail.delivery(&observed.0.to_string(),observed.1) {
            Ok(rows)=>for row in rows {
                let state=if row["replied"]==true{"Reply recorded"}else if row["delivered_turn"].is_string(){"Delivered to model"}else{"Awaiting delivery"};
                detail["fields"].as_array_mut().ok_or("Activity detail fields missing")?.push(json!({"label":row["recipient"],"value":state}));
            },
            Err(_)=>detail["fields"].as_array_mut().ok_or("Activity detail fields missing")?.push(json!({"label":"Delivery tracking","value":"Live state unavailable; showing the retained send receipt."})),
        }
        Ok(detail)
    }
    pub fn detail(&self, ordinal: u64) -> Result<Value> {
        let record = self.record(ordinal)?;
        let (status, args, output, sha) = self.source(&record)?;
        let mut fields = vec![json!({"label":"Result status","value":status})];
        if record.sources.rejection.is_some() {
            fields.push(json!({"label":"Execution","value":"not_executed"}));
            fields.push(json!({"label":"Failure reason","value":safe_value(&output["message"],0,false)}));
        }
        for (key, label) in [
            ("operation", "Operation"),
            ("path", "Path"),
            ("query", "Query"),
            ("exit_code", "Exit code"),
            ("termination", "Termination"),
            ("message_id", "Message ID"),
            ("accepted_count", "Accepted recipients"),
            ("recipient_count", "Requested recipients"),
        ] {
            let value = output.get(key).or_else(|| args.get(key));
            if let Some(value) = value {
                if value.is_string() || value.is_number() {
                    fields.push(json!({"label":label,"value":safe_value(value,0,false)}));
                }
            }
        }
        if record.tool == "skill" || record.tool.starts_with("skill.") {
            for (key, label) in [
                ("name", "Skill"),
                ("version", "Version"),
                ("instructions_delivery", "Instructions"),
                ("selection_changed_by_this_call", "Selection changed"),
                ("effective_next_turn", "Effective next turn"),
            ] {
                if let Some(value) = output.get(key).or_else(|| args.get(key)) {
                    fields.push(json!({"label":label,"value":safe_value(value,0,false)}));
                }
            }
        }
        if record.tool.starts_with("catalog.") {
            for (key, label) in [
                ("name", "Requested tool"),
                ("explored", "Guidance exposed"),
                ("available_tool_names", "Available tools"),
                ("execution_state", "Execution"),
                ("schema_lifetime", "Guidance lifetime"),
            ] {
                if let Some(value) = output.get(key).or_else(|| args.get(key)) {
                    fields.push(json!({"label":label,"value":safe_value(value,0,false)}));
                }
            }
        }
        if record.tool == "file.write" {
            for write in output["writes"].as_array().into_iter().flatten().take(8) {
                if let Some(path) = write["path"].as_str() {
                    fields.push(json!({"label":"Write","value":format!("{} · {}",path,write["status"].as_str().unwrap_or("recorded"))}));
                }
            }
        }
        let credential = credential_tool(&record.tool);
        let mut excerpts = Vec::new();
        if !args.is_null() {
            excerpts.push(json!({"label":"Submitted inputs","text":short_text(&serde_json::to_string_pretty(&safe_value(&args,0,credential))?,8000)}));
        }
        if !output.is_null() {
            excerpts.push(json!({"label":"Recorded result","text":short_text(&serde_json::to_string_pretty(&safe_value(&output,0,credential))?,16000)}));
        }
        let before_after = if record.tool == "file.patch" {
            match (
                output["previous_sha256"]
                    .as_str()
                    .and_then(|value| value.parse::<Sha256Digest>().ok()),
                output["sha256"]
                    .as_str()
                    .and_then(|value| value.parse::<Sha256Digest>().ok()),
            ) {
                (Some(before), Some(after)) => {
                    match (self.read_text(before, 65536), self.read_text(after, 65536)) {
                        (Ok(before), Ok(after)) => Some(
                            json!({"label":"Verified before and after","text":format!("Before:\n{}\n\nAfter:\n{}",short_text(&before,2200),short_text(&after,2200))}),
                        ),
                        _ => None,
                    }
                }
                _ => None,
            }
        } else {
            None
        };
        let live_hint = self
            .live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .hints
            .values()
            .filter(|hint| hint.ordinal == ordinal)
            .max_by_key(|hint| hint.sequence)
            .cloned();
        let excerpt = if before_after.is_some() {
            before_after
        } else if let Some(text) = output
            .pointer("/file/content")
            .and_then(Value::as_str)
            .filter(|_| record.tool == "research.notes")
        {
            Some(json!({"label":"Recorded note content","text":short_text(text,48000)}))
        } else if let Some(text) = output
            .get("numbered_text")
            .and_then(Value::as_str)
            .filter(|_| record.tool == "file.read")
        {
            Some(json!({"label":"Read preview","text":short_text(text,4500)}))
        } else if let Some(hint) = live_hint {
            Some(
                json!({"label":format!("Live {:?} preview · receipt records confirmed effects",hint.kind),"text":hint.text}),
            )
        } else {
            None
        };
        let mut sources = Vec::new();
        collect_sources(&output, 0, &mut sources);
        collect_sources(&args, 0, &mut sources);
        let mut streams = Vec::new();
        for name in ["stdout", "stderr"] {
            if let Some(value) = output.get(name).filter(|_| !credential) {
                let mut text = value.as_str().map(str::to_owned);
                if let Some(sha) = value
                    .get("retained_evidence_sha256")
                    .and_then(Value::as_str)
                    .and_then(|v| v.parse::<Sha256Digest>().ok())
                {
                    let bytes = std::fs::symlink_metadata(self.evidence.object_path(sha))?.len();
                    if bytes <= 64 * 1024 {
                        text = Some(String::from_utf8(self.evidence.read_verified(
                            sha,
                            bytes,
                            64 * 1024,
                        )?)?);
                    }
                }
                if text.is_none() {
                    text = Some(
                        [
                            value["head_text"].as_str().unwrap_or(""),
                            value["tail_text"].as_str().unwrap_or(""),
                        ]
                        .join("\n"),
                    );
                }
                let text = text.unwrap_or_default();
                streams.push(json!({"name":name,"label":if name=="stdout"{"Standard output"}else{"Standard error"},"text":short_text(&text,16000),"preview_truncated":text.len()>16000,"capture_truncated":value["truncated"]==true,"total_bytes":value.get("total_bytes"),"retained_bytes":value.get("retained_bytes"),"available":true,"download":value.get("retained_evidence_sha256").and_then(Value::as_str).is_some_and(|value|value.parse::<Sha256Digest>().is_ok())}));
            }
        }
        Ok(
            json!({"fields":fields,"sources":sources,"streams":streams,"excerpts":excerpts,"excerpt":excerpt,"refreshable":record.tool=="communication.send"||sha.is_none(),"source_sha256":sha,"observed_ms":record.observed_ms,"revision":record.revision}),
        )
    }
}
fn bind_model_tool(record: &mut Record, name: &str) -> Result<()> {
    if record
        .model_tool
        .as_deref()
        .is_some_and(|previous| previous != name)
    {
        return Err("Changed model tool for the same activity call".into());
    }
    record.model_tool = Some(name.into());
    if record.sources.observation.is_none() {
        record.tool = name.into();
    }
    Ok(())
}
/// Decode the actual maintained receipt enum; malformed/future outcomes stay neutral.
fn compaction_outcome_status(value: &Value) -> &'static str {
    use crate::platform::CumulativeCpuMemoryMaintenanceOutcome as Outcome;
    match serde_json::from_value::<Outcome>(value.clone()) {
        Ok(Outcome::NotDue { .. }) => "not_due",
        Ok(Outcome::DeferredModelMaintenance { .. }) => "deferred_model_maintenance",
        Ok(Outcome::Published { .. }) => "published",
        Ok(Outcome::SemanticPublished { .. }) => "semantic_published",
        Ok(Outcome::SemanticRejected { .. }) => "semantic_rejected",
        Ok(Outcome::SemanticFallbackPublished { .. }) => "semantic_fallback_published",
        Ok(Outcome::StaleSource) => "stale_source",
        Ok(Outcome::CapacityExceeded { .. }) => "capacity_exceeded",
        Ok(Outcome::Rejected { .. }) => "rejected",
        Ok(Outcome::Failed { .. }) => "failed",
        Err(_) => "unknown",
    }
}
fn verify_exchange(
    value: &Value,
    call: &ToolCallProposal,
    turn: Option<ModelTurnId>,
) -> Result<()> {
    if value["version"] != 1
        || value["model_proposal"] != serde_json::to_value(call)?
        || value["model_turn_id"] != serde_json::to_value(turn)?
        || !value["disposition"].is_object()
    {
        return Err("Controller activity evidence binding changed".into());
    }
    Ok(())
}
fn tail_text(value: &str, limit: usize) -> String {
    if value.len() <= limit {
        return value.into();
    }
    let mut start = value.len() - limit;
    while !value.is_char_boundary(start) {
        start += 1;
    }
    format!("… [earlier preview omitted]\n{}", &value[start..])
}
fn short_text(value: &str, limit: usize) -> String {
    let mut end = value.len().min(limit);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    if end < value.len() {
        format!("{}\n… [preview shortened]", &value[..end])
    } else {
        value.into()
    }
}
fn category(tool: &str) -> &'static str {
    if tool.starts_with("file.") {
        "file"
    } else if tool.starts_with("process.") || tool.starts_with("terminal.") {
        "process"
    } else if tool == "skill" {
        "skill"
    } else if tool.starts_with("research") {
        "research"
    } else if tool.starts_with("communication") {
        "communication"
    } else if tool == "context.compaction" {
        "compaction"
    } else {
        "tool"
    }
}
fn public_url(value: &str) -> bool {
    let Some(rest) = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
    else {
        return false;
    };
    !rest.is_empty()
        && value.len() <= 3000
        && !value.chars().any(char::is_whitespace)
        && !rest
            .split(['/', '?', '#'])
            .next()
            .unwrap_or("")
            .contains('@')
}
fn sensitive_argument_key(key:&str)->bool {
 let normalized=key.to_ascii_lowercase().chars().filter(char::is_ascii_alphanumeric).collect::<String>();
 ["password","passwd","secret","authorization","cookie","privatekey","apikey","accesstoken","refreshtoken","credentialmaterial"].iter().any(|needle|normalized.contains(needle))
}
fn safe_value(value: &Value, depth: usize, credential: bool) -> Value {
    if depth > 5 {
        return json!("[nested content shortened]");
    }
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .take(32)
                .map(|(key, value)| {
                    let sensitive = sensitive_argument_key(key)
                        || credential
                            && ["value", "material", "content", "bytes", "key"]
                                .contains(&key.as_str());
                    (
                        key.clone(),
                        if sensitive {
                            json!("[redacted]")
                        } else {
                            safe_value(value, depth + 1, credential)
                        },
                    )
                })
                .collect(),
        ),
        Value::Array(values) => Value::Array(
            values
                .iter()
                .take(12)
                .map(|value| safe_value(value, depth + 1, credential))
                .collect(),
        ),
        Value::String(text) => json!(safe_text(text)),
        other => other.clone(),
    }
}

fn collect_sources(value: &Value, depth: usize, sources: &mut Vec<Value>) {
    if depth > 6 || sources.len() >= 12 {
        return;
    }
    match value {
        Value::Object(map) => {
            for key in ["url", "display_url"] {
                if let Some(url) = map
                    .get(key)
                    .and_then(Value::as_str)
                    .filter(|value| public_url(value))
                {
                    if !sources.iter().any(|source| source["url"] == url) {
                        sources.push(json!({"url":url,"title":map.get("title").and_then(Value::as_str).map(|title|short_text(title,250)).unwrap_or_else(||url.into())}));
                    }
                }
            }
            for child in map.values() {
                collect_sources(child, depth + 1, sources);
            }
        }
        Value::Array(values) => {
            for child in values.iter().take(12) {
                collect_sources(child, depth + 1, sources);
            }
        }
        _ => {}
    }
}
fn credential_tool(tool: &str) -> bool {
    tool.contains("credential") || tool.contains("secret") || tool.contains("vault")
}
fn safe_text(text:&str)->String {short_text(&redacted_text(text),8000)}
fn redacted_text(text: &str) -> String {
    let mut text = text.to_owned();
    let mut pem_cursor = 0;
    while let Some(start) = text[pem_cursor..]
        .find("-----BEGIN ")
        .map(|n| n + pem_cursor)
    {
        let Some(header_end) = text[start + 11..].find("-----").map(|n| n + start + 16) else {
            break;
        };
        if !text[start..header_end].contains("PRIVATE KEY") {
            pem_cursor = header_end;
            continue;
        }
        let end = text[header_end..]
            .find("-----END ")
            .and_then(|n| {
                text[header_end + n + 9..]
                    .find("-----")
                    .map(|m| header_end + n + 9 + m + 5)
            })
            .unwrap_or(text.len());
        text.replace_range(start..end, "[private key redacted]");
        pem_cursor = start + "[private key redacted]".len();
        if pem_cursor >= text.len() {
            break;
        }
    }
    let mut offset = 0;
    loop {
        let lower = text.to_ascii_lowercase();
        let Some(start) = lower[offset..].find("bearer ").map(|n| n + offset) else {
            break;
        };
        let token = start + 7;
        let end = text[token..]
            .find(|c: char| c.is_whitespace() || matches!(c, '\"' | '\''))
            .map_or(text.len(), |n| token + n);
        text.replace_range(token..end, "[redacted]");
        offset = token + 10;
        if offset >= text.len() {
            break;
        }
    }
    text
}
fn initialize(db: &Connection, sql: &str) -> Result<()> {
    let begun = std::time::Instant::now();
    loop {
        match db.execute_batch(sql) {
            Ok(()) => return Ok(()),
            Err(rusqlite::Error::SqliteFailure(error, _))
                if matches!(
                    error.code,
                    rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                ) && begun.elapsed() < Duration::from_secs(10) =>
            {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(error) => return Err(error.into()),
        }
    }
}
/// A dropped call frame may have failed before a receipt. Record only that
/// its Rust scope ended; a verified result always takes precedence in the view.
pub struct CallGuard {
    previous_call:Option<(ActivityScope,MessageId,Option<ModelTurnId>)>,
    store: Arc<NativeActivityStore>,
    call_id: MessageId,
    tool: String,
    turn: Option<ModelTurnId>,
    _thread_bound: PhantomData<Rc<()>>,
}
impl Drop for CallGuard {
    fn drop(&mut self) {
        CURRENT_CALL.with(|slot|slot.replace(self.previous_call.take()));
        let call = ToolCallProposal {
            call_id: self.call_id,
            name: self.tool.clone(),
            arguments: Value::Null,
        };
        if let Err(error) = self.store.scope_ended(&call, self.turn, observed_now_ms()) {
            self.store.note_error(error);
        }
    }
}
pub(crate) fn begin_current_phase(activity: &str, tool: Option<&str>) -> Option<PhaseGuard> {
    let store = current()?;
    match store.begin_phase(activity, tool) {
        Ok(guard) => Some(guard),
        Err(error) => {
            store.note_error(error);
            None
        }
    }
}
/// Dropping an execution scope only removes the live phase. It emits no
/// successful action, saved compaction revision or completion verdict.
pub struct PhaseGuard {
    store: Arc<NativeActivityStore>,
    id: u64,
    _thread_bound: PhantomData<Rc<()>>,
}
impl Drop for PhaseGuard {
    fn drop(&mut self) {
        self.store
            .live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .phases
            .retain(|frame| frame.id != self.id);
    }
}
thread_local! {static CURRENT_CALL:RefCell<Option<(ActivityScope,MessageId,Option<ModelTurnId>)>>=const{RefCell::new(None)};}
thread_local! {static CURRENT:RefCell<Option<Arc<NativeActivityStore>>>=const{RefCell::new(None)};}
pub struct Scope {
    previous: Option<Arc<NativeActivityStore>>,
    _thread_bound: PhantomData<Rc<()>>,
}
fn enter(value: Option<Arc<NativeActivityStore>>) -> Scope {
    let previous = CURRENT.with(|slot| slot.replace(value));
    Scope {
        previous,
        _thread_bound: PhantomData,
    }
}
impl Drop for Scope {
    fn drop(&mut self) {
        CURRENT.with(|slot| {
            slot.replace(self.previous.take());
        });
    }
}
pub fn current() -> Option<Arc<NativeActivityStore>> {
    CURRENT.with(|slot| slot.borrow().clone())
}
#[derive(Clone)]
pub struct CapturedScope(Option<Arc<NativeActivityStore>>);
impl CapturedScope {
    pub fn capture() -> Self {
        Self(current())
    }
    pub fn run<T>(&self, work: impl FnOnce() -> T) -> T {
        let _scope = enter(self.0.clone());
        work()
    }
}
pub fn observed_now_ms() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (tempfile::TempDir, Arc<NativeActivityStore>, EvidenceStore) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("activity");
        local_ai_host::private_fs::create_directory(&root).unwrap();
        let evidence = EvidenceStore::open(temp.path().join("evidence")).unwrap();
        let scope = ActivityScope {
            host_id: "host".into(),
            agent_id: "D1".into(),
            conversation_id: ConversationId::new(),
            session_id: SessionId::new(),
            task_id: TaskId::new(),
            workbench_id: WorkbenchId::new(),
        };
        let store = Arc::new(NativeActivityStore::open(&root, scope, &evidence).unwrap());
        (temp, store, evidence)
    }
    fn call(name: &str) -> ToolCallProposal {
        ToolCallProposal {
            call_id: MessageId::new(),
            name: name.into(),
            arguments: json!({"operation":"inspect"}),
        }
    }
    fn exchange(
        evidence: &EvidenceStore,
        call: &ToolCallProposal,
        turn: Option<ModelTurnId>,
        output: Value,
    ) -> Sha256Digest {
        evidence.put_bytes(&serde_json::to_vec(&json!({"version":1,"model_proposal":call,"model_turn_id":turn,"disposition":{"kind":"controller_result","result":output}})).unwrap()).unwrap().sha256
    }
    #[test]
    fn call_guard_unwind_retains_verified_receipt_but_never_invents_success() {
        let (_temp, store, evidence) = fixture();
        let completed = call("catalog.explore");
        let turn = Some(ModelTurnId::new());
        {
            let _call = store.track_call(&completed, turn);
            let sha = exchange(&evidence, &completed, turn, json!({"status":"passed"}));
            store.notify_controller_exchange(&completed, turn, sha, observed_now_ms());
        }
        assert_eq!(store.history(None, 10).unwrap().events[0].status, "passed");
        let incomplete = call("file.read");
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _call = store.track_call(&incomplete, None);
                panic!("fixture interrupted before receipt");
            }))
            .is_err()
        );
        let events = store.history(None, 10).unwrap().events;
        assert_eq!(events.len(), 2);
        let failed_scope = events
            .iter()
            .find(|event| event.call_id == Some(incomplete.call_id))
            .unwrap();
        assert_eq!(failed_scope.status, "awaiting_receipt");
        assert!(store.last_error().is_none());
    }

    #[test]
    fn actual_desktop_phase_hooks_are_scoped_and_propagate_to_worker_without_success_events() {
        let (_temp, store, _evidence) = fixture();
        let _scope = store.enter();
        {
            let _phase =
                crate::cumulative_phase_timing::DesktopActivity::new("tool", Some("file.read"));
            assert_eq!(store.phase().unwrap().tool.as_deref(), Some("file.read"));
            let capture = CapturedScope::capture();
            let worker_store = store.clone();
            std::thread::spawn(move || {
                capture.run(|| {
                    let _phase =
                        crate::cumulative_phase_timing::DesktopActivity::new("compaction", None);
                    assert_eq!(worker_store.phase().unwrap().activity, "compaction");
                })
            })
            .join()
            .unwrap();
            assert_eq!(store.phase().unwrap().tool.as_deref(), Some("file.read"));
        }
        assert!(store.phase().is_none());
        assert!(store.history(None, 100).unwrap().events.is_empty());
    }

    #[test]
    fn duplicate_calls_merge_and_scope_end_is_not_success_before_a_verified_receipt() {
        let (_temp, store, evidence) = fixture();
        let call = call("skill");
        let turn = Some(ModelTurnId::new());
        let ordinal = store.started(&call, turn, 1).unwrap();
        store.scope_ended(&call, turn, 2).unwrap();
        assert_eq!(
            store.history(None, 10).unwrap().events[0].status,
            "awaiting_receipt"
        );
        let proof = exchange(
            &evidence,
            &call,
            turn,
            json!({"status":"loaded","name":"example","selection_changed_by_this_call":true}),
        );
        assert_eq!(
            store.controller_exchange(&call, turn, proof, 3).unwrap(),
            ordinal
        );
        let cursor = store.changes(0, 100).unwrap();
        assert_eq!(cursor.events.len(), 1);
        assert_eq!(cursor.events[0].status, "loaded");
        assert_eq!(
            store.controller_exchange(&call, turn, proof, 4).unwrap(),
            ordinal
        );
        assert!(store.changes(cursor.after, 100).unwrap().events.is_empty());
        let reopened =
            NativeActivityStore::open(&store.root, store.scope.clone(), &evidence).unwrap();
        assert_eq!(reopened.history(None, 10).unwrap().events.len(), 1);
        assert_eq!(reopened.generation, store.generation);
    }
    #[test]
    fn history_and_change_cursors_retain_updates_to_existing_rows() {
        let (_temp, store, evidence) = fixture();
        let first = call("file.read");
        let second = call("catalog.explore");
        store.started(&first, None, 1).unwrap();
        let cursor = store.changes(0, 100).unwrap().after;
        store.started(&second, None, 2).unwrap();
        let sha = exchange(
            &evidence,
            &first,
            None,
            json!({"status":"passed","numbered_text":"1 first"}),
        );
        store.controller_exchange(&first, None, sha, 3).unwrap();
        let changes = store.changes(cursor, 100).unwrap();
        assert_eq!(changes.events.len(), 2);
        assert!(
            changes
                .events
                .iter()
                .any(|row| row.call_id == Some(first.call_id) && row.status == "passed")
        );
        let newest = store.history(None, 1).unwrap();
        assert!(newest.has_older);
        assert_eq!(newest.events[0].call_id, Some(second.call_id));
        let older = store.history(newest.before, 1).unwrap();
        assert!(!older.has_older);
        assert_eq!(older.events[0].call_id, Some(first.call_id));
    }
    #[test]
    fn generated_file_index_keeps_old_file_observations_visible_and_pages_without_other_tools() {
        let (_temp, store, _evidence) = fixture();
        let mut expected = std::collections::BTreeSet::new();
        for at in 0..105 {
            let file = call("file.write");
            expected.insert(store.started(&file, None, at).unwrap());
        }
        for at in 200..330 {
            store.started(&call("catalog.explore"), None, at).unwrap();
        }
        assert!(
            store
                .history(None, 100)
                .unwrap()
                .events
                .iter()
                .all(|row| row.tool == "catalog.explore")
        );
        let mut seen = std::collections::BTreeSet::new();
        let mut before = None;
        loop {
            let page = store.generated_file_history(before, 40).unwrap().unwrap();
            assert!(page.events.iter().all(|row| row.tool == "file.write"));
            seen.extend(page.events.iter().map(|row| row.ordinal));
            if !page.has_older {
                break;
            }
            before = page.before;
        }
        assert_eq!(seen, expected);
        let db = store.connect().unwrap();
        db.execute_batch("DROP INDEX generated_file_activity")
            .unwrap();
        let reader = NativeActivityStore::open_existing(
            store.chat_root(),
            store.scope().clone(),
            &_evidence,
        )
        .unwrap();
        assert!(reader.generated_file_history(None, 100).unwrap().is_none());
        assert_eq!(
            db.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE name='generated_file_activity'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0,
            "Read-only legacy lookup must not silently rebuild indexes"
        );
    }
    #[test]
    fn live_sequences_are_deduplicated_and_do_not_allocate_durable_event_rows() {
        let (_temp, store, _evidence) = fixture();
        let call = call("file.write");
        let ordinal = store.started(&call, None, 1).unwrap();
        let cursor = store.changes(0, 100).unwrap().after;
        store
            .stream_delta(
                ordinal,
                ActivityStreamKind::GeneratedArguments,
                1,
                "first",
                2,
            )
            .unwrap();
        store
            .stream_delta(
                ordinal,
                ActivityStreamKind::GeneratedArguments,
                1,
                "duplicate",
                3,
            )
            .unwrap();
        store
            .stream_delta(
                ordinal,
                ActivityStreamKind::GeneratedArguments,
                2,
                " second",
                4,
            )
            .unwrap();
        let page = store.live_changes(0, 100).unwrap();
        assert_eq!(page.hints.len(), 1);
        assert_eq!(page.hints[0].text, "first second");
        assert!(store.changes(cursor, 100).unwrap().events.is_empty());
        assert_eq!(
            store.history(None, 100).unwrap().events[0].status,
            "running"
        );
    }
    #[test]
    fn wrong_call_and_tampered_evidence_never_become_successful_history() {
        let (_temp, store, evidence) = fixture();
        let first = call("file.read");
        let other = call("file.read");
        let sha = exchange(&evidence, &first, None, json!({"status":"passed"}));
        assert!(store.controller_exchange(&other, None, sha, 1).is_err());
        assert!(store.history(None, 10).unwrap().events.is_empty());
        store.controller_exchange(&first, None, sha, 2).unwrap();
        let object = evidence.verify(sha).unwrap();
        std::fs::write(object.path, b"tampered").unwrap();
        assert!(store.history(None, 10).is_err());
        assert!(store.detail(1).is_err());
    }
    #[test]
    fn missing_evidence_queries_never_recreate_source_directories() {
        let (_temp, store, evidence) = fixture();
        let call = call("catalog.explore");
        let sha = exchange(&evidence, &call, None, json!({"status":"passed"}));
        let ordinal = store.controller_exchange(&call, None, sha, 1).unwrap();
        let receipt = evidence.verify(sha).unwrap();
        let bucket = receipt.path.parent().unwrap().to_owned();
        std::fs::remove_file(&receipt.path).unwrap();
        std::fs::remove_dir(bucket).unwrap();
        std::fs::remove_dir(evidence.root().join("sha256")).unwrap();
        std::fs::remove_dir(evidence.root().join("staging")).unwrap();
        assert!(store.detail(ordinal).is_err());
        assert!(store.history(None, 10).is_err());
        assert!(!evidence.root().join("sha256").exists());
        assert!(!evidence.root().join("staging").exists());
    }
    #[test]
    fn generic_ui_projection_keeps_instant_receipts_and_redacts_credential_material() {
        let (_temp, store, evidence) = fixture();
        let mut call = call("credential.read");
        call.arguments = json!({"name":"demo","api_key":"private-input"});
        let sha = exchange(
            &evidence,
            &call,
            None,
            json!({"status":"read","value":"private-output","nested":{"authorization":"Bearer private-token"}}),
        );
        let ordinal = store.controller_exchange(&call, None, sha, 1).unwrap();
        let detail = store.detail(ordinal).unwrap();
        let text = detail.to_string();
        for value in ["private-input", "private-output", "private-token"] {
            assert!(!text.contains(value));
        }
        assert!(text.contains("[redacted]"));
        assert_eq!(detail["fields"][0]["value"], "read");
        assert!(!public_url("https://user:pass@example.org/"));
        assert!(!public_url("javascript:alert(1)"));
        assert!(public_url("https://example.org/source"));
    }
    #[test]
    fn nested_live_phases_restore_on_unwind_without_inventing_completed_work() {
        let (_temp, store, _evidence) = fixture();
        {
            let _outer = store.begin_phase("compaction", None).unwrap();
            assert_eq!(store.phase().unwrap().activity, "compaction");
            assert!(
                std::panic::catch_unwind(|| {
                    let _inner = store.begin_phase("tool", Some("file.read")).unwrap();
                    assert_eq!(store.phase().unwrap().tool.as_deref(), Some("file.read"));
                    panic!("fixture");
                })
                .is_err()
            );
            assert_eq!(store.phase().unwrap().activity, "compaction");
        }
        assert!(store.phase().is_none());
        assert!(store.history(None, 100).unwrap().events.is_empty());
    }
    #[test]
    fn model_family_and_proved_native_leaf_share_one_call_without_relabelling_the_model_input() {
        let (_temp, store, evidence) = fixture();
        let call = call("file");
        let ordinal = store.started(&call, None, 1).unwrap();
        let sha = exchange(&evidence, &call, None, json!({"status":"passed"}));
        store.controller_exchange(&call, None, sha, 2).unwrap();
        // Actual ingestion obtains these fields from the verified MemoryStore attempt.
        // This focused test covers the projection/merge after those checks.
        let observation = local_ai_controller::ActionObservation {
            action_id: ActionId::new(),
            status: local_ai_controller::ActionStatus::Passed,
            summary: "read".into(),
            output: json!({"numbered_text":"1 verified"}),
            evidence_sha256: None,
        };
        let observation_sha = evidence
            .put_bytes(&serde_json::to_vec(&observation).unwrap())
            .unwrap()
            .sha256;
        let arguments = evidence.put_bytes(b"{}").unwrap().sha256;
        store
            .upsert(
                &format!("call:{}", call.call_id),
                "file.read",
                "tool",
                Some(call.call_id),
                None,
                3,
                |record| {
                    record.tool = "file.read".into();
                    record.sources.observation = Some(ObservationProof {
                        sha256: observation_sha,
                        action_id: observation.action_id,
                        attempt_id: ActionAttemptId::new(),
                        attempt_sha256: Sha256Digest::hash(b"fixture"),
                        head_sha256: Sha256Digest::hash(b"fixture"),
                        arguments_sha256: arguments,
                        arguments_recovery_sha256: None,
                        tool_name: "file.read".into(),
                    });
                    Ok(())
                },
            )
            .unwrap();
        store.scope_ended(&call, None, 4).unwrap();
        let page = store.history(None, 10).unwrap();
        assert_eq!(page.events.len(), 1);
        assert_eq!(page.events[0].ordinal, ordinal);
        assert_eq!(page.events[0].tool, "file.read");
        assert_eq!(page.events[0].model_tool.as_deref(), Some("file"));
    }
    #[test]
    fn observer_failure_is_diagnostic_and_cannot_replace_the_task_result() {
        let (_temp, store, _evidence) = fixture();
        let call = call("file.write");
        store.notify_controller_exchange(&call, None, Sha256Digest::hash(b"absent evidence"), 1);
        assert!(store.last_error().is_some());
        assert!(store.history(None, 10).unwrap().events.is_empty());
    }
    #[test]
    fn process_stream_downloads_are_bound_to_verified_receipt_objects() {
        let (_temp, store, evidence) = fixture();
        let call = call("process.run");
        let text = b"retained stdout bytes\n";
        let stream = evidence.put_bytes(text).unwrap();
        let sha = exchange(
            &evidence,
            &call,
            None,
            json!({"status":"exited","stdout":{"retained_evidence_sha256":stream.sha256,"retained_bytes":text.len(),"total_bytes":text.len(),"head_text":"retained stdout bytes"}}),
        );
        let ordinal = store.controller_exchange(&call, None, sha, 1).unwrap();
        assert_eq!(store.recorded_stream(ordinal, "stdout").unwrap(), text);
        assert_eq!(
            store.detail(ordinal).unwrap()["streams"][0]["download"],
            true
        );
        assert!(store.recorded_stream(ordinal, "../../private").is_err());
        std::fs::write(stream.path, b"tampered").unwrap();
        assert!(store.recorded_stream(ordinal, "stdout").is_err());
    }
    #[test]
    fn scoped_workers_and_concurrent_chats_keep_separate_history() {
        let (_first, a, _) = fixture();
        let (_second, b, _) = fixture();
        let _outer = a.enter();
        let captured = CapturedScope::capture();
        std::thread::spawn(move || {
            captured.run(|| {
                let sink = current().unwrap();
                sink.started(&call("communication.send"), None, 1).unwrap();
            })
        })
        .join()
        .unwrap();
        assert!(
            std::panic::catch_unwind(|| {
                let _inner = b.enter();
                current().unwrap().started(&call("skill"), None, 2).unwrap();
                panic!("fixture");
            })
            .is_err()
        );
        assert_eq!(
            current().unwrap().scope.conversation_id,
            a.scope.conversation_id
        );
        assert_eq!(
            a.history(None, 10).unwrap().events[0].tool,
            "communication.send"
        );
        assert_eq!(b.history(None, 10).unwrap().events[0].tool, "skill");
    }
    #[test]
    fn communication_detail_reads_actual_delivery_and_reply_without_consuming_mail() {
        let (temp, store, evidence) = fixture();
        let path = temp.path().join("mail.db");
        let peer = ConversationId::new();
        for (id, conversation) in [("D1", store.scope.conversation_id), ("D2", peer)] {
            crate::communication::administer(&path,&json!({"action":"register","id":id,"session":conversation.to_string(),"project":"project","label":id,"host":"host","state":"available"})).unwrap();
        }
        let resources = Arc::new(
            crate::communication::CommunicationResources::open(
                &path,
                "D1",
                &store.scope.conversation_id.to_string(),
                "project",
            )
            .unwrap(),
        );
        let mut call = call("communication.send");
        call.arguments = json!({"to":["D2"],"kind":"request","message":"Verify the interface"});
        let result = {
            let _scope =
                crate::communication::CommunicationBinding::Selected(resources.clone()).enter();
            crate::communication::execute(&call)
        };
        let message_id = result["message_id"].as_str().unwrap();
        let sha = exchange(&evidence, &call, None, result.clone());
        let ordinal = store.controller_exchange(&call, None, sha, 1).unwrap();
        assert!(
            store
                .detail_with_communication(ordinal, &resources)
                .unwrap()
                .to_string()
                .contains("Awaiting delivery")
        );
        assert!(crate::communication::administer(&path,&json!({"action":"inspect"})).unwrap()["messages"][0]["delivered_turn"].is_null());
        let other = Arc::new(
            crate::communication::CommunicationResources::open(
                &path,
                "D2",
                &peer.to_string(),
                "project",
            )
            .unwrap(),
        );
        {
            let _scope = crate::communication::CommunicationBinding::Selected(other).enter();
            crate::communication::context().unwrap();
            crate::communication::acknowledge_presented("peer-turn").unwrap();
        }
        assert!(
            store
                .detail_with_communication(ordinal, &resources)
                .unwrap()
                .to_string()
                .contains("Delivered to model")
        );
        crate::communication::send_at(
            &path,
            "D2",
            "reply",
            &json!({"to":["D1"],"reply_to":message_id,"kind":"update","message":"Verified"}),
        )
        .unwrap();
        assert!(
            store
                .detail_with_communication(ordinal, &resources)
                .unwrap()
                .to_string()
                .contains("Reply recorded")
        );
    }
    #[test]
    fn ordinary_not_due_checks_do_not_create_compaction_history_rows() {
        let (_temp, store, _evidence) = fixture();
        let receipt = crate::platform::CumulativeCpuMemoryMaintenanceReceipt {
            version: 1,
            job_id: local_ai_core::JobId::new(),
            task_id: store.scope.task_id,
            source_model_turn_id: ModelTurnId::new(),
            observed_at_ms: 1,
            low_priority_applied: false,
            cpu_elapsed_ms: 0,
            outcome: crate::platform::CumulativeCpuMemoryMaintenanceOutcome::NotDue {
                uncompacted_messages: 1,
                threshold: 32,
            },
            evidence_sha256: None,
        };
        assert_eq!(store.compaction(&receipt, 2).unwrap(), None);
        assert!(store.history(None, 10).unwrap().events.is_empty());
    }
    #[test]
    fn actual_retained_compaction_receipt_is_required_and_duplicate_projection_is_one_row() {
        let (_temp, store, evidence) = fixture();
        let mut receipt = crate::platform::CumulativeCpuMemoryMaintenanceReceipt {
            version: 1,
            job_id: local_ai_core::JobId::new(),
            task_id: store.scope.task_id,
            source_model_turn_id: ModelTurnId::new(),
            observed_at_ms: 1,
            low_priority_applied: false,
            cpu_elapsed_ms: 10,
            outcome: crate::platform::CumulativeCpuMemoryMaintenanceOutcome::Published {
                compaction_id: local_ai_core::CompactionId::new(),
                version: 2,
                through_seq: 4,
                block_count: 1,
            },
            evidence_sha256: None,
        };
        assert!(store.compaction(&receipt, 2).is_err());
        receipt.evidence_sha256 = Some(
            evidence
                .put_bytes(&serde_json::to_vec(&receipt).unwrap())
                .unwrap()
                .sha256,
        );
        let ordinal = store.compaction(&receipt, 2).unwrap();
        assert_eq!(store.compaction(&receipt, 3).unwrap(), ordinal);
        let page = store.history(None, 10).unwrap();
        assert_eq!(page.events.len(), 1);
        assert_eq!(page.events[0].kind, "compaction");
    }

    #[test]
    fn compaction_status_uses_every_authoritative_outcome_and_rejects_incomplete_shapes() {
        use crate::platform::CumulativeCpuMemoryMaintenanceOutcome as O;
        let hash = Sha256Digest::hash(b"component receipt evidence");
        let id = local_ai_core::CompactionId::new();
        let cases = vec![
            (O::NotDue { uncompacted_messages:1, threshold:32 }, "not_due"),
            (O::DeferredModelMaintenance { turn_id:ModelTurnId::new(), status:local_ai_memory::ModelTurnStatus::Running }, "deferred_model_maintenance"),
            (O::Published {compaction_id:id,version:1,through_seq:68,block_count:6}, "published"),
            (O::SemanticPublished {compaction_id:id,version:1,through_seq:68,block_count:6,
                model_identity_sha256:hash,request_evidence_sha256:hash,response_evidence_sha256:hash,
                runtime_evidence_sha256:hash,inference_evidence_sha256:hash}, "semantic_published"),
            (O::SemanticRejected {detail:"Rejected semantic proposal".into(),model_identity_sha256:hash,
                request_evidence_sha256:hash,response_evidence_sha256:hash,
                runtime_evidence_sha256:hash,inference_evidence_sha256:hash}, "semantic_rejected"),
            (O::SemanticFallbackPublished {compaction_id:id,version:1,through_seq:68,block_count:6,
                semantic_failure_detail:"Semantic proposal failed; bounded publication retained".into(),
                semantic_runtime_evidence_sha256:hash,semantic_inference_evidence_sha256:Some(hash)}, "semantic_fallback_published"),
            (O::StaleSource, "stale_source"),
            (O::CapacityExceeded {block_count:9,block_limit:8,content_bytes:200,content_limit_bytes:100}, "capacity_exceeded"),
            (O::Rejected {detail:"Invalid projection".into()}, "rejected"),
            (O::Failed {detail:"Actual worker failure".into()}, "failed"),
        ];
        let (_temp,store,evidence)=fixture();
        for (outcome,label) in cases {
            assert_eq!(compaction_outcome_status(&serde_json::to_value(&outcome).unwrap()),label);
            let mut receipt=crate::platform::CumulativeCpuMemoryMaintenanceReceipt {
                version:1,job_id:local_ai_core::JobId::new(),task_id:store.scope.task_id,
                source_model_turn_id:ModelTurnId::new(),observed_at_ms:1,
                low_priority_applied:false,cpu_elapsed_ms:10,outcome,evidence_sha256:None };
            receipt.evidence_sha256=Some(evidence.put_bytes(&serde_json::to_vec(&receipt).unwrap()).unwrap().sha256);
            let ordinal=store.compaction(&receipt,2).unwrap();
            if matches!(label,"not_due"|"deferred_model_maintenance"|"stale_source") {
                assert!(ordinal.is_none());
            } else {
                let row=store.record(ordinal.unwrap()).unwrap();
                assert_eq!(store.row(&row).unwrap().status,label);
                assert_eq!(store.detail(row.ordinal).unwrap()["fields"][0]["value"],label);
            }
        }
        for invalid in [json!({"outcome":"semantic_published"}),json!({"kind":"published"}),json!({"outcome":"future_unknown"})] {
            assert_eq!(compaction_outcome_status(&invalid),"unknown");
        }
    }
}
