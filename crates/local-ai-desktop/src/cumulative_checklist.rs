//! Task outcomes kept outside semantic compaction. Completion is a model declaration.

use crate::session_scope::CumulativeTacticalPlanScope;
use local_ai_core::{MessageId, ModelTurnId, Sha256Digest, ToolDefinition};
use local_ai_store::{EvidenceError, EvidenceStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::{self, File};
#[cfg(unix)]
use std::fs::OpenOptions;
use std::io::Read as _;
#[cfg(unix)]
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::{
    MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use tempfile::NamedTempFile;
use thiserror::Error;

pub const CHECKLIST_TOOL: &str = "checklist";
const MAX_ITEMS: usize = 256;
const MAX_RECORD_BYTES: u64 = 256 * 1024;

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChecklistRequest {
    Read {
        #[serde(default)]
        include_completed: bool,
        #[serde(default)]
        ids: Vec<u32>,
        #[serde(default)]
        after: u32,
    },
    Add {
        items: Vec<String>,
    },
    Update {
        ids: Vec<u32>,
        status: ChecklistStatus,
        #[serde(default)]
        note: Option<String>,
        #[serde(default)]
        final_answer: Option<String>,
    },
}

pub fn parse(arguments: &Value) -> Result<ChecklistRequest, String> {
    if arguments.as_object().is_some_and(serde_json::Map::is_empty) {
        return Ok(ChecklistRequest::Read {
            include_completed: false,
            ids: vec![],
            after: 0,
        });
    }
    serde_json::from_value(arguments.clone()).map_err(|error| error.to_string())
}

pub fn definition() -> ToolDefinition {
    ToolDefinition {
        name: CHECKLIST_TOOL.into(),
        description: "Track required outcomes by ID; item 1 covers the overall request. operation=add takes items. operation=read (or {}) shows unfinished items; include_completed or ids retrieves history. operation=update requires ids and status; note/final_answer are optional. Completing all items submits final_answer and ends the task as your declaration. Use plan for steps and problems for defects.".into(),
        // Separate operation branches also compile in the pinned native grammar;
        // conditional if/then rules are silently ignored by that runtime.
        input_schema: json!({
            "oneOf":[
                {
                    "type":"object","additionalProperties":false,
                    "properties":{},
                    "maxProperties":0
                },
                {
                    "type":"object","additionalProperties":false,
                    "properties":{
                        "operation":{"type":"string","const":"read"},
                        "ids":{"items":{"maximum":256,"minimum":1,"type":"integer"},"maxItems":256,"minItems":1,"type":"array","uniqueItems":true},
                        "include_completed":{"type":"boolean"},
                        "after":{"maximum":256,"minimum":0,"type":"integer"}
                    },
                    "required":["operation"]
                },
                {
                    "type":"object","additionalProperties":false,
                    "properties":{
                        "operation":{"type":"string","const":"add"},
                        "items":{"items":{"maxLength":512,"minLength":1,"type":"string"},"maxItems":64,"minItems":1,"type":"array"}
                    },
                    "required":["operation","items"]
                },
                {
                    "type":"object","additionalProperties":false,
                    "properties":{
                        "operation":{"type":"string","const":"update"},
                        "ids":{"items":{"maximum":256,"minimum":1,"type":"integer"},"maxItems":256,"minItems":1,"type":"array","uniqueItems":true},
                        "status":{"enum":["pending","in_progress","blocked","completed"],"type":"string"},
                        "note":{"maxLength":512,"minLength":1,"type":"string"},
                        "final_answer":{"maxLength":16384,"minLength":1,"type":"string"}
                    },
                    "required":["operation","ids","status"]
                }
            ]
        }),
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChecklistStatus {
    Pending,
    InProgress,
    Blocked,
    Completed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChecklistItem {
    pub id: u32,
    pub description: String,
    pub status: ChecklistStatus,
    pub note: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChecklistState {
    pub revision: u64,
    pub items: Vec<ChecklistItem>,
    pub completed: usize,
    pub remaining: usize,
    pub final_answer: Option<String>,
}

impl ChecklistState {
    fn initial() -> Self {
        Self {
            revision: 1,
            items: vec![ChecklistItem {
                id: 1,
                description:
                    "Complete the owner request, including its required results and constraints."
                        .into(),
                status: ChecklistStatus::Pending,
                note: None,
            }],
            completed: 0,
            remaining: 1,
            final_answer: None,
        }
    }

    pub fn summary(&self) -> Value {
        json!({"completed":self.completed,"total":self.items.len(),"remaining":self.remaining,"tool":CHECKLIST_TOOL})
    }

    fn apply(&self, request: &ChecklistRequest) -> Result<Self, ChecklistError> {
        self.apply_with_owner_followup(request, false)
    }

    fn apply_with_owner_followup(&self, request: &ChecklistRequest, newer_owner: bool) -> Result<Self, ChecklistError> {
        let reopening = self.remaining == 0 && newer_owner && matches!(request, ChecklistRequest::Add { .. });
        if self.remaining == 0 && !reopening {
            return Err(ChecklistError::InvalidRequest(
                "This task is already submitted.".into(),
            ));
        }
        let mut state = self.clone();
        if reopening {
            // The prior submission stays in the predecessor record. It must
            // not become the final answer for newly requested owner work.
            state.final_answer = None;
        }
        match request {
            ChecklistRequest::Add { items } => {
                if items.is_empty()
                    || items.len() > 64
                    || state.items.len() + items.len() > MAX_ITEMS
                    || items.iter().any(|text| !bounded_line(text))
                {
                    return Err(ChecklistError::InvalidRequest("Add 1-64 single-line outcomes of at most 512 UTF-8 bytes; task maximum 256.".into()));
                }
                for text in items {
                    if state.items.iter().any(|item| item.description == *text) {
                        continue;
                    }
                    state.items.push(ChecklistItem {
                        id: u32::try_from(state.items.len() + 1).expect("bounded items"),
                        description: text.clone(),
                        status: ChecklistStatus::Pending,
                        note: None,
                    });
                }
            }
            ChecklistRequest::Update {
                ids,
                status,
                note,
                final_answer,
            } => {
                if ids.is_empty()
                    || ids.len() > MAX_ITEMS
                    || ids.iter().collect::<BTreeSet<_>>().len() != ids.len()
                {
                    return Err(ChecklistError::InvalidRequest(
                        "ids must contain 1-256 unique existing checklist IDs.".into(),
                    ));
                }
                if ids
                    .iter()
                    .any(|id| !state.items.iter().any(|item| item.id == *id))
                {
                    return Err(ChecklistError::InvalidRequest(
                        "An ID was not found; read the checklist to select existing IDs.".into(),
                    ));
                }
                if let Some(note) = note
                    && !bounded_line(note)
                {
                    return Err(ChecklistError::InvalidRequest(format!(
                        "note must be one trimmed, nonempty line of at most 512 UTF-8 bytes (received {} bytes). Shorten or omit note; keep the selected IDs and status.",
                        note.len(),
                    )));
                }
                if final_answer
                    .as_ref()
                    .is_some_and(|answer| answer.trim().is_empty() || answer.len() > 16384)
                {
                    return Err(ChecklistError::InvalidRequest(
                        "final_answer must be nonempty and at most 16384 UTF-8 bytes.".into(),
                    ));
                }
                for item in &mut state.items {
                    if ids.contains(&item.id) {
                        item.status = *status;
                        if let Some(note) = note {
                            item.note = Some(note.clone());
                        }
                    }
                }
                state.final_answer.clone_from(final_answer);
            }
            ChecklistRequest::Read { .. } => {
                return Err(ChecklistError::InvalidRequest(
                    "Read does not mutate checklist state.".into(),
                ));
            }
        }
        state.completed = state
            .items
            .iter()
            .filter(|item| item.status == ChecklistStatus::Completed)
            .count();
        state.remaining = state.items.len() - state.completed;
        if reopening && state.remaining == 0 {
            return Err(ChecklistError::InvalidRequest("Add new outcomes for the new owner request; completed outcomes remain in history.".into()));
        }
        if state.final_answer.is_some() && state.remaining != 0 {
            return Err(ChecklistError::InvalidRequest("final_answer belongs on the update completing every item; report partial findings in notes.".into()));
        }
        state.revision = state
            .revision
            .checked_add(1)
            .ok_or(ChecklistError::Integrity)?;
        Ok(state)
    }

    pub fn read(
        &self,
        include_completed: bool,
        ids: &[u32],
        after: u32,
    ) -> Result<Value, ChecklistError> {
        if ids
            .iter()
            .any(|id| !self.items.iter().any(|item| item.id == *id))
            || after > u32::try_from(self.items.len()).expect("bounded items")
        {
            return Err(ChecklistError::InvalidRequest(
                "Checklist ID or cursor was not found.".into(),
            ));
        }
        let mut matching = self.items.iter().filter(|item| {
            item.id > after
                && (if ids.is_empty() {
                    include_completed || item.status != ChecklistStatus::Completed
                } else {
                    ids.contains(&item.id)
                })
        });
        let page = matching.by_ref().take(20).collect::<Vec<_>>();
        let more = matching.next().is_some();
        Ok(
            json!({"status":"passed","counts":self.summary(),"revision":self.revision,"items":page,"next_after":if more { page.last().map(|item| item.id) } else { None },"final_answer":self.final_answer,"completion_basis":"model declaration; owner evaluates correctness"}),
        )
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChecklistOrigin {
    pub call_id: MessageId,
    pub model_turn_id: Option<ModelTurnId>,
    pub arguments_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChecklistRecord {
    pub version: u16,
    pub scope: CumulativeTacticalPlanScope,
    pub state: ChecklistState,
    pub previous_record_sha256: Option<Sha256Digest>,
    pub origin: Option<ChecklistOrigin>,
    pub occurred_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Pointer {
    version: u16,
    record_sha256: Sha256Digest,
    record_bytes: u64,
}

pub struct ChecklistReceipt {
    pub record: ChecklistRecord,
    pub sha256: Sha256Digest,
}
pub struct ChecklistStore {
    root: PathBuf,
    #[cfg(windows)]
    native_root: local_ai_host::filesystem::Root,
}

impl ChecklistStore {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, ChecklistError> {
        let root = root.as_ref();
        if !root.is_absolute() || root.parent().is_none() {
            return Err(ChecklistError::Integrity);
        }
        if !root.try_exists()? {
            local_ai_host::private_fs::create_directory(root)?;
            local_ai_host::private_fs::sync_directory(root.parent().ok_or(ChecklistError::Integrity)?)?;
        }
        private_object(root, true)?;
        Ok(Self {
            #[cfg(windows)]
            native_root: local_ai_host::filesystem::Root::open(root)?,
            root: root.canonicalize()?,
        })
    }

    #[cfg(unix)]
    fn lock(&self) -> Result<File, ChecklistError> {
        let path = self.root.join(".lock");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
            .open(&path)?;
        private_object(&path, false)?;
        lock.lock()?;
        Ok(lock)
    }

    #[cfg(windows)]
    fn lock(&self) -> Result<File, ChecklistError> {
        Ok(crate::private_state::lock(&self.native_root)?)
    }

    fn path(&self, scope: &CumulativeTacticalPlanScope) -> PathBuf {
        self.root
            .join(format!("workbench-{}.json", scope.workbench_id))
    }

    pub fn load(
        &self,
        evidence: &EvidenceStore,
        scope: &CumulativeTacticalPlanScope,
    ) -> Result<Option<ChecklistReceipt>, ChecklistError> {
        let path = self.path(scope);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
            Ok(_) => private_object(&path, false)?,
        }
        let mut bytes = vec![];
        #[cfg(unix)]
        let file = File::open(path)?;
        #[cfg(windows)]
        let file = crate::private_state::open_read(&path)?;
        file.take(MAX_RECORD_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(ChecklistError::Integrity);
        }
        let pointer: Pointer = serde_json::from_slice(&bytes)?;
        if pointer.version != 1
            || pointer.record_bytes == 0
            || pointer.record_bytes > MAX_RECORD_BYTES
        {
            return Err(ChecklistError::Integrity);
        }
        let record: ChecklistRecord = serde_json::from_slice(&evidence.read_verified(
            pointer.record_sha256,
            pointer.record_bytes,
            MAX_RECORD_BYTES,
        )?)?;
        validate_record(&record, scope)?;
        if let Some(previous) = record.previous_record_sha256 {
            let previous = read_record(evidence, previous, scope)?;
            if previous.state.revision.checked_add(1) != Some(record.state.revision)
                || previous.occurred_at_ms > record.occurred_at_ms
            {
                return Err(ChecklistError::Integrity);
            }
        } else if record.state.revision != 1 {
            return Err(ChecklistError::Integrity);
        }
        Ok(Some(ChecklistReceipt {
            record,
            sha256: pointer.record_sha256,
        }))
    }

    pub fn ensure(
        &self,
        evidence: &EvidenceStore,
        scope: &CumulativeTacticalPlanScope,
        occurred_at_ms: i64,
    ) -> Result<ChecklistReceipt, ChecklistError> {
        let _lock = self.lock()?;
        if let Some(current) = self.load(evidence, scope)? {
            return Ok(current);
        }
        self.save(
            evidence,
            ChecklistRecord {
                version: 1,
                scope: scope.clone(),
                state: ChecklistState::initial(),
                previous_record_sha256: None,
                origin: None,
                occurred_at_ms,
                integrity_sha256: zero_digest(),
            },
        )
    }

    pub fn update(
        &self,
        evidence: &EvidenceStore,
        scope: &CumulativeTacticalPlanScope,
        request: &ChecklistRequest,
        origin: ChecklistOrigin,
        occurred_at_ms: i64,
    ) -> Result<ChecklistReceipt, ChecklistError> {
        self.update_with_owner_followup(evidence, scope, request, origin, occurred_at_ms, None)
    }

    /// The caller derives this timestamp only from the independently verified
    /// current owner message on the model call's durable conversation binding.
    pub fn update_with_owner_followup(
        &self,
        evidence: &EvidenceStore,
        scope: &CumulativeTacticalPlanScope,
        request: &ChecklistRequest,
        origin: ChecklistOrigin,
        occurred_at_ms: i64,
        owner_message_at_ms: Option<i64>,
    ) -> Result<ChecklistReceipt, ChecklistError> {
        let _lock = self.lock()?;
        let current = self
            .load(evidence, scope)?
            .ok_or(ChecklistError::Integrity)?;
        // A replay after a crash or a later update must not append duplicate items
        // or deliver a second completion. Identity is the durable model call.
        let mut prior = current.record.clone();
        let mut prior_sha = current.sha256;
        loop {
            if prior
                .origin
                .as_ref()
                .is_some_and(|old| old.call_id == origin.call_id)
            {
                if prior.origin.as_ref() != Some(&origin) {
                    return Err(ChecklistError::IdentityConflict);
                }
                return Ok(ChecklistReceipt {
                    record: prior,
                    sha256: prior_sha,
                });
            }
            let Some(previous) = prior.previous_record_sha256 else {
                break;
            };
            prior = read_record(evidence, previous, scope)?;
            prior_sha = previous;
        }
        let newer_owner = owner_message_at_ms.is_some_and(|at| at > current.record.occurred_at_ms && at <= occurred_at_ms);
        let state = if newer_owner { current.record.state.apply_with_owner_followup(request, true)? }
            else { current.record.state.apply(request)? };
        self.save(
            evidence,
            ChecklistRecord {
                version: 1,
                scope: scope.clone(),
                state,
                previous_record_sha256: Some(current.sha256),
                origin: Some(origin),
                occurred_at_ms: occurred_at_ms.max(current.record.occurred_at_ms),
                integrity_sha256: zero_digest(),
            },
        )
    }

    fn save(
        &self,
        evidence: &EvidenceStore,
        mut record: ChecklistRecord,
    ) -> Result<ChecklistReceipt, ChecklistError> {
        record.integrity_sha256 = record_digest(&record)?;
        validate_record(&record, &record.scope)?;
        let bytes = serde_json::to_vec(&record)?;
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(ChecklistError::Integrity);
        }
        let retained = evidence.put_bytes(&bytes)?;
        let pointer = Pointer {
            version: 1,
            record_sha256: retained.sha256,
            record_bytes: retained.bytes,
        };
        #[cfg(unix)]
        {
        let mut stage = NamedTempFile::new_in(&self.root)?;
        stage.write_all(&serde_json::to_vec(&pointer)?)?;
        stage.as_file().sync_all()?;
        stage
            .persist(self.path(&record.scope))
            .map_err(|error| error.error)?;
        local_ai_host::private_fs::sync_directory(&self.root)?;
        }
        #[cfg(windows)]
        crate::private_state::atomic_pointer(&self.native_root,
            self.path(&record.scope).file_name().and_then(|name| name.to_str())
                .ok_or(ChecklistError::Integrity)?, &serde_json::to_vec(&pointer)?)?;
        Ok(ChecklistReceipt {
            record,
            sha256: retained.sha256,
        })
    }

    pub fn integrity_check(&self, evidence: &EvidenceStore) -> Result<(), ChecklistError> {
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            if entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with('.'))
            {
                private_object(&entry.path(), false)?;
                continue;
            }
            private_object(&entry.path(), false)?;
            let pointer: Pointer = serde_json::from_slice(&fs::read(entry.path())?)?;
            let record = read_record(
                evidence,
                pointer.record_sha256,
                &serde_json::from_slice::<ChecklistRecord>(&evidence.read_verified(
                    pointer.record_sha256,
                    pointer.record_bytes,
                    MAX_RECORD_BYTES,
                )?)?
                .scope,
            )?;
            if entry.path() != self.path(&record.scope) {
                return Err(ChecklistError::Integrity);
            }
            let mut current = self
                .load(evidence, &record.scope)?
                .ok_or(ChecklistError::Integrity)?
                .record;
            let mut seen = BTreeSet::new();
            while let Some(previous) = current.previous_record_sha256 {
                if !seen.insert(previous) {
                    return Err(ChecklistError::Integrity);
                }
                let predecessor = read_record(evidence, previous, &record.scope)?;
                if predecessor.state.revision.checked_add(1) != Some(current.state.revision)
                    || predecessor.occurred_at_ms > current.occurred_at_ms
                {
                    return Err(ChecklistError::Integrity);
                }
                current = predecessor;
            }
            if current.state.revision != 1 {
                return Err(ChecklistError::Integrity);
            }
        }
        Ok(())
    }
}

fn read_record(
    evidence: &EvidenceStore,
    sha256: Sha256Digest,
    scope: &CumulativeTacticalPlanScope,
) -> Result<ChecklistRecord, ChecklistError> {
    let receipt = evidence.verify(sha256)?;
    let record = serde_json::from_slice(&evidence.read_verified(
        sha256,
        receipt.bytes,
        MAX_RECORD_BYTES,
    )?)?;
    validate_record(&record, scope)?;
    Ok(record)
}

pub fn validate_record(
    record: &ChecklistRecord,
    scope: &CumulativeTacticalPlanScope,
) -> Result<(), ChecklistError> {
    let state = &record.state;
    if record.version != 1
        || &record.scope != scope
        || !scope.task_id.is_v7()
        || !scope.workbench_id.is_v7()
        || !scope.plan_id.is_v7()
        || !scope.node_id.is_v7()
        || scope.plan_revision == 0
        || scope.task_sha256 == zero_digest()
        || scope.plan_integrity_sha256 == zero_digest()
        || record.occurred_at_ms < 0
        || state.revision == 0
        || state.items.is_empty()
        || state.items.len() > MAX_ITEMS
        || record.integrity_sha256 != record_digest(record)?
        || state.items.iter().enumerate().any(|(index, item)| {
            item.id as usize != index + 1
                || !bounded_line(&item.description)
                || item.note.as_ref().is_some_and(|note| !bounded_line(note))
        })
        || state.completed
            != state
                .items
                .iter()
                .filter(|item| item.status == ChecklistStatus::Completed)
                .count()
        || state.remaining != state.items.len() - state.completed
        || state.final_answer.as_ref().is_some_and(|answer| {
            state.remaining != 0 || answer.trim().is_empty() || answer.len() > 16384
        })
        || record.origin.as_ref().is_some_and(|origin| {
            !origin.call_id.is_v7()
                || origin.arguments_sha256 == zero_digest()
                || origin.model_turn_id.is_some_and(|id| !id.is_v7())
        })
    {
        return Err(ChecklistError::Integrity);
    }
    Ok(())
}

fn bounded_line(text: &str) -> bool {
    !text.trim().is_empty()
        && text.trim() == text
        && text.len() <= 512
        && !text.chars().any(char::is_control)
}
const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}
fn record_digest(record: &ChecklistRecord) -> Result<Sha256Digest, serde_json::Error> {
    let mut unsigned = record.clone();
    unsigned.integrity_sha256 = zero_digest();
    Ok(Sha256Digest::hash(&serde_json::to_vec(&unsigned)?))
}
#[cfg(unix)]
fn private_object(path: &Path, directory: bool) -> Result<(), ChecklistError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink()
        || (if directory {
            !meta.is_dir()
        } else {
            !meta.is_file() || meta.nlink() != 1
        })
        || meta.permissions().mode() & 0o077 != 0
        || meta.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(ChecklistError::Integrity);
    }
    Ok(())
}

#[cfg(windows)]
fn private_object(path: &Path, directory: bool) -> Result<(), ChecklistError> {
    if directory {
        if !std::fs::symlink_metadata(path)?.is_dir()
            || !local_ai_host::private_fs::is_owner_private(path)? {
            return Err(ChecklistError::Integrity);
        }
        local_ai_host::filesystem::Root::open(path)?;
    } else {
        crate::private_state::open_read(path).map_err(|_| ChecklistError::Integrity)?;
    }
    Ok(())
}

#[derive(Debug, Error)]
pub enum ChecklistError {
    #[error("invalid checklist request: {0}")]
    InvalidRequest(String),
    #[error("checklist identity conflict")]
    IdentityConflict,
    #[error("checklist state failed integrity validation")]
    Integrity,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
}

pub fn submitted_result(tool: &str, result: &Value) -> bool {
    tool == CHECKLIST_TOOL
        && result["status"] == "settled"
        && result["task_completed"] == true
        && result["counts"]["remaining"] == 0
        && result["counts"]["total"]
            .as_u64()
            .is_some_and(|total| total > 0 && result["counts"]["completed"].as_u64() == Some(total))
}

#[cfg(test)]
mod tests {
    use super::*;
    use local_ai_core::{
        PlanId, PlanNodeId, TaskId, ToolSchemaLimits, ToolSchemaValidator, WorkbenchId,
    };

    fn scope() -> CumulativeTacticalPlanScope {
        CumulativeTacticalPlanScope {
            workbench_id: WorkbenchId::new(),
            task_id: TaskId::new(),
            plan_id: PlanId::new(),
            plan_revision: 1,
            plan_integrity_sha256: Sha256Digest::hash(b"plan"),
            node_id: PlanNodeId::new(),
            task_sha256: Sha256Digest::hash(b"owner request"),
        }
    }

    fn origin(request: &ChecklistRequest) -> ChecklistOrigin {
        ChecklistOrigin {
            call_id: MessageId::new(),
            model_turn_id: Some(ModelTurnId::new()),
            arguments_sha256: Sha256Digest::hash(&serde_json::to_vec(request).unwrap()),
        }
    }

    #[test]
    fn checklist_contract_supports_batch_and_rejects_mixed_operations() {
        // The native XML adapter exposes a closed operation union only when
        // every branch declares its properties, including the default read.
        assert!(
            definition().input_schema["oneOf"]
                .as_array()
                .unwrap()
                .iter()
                .all(|branch| branch["properties"].is_object())
        );
        let validator =
            ToolSchemaValidator::compile(&definition().input_schema, ToolSchemaLimits::default())
                .unwrap();
        for arguments in [
            json!({}),
            json!({"operation":"read","include_completed":true}),
            json!({"operation":"read","ids":[1,2]}),
            json!({"operation":"add","items":["Meet required replay behavior"]}),
            json!({"operation":"update","ids":[1,2],"status":"completed"}),
            json!({"operation":"update","ids":[1],"status":"completed","final_answer":"Research findings and limitations"}),
        ] {
            validator.validate(&arguments).unwrap();
            parse(&arguments).unwrap();
        }
        for arguments in [
            json!({"operation":"add","items":["x"],"status":"completed"}),
            json!({"ids":[1,2,3,4,5,6],"status":"completed","note":"Checks passed","final_answer":"DONE"}),
            json!({"operation":"update","after":1,"status":"completed","final_answer":"DONE"}),
            json!({"operation":"update","status":"completed","final_answer":"DONE"}),
            json!({"operation":"update","ids":[1],"status":"completed","include_completed":true}),
            json!({"operation":"update","ids":[1],"status":"done"}),
            json!({"operation":"update","ids":[1,1],"status":"completed"}),
            json!({"operation":"read","status":"completed"}),
            json!({"include_completed":true}),
        ] {
            assert!(validator.validate(&arguments).is_err());
        }
    }

    #[test]
    fn checklist_note_error_preserves_valid_ids_for_a_shortened_retry() {
        let state = ChecklistState::initial()
            .apply(&ChecklistRequest::Add {
                items: vec!["Implement package".into(), "Run checks".into()],
            })
            .unwrap();
        let request = ChecklistRequest::Update {
            ids: vec![1, 2, 3],
            status: ChecklistStatus::Completed,
            note: Some("x".repeat(598)),
            final_answer: Some("DONE".into()),
        };
        let error = state.apply(&request).unwrap_err().to_string();
        assert!(error.contains("note"));
        assert!(error.contains("512 UTF-8 bytes"));
        assert!(error.contains("received 598 bytes"));
        assert!(error.contains("keep the selected IDs and status"));
        assert_eq!(state.remaining, 3);
        let ChecklistRequest::Update {
            ids,
            status,
            final_answer,
            ..
        } = request
        else {
            unreachable!()
        };
        let retry = state
            .apply(&ChecklistRequest::Update {
                ids,
                status,
                note: Some("All required checks passed".into()),
                final_answer,
            })
            .unwrap();
        assert_eq!(retry.remaining, 0);
        assert_eq!(retry.final_answer.as_deref(), Some("DONE"));
    }

    #[test]
    fn checklist_counts_are_the_only_automatic_view_and_completed_details_are_retrievable() {
        let state = ChecklistState::initial()
            .apply(&ChecklistRequest::Add {
                items: vec!["Historical replay".into(), "Audited output".into()],
            })
            .unwrap();
        let state = state
            .apply(&ChecklistRequest::Update {
                ids: vec![2, 3],
                status: ChecklistStatus::Completed,
                note: Some("Observed checks passed".into()),
                final_answer: None,
            })
            .unwrap();
        assert_eq!(
            state.summary(),
            json!({"completed":2,"total":3,"remaining":1,"tool":"checklist"})
        );
        assert_eq!(
            state.read(false, &[], 0).unwrap()["items"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            state.read(false, &[2], 0).unwrap()["items"][0]["note"],
            "Observed checks passed"
        );
        assert_eq!(
            state.read(true, &[], 0).unwrap()["items"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
        let invalid = ChecklistRequest::Update {
            ids: vec![1, 255],
            status: ChecklistStatus::Completed,
            note: None,
            final_answer: None,
        };
        assert!(state.apply(&invalid).is_err());
        assert_eq!(state.remaining, 1);
        assert!(
            state
                .apply(&ChecklistRequest::Update {
                    ids: vec![2],
                    status: ChecklistStatus::Completed,
                    note: None,
                    final_answer: Some("Premature final answer".into())
                })
                .is_err()
        );
        let submitted = state
            .apply(&ChecklistRequest::Update {
                ids: vec![1],
                status: ChecklistStatus::Completed,
                note: None,
                final_answer: Some("Finished with documented limitations.".into()),
            })
            .unwrap();
        assert_eq!(submitted.remaining, 0);
        assert!(
            submitted
                .apply(&ChecklistRequest::Add {
                    items: vec!["Later work".into()]
                })
                .is_err()
        );
    }

    #[test]
    fn newer_owner_can_add_repairs_after_submission_without_replacing_history() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
        let store = ChecklistStore::open(root.path().join("checklists")).unwrap();
        let scope = scope();
        store.ensure(&evidence, &scope, 1).unwrap();
        let done = ChecklistRequest::Update { ids: vec![1], status: ChecklistStatus::Completed,
            note: None, final_answer: Some("Original submission".into()) };
        let original = store.update(&evidence, &scope, &done, origin(&done), 2).unwrap();
        let add = ChecklistRequest::Add { items: vec!["Repair the owner-reported defect".into()] };
        let call = origin(&add);
        for time in [None, Some(1), Some(2), Some(5)] {
            assert!(store.update_with_owner_followup(&evidence, &scope, &add, call.clone(), 4, time).is_err());
            assert_eq!(store.load(&evidence, &scope).unwrap().unwrap().sha256, original.sha256);
        }
        assert!(store.update_with_owner_followup(&evidence, &scope, &done, origin(&done), 4, Some(3)).is_err());
        let reopened = store.update_with_owner_followup(&evidence, &scope, &add, call.clone(), 4, Some(3)).unwrap();
        assert_eq!(reopened.record.previous_record_sha256, Some(original.sha256));
        assert_eq!(reopened.record.state.items[0], original.record.state.items[0]);
        assert_eq!(reopened.record.state.remaining, 1);
        assert_eq!(reopened.record.state.completed, 1);
        assert_eq!(reopened.record.state.final_answer, None);
        assert_eq!(read_record(&evidence, original.sha256, &scope).unwrap().state.final_answer.as_deref(), Some("Original submission"));
        assert_eq!(store.update_with_owner_followup(&evidence, &scope, &add, call, 5, Some(3)).unwrap().sha256, reopened.sha256);
        store.integrity_check(&evidence).unwrap();
    }

    #[test]
    fn checklist_restarts_and_replays_calls_without_losing_or_duplicating_state() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
        let store = ChecklistStore::open(root.path().join("checklists")).unwrap();
        let scope = scope();
        store.ensure(&evidence, &scope, 1).unwrap();
        let add = ChecklistRequest::Add {
            items: vec!["Replay boundary".into()],
        };
        let origin = origin(&add);
        let first = store
            .update(&evidence, &scope, &add, origin.clone(), 2)
            .unwrap();
        let update = ChecklistRequest::Update {
            ids: vec![2],
            status: ChecklistStatus::Completed,
            note: None,
            final_answer: None,
        };
        let latest = store
            .update(&evidence, &scope, &update, super::tests::origin(&update), 3)
            .unwrap();
        drop(store);
        let store = ChecklistStore::open(root.path().join("checklists")).unwrap();
        let replay = store
            .update(&evidence, &scope, &add, origin.clone(), 4)
            .unwrap();
        assert_eq!(replay.sha256, first.sha256);
        assert_eq!(
            store.load(&evidence, &scope).unwrap().unwrap().sha256,
            latest.sha256
        );
        let mut conflict = origin;
        conflict.arguments_sha256 = Sha256Digest::hash(b"different");
        assert!(matches!(
            store.update(&evidence, &scope, &add, conflict, 4),
            Err(ChecklistError::IdentityConflict)
        ));
        store.integrity_check(&evidence).unwrap();
        let invalid = ChecklistRequest::Update {
            ids: vec![1, 99],
            status: ChecklistStatus::Completed,
            note: None,
            final_answer: None,
        };
        assert!(
            store
                .update(
                    &evidence,
                    &scope,
                    &invalid,
                    super::tests::origin(&invalid),
                    5
                )
                .is_err()
        );
        assert_eq!(
            store.load(&evidence, &scope).unwrap().unwrap().sha256,
            latest.sha256
        );
    }

    #[test]
    fn checklist_concurrent_additions_keep_all_ids_and_terminal_answer_survives_restart() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
        let store = ChecklistStore::open(root.path().join("checklists")).unwrap();
        let scope = scope();
        store.ensure(&evidence, &scope, 1).unwrap();
        std::thread::scope(|threads| {
            for index in 0..4 {
                let root = root.path();
                let scope = &scope;
                threads.spawn(move || {
                    let evidence = EvidenceStore::open(root.join("evidence")).unwrap();
                    let store = ChecklistStore::open(root.join("checklists")).unwrap();
                    let request = ChecklistRequest::Add {
                        items: vec![format!("Outcome {index}")],
                    };
                    store
                        .update(&evidence, scope, &request, origin(&request), 2)
                        .unwrap();
                });
            }
        });
        let state = store.load(&evidence, &scope).unwrap().unwrap().record.state;
        assert_eq!(state.items.len(), 5);
        let request = ChecklistRequest::Update {
            ids: (1..=5).collect(),
            status: ChecklistStatus::Completed,
            note: None,
            final_answer: Some("Final research answer\nwith supporting findings.".into()),
        };
        let origin = origin(&request);
        let terminal = store
            .update(&evidence, &scope, &request, origin.clone(), 3)
            .unwrap();
        let reopened = ChecklistStore::open(root.path().join("checklists")).unwrap();
        assert_eq!(
            reopened.load(&evidence, &scope).unwrap().unwrap().record,
            terminal.record
        );
        assert_eq!(
            reopened
                .update(&evidence, &scope, &request, origin, 4)
                .unwrap()
                .sha256,
            terminal.sha256
        );
        reopened.integrity_check(&evidence).unwrap();
        let mut different_scope = scope.clone();
        different_scope.task_id = TaskId::new();
        assert!(reopened.load(&evidence, &different_scope).is_err());
    }
}
