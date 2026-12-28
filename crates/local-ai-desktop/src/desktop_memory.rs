//! Explicit approval and recall of owner-global desktop memories.

use local_ai_core::{
    BranchId, ConversationId, DispositionId, EventId, InboxEntryId, MemoryId, MessageId, OwnerId,
    ProfileId, ProjectId, assess_secret_risk,
};
use local_ai_memory::{
    ClaimApplicability, ContextItem, ContextItemClass, ContextScope, ConversationCreate,
    Disposition, DispositionKind, MemoryAdmission, MemoryAuthority, MemoryDraft, MemoryKind,
    MemoryLifecycle, MemoryRecord, MemoryRevisionRef, MemoryScope, MemoryStore, MemoryTransition,
    MessageRole, NewMessage, RecordSource, RetentionPolicy, SourceType,
};
use serde::{Deserialize, Serialize};
use std::{error::Error, fs, io::ErrorKind, path::Path};

const TEXT_LIMIT: usize = 600;
const RECALL_BYTES: usize = 4_800;
type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Deserialize, Serialize)]
struct Identity {
    owner: OwnerId,
    profile: ProfileId,
    project: ProjectId,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    List,
    Save {
        text: String,
    },
    Edit {
        id: MemoryId,
        revision: u64,
        text: String,
    },
    Forget {
        id: MemoryId,
        revision: u64,
    },
    Check {
        text: String,
    },
}

#[derive(Serialize)]
pub struct Entry {
    id: MemoryId,
    revision: u64,
    saved_at_ms: i64,
    text: String,
}

fn existing_identity(root: &Path) -> Result<Option<Identity>> {
    match fs::read(root.join("identity.json")) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn identity(root: &Path) -> Result<Identity> {
    if let Some(identity) = existing_identity(root)? {
        return Ok(identity);
    }
    fs::create_dir_all(root)?;
    let identity = Identity {
        owner: OwnerId::new(),
        profile: ProfileId::new(),
        project: ProjectId::new(),
    };
    let mut file = tempfile::NamedTempFile::new_in(root)?;
    serde_json::to_writer(file.as_file_mut(), &identity)?;
    file.as_file().sync_all()?;
    match file.persist_noclobber(root.join("identity.json")) {
        Ok(_) => Ok(identity),
        Err(error) if error.error.kind() == ErrorKind::AlreadyExists => existing_identity(root)?
            .ok_or_else(|| "The desktop memory identity could not be read.".into()),
        Err(error) => Err(error.into()),
    }
}

fn safe_text(text: &str) -> Result<&str> {
    let text = text.trim();
    if text.is_empty() || text.chars().count() > TEXT_LIMIT || text.contains('\0') {
        return Err("Enter a memory of 1 to 600 characters.".into());
    }
    if !assess_secret_risk(text).is_clean() {
        return Err("Credentials cannot be saved to memory.".into());
    }
    Ok(text)
}

fn current(
    store: &MemoryStore,
    owner: OwnerId,
    id: MemoryId,
    revision: u64,
) -> Result<MemoryRecord> {
    let record = store.current_memory(id)?;
    if record.scope.owner_id != owner
        || record.scope_kind != MemoryScope::OwnerGlobal
        || record.version != revision
        || !record.state.is_recallable()
    {
        return Err("This memory changed. Reload Memory and try again.".into());
    }
    Ok(record)
}

fn approved_source(
    store: &mut MemoryStore,
    ids: &Identity,
    text: &str,
    now: i64,
) -> Result<RecordSource> {
    let conversation_id = ConversationId::new();
    let branch_id = BranchId::new();
    let scope = ContextScope {
        owner_id: ids.owner,
        profile_id: Some(ids.profile),
        project_id: Some(ids.project),
        conversation_id: Some(conversation_id),
    };
    store.create_conversation(&ConversationCreate {
        conversation_id,
        initial_branch_id: branch_id,
        scope: scope.clone(),
        temporary: false,
        contribution_enabled: true,
        created_at_ms: now,
    })?;
    let inbox_entry_id = InboxEntryId::new();
    let (message, _, _) = store.enqueue_owner_message(
        &NewMessage {
            message_id: MessageId::new(),
            conversation_id,
            branch_id,
            role: MessageRole::Owner,
            content: text.into(),
            occurred_at_ms: now,
            parent_message_id: None,
            retry_of_message_id: None,
            edit_of_message_id: None,
        },
        inbox_entry_id,
        "UTC",
        now,
    )?;
    store.commit_disposition(
        &Disposition {
            disposition_id: DispositionId::new(),
            inbox_entry_id,
            kind: DispositionKind::Control,
            goal_id: None,
            plan_id: None,
            plan_revision: None,
            occurred_at_ms: now,
            rationale: "Owner approved a memory in desktop Settings.".into(),
        },
        &scope,
    )?;
    Ok(RecordSource {
        source_type: SourceType::OwnerMessage,
        source_id: message.message_id.to_string(),
        source_sha256: message.integrity_sha256,
        provenance: "Desktop Settings".into(),
    })
}

fn save(
    store: &mut MemoryStore,
    ids: &Identity,
    text: &str,
    prior: Option<&MemoryRecord>,
    now: i64,
) -> Result<()> {
    let text = safe_text(text)?;
    if prior.is_none()
        && store
            .owner_global_memories(ids.owner, now)?
            .iter()
            .any(|row| row.content == text)
    {
        return Ok(());
    }
    let revision = prior.map(|record| MemoryRevisionRef {
        memory_id: record.memory_id,
        version: record.version,
        integrity_sha256: record.integrity_sha256,
    });
    let source = approved_source(store, ids, text, now)?;
    store.remember_owner(
        &MemoryDraft {
            memory_id: prior.map_or_else(MemoryId::new, |record| record.memory_id),
            expected_prior: revision,
            scope_kind: MemoryScope::OwnerGlobal,
            scope: ContextScope {
                owner_id: ids.owner,
                profile_id: None,
                project_id: None,
                conversation_id: None,
            },
            applicability: ClaimApplicability::default(),
            kind: MemoryKind::Fact,
            content: text.into(),
            sources: vec![source],
            provenance: "Owner-approved desktop memory".into(),
            derivation: None,
            authority: if revision.is_some() {
                MemoryAuthority::OwnerCorrection
            } else {
                MemoryAuthority::OwnerExplicit
            },
            created_at_ms: now,
            observed_at_ms: now,
            valid_from_ms: None,
            valid_until_ms: None,
            retention: RetentionPolicy {
                expires_at_ms: None,
                delete_when_all_sources_deleted: true,
            },
            supersedes: None,
            corrects: revision,
        },
        EventId::new(),
    )?;
    Ok(())
}

/// Apply an authenticated Settings request and return the current owner-visible entries.
///
/// # Errors
///
/// Returns validation, stale revision, initialization, or durable storage errors.
pub fn operate(root: &Path, operation: Operation, now: i64) -> Result<Vec<Entry>> {
    if let Operation::Check { text } = &operation {
        safe_text(text)?;
        return Ok(Vec::new());
    }
    let ids = if matches!(operation, Operation::List) {
        let Some(ids) = existing_identity(root)? else {
            return Ok(Vec::new());
        };
        ids
    } else {
        identity(root)?
    };
    let mut store = MemoryStore::open(root.join("memory.db"), now)?;
    match operation {
        Operation::Save { text } => save(&mut store, &ids, &text, None, now)?,
        Operation::Edit { id, revision, text } => {
            let prior = current(&store, ids.owner, id, revision)?;
            save(&mut store, &ids, &text, Some(&prior), now)?;
        }
        Operation::Forget { id, revision } => {
            let prior = current(&store, ids.owner, id, revision)?;
            let mut state = prior.state;
            state.lifecycle = MemoryLifecycle::Deleted;
            state.admission = MemoryAdmission::Candidate;
            store.transition_memory(&MemoryTransition {
                memory_id: id,
                expected_version: revision,
                expected_integrity_sha256: prior.integrity_sha256,
                expected_state: prior.state,
                new_state: state,
                authorizing_owner_id: ids.owner,
                event_id: EventId::new(),
                occurred_at_ms: now,
            })?;
        }
        Operation::List | Operation::Check { .. } => {}
    }
    Ok(store
        .owner_global_memories(ids.owner, now)?
        .into_iter()
        .map(|record| Entry {
            id: record.memory_id,
            revision: record.version,
            saved_at_ms: record.created_at_ms,
            text: record.content,
        })
        .collect())
}

/// Read a bounded set of approved memories through the normal advisory context channel.
///
/// # Errors
///
/// Returns an error if existing owner memory cannot be read or verified.
pub fn context(root: &Path, now: i64) -> Result<Option<ContextItem>> {
    let mut content = String::new();
    let mut sources = Vec::new();
    for entry in operate(root, Operation::List, now)? {
        let line = serde_json::to_string(&entry.text)?;
        if content.len() + line.len() + 1 > RECALL_BYTES {
            break;
        }
        content.push_str(&line);
        content.push('\n');
        sources.push(format!("desktop-memory:{}:{}", entry.id, entry.revision));
    }
    Ok((!sources.is_empty()).then(|| {
        ContextItem::new(
            "desktop-owner-global-memory",
            ContextItemClass::DurableMemory,
            content,
            sources,
        )
        .with_priority(700)
    }))
}
