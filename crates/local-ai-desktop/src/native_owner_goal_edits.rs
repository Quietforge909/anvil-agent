//! Accepted owner goal intents survive interruption before Core commit and publication.
use crate::{
    cumulative_goal_control::{
        GoalBinding, GoalCallIdentity, GoalCheckpoint, GoalControlStore, GoalOperation, GoalRecord,
    },
    owner_ui_registry::ChatRecord,
};
use local_ai_core::Sha256Digest;
use local_ai_host::{
    filesystem::{Root, file_state},
    private_fs,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    io::{Read, Write},
    path::Path,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const INTENT: &str = "goal-edit-pending.json";
pub(crate) fn sync_goal_brief(root: &Path, goal: &GoalRecord) -> std::io::Result<()> {
    let owner = root.join("owner");
    match private_fs::create_directory(&owner) {
        Ok(()) => (),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error),
    };
    if std::fs::symlink_metadata(&owner)?.is_symlink() || !private_fs::is_owner_private(&owner)? {
        return Err(std::io::Error::other(
            "Goal brief requires private chat custody",
        ));
    }
    let owner = Root::open(&owner)?;
    if owner.path().join("TASK.md").try_exists()? {
        let (_, state) = owner.open_read("TASK.md").map_err(std::io::Error::other)?;
        if state.links != 1 {
            return Err(std::io::Error::other("Goal brief custody changed"));
        }
    }
    let text = format!(
        "# Durable goal\n\n{}\n\n## Completion criteria\n\n{}\n",
        goal.objective.trim(),
        goal.completion_criteria
            .iter()
            .map(|v| format!("- {}", v.trim()))
            .collect::<Vec<_>>()
            .join("\n")
    );
    let name = format!(".TASK-{}.md", uuid::Uuid::new_v4());
    let mut file = owner
        .create_private_child(&name, false)
        .map_err(std::io::Error::other)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    drop(file);
    #[cfg(windows)]
    owner
        .replace_child(&name, "TASK.md")
        .map_err(std::io::Error::other)?;
    #[cfg(not(windows))]
    std::fs::rename(owner.path().join(&name), owner.path().join("TASK.md"))?;
    private_fs::sync_directory(owner.path())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    version: u16,
    host_id: String,
    chat_id: String,
    binding: GoalBinding,
    checkpoint: GoalCheckpoint,
    call: GoalCallIdentity,
    arguments: Value,
    accepted_at_ms: i64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GoalJournalFault {
    BeforeApply,
    AfterApply,
    BeforePublication,
    AfterPublication,
}
#[cfg(test)]
thread_local! {static FAULT:std::cell::Cell<Option<GoalJournalFault>>=const{std::cell::Cell::new(None)};}
#[cfg(test)]
pub(crate) fn with_goal_journal_fault<T>(fault: GoalJournalFault, action: impl FnOnce() -> T) -> T {
    struct Reset(Option<GoalJournalFault>);
    impl Drop for Reset {
        fn drop(&mut self) {
            FAULT.with(|s| s.set(self.0));
        }
    }
    let old = FAULT.with(|s| s.replace(Some(fault)));
    let _reset = Reset(old);
    action()
}
fn injected(stage: GoalJournalFault) -> Result<()> {
    #[cfg(test)]
    if FAULT.with(|s| s.get()) == Some(stage) {
        return Err(format!("Injected owner goal journal boundary: {stage:?}").into());
    }
    let _ = stage;
    Ok(())
}
pub(crate) fn retain_owner_goal_intent(
    root: &Path,
    chat: &ChatRecord,
    binding: &GoalBinding,
    checkpoint: &GoalCheckpoint,
    call: &GoalCallIdentity,
    arguments: Value,
    at: i64,
) -> Result<()> {
    let intent = Intent {
        version: 1,
        host_id: chat.host_id.clone(),
        chat_id: chat.id.clone(),
        binding: binding.clone(),
        checkpoint: checkpoint.clone(),
        call: call.clone(),
        arguments,
        accepted_at_ms: at,
    };
    validate(&intent, chat)?;
    let owner = root.join("owner");
    match private_fs::create_directory(&owner) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e.into()),
    }
    if std::fs::symlink_metadata(&owner)?.is_symlink() || !private_fs::is_owner_private(&owner)? {
        return Err("Owner goal intent custody changed".into());
    }
    let directory = Root::open(&owner)?;
    if owner.join(INTENT).try_exists()? {
        let (_, state) = directory.open_read(INTENT)?;
        if state.links != 1 || !private_fs::is_owner_private(&owner.join(INTENT))? {
            return Err("Owner goal intent custody changed".into());
        }
    }
    let name = format!(".goal-intent-{}.json", uuid::Uuid::new_v4());
    let mut file = directory.create_private_child(&name, false)?;
    file.write_all(&serde_json::to_vec(&intent)?)?;
    file.sync_all()?;
    drop(file);
    #[cfg(windows)]
    directory.replace_child(&name, INTENT)?;
    #[cfg(not(windows))]
    std::fs::rename(owner.join(&name), owner.join(INTENT))?;
    private_fs::sync_directory(&owner)?;
    Ok(())
}
fn validate(intent: &Intent, chat: &ChatRecord) -> Result<()> {
    if intent.version != 1
        || intent.host_id != chat.host_id
        || intent.chat_id != chat.id
        || intent.accepted_at_ms < 0
        || intent.call.model_turn_id.is_some()
        || intent.call.requested_at_ms.is_some()
        || !matches!(intent.call.tool.as_str(), "goal.create" | "goal.update")
        || intent.binding.conversation_id != chat.conversation_id
        || intent.call.arguments_sha256
            != Sha256Digest::hash(&serde_json::to_vec(&intent.arguments)?)
    {
        return Err("Saved owner goal intent identity changed".into());
    }
    GoalOperation::parse(&intent.call.tool, intent.arguments.clone())?;
    Ok(())
}
fn read_intent(root: &Path, chat: &ChatRecord) -> Result<Option<Intent>> {
    let owner = root.join("owner");
    let path = owner.join(INTENT);
    if !path.try_exists()? {
        return Ok(None);
    }
    let directory = Root::open(&owner)?;
    let (mut file, before) = directory.open_read(INTENT)?;
    if before.links != 1
        || before.size <= 0
        || before.size > 65536
        || !private_fs::is_owner_private(&path)?
    {
        return Err("Owner goal intent custody changed".into());
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(65537)
        .read_to_end(&mut bytes)?;
    if file_state(&file)? != before {
        return Err("Owner goal intent changed during recovery".into());
    }
    let intent: Intent = serde_json::from_slice(&bytes)?;
    validate(&intent, chat)?;
    Ok(Some(intent))
}
pub(crate) fn reconcile_pending_goal_edit(
    core: &Path,
    root: &Path,
    chat: &ChatRecord,
) -> Result<Option<GoalRecord>> {
    let Some(intent) = read_intent(root, chat)? else {
        return Ok(None);
    };
    let (binding, mut actual) = crate::owner_intent::retained_goal_context(core, chat)?;
    if binding != intent.binding {
        return Err("Owner goal intent differs from actual Core task".into());
    }
    let path = core.join("workflow/goal-control.db");
    let retained = if path.try_exists()? {
        GoalControlStore::open_existing(&path)?.retained_owner_call(&binding, &intent.call)?
    } else {
        None
    };
    let response = if let Some(receipt) = retained {
        receipt
    } else {
        let evidence =
            local_ai_store::EvidenceStore::open_existing(core.join("evidence"), 32 * 1024 * 1024)?;
        let scope = chat
            .core_binding
            .as_ref()
            .and_then(|b| b.session.as_ref())
            .ok_or("Saved Core task scope missing")?;
        let sessions = core.join("workflow/agent-sessions");
        let _custody = Root::open(&sessions)?;
        let session =
            crate::cumulative_agent_session::CumulativeAgentSessionStore::open(&sessions)?
                .load(&evidence, scope)?;
        if let Some(session) = session {
            if session.record.pending_turn.is_some() {
                return Err("Pending model turn predates owner goal recovery".into());
            }
            actual.session_revision = Some(session.record.revision);
            actual.session_evidence_sha256 = Some(session.evidence_sha256);
        }
        if actual != intent.checkpoint {
            return Err(
                "Saved owner goal intent requires its original settled Core boundary".into(),
            );
        }
        if crate::native_chat_worker::read_retained_status(root, &evidence, chat)?
            .as_ref()
            .is_some_and(|s| {
                s.checkpoint
                    .as_ref()
                    .is_none_or(|c| !c.checkpoint.open_external_handles.is_empty())
            })
        {
            return Err("Owner goal intent requires settled external handles".into());
        }
        injected(GoalJournalFault::BeforeApply)?;
        let mut store = GoalControlStore::open(&path)?;
        store.apply(
            &binding,
            &intent.checkpoint,
            &intent.call,
            GoalOperation::parse(&intent.call.tool, intent.arguments.clone())?,
            intent.accepted_at_ms,
        )?
    };
    if response["status"] == "failed" && response["error_code"] == "goal_control_rejected" {
        // An exact committed rejection has no goal effects to publish. A new
        // explicit owner edit may replace this intent; ordinary resume is safe.
        return Ok(None);
    }
    if response["status"] != "settled" {
        return Err(
            "The retained owner goal command was rejected; its exact intent was preserved".into(),
        );
    }
    injected(GoalJournalFault::AfterApply)?;
    let goal: GoalRecord = serde_json::from_value(response["goal"].clone())?;
    let store = GoalControlStore::open_existing(&path)?;
    let receipt = store
        .owner_edit_receipt(&goal)?
        .ok_or("Retained owner goal result has no exact control receipt")?;
    if receipt["call"] != serde_json::to_value(&intent.call)? {
        return Err("Owner goal result belongs to another call".into());
    }
    injected(GoalJournalFault::BeforePublication)?;
    crate::owner_intent::retain_owner_goal_edit(root, chat, &store, &goal)?;
    sync_goal_brief(root, &goal)?;
    injected(GoalJournalFault::AfterPublication)?;
    Ok(Some(goal))
}
