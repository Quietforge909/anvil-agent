//! Native owner intent is explicit and independent of model-host environment.
use std::{cell::Cell, marker::PhantomData, rc::Rc};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DesktopOwnerIntent {
    Ordinary,
    DurableOwner,
}
/// Reconstruct owner goal scope from the same integrity-checked Core task and
/// saved workbench binding. This opens no controller and creates no goal.
pub(crate) fn retained_goal_context(
    core: &std::path::Path,
    chat: &crate::owner_ui_registry::ChatRecord,
) -> Result<
    (
        crate::cumulative_goal_control::GoalBinding,
        crate::cumulative_goal_control::GoalCheckpoint,
    ),
    Box<dyn std::error::Error>,
> {
    let scope = chat
        .core_binding
        .as_ref()
        .and_then(|binding| binding.session.as_ref())
        .ok_or("The saved native Core task is not attached")?;
    let view = local_ai_memory::ReadOnlyMemoryView::open(
        &core.join("memory.db"),
        std::time::Duration::from_millis(500),
    )?;
    let active = view.active_goal_plan(scope.task_id)?;
    if active.goal.owner_id != scope.owner_id
        || active.goal.task_id != scope.task_id
        || active.goal.conversation_id != chat.conversation_id
    {
        return Err("Saved durable-goal authority differs from the actual Core task".into());
    }
    Ok((
        crate::cumulative_goal_control::GoalBinding {
            owner_id: active.goal.owner_id,
            owner_goal_id: active.goal.goal_id,
            task_id: scope.task_id,
            conversation_id: chat.conversation_id,
            workbench_id: scope.workbench_id,
        },
        crate::cumulative_goal_control::GoalCheckpoint {
            plan_id: active.plan.plan_id,
            plan_revision: active.plan.revision,
            node_id: scope.node_id,
            session_revision: None,
            session_evidence_sha256: None,
        },
    ))
}
/// Existing optional goal state is the resume authority, even when a startup
/// factory receives no first-message flag. Ordinary chats remain ordinary.
pub(crate) fn retained_goal_authorization(
    core: &std::path::Path,
    chat: &crate::owner_ui_registry::ChatRecord,
) -> Result<bool, Box<dyn std::error::Error>> {
    let path = core.join("workflow/goal-control.db");
    if !path.try_exists()? {
        return Ok(false);
    }
    let (binding, _) = retained_goal_context(core, chat)?;
    Ok(
        crate::cumulative_goal_control::GoalControlStore::open_existing(&path)?
            .load(&binding)?
            .is_some(),
    )
}
/// Save-owned provenance journal. A model goal update is not an owner message.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeOwnerGoalEdit {
    version: u16,
    host_id: String,
    chat_id: String,
    goal: crate::cumulative_goal_control::GoalRecord,
    receipt: serde_json::Value,
}
pub(crate) fn retain_owner_goal_edit(
    root: &std::path::Path,
    chat: &crate::owner_ui_registry::ChatRecord,
    store: &crate::cumulative_goal_control::GoalControlStore,
    goal: &crate::cumulative_goal_control::GoalRecord,
) -> Result<(), Box<dyn std::error::Error>> {
    use local_ai_host::{filesystem::Root, private_fs};
    use std::io::Write;
    let receipt = store
        .owner_edit_receipt(goal)?
        .ok_or("Saved goal has no actual owner edit receipt")?;
    let owner = root.join("owner");
    match private_fs::create_directory(&owner) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e.into()),
    }
    if std::fs::symlink_metadata(&owner)?.is_symlink() || !private_fs::is_owner_private(&owner)? {
        return Err("Owner goal journal custody changed".into());
    }
    let directory = Root::open(&owner)?;
    if owner.join("goal-edit.json").try_exists()? {
        let (_, state) = directory.open_read("goal-edit.json")?;
        if state.links != 1 || !private_fs::is_owner_private(&owner.join("goal-edit.json"))? {
            return Err("Owner goal journal custody changed".into());
        }
    }
    let edit = NativeOwnerGoalEdit {
        version: 1,
        host_id: chat.host_id.clone(),
        chat_id: chat.id.clone(),
        goal: goal.clone(),
        receipt,
    };
    let bytes = serde_json::to_vec(&edit)?;
    let name = format!(".goal-edit-{}.json", uuid::Uuid::new_v4());
    let mut file = directory.create_private_child(&name, false)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    #[cfg(windows)]
    directory.replace_child(&name, "goal-edit.json")?;
    #[cfg(not(windows))]
    std::fs::rename(owner.join(&name), owner.join("goal-edit.json"))?;
    private_fs::sync_directory(&owner)?;
    Ok(())
}
/// Called only by explicit owner resume/send ingress before accepting newer
/// owner input. No status reader, background poll, or model call publishes it.
pub(crate) fn publish_pending_goal_edit(
    core: &std::path::Path,
    root: &std::path::Path,
    chat: &crate::owner_ui_registry::ChatRecord,
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::cumulative_goal_control::GoalControlStore;
    use local_ai_core::Sha256Digest;
    use local_ai_host::{filesystem::Root, private_fs};
    use std::io::Read;
    reconcile_pending_goal_edit(core, root, chat)?;
    let owner = root.join("owner");
    let journal = owner.join("goal-edit.json");
    if !journal.try_exists()? {
        return Ok(());
    }
    let directory = Root::open(&owner)?;
    let (file, state) = directory.open_read("goal-edit.json")?;
    if state.links != 1 || state.size > 65536 || !private_fs::is_owner_private(&journal)? {
        return Err("Owner goal journal custody changed".into());
    }
    let mut bytes = Vec::new();
    file.take(65537).read_to_end(&mut bytes)?;
    let edit: NativeOwnerGoalEdit = serde_json::from_slice(&bytes)?;
    if edit.version != 1 || edit.host_id != chat.host_id || edit.chat_id != chat.id {
        return Err("Owner goal journal belongs to another chat".into());
    }
    let (binding, _) = retained_goal_context(core, chat)?;
    if edit.goal.binding != binding {
        return Err("Owner goal journal differs from the actual Core task".into());
    }
    let store = GoalControlStore::open_existing(&core.join("workflow/goal-control.db"))?;
    if store.owner_edit_receipt(&edit.goal)?.as_ref() != Some(&edit.receipt) {
        return Err("Owner goal journal has no exact Core receipt".into());
    }
    let sha = Sha256Digest::hash(&serde_json::to_vec(&edit.receipt)?);
    let mut identity = [0u8; 16];
    identity.copy_from_slice(&sha.as_bytes()[..16]);
    let id = uuid::Uuid::from_bytes(identity).to_string();
    let queue = root.join("owner-prompts.sqlite");
    if queue.try_exists()? {
        let custody = Root::open(root)?;
        let (_file, state) = custody.open_read("owner-prompts.sqlite")?;
        if state.links != 1 || !private_fs::is_owner_private(&queue)? {
            return Err("Owner FIFO custody changed".into());
        }
        let db = rusqlite::Connection::open_with_flags(
            &queue,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let exists: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM prompts WHERE chat_id=?1 AND id=?2)",
            rusqlite::params![chat.id, id],
            |r| r.get(0),
        )?;
        let pending:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM prompts WHERE chat_id=?1 AND state IN ('queued','dispatching'))",[&chat.id],|r|r.get(0))?;
        if !exists && pending {
            return Err("Saved goal continuation predates queued owner input; reconcile the FIFO before resuming".into());
        }
    }
    let goal = edit.goal;
    let text = format!(
        "Owner saved this durable goal in this chat. Continue toward this goal.\n\nObjective: {}\n\nCompletion criteria:\n{}\n\nOwner goal edit receipt: {}",
        goal.objective,
        goal.completion_criteria
            .iter()
            .map(|c| format!("- {c}"))
            .collect::<Vec<_>>()
            .join("\n"),
        sha
    );
    let at = goal
        .last_owner_control_at_ms
        .ok_or("Owner goal edit has no retained acceptance time")?;
    crate::native_prompt_inbox::enqueue_owner_received(
        &queue,
        root,
        chat,
        &id,
        serde_json::json!({"text":text,"attachments":[]}),
        at,
        false,
    )?;
    Ok(())
}
#[path = "native_owner_goal_edits.rs"]
mod goal_edits;
#[cfg(test)]
pub(crate) use goal_edits::{GoalJournalFault, with_goal_journal_fault};
pub(crate) use goal_edits::{
    reconcile_pending_goal_edit, retain_owner_goal_intent, sync_goal_brief,
};
thread_local! {
    static CURRENT: Cell<Option<DesktopOwnerIntent>> = const { Cell::new(None) };
}
pub struct Scope {
    previous: Option<DesktopOwnerIntent>,
    _thread_bound: PhantomData<Rc<()>>,
}
impl DesktopOwnerIntent {
    pub fn enter(self) -> Scope {
        Scope {
            previous: CURRENT.with(|slot| slot.replace(Some(self))),
            _thread_bound: PhantomData,
        }
    }
}
impl Drop for Scope {
    fn drop(&mut self) {
        CURRENT.with(|slot| slot.set(self.previous));
    }
}
pub fn authorization() -> Option<bool> {
    match CURRENT.with(Cell::get) {
        Some(DesktopOwnerIntent::Ordinary) => Some(false),
        Some(DesktopOwnerIntent::DurableOwner) => Some(true),
        None => match std::env::var("LOCAL_AI_DESKTOP_GOAL_MODE").as_deref() {
            Ok("ordinary") => Some(false),
            Ok("owner") => Some(true),
            _ => None,
        },
    }
}

#[derive(Clone)]
pub struct CapturedScope(Option<DesktopOwnerIntent>);
impl CapturedScope {
    pub fn capture() -> Self {
        Self(CURRENT.with(Cell::get))
    }
    pub fn run<T>(&self, operation: impl FnOnce() -> T) -> T {
        let previous = CURRENT.with(|slot| slot.replace(self.0));
        let _scope = Scope {
            previous,
            _thread_bound: PhantomData,
        };
        operation()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn simultaneous_owner_intents_and_nested_unwinding_remain_independent() {
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let threads: Vec<_> = [
            DesktopOwnerIntent::Ordinary,
            DesktopOwnerIntent::DurableOwner,
        ]
        .into_iter()
        .map(|intent| {
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let _scope = intent.enter();
                barrier.wait();
                let captured = CapturedScope::capture();
                assert_eq!(
                    std::thread::spawn(move || captured.run(authorization))
                        .join()
                        .unwrap(),
                    Some(intent == DesktopOwnerIntent::DurableOwner)
                );
                assert_eq!(
                    crate::cumulative_goal_control::desktop_goal_authorization(),
                    Some(intent == DesktopOwnerIntent::DurableOwner)
                );
                let caught = std::panic::catch_unwind(|| {
                    let _nested = DesktopOwnerIntent::Ordinary.enter();
                    assert_eq!(authorization(), Some(false));
                    panic!("restore owner intent on unwind");
                });
                assert!(caught.is_err());
                assert_eq!(
                    authorization(),
                    Some(intent == DesktopOwnerIntent::DurableOwner)
                );
                barrier.wait();
            })
        })
        .collect();
        for thread in threads {
            thread.join().unwrap();
        }
    }
}
