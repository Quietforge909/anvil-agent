//! Native owner controls over the existing Core goal store and desktop thinking
//! preference. Goal edits never open another controller or start inference.
use super::OwnerApi;
use crate::{
    cumulative_agent_session::CumulativeAgentSessionStore,
    cumulative_goal_control::{GoalCallIdentity, GoalControlStore, GoalOperation, GoalRecord},
    native_thinking_policy::{self, NativeHostThinkingBudget},
    owner_ui_registry::{ChatRecord, RecordState},
};
use local_ai_core::{MessageId, Sha256Digest, tool_interface::ThinkingShares};
use local_ai_host::{filesystem::Root, private_fs};
use local_ai_store::EvidenceStore;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{self},
    path::{Path, PathBuf},
};
type Reply = (u16, Value);
fn fail(code: u16, message: &str) -> Reply {
    (code, json!({"error":message}))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GoalRequest {
    chat_id: String,
    action: String,
    objective: String,
    completion_criteria: Vec<String>,
}
fn goal_request(bytes: &[u8]) -> Result<GoalRequest, Reply> {
    let r: GoalRequest = serde_json::from_slice(bytes).map_err(|_| {
        fail(
            422,
            "Use the saved chat, create or update, an objective and completion criteria",
        )
    })?;
    if !matches!(r.action.as_str(), "create" | "update")
        || !uuid::Uuid::parse_str(&r.chat_id).is_ok_and(|id| id.to_string() == r.chat_id)
        || r.objective.trim().is_empty()
        || r.objective.len() > 4096
        || r.completion_criteria.is_empty()
        || r.completion_criteria.len() > 32
        || r.completion_criteria
            .iter()
            .any(|v| v.trim().is_empty() || v.len() > 4096)
        || r.completion_criteria.iter().map(String::len).sum::<usize>() > 8192
    {
        return Err(fail(
            422,
            "Use a bounded objective and at least one useful completion criterion",
        ));
    }
    Ok(r)
}
fn pending_owner_input(root: &Path, chat: &ChatRecord) -> Result<bool, Reply> {
    let path = root.join("owner-prompts.sqlite");
    if !path
        .try_exists()
        .map_err(|_| fail(409, "Saved owner FIFO could not be observed"))?
    {
        return Ok(false);
    }
    let directory =
        Root::open(root).map_err(|_| fail(409, "Saved owner FIFO custody is unavailable"))?;
    let (_file, state) = directory
        .open_read("owner-prompts.sqlite")
        .map_err(|_| fail(409, "Saved owner FIFO custody is unavailable"))?;
    if state.links != 1
        || !private_fs::is_owner_private(&path)
            .map_err(|_| fail(409, "Saved owner FIFO custody is unavailable"))?
    {
        return Err(fail(409, "Saved owner FIFO custody changed"));
    }
    let db =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|_| fail(409, "Saved owner FIFO could not be observed"))?;
    db.busy_timeout(std::time::Duration::from_millis(500))
        .map_err(|_| fail(409, "Saved owner FIFO could not be observed"))?;
    db.query_row("SELECT EXISTS(SELECT 1 FROM prompts WHERE chat_id=? AND state IN ('queued','dispatching'))",[&chat.id],|r|r.get(0)).map_err(|_|fail(409,"Saved owner FIFO could not be observed"))
}
fn sync_goal_brief(root: &Path, goal: &GoalRecord) -> io::Result<()> {
    crate::owner_intent::sync_goal_brief(root, goal)
}
impl OwnerApi {
    fn default_thinking_shares(&self) -> ThinkingShares {
        self.runtime_roster()
            .and_then(|roster| {
                roster
                    .agents
                    .get(&roster.default_agent_id)
                    .map(|a| a.resources.thinking_shares)
            })
            .unwrap_or_default()
    }
    pub(in crate::service) fn thinking_budget_control(&self, method: &str, body: &[u8]) -> Reply {
        if method == "GET" {
            let model_thinking = self.active_model_thinking();
            return match native_thinking_policy::load_host_budget(
                &self.platform_root,
                &self.host_id,
            ) {
                Ok(Some(budget)) => {
                    let mut reply = budget_projection(&budget);
                    reply["model_thinking"] = json!(model_thinking);
                    (200, reply)
                }
                Ok(None) => (
                    200,
                    json!({"percentages":self.default_thinking_shares(),"model_thinking":model_thinking,"source":"profile_default","saved":false,"applies":"fresh ordinary model turns; prepared requests and compaction unchanged"}),
                ),
                Err(_) => fail(
                    409,
                    "Saved thinking percentages could not be verified; they were preserved",
                ),
            };
        }
        if method != "POST" {
            return fail(405, "Use GET or POST for thinking percentages");
        }
        let percentages: ThinkingShares = match serde_json::from_slice::<ThinkingShares>(body) {
            Ok(v) if v.valid() => v,
            _ => {
                return fail(
                    422,
                    "Use whole percentages from 1 to 90, with Medium ≤ High ≤ Max",
                );
            }
        };
        let Ok(_gate) = self.ingress_gate.lock() else {
            return fail(503, "Owner settings are unavailable");
        };
        match native_thinking_policy::save_host_budget(
            &self.platform_root,
            &self.host_id,
            percentages,
        ) {
            Ok(budget) => (200, budget_projection(&budget)),
            Err(_) => fail(
                409,
                "Thinking percentages could not be saved safely; retained settings were preserved",
            ),
        }
    }
    pub(in crate::service) fn goal_projection(
        &self,
        chat: &ChatRecord,
        core: &Path,
    ) -> Result<Value, Reply> {
        let path = core.join("workflow/goal-control.db");
        if !path
            .try_exists()
            .map_err(|_| fail(409, "Saved goal state could not be observed"))?
        {
            return Ok(json!({"durable_goal":null}));
        }
        let (binding, _) = crate::owner_intent::retained_goal_context(core, chat)
            .map_err(|_| fail(409, "Saved goal authority could not be verified"))?;
        let store = GoalControlStore::open_existing(&path)
            .map_err(|_| fail(409, "Saved goal custody could not be verified"))?;
        let goal = store
            .load(&binding)
            .map_err(|_| fail(409, "Saved goal integrity could not be verified"))?;
        Ok(json!({"durable_goal":goal,"durable_goal_authorized":goal.is_some()}))
    }
    pub(in crate::service) fn chat_goal_control(&self, method: &str, body: &[u8]) -> Reply {
        if method != "POST" {
            return fail(405, "Use POST to create or update a durable goal");
        }
        let request = match goal_request(body) {
            Ok(value) => value,
            Err(error) => return error,
        };
        if self.refresh_worker_projection(&request.chat_id).is_err() {
            return fail(
                409,
                "Saved worker state must be reconciled before changing its goal",
            );
        }
        let result = {
            let Ok(_gate) = self.ingress_gate.lock() else {
                return fail(503, "Owner lifecycle is unavailable");
            };
            self.edit_goal(&request)
        };
        let (goal, brief_error) = match result {
            Ok(value) => value,
            Err(error) => return error,
        };
        let (_, mut task) = self.chat_read("GET", &format!("/api/chat/{}", request.chat_id));
        task["id"] = json!(request.chat_id);
        task["durable_goal"] = json!(goal);
        task["durable_goal_authorized"] = json!(true);
        task["goal_saved"] = json!(true);
        if brief_error {
            task["goal_brief_error"] = json!(
                "The Core goal is saved; its TASK.md projection could not be refreshed safely"
            );
        }
        (200, task)
    }
    fn edit_goal(&self, request: &GoalRequest) -> Result<(GoalRecord, bool), Reply> {
        let (chat, core) = self.selected_chat(&request.chat_id)?;
        if chat.state != RecordState::Active {
            return Err(fail(
                409,
                "Restore this saved chat before changing its goal",
            ));
        }
        let ingress = self
            .chat_ingress()
            .ok_or_else(|| fail(503, "The complete native runtime is not attached"))?;
        if ingress
            .coordinator
            .snapshot(&chat)
            .map_err(|_| fail(409, "Saved worker could not be observed"))?
            .is_some_and(|s| {
                s.preparing
                    || s.thread.is_some_and(|t| {
                        matches!(
                            t.thread_state,
                            crate::native_chat_dispatch::ThreadState::Starting
                                | crate::native_chat_dispatch::ThreadState::Running
                        )
                    })
            })
        {
            return Err(fail(
                409,
                "Stop this chat or wait for its worker to finish before changing its durable goal",
            ));
        }
        if chat.core_binding.is_none()
            || !core
                .try_exists()
                .map_err(|_| fail(409, "Saved Core task is unavailable"))?
        {
            return Err(fail(
                409,
                "Send this chat's first prompt before editing its goal, or choose Create goal when sending that prompt",
            ));
        }
        let root = self
            .registry
            .lock()
            .map_err(|_| fail(503, "Saved chat registry is unavailable"))?
            .chat_resource_root(&chat.id)
            .map_err(|_| fail(409, "Saved chat custody is unavailable"))?;
        if pending_owner_input(&root, &chat)? {
            return Err(fail(
                409,
                "Settle or remove queued owner prompts before changing this goal",
            ));
        }
        ingress.coordinator.with_inactive_control(&chat,||self.edit_goal_stopped(request,&chat,&core,&root))
            .map_err(|_|fail(409,"Stop this chat or wait for its worker to finish before changing its durable goal"))?
    }
    fn edit_goal_stopped(
        &self,
        request: &GoalRequest,
        chat: &ChatRecord,
        core: &Path,
        root: &Path,
    ) -> Result<(GoalRecord, bool), Reply> {
        let (binding, mut checkpoint) = crate::owner_intent::retained_goal_context(&core, &chat)
            .map_err(|_| fail(409, "Saved Core goal authority could not be verified"))?;
        let scope = chat
            .core_binding
            .as_ref()
            .and_then(|b| b.session.as_ref())
            .ok_or_else(|| fail(409, "Saved task scope is unavailable"))?;
        if scope.plan_id != checkpoint.plan_id || scope.plan_revision != checkpoint.plan_revision {
            return Err(fail(
                409,
                "Reconcile this chat's current Core checkpoint before editing its goal",
            ));
        }
        let evidence = EvidenceStore::open_existing(core.join("evidence"), 32 * 1024 * 1024)
            .map_err(|_| fail(409, "Saved Core evidence could not be verified"))?;
        let sessions = core.join("workflow/agent-sessions");
        let _session_root = Root::open(&sessions)
            .map_err(|_| fail(409, "Saved Core session custody is unavailable"))?;
        let session = CumulativeAgentSessionStore::open(&sessions)
            .map_err(|_| fail(409, "Saved Core session custody is unavailable"))?
            .load(&evidence, scope)
            .map_err(|_| fail(409, "Saved Core session could not be verified"))?;
        if session
            .as_ref()
            .is_some_and(|s| s.record.pending_turn.is_some())
        {
            return Err(fail(
                409,
                "Reconcile the retained pending model turn before changing this goal",
            ));
        }
        if let Some(session) = &session {
            checkpoint.session_revision = Some(session.record.revision);
            checkpoint.session_evidence_sha256 = Some(session.evidence_sha256);
        }
        let saved = crate::native_chat_worker::read_retained_status(&root, &evidence, &chat)
            .map_err(|_| fail(409, "Saved worker evidence could not be verified"))?;
        if session.is_some() && saved.is_none() {
            return Err(fail(
                409,
                "The saved worker boundary must be reconciled before editing its goal",
            ));
        }
        if saved.as_ref().is_some_and(|s| {
            s.checkpoint
                .as_ref()
                .is_none_or(|c| !c.checkpoint.open_external_handles.is_empty())
        }) {
            return Err(fail(
                409,
                "Reconcile the worker's external handles before editing this goal",
            ));
        }
        crate::owner_intent::reconcile_pending_goal_edit(core,root,chat).map_err(|_|fail(409,"A saved owner goal edit needs reconciliation at its original settled task boundary"))?;
        let path = core.join("workflow/goal-control.db");
        if path
            .try_exists()
            .map_err(|_| fail(409, "Saved goal custody is unavailable"))?
        {
            let existing = GoalControlStore::open_existing(&path)
                .map_err(|_| fail(409, "Saved goal custody could not be verified"))?;
            existing
                .verify()
                .map_err(|_| fail(409, "Saved goal history could not be verified"))?;
            if let Some(goal) = existing
                .load(&binding)
                .map_err(|_| fail(409, "Saved goal integrity could not be verified"))?
                && goal.objective == request.objective.trim()
                && goal.completion_criteria == request.completion_criteria
                && existing
                    .owner_edit_receipt(&goal)
                    .map_err(|_| fail(409, "Saved owner goal receipt could not be verified"))?
                    .is_some()
            {
                crate::owner_intent::retain_owner_goal_edit(root,chat,&existing,&goal).map_err(|_|fail(409,"The Core goal is saved; retry this same goal to retain its owner continuation safely"))?;
                let brief_error = sync_goal_brief(&root, &goal).is_err();
                return Ok((goal, brief_error));
            }
        }
        let arguments = json!({"objective":request.objective,"completion_criteria":request.completion_criteria});
        let tool = format!("goal.{}", request.action);
        let operation = GoalOperation::parse(&tool, arguments.clone())
            .map_err(|_| fail(422, "Invalid durable goal fields"))?;
        let call = GoalCallIdentity {
            model_turn_id: None,
            requested_at_ms: None,
            call_id: MessageId::new(),
            tool,
            arguments_sha256: Sha256Digest::hash(
                &serde_json::to_vec(&arguments)
                    .map_err(|_| fail(422, "Invalid durable goal fields"))?,
            ),
        };
        let _ = operation; // strict typed parsing precedes durable acceptance
        crate::owner_intent::retain_owner_goal_intent(
            root,
            chat,
            &binding,
            &checkpoint,
            &call,
            arguments,
            jiff::Timestamp::now().as_millisecond(),
        )
        .map_err(|_| {
            fail(
                409,
                "The owner goal intent could not be accepted safely; Core state was preserved",
            )
        })?;
        let goal=crate::owner_intent::reconcile_pending_goal_edit(core,root,chat).map_err(|_|fail(409,"The owner goal edit is retained for exact resume recovery; its Core state and receipt were preserved"))?.ok_or_else(||fail(409,"Saved owner goal intent is unavailable"))?;
        let brief_error = sync_goal_brief(&root, &goal).is_err();
        Ok((goal, brief_error))
    }
}
fn budget_projection(budget: &NativeHostThinkingBudget) -> Value {
    json!({"percentages":budget.percentages,"revision":budget.revision,"identity":budget.identity(),"source":"desktop_owner","saved":true,"applies":"fresh ordinary model turns; prepared requests and compaction unchanged"})
}

#[cfg(test)]
#[path = "native_chat_settings_ui.rs"]
mod tests;
