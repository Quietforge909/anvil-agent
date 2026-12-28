//! Authenticated owner ingress. The FIFO and Core retain work; HTTP only
//! accepts owner data and signals the one application-owned chat worker.
use super::OwnerApi;
#[path="chat_activation.rs"]
mod activation;
use crate::{
    native_chat_coordinator::{NativeChatCoordinator, NativeChatLaunchReservation, NativeChatWorkerStartRequest},
    native_chat_session::NativeFirstOwnerMessage,
    native_prompt_inbox::{
        accepted_owner_prompt, enqueue_owner_received, first_eligible_owner_prompt,
    },
    owner_ui_registry::{
        ChatPreferences, ChatRecord, ModelProfileReference, NewChat, OwnerAccessMode,
        OwnerThinkingEffort, RecordState, RegistryError, SelectTarget,
    },
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{io, path::PathBuf, sync::Arc};

/// Set by trusted desktop startup after selecting and verifying the complete
/// runtime. No browser request can supply a recipe, state root, or factory.
pub struct NativeChatIngressBinding {
    pub coordinator: Arc<NativeChatCoordinator>,
    pub initial_agent_id: String,
    pub initial_model: ModelProfileReference,
    pub general_working_directory: PathBuf,
    pub owner_iana_zone: String,
    pub initial_access: OwnerAccessMode,
    pub initial_thinking: OwnerThinkingEffort,
    pub connection_id: String,
    pub owner_library: Option<super::NativeOwnerLibraryBinding>,
    pub runtime_roster: Option<Arc<super::NativeOwnerRuntimeRoster>>,
}
type OwnerControlResult = Result<
    (
        String,
        Value,
        Option<(ChatRecord, PathBuf, NativeChatLaunchReservation)>,
    ),
    (u16, Value),
>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageRequest {
    chat_id: String,
    id: String,
    request_id: Option<String>,
    action: Option<String>,
    name: Option<String>,
    project: Option<String>,
    project_id: Option<String>,
    execution_host_id: Option<String>,
    text: String,
    #[serde(default)]
    create_goal: bool,
    thinking_effort: Option<OwnerThinkingEffort>,
    #[serde(default)]
    attachments: Vec<String>,
    connection_id: Option<String>,
    agent_id: Option<String>,
    #[serde(default)]
    resume: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChatCommand {
    chat_id: String,
}
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum QueueCommand {
    List {
        chat_id: String,
    },
    Edit {
        chat_id: String,
        id: String,
        revision: i64,
        text: String,
    },
    Remove {
        chat_id: String,
        id: String,
        revision: i64,
    },
    Clear {
        chat_id: String,
    },
}
impl QueueCommand {
    fn chat_id(&self) -> &str {
        match self {
            Self::List { chat_id }
            | Self::Edit { chat_id, .. }
            | Self::Remove { chat_id, .. }
            | Self::Clear { chat_id } => chat_id,
        }
    }
}

impl OwnerApi {
    pub(in crate::service) fn attach_chat_ingress(
        &self,
        binding: NativeChatIngressBinding,
    ) -> io::Result<()> {
        if binding.coordinator.host_id() != self.host_id
            || binding.coordinator.desktop_state_root().canonicalize()? != self.platform_root
            || binding.initial_agent_id.is_empty()
            || binding.initial_agent_id.len() > 8
            || binding.initial_agent_id.chars().any(char::is_control)
            || binding.connection_id.is_empty()
            || binding.connection_id.chars().any(char::is_control)
            || binding.initial_model.manifest_sha256.is_none()
            || binding.initial_model.context_tokens == 0
            || jiff::tz::TimeZone::get(&binding.owner_iana_zone).is_err()
        {
            return Err(io::Error::other(
                "Select the exact native desktop and retained runtime binding",
            ));
        }
        local_ai_host::filesystem::Root::open(&binding.general_working_directory)
            .map_err(io::Error::other)?;
        if let Some(roster)=&binding.runtime_roster {
            if roster.default_agent_id!=binding.initial_agent_id
                || binding.startup_configured_agent(&binding.initial_agent_id)!=Some((binding.initial_model.clone(),binding.connection_id.clone()))
                || roster.agents.iter().any(|(id,agent)|id!=&agent.agent_id) {
                return Err(io::Error::other("Native startup roster differs from its verified default selection"));
            }
        }
        let mut slot = self
            .ingress
            .lock()
            .map_err(|_| io::Error::other("Chat ingress unavailable"))?;
        if slot.is_some() {
            return Err(io::Error::other("Chat ingress already attached"));
        }
        if let Some(library) = binding.owner_library.clone() {
            self.attach_library(library)?;
        }
        *slot = Some(Arc::new(binding));
        Ok(())
    }
    pub(in crate::service) fn chat_ingress(&self) -> Option<Arc<NativeChatIngressBinding>> {
        self.ingress.lock().ok().and_then(|slot| slot.clone())
    }

    /// Copies only the actual worker's verified Core binding into sidebar
    /// metadata. Reads never infer a new task, restart, or admit queued work.
    pub(super) fn refresh_worker_projection(&self, id: &str) -> io::Result<()> {
        let Some(ingress) = self.chat_ingress() else {
            return Ok(());
        };
        let (chat, _) = self
            .selected_chat(id)
            .map_err(|_| io::Error::other("Unknown chat"))?;
        let Some(handle) = ingress.coordinator.handle(&chat)? else {
            return Ok(());
        };
        let status = handle.snapshot();
        if let Some(binding) = status.core_binding {
            let mut registry = self
                .registry
                .lock()
                .map_err(|_| io::Error::other("Owner registry unavailable"))?;
            let current = registry.chat(id).map_err(io::Error::other)?;
            if current.state == RecordState::Deleted {
                return Ok(());
            }
            if current.core_binding.as_ref() != Some(&binding) {
                registry
                    .bind_existing_core(id, current.revision, binding)
                    .map_err(io::Error::other)?;
            }
        }
        if let Some(activity) = handle.activity() {
            self.register_activity(id, activity)?;
        }
        Ok(())
    }

    pub(super) fn apply_worker_projection(&self, chat: &ChatRecord, result: &mut Value) {
        let Some(ingress) = self.chat_ingress() else {
            return;
        };
        let configured=ingress.retained_pinned_chat_agent(chat);
        result["native_agent_selection"]=json!({"id":chat.agent_id,"model":chat.model,
            "chat_revision":chat.revision,
            "configured":configured.as_ref().is_some_and(|(model,_)|chat.model.as_ref()==Some(model)),
            "connection_id":configured.as_ref().map(|(_,connection)|connection)});
        if let Ok(Some(selection))=ingress.coordinator.retained_chat_model_selection(chat) {
            result["native_agent_selection"]["variant_id"]=json!(selection.variant.identity().ok());
            result["native_agent_selection"]["execution_agent_id"]=json!(selection.variant.source_agent_id);
            result["native_agent_selection"]["selection_revision"]=json!(selection.revision);
        }
        if let Ok(Some(pending))=crate::native_chat_startup::pending_native_model_takeover(&self.platform_root,chat) {
            result["native_model_takeover"]=json!({"request_id":pending.request_id,"phase":pending.phase,"variant_id":pending.after.variant.identity().ok()});
        }
        let Ok(handle) = ingress.coordinator.handle(chat) else {
            return;
        };
        let live = handle.as_ref().is_some_and(|h| {
            matches!(
                h.control.snapshot().thread_state,
                crate::native_chat_dispatch::ThreadState::Starting
                    | crate::native_chat_dispatch::ThreadState::Running
            )
        });
        result["can_send"] = json!(chat.state == RecordState::Active);
        result["attachments_available"] = json!(chat.state == RecordState::Active);
        result["can_queue"] =
            json!(chat.state == RecordState::Active && chat.core_binding.is_some());
        result["can_resume"] =
            json!(!live && chat.state == RecordState::Active && chat.core_binding.is_some());
        result["can_stop"] = json!(live);
        result["worker_attached"] = json!(handle.is_some());
        result["active"] = json!(live);
        result["error"] = Value::Null;
        result["phase"] = json!(if live { "working" } else { "stopped" });
        if let Some(handle) = handle {
            let status = handle.snapshot();
            result["active"] = json!(
                live && matches!(
                    status.phase,
                    crate::native_chat_worker::NativeWorkerPhase::Preparing
                        | crate::native_chat_worker::NativeWorkerPhase::Working
                        | crate::native_chat_worker::NativeWorkerPhase::Recovering
                )
            );
            result["phase"] = json!(match status.phase {
                crate::native_chat_worker::NativeWorkerPhase::WaitingOwner => "idle",
                crate::native_chat_worker::NativeWorkerPhase::WaitingGoal => "waiting",
                crate::native_chat_worker::NativeWorkerPhase::GoalTerminal => "completed",
                crate::native_chat_worker::NativeWorkerPhase::Stopped
                | crate::native_chat_worker::NativeWorkerPhase::ReconfigureReady => if status.idle_yielded {"idle"}else{"stopped"},
                crate::native_chat_worker::NativeWorkerPhase::RecoverableFailure
                | crate::native_chat_worker::NativeWorkerPhase::NeedsReconciliation => "failed",
                _ => "working",
            });
            result["error"] = json!(status.error);
            result["native_worker"] = serde_json::to_value(status).unwrap_or(Value::Null);
            result["worker_thread"] =
                serde_json::to_value(handle.control.snapshot()).unwrap_or(Value::Null);
        }
        if let Ok(Some(launch)) = ingress.coordinator.snapshot(chat) {
            #[cfg(windows)]
            if launch.stop_requested {
                if let Some(receipt)=self.owned_job_stop_observation(chat) {
                    if receipt["complete"]!=true && receipt["requested"]!=true && receipt["superseded"]!=true && result["error"].is_null() {
                        result["error"]=json!("Owned background-job cancellation needs reconciliation; saved evidence was preserved.");
                    }
                    result["owned_jobs_cleanup"]=receipt;
                }
            }
            result["native_launch_preparing"] = json!(launch.preparing);
            if launch.preparing {
                result["phase"] = json!("preparing");
                result["can_stop"] = json!(true);
            } else if launch.last_start_error.is_some() {
                result["startup_reason"]=serde_json::to_value(&launch.startup_reason).unwrap_or(Value::Null);
                result["phase"]=json!(if launch.startup_reason.as_ref().is_some_and(|r|r.retryable){"waiting_agent"}else{"needs_reconciliation"});
                result["error"]=json!(launch.startup_reason.as_ref().map(|r|r.message));
                result["startup_detail"]=json!(&launch.last_start_error);
                result["error"]=json!(format!("{} {}", launch.startup_reason.as_ref().map_or("Worker startup failed.",|r|r.message), launch.last_start_error.as_deref().unwrap_or_default()));
            }
            if launch.stop_requested {
                result["can_send"] = json!(false);
                if live || launch.preparing {
                    result["phase"] = json!("stopping");
                    result["can_stop"] = json!(false);
                }
            }
        }
        if !live && chat.core_binding.is_some() && result["native_worker"]["idle_yielded"]!=true {
            result["can_send"] = json!(false);
        }
        if let Ok(registry) = self.registry.lock() {
            if let Ok(root) = registry.chat_resource_root(&chat.id) {
                match crate::native_attachments::AttachmentStore::pending_for(&root,chat) {
                    Ok(files)=>result["pending_attachments"]=json!(files),
                    Err(_)=>result["attachments_error"]=json!("Saved attachment drafts could not be verified; their files were preserved"),
                }
                let db = root.join("owner-prompts.sqlite");
                if db.exists() {
                    if let Ok(queue) = crate::chat_queue::execute(
                        &db,
                        &serde_json::to_vec(&json!({"action":"list","chat_id":chat.id})).unwrap(),
                    ) {
                        result["prompt_queue"] = queue["items"].clone();
                        if !live
                            && chat.state == RecordState::Active
                            && queue["items"]
                                .as_array()
                                .is_some_and(|items| !items.is_empty())
                        {
                            result["can_resume"] = json!(true);
                        }
                    } else {
                        result["prompt_queue_error"] =
                            json!("Saved prompts are unavailable; nothing was discarded");
                    }
                } else {
                    result["prompt_queue"] = json!([]);
                }
            }
        }
        self.project_pending_activation(chat, result);
    }

    pub(in crate::service) fn chat_control(
        &self,
        method: &str,
        route: &str,
        body: &[u8],
    ) -> (u16, Value) {
        self.chat_control_guarded(method,route,body,||Ok(()))
    }

    /// Trusted peer decisions join ordinary owner ingress at the same boundary.
    /// The guard has no browser-supplied code and runs before any accepted effect.
    pub(in crate::service) fn chat_control_guarded(
        &self,
        method: &str,
        route: &str,
        body: &[u8],
        guard: impl FnOnce()->Result<(),(u16,Value)>,
    ) -> (u16, Value) {
        if method != "POST" {
            return (405, json!({"error":"Use POST for chat controls"}));
        }
        let Some(binding) = self.chat_ingress() else {
            return (
                503,
                json!({"error":"The complete native chat runtime is not attached"}),
            );
        };
        // Acceptance, launch reservation and Stop share this short metadata
        // boundary. Profile preparation and all execution happen after it.
        let result = {
            let Ok(_gate) = self.ingress_gate.lock() else {
                return (503, json!({"error":"Chat lifecycle unavailable"}));
            };
            if let Err(error)=guard(){return error;}
            if matches!(route, "/api/messages" | "/api/prompt-queue") {
                let action = serde_json::from_slice::<Value>(body)
                    .ok()
                    .and_then(|v| v.get("action").and_then(Value::as_str).map(str::to_owned));
                if route == "/api/messages" || action.as_deref() == Some("add") {
                    self.accept_message(&binding, route == "/api/prompt-queue", body)
                } else {
                    self.edit_queue(body)
                }
            } else {
                self.worker_command(&binding, route, body)
            }
        };
        match result {
            Ok((id, mut accepted, launch)) => {
                if matches!(route,"/api/stop"|"/api/pause") {
                    let cutoff=accepted.as_object_mut().and_then(|v|v.remove("native_stop_fence")).and_then(|v|serde_json::from_value::<crate::native_chat_coordinator::NativeChatControlToken>(v).ok());
                    if let Some(activation)=self.agent_activation_service() {
                        if let Some(cutoff)=cutoff {
                            if activation.cancel_owner_starts_before(&id,&cutoff).is_err() {return (503,json!({"error":"Worker stopped; deferred launch cancellation needs reconciliation"}));}
                        }
                    }
                }
                #[cfg(windows)]
                if route=="/api/stop" {
                    match self.stop_owned_chat_jobs(&id) {
                        Ok(receipt)=>{
                            if receipt["complete"]!=true && receipt["superseded"]!=true && receipt["requested"]!=true {
                                accepted["error"]=json!("Agent stopped; owned background-job cancellation needs reconciliation. No command was replayed.");
                            }
                            accepted["owned_jobs_cleanup"]=receipt;
                        },
                        Err(error)=>{
                            accepted["error"]=json!("Agent stopped; owned background-job cancellation could not be confirmed.");
                            accepted["owned_jobs_cleanup"]=json!({"complete":false,"error":error.to_string()});
                        },
                    }
                }
                // The lifecycle gate has been released. The coordinator owns
                // per-chat launch registration; unrelated chats remain usable.
                if let Some((chat, root, reservation)) = launch {
                    if let Err(error) = self.start_retained(&binding, &chat, &root, reservation)
                    {
                        let waiting_for_agent = crate::native_chat_coordinator::is_agent_busy(&error);
                        if !waiting_for_agent || accepted["accepted"] != true {
                            eprintln!("Native worker startup failed for {id}: {error}");
                            if accepted["accepted"] != true {
                                return (
                                    409,
                                    json!({"error":"The retained native worker could not resume; its files and pending effects remain saved"}),
                                );
                            }
                            accepted["worker_start_error"] = json!(
                                "Prompt saved; the native worker needs recovery before it can continue"
                            );
                            accepted["error"] = accepted["worker_start_error"].clone();
                        }
                    }
                }
                let (status, mut snapshot) = self.chat_read("GET", &format!("/api/chat/{id}"));
                if status != 200 {
                    snapshot = json!({"id":id,"native_desktop":true,"history_pending":true});
                    if let Ok((chat, _)) = self.selected_chat(&id) {
                        self.apply_worker_projection(&chat, &mut snapshot);
                    }
                }
                if let (Some(target), Some(source)) =
                    (snapshot.as_object_mut(), accepted.as_object_mut())
                {
                    target.extend(std::mem::take(source));
                }
                (200, snapshot)
            }
            Err(error) => error,
        }
    }

    fn accept_message(
        &self,
        binding: &NativeChatIngressBinding,
        queued: bool,
        body: &[u8],
    ) -> OwnerControlResult {
        let request: MessageRequest =
            serde_json::from_slice(body).map_err(|_| bad("Invalid message request"))?;
        if request.action.as_deref().is_some_and(|v| v != "add")
            || request
                .request_id
                .as_ref()
                .is_some_and(|v| v != &request.id)
            || request
                .execution_host_id
                .as_ref()
                .is_some_and(|v| v != &self.host_id)
            || request.text.trim().is_empty()
            || request.text.len() > 32000
            || request.text.contains('\0')
        {
            return Err(bad(
                "Message identity, execution host, or text does not match this chat",
            ));
        }
        if request.attachments.len()>crate::native_attachments::MAX_CHAT_FILES {
            return Err(bad("A message can reference up to 32 chat attachments"));
        }
        let mut unique=std::collections::BTreeSet::new();
        for id in &request.attachments {
            canonical(id)?;
            if !unique.insert(id) {return Err(bad("Reference each attachment only once"));}
        }
        canonical(&request.chat_id)?;
        canonical(&request.id)?;
        if !request.attachments.is_empty() && self.selected_chat(&request.chat_id).is_err() {
            return Err((409,json!({"error":"Upload files into this saved chat before sending"})));
        }
        let at = jiff::Timestamp::now().as_millisecond();
        // A bootstrap can already have committed while the UI has not polled.
        // Never use projection lag as authority to create another durable goal.
        if self.selected_chat(&request.chat_id).is_ok() {
            self.refresh_worker_projection(&request.chat_id)
                .map_err(|_| unavailable())?;
        }
        let mut registry = self.registry.lock().map_err(|_| unavailable())?;
        let mut chat = match registry.chat(&request.chat_id) {
            Ok(chat) => chat,
            Err(RegistryError::NotFound) if !queued => {
                let agent = request
                    .agent_id
                    .as_deref()
                    .unwrap_or(&binding.initial_agent_id);
                let (model,connection)=binding.new_chat_agent(agent).ok_or_else(||bad("Select a configured native agent"))?;
                if request.connection_id.as_ref().is_some_and(|id|id!=&connection){return Err(bad("Selected agent belongs to another configured connection"));}
                let target = match request.project_id.as_ref() {
                    Some(id) => SelectTarget::Project(id.clone()),
                    None if request.project.as_deref().is_none_or(|p| p == "General") => {
                        SelectTarget::General(binding.general_working_directory.clone())
                    }
                    None => return Err(bad("Select a registered native project before sending")),
                };
                let name = chat_label(request.name.as_deref().unwrap_or(&request.text));
                registry
                    .create_chat(NewChat {
                        id: request.chat_id.clone(),
                        name,
                        host_id: self.host_id.clone(),
                        agent_id: agent.into(),
                        target,
                        conversation_id: None,
                        model: Some(model),
                        created_ms: at,
                    })
                    .map_err(|_| bad("Could not create the selected native chat"))?
            }
            Err(_) => return Err((404, json!({"error":"Chat unavailable"}))),
        };
        if chat.state != RecordState::Active || chat.host_id != self.host_id
            || request.agent_id.as_ref().is_some_and(|a| a != &chat.agent_id)
            || request.project_id.as_ref().is_some_and(|p| !matches!(&chat.target, crate::owner_ui_registry::ChatTarget::Project { project_id,.. } if project_id == p)) {
            return Err((409,json!({"error":"The saved chat remains pinned to its original execution host and project"})));
        }
        if chat.model.is_none() && chat.core_binding.is_none() {
            let (model,connection)=binding.new_chat_agent(&chat.agent_id).ok_or_else(||bad("Select a configured native model for this new chat"))?;
            if request.connection_id.as_ref().is_some_and(|id|id!=&connection){return Err(bad("The new chat belongs to another selected model connection"));}
            chat=registry.set_chat_model(&chat.id,chat.revision,&chat.agent_id,model).map_err(|_|bad("Could not retain the new chat's exact selected model"))?;
        }
        if request.connection_id.as_ref().is_some_and(|id|binding.pinned_chat_agent(&chat).is_none_or(|(_,connection)|id!=&connection)) {
            return Err(bad("The saved agent belongs to another configured connection"));
        }
        if queued && chat.core_binding.is_none() {
            return Err((
                409,
                json!({"error":"Send the first message before queuing follow-ups"}),
            ));
        }
        let root = registry
            .chat_resource_root(&chat.id)
            .map_err(|_| unavailable())?;
        prepare_chat_root(&self.platform_root, &root).map_err(|_| unavailable())?;
        let queue_db = root.join("owner-prompts.sqlite");
        let original =
            accepted_owner_prompt(&root, &chat, &request.id).map_err(|_| unavailable())?;
        let retained_first =
            first_eligible_owner_prompt(&queue_db, &root, &chat).map_err(|_| unavailable())?;
        if request.create_goal
            && original.is_none()
            && (chat.core_binding.is_some() || retained_first.is_some())
        {
            return Err((
                409,
                json!({"error":"Create a durable goal explicitly; this follow-up was not accepted as a new goal"}),
            ));
        }
        let thinking = chat
            .preferences
            .as_ref()
            .and_then(|p| p.thinking_effort)
            .unwrap_or(binding.initial_thinking);
        let prompt_thinking = match request.thinking_effort {
            Some(effort) => json!(effort),
            None => original
                .as_ref()
                .map_or_else(|| json!(thinking), |old| json!(old.prompt.thinking_effort)),
        };
        let prompt =
            json!({"text":request.text,"thinking_effort":prompt_thinking,"attachments":request.attachments});
        if original.as_ref().is_some_and(|old|serde_json::to_value(&old.prompt).ok().as_ref()!=Some(&prompt)
            || old.durable_authorized!=request.create_goal) {
            return Err((409,json!({"error":"This request ID already belongs to its original prompt and files"})));
        }
        if !request.attachments.is_empty() {
            let mut uploads=crate::native_attachments::AttachmentStore::open(&root,&chat)
                .map_err(|_|(409,json!({"error":"This chat's uploaded files could not be verified"})))?;
            // Validate every selected input before pinning or materializing any.
            for id in &request.attachments {uploads.get(id).map_err(|_|(409,json!({"error":"An attached file is missing, removed or changed; refresh your draft"})))?;}
            for id in &request.attachments {uploads.publish(&request.id,id).map_err(|_|(409,json!({"error":"Attachment publication was interrupted; retry this same request"})))?;}
            registry.register_resource(&chat.id,crate::owner_ui_registry::OwnedChatResource{
                kind:crate::owner_ui_registry::OwnedResourceKind::Attachments,path:root.join("owner-inputs/attachments")}).map_err(|_|unavailable())?;
        }
        if chat.core_binding.is_some() && original.is_none() {
            crate::owner_intent::publish_pending_goal_edit(&root.join("core"),&root,&chat)
                .map_err(|_|(409,json!({"error":"The saved goal edit must be reconciled before accepting a later prompt; its receipt and history were preserved"})))?;
        }
        enqueue_owner_received(&queue_db, &root, &chat, &request.id, prompt, at, request.create_goal).map_err(|_| (409,json!({"error":"This prompt could not be saved with its original request identity"})))?;
        let accepted = accepted_owner_prompt(&root, &chat, &request.id)
            .map_err(|_| unavailable())?
            .ok_or_else(unavailable)?;
        if original.is_none() && retained_first.is_none() && chat.core_binding.is_none()
            && chat.name=="New chat" {
            let name=chat_label(request.name.as_deref().filter(|name| !name.trim().is_empty() && *name!="New chat").unwrap_or(&request.text));
            chat=registry.rename_chat(&chat.id,chat.revision,&name).map_err(|_|unavailable())?;
        }
        // The worker applies each admitted follow-up's thinking choice at its
        // safe boundary. Only an initial choice sets bootstrap preferences.
        if chat.preferences.is_none() || (chat.core_binding.is_none() && retained_first.is_none()) {
            let selected = accepted
                .prompt
                .thinking_effort
                .as_ref()
                .map(|effort| serde_json::from_value::<OwnerThinkingEffort>(json!(effort)))
                .transpose()
                .map_err(|_| unavailable())?
                .unwrap_or(thinking);
            chat = registry
                .set_chat_preferences(
                    &chat.id,
                    chat.revision,
                    Some(ChatPreferences {
                        access: Some(
                            chat.preferences
                                .as_ref()
                                .and_then(|p| p.access)
                                .unwrap_or(binding.initial_access),
                        ),
                        thinking_effort: Some(selected),
                    }),
                )
                .map_err(|_| unavailable())?;
        }
        chat = registry
            .record_user_send(&chat.id, &request.id, accepted.accepted_at_ms)
            .map_err(|_| unavailable())?;
        drop(registry);
        let live = binding
            .coordinator
            .handle(&chat)
            .map_err(|_| unavailable())?;
        let mut running = live.as_ref().is_some_and(|h| {
            matches!(
                h.control.snapshot().thread_state,
                crate::native_chat_dispatch::ThreadState::Starting
                    | crate::native_chat_dispatch::ThreadState::Running
            )
        });
        let mut response =
            json!({"accepted":true,"request_id":request.id,"agent_id":chat.agent_id});
        let yielding=running && live.as_ref().is_some_and(|h|!h.wake_for_delivery());
        if yielding {running=false;}
        let stopped=binding.coordinator.snapshot(&chat).map_err(|_|unavailable())?.is_some_and(|s|s.stop_requested);
        let was_yielded=live.as_ref().is_some_and(|h|h.snapshot().idle_yielded);
        // Explicit Stop remains authoritative even if it raced a committed
        // cooperative yield. Only owner Resume may supersede that Stop fence.
        let needs_resume = !running && (stopped || (!yielding && !was_yielded && chat.core_binding.is_some()));
        let launch = if !running && (!queued || request.resume || yielding) && (!needs_resume || request.resume)
        {
            Some((
                chat.clone(),
                root,
                binding
                    .coordinator
                    .reserve_start(&chat)
                    .map_err(|_| unavailable())?,
            ))
        } else {
            if needs_resume && !queued && !request.resume {
                response["error"] =
                    json!("Prompt saved in this stopped chat. Resume explicitly to continue.");
            }
            None
        };
        Ok((chat.id, response, launch))
    }

    pub(super) fn start_retained(
        &self,
        binding: &NativeChatIngressBinding,
        chat: &ChatRecord,
        root: &std::path::Path,
        reservation: NativeChatLaunchReservation,
    ) -> io::Result<()> {
        if self.defer_registered_owner_start(binding, chat, root, &reservation)? { return Ok(()); }
        self.start_retained_ready(binding, chat, root, reservation)
    }
    pub(super) fn start_retained_ready(
        &self,
        binding: &NativeChatIngressBinding,
        chat: &ChatRecord,
        root: &std::path::Path,
        reservation: NativeChatLaunchReservation,
    ) -> io::Result<()> {
        let request=self.prepare_retained_ready(binding,chat,root,&reservation)?;
        self.start_prepared_retained(binding,reservation,request)
    }
    pub(super) fn prepare_retained_ready(
        &self,binding:&NativeChatIngressBinding,chat:&ChatRecord,root:&std::path::Path,reservation:&NativeChatLaunchReservation,
    )->io::Result<NativeChatWorkerStartRequest> {
        self.device_chat_resume_allowed(&chat.id)?;
        let queue = root.join("owner-prompts.sqlite");
        let original = first_eligible_owner_prompt(&queue, root, chat).map_err(io::Error::other)?;
        let first = original.as_ref().map(|p| NativeFirstOwnerMessage {
            request_id: p.client_request_id.clone(),
            text: p.prompt.text.clone(),
            received_at_ms: p.accepted_at_ms,
            owner_iana_zone: binding.owner_iana_zone.clone(),
            durable_authorized: p.durable_authorized,
        });
        let request = NativeChatWorkerStartRequest {
            chat: chat.clone(),
            first_message: first.clone(),
            initial_request_id: original.as_ref().map(|p| p.client_request_id.clone()),
            queue_database: queue.clone(),
        };
        binding.coordinator.prepare_owner_start(
            reservation,
            &request,
            self.new_solo_mail_allowed(&chat.id)?,
        )?;
        Ok(request)
    }
    pub(super) fn start_prepared_retained(&self,binding:&NativeChatIngressBinding,reservation:NativeChatLaunchReservation,request:NativeChatWorkerStartRequest)->io::Result<()> {
        self.device_chat_resume_allowed(&request.chat.id)?;
        binding.coordinator.start_reserved(reservation,&request.chat,request.first_message,request.initial_request_id,request.queue_database)?;
        Ok(())
    }
    fn new_solo_mail_allowed(&self, chat_id: &str) -> io::Result<bool> {
        let folder = self.control_root.join("teams");
        let database = folder.join("teams.sqlite3");
        if !database.try_exists()? {
            return Ok(true);
        }
        let directory = local_ai_host::filesystem::Root::open(&folder).map_err(io::Error::other)?;
        if directory.path() != folder || !local_ai_host::private_fs::is_owner_private(&database)? {
            return Err(io::Error::other("Saved team custody changed; no private chat mail route was created"));
        }
        directory.open_read("teams.sqlite3").map_err(io::Error::other)?;
        let saved = crate::teams::execute(&database, br#"{"action":"list"}"#).map_err(|error|io::Error::other(error.to_string()))?;
        let teams = saved["teams"].as_array().ok_or_else(||io::Error::other("Saved team membership is unavailable"))?;
        for team in teams {
            let members = team["members"].as_array().ok_or_else(||io::Error::other("Saved team participants are unavailable"))?;
            for member in members {
                let member_chat = member["chat_id"].as_str().ok_or_else(||io::Error::other("Saved team chat identity is unavailable"))?;
                if member_chat == chat_id { return Ok(false); }
            }
        }
        Ok(true)
    }
    fn worker_command(
        &self,
        binding: &NativeChatIngressBinding,
        route: &str,
        body: &[u8],
    ) -> OwnerControlResult {
        let request: ChatCommand =
            serde_json::from_slice(body).map_err(|_| bad("Invalid chat command"))?;
        let (chat, _) = self.selected_chat(&request.chat_id)?;
        if chat.state != RecordState::Active {
            return Err((
                409,
                json!({"error":"Restore this saved chat before running it"}),
            ));
        }
        match route {
            "/api/stop" | "/api/pause" => {
                // A reboot can leave durable activation waiters without an
                // in-memory coordinator slot. Retain an inactive Stop scope
                // before taking its cutoff; this does not prepare a worker.
                binding.coordinator.capture_control_token(&chat).map_err(|_|unavailable())?;
                binding.coordinator.stop(&chat).map_err(|_| unavailable())?;
                let fence=binding.coordinator.stop_control_token(&chat).map_err(|_|unavailable())?;
                return Ok((chat.id,json!({"native_stop_fence":fence}),None));
            }
            "/api/resume" => {
                let root = self
                    .registry
                    .lock()
                    .map_err(|_| unavailable())?
                    .chat_resource_root(&chat.id)
                    .map_err(|_| unavailable())?;
                crate::owner_intent::publish_pending_goal_edit(&root.join("core"),&root,&chat)
                    .map_err(|_|(409,json!({"error":"The saved goal edit must be reconciled before resuming; its receipt and history were preserved"})))?;
                let reservation = binding
                    .coordinator
                    .reserve_start(&chat)
                    .map_err(|_| unavailable())?;
                return Ok((
                    chat.id.clone(),
                    json!({"resume_requested":true}),
                    Some((chat, root, reservation)),
                ));
            }
            _ => return Err((404, json!({"error":"Unknown chat command"}))),
        }
        Ok((chat.id, json!({}), None))
    }
    fn edit_queue(&self, body: &[u8]) -> OwnerControlResult {
        let request: QueueCommand =
            serde_json::from_slice(body).map_err(|_| bad("Invalid owner queue action"))?;
        let (chat, _) = self.selected_chat(request.chat_id())?;
        let root = self
            .registry
            .lock()
            .map_err(|_| unavailable())?
            .chat_resource_root(&chat.id)
            .map_err(|_| unavailable())?;
        let queue = crate::chat_queue::execute(&root.join("owner-prompts.sqlite"),body).map_err(|_| (409,json!({"error":"The queued prompt changed or has already started; refresh before editing"})))?;
        Ok((chat.id, json!({"prompt_queue":queue["items"]}), None))
    }
}
fn chat_label(text: &str) -> String {
    // Sidebar metadata only. Keep the independently retained owner prompt exact.
    text.split_whitespace().collect::<Vec<_>>().join(" ").chars().filter(|c|!c.is_control()).take(60).collect()
}
fn canonical(value: &str) -> Result<(), (u16, Value)> {
    if uuid::Uuid::parse_str(value).is_ok_and(|id| id.to_string() == value) {
        Ok(())
    } else {
        Err(bad("Use the original canonical chat/request identity"))
    }
}
fn bad(message: &str) -> (u16, Value) {
    (422, json!({"error":message}))
}
fn unavailable() -> (u16, Value) {
    (
        503,
        json!({"error":"Retained chat state is temporarily unavailable; nothing was discarded"}),
    )
}

pub(super) fn prepare_chat_root(platform: &std::path::Path, chat_root: &std::path::Path) -> io::Result<()> {
    // Fixed registry-derived custody only. Acceptance does not create Core,
    // a goal, a working copy, or directories under a requested project path.
    for path in [
        platform.to_path_buf(),
        platform.join("tool-runtime"),
        platform.join("tool-runtime/chats"),
        chat_root.to_path_buf(),
    ] {
        if !path.exists() {
            match local_ai_host::private_fs::create_directory(&path) {
                Ok(()) => (),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
                Err(error) => return Err(error),
            }
        }
        if path.canonicalize()? != path || !local_ai_host::private_fs::is_owner_private(&path)? {
            return Err(io::Error::other(
                "Native chat custody is not canonical and private",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        native_chat_coordinator::NativeChatWorkerFactory,
        native_chat_worker::NativeChatWorkerConfig,
        owner_ui_registry::OwnerUiRegistry,
    };
    use std::sync::Mutex;

    struct UnavailableFactory(Arc<Mutex<Vec<(String, bool, i64)>>>);
    impl NativeChatWorkerFactory for UnavailableFactory {
        fn prepare(
            &self,
            request: &NativeChatWorkerStartRequest,
        ) -> io::Result<NativeChatWorkerConfig> {
            let first = request
                .first_message
                .as_ref()
                .expect("retained first prompt");
            self.0.lock().unwrap().push((
                first.request_id.clone(),
                first.durable_authorized,
                first.received_at_ms,
            ));
            Err(io::Error::other(
                "Explicit component fixture: runtime not attached",
            ))
        }
    }
    struct Fixture {
        _temp: tempfile::TempDir,
        owner: OwnerApi,
        calls: Arc<Mutex<Vec<(String, bool, i64)>>>,
    }
    fn fixture() -> Fixture {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let app = base.join("platform");
        let general = base.join("general");
        let metadata = base.join("metadata");
        for path in [&app, &general, &metadata] {
            local_ai_host::private_fs::create_directory(path).unwrap();
        }
        let registry = OwnerUiRegistry::open(&metadata, &app, "H1").unwrap();
        let owner = OwnerApi::new(registry, "H1".into(), app.clone(),metadata.clone());
        let calls = Arc::new(Mutex::new(vec![]));
        let coordinator = Arc::new(
            NativeChatCoordinator::new(
                "H1".into(),
                app.clone(),
                Arc::new(UnavailableFactory(calls.clone())),
            )
            .unwrap(),
        );
        owner
            .attach_chat_ingress(NativeChatIngressBinding {
                coordinator,
                initial_agent_id: "D1".into(),
                initial_model: ModelProfileReference {
                    profile_id: "explicit-fixture".into(),
                    context_tokens: 65536,
                    manifest_sha256: Some(local_ai_core::Sha256Digest::hash(
                        b"synthetic-not-inference",
                    )),
                },
                general_working_directory: general,
                owner_iana_zone: "America/Phoenix".into(),
                initial_access: OwnerAccessMode::Limited,
                initial_thinking: OwnerThinkingEffort::High,
                connection_id: "fixture".into(),
                owner_library: None,
                runtime_roster: None,
            })
            .unwrap();
        Fixture {
            _temp: temp,
            owner,
            calls,
        }
    }
    fn message(chat: &str, id: &str, text: &str, durable: bool) -> Value {
        json!({"action":"add","chat_id":chat,"id":id,"request_id":id,"text":text,"create_goal":durable,
            "project":"General","execution_host_id":"H1","thinking_effort":"high","attachments":[],"connection_id":"fixture"})
    }
    fn submit(owner: &OwnerApi, route: &str, request: &Value) -> (u16, Value) {
        owner.chat_control("POST", route, &serde_json::to_vec(request).unwrap())
    }
    #[test]
    fn owner_solo_enrollment_does_not_split_saved_team_chats_or_hide_membership_errors() {
        let f = fixture();
        let chat = uuid::Uuid::new_v4().to_string();
        assert!(f.owner.new_solo_mail_allowed(&chat).unwrap());
        let folder = f.owner.control_root.join("teams");
        assert!(!folder.exists(), "ordinary preparation must not invent a team store");
        let database = folder.join("teams.sqlite3");
        let team = uuid::Uuid::new_v4().to_string();
        crate::teams::execute(&database, &serde_json::to_vec(&json!({
            "action":"create","id":team,"name":"Owner team","project":"General","folder":"",
            "members":[{"agent_id":"D1","chat_id":chat}]
        })).unwrap()).unwrap();
        assert!(!f.owner.new_solo_mail_allowed(&chat).unwrap());
        assert!(f.owner.new_solo_mail_allowed(&uuid::Uuid::new_v4().to_string()).unwrap());
        crate::teams::execute(&database, &serde_json::to_vec(&json!({"action":"state","id":team,"state":"closed"})).unwrap()).unwrap();
        assert!(!f.owner.new_solo_mail_allowed(&chat).unwrap(), "ending a team must not rebind its saved chat to a new broker");
        std::fs::write(&database, b"invalid SQLite fixture").unwrap();
        assert!(f.owner.new_solo_mail_allowed(&chat).is_err(), "failed team lookup must not silently create a solo workspace");
        assert!(!f.owner.platform_root.join("tool-runtime").exists());
    }
    #[test]
    fn acceptance_survives_unavailable_runtime_with_exact_clock_intent_and_no_core() {
        let f = fixture();
        let chat = uuid::Uuid::new_v4().to_string();
        let id = uuid::Uuid::new_v4().to_string();
        let request = message(&chat, &id, "Retain my authorized initial goal", true);
        let first = submit(&f.owner, "/api/messages", &request);
        assert_eq!(first.0, 200, "{}", first.1);
        assert_eq!(first.1["accepted"], true);
        assert!(first.1["worker_start_error"].is_string());
        let before = f.owner.registry.lock().unwrap().chat(&chat).unwrap();
        let root = f
            .owner
            .registry
            .lock()
            .unwrap()
            .chat_resource_root(&chat)
            .unwrap();
        assert!(!root.join("core").exists());
        let retry = submit(&f.owner, "/api/messages", &request);
        assert_eq!(retry.0, 200, "{}", retry.1);
        let after = f.owner.registry.lock().unwrap().chat(&chat).unwrap();
        assert_eq!(
            before, after,
            "retry keeps original send order/time/preferences"
        );
        let calls = f.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0], calls[1]);
        assert!(calls[0].1);
        assert_eq!(
            accepted_owner_prompt(&root, &after, &id)
                .unwrap()
                .unwrap()
                .accepted_at_ms,
            calls[0].2
        );
        assert!(!root.join("core").exists());
    }
    #[test]
    fn new_goal_while_bootstrap_pending_and_conflicting_retries_have_no_settings_effects() {
        let f = fixture();
        let chat = uuid::Uuid::new_v4().to_string();
        let id = uuid::Uuid::new_v4().to_string();
        let request = message(&chat, &id, "Ordinary initial chat", false);
        assert_eq!(submit(&f.owner, "/api/messages", &request).0, 200);
        let before = f.owner.registry.lock().unwrap().chat(&chat).unwrap();
        let another = message(
            &chat,
            &uuid::Uuid::new_v4().to_string(),
            "Another durable goal",
            true,
        );
        assert_eq!(submit(&f.owner, "/api/messages", &another).0, 409);
        let mut conflicting = request.clone();
        conflicting["create_goal"] = json!(true);
        assert_eq!(submit(&f.owner, "/api/messages", &conflicting).0, 409);
        conflicting = request.clone();
        conflicting["thinking_effort"] = json!("medium");
        assert_eq!(submit(&f.owner, "/api/messages", &conflicting).0, 409);
        assert_eq!(
            before,
            f.owner.registry.lock().unwrap().chat(&chat).unwrap()
        );
        assert_eq!(f.calls.lock().unwrap().len(), 1);
    }
    #[test]
    fn owner_queue_rejects_internal_actions_and_preserves_unstarted_attachment_drafts() {
        let f = fixture();
        let chat = uuid::Uuid::new_v4().to_string();
        let id = uuid::Uuid::new_v4().to_string();
        let mut request = message(&chat, &id, "Attachment is not silently discarded", false);
        request["attachments"] = json!([uuid::Uuid::new_v4().to_string()]);
        assert_eq!(submit(&f.owner, "/api/messages", &request).0, 409);
        assert!(f.owner.registry.lock().unwrap().chat(&chat).is_err());
        request["attachments"] = json!([]);
        assert_eq!(submit(&f.owner, "/api/messages", &request).0, 200);
        for action in ["claim", "submitted", "forget"] {
            assert_eq!(
                submit(
                    &f.owner,
                    "/api/prompt-queue",
                    &json!({"action":action,"chat_id":chat})
                )
                .0,
                422
            );
        }
        let queue = f
            .owner
            .registry
            .lock()
            .unwrap()
            .chat_resource_root(&chat)
            .unwrap()
            .join("owner-prompts.sqlite");
        let rows = crate::chat_queue::execute(
            &queue,
            &serde_json::to_vec(&json!({"action":"list","chat_id":chat})).unwrap(),
        )
        .unwrap();
        assert_eq!(rows["items"].as_array().unwrap().len(), 1);
        assert_eq!(rows["items"][0]["state"], "queued");
    }
}
