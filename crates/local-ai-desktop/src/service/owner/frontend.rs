//! Frontend metadata is projected from the native owner registry, never from
//! a browser directory handle or an inference host's workspace.
use super::OwnerApi;
use crate::native_chat_history::{NativeChatHistory, NativeChatHistoryPage};
use crate::owner_ui_registry::{ChatRecord, ChatTarget, RecordState};
use local_ai_core::{BranchId, MessageId, Sha256Digest};
use local_ai_memory::MessageWindowAnchor;
use serde_json::{Value, json};
use std::path::PathBuf;

impl OwnerApi {
    pub(crate) fn chat_read(&self, method: &str, route: &str) -> (u16, Value) {
        if method != "GET" {
            return (405, json!({"error":"Use GET for saved chat reads"}));
        }
        let (path, query) = route.split_once('?').unwrap_or((route, ""));
        let Some(path) = path.strip_prefix("/api/chat/") else {
            return (404, json!({"error":"Unknown chat route"}));
        };
        let mut parts = path.split('/');
        let Some(id) = parts.next().filter(|id| !id.is_empty()) else {
            return (400, json!({"error":"Missing chat identity"}));
        };
        let operation = parts.next();
        if parts.next().is_some() || !matches!(operation, None | Some("history")) {
            return (
                503,
                json!({"error":"This native chat projection is not connected yet"}),
            );
        }
        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
        {
            let (chat, _) = match self.selected_chat(id) { Ok(value) => value, Err(error) => return error };
            if self.refresh_worker_projection(id).is_err() {
                return self.chat_history_failure(&chat, "The retained worker binding could not be verified; recovery state was preserved");
            }
        }
        let (chat, core) = match self.selected_chat(id) {
            Ok(value) => value,
            Err(error) => return error,
        };
        let query = match HistoryQuery::parse(query) {
            Ok(query) => query,
            Err(()) => return (400, json!({"error":"Invalid history cursor"})),
        };
        let page = match self.read_chat_page(&chat, &core, query) {
            Ok(page) => page,
            Err(()) => {
                return self.chat_history_failure(&chat, "Saved history could not be verified. Its files and recovery state have been preserved.");
            }
        };
        if operation == Some("history") {
            return (200, page);
        }
        let mut result = json!({"id":chat.id,"name":chat.name,"native_desktop":true,
            "conversation_id":chat.conversation_id,"native_core_bound":chat.core_binding.is_some(),
            "phase":"unavailable","active":false,"worker_attached":false,
            "can_send":false,"can_queue":false,"can_resume":false,"can_stop":false,
            "error":"This saved chat is not attached to a native worker.",
            "messages":page["messages"],"history_revision":Sha256Digest::hash(serde_json::to_string(&page).unwrap_or_default().as_bytes()),
            "history_cursor":page["raw_cursor"],"history_has_older":page["has_older"],"history_has_newer":page["has_newer"],
            "activity":[],"attachments_available":false,"windows_terminal":false,"desktop_use_available":false});
        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
        self.apply_worker_projection(&chat, &mut result);
        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
        match self.goal_projection(&chat,&core) {
            Ok(goal) => if let Some(fields)=goal.as_object(){for(key,value)in fields{result[key]=value.clone();}},
            Err((_,error)) => result["goals_error"]=error["error"].clone(),
        }
        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
        self.apply_goal_timing(&chat,&core,&mut result);
        match self.verified_chat_activity(&chat.id) {
            Ok(Some(activity)) => {
                match activity.history(None, 30) {
                    Ok(page) => {
                        result["activity"] =
                            serde_json::to_value(&page.events).unwrap_or(Value::Null);
                        result["work_history"] =
                            json!({"before":page.before,"has_older":page.has_older});
                    }
                    Err(_) => {
                        result["activity_error"] =
                            json!("Retained activity is unavailable; its evidence was preserved")
                    }
                }
            },
            Err(_)=>result["activity_error"]=json!("Retained activity is unavailable; its evidence was preserved"),
            _=>{},
        }
        if let Some(error)=page.get("media_error"){result["media_error"]=error.clone();}
        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
        match self.generated_files(&chat.id,None) {
            Ok(files) => if let Some(fields)=files.as_object() {
                for (key,value) in fields { result[key]=value.clone(); }
            },
            Err((_,error)) => result["files_error"]=error["error"].clone(),
        }
        (200, result)
    }

    /// History and worker lifetime are independent observations. A failed
    /// transcript verification must not hide an already observed launch/worker
    /// error, or imply an empty, successfully recovered transcript.
    fn chat_history_failure(&self, chat: &ChatRecord, history_error: &str) -> (u16, Value) {
        let mut result = json!({"id":chat.id,"name":chat.name,"native_desktop":true,
            "phase":"unavailable","active":false,"worker_attached":false,
            "can_send":false,"can_queue":false,"can_resume":false,"can_stop":false,
            "error":history_error,"history_error":history_error,
            "recoverable":true,"history_unavailable":true});
        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
        self.apply_worker_projection(chat, &mut result);
        if result["error"].is_null() {
            result["error"] = json!(history_error);
        }
        (409, result)
    }

    fn read_chat_page(
        &self,
        chat: &ChatRecord,
        core: &std::path::Path,
        query: HistoryQuery,
    ) -> Result<Value, ()> {
        let Some(binding) = &chat.core_binding else {
            // Only a provably uninitialized chat may have an empty transcript.
            // Existing Core without its metadata binding is recovery, not emptiness.
            match std::fs::symlink_metadata(core) {
                Ok(_) => return Err(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(()),
            }
            if !matches!(query.anchor, MessageWindowAnchor::Latest) || query.branch.is_some() {
                return Err(());
            }
            return Ok(
                json!({"messages":[],"has_older":false,"has_newer":false,"raw_cursor":null}),
            );
        };
        let evidence =
            local_ai_store::EvidenceStore::open_existing(core.join("evidence"), 64 * 1024 * 1024)
                .map_err(|_| ())?;
        let history = NativeChatHistory::open(core, binding, &evidence).map_err(|_| ())?;
        let branch = query
            .branch
            .map_or_else(|| history.preferred_branch_id().map_err(|_| ()), Ok)?;
        let page: NativeChatHistoryPage = history
            .page(branch, query.anchor, query.limit)
            .map_err(|_| ())?;
        let media_anchors=page.media_anchors.clone();
        let mut page=serde_json::to_value(page).map_err(|_| ())?;
        crate::native_prompt_inbox::project_attachment_history(core.parent().ok_or(())?,chat,&mut page).map_err(|_| ())?;
        // Media attaches to its exact genuine assistant turn/position, including
        // tool-only turns. This preserves UUID history cursors and compaction.
        match self.verified_chat_activity(&chat.id) {
            Ok(Some(activity))=>match activity.captures_for_turns(&media_anchors.iter().map(|a|a.0).collect()) {
                Ok(mut captures)=>if let Some(rows)=page["messages"].as_array_mut() {
                    for (turn,position,created_ms) in media_anchors {
                        if let Some(images)=captures.remove(&turn) {
                            if let Some(row)=rows.iter_mut().find(|r|r["id"]==turn.to_string()){row["captures"]=json!(images);row["chat_id"]=json!(chat.id);}
                            else{rows.push(json!({"id":turn,"role":"assistant","text":"","position":position,"created_ms":created_ms,"chat_id":chat.id,"captures":images}));}
                        }
                    }
                    rows.sort_by_key(|r|r["position"].as_u64().unwrap_or(0));
                },
                Err(_)=>page["media_error"]=json!("Some retained capture metadata could not be verified; chat text remains available"),
            },
            Err(_)=>page["media_error"]=json!("Retained capture history is unavailable; chat text remains available"),
            _=>{},
        }
        Ok(page)
    }
    pub(crate) fn connector_snapshot(&self, method: &str) -> (u16, Value) {
        if method != "GET" {
            return (405, json!({"error":"Use GET for desktop metadata"}));
        }
        let result = (|| -> Result<Value, Box<dyn std::error::Error>> {
            let registry = self
                .registry
                .lock()
                .map_err(|_| "Owner registry unavailable")?;
            let projects = registry.projects(true)?;
            let mut chats = vec![];
            let mut deleted = vec![];
            let activity_records = registry.chats(true)?;
            for chat in registry.chats(true)? {
                if chat.host_id != self.host_id {
                    continue;
                }
                if chat.state == RecordState::Deleted {
                    deleted.push(chat.id);
                    continue;
                }
                if chat.state != RecordState::Active {
                    continue;
                }
                let (project, memory_project,execution_project_name) = match &chat.target {
                    ChatTarget::General { .. } => ("General".to_owned(), Some("General".to_owned()),"General".to_owned()),
                    ChatTarget::Project { project_id, .. } => {
                        let record = projects.iter().find(|project| &project.id == project_id);
                        (
                            record
                                .filter(|project| project.state == RecordState::Active)
                                .map_or("General", |project| project.id.as_str())
                                .to_owned(),
                            self.memory_scope(chat.target.source_project_id()),
                            record.map_or(project_id.as_str(),|project|project.name.as_str()).to_owned(),
                        )
                    }
                };
                chats.push(json!({"id":chat.id,"name":chat.name,"project":project,"memory_project":memory_project,
                    "execution_project_root":match &chat.target {ChatTarget::Project{root,..}=>Some(root),_=>None},
                    "execution_project_name":execution_project_name,
                    "agent_id":chat.agent_id,"created_ms":chat.created_ms,
                    "activity_ms":chat.last_user_send_ms.unwrap_or(chat.created_ms),
                    "activity_sequence":chat.last_user_send_sequence,"execution_host_id":chat.host_id}));
            }
            // Release registry custody before consulting worker slots (no reversed lock order).
            drop(registry);
            let existing_ids: std::collections::BTreeSet<String> = chats
                .iter()
                .filter_map(|row| row["id"].as_str().map(str::to_owned))
                .collect();
            let deleted_ids: std::collections::BTreeSet<String> = deleted.iter().cloned().collect();
            chats.extend(self.local_chat_bridge.connector_chat_rows(
                &self.host_id,
                &existing_ids,
                &deleted_ids,
            ));
            if let Some(ingress) = self.chat_ingress() {
                for row in &mut chats {
                    let running = activity_records.iter().find(|chat| row["id"] == chat.id)
                        .is_some_and(|chat| ingress.coordinator.sidebar_running(chat));
                    row["running"] = json!(running);
                }
            }
            let mut result =
                json!({"native_desktop":true,"execution_host_id":self.host_id,
                "tool_host":if cfg!(windows) {"Windows"}else{"Linux"},
                "projects":projects.into_iter().filter(|project| project.state == RecordState::Active).map(|project|{let scope=self.memory_scope(Some(project.source_project_id));let mut value=serde_json::to_value(project).unwrap_or(Value::Null);value["memory_project"]=json!(scope);value}).collect::<Vec<_>>(),
                "chats":chats,"deleted_chats":deleted,"settings":null,
                "runner_ready":false,"platform_ready":false,
                "attachments_available":false,"skill_builder_available":false,"skill_revision_available":false,
                "shared_memory_available":false,"schedules_available":false,
                "windows_terminal":false,"desktop_use":false,
                "qualification":"native_migration_candidate"});
            let (raw_pod_connected, raw_pod_mode, raw_pod_model_name) = self.reap_and_pod_connector_status();
            let pod_connected = raw_pod_connected && self.local_chat_bridge.endpoint_owned_by_pod();
            let pod_mode = if pod_connected { raw_pod_mode } else { None };
            let pod_model_name = if pod_connected { raw_pod_model_name } else { None };
            result["pod_connected"] = json!(pod_connected);
            result["pod_mode"] = json!(pod_mode);
            result["active_model_name"] = json!(
                pod_model_name.or_else(|| self.local_chat_bridge.endpoint().map(|ep| ep.model_name))
            );
            #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
            if let Some(ingress) = self.chat_ingress() {
                result["attachments_available"] = json!(true);
                result["native_chat_ready"] = json!(true);
                result["runner_ready"] = json!(true);
                result["native_default_agent_id"] = json!(ingress.initial_agent_id);
                result["native_selected_model"] = json!(ingress.initial_model);
                result["native_default_thinking"] = json!(ingress.initial_thinking);
                result["native_default_access"] = json!(ingress.initial_access);
                result["native_connection_id"] = json!(ingress.connection_id);
                #[cfg(windows)]
                {
                    result["windows_terminal"]=json!(self.windows_terminal_available(None));
                    result["desktop_use"]=json!(false);
                }
                result["native_agents"] = self.native_agent_choices().map_err(|_| "Native agent configuration unavailable")?;
                result["skill_builder_available"] = json!(self.skills_available());
                result["skill_revision_available"] = json!(self.skills_available()
                    && self.skill_comparisons.lock().is_ok_and(|service| service.is_some()));
            } else if let Some(ep) = self.local_chat_bridge.endpoint() {
                result["native_chat_ready"] = json!(true);
                result["runner_ready"] = json!(true);
                result["local_chat_bridge"] = json!(true);
                result["native_default_agent_id"] = json!("local");
                result["native_selected_model"] = json!({
                    "profile_id": ep.model_name,
                    "context_tokens": ep.ctx_size,
                    "manifest_sha256": Value::Null,
                });
                result["native_default_thinking"] = json!(ep.default_thinking_ui_value());
                result["native_connection_id"] = json!(format!("local-llama-{}", ep.port));
                result["windows_terminal"] = json!(false);
                result["desktop_use"] = json!(false);
            }
            result["shared_memory_available"] = json!(self.library_available());
            result["schedules_available"] = json!(self.scheduler_available());
            Ok(result)
        })();
        match result {
            Ok(value) => (200, value),
            Err(_) => (
                503,
                json!({"error":"Native desktop metadata is unavailable; saved state was not replaced"}),
            ),
        }
    }

    pub(crate) fn selected_chat(&self, id: &str) -> Result<(ChatRecord, PathBuf), (u16, Value)> {
        let registry = self
            .registry
            .lock()
            .map_err(|_| (503, json!({"error":"Owner registry unavailable"})))?;
        let chat = registry
            .chat(id)
            .map_err(|_| (404, json!({"error":"Chat unavailable"})))?;
        if chat.host_id != self.host_id || chat.state == RecordState::Deleted {
            return Err((404, json!({"error":"Chat unavailable on this desktop"})));
        }
        let core = registry
            .chat_core_root(id)
            .map_err(|_| (409, json!({"error":"Saved chat custody is unavailable"})))?;
        Ok((chat, core))
    }
}

struct HistoryQuery {
    anchor: MessageWindowAnchor,
    branch: Option<BranchId>,
    limit: u32,
}
impl HistoryQuery {
    fn parse(query: &str) -> Result<Self, ()> {
        let mut result = Self {
            anchor: MessageWindowAnchor::Latest,
            branch: None,
            limit: 30,
        };
        let mut seen = std::collections::BTreeSet::new();
        let mut anchored = false;
        if query.is_empty() {
            return Ok(result);
        }
        for item in query.split('&') {
            let (key, value) = item.split_once('=').ok_or(())?;
            if !seen.insert(key) {
                return Err(());
            }
            match key {
                "before" | "after" | "at" => {
                    if anchored {
                        return Err(());
                    }
                    anchored = true;
                    let id = MessageId::from_uuid(uuid::Uuid::parse_str(value).map_err(|_| ())?);
                    if !id.is_v7() || id.to_string() != value {
                        return Err(());
                    }
                    result.anchor = match key {
                        "before" => MessageWindowAnchor::Before(id),
                        "after" => MessageWindowAnchor::After(id),
                        _ => MessageWindowAnchor::At(id),
                    };
                }
                "branch" => {
                    let branch = BranchId::from_uuid(uuid::Uuid::parse_str(value).map_err(|_| ())?);
                    if !branch.is_v7() || branch.to_string() != value {
                        return Err(());
                    }
                    result.branch = Some(branch);
                }
                "limit" => {
                    result.limit = value.parse().map_err(|_| ())?;
                    if !(1..=150).contains(&result.limit) {
                        return Err(());
                    }
                }
                _ => return Err(()),
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::owner_ui_registry::{NewChat, OwnerUiRegistry, SelectTarget};
    use local_ai_host::private_fs;
    fn fixture() -> (tempfile::TempDir, OwnerApi, ChatRecord, PathBuf) {
        let temp=tempfile::tempdir().unwrap();
        for name in ["metadata","app","source","control"] { private_fs::create_directory(&temp.path().join(name)).unwrap(); }
        let app=temp.path().join("app").canonicalize().unwrap();
        let mut registry=OwnerUiRegistry::open(&temp.path().join("metadata").canonicalize().unwrap(), &app, "H1").unwrap();
        let chat=registry.create_chat(NewChat {
            id:uuid::Uuid::new_v4().to_string(),name:"Retained partial bootstrap diagnostic".into(),host_id:"H1".into(),agent_id:"D1".into(),
            target:SelectTarget::General(temp.path().join("source").canonicalize().unwrap()),conversation_id:None,model:None,created_ms:1_800_000_000_000,
        }).unwrap();
        let core=registry.chat_core_root(&chat.id).unwrap();
        std::fs::create_dir_all(&core).unwrap();
        let mut marker=private_fs::create_file(&core.join("retained-bootstrap-evidence"),false).unwrap();
        use std::io::Write; marker.write_all(b"retain this partial bootstrap, never project empty history").unwrap();drop(marker);
        let api=OwnerApi::new(registry,"H1".into(),app,temp.path().join("control").canonicalize().unwrap());
        (temp,api,chat,core)
    }
    #[test]
    fn partial_bootstrap_read_keeps_history_failure_and_never_fabricates_empty_messages() {
        let (_temp,api,chat,core)=fixture();
        let before=std::fs::read(core.join("retained-bootstrap-evidence")).unwrap();
        for suffix in ["", "/history"] {
            let (code,value)=api.chat_read("GET",&format!("/api/chat/{}{suffix}",chat.id));
            assert_eq!(code,409);assert_eq!(value["recoverable"],true);assert_eq!(value["history_unavailable"],true);
            assert_eq!(value["error"],value["history_error"]);assert!(value.get("messages").is_none());
            assert_eq!(value["worker_attached"],false);assert_eq!(value["id"],chat.id);
        }
        assert_eq!(before,std::fs::read(core.join("retained-bootstrap-evidence")).unwrap());
        assert!(!core.join("memory.db").exists());
    }
    #[cfg(any(windows, all(target_os="linux",feature="native-attached-inference")))]
    #[test]
    fn actual_failed_worker_remains_visible_when_retained_history_is_unverifiable() {
        use crate::{catalog_ranking_binding::CatalogRankingBinding, communication::CommunicationBinding,
            native_chat_coordinator::{NativeChatCoordinator, NativeChatWorkerStartRequest},
            native_chat_dispatch::ThreadState,
            native_chat_session::NativeFirstOwnerMessage,
            native_chat_worker::{NativeChatWorkerConfig,NativeWorkerMemory,NativeWorkerResources,NativeWorkerSkills},
            native_runtime_profile::{NativeSelectedProfile,NativeSupportingEvidence},
            native_session_policy::NativeSessionPolicy,native_thinking_policy::NativeThinkingPolicy,
            owner_intent::DesktopOwnerIntent,owner_ui_registry::{ModelProfileReference,OwnerAccessMode,OwnerThinkingEffort},
            service::NativeChatIngressBinding};
        use local_ai_core::{PlatformConfig,ControllerConfig,OperationConfig,StateConfig,ProfileId};
        use local_ai_tools::source_discovery::SourceDiscoveryBinding;
        use std::{io,sync::{Arc,atomic::{AtomicUsize,Ordering}},time::{Duration,Instant}};
        let (_temp,api,chat,core)=fixture();
        let root=api.platform_root.clone();
        let calls=Arc::new(AtomicUsize::new(0));let count=calls.clone();
        let selected=NativeSelectedProfile{id:"synthetic-model-not-invoked".into(),manifest_path:root.join("absent-model.json"),manifest_sha256:Sha256Digest::hash(b"synthetic-model")};
        let model=ModelProfileReference{profile_id:selected.id.clone(),context_tokens:75776,manifest_sha256:Some(selected.manifest_sha256)};
        let app=root.clone();
        let factory=Arc::new(move |request:&NativeChatWorkerStartRequest| -> io::Result<NativeChatWorkerConfig> {
            count.fetch_add(1,Ordering::SeqCst);
            let missing=NativeSupportingEvidence{path:app.join("absent-runtime.json"),sha256:Sha256Digest::hash(b"synthetic-absent-runtime")};
            Ok(NativeChatWorkerConfig {
                desktop_state_root:app.clone(),chat:request.chat.clone(),execution_chat:None,launch_authority:None,
                platform_config:PlatformConfig{format_version:1,operation:OperationConfig{offline_by_default:true,automatic_cloud_fallback:false},state:StateConfig{directory:app.clone()},
                    controller:ControllerConfig{sqlite_busy_timeout_ms:5000,max_event_json_bytes:1024*1024,max_evidence_bytes:1024*1024}},
                logical_profile_id:ProfileId::new(),selected_profile:selected.clone(),behavior_profile:selected.clone(),
                owner_access:OwnerAccessMode::Full,owner_intent:DesktopOwnerIntent::Ordinary,
                first_message:request.first_message.clone(),initial_client_request_id:request.initial_request_id.clone(),queue_database:request.queue_database.clone(),
                runtime_manifest:missing.clone(),inference_recipe:missing,approved_capabilities:vec!["file.read".into()],owner_iana_zone:"America/Phoenix".into(),
                project_observed_at:"2026-12-02T00:00:00Z".into(),remaining_attempts:1,
                resources:NativeWorkerResources{memory:NativeWorkerMemory::Disabled,skills:NativeWorkerSkills::Disabled,
                    communication:CommunicationBinding::Disabled,catalog_ranking:CatalogRankingBinding::Disabled,source_discovery:SourceDiscoveryBinding::Disabled,
                    session_policy:NativeSessionPolicy::accepted(),thinking_policy:NativeThinkingPolicy::inherited()},
                vault:Arc::new(|_:bool|->std::result::Result<crate::platform::CumulativeCredentialVaultOpening,String>{Err("vault must not be reached".into())}),
                idle_poll_interval:Duration::from_millis(10),takeover_reconciliation:vec![],
            })
        });
        let coordinator=Arc::new(NativeChatCoordinator::new("H1".into(),root.clone(),factory).unwrap());
        api.attach_chat_ingress(NativeChatIngressBinding{coordinator:coordinator.clone(),initial_agent_id:"D1".into(),initial_model:model,
            general_working_directory:match &chat.target {ChatTarget::General{working_directory,..}=>working_directory.clone(),_=>unreachable!()},
            owner_iana_zone:"America/Phoenix".into(),initial_access:OwnerAccessMode::Full,initial_thinking:OwnerThinkingEffort::High,connection_id:"synthetic-not-invoked".into(),owner_library:None,runtime_roster:None}).unwrap();
        // This exercises the actual dispatcher/worker failure before bootstrap:
        // the selected initial prompt has no accepted queue receipt. History is
        // independently unavailable from the retained partial Core directory.
        let request_id=uuid::Uuid::new_v4().to_string();
        let worker=coordinator.start(&chat,Some(NativeFirstOwnerMessage{request_id:request_id.clone(),text:"Synthetic unaccepted prompt must not execute".into(),received_at_ms:1_800_000_000_000,
            owner_iana_zone:"America/Phoenix".into(),durable_authorized:false}),Some(request_id),root.join("missing-accepted-queue.sqlite")).unwrap();
        let deadline=Instant::now()+Duration::from_secs(10);
        while matches!(worker.control.snapshot().thread_state,ThreadState::Starting|ThreadState::Running) {
            assert!(Instant::now()<deadline,"failed worker did not settle");std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(worker.control.snapshot().thread_state,ThreadState::ReportedFailure);
        let exact_error=worker.snapshot().error.unwrap();
        assert!(!exact_error.is_empty());
        let retained=std::fs::read(core.join("retained-bootstrap-evidence")).unwrap();
        for suffix in ["","/history"] {
            let (code,value)=api.chat_read("GET",&format!("/api/chat/{}{suffix}",chat.id));
            assert_eq!(code,409);assert_eq!(value["recoverable"],true);assert_eq!(value["history_unavailable"],true);
            assert_eq!(value["error"],exact_error);assert_eq!(value["native_worker"]["error"],exact_error);
            assert_eq!(value["worker_thread"]["thread_state"],"reported_failure");assert_eq!(value["phase"],"failed");
            assert!(value["history_error"].as_str().unwrap().contains("Saved history could not be verified"));
            assert!(value.get("messages").is_none());assert_eq!(value["worker_attached"],true);
        }
        assert_eq!(calls.load(Ordering::SeqCst),1,"reads restarted the failed worker");
        assert_eq!(retained,std::fs::read(core.join("retained-bootstrap-evidence")).unwrap());assert!(!core.join("memory.db").exists());
    }
}
