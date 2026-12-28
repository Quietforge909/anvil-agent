//! Existing calendar/store through the desktop UI and canonical owner ingress.
use super::OwnerApi;
use serde::Deserialize;
use serde_json::{Value, json};

impl OwnerApi {
    pub(in crate::service) fn schedule_control(&self, method: &str, route: &str, body: &[u8]) -> (u16, Value) {
        let request = match (method, route) {
            ("GET", "/api/schedules") => json!({"action":"list"}),
            ("POST", "/api/schedules") => {
                let schedule: Value = match serde_json::from_slice(body) { Ok(value) => value, Err(_) => return schedule_bad() };
                let Some(fields) = schedule.as_object() else { return schedule_bad(); };
                if fields.keys().any(|key| !matches!(key.as_str(), "id" | "name" | "prompt" | "project" | "trigger" | "timezone" | "missed" | "enabled" | "time" | "date" | "weekday" | "delay")) {
                    return schedule_bad();
                }
                // General is host-local; every other target must be a current
                // owner registration. No legacy special name authorizes a path.
                if schedule["project"] != "General" {
                    let Ok(registry) = self.registry.lock() else { return schedule_unavailable(); };
                    if !schedule["project"].as_str().is_some_and(|id| registry.project(id).is_ok_and(|p| p.state == crate::owner_ui_registry::RecordState::Active)) {
                        return (422, json!({"error":"Choose a registered project on this desktop or General"}));
                    }
                }
                json!({"action":"save","schedule":schedule})
            }
            ("POST", "/api/schedules/action") => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Action { id: String, action: String }
                let action: Action = match serde_json::from_slice(body) { Ok(value) => value, Err(_) => return schedule_bad() };
                if !matches!(action.action.as_str(), "run" | "pause" | "enable" | "delete") { return schedule_bad(); }
                json!({"action":action.action,"id":action.id})
            }
            _ => return (405, json!({"error":"Use the existing schedule list, save or action request"})),
        };
        let projects = match self.registry.lock() {
            Ok(registry) => match registry.projects(false) { Ok(projects) => projects.into_iter().map(|p| p.id).collect::<Vec<_>>(), Err(_) => return schedule_unavailable() },
            Err(_) => return schedule_unavailable(),
        };
        // Drop registry custody before the schedule lock. Tick takes the latter
        // first, then uses ordinary chat ingress to resolve the target again.
        let bytes = match serde_json::to_vec(&request) { Ok(bytes) => bytes, Err(_) => return schedule_bad() };
        match crate::schedules::execute(&self.control_root.join("schedules"), &bytes, jiff::Timestamp::now(), &projects) {
            Ok(mut value) => {
                value["scheduler_ready"] = json!(self.scheduler_available());
                value["scheduler_error"] = json!(self.scheduler_error.lock().ok().and_then(|error| error.clone()));
                (200, value)
            }
            Err(_) => schedule_bad(),
        }
    }

    pub(in crate::service) fn scheduler_available(&self) -> bool {
        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
        { self.chat_ingress().is_some() }
        #[cfg(not(any(windows, all(target_os = "linux", feature = "native-attached-inference"))))]
        { false }
    }

    #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
    pub(in crate::service) fn tick_schedules(&self) -> std::io::Result<()> {
        let root = self.control_root.join("schedules");
        if !self.scheduler_available() || !root.try_exists()? { return Ok(()); }
        let result = crate::schedules::ScheduleStore::open(&root).and_then(|store| store.tick(jiff::Timestamp::now(), &mut NativeScheduleRunner { owner:self }));
        if let Ok(mut error) = self.scheduler_error.lock() {
            *error = result.as_ref().err().map(|_| "Schedule observation failed; saved runs were preserved".into());
        }
        result
    }
}
fn schedule_bad() -> (u16, Value) { (422, json!({"error":"Schedule request rejected; check its project, date, time and fields"})) }
fn schedule_unavailable() -> (u16, Value) { (503, json!({"error":"Native schedule metadata is unavailable; saved runs were preserved"})) }

#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
struct NativeScheduleRunner<'a> { owner: &'a OwnerApi }

#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
impl crate::schedules::ScheduleRunner for NativeScheduleRunner<'_> {
    fn busy(&mut self) -> bool {
        use crate::native_chat_worker::NativeWorkerPhase;
        self.owner.chat_ingress().is_none_or(|binding| binding.coordinator.active().iter().any(|slot|
            slot.preparing || (slot.thread.as_ref().is_some_and(|thread| matches!(thread.thread_state,
                crate::native_chat_dispatch::ThreadState::Starting | crate::native_chat_dispatch::ThreadState::Running))
                && slot.worker.as_ref().is_some_and(|worker| matches!(worker.phase,
                    NativeWorkerPhase::Preparing | NativeWorkerPhase::Working | NativeWorkerPhase::Recovering)))))
    }
    fn observe(&mut self, id: &str) -> Result<Option<crate::schedules::Observation>, String> {
        let (chat, core) = match self.owner.selected_chat(id) {
            Ok(value) => value,
            Err((404, _)) => return Ok(None),
            Err(_) => return Err("Scheduled chat custody is unavailable; no request was replayed".into()),
        };
        let binding = self.owner.chat_ingress().ok_or("Scheduled chat runtime is not attached")?;
        if binding.coordinator.handle(&chat).map_err(|_| "Scheduled worker observation failed")?.is_none() {
            if binding.coordinator.snapshot(&chat).map_err(|_| "Scheduled launch observation failed")?.is_some_and(|snapshot| snapshot.last_start_error.is_some()) {
                return Ok(Some(crate::schedules::Observation { phase:"failed".into(), active:false, can_resume:false,
                    active_tool:None, error:Some("Scheduled worker preparation failed; its accepted request remains saved for explicit recovery".into()) }));
            }
            // A retained activation is an accepted start in progress, not a lost
            // inference that should consume the one recovery attempt.
            if let Some(service)=self.owner.agent_activation_service() {
                let waiters=service.owner_start_waiters().map_err(|_|"Scheduled activation journal unavailable")?;
                let entries=waiters["entries"].as_array().ok_or("Invalid scheduled activation journal")?;
                for entry in entries.iter().filter(|entry|entry["waiter"]["intent"]["chat_id"]==chat.id) {
                    let intent:crate::service::owner::connections::activation::NativeOwnerStartIntent=
                        serde_json::from_value(entry["waiter"]["intent"].clone()).map_err(|_|"Invalid scheduled activation identity")?;
                    if self.owner.activation_intent(&binding,&chat,intent.owner_request_id.clone()).map_err(|_|"Scheduled activation selection unavailable")?.as_ref()!=Some(&intent){continue}
                    let jobs=service.snapshot().map_err(|_|"Scheduled activation status unavailable")?;
                    let job=jobs["jobs"].as_array().and_then(|jobs|jobs.iter().find(|job|job["id"]==entry["job_id"])).ok_or("Scheduled activation job missing")?;
                    return Ok(Some(schedule_activation_observation(entry,job)));
                }
            }
            let root = self.owner.registry.lock().map_err(|_| "Scheduled chat metadata unavailable")?
                .chat_resource_root(id).map_err(|_| "Scheduled chat custody unavailable")?;
            if core.exists() {
                let evidence = local_ai_store::EvidenceStore::open_existing(core.join("evidence"), 64 * 1024 * 1024).map_err(|_| "Scheduled recovery evidence unavailable")?;
                if let Some(saved) = crate::native_chat_worker::read_retained_status(&root, &evidence, &chat).map_err(|_| "Scheduled saved worker observation could not be verified")? {
                    use crate::native_chat_worker::NativeWorkerPhase;
                    if crate::native_chat_worker::recovery::safe_authorized_resume(&saved,false,true)
                        && !binding.coordinator.snapshot(&chat).map_err(|_|"Scheduled stop observation unavailable")?.is_some_and(|s|s.stop_requested||s.retired) {
                        return Ok(Some(crate::schedules::Observation {phase:"queued".into(),active:false,can_resume:true,active_tool:None,error:saved.error}));
                    }
                    if matches!(saved.phase, NativeWorkerPhase::Stopped | NativeWorkerPhase::ReconfigureReady | NativeWorkerPhase::RecoverableFailure | NativeWorkerPhase::NeedsReconciliation) {
                        return Ok(Some(crate::schedules::Observation { phase:if saved.phase == NativeWorkerPhase::Stopped {"stopped"}else{"failed"}.into(),
                            active:false, can_resume:false, active_tool:None, error:Some("Saved scheduled worker was stopped or needs reconciliation; no automatic retry was made".into()) }));
                    }
                }
            }
            // Metadata existence is not proof that an interrupted request never
            // executed. Recovery must reattach the same retained chat below.
            return Ok(Some(crate::schedules::Observation { phase:"queued".into(), active:false,
                can_resume:true, active_tool:None, error:None }));
        }
        let (status, value) = self.owner.chat_read("GET", &format!("/api/chat/{id}"));
        if status != 200 { return Err("Scheduled chat history could not be verified; evidence was preserved".into()); }
        let phase = value["phase"].as_str().unwrap_or("unknown");
        let complete = matches!(phase, "completed" | "idle") && value["prompt_queue"].as_array().is_none_or(Vec::is_empty);
        Ok(Some(crate::schedules::Observation {
            phase: if complete { "complete" } else { phase }.into(),
            active:value["active"] == true,
            // Only typed, positively observed read-only failures may enter the
            // schedule's existing single same-chat recovery attempt.
            can_resume:(phase == "queued" && value["can_resume"] == true)
                || value.get("native_worker").and_then(|s|serde_json::from_value::<crate::native_chat_worker::NativeWorkerStatus>(s.clone()).ok())
                    .is_some_and(|saved|crate::native_chat_worker::recovery::safe_authorized_resume(&saved,false,true))
                    && !binding.coordinator.snapshot(&chat).map_err(|_|"Scheduled stop observation unavailable")?.is_some_and(|s|s.stop_requested||s.retired),
            active_tool:None,
            error:value["error"].as_str().map(str::to_owned),
        }))
    }
    fn launch(&mut self, payload: &Value) -> Result<(), String> {
        let project = payload["schedule_project"].as_str().ok_or("Missing retained schedule target")?;
        let project_id = if project == "General" { None } else { Some(project) };
        let request = json!({"chat_id":payload["chat_id"],"id":payload["request_id"],"request_id":payload["request_id"],
            "name":payload["name"],"text":payload["text"],"project":if project_id.is_none(){"General"}else{project},
            "project_id":project_id,"create_goal":false});
        let bytes = serde_json::to_vec(&request).map_err(|_| "Invalid retained schedule request")?;
        let (status, _) = self.owner.chat_control("POST", "/api/messages", &bytes);
        if status == 200 { Ok(()) } else { Err("Scheduled owner request needs recovery; its original chat/request identity was retained".into()) }
    }
    fn recover(&mut self, id: &str) -> Result<(), String> {
        let bytes = serde_json::to_vec(&json!({"chat_id":id})).map_err(|_| "Invalid retained schedule chat")?;
        let (status, _) = self.owner.chat_control("POST", "/api/resume", &bytes);
        if status == 200 { Ok(()) } else { Err("Scheduled chat requires retained-state reconciliation; no new request was submitted".into()) }
    }
}

#[cfg(any(windows,all(target_os="linux",feature="native-attached-inference")))]
fn schedule_activation_observation(entry:&Value,job:&Value)->crate::schedules::Observation {
    let error=if entry["needs_reconciliation"]==true {
        Some("Scheduled activation needs exact retained-state reconciliation".into())
    }else if matches!(job["status"].as_str(),Some("failed"|"cancelled"|"needs_attention"|"cancelling")) {
        Some(job["message"].as_str().unwrap_or("Scheduled model activation did not complete").to_owned())
    }else {None};
    crate::schedules::Observation {phase:if error.is_some(){"failed"}else{"waiting_model"}.into(),active:false,can_resume:false,active_tool:None,error}
}
#[cfg(all(test,any(windows,all(target_os="linux",feature="native-attached-inference"))))]
mod activation_observation_tests {
    use super::*;
    #[test]
    fn pending_activation_waits_but_failed_or_ambiguous_claim_is_not_replayed(){
        let pending=json!({"needs_reconciliation":false});
        for status in ["working","loading","waiting_idle","complete"]{
            let observed=schedule_activation_observation(&pending,&json!({"status":status}));
            assert_eq!(observed.phase,"waiting_model");assert!(!observed.can_resume);assert!(observed.error.is_none());
        }
        for status in ["failed","cancelled","needs_attention","cancelling"]{
            let observed=schedule_activation_observation(&pending,&json!({"status":status,"message":"retained failure"}));
            assert_eq!(observed.phase,"failed");assert!(!observed.can_resume);assert!(observed.error.is_some());
        }
        assert_eq!(schedule_activation_observation(&json!({"needs_reconciliation":true}),&json!({"status":"complete"})).phase,"failed");
    }
}
