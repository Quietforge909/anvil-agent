//! Team UI adaptation over the retained Rust outbox and ordinary owner FIFO.
//! Reads never start work or acknowledge peer mail. Acceptance is not delivery.
#[path = "team_artifacts.rs"]
pub(in crate::service) mod artifacts;
use super::OwnerApi;
use crate::native_communication_enrollment::*;
use crate::owner_ui_registry::{ChatRecord, NewChat, RecordState, SelectTarget};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

type Reply = (u16, Value);
type Result<T> = std::result::Result<T, Reply>;
fn team_mail_state(enabled: bool, allowed: bool, stopped: bool, running: bool) -> &'static str {
    if !enabled || stopped { "offline" }
    else if running { "working" }
    else if allowed { "ready_for_team_start" }
    else { "available" }
}
#[cfg(test)]
thread_local! {static BEFORE_TEAM_ADMISSION:std::cell::RefCell<Option<Box<dyn FnOnce()>>>=const{std::cell::RefCell::new(None)};}
#[cfg(test)]
fn before_team_admission() {
    BEFORE_TEAM_ADMISSION.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
}
fn bad() -> Reply {
    (
        422,
        json!({"error":"Team request rejected; refresh its participants, project and configuration"}),
    )
}
fn unavailable() -> Reply {
    (
        503,
        json!({"error":"Native team state unavailable; saved chats and effects were preserved"}),
    )
}
fn conflict(text: &str) -> Reply {
    (409, json!({"error":text}))
}
fn canonical(id: &str) -> Result<()> {
    uuid::Uuid::parse_str(id)
        .ok()
        .filter(|v| v.get_version_num() == 4 && v.to_string() == id)
        .map(|_| ())
        .ok_or_else(bad)
}
/// Same stable owner-outbox identity used by the original desktop adapter.
fn delivery_id(message: &str, agent: &str) -> String {
    let sha =
        local_ai_core::Sha256Digest::hash(format!("{message}:{agent}").as_bytes()).to_string();
    let mut bytes = [0u8; 16];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&sha[i * 2..i * 2 + 2], 16).unwrap();
    }
    bytes[6] = (bytes[6] & 15) | 64;
    bytes[8] = (bytes[8] & 63) | 128;
    uuid::Uuid::from_bytes(bytes).to_string()
}
fn team_member_chat_id(team: &str, agent_id: &str, requested: Option<String>, agent: &Value) -> Result<String> {
    let busy = if agent["state"] == "working" { agent["chat_id"].as_str() } else { None };
    let id = requested.or_else(|| busy.map(str::to_owned)).unwrap_or_else(|| delivery_id(team, agent_id));
    canonical(&id)?;
    if busy.is_some_and(|old| old != id) { return Err(conflict("Stop this agent's active chat before using it in a new team")); }
    Ok(id)
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    agent_id: String,
    #[serde(default)]
    chat_id: Option<String>,
}
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Create {
        id: String,
        name: String,
        project: String,
        #[serde(default)]
        folder: String,
        members: Vec<Member>,
    },
    Continue {
        id: String,
        name: String,
        project: String,
        chat_ids: Vec<String>,
    },
    Members {
        id: String,
        members: Vec<Member>,
    },
    Organize {
        id: String,
        assignments: Vec<Value>,
    },
    TeamStart {
        id: String,
        policies: Vec<Value>,
    },
    Post {
        id: String,
        message_id: String,
        text: String,
        to: Vec<String>,
    },
    Retry {
        id: String,
        message_id: String,
    },
    State {
        id: String,
        state: String,
    },
    Remove {
        id: String,
        #[serde(default)]
        scope: Option<String>,
    },
}
impl OwnerApi {
    /// Background recovery only retries durable owner acceptance identities.
    /// Error/cancelled jobs require an explicit owner retry or policy revision.
    pub(in crate::service) fn tick_teams(&self) -> std::io::Result<()> {
        if !self.control_root.join("teams/teams.sqlite3").try_exists()? {
            return Ok(());
        }
        let list = self
            .team_store(json!({"action":"list"}))
            .map_err(|_| std::io::Error::other("Saved team state unavailable"))?;
        for team in list["teams"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|t| t["state"] == "active")
        {
            self.refresh_team_mail(team)
                .map_err(|_| std::io::Error::other("Team communication status unavailable"))?;
            let id = team["id"]
                .as_str()
                .ok_or_else(|| std::io::Error::other("Invalid retained team identity"))?;
            let page = crate::teams::pending_outbox(
                &self.control_root.join("teams/teams.sqlite3"),
                id,
                16,
            )
            .map_err(|_| std::io::Error::other("Saved team pending outbox unavailable"))?;
            self.dispatch_team_outbox(&page, None);
            self.recover_team_starts(team).map_err(|_| {
                std::io::Error::other(
                    "Team startup recovery unavailable; retained jobs were preserved",
                )
            })?;
        }
        Ok(())
    }

    fn recover_team_starts(&self, team: &Value) -> Result<()> {
        let agents = self.team_agents()?;
        let registry = self.registry.lock().map_err(|_| unavailable())?;
        let mut databases = BTreeSet::new();
        let mut chats = BTreeMap::new();
        for m in team["members"].as_array().into_iter().flatten() {
            let c = registry
                .chat(m["chat_id"].as_str().ok_or_else(bad)?)
                .map_err(|_| bad())?;
            if c.state != RecordState::Active {
                continue;
            }
            if let Some(route) = retained_native_communication_route(&self.platform_root, &c)
                .map_err(|_| unavailable())?
            {
                databases.insert(route.scope.database);
            }
            chats.insert(c.agent_id.clone(), c);
        }
        drop(registry);
        for path in databases {
            let db = rusqlite::Connection::open_with_flags(
                &path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .map_err(|_| unavailable())?;
            db.busy_timeout(std::time::Duration::from_millis(500))
                .map_err(|_| unavailable())?;
            for job in team["dispatch_jobs"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|j| {
                    matches!(
                        j["status"].as_str(),
                        Some("pending" | "activating" | "starting")
                    )
                })
            {
                let delivered:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM messages WHERE message_id=? AND recipient=? AND delivered_turn IS NOT NULL)",rusqlite::params![job["message_id"].as_str(),job["recipient"].as_str()],|r|r.get(0)).map_err(|_|unavailable())?;
                if delivered {
                    self.team_store(json!({"action":"start_progress","id":team["id"],"key":job["key"],"status":"dispatched","error":""}))?;
                }
            }
            let mut stmt=db.prepare("SELECT message_id,sender,recipient FROM messages INDEXED BY peer_inbox WHERE recipient=? AND delivered_turn IS NULL ORDER BY logical_sequence,seq LIMIT 1").map_err(|_|unavailable())?;
            let mut messages = Vec::new();
            for recipient in chats.keys() {
                let rows = stmt
                    .query_map([recipient], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                        ))
                    })
                    .map_err(|_| unavailable())?;
                for row in rows {
                    messages.push(row.map_err(|_| unavailable())?);
                }
            }
            drop(stmt);
            drop(db);
            let mut recipients = BTreeSet::new();
            for (message, sender, recipient) in messages {
                if !chats.contains_key(&sender)
                    || !chats.contains_key(&recipient)
                    || !recipients.insert(recipient.clone())
                {
                    continue;
                }
                let Some(agent) = agents.iter().find(|a| a["id"] == recipient) else {
                    continue;
                };
                let permitted = team["dispatch_policies"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|p| {
                        p["agent_id"] == recipient
                            && p["allowed"] == true
                            && p["config_hash"] == agent["config_hash"]
                    });
                if !permitted {
                    continue;
                }
                let key = delivery_id(
                    &message,
                    &format!("{}:{recipient}", team["id"].as_str().ok_or_else(bad)?),
                );
                let latest=self.team_store(json!({"action":"claim_start","id":team["id"],"key":key,"message_id":message,"sender":sender,"recipient":recipient,"config_hash":agent["config_hash"]}))?;
                let job = latest["dispatch_jobs"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|j| j["key"] == key)
                    .ok_or_else(bad)?;
                if matches!(
                    job["status"].as_str(),
                    Some("dispatched" | "error" | "cancelled")
                ) {
                    continue;
                }
                if agent["enabled"] != true {
                    if job["error"]
                        != "needs_runtime: prepare and enable the verified native runtime"
                    {
                        self.team_store(json!({"action":"start_progress","id":team["id"],"key":key,"status":"pending","error":"needs_runtime: prepare and enable the verified native runtime"}))?;
                    }
                    continue;
                }
                if let Err((_, error)) = self.start_team_peer(
                    &latest,
                    job,
                    agent,
                    chats.get(&recipient).ok_or_else(bad)?,
                ) {
                    self.team_store(json!({"action":"start_progress","id":team["id"],"key":key,"status":"error","error":error["error"].as_str().unwrap_or("Native worker startup requires recovery")}))?;
                }
            }
        }
        Ok(())
    }

    /// Direct manager chats and Agents-panel messages share the same owner scope.
    /// Peer message text is never promoted into an owner instruction here.
    fn team_start_owner_brief(&self, team: &Value, job: &Value) -> Result<String> {
        if let Some(brief) = team["owner_brief"].as_str().filter(|text| !text.trim().is_empty()) {
            return Ok(brief.to_owned());
        }
        let member = team["members"].as_array().into_iter().flatten()
            .find(|member| member["agent_id"] == job["sender"]).ok_or_else(bad)?;
        let id = member["chat_id"].as_str().ok_or_else(bad)?;
        let (chat, root) = {
            let registry = self.registry.lock().map_err(|_| unavailable())?;
            (registry.chat(id).map_err(|_| bad())?, registry.chat_resource_root(id).map_err(|_| bad())?)
        };
        let original = crate::native_prompt_inbox::first_eligible_owner_prompt(
            &root.join("owner-prompts.sqlite"), &root, &chat).map_err(|_| unavailable())?;
        original.map(|accepted| accepted.prompt.text).filter(|text| !text.trim().is_empty())
            .ok_or_else(|| conflict("Send the manager an owner-approved team task before starting peers"))
    }

    fn start_team_peer(
        &self,
        team: &Value,
        job: &Value,
        agent: &Value,
        chat: &ChatRecord,
    ) -> Result<()> {
        // Owner policy binds the exact configuration, not an untrusted peer's
        // requested model, host, project, permission mode or arbitrary prompt.
        if agent["enabled"] != true {
            return Err(conflict(
                "Recipient is disabled; enable its verified native runtime before team startup",
            ));
        }
        let binding = self.chat_ingress().ok_or_else(unavailable)?;
        let control = binding
            .coordinator
            .capture_control_token(chat)
            .map_err(|_| unavailable())?;
        if binding
            .coordinator
            .snapshot(chat)
            .map_err(|_| unavailable())?
            .is_some_and(|s| s.stop_requested || s.retired || (s.last_start_error.is_some() && !s.startup_reason.as_ref().is_some_and(|r|r.retryable)))
        {
            return Err(conflict(
                "Recipient was stopped or needs recovery; resume it explicitly in Main",
            ));
        }
        self.team_store(json!({"action":"start_progress","id":team["id"],"key":job["key"],"status":"starting","error":""}))?;
        if binding
            .coordinator
            .handle(chat)
            .map_err(|_| unavailable())?
            .is_some_and(|h| {
                matches!(
                    h.control.snapshot().thread_state,
                    crate::native_chat_dispatch::ThreadState::Starting
                        | crate::native_chat_dispatch::ThreadState::Running
                )
            })
        {
            let _gate = self.ingress_gate.lock().map_err(|_| unavailable())?;
            self.check_team_peer_admission(team, job, agent, chat)?;
            if binding
                .coordinator
                .control_token(chat)
                .map_err(|_| unavailable())?
                .as_ref()
                != Some(&control)
            {
                return Err(conflict(
                    "Owner controls changed before peer wake; no worker was woken",
                ));
            }
            binding.coordinator.wake(chat).map_err(|_| unavailable())?;
            // If idle yield committed, this remains "starting" and the next
            // scheduler tick enters the existing authorized start path after
            // the exact old actor returns. Broker presentation settles delivery.
            return Ok(());
        }
        let root = self
            .registry
            .lock()
            .map_err(|_| unavailable())?
            .chat_resource_root(&chat.id)
            .map_err(|_| bad())?;
        let queue = root.join("owner-prompts.sqlite");
        if chat.core_binding.is_some() {
            let core = self
                .registry
                .lock()
                .map_err(|_| unavailable())?
                .chat_core_root(&chat.id)
                .map_err(|_| bad())?;
            let evidence = local_ai_store::EvidenceStore::open_existing(
                core.join("evidence"),
                64 * 1024 * 1024,
            )
            .map_err(|_| conflict("Retained worker evidence is unavailable; resume explicitly"))?;
            if let Some(saved) = crate::native_chat_worker::read_retained_status(
                &root, &evidence, chat,
            )
            .map_err(|_| {
                conflict("Retained worker observation could not be verified; no work was restarted")
            })? {
                use crate::native_chat_worker::NativeWorkerPhase;
                if !saved.idle_yielded && !crate::native_chat_worker::recovery::safe_new_peer_resume(&saved,job["status"].as_str().unwrap_or(""),false,agent["enabled"]==true) && matches!(
                    saved.phase,
                    NativeWorkerPhase::Stopped
                        | NativeWorkerPhase::ReconfigureReady
                        | NativeWorkerPhase::RecoverableFailure
                        | NativeWorkerPhase::NeedsReconciliation
                ) {
                    return Err(conflict(
                        "Saved worker was stopped or needs recovery; resume explicitly in Main",
                    ));
                }
            }
            let original =
                crate::native_prompt_inbox::first_eligible_owner_prompt(&queue, &root, chat)
                    .map_err(|_| unavailable())?
                    .ok_or_else(|| {
                        conflict("Retained owner intent could not be verified; resume explicitly")
                    })?;
            if original.durable_authorized {
                return Err(conflict(
                    "Peer startup cannot resume a durable goal; use owner Resume",
                ));
            }
            let first = crate::native_chat_session::NativeFirstOwnerMessage {
                request_id: original.client_request_id.clone(),
                text: original.prompt.text,
                received_at_ms: original.accepted_at_ms,
                owner_iana_zone: binding.owner_iana_zone.clone(),
                durable_authorized: false,
            };
            let start = crate::native_chat_coordinator::NativeChatWorkerStartRequest {
                chat: chat.clone(),
                first_message: Some(first.clone()),
                initial_request_id: Some(original.client_request_id.clone()),
                queue_database: queue.clone(),
            };
            #[cfg(test)]
            before_team_admission();
            let reservation = {
                let _gate = self.ingress_gate.lock().map_err(|_| unavailable())?;
                self.check_team_peer_admission(team, job, agent, chat)?;
                binding
                    .coordinator
                    .reserve_start_if_unchanged(chat, &control)
                    .map_err(|_| {
                        conflict(
                            "Owner controls changed before team startup; no worker was started",
                        )
                    })?
            };
            match binding.coordinator.prepare_owner_start(&reservation,&start,false) {
                Ok(())=>{},
                Err(error) if error.kind()==std::io::ErrorKind::WouldBlock=>return Ok(()),
                Err(_)=>return Err(conflict("Native worker authority or retained mail route changed")),
            }
            binding
                .coordinator
                .start_reserved(
                    reservation,
                    chat,
                    Some(first),
                    Some(original.client_request_id),
                    queue,
                )
                .map_err(|_| {
                    conflict("Native worker recovery failed; saved effects were preserved")
                })?;
            return Ok(());
        }
        let brief = self.team_start_owner_brief(team, job)?;
        if brief.len() > 30000 {
            return Err(conflict("Shorten the team scope before starting peers"));
        }
        let recipient = job["recipient"].as_str().ok_or_else(bad)?;
        let sender = job["sender"].as_str().ok_or_else(bad)?;
        let role = agent["role"].as_str().unwrap_or("worker");
        let text = format!(
            "Participate in this owner-authorized team project as {recipient}, role {role}. Your assignment is in the peer inbox. Acknowledge it and agree ownership before implementation. Preserve the owner scope and shared folder. Do not create a durable goal. The original owner brief below was addressed to {sender}; its manager-specific identity and duties do not change your role.\n\nQUOTED OWNER-APPROVED TEAM SCOPE\n{brief}"
        );
        let request = json!({"chat_id":chat.id,"id":delivery_id(job["key"].as_str().ok_or_else(bad)?,&chat.agent_id),"text":text,"create_goal":false,"agent_id":chat.agent_id,"connection_id":agent["connection_id"],"resume":true});
        #[cfg(test)]
        before_team_admission();
        let (status, value) = self.chat_control_guarded(
            "POST",
            "/api/messages",
            &serde_json::to_vec(&request).map_err(|_| bad())?,
            || {
                self.check_team_peer_admission(team, job, agent, chat)?;
                if binding
                    .coordinator
                    .control_token(chat)
                    .map_err(|_| unavailable())?
                    .as_ref()
                    != Some(&control)
                {
                    return Err(conflict(
                        "Owner controls changed before team bootstrap; no worker was started",
                    ));
                }
                Ok(())
            },
        );
        if status != 200 {
            return Err((status, value));
        }
        if value["accepted"] != true || value["worker_start_error"].is_string() {
            return Err(conflict(
                "Worker bootstrap was not settled; inspect its saved chat before retrying",
            ));
        }
        Ok(())
    }

    // The caller holds the same short ingress gate used by owner Stop and team
    // policy writes. After reservation, the coordinator ticket fences later
    // Stop/selection changes while slow native preparation runs outside it.
    fn check_team_peer_admission(
        &self,
        team: &Value,
        job: &Value,
        agent: &Value,
        chat: &ChatRecord,
    ) -> Result<()> {
        let binding = self.chat_ingress().ok_or_else(unavailable)?;
        if binding
            .coordinator
            .snapshot(chat)
            .map_err(|_| unavailable())?
            .is_some_and(|s| s.stop_requested || s.retired || s.last_start_error.is_some())
        {
            return Err(conflict(
                "Recipient was stopped or needs recovery; no team worker was started",
            ));
        }
        let latest = self.team_store(json!({"action":"read","id":team["id"]}))?;
        if latest["state"] != "active"
            || !latest["members"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|m| m["agent_id"] == chat.agent_id && m["chat_id"] == chat.id)
            || !latest["dispatch_policies"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|p| {
                    p["agent_id"] == chat.agent_id
                        && p["allowed"] == true
                        && p["config_hash"] == agent["config_hash"]
                })
            || !latest["dispatch_jobs"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|j| {
                    j["key"] == job["key"]
                        && matches!(
                            j["status"].as_str(),
                            Some("pending" | "activating" | "starting")
                        )
                })
        {
            return Err(conflict("Team startup permission changed before admission"));
        }
        let agents = self.team_agents()?;
        if !agents.iter().any(|a| {
            a["id"] == chat.agent_id
                && a["enabled"] == true
                && a["config_hash"] == agent["config_hash"]
        }) {
            return Err(conflict(
                "Recipient configuration or enabled state changed before admission",
            ));
        }
        let saved = self
            .registry
            .lock()
            .map_err(|_| unavailable())?
            .chat(&chat.id)
            .map_err(|_| bad())?;
        if saved != *chat || saved.state != RecordState::Active {
            return Err(conflict(
                "Saved chat selection changed before team admission",
            ));
        }
        Ok(())
    }

    fn team_store(&self, request: Value) -> Result<Value> {
        crate::teams::execute(
            &self.control_root.join("teams/teams.sqlite3"),
            &serde_json::to_vec(&request).map_err(|_| bad())?,
        )
        .map_err(|_| bad())
    }
    fn team_agents(&self) -> Result<Vec<Value>> {
        // The registry remains the authority for leases, proof and enabled state.
        let value = crate::agents::inspect_readonly(&self.authoritative_agent_root()?)
            .map_err(|_| unavailable())?;
        let mut agents = value
            .and_then(|v| v["agents"].as_array().cloned())
            .unwrap_or_default();
        for a in &mut agents {
            a["state"] = json!(if a["enabled"] == true {
                "configured"
            } else {
                "offline"
            });
        }
        Ok(agents)
    }
    fn current_team_templates(&self)->Result<BTreeMap<String,crate::native_chat_startup::NativeChatStartupAgent>> {
        let mut agents=self.runtime_roster().ok_or_else(unavailable)?.agents.clone();
        if let Some(binding)=self.chat_ingress() {
            match binding.coordinator.logical_agents() {
                Ok(current)=>for agent in current {agents.insert(agent.agent_id.clone(),agent);},
                Err(error) if error.kind()==std::io::ErrorKind::Unsupported=>{},
                Err(_)=>return Err(unavailable()),
            }
        }
        Ok(agents)
    }
    pub(in crate::service) fn teams(&self, method: &str, body: &[u8]) -> Reply {
        if method == "GET" {
            return match self.team_store(json!({"action":"list"})).and_then(|mut v| {
                v["agents"] = json!(self.team_agents()?);
                Ok(v)
            }) {
                Ok(v) => (200, v),
                Err(e) => e,
            };
        }
        if method != "POST" {
            return (405, json!({"error":"Use GET or POST for teams"}));
        }
        let request: Request = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => return bad(),
        };
        match self.team_action(request) {
            Ok(v) => (200, v),
            Err(e) => e,
        }
    }
    fn team_action(&self, request: Request) -> Result<Value> {
        match request {
            Request::Create {
                id,
                name,
                project,
                folder,
                members,
            } => self.create_native_team(id, name, project, folder, members),
            Request::Continue {
                id,
                name,
                project,
                chat_ids,
            } => {
                if chat_ids.is_empty() || chat_ids.len() > 64 {
                    return Err(bad());
                }
                let registry = self.registry.lock().map_err(|_| unavailable())?;
                let members = chat_ids
                    .iter()
                    .map(|id| {
                        registry
                            .chat(id)
                            .map(|c| Member {
                                agent_id: c.agent_id,
                                chat_id: Some(c.id),
                            })
                            .map_err(|_| bad())
                    })
                    .collect::<Result<Vec<_>>>()?;
                drop(registry);
                let list = self.team_store(json!({"action":"list"}))?;
                if let Some(team) = list["teams"].as_array().into_iter().flatten().find(|t| {
                    t["state"] != "closed"
                        && chat_ids.iter().all(|c| {
                            t["members"]
                                .as_array()
                                .into_iter()
                                .flatten()
                                .any(|m| m["chat_id"] == *c)
                        })
                }) {
                    return self.project_team(team["id"].as_str().ok_or_else(bad)?, None, None);
                }
                self.create_native_team(id, name, project, String::new(), members)
            }
            Request::Members { id, members } => {
                let _gate = self.ingress_gate.lock().map_err(|_| unavailable())?;
                let team = self.team_store(json!({"action":"read","id":id}))?;
                if team["state"] == "closed" {
                    return Err(conflict("This team has ended"));
                }
                let pending = crate::teams::pending_outbox(
                    &self.control_root.join("teams/teams.sqlite3"),
                    &id,
                    1,
                )
                .map_err(|_| unavailable())?;
                if pending["messages"]
                    .as_array()
                    .is_some_and(|m| !m.is_empty())
                {
                    return Err(conflict(
                        "Wait for pending deliveries before changing participants",
                    ));
                }
                for m in &members {
                    if team["members"].as_array().into_iter().flatten().any(|old| {
                        old["agent_id"] == m.agent_id
                            && m.chat_id.as_ref().is_some_and(|id| old["chat_id"] != *id)
                    }) {
                        return Err(conflict(
                            "Team participants retain their original saved chat",
                        ));
                    }
                }
                let rows = self.resolve_team_members(
                    &id,
                    &team["name"],
                    team["project"].as_str().ok_or_else(bad)?,
                    team["folder"].as_str().ok_or_else(bad)?,
                    members,
                )?;
                self.enroll_team(&id, &rows)?;
                self.team_store(json!({"action":"members","id":id,"members":rows.iter().map(|c|json!({"agent_id":c.agent_id,"chat_id":c.id})).collect::<Vec<_>>()}))
            }
            Request::Organize {
                id,
                mut assignments,
            } => {
                let agents = self.team_agents()?;
                for row in &mut assignments {
                    let obj = row.as_object().ok_or_else(bad)?;
                    if obj.keys().any(|k| {
                        !matches!(
                            k.as_str(),
                            "agent_id"
                                | "category"
                                | "responsibility"
                                | "manager_id"
                                | "lead"
                                | "coordinator"
                        )
                    }) {
                        return Err(bad());
                    }
                    let a = agents
                        .iter()
                        .find(|a| a["id"] == row["agent_id"])
                        .ok_or_else(bad)?;
                    row["role"] = a["role"].clone();
                }
                self.team_store(json!({"action":"organize","id":id,"assignments":assignments}))
            }
            Request::TeamStart { id, policies } => {
                let _gate = self.ingress_gate.lock().map_err(|_| unavailable())?;
                let agents = self.team_agents()?;
                for p in &policies {
                    let a = agents
                        .iter()
                        .find(|a| a["id"] == p["agent_id"])
                        .ok_or_else(bad)?;
                    if p["config_hash"] != a["config_hash"]
                        || p["allowed"].as_bool().is_none()
                    {
                        return Err(bad());
                    }
                }
                let team =
                    self.team_store(json!({"action":"team_start","id":id,"policies":policies}))?;
                self.refresh_team_mail(&team)?;
                Ok(team)
            }
            Request::Post {
                id,
                message_id,
                text,
                to,
            } => {
                self.team_store(
                    json!({"action":"post","id":id,"message_id":message_id,"text":text,"to":to}),
                )?;
                let team = crate::teams::outbox_message(
                    &self.control_root.join("teams/teams.sqlite3"),
                    &id,
                    &message_id,
                )
                .map_err(|_| bad())?;
                self.dispatch_team_outbox(&team, Some(&message_id));
                self.project_team(&id, None, None)
            }
            Request::Retry { id, message_id } => {
                let team = crate::teams::outbox_message(
                    &self.control_root.join("teams/teams.sqlite3"),
                    &id,
                    &message_id,
                )
                .map_err(|_| bad())?;
                if team["state"] != "active" {
                    return Err(conflict("Activate the team before retrying delivery"));
                }
                let message = team["messages"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|m| m["id"] == message_id)
                    .ok_or_else(bad)?;
                for r in message["deliveries"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|r| matches!(r["status"].as_str(), Some("offline" | "error")))
                {
                    self.team_store(json!({"action":"receipt","id":id,"message_id":message_id,"agent_id":r["agent_id"],"status":"pending","detail":""}))?;
                }
                let team = crate::teams::outbox_message(
                    &self.control_root.join("teams/teams.sqlite3"),
                    &id,
                    &message_id,
                )
                .map_err(|_| bad())?;
                self.dispatch_team_outbox(&team, Some(&message_id));
                self.project_team(&id, None, None)
            }
            Request::State { id, state } => {
                let team = {
                    let _gate = self.ingress_gate.lock().map_err(|_| unavailable())?;
                    self.team_store(json!({"action":"state","id":id,"state":state}))?
                };
                if matches!(state.as_str(), "paused" | "closed") {
                    for m in team["members"].as_array().into_iter().flatten() {
                        #[cfg(any(
                            windows,
                            all(target_os = "linux", feature = "native-attached-inference")
                        ))]
                        {
                            let _ = self.chat_control(
                                "POST",
                                "/api/stop",
                                &serde_json::to_vec(&json!({"chat_id":m["chat_id"]})).unwrap(),
                            );
                        }
                    }
                }
                self.refresh_team_mail(&team)?;
                self.project_team(&id, None, None)
            }
            Request::Remove { id, scope } => {
                let _gate = self.ingress_gate.lock().map_err(|_| unavailable())?;
                // Removing a session listing never cascades into owner chats/files.
                if scope.as_deref().is_some_and(|s| s != "team") {
                    return Err(conflict(
                        "Remove only the team listing here; saved chats and project files are preserved",
                    ));
                }
                self.team_store(json!({"action":"remove","id":id}))
            }
        }
    }
    fn create_native_team(
        &self,
        id: String,
        name: String,
        project: String,
        folder: String,
        members: Vec<Member>,
    ) -> Result<Value> {
        canonical(&id)?;
        if name.trim().is_empty() || name.len() > 160 || name.chars().any(char::is_control) {
            return Err(bad());
        }
        let _gate = self.ingress_gate.lock().map_err(|_| unavailable())?;
        // A response may be lost after the committed create. Match its exact
        // original selections, then return that listing without any enrollment.
        let list = self.team_store(json!({"action":"list"}))?;
        if let Some(old) = list["teams"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|t| t["id"] == id)
        {
            let old_members = old["members"].as_array().ok_or_else(bad)?;
            if old["name"] != name
                || old["project"] != project
                || members.len() != old_members.len()
                || members.iter().any(|m| {
                    !old_members.iter().any(|o| {
                        o["agent_id"] == m.agent_id
                            && m.chat_id.as_ref().is_none_or(|id| o["chat_id"] == *id)
                    })
                })
                || (!folder.is_empty()
                    && local_ai_host::filesystem::Root::open(std::path::Path::new(&folder))
                        .map_err(|_| bad())?
                        .path()
                        != std::path::Path::new(old["folder"].as_str().ok_or_else(bad)?))
            {
                return Err(conflict(
                    "This team ID belongs to its original configuration",
                ));
            }
            return self.team_store(json!({"action":"read","id":id}));
        }
        let rows = self.resolve_team_members(&id, &json!(name), &project, &folder, members)?;
        self.enroll_team(&id, &rows)?;
        let root = rows
            .first()
            .ok_or_else(bad)?
            .target
            .root()
            .to_string_lossy()
            .into_owned();
        self.team_store(json!({"action":"create","id":id,"name":name,"project":project,"folder":root,"members":rows.iter().map(|c|json!({"agent_id":c.agent_id,"chat_id":c.id})).collect::<Vec<_>>()}))
    }
    fn resolve_team_members(
        &self,
        team_id: &str,
        name: &Value,
        project: &str,
        folder: &str,
        members: Vec<Member>,
    ) -> Result<Vec<ChatRecord>> {
        if members.is_empty() || members.len() > 64 {
            return Err(bad());
        }
        let agents = self.team_agents()?;
        let roster = self.current_team_templates()?;
        let teams = self.team_store(json!({"action":"list"}))?;
        let mut registry = self.registry.lock().map_err(|_| unavailable())?;
        let selected_project = if project == "General" {
            None
        } else {
            Some(
                registry
                    .project(project)
                    .map_err(|_| bad())?
                    .source_project_id,
            )
        };
        let root = if project == "General" {
            #[cfg(any(
                windows,
                all(target_os = "linux", feature = "native-attached-inference")
            ))]
            {
                self.chat_ingress()
                    .ok_or_else(unavailable)?
                    .general_working_directory
                    .clone()
            }
            #[cfg(not(any(
                windows,
                all(target_os = "linux", feature = "native-attached-inference")
            )))]
            {
                return Err(unavailable());
            }
        } else {
            let p = registry.project(project).map_err(|_| bad())?;
            if p.state != RecordState::Active {
                return Err(bad());
            }
            p.root
        };
        let root = local_ai_host::filesystem::Root::open(&root)
            .map_err(|_| bad())?
            .path()
            .to_path_buf();
        if !folder.is_empty()
            && local_ai_host::filesystem::Root::open(std::path::Path::new(folder))
                .map_err(|_| bad())?
                .path()
                != root
        {
            return Err(conflict(
                "The team folder must match its registered native project",
            ));
        }
        let mut seen = BTreeSet::new();
        let mut chats = BTreeSet::new();
        let mut prepared = Vec::new();
        for m in members {
            if !seen.insert(m.agent_id.clone()) {
                return Err(bad());
            }
            let a = agents
                .iter()
                .find(|a| a["id"] == m.agent_id && a["temporary"] != true)
                .ok_or_else(bad)?;
            let selected = roster
                .get(&m.agent_id)
                .ok_or_else(|| conflict("Select an agent from the pinned native startup roster"))?;
            if a["profile"] != selected.model.profile_id
                || a["context_tokens"] != selected.model.context_tokens
            {
                return Err(conflict(
                    "Agent configuration differs from native startup; reload its runtime selection",
                ));
            }
            let id = team_member_chat_id(team_id, &m.agent_id, m.chat_id, a)?;
            if !chats.insert(id.clone()) { return Err(bad()); }
            if teams["teams"].as_array().into_iter().flatten().any(|t| {
                t["id"] != team_id
                    && t["state"] != "closed"
                    && t["members"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .any(|m| m["chat_id"] == id)
            }) {
                return Err(conflict(
                    "A participant already belongs to another active team",
                ));
            }
            let existing = match registry.chat(&id) {
                Ok(c) => Some(c),
                Err(crate::owner_ui_registry::RegistryError::NotFound) => None,
                Err(_) => return Err(bad()),
            };
            if let Some(c) = &existing {
                if c.state != RecordState::Active
                    || c.host_id != self.host_id
                    || c.agent_id != m.agent_id
                    || c.model.as_ref() != Some(&selected.model)
                    || c.target.root() != root
                    || selected_project != c.target.source_project_id()
                {
                    return Err(conflict(
                        "Saved participants keep their original host, project and folder",
                    ));
                }
            }
            prepared.push((id, m.agent_id, selected.model.clone(), existing));
        }
        // All selections are checked before creating metadata; no Core/model work.
        prepared
            .into_iter()
            .map(|(id, agent, model, existing)| match existing {
                Some(c) => Ok(c),
                None => registry
                    .create_chat(NewChat {
                        id,
                        name: format!("{} · {}", name.as_str().unwrap_or("Team"), agent)
                            .chars()
                            .take(80)
                            .collect(),
                        host_id: self.host_id.clone(),
                        agent_id: agent,
                        target: if project == "General" {
                            SelectTarget::General(root.clone())
                        } else {
                            SelectTarget::Project(project.into())
                        },
                        conversation_id: None,
                        model: Some(model),
                        created_ms: jiff::Timestamp::now().as_millisecond(),
                    })
                    .map_err(|_| bad()),
            })
            .collect()
    }
    fn enroll_team(&self, id: &str, chats: &[ChatRecord]) -> Result<()> {
        let roster = self.current_team_templates()?;
        let owner_directory=self.registry.lock().map_err(|_|unavailable())?.directory().to_path_buf();
        let agents = self.team_agents()?;
        let mut scopes = BTreeSet::new();
        let mut members = Vec::new();
        for c in chats {
            let selected = roster.get(&c.agent_id).ok_or_else(bad)?;
            let crate::native_chat_startup::NativeStartupCommunication::OwnerRouted {
                scopes: configured,
            } = &selected.resources.communication
            else {
                return Err(conflict(
                    "Team members need owner-routed native communication",
                ));
            };
            let scope=crate::native_chat_startup::owner_scope_for(configured,c,Some(&owner_directory)).map_err(|_|bad())?;
            scopes.insert(scope);
            let a = agents
                .iter()
                .find(|a| a["id"] == c.agent_id)
                .ok_or_else(bad)?;
            let role = match a["role"].as_str() {
                Some("manager") => NativeCommunicationRole::Manager,
                Some("worker") => NativeCommunicationRole::Worker,
                _ => NativeCommunicationRole::Unassigned,
            };
            members.push(NativeCommunicationMember {
                chat: c.clone(),
                label: c.agent_id.clone(),
                role,
                state: NativeCommunicationState::Offline,
                enabled: a["enabled"] == true,
            });
        }
        if scopes.len() != 1 {
            return Err(conflict(
                "Team participants must share one configured communication project scope",
            ));
        }
        enroll_native_communication(&self.platform_root,&NativeCommunicationEnrollmentRequest{execution_host_id:self.host_id.clone(),project_scope:scopes.into_iter().next().ok_or_else(bad)?,route:NativeCommunicationRoute::Team{team_id:uuid::Uuid::parse_str(id).map_err(|_|bad())?},members}).map_err(|_|conflict("Saved communication routes differ; choose participants with compatible retained routes"))?;
        Ok(())
    }
    fn refresh_team_mail(&self, team: &Value) -> Result<()> {
        let agents = self.team_agents()?;
        let registry = self.registry.lock().map_err(|_| unavailable())?;
        for m in team["members"].as_array().into_iter().flatten() {
            let c = registry
                .chat(m["chat_id"].as_str().ok_or_else(bad)?)
                .map_err(|_| bad())?;
            let route = retained_native_communication_route(&self.platform_root, &c)
                .map_err(|_| unavailable())?
                .ok_or_else(unavailable)?;
            let a = agents
                .iter()
                .find(|a| a["id"] == c.agent_id)
                .ok_or_else(bad)?;
            let allowed = team["state"] == "active"
                && team["dispatch_policies"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|p| {
                        p["agent_id"] == c.agent_id
                            && p["allowed"] == true
                            && p["config_hash"] == a["config_hash"]
                    });
            let enabled = team["state"] == "active" && a["enabled"] == true;
            let snapshot = self.chat_ingress()
                .map(|ingress| ingress.coordinator.snapshot(&c))
                .transpose().map_err(|_| unavailable())?.flatten();
            let stopped = snapshot.as_ref().is_some_and(|s| s.stop_requested || s.retired);
            let running = snapshot.as_ref().is_some_and(|s| {
                s.preparing || s.thread.as_ref().is_some_and(|t| matches!(t.thread_state,
                    crate::native_chat_dispatch::ThreadState::Starting
                    | crate::native_chat_dispatch::ThreadState::Running))
            });
            let state = team_mail_state(enabled, allowed, stopped, running);
            crate::communication::administer(
                &route.scope.database,
                &json!({"action":"state","id":c.agent_id,"state":state,"enabled":enabled&&!stopped}),
            )
            .map_err(|_| unavailable())?;
            crate::communication::administer(
                &route.scope.database,
                &json!({"action":"role","id":c.agent_id,"role":a["role"]}),
            )
            .map_err(|_| unavailable())?;
        }
        Ok(())
    }
    fn dispatch_team_outbox(&self, team: &Value, only: Option<&str>) {
        if team["state"] != "active" {
            return;
        }
        for m in team["messages"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|m| only.is_none_or(|id| m["id"] == id))
        {
            for r in m["deliveries"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|r| r["status"] == "pending")
            {
                let result = (|| -> Result<()> {
                    let agents = self.team_agents()?;
                    let a = agents
                        .iter()
                        .find(|a| a["id"] == r["agent_id"] && a["enabled"] == true)
                        .ok_or_else(|| conflict("Recipient is offline; no model was started"))?;
                    let member = team["members"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .find(|v| v["agent_id"] == r["agent_id"])
                        .ok_or_else(bad)?;
                    let id = delivery_id(
                        m["id"].as_str().ok_or_else(bad)?,
                        r["agent_id"].as_str().ok_or_else(bad)?,
                    );
                    let request = json!({"chat_id":member["chat_id"],"id":id,"text":m["text"],"create_goal":false,"agent_id":a["id"],"connection_id":a["connection_id"]});
                    #[cfg(any(
                        windows,
                        all(target_os = "linux", feature = "native-attached-inference")
                    ))]
                    {
                        let (status, value) = self.chat_control(
                            "POST",
                            "/api/messages",
                            &serde_json::to_vec(&request).map_err(|_| bad())?,
                        );
                        if status != 200 || value["accepted"] != true {
                            return Err(conflict(
                                "Addressed prompt was not accepted; recover its saved chat before retrying",
                            ));
                        }
                        self.team_store(json!({"action":"receipt","id":team["id"],"message_id":m["id"],"agent_id":r["agent_id"],"status":"queued","detail":"Accepted into the saved owner FIFO; recipient consumption is not yet proved"}))?;
                        Ok(())
                    }
                    #[cfg(not(any(
                        windows,
                        all(target_os = "linux", feature = "native-attached-inference")
                    )))]
                    {
                        let _ = request;
                        Err(unavailable())
                    }
                })();
                if let Err((_, error)) = result {
                    let _=self.team_store(json!({"action":"receipt","id":team["id"],"message_id":m["id"],"agent_id":r["agent_id"],"status":"error","detail":error["error"].as_str().unwrap_or("Delivery unavailable")}));
                }
            }
        }
    }
    pub(in crate::service) fn team_detail(&self, method: &str, route: &str) -> Reply {
        if method != "GET" {
            return (405, json!({"error":"Use GET for team history"}));
        }
        let (path, query) = route.split_once('?').unwrap_or((route, ""));
        let Some(id) = path.strip_prefix("/api/team/") else {
            return bad();
        };
        if canonical(id).is_err() {
            return bad();
        }
        let mut before = None;
        let mut mail = None;
        let mut focus = None;
        for part in query.split('&').filter(|v| !v.is_empty()) {
            let Some((key, value)) = part.split_once('=') else {
                return bad();
            };
            let value = match decode_query(value) {
                Some(v) => v,
                None => return bad(),
            };
            match key {
                "message_before" => {
                    before = match value.parse::<i64>() {
                        Ok(v) if v > 0 => Some(v),
                        _ => return bad(),
                    };
                }
                "before" => {
                    mail = match serde_json::from_str::<BTreeMap<String, i64>>(&value) {
                        Ok(v) if v.values().all(|v| *v > 0) => Some(v),
                        _ => return bad(),
                    };
                }
                "focus" => {
                    let ids = value
                        .split(',')
                        .filter(|id| !id.is_empty())
                        .map(str::to_owned)
                        .collect::<BTreeSet<_>>();
                    if ids.len() > 8
                        || ids
                            .iter()
                            .any(|id| crate::owner_ui_registry::validate_agent_id(id).is_err())
                    {
                        return bad();
                    }
                    focus = Some(ids);
                }
                _ => return bad(),
            }
        }
        match self.project_team_focused(id, before, mail.as_ref(), focus.as_ref()) {
            Ok(v) => (200, v),
            Err(e) => e,
        }
    }
    fn project_team(
        &self,
        id: &str,
        before: Option<i64>,
        mail: Option<&BTreeMap<String, i64>>,
    ) -> Result<Value> {
        self.project_team_focused(id, before, mail, None)
    }
    fn project_team_focused(
        &self,
        id: &str,
        before: Option<i64>,
        mail: Option<&BTreeMap<String, i64>>,
        focus: Option<&BTreeSet<String>>,
    ) -> Result<Value> {
        let mut team = self.team_store(json!({"action":"read","id":id,"before":before}))?;
        let agents = self.team_agents()?;
        let mut participants = Vec::new();
        let mut databases = BTreeMap::new();
        let mut queues = BTreeMap::new();
        for m in team["members"].as_array().into_iter().flatten() {
            let mut row = agents
                .iter()
                .find(|a| a["id"] == m["agent_id"])
                .cloned()
                .unwrap_or_else(|| json!({"enabled":false}));
            row["agent_id"] = m["agent_id"].clone();
            row["chat_id"] = m["chat_id"].clone();
            row["phase"] = json!(if row["enabled"] == true {
                "available"
            } else {
                "offline"
            });
            row["allow_team_start"] = json!(
                team["dispatch_policies"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|p| p["agent_id"] == m["agent_id"]
                        && p["allowed"] == true
                        && p["config_hash"] == row["config_hash"])
            );
            if let Some(job) = team["dispatch_jobs"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|j| j["recipient"] == m["agent_id"])
            {
                row["team_start_status"] = job["status"].clone();
                if job["error"].as_str().is_some_and(|e| !e.is_empty()) {
                    row["team_start_error"] = job["error"].clone();
                }
            }
            if let Some(a) = team["assignments"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|a| a["agent_id"] == m["agent_id"])
            {
                for (k, v) in a.as_object().ok_or_else(bad)? {
                    if k != "agent_id" && k != "role" {
                        row[k] = v.clone();
                    }
                }
            }
            if let Some(chat_id) = m["chat_id"].as_str() {
                let chat = self
                    .registry
                    .lock()
                    .map_err(|_| unavailable())?
                    .chat(chat_id)
                    .map_err(|_| bad())?;
                if chat.state != RecordState::Active {
                    row["phase"] = json!("removed");
                } else {
                    let root = self
                        .registry
                        .lock()
                        .map_err(|_| unavailable())?
                        .chat_resource_root(chat_id)
                        .map_err(|_| bad())?;
                    queues.insert(chat.agent_id.clone(), (chat.id.clone(), root));
                    let mut task = json!({"active":false,"phase":"available"});
                    #[cfg(any(
                        windows,
                        all(target_os = "linux", feature = "native-attached-inference")
                    ))]
                    self.apply_worker_projection(&chat, &mut task);
                    // Only the requested focus window reads bounded transcript
                    // and activity pages; the remaining roster is passive state.
                    if focus.map_or(participants.len() < 6, |ids| ids.contains(&chat.agent_id)) {
                        let (code, observed) =
                            self.chat_read("GET", &format!("/api/chat/{chat_id}"));
                        if code == 200 {
                            task = observed;
                        } else if observed["history_unavailable"] == true {
                            task["history_error"] = observed["history_error"].clone();
                        }
                        match self.generated_files(chat_id, None) {
                            Ok(files) => {
                                if let (Some(target), Some(files)) =
                                    (task.as_object_mut(), files.as_object())
                                {
                                    target.extend(
                                        files
                                            .iter()
                                            .map(|(key, value)| (key.clone(), value.clone())),
                                    );
                                }
                            }
                            Err((_, error)) => {
                                task["files_available"] = json!(false);
                                task["files_error"] = error["error"].clone();
                            }
                        }
                    }
                    if task["worker_attached"] == true || task["error"].is_string() {
                        row["phase"] = task["phase"].clone();
                    }
                    row["task"] = task;
                    match retained_native_communication_route(&self.platform_root, &chat) {
                        Ok(Some(route)) => {
                            databases.insert(
                                local_ai_core::Sha256Digest::hash(
                                    route.scope.database.to_string_lossy().as_bytes(),
                                )
                                .to_string()[..12]
                                    .to_string(),
                                route.scope.database,
                            );
                        }
                        Ok(None) => {}
                        Err(_) => {
                            row["communication_error"] =
                                json!("Retained mail route could not be verified")
                        }
                    }
                }
            }
            participants.push(row);
        }
        let ids = team["members"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|m| m["agent_id"].as_str())
            .collect::<BTreeSet<_>>();
        let mut comms = Vec::new();
        for (source, path) in databases {
            let db = rusqlite::Connection::open_with_flags(
                path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .map_err(|_| unavailable())?;
            db.busy_timeout(std::time::Duration::from_millis(500))
                .map_err(|_| unavailable())?;
            let mut stmt=db.prepare("SELECT seq,message_id,sender,recipient,kind,message,reply_to,delivered_turn FROM messages WHERE seq<? ORDER BY seq DESC LIMIT 120").map_err(|_|unavailable())?;
            let rows=stmt.query_map([mail.and_then(|m|m.get(&source).copied()).unwrap_or(i64::MAX)],|r|Ok(json!({"source":source,"seq":r.get::<_,i64>(0)?,"message_id":r.get::<_,String>(1)?,"sender":r.get::<_,String>(2)?,"recipient":r.get::<_,String>(3)?,"kind":r.get::<_,String>(4)?,"message":r.get::<_,String>(5)?,"reply_to":r.get::<_,Option<String>>(6)?,"delivered_turn":r.get::<_,Option<String>>(7)?}))).map_err(|_|unavailable())?;
            for row in rows {
                let row = row.map_err(|_| unavailable())?;
                if ids.contains(row["sender"].as_str().unwrap_or(""))
                    && ids.contains(row["recipient"].as_str().unwrap_or(""))
                {
                    comms.push(row);
                }
            }
        }
        // The editable FIFO is independent of team outbox acceptance. Reflect
        // its committed state without changing receipts or claiming model read.
        if let Some(messages) = team["messages"].as_array_mut() {
            for message in messages {
                let Some(id) = message["id"].as_str().map(str::to_owned) else {
                    continue;
                };
                for receipt in message["deliveries"]
                    .as_array_mut()
                    .into_iter()
                    .flatten()
                    .filter(|r| r["status"] == "queued")
                {
                    let Some(agent) = receipt["agent_id"].as_str() else {
                        continue;
                    };
                    let Some((chat, root)) = queues.get(agent) else {
                        continue;
                    };
                    let queue = root.join("owner-prompts.sqlite");
                    if !queue.exists() {
                        continue;
                    }
                    let observed =
                        (|| -> std::result::Result<String, Box<dyn std::error::Error>> {
                            let directory = local_ai_host::filesystem::Root::open(root)?;
                            directory.open_read("owner-prompts.sqlite")?;
                            let db = rusqlite::Connection::open_with_flags(
                                &queue,
                                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
                            )?;
                            db.busy_timeout(std::time::Duration::from_millis(500))?;
                            Ok(db.query_row(
                                "SELECT state FROM prompts WHERE id=? AND chat_id=?",
                                rusqlite::params![delivery_id(&id, agent), chat],
                                |r| r.get::<_, String>(0),
                            )?)
                        })();
                    match observed {
                        Ok(state) if matches!(state.as_str(), "submitted" | "cancelled") => {
                            receipt["status"] = json!(state);
                            receipt["detail"] = json!(
                                "Observed from the saved owner FIFO; submission is not model delivery or completion"
                            );
                        }
                        Ok(_) => {}
                        Err(_) => {
                            receipt["observation_error"] =
                                json!("Saved FIFO receipt is unavailable; no delivery was inferred")
                        }
                    }
                }
            }
        }
        team["participants"] = json!(participants);
        team["communications"] = json!(comms);
        team["stop_result"] = json!({});
        Ok(team)
    }
}
fn decode_query(value: &str) -> Option<String> {
    let mut bytes = Vec::new();
    let mut p = value.as_bytes().iter().copied();
    while let Some(b) = p.next() {
        match b {
            b'%' => {
                let a = p.next()?;
                let b = p.next()?;
                bytes.push(u8::from_str_radix(std::str::from_utf8(&[a, b]).ok()?, 16).ok()?);
            }
            b'+' => bytes.push(b' '),
            _ => bytes.push(b),
        }
    }
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fresh_team_slots_do_not_adopt_stopped_chat_history() {
        let team=uuid::Uuid::new_v4().to_string();let previous=uuid::Uuid::new_v4().to_string();
        let mut agent=json!({"state":"available","chat_id":previous});
        let fresh=team_member_chat_id(&team,"W1",None,&agent).unwrap();
        assert_ne!(fresh,previous);assert_eq!(fresh,delivery_id(&team,"W1"));
        assert_eq!(team_member_chat_id(&team,"W1",Some(previous.clone()),&agent).unwrap(),previous);
        agent["state"]=json!("working");
        assert_eq!(team_member_chat_id(&team,"W1",None,&agent).unwrap(),previous);
        assert!(team_member_chat_id(&team,"W1",Some(fresh),&agent).is_err());
    }

    #[test]
    fn team_start_uses_direct_manager_owner_acceptance_without_a_team_post() {
        use crate::owner_ui_registry::*;
        let temp = tempfile::tempdir().unwrap();
        let make = |name: &str| { let p = temp.path().join(name); local_ai_host::private_fs::create_directory(&p).unwrap(); p.canonicalize().unwrap() };
        let platform = make("platform"); let control = make("control"); let project = make("project");
        let mut registry = OwnerUiRegistry::open(&make("registry"), &platform, "H1").unwrap();
        let chat = registry.create_chat(NewChat { id:uuid::Uuid::new_v4().to_string(), name:"Manager".into(), host_id:"H1".into(), agent_id:"M1".into(), target:SelectTarget::General(project), conversation_id:None, model:None, created_ms:1 }).unwrap();
        let root = registry.chat_resource_root(&chat.id).unwrap();
        super::super::chat_control::prepare_chat_root(&platform, &root).unwrap();
        let prompt_id = uuid::Uuid::new_v4().to_string();
        crate::native_prompt_inbox::enqueue_owner_received(&root.join("owner-prompts.sqlite"), &root, &chat, &prompt_id, json!({"text":"Owner-approved full-tools task"}), 1_800_000_000_001, false).unwrap();
        let owner = OwnerApi::new(registry, "H1".into(), platform, control);
        let team = json!({"members":[{"agent_id":"M1","chat_id":chat.id}],"owner_brief":""});
        assert_eq!(owner.team_start_owner_brief(&team, &json!({"sender":"M1"})).unwrap(), "Owner-approved full-tools task");
        assert!(owner.team_start_owner_brief(&team, &json!({"sender":"W9"})).is_err());
        let panel = json!({"owner_brief":"Agents panel owner scope"});
        assert_eq!(owner.team_start_owner_brief(&panel, &json!({})).unwrap(), "Agents panel owner scope");
    }

    #[test]
    fn owner_stop_between_peer_inspection_and_bootstrap_admission_preserves_stop_without_starting()
    {
        use crate::{
            native_chat_coordinator::*, owner_ui_registry::*, service::NativeChatIngressBinding,
        };
        use std::{
            path::Path,
            sync::{
                Arc,
                atomic::{AtomicUsize, Ordering},
            },
        };
        let temp = tempfile::tempdir().unwrap();
        let make = |name: &str| {
            let path = temp.path().join(name);
            local_ai_host::private_fs::create_directory(&path).unwrap();
            path.canonicalize().unwrap()
        };
        let platform = make("platform");
        let control = make("control");
        let project = make("project");
        let registry_root = make("registry");
        let mut registry =
            OwnerUiRegistry::open(&registry_root, &platform, "team-stop-fixture").unwrap();
        let model = ModelProfileReference {
            profile_id: "explicit-no-model".into(),
            context_tokens: 65536,
            manifest_sha256: Some(local_ai_core::Sha256Digest::hash(b"explicit no model")),
        };
        let chat = registry
            .create_chat(NewChat {
                id: uuid::Uuid::new_v4().to_string(),
                name: "Stopped peer fixture".into(),
                host_id: "team-stop-fixture".into(),
                agent_id: "D2".into(),
                target: SelectTarget::General(project.clone()),
                conversation_id: None,
                model: Some(model.clone()),
                created_ms: 1,
            })
            .unwrap();
        let starts = Arc::new(AtomicUsize::new(0));
        let count = starts.clone();
        let coordinator = Arc::new(
            NativeChatCoordinator::new(
                "team-stop-fixture".into(),
                platform.clone(),
                Arc::new(move |_: &NativeChatWorkerStartRequest| {
                    count.fetch_add(1, Ordering::SeqCst);
                    Err(std::io::Error::other(
                        "No inference permitted in component fixture",
                    ))
                }),
            )
            .unwrap(),
        );
        let owner = Arc::new(OwnerApi::new(
            registry,
            "team-stop-fixture".into(),
            platform.clone(),
            control,
        ));
        owner
            .attach_chat_ingress(NativeChatIngressBinding {
                coordinator: coordinator.clone(),
                initial_agent_id: "D2".into(),
                initial_model: model,
                general_working_directory: project,
                owner_iana_zone: "America/Phoenix".into(),
                initial_access: OwnerAccessMode::Limited,
                initial_thinking: OwnerThinkingEffort::High,
                connection_id: "fixture".into(),
                owner_library: None,
                runtime_roster: None,
            })
            .unwrap();
        let id = uuid::Uuid::new_v4().to_string();
        let key = uuid::Uuid::new_v4().to_string();
        let hash = local_ai_core::Sha256Digest::hash(b"explicit fixture config").to_string();
        owner.team_store(json!({"action":"create","id":id,"name":"Stop fence fixture","project":"General","folder":"","members":[{"agent_id":"D1","chat_id":uuid::Uuid::new_v4().to_string()},{"agent_id":"D2","chat_id":chat.id}]})).unwrap();
        owner.team_store(json!({"action":"team_start","id":id,"policies":[{"agent_id":"D2","allowed":true,"config_hash":hash}]})).unwrap();
        let mut team=owner.team_store(json!({"action":"claim_start","id":id,"key":key,"message_id":"retained-fixture-mail","sender":"D1","recipient":"D2","config_hash":hash})).unwrap();
        team["owner_brief"] = json!("Owner-approved test scope; no inference is permitted");
        let job = team["dispatch_jobs"][0].clone();
        let late = coordinator.clone();
        let stopped = chat.clone();
        BEFORE_TEAM_ADMISSION.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                late.stop(&stopped).unwrap();
            }))
        });
        let error = owner
            .start_team_peer(
                &team,
                &job,
                &json!({"enabled":true,"config_hash":hash,"connection_id":"fixture"}),
                &chat,
            )
            .unwrap_err();
        assert_eq!(error.0, 409);
        assert!(
            error.1["error"].as_str().unwrap().contains("stopped"),
            "{error:?}"
        );
        assert!(coordinator.snapshot(&chat).unwrap().unwrap().stop_requested);
        assert_eq!(starts.load(Ordering::SeqCst), 0);
        let root = owner
            .registry
            .lock()
            .unwrap()
            .chat_resource_root(&chat.id)
            .unwrap();
        assert!(!root.join(Path::new("core")).exists());
        assert!(
            !root.join("owner-prompts.sqlite").exists(),
            "The guarded rejection must precede FIFO acceptance"
        );
    }
    #[test]
    fn owner_delivery_ids_are_stable_distinct_and_original_compatible() {
        assert_eq!(
            delivery_id("c0000000-0000-4000-8000-000000000001", "D1"),
            delivery_id("c0000000-0000-4000-8000-000000000001", "D1")
        );
        assert_ne!(delivery_id("message", "D1"), delivery_id("message", "D2"));
        canonical(&delivery_id("message", "D1")).unwrap();
    }
    #[test]
    fn team_ui_does_not_accept_internal_receipts_or_worker_activation() {
        for action in ["receipt", "claim_start", "start_progress"] {
            assert!(
                serde_json::from_value::<Request>(
                    json!({"action":action,"id":uuid::Uuid::new_v4()})
                )
                .is_err()
            );
        }
    }
    #[test]
    fn communication_cursor_decoding_is_bounded_to_valid_utf8() {
        assert_eq!(decode_query("%7B%22x%22%3A2%7D"), Some("{\"x\":2}".into()));
        assert!(decode_query("%ff").is_none());
        assert!(decode_query("%0").is_none());
    }
    #[test]
    fn team_mail_status_tracks_running_peers_before_start_permission() {
        assert_eq!(team_mail_state(true, true, false, true), "working");
        assert_eq!(team_mail_state(true, false, false, true), "working");
        assert_eq!(team_mail_state(true, true, false, false), "ready_for_team_start");
        assert_eq!(team_mail_state(true, false, false, false), "available");
        assert_eq!(team_mail_state(false, true, false, true), "offline");
        assert_eq!(team_mail_state(true, true, true, true), "offline");
    }
}
