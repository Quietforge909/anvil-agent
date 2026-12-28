//! Explicit owner Stop/Exit only. Maintenance pauses keep durable jobs alive.
use super::OwnerApi;
use crate::owner_ui_registry::ChatRecord;
use local_ai_host::filesystem::Root;
use serde_json::{json,Value};
use std::{io,io::Read,path::Path};

fn cancel(chat:&ChatRecord,root:&Path,wait:bool)->io::Result<Value> {
    let processes=local_ai_tools::process::native_windows::cancel_chat_processes(
        &root.join("durable-processes"),chat.conversation_id,if wait {5_000}else{0})
        .unwrap_or_else(|e|json!({"complete":false,"errors":[e.to_string()]}));
    let terminals=if wait {local_ai_tools::process::native_windows::terminal::cancel_chat_terminals(
        &root.join("durable-terminals"),chat.conversation_id,jiff::Timestamp::now().as_millisecond())}
        else {local_ai_tools::process::native_windows::terminal::request_chat_terminal_cancellation(
            &root.join("durable-terminals"),chat.conversation_id,jiff::Timestamp::now().as_millisecond())}
        .unwrap_or_else(|e|json!({"complete":false,"errors":[e.to_string()]}));
    let result=json!({"chat_id":chat.id,"conversation_id":chat.conversation_id,
        "observed_at_ms":jiff::Timestamp::now().as_millisecond(),
        "requested":!wait,"waiting_for_agent":!wait,
        "complete":processes["complete"]==true && terminals["complete"]==true,
        "processes":processes,"terminals":terminals});
    if root.try_exists()? {
        super::super::publish_private_record(&Root::open(root).map_err(io::Error::other)?,"owned-job-stop.json",&result)?;
    }
    Ok(result)
}
impl OwnerApi {
    pub(super) fn owned_job_stop_observation(&self,chat:&ChatRecord)->Option<Value> {
        let path=self.platform_root.join("tool-runtime/chats").join(chat.conversation_id.to_string());
        let root=Root::open(&path).ok()?;
        let (file,state)=root.open_read("owned-job-stop.json").ok()?;
        if state.links!=1 {return None;}
        let mut bytes=Vec::new();file.take(512*1024).read_to_end(&mut bytes).ok()?;
        let value:Value=serde_json::from_slice(&bytes).ok()?;
        if value["chat_id"]!=chat.id {return None;}
        Some(value)
    }
    pub(super) fn stop_owned_chat_jobs(&self,id:&str)->io::Result<Value> {
        let (chat,root)={
            let registry=self.registry.lock().map_err(|_|io::Error::other("Owner registry unavailable"))?;
            (registry.chat(id).map_err(io::Error::other)?,registry.chat_resource_root(id).map_err(io::Error::other)?)
        };
        let binding=self.chat_ingress().ok_or_else(||io::Error::other("Chat runtime unavailable"))?;
        let pending=json!({"chat_id":id,"requested":true,"complete":false,
            "waiting_for_agent":true,"observed_at_ms":jiff::Timestamp::now().as_millisecond()});
        if root.try_exists()? {
            super::super::publish_private_record(&Root::open(&root).map_err(io::Error::other)?,"owned-job-stop.json",&pending)?;
        }
        let serial=self.owned_job_cleanup.clone();
        std::thread::Builder::new().name("owner-job-stop".into()).spawn(move|| {
            let cleanup=|wait| {
                let _guard=serial.lock().map_err(|_|io::Error::other("Owned job cleanup unavailable"))?;
                cancel(&chat,&root,wait)
            };
            // Promptly signal existing jobs, then cover any in-flight launch
            // after the old actor has returned. Never wait in the HTTP thread.
            let result=binding.coordinator.during_owner_stop(&chat,||cleanup(false))
                .and_then(|_|binding.coordinator.after_owner_stop(&chat,||cleanup(true)));
            if let Err(error)=result {
                if let Ok(root)=Root::open(&root) {
                    let _=super::super::publish_private_record(&root,"owned-job-stop.json",
                        &json!({"chat_id":chat.id,"complete":false,"error":error.to_string()}));
                }
            }
        })?;
        Ok(pending)
    }
    pub(in crate::service) fn stop_all_owned_jobs(&self)->io::Result<Value> {
        let chats={
            let registry=self.registry.lock().map_err(|_|io::Error::other("Owner registry unavailable"))?;
            registry.chats(true).map_err(io::Error::other)?.into_iter()
                .map(|chat|registry.chat_resource_root(&chat.id).map(|root|(chat,root)).map_err(io::Error::other))
                .collect::<io::Result<Vec<_>>>()?
        };
        let _guard=self.owned_job_cleanup.lock().map_err(|_|io::Error::other("Owned job cleanup unavailable"))?;
        let mut results=Vec::new();
        for (chat,root) in chats {
            results.push(cancel(&chat,&root,true).unwrap_or_else(|e|json!({"chat_id":chat.id,"complete":false,"error":e.to_string()})));
        }
        Ok(json!({"complete":results.iter().all(|r|r["complete"]==true),"chats":results}))
    }
}
