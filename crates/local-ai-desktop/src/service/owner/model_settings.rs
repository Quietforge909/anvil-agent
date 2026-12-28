//! Owner-selected defaults and journaled same-task inference takeover.
//! No endpoint here starts inference, resizes a recipe, or rewrites Core history.
use super::OwnerApi;
use crate::{native_chat_startup::*,native_chat_coordinator::NativeChatWorkerFactory,
    owner_ui_registry::{ChatRecord,RecordState},cumulative_agent_session::CumulativeAgentSessionStore};
use local_ai_core::Sha256Digest;
use local_ai_host::filesystem::Root;
use local_ai_store::EvidenceStore;
use serde::Deserialize;
use serde_json::{Value,json};
use std::io;

fn error(message:impl std::fmt::Display)->io::Error{io::Error::other(message.to_string())}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DefaultsRequest{variant_id:Sha256Digest,logical_agent_id:String,revision:u64}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TakeoverRequest{chat_id:String,variant_id:Sha256Digest,request_id:String,revision:u64}
impl OwnerApi {
    pub(in crate::service) fn model_settings_control(&self,method:&str,route:&str,body:&[u8])->Option<(u16,Value)>{
        if !matches!((method,route),("GET","/api/settings")|("POST","/api/settings")|("POST","/api/takeover")){return None}
        let result=(||->io::Result<Value>{
            let ingress=self.chat_ingress().ok_or_else(||error("The verified native model runtime is not attached"))?;
            if method=="GET" {return Ok(json!({"catalog":ingress.coordinator.model_catalog_metadata()?,"selection":ingress.coordinator.model_defaults_metadata()?,"runtime_checked":false,"availability_source":"retained_configuration_and_qualification","applies_to":"new chats; saved chats retain their selected model until explicit takeover"}));}
            let _gate=self.ingress_gate.lock().map_err(|_|error("Owner lifecycle is unavailable"))?;
            if route=="/api/settings" {
                let request:DefaultsRequest=serde_json::from_slice(body).map_err(error)?;
                let saved=ingress.coordinator.save_model_defaults(request.revision,&request.logical_agent_id,request.variant_id)?;
                return Ok(json!({"saved":true,"selection":saved,"applies_to":"new chats","inference_started":false}));
            }
            let request:TakeoverRequest=serde_json::from_slice(body).map_err(error)?;
            self.refresh_worker_projection(&request.chat_id)?;
            let chat=self.registry.lock().map_err(|_|error("Saved chat registry is unavailable"))?.chat(&request.chat_id).map_err(error)?;
            if chat.state!=RecordState::Active || chat.host_id!=self.host_id {return Err(error("Select an active chat on this execution host"));}
            let result=ingress.coordinator.with_inactive_factory_control(&chat,|factory|self.takeover_stopped(&request,&chat,factory))??;
            let current=self.registry.lock().map_err(|_|error("Saved chat registry is unavailable"))?.chat(&chat.id).map_err(error)?;
            ingress.coordinator.selection_changed(&current)?;
            Ok(result)
        })();
        Some(match result{Ok(value)=>(200,value),Err(e)=>(409,json!({"error":e.to_string(),"error_code":"native_model_selection_not_applied","inference_started":false}))})
    }
    fn takeover_stopped(&self,request:&TakeoverRequest,chat:&ChatRecord,factory:&dyn NativeChatWorkerFactory)->io::Result<Value>{
        let journal=NativeModelTakeoverJournal::new(&self.platform_root);
        if let Some(receipt)=journal.read(&request.request_id)? {
            if receipt.chat_id!=request.chat_id || receipt.after.variant.identity()?!=request.variant_id {return Err(error("This takeover request belongs to another exact destination"));}
            if receipt.phase==NativeModelTakeoverPhase::RolledBack{return Err(error("This takeover was rolled back; use a new request identity"));}
            if receipt.phase==NativeModelTakeoverPhase::Committed {
                let current=factory.chat_model_selection(chat)?;
                return Ok(json!({"takeover":receipt.public(),"chat":chat,"currently_selected":current.identity()?==receipt.after.identity()?,"inference_started":false}));
            }
            return self.finish_takeover(receipt,chat,factory);
        }
        if let Some(receipt)=journal.pending_for_chat(chat)? {
            if receipt.after.variant.identity()?!=request.variant_id {return Err(error("Recover the existing pending model change before choosing another destination"));}
            return self.finish_takeover(receipt,chat,factory);
        }
        if chat.revision!=request.revision {return Err(error("The chat changed; refresh its current revision before takeover"));}
        let (task,checkpoint,session)=self.settled_takeover_boundary(chat)?;
        let prepared=factory.prepare_chat_model_takeover(chat,request.variant_id,&request.request_id)?;
        let receipt=NativeModelTakeoverReceipt{version:if prepared.before.is_some(){1}else{2},revision:1,request_id:request.request_id.clone(),phase:NativeModelTakeoverPhase::Prepared,execution_host_id:self.host_id.clone(),chat_id:chat.id.clone(),conversation_id:chat.conversation_id,task_id:task,source_checkpoint_sha256:checkpoint,source_session_sha256:session,original_chat:chat.clone(),before:prepared.before,after:prepared.after,imported_origin:prepared.imported_origin,committed_chat_revision:None};
        journal.save(None,&receipt)?;
        self.finish_takeover(receipt,chat,factory)
    }
    pub(in crate::service::owner) fn settled_takeover_boundary(&self,chat:&ChatRecord)->io::Result<(local_ai_core::TaskId,Sha256Digest,Sha256Digest)>{
        let root=self.platform_root.join("tool-runtime/chats").join(chat.conversation_id.to_string());
        let core=root.join("core");
        let (binding,_)=crate::owner_intent::retained_goal_context(&core,chat).map_err(error)?;
        let scope=chat.core_binding.as_ref().and_then(|b|b.session.as_ref()).ok_or_else(||error("The saved native Core task is not attached"))?;
        let evidence=EvidenceStore::open_existing(core.join("evidence"),32*1024*1024).map_err(error)?;
        Root::open(&core.join("workflow/agent-sessions"))?;
        let session=CumulativeAgentSessionStore::open(core.join("workflow/agent-sessions")).map_err(error)?.load(&evidence,scope).map_err(error)?;
        let status=crate::native_chat_worker::read_retained_status(&root,&evidence,chat).map_err(error)?.ok_or_else(||error("The source worker has no verified retained status"))?;
        let Some(session)=session else {return pre_model_takeover_boundary(chat,&root,&status);};
        if session.record.pending_turn.is_some(){return Err(error("Reconcile the original pending model/tool turn before changing models; its effects were not replayed"));}
        // A dead model transport can fail exact token counting before a new
        // inference exists. Requiring that transport to recover before an
        // explicit takeover would make recovery circular. The verified settled
        // head must still match; pending turns/effects remain rejected above.
        let settled_preflight=settled_tokenizer_failure(&status,session.evidence_sha256,
            session.record.last_step.as_ref().map(|step|step.model_turn_id()),session.record.pending_turn.is_some());
        let settled_failed_model=settled_failed_model_failure(&status,&session,&evidence,&core)?;
        if (status.error.is_some() || matches!(status.phase,crate::native_chat_worker::NativeWorkerPhase::NeedsReconciliation|crate::native_chat_worker::NativeWorkerPhase::RecoverableFailure)) && !settled_preflight && !settled_failed_model {return Err(error("Reconcile the original worker failure before takeover; the same task is preserved"));}
        let checkpoint=status.checkpoint.ok_or_else(||error("The source worker has no retained checkpoint"))?;
        if checkpoint.checkpoint.task_id!=binding.task_id || !checkpoint.checkpoint.open_external_handles.is_empty(){return Err(error("Reconcile the retained external handles before takeover"));}
        // Owner FIFO remains in the same chat; pending messages are not copied,
        // claimed or dispatched by a model selection transaction.
        Ok((binding.task_id,checkpoint.checkpoint.integrity_sha256,session.evidence_sha256))
    }
    fn finish_takeover(&self,mut receipt:NativeModelTakeoverReceipt,chat:&ChatRecord,factory:&dyn NativeChatWorkerFactory)->io::Result<Value>{
        let (task,checkpoint,session)=self.settled_takeover_boundary(chat)?;
        if task!=receipt.task_id || checkpoint!=receipt.source_checkpoint_sha256 || session!=receipt.source_session_sha256 {return Err(error("Core work changed after takeover staging; the retained transaction needs reconciliation"));}
        let mut destination=receipt.original_chat.clone();destination.model=Some(receipt.after.variant.agent()?.model.clone());
        if chat.target!=receipt.original_chat.target || chat.agent_id!=receipt.original_chat.agent_id || chat.conversation_id!=receipt.conversation_id {return Err(error("The logical chat or project changed during takeover"));}
        let journal=NativeModelTakeoverJournal::new(&self.platform_root);
        let after=receipt.after.identity()?;
        let before=receipt.before.as_ref().map(NativeChatModelSelection::identity).transpose()?;
        let needs_commit=if let Some(before)=before {
            let actual=factory.chat_model_selection(chat).or_else(|_|factory.chat_model_selection(&receipt.original_chat)).or_else(|_|factory.chat_model_selection(&destination))?.identity()?;
            if actual!=before&&actual!=after{let prior=receipt.revision;receipt.revision+=1;receipt.phase=NativeModelTakeoverPhase::RolledBack;journal.save(Some(prior),&receipt)?;return Err(error("A newer model selection replaced this takeover; it was preserved"));}
            actual==before
        } else {
            let actual=factory.retained_chat_model_selection(chat).or_else(|_|factory.retained_chat_model_selection(&destination))?.map(|s|s.identity()).transpose()?;
            match actual {None=>true,Some(id)if id==after=>false,Some(_)=>{let prior=receipt.revision;receipt.revision+=1;receipt.phase=NativeModelTakeoverPhase::RolledBack;journal.save(Some(prior),&receipt)?;return Err(error("A newer local model selection replaced this imported takeover; it was preserved"));}}
        };
        if chat.model!=destination.model && chat.revision!=receipt.original_chat.revision {
            if !needs_commit {factory.rollback_chat_model_selection(&receipt.original_chat,after,receipt.before.as_ref())?;}
            let prior=receipt.revision;receipt.revision+=1;receipt.phase=NativeModelTakeoverPhase::RolledBack;journal.save(Some(prior),&receipt)?;
            return Err(error("The chat changed during takeover; no newer metadata was replaced. Refresh and choose the model again"));
        }
        if receipt.phase==NativeModelTakeoverPhase::Prepared {let prior=receipt.revision;receipt.revision+=1;receipt.phase=NativeModelTakeoverPhase::Applying;journal.save(Some(prior),&receipt)?;}
        if needs_commit {factory.commit_chat_model(&destination,before,&receipt.after)?;}
        let updated=if chat.model==destination.model {chat.clone()}else{
            match self.registry.lock().map_err(|_|error("Saved chat registry is unavailable"))?.set_chat_model(&chat.id,chat.revision,&chat.agent_id,destination.model.clone().unwrap()) {
                Ok(updated)=>updated,
                Err(e)=>{
                    // Exact pointer CAS cannot erase any successor selection.
                    factory.rollback_chat_model_selection(&receipt.original_chat,after,receipt.before.as_ref())?;
                    let prior=receipt.revision;receipt.revision+=1;receipt.phase=NativeModelTakeoverPhase::RolledBack;journal.save(Some(prior),&receipt)?;
                    return Err(error(e));
                }
            }
        };
        let prior=receipt.revision;receipt.revision+=1;receipt.phase=NativeModelTakeoverPhase::Committed;receipt.committed_chat_revision=Some(updated.revision);journal.save(Some(prior),&receipt)?;
        Ok(json!({"takeover":receipt.public(),"chat":updated,"currently_selected":true,"inference_started":false}))
    }
}

/// A failed inference with no accepted response cannot have proposed a tool.
/// Reuse Core's exact terminal/cleanup verification instead of asking the dead
/// engine to recover merely to allow an owner-selected replacement. A settled
/// quarantine diagnostic concerns the old runtime, not successor selection. Earlier
/// completed tool history is preserved; only the current unresolved boundary matters.
fn settled_failed_model_failure(status:&crate::native_chat_worker::NativeWorkerStatus,
    session:&crate::cumulative_agent_session::CumulativeAgentSessionReceipt,
    evidence:&EvidenceStore,core:&std::path::Path)->io::Result<bool> {
    use crate::cumulative_agent_session::CumulativeAgentSessionStep;
    use local_ai_memory::ModelTurnOutcome;
    let Some(CumulativeAgentSessionStep::ModelTerminal {model_turn_id,outcome:outcome @ (ModelTurnOutcome::Failed|ModelTurnOutcome::Quarantined),failure_evidence_sha256:Some(failure)})=session.record.last_step.as_ref() else {return Ok(false)};
    if session.record.pending_turn.is_some() || status.task_success_verdict
        || status.last_model_turn!=Some(*model_turn_id) || status.session_evidence_sha256!=Some(session.evidence_sha256)
        || status.task_id!=Some(session.record.scope.task_id)
        || !status.checkpoint.as_ref().is_some_and(|c|c.checkpoint.task_id==session.record.scope.task_id
            &&c.checkpoint.current_action_attempt_id.is_none()&&c.checkpoint.open_external_handles.is_empty()) {return Ok(false);}
    let memory=local_ai_memory::ReadOnlyMemoryView::open(&core.join("memory.db"),std::time::Duration::from_millis(500)).map_err(error)?;
    if memory.model_permit_head().map_err(error)?.is_some_and(|p|p.current_turn_id.is_some()){return Ok(false);}
    let Some(terminal)=memory.settled_model_runtime(session.record.scope.task_id,evidence).map_err(error)? else {return Ok(false)};
    if !failed_terminal_matches(*model_turn_id,*outcome,*failure,&terminal){return Ok(false);}
    evidence.verify(terminal.cleanup_evidence_sha256).map_err(error)?;
    evidence.verify(*failure).map_err(error)?;
    Ok(true)
}
fn failed_terminal_matches(turn:local_ai_core::ModelTurnId,outcome:local_ai_memory::ModelTurnOutcome,failure:Sha256Digest,
    terminal:&local_ai_memory::ModelTurnTerminalResult)->bool {
    matches!(outcome,local_ai_memory::ModelTurnOutcome::Failed|local_ai_memory::ModelTurnOutcome::Quarantined)
        &&terminal.turn_id==turn&&terminal.outcome==outcome
        &&terminal.response_evidence_sha256.is_none()&&terminal.failure_evidence_sha256==Some(failure)
}

fn settled_tokenizer_failure(status:&crate::native_chat_worker::NativeWorkerStatus,
    session_sha:Sha256Digest,last_settled_turn:Option<local_ai_core::ModelTurnId>,pending:bool)->bool {
    let known_read_only=status.failure.as_ref().map_or_else(
        // Compatibility for already retained legacy failures; new workers use
        // the typed exact-boundary receipt, not displayed-message matching.
        ||status.error.as_deref().is_some_and(|e|e.starts_with("exact token counter failed:")||e.starts_with("the exact model preflight failed:")),
        |failure|status.checkpoint.as_ref().is_some_and(|checkpoint|
            failure.matches(Some(session_sha),last_settled_turn,checkpoint.checkpoint.integrity_sha256)));
    status.phase==crate::native_chat_worker::NativeWorkerPhase::RecoverableFailure
        &&known_read_only
        &&!pending&&!status.task_success_verdict
        &&status.session_evidence_sha256==Some(session_sha)
        &&last_settled_turn.is_some()&&status.last_model_turn==last_settled_turn
}

/// Initial tokenization can fail before the first session/model request exists.
/// This is a different, positively verified boundary, not a missing-history
/// fallback. Its domain-separated digest is absence evidence in the existing
/// takeover journal; no AgentSession or response is manufactured.
fn pre_model_takeover_boundary(chat:&ChatRecord,root:&std::path::Path,status:&crate::native_chat_worker::NativeWorkerStatus)
    ->io::Result<(local_ai_core::TaskId,Sha256Digest,Sha256Digest)> {
    use crate::native_chat_worker::NativeWorkerPhase;
    let scope=chat.core_binding.as_ref().and_then(|b|b.session.as_ref()).ok_or_else(||error("The original Core scope is absent"))?;
    if status.task_id!=Some(scope.task_id)||status.core_binding!=chat.core_binding||status.last_model_turn.is_some()
        ||status.session_evidence_sha256.is_some()||status.task_success_verdict||!matches!(status.phase,NativeWorkerPhase::RecoverableFailure|NativeWorkerPhase::Stopped) {
        return Err(error("Missing retained session is not a verified pre-model worker boundary"));
    }
    let sessions=Root::open(&root.join("core/workflow/agent-sessions"))?;
    if std::fs::read_dir(sessions.path())?.next().is_some(){return Err(error("Retained session files require exact reconciliation; no pre-model fallback"));}
    let checkpoint=status.checkpoint.as_ref().ok_or_else(||error("The initial worker checkpoint is absent"))?;
    let view=local_ai_memory::ReadOnlyMemoryView::open(&root.join("core/memory.db"),std::time::Duration::from_millis(500)).map_err(error)?;
    let actual=view.pre_model_checkpoint(checkpoint.checkpoint.checkpoint_id).map_err(error)?;
    if actual!=checkpoint.checkpoint||actual.task_id!=scope.task_id||actual.plan_id!=scope.plan_id
        ||actual.plan_revision!=scope.plan_revision||actual.plan_integrity_sha256!=scope.plan_integrity_sha256 {
        return Err(error("The initial Core checkpoint differs from the saved owner task"));
    }
    let stream=root.join("native-model/model-stream.jsonl");
    let stream_present=match std::fs::symlink_metadata(&stream) {Ok(_)=>true,Err(e) if e.kind()==io::ErrorKind::NotFound=>false,Err(e)=>return Err(e)};
    if stream_present {
        let parent=Root::open(stream.parent().unwrap())?;let (_,stamp)=parent.open_read("model-stream.jsonl").map_err(error)?;
        if stamp.size!=0||stamp.links!=1||!local_ai_host::private_fs::is_owner_private(&stream)? {
            return Err(error("Retained model output requires original session reconciliation"));
        }
    }
    let proof=Sha256Digest::hash(&serde_json::to_vec(&json!({"kind":"verified_pre_model_takeover_v1","host_id":chat.host_id,
        "chat_id":chat.id,"conversation_id":chat.conversation_id,"scope":scope,"checkpoint":actual.integrity_sha256})).map_err(error)?);
    Ok((scope.task_id,actual.integrity_sha256,proof))
}

#[cfg(test)]
#[path="model_settings_premodel_tests.rs"]
mod premodel_tests;
