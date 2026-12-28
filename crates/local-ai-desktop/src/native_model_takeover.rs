//! Same-task owner selection journal and thread-bound cold-compaction authority.
use super::*;
use super::model_selection::SelectionStore;
use crate::owner_ui_registry::ChatRecord;
use local_ai_core::{TaskId,ConversationId};
use std::{cell::RefCell,marker::PhantomData,rc::Rc};

#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub(crate) enum NativeModelTakeoverPhase { Prepared,Applying,Committed,RolledBack }
/// First destination selection after an explicit signed import. The old source
/// selection may be unavailable in legacy bundles; it is never invented.
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeImportedSelectionOrigin {
    pub relocation:NativeSupportingEvidence,
    pub logical_profile_id:local_ai_core::ProfileId,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub source_selection:Option<NativeSupportingEvidence>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub source_takeover:Option<NativeSupportingEvidence>,
}
#[derive(Clone,Debug)]
pub struct NativeModelTakeoverPreparation {
    pub before:Option<NativeChatModelSelection>,
    pub after:NativeChatModelSelection,
    pub imported_origin:Option<NativeImportedSelectionOrigin>,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeModelTakeoverReceipt {
    pub version:u16,
    pub revision:u64,
    pub request_id:String,
    pub phase:NativeModelTakeoverPhase,
    pub execution_host_id:String,
    pub chat_id:String,
    pub conversation_id:ConversationId,
    pub task_id:TaskId,
    pub source_checkpoint_sha256:Sha256Digest,
    pub source_session_sha256:Sha256Digest,
    pub original_chat:ChatRecord,
    pub before:Option<NativeChatModelSelection>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub imported_origin:Option<NativeImportedSelectionOrigin>,
    pub after:NativeChatModelSelection,
    pub committed_chat_revision:Option<u64>,
}
impl NativeModelTakeoverReceipt {
    pub(crate) fn validate(&self)->io::Result<()> {
        let request=uuid::Uuid::parse_str(&self.request_id).map_err(convert)?;
        if !matches!(self.version,1|2) || self.revision==0 || request.to_string()!=self.request_id || !self.task_id.is_v7()
            || self.execution_host_id!=self.original_chat.host_id || self.chat_id!=self.original_chat.id
            || self.conversation_id!=self.original_chat.conversation_id
            || self.original_chat.core_binding.as_ref().and_then(|b|b.session.as_ref()).is_none_or(|s|s.task_id!=self.task_id)
            || self.source_checkpoint_sha256==Sha256Digest::from_bytes([0;32]) || self.source_session_sha256==Sha256Digest::from_bytes([0;32])
            || self.after.owner_request_id.as_deref()!=Some(self.request_id.as_str())
            || self.phase==NativeModelTakeoverPhase::Committed && self.committed_chat_revision.is_none()
 {
            return Err(invalid("The takeover journal does not preserve this exact logical Core lineage"));
        }
        if let Some(before)=&self.before {
            if self.version!=1 || self.imported_origin.is_some() || self.after.previous_sha256!=Some(before.identity()?)
                || self.after.revision!=before.revision.checked_add(1).ok_or_else(||invalid("Takeover selection revision exhausted"))?
                || serde_json::to_value(&self.after.logical_agent).map_err(convert)?!=serde_json::to_value(&before.logical_agent).map_err(convert)? {
                return Err(invalid("The takeover journal changed its exact previous selection"));
            }
            before.check(&self.original_chat)?;
        } else {
            let origin=self.imported_origin.as_ref().ok_or_else(||invalid("A missing source selection requires explicit imported origin"))?;
            if self.version!=2 || self.after.previous_sha256.is_some() || self.after.revision!=1
                || self.after.logical_agent.logical_profile_id!=origin.logical_profile_id {
                return Err(invalid("Imported first selection cannot invent a previous selection or logical identity"));
            }
            origin.validate(&self.original_chat)?;
        }
        let mut destination=self.original_chat.clone();destination.model=Some(self.after.variant.agent()?.model.clone());self.after.check(&destination)?;
        Ok(())
    }
    pub(crate) fn public(&self)->serde_json::Value {serde_json::json!({"request_id":self.request_id,"phase":self.phase,"chat_id":self.chat_id,"task_id":self.task_id,"source_model":self.before.as_ref().and_then(|s|s.variant.agent().map(|a|a.model.clone()).ok()).or_else(||self.original_chat.model.clone()),"source_selection_known":self.before.is_some()||self.imported_origin.as_ref().is_some_and(|o|o.source_selection.is_some()),"destination_model":self.after.variant.agent().map(|a|&a.model).ok(),"logical_agent_id":self.original_chat.agent_id,"execution_agent_id":self.after.variant.source_agent_id,"source_checkpoint_sha256":self.source_checkpoint_sha256,"gpu_cache_transferred":false,"tool_actions_replayed":false,"context_policy":"destination tokenizer and remaining shared compaction budget","inference_started":false})}
}
impl NativeImportedSelectionOrigin {
    pub(crate) fn validate(&self,chat:&ChatRecord)->io::Result<()> {
        let root=self.relocation.path.parent().ok_or_else(||invalid("Imported selection proof parent missing"))?;
        if self.relocation.path.file_name().and_then(|n|n.to_str())!=Some("device-relocation.json") {return Err(invalid("Imported selection proof is not its exact signed relocation"));}
        let bytes=crate::native_model_admission::pinned(&self.relocation)?;
        let state=root.ancestors().nth(3).ok_or_else(||invalid("Imported state root missing"))?;
        let receipt=crate::service::read_device_relocation(root,state)?.ok_or_else(||invalid("Imported selection authorization is missing"))?;
        if serde_json::from_slice::<serde_json::Value>(&bytes).map_err(convert)?!=serde_json::to_value(&receipt).map_err(convert)?
            || receipt.destination_chat.id!=chat.id || receipt.destination_chat.host_id!=chat.host_id
            || receipt.destination_chat.agent_id!=chat.agent_id || receipt.destination_chat.conversation_id!=chat.conversation_id
            || receipt.destination_chat.target!=chat.target || receipt.destination_chat.core_binding!=chat.core_binding
            || receipt.destination_chat.model!=chat.model {return Err(invalid("Imported selection proof belongs to another saved task/model"));}
        let scope=chat.core_binding.as_ref().and_then(|b|b.session.as_ref()).ok_or_else(||invalid("Imported Core scope is absent"))?;
        let view=local_ai_memory::ReadOnlyMemoryView::open(&root.join("core/memory.db"),std::time::Duration::from_millis(500)).map_err(convert)?;
        let active=view.active_goal_plan(scope.task_id).map_err(convert)?;
        if active.goal.owner_id!=scope.owner_id || active.goal.conversation_id!=chat.conversation_id
            || active.goal.profile_id!=Some(self.logical_profile_id) {return Err(invalid("Imported logical profile differs from actual retained Core"));}
        if let Some(pin)=&self.source_selection {
            let source:NativeChatModelSelection=serde_json::from_slice(&crate::native_model_admission::pinned(pin)?).map_err(convert)?;
            source.check(&receipt.source_chat)?;
            if let Some(request)=&source.owner_request_id {
                let journal=self.source_takeover.as_ref().ok_or_else(||invalid("Retained imported source takeover is missing"))?;
                let takeover:NativeModelTakeoverReceipt=serde_json::from_slice(&crate::native_model_admission::pinned(journal)?).map_err(convert)?;
                // Historical source host metadata is provenance only; never a launch authority.
                if takeover.phase!=NativeModelTakeoverPhase::Committed || takeover.request_id!=*request || takeover.after.identity()?!=source.identity()? {
                    return Err(invalid("Imported source selection and committed takeover differ"));
                }
            }
        } else if self.source_takeover.is_some() {return Err(invalid("Imported source takeover has no retained selection"));}
        Ok(())
    }
}
pub(crate) struct NativeModelTakeoverJournal{root:PathBuf}
impl NativeModelTakeoverJournal {
    pub(crate) fn new(platform:&Path)->Self{Self{root:platform.join("native-model-takeovers")}}
    fn directory(&self,create:bool)->io::Result<Option<Root>> {
        match std::fs::symlink_metadata(&self.root){Err(e) if e.kind()==io::ErrorKind::NotFound&&!create=>return Ok(None),Err(e) if e.kind()==io::ErrorKind::NotFound=>private_fs::create_directory(&self.root)?,Err(e)=>return Err(e),Ok(_)=>()}
        let root=Root::open(&self.root)?;if !private_fs::is_owner_private(root.path())?{return Err(invalid("Takeover journal requires private host custody"));}Ok(Some(root))
    }
    fn name(id:&str)->io::Result<String>{let parsed=uuid::Uuid::parse_str(id).map_err(convert)?;if parsed.to_string()!=id{return Err(invalid("Invalid takeover request identity"));}Ok(format!("takeover-{id}.json"))}
    pub(crate) fn read(&self,id:&str)->io::Result<Option<NativeModelTakeoverReceipt>> {
        let Some(root)=self.directory(false)? else{return Ok(None)};
        let receipt=SelectionStore::read::<NativeModelTakeoverReceipt>(&root,&Self::name(id)?)?;
        if let Some(receipt)=&receipt{receipt.validate()?;if receipt.request_id!=id{return Err(invalid("Takeover journal request changed"));}}
        Ok(receipt)
    }
    pub(crate) fn pending_for_chat(&self,chat:&ChatRecord)->io::Result<Option<NativeModelTakeoverReceipt>> {
        let Some(root)=self.directory(false)? else{return Ok(None)};
        let mut pending=None;
        for entry in std::fs::read_dir(root.path())? {
            let name=entry?.file_name();let Some(id)=name.to_str().and_then(|n|n.strip_prefix("takeover-")).and_then(|n|n.strip_suffix(".json")) else{continue};
            let Some(receipt)=self.read(id)? else{return Err(invalid("A retained takeover disappeared during observation"))};
            if receipt.chat_id==chat.id&&receipt.conversation_id==chat.conversation_id&&matches!(receipt.phase,NativeModelTakeoverPhase::Prepared|NativeModelTakeoverPhase::Applying){
                if pending.is_some(){return Err(invalid("Multiple incomplete takeovers require exact owner recovery"));}
                pending=Some(receipt);
            }
        }
        Ok(pending)
    }
    pub(crate) fn save(&self,expected:Option<u64>,receipt:&NativeModelTakeoverReceipt)->io::Result<()> {
        receipt.validate()?;let root=self.directory(true)?.unwrap();let _lock=SelectionStore::lock(&root)?;
        let old=SelectionStore::read::<NativeModelTakeoverReceipt>(&root,&Self::name(&receipt.request_id)?)?;
        if old.as_ref().map(|r|r.revision)!=expected || receipt.revision!=expected.unwrap_or(0).checked_add(1).ok_or_else(||invalid("Takeover journal revision exhausted"))? {return Err(invalid("Takeover journal changed; no newer transition was replaced"));}
        SelectionStore::write(&root,&Self::name(&receipt.request_id)?,receipt,old.is_none())
    }
}

thread_local! {static AUTH:RefCell<Option<Option<TaskId>>>=const{RefCell::new(None)};}
pub(crate) struct NativeColdTakeoverScope {previous:Option<Option<TaskId>>,_thread_bound:PhantomData<Rc<()>>}
impl NativeColdTakeoverScope {
    pub(crate) fn enter(platform:&Path,chat:&ChatRecord)->io::Result<Self>{
        let selection=SelectionStore::new(platform,&chat.host_id).chat(chat)?;
        let task=if let Some(selection)=selection.filter(|s|s.owner_request_id.is_some()) {
            let request=selection.owner_request_id.as_ref().unwrap();
            let receipt=NativeModelTakeoverJournal::new(platform).read(request)?.ok_or_else(||invalid("The selected model takeover has no retained owner transaction"))?;
            if receipt.phase!=NativeModelTakeoverPhase::Committed || receipt.after.identity()?!=selection.identity()? || receipt.chat_id!=chat.id || receipt.conversation_id!=chat.conversation_id || receipt.execution_host_id!=chat.host_id {return Err(invalid("The owner takeover is not committed for this exact selected chat/model"));}
            Some(receipt.task_id)
        }else{None};
        let previous=AUTH.with(|a|a.replace(Some(task)));
        Ok(Self{previous,_thread_bound:PhantomData})
    }
}
impl Drop for NativeColdTakeoverScope {fn drop(&mut self){AUTH.with(|a|a.replace(self.previous));}}
/// None preserves historical callers; Some(false) fences process-global legacy
/// environment authority inside every native worker, even without a takeover.
pub(crate) fn native_cold_takeover_authorized(task:TaskId)->Option<bool>{AUTH.with(|a|a.borrow().map(|selected|selected==Some(task)))}
pub(crate) fn pending_native_model_takeover(platform:&Path,chat:&ChatRecord)->io::Result<Option<NativeModelTakeoverReceipt>> {
    let Some(request)=SelectionStore::new(platform,&chat.host_id).owner_request_for_chat(chat)? else{return Ok(None)};
    let receipt=NativeModelTakeoverJournal::new(platform).read(&request)?.ok_or_else(||invalid("The saved execution selection has no matching takeover transaction"))?;
    if receipt.chat_id!=chat.id||receipt.conversation_id!=chat.conversation_id||receipt.execution_host_id!=chat.host_id{return Err(invalid("The saved takeover belongs to another chat"));}
    Ok(matches!(receipt.phase,NativeModelTakeoverPhase::Prepared|NativeModelTakeoverPhase::Applying).then_some(receipt))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore="Exact retained legacy v1 journal byte-compatibility fixture supplied explicitly"]
    fn legacy_v1_takeover_keeps_original_before_bytes_identity_and_cas_lineage() {
        let path=std::env::var_os("LOCAL_AI_LEGACY_TAKEOVER_RECEIPT").expect("legacy committed receipt");
        let raw=std::fs::read(path).unwrap();let receipt:NativeModelTakeoverReceipt=serde_json::from_slice(&raw).unwrap();
        assert_eq!(receipt.version,1);assert!(receipt.before.is_some());assert!(receipt.imported_origin.is_none());receipt.validate().unwrap();
        assert_eq!(receipt.after.previous_sha256,Some(receipt.before.as_ref().unwrap().identity().unwrap()));
        assert_eq!(serde_json::to_vec(&receipt).unwrap(),raw,"legacy Some-before encoding and exact source identity must remain unchanged");
    }
    #[test]
    fn native_cold_authority_is_task_scoped_thread_local_and_absent_native_scope_fences_legacy_environment(){
        let (_temp,manifest,chat)=super::super::tests::fixture();
        let task=TaskId::new();let other=TaskId::new();
        assert_eq!(native_cold_takeover_authorized(task),None);
        {
            let _native=NativeColdTakeoverScope::enter(&manifest.platform_config.state.directory,&chat).unwrap();
            assert_eq!(native_cold_takeover_authorized(task),Some(false));
            let previous=AUTH.with(|slot|slot.replace(Some(Some(task))));
            let _typed_task_guard=NativeColdTakeoverScope{previous,_thread_bound:PhantomData};
            assert_eq!(native_cold_takeover_authorized(task),Some(true));
            assert_eq!(native_cold_takeover_authorized(other),Some(false));
            assert_eq!(std::thread::spawn(move||native_cold_takeover_authorized(task)).join().unwrap(),None);
        }
        assert_eq!(native_cold_takeover_authorized(task),None);
        assert!(!manifest.platform_config.state.directory.join("native-model-selections").exists());
        assert!(!manifest.platform_config.state.directory.join("native-model-takeovers").exists());
    }
}
