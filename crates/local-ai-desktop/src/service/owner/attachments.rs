//! Authenticated chat upload transport. File publication/queue admission is a
//! separate receipt-bound step; uploading never wakes a model or creates Core.
use super::OwnerApi;
use crate::{native_attachments::{AttachmentStore, UploadReceipt}, owner_ui_registry::{ChatRecord, RecordState}};
use serde_json::{Value, json};
use std::{fs::File, io::{self, Read, Seek}, path::PathBuf};

pub(in crate::service) struct AttachmentDownload {
    pub receipt: UploadReceipt,
    pub file: File,
    pub preview_type: Option<&'static str>,
}
pub(in crate::service) fn address(route: &str) -> Option<(&str, &str, bool)> {
    let path = route.split('?').next()?;
    let parts = path.strip_prefix("/api/chat/")?.split('/').collect::<Vec<_>>();
    if !matches!(parts.len(),3|4) || parts[1]!="attachments" || (parts.len()==4 && parts[3]!="preview") {return None;}
    if !canonical(parts[0]) || !canonical(parts[2]) {return None;}
    Some((parts[0],parts[2],parts.len()==4))
}
fn canonical(id: &str) -> bool { uuid::Uuid::parse_str(id).is_ok_and(|value| value.to_string()==id) }
fn failure(status:u16,message:&str)->(u16,Value) {(status,json!({"error":message}))}

impl OwnerApi {
    #[cfg(any(windows,all(target_os="linux",feature="native-attached-inference")))]
    pub(in crate::service) fn prepare_attachment_chat(&self, method:&str, body:&[u8])->(u16,Value) {
        use crate::owner_ui_registry::{NewChat,SelectTarget};
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Request {chat_id:String,name:String,project_id:Option<String>,agent_id:Option<String>}
        if method!="POST" {return failure(405,"Use POST to prepare chat uploads");}
        let request:Request=match serde_json::from_slice(body){Ok(value)=>value,Err(_)=>return failure(422,"Invalid attachment chat selection")};
        if !canonical(&request.chat_id){return failure(422,"Use the original chat ID");}
        let Some(binding)=self.chat_ingress() else{return failure(503,"Select the native desktop runtime before uploading");};
        let Ok(_gate)=self.ingress_gate.lock() else{return failure(503,"Chat lifecycle unavailable");};
        let Ok(mut registry)=self.registry.lock() else{return failure(503,"Chat metadata unavailable");};
        let chat=match registry.chat(&request.chat_id){
            Ok(chat)=>{
                if chat.state!=RecordState::Active || chat.host_id!=self.host_id
                    || request.agent_id.as_ref().is_some_and(|id| id!=&chat.agent_id)
                    || request.project_id.as_ref().is_some_and(|id| !matches!(&chat.target,crate::owner_ui_registry::ChatTarget::Project{project_id,..} if project_id==id)) {
                    return failure(409,"Saved chat uploads stay with their original desktop and project");
                }
                chat
            }
            Err(crate::owner_ui_registry::RegistryError::NotFound)=>{
                let agent=request.agent_id.unwrap_or_else(||binding.initial_agent_id.clone());
                let Some((model,_))=binding.new_chat_agent(&agent) else{return failure(422,"Select a configured native agent before uploading");};
                let target=request.project_id.map_or_else(||SelectTarget::General(binding.general_working_directory.clone()),SelectTarget::Project);
                match registry.create_chat(NewChat{id:request.chat_id,name:request.name,host_id:self.host_id.clone(),agent_id:agent,target,conversation_id:None,model:Some(model),created_ms:jiff::Timestamp::now().as_millisecond()}) {
                    Ok(chat)=>chat,Err(_)=>return failure(422,"Could not prepare the selected chat/project")
                }
            }
            Err(_)=>return failure(409,"Chat identity is unavailable; nothing was replaced"),
        };
        let root=match registry.chat_resource_root(&chat.id){Ok(root)=>root,Err(_)=>return failure(503,"Chat custody unavailable")};
        if super::chat_control::prepare_chat_root(&self.platform_root,&root).is_err() || AttachmentStore::open(&root,&chat).is_err(){return failure(503,"Could not prepare private chat upload storage");}
        if registry.register_resource(&chat.id,crate::owner_ui_registry::OwnedChatResource{kind:crate::owner_ui_registry::OwnedResourceKind::AttachmentUploads,path:root.join("attachment-uploads")}).is_err(){return failure(503,"Upload custody could not be retained");}
        (200,json!({"chat_id":chat.id,"conversation_id":chat.conversation_id,"storage_ready":true,"message_receipt_resolution_ready":true,"model_started":false}))
    }
    #[cfg(not(any(windows,all(target_os="linux",feature="native-attached-inference"))))]
    pub(in crate::service) fn prepare_attachment_chat(&self,_method:&str,_body:&[u8])->(u16,Value){failure(503,"Native chat runtime is not attached")}

    fn upload_chat(&self,id:&str)->Result<(ChatRecord,PathBuf),(u16,Value)> {
        let registry=self.registry.lock().map_err(|_|failure(503,"Chat metadata unavailable"))?;
        let chat=registry.chat(id).map_err(|_|failure(404,"Chat not found"))?;
        if chat.state!=RecordState::Active || chat.host_id!=self.host_id{return Err(failure(404,"Chat not found"));}
        let root=registry.chat_resource_root(id).map_err(|_|failure(503,"Chat custody unavailable"))?;
        if !root.join("attachment-uploads/uploads.sqlite").try_exists().map_err(|_|failure(503,"Upload custody unavailable"))?{return Err(failure(409,"Prepare this chat before uploading"));}
        Ok((chat,root))
    }
    pub(in crate::service) fn attachment_put(&self,route:&str,size:u64,reader:&mut dyn Read)->(u16,Value) {
        let Some((chat_id,id,false))=address(route) else{return failure(404,"Attachment route not found");};
        let name=match upload_name(route){Ok(name)=>name,Err(())=>return failure(422,"Provide one valid attachment file name")};
        let (chat,root)=match self.upload_chat(chat_id){Ok(value)=>value,Err(error)=>return error};
        let mut store=match AttachmentStore::open(&root,&chat){Ok(store)=>store,Err(_)=>return failure(409,"Upload storage could not be verified")};
        let receipt=match store.save(id,&name,size,reader){Ok(receipt)=>receipt,Err(error)=>{
            if let Some(error)=error.downcast_ref::<io::Error>() {
                if error.kind()==io::ErrorKind::InvalidInput {return failure(422,&error.to_string());}
                if matches!(error.kind(),io::ErrorKind::TimedOut|io::ErrorKind::WouldBlock){return failure(408,"Attachment upload interrupted before completion");}
            }
            return failure(409,"Attachment upload could not be committed; retry the same ID");
        }};
        // Body streaming holds no registry lock. Retirement may win while it
        // arrives; never return a usable receipt for a now-deleted chat.
        let Ok(registry)=self.registry.lock() else{return failure(503,"Chat metadata unavailable");};
        if !registry.chat(chat_id).is_ok_and(|current|current.state==RecordState::Active && current.conversation_id==chat.conversation_id && current.target==chat.target){return failure(404,"Chat was removed during upload");}
        (201,serde_json::to_value(receipt).unwrap_or(Value::Null))
    }
    pub(in crate::service) fn attachment_delete(&self,route:&str)->(u16,Value){
        let Some((chat_id,id,false))=address(route) else{return failure(404,"Attachment route not found");};
        let Ok(_gate)=self.ingress_gate.lock() else{return failure(503,"Chat lifecycle unavailable");};
        let (chat,root)=match self.upload_chat(chat_id){Ok(value)=>value,Err(error)=>return error};
        let queue=root.join("owner-prompts.sqlite");
        if queue.exists(){
            let input=json!({"action":"list","chat_id":chat_id}).to_string();
            let pending=match crate::chat_queue::execute(&queue,input.as_bytes()){Ok(value)=>value,Err(_)=>return failure(503,"Queued attachments could not be verified")};
            if pending["items"].as_array().is_some_and(|items|items.iter().any(|item|item["prompt"]["attachments"].as_array().is_some_and(|ids|ids.iter().any(|value|value==id)))){return failure(409,"Remove this attachment's queued prompt first");}
        }
        let mut store=match AttachmentStore::open(&root,&chat){Ok(store)=>store,Err(_)=>return failure(409,"Upload storage could not be verified")};
        match store.discard(id){Ok(())=>(200,json!({"removed":true})),Err(_)=>failure(409,"Sent attachments stay with their chat")}
    }
    pub(in crate::service) fn attachment_download(&self,route:&str)->Result<AttachmentDownload,(u16,Value)>{
        let Some((chat_id,id,preview))=address(route) else{return Err(failure(404,"Attachment route not found"));};
        if route.contains('?'){return Err(failure(400,"Unexpected attachment query"));}
        let (chat,root)=self.upload_chat(chat_id)?;
        let store=AttachmentStore::open(&root,&chat).map_err(|_|failure(409,"Upload storage could not be verified"))?;
        let (receipt,mut file)=store.open_payload(id).map_err(|_|failure(404,"Attachment not found or changed"))?;
        let preview_type=if preview {
            let mut header=[0;32];let count=file.read(&mut header).map_err(|_|failure(409,"Attachment preview unavailable"))?;
            file.rewind().map_err(|_|failure(409,"Attachment preview unavailable"))?;
            Some(image_type(&header[..count]).ok_or_else(||failure(415,"This attachment has no supported image preview"))?)
        }else{None};
        Ok(AttachmentDownload{receipt,file,preview_type})
    }
}
fn upload_name(route:&str)->Result<String,()> {
    let (_,query)=route.split_once('?').ok_or(())?;
    if query.len()>2048{return Err(());}
    let mut fields=query.split('&');let field=fields.next().ok_or(())?;if fields.next().is_some(){return Err(());}
    let value=field.strip_prefix("name=").ok_or(())?;
    let mut input=value.bytes();let mut bytes=Vec::new();
    while let Some(byte)=input.next(){bytes.push(match byte{b'+'=>b' ',b'%'=>{
        let digit=|byte:u8|(byte as char).to_digit(16).ok_or(());
        (digit(input.next().ok_or(())?)?*16+digit(input.next().ok_or(())?)?)as u8
    },_=>byte});}
    String::from_utf8(bytes).map_err(|_|())
}
fn image_type(bytes:&[u8])->Option<&'static str>{
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n"){Some("image/png")}
    else if bytes.starts_with(b"\xff\xd8\xff"){Some("image/jpeg")}
    else if bytes.starts_with(b"GIF87a")||bytes.starts_with(b"GIF89a"){Some("image/gif")}
    else if bytes.starts_with(b"RIFF")&&bytes.get(8..12)==Some(b"WEBP"){Some("image/webp")}
    else if bytes.starts_with(b"BM"){Some("image/bmp")}
    else if bytes.get(4..8)==Some(b"ftyp")&&matches!(bytes.get(8..12),Some(b"avif"|b"avis")){Some("image/avif")}
    else{None}
}


#[cfg(all(test,any(windows,all(target_os="linux",feature="native-attached-inference"))))]
mod selected_default_tests {
    use super::*;
    use crate::{native_chat_coordinator::{NativeChatCoordinator,NativeChatWorkerFactory,NativeChatWorkerStartRequest},
        native_chat_worker::NativeChatWorkerConfig,native_chat_startup::{NativeModelChoice,NativeModelDefaults},
        owner_ui_registry::{OwnerUiRegistry,ModelProfileReference,OwnerAccessMode,OwnerThinkingEffort},
        service::NativeChatIngressBinding};
    use local_ai_core::Sha256Digest;
    use std::sync::Arc;
    struct SelectedDefaultFactory { selected:ModelProfileReference, variant:Sha256Digest }
    impl NativeChatWorkerFactory for SelectedDefaultFactory {
        fn prepare(&self,_:&NativeChatWorkerStartRequest)->io::Result<NativeChatWorkerConfig>{panic!("Upload preparation must never start a model")}
        fn model_defaults(&self)->io::Result<Option<NativeModelDefaults>>{Ok(Some(NativeModelDefaults{version:1,execution_host_id:"H1".into(),revision:1,logical_agent_id:"D1".into(),variant_id:self.variant}))}
        fn model_catalog(&self)->io::Result<Vec<NativeModelChoice>>{Ok(vec![NativeModelChoice{id:self.variant,execution_agent_id:"D1".into(),connection_id:"selected-connection".into(),model:self.selected.clone(),behavior_profile_id:"fixture".into(),runtime_manifest_sha256:Sha256Digest::hash(b"fixture-runtime"),inference_recipe_sha256:Sha256Digest::hash(b"fixture-recipe"),available:true,unavailable_reason:None}])}
    }
    #[test]
    fn attachment_preparation_uses_current_new_chat_default_without_starting_worker() {
        let temp=tempfile::tempdir().unwrap();let base=temp.path().canonicalize().unwrap();
        let app=base.join("platform");let metadata=base.join("metadata");let general=base.join("general");
        for path in [&app,&metadata,&general]{local_ai_host::private_fs::create_directory(path).unwrap();}
        let selected=ModelProfileReference{profile_id:"new-selected-profile".into(),context_tokens:98304,manifest_sha256:Some(Sha256Digest::hash(b"new-selected"))};
        let original=ModelProfileReference{profile_id:"old-startup-profile".into(),context_tokens:65536,manifest_sha256:Some(Sha256Digest::hash(b"old-startup"))};
        let coordinator=Arc::new(NativeChatCoordinator::new("H1".into(),app.clone(),Arc::new(SelectedDefaultFactory{selected:selected.clone(),variant:Sha256Digest::hash(b"selected-variant")})).unwrap());
        let registry=OwnerUiRegistry::open(&metadata,&app,"H1").unwrap();let owner=OwnerApi::new(registry,"H1".into(),app,metadata);
        owner.attach_chat_ingress(NativeChatIngressBinding{coordinator:coordinator.clone(),initial_agent_id:"D1".into(),initial_model:original,general_working_directory:general,owner_iana_zone:"America/Phoenix".into(),initial_access:OwnerAccessMode::Full,initial_thinking:OwnerThinkingEffort::High,connection_id:"old-startup-connection".into(),owner_library:None,runtime_roster:None}).unwrap();
        let id=uuid::Uuid::new_v4().to_string();
        let (status,response)=owner.prepare_attachment_chat("POST",&serde_json::to_vec(&json!({"chat_id":id,"name":"Owner upload","project_id":null,"agent_id":"D1"})).unwrap());
        assert_eq!(status,200,"{response}");assert_eq!(response["model_started"],false);
        let saved=owner.registry.lock().unwrap().chat(&id).unwrap();
        assert_eq!(saved.model,Some(selected));assert!(saved.core_binding.is_none());assert!(coordinator.active().is_empty());
    }
}
