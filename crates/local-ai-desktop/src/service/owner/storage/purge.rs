//! Explicit owner deletion of inactive chat-owned storage, never project roots.
use super::{OwnerApi, ChatRecord, Value, json, fs, io, Path, linked, measure, valid_selection};
use crate::owner_ui_registry::RecordState;
use local_ai_host::filesystem::Root;
use std::{collections::BTreeSet, path::PathBuf};

#[derive(Default, serde::Serialize)]
struct Removal {
    removed_logical_bytes:u64,
    removed_files:u64,
    retained:Vec<Value>,
    errors:Vec<Value>,
}

// Unknown imported/downloaded artifacts can include model payloads. Keep those
// areas until their provenance supports a more precise owner cleanup selection.
fn payload_area(relative:&Path)->bool {
    relative.components().next().is_some_and(|part|matches!(part.as_os_str().to_str(),Some("downloads"|"artifacts")))
}
fn model_payload(path:&Path)->bool {
    let ext=path.extension().and_then(|v|v.to_str()).unwrap_or("").to_ascii_lowercase();
    matches!(ext.as_str(),"gguf"|"safetensors"|"pt"|"pth"|"onnx"|"ckpt"|"tflite") ||
        ext=="bin" && path.file_stem().and_then(|s|s.to_str()).is_some_and(|s|{
            let s=s.to_ascii_lowercase(); ["model","weight","adapter","pytorch"].iter().any(|n|s.contains(n))
        })
}
fn canonical_or_original(path:&Path)->PathBuf {path.canonicalize().unwrap_or_else(|_|path.to_path_buf())}
fn collect_paths(value:&Value, paths:&mut Vec<PathBuf>) {
    match value {
        Value::String(s) if Path::new(s).is_absolute()=>paths.push(canonical_or_original(Path::new(s))),
        Value::Array(values)=>for value in values {collect_paths(value,paths)},
        Value::Object(values)=>for value in values.values(){collect_paths(value,paths)},
        _=>{}
    }
}
fn protected(path:&Path, refs:&[PathBuf])->bool {refs.iter().any(|p|path.starts_with(p))}

fn remove_tree(directory:Root,base:&Path,refs:&[PathBuf],out:&mut Removal)->io::Result<()> {
    for entry in fs::read_dir(directory.path())? {
        let entry=match entry {Ok(v)=>v,Err(e)=>{out.errors.push(json!({"error":e.to_string()}));continue}};
        let path=entry.path();let relative=path.strip_prefix(base).map_err(io::Error::other)?;
        let metadata=match fs::symlink_metadata(&path){Ok(v)=>v,Err(e)=>{out.errors.push(json!({"path":relative,"error":e.to_string()}));continue}};
        let reason=if linked(&metadata){Some("Link or reparse point preserved")}
            else if protected(&path,refs){Some("Referenced project or runtime data preserved")}
            else if payload_area(relative){Some("Downloads and artifacts preserved; payload ownership is not exclusive")}
            else if model_payload(&path){Some("Model payload preserved")}
            else{None};
        if let Some(reason)=reason {out.retained.push(json!({"path":relative,"reason":reason}));continue}
        let name=entry.file_name();let Some(name)=name.to_str() else {out.retained.push(json!({"path":relative,"reason":"Unrepresentable native name preserved"}));continue};
        if metadata.is_dir() {
            match directory.open_directory(name).map_err(io::Error::other).and_then(|child|remove_tree(child,base,refs,out)) {
                Ok(())=>{if let Err(e)=fs::remove_dir(&path){if e.kind()!=io::ErrorKind::DirectoryNotEmpty {out.errors.push(json!({"path":relative,"error":e.to_string()}));}}},
                Err(e)=>out.errors.push(json!({"path":relative,"error":e.to_string()})),
            }
        } else if metadata.is_file() {
            let state=match directory.open_read(name){Ok((file,state))=>{drop(file);state},Err(e)=>{out.errors.push(json!({"path":relative,"error":e.to_string()}));continue}};
            if state.links!=1 {out.retained.push(json!({"path":relative,"reason":"File has another hard-link reference"}));continue}
            match directory.remove_child(name){Ok(())=>{out.removed_logical_bytes=out.removed_logical_bytes.saturating_add(state.size.max(0) as u64);out.removed_files+=1},Err(e)=>out.errors.push(json!({"path":relative,"error":e.to_string()}))}
        } else {out.retained.push(json!({"path":relative,"reason":"Non-regular entry preserved"}));}
    }
    Ok(())
}
fn purge_root(expected:&Path,refs:&[PathBuf])->io::Result<Removal> {
    let mut result=Removal::default();
    let metadata=match fs::symlink_metadata(expected){Ok(v)=>v,Err(e)if e.kind()==io::ErrorKind::NotFound=>return Ok(result),Err(e)=>return Err(e)};
    if linked(&metadata)||!metadata.is_dir(){return Err(io::Error::other("Chat root is not an ordinary directory"))}
    let root=Root::open(expected)?;let canonical=expected.canonicalize()?;
    if root.path()!=canonical{return Err(io::Error::other("Chat root identity changed"))}
    if protected(root.path(),refs){result.retained.push(json!({"path":".","reason":"Chat root is itself a referenced project or runtime root"}));return Ok(result)}
    remove_tree(root,&canonical,refs,&mut result)?;
    // Keep the empty chat directory and registry tombstone as the retired
    // identity. They prevent discovery or delayed messages resurrecting it.
    Ok(result)
}
impl OwnerApi {
    pub(super) fn storage_purge(&self,ids:Vec<String>)->(u16,Value) {
        if !valid_selection(&ids){return(422,json!({"error":"Select 1–250 saved chats"}))}
        let selected: BTreeSet<_>=ids.into_iter().collect();
        let mut prepared:Vec<(Vec<ChatRecord>,PathBuf,Vec<PathBuf>)>=Vec::new();let mut skipped=Vec::new();
        {
            let Ok(_gate)=self.ingress_gate.lock() else{return(503,json!({"error":"Storage lifecycle unavailable"}))};
            let (chats,projects)={let Ok(registry)=self.registry.lock()else{return(503,json!({"error":"Owner registry unavailable"}))};
                let Ok(chats)=registry.chats(true)else{return(503,json!({"error":"Saved chats unavailable"}))};
                let Ok(projects)=registry.projects(true)else{return(503,json!({"error":"Project references unavailable"}))};(chats,projects)};
            let mut seen=BTreeSet::new();
            for id in &selected {
                let Some(chat)=chats.iter().find(|c|c.id==*id)else{skipped.push(json!({"id":id,"reason":"Chat unavailable"}));continue};
                if !seen.insert(chat.conversation_id){continue}
                let group=chats.iter().filter(|c|c.conversation_id==chat.conversation_id).cloned().collect::<Vec<_>>();
                if group.iter().any(|c|!selected.contains(&c.id)){skipped.push(json!({"id":id,"reason":"Another saved chat references this storage; select every reference to delete it"}));continue}
                if group.iter().any(|c|self.storage_worker(c)["can_stop"]==true){skipped.push(json!({"id":id,"reason":"Chat is working; stop it before permanent deletion"}));continue}
                let root=self.platform_root.join("tool-runtime/chats").join(chat.conversation_id.to_string());
                let mut refs=projects.iter().map(|p|canonical_or_original(&p.root)).chain(chats.iter().map(|c|canonical_or_original(c.target.root()))).collect::<Vec<_>>();
                if let Some(ingress)=self.chat_ingress(){
                    if let Some(roster)=&ingress.runtime_roster {
                        for pin in roster.startup_source.iter().chain(roster.agent_services.values()){refs.push(canonical_or_original(&pin.path));}
                        for agent in roster.agents.values(){if let Ok(v)=serde_json::to_value(agent){collect_paths(&v,&mut refs)}}
                    }
                    match ingress.coordinator.logical_agents(){Ok(agents)=>for agent in agents{if let Ok(v)=serde_json::to_value(agent){collect_paths(&v,&mut refs)}},Err(e)if e.kind()==io::ErrorKind::Unsupported=>{},Err(e)=>{skipped.push(json!({"id":id,"reason":format!("Runtime references unavailable: {e}")}));continue}}
                    let mut failed=false;
                    for other in chats.iter().filter(|c|!selected.contains(&c.id)){
                        match ingress.coordinator.retained_chat_model_selection(other){Ok(Some(s))=>{if let Ok(v)=serde_json::to_value(s){collect_paths(&v,&mut refs)}},Ok(None)=>{},Err(e)if e.kind()==io::ErrorKind::Unsupported=>{},Err(e)=>{skipped.push(json!({"id":id,"reason":format!("Saved runtime references unavailable: {e}")}));failed=true;break}}
                    }
                    if failed{continue}
                }
                // Only references inside this chat root protect its descendants.
                let base=canonical_or_original(&root);refs.retain(|p|p.starts_with(&base));
                let mut failure=None;
                for member in &group {
                    let tombstone=||->io::Result<()>{self.registry.lock().map_err(|_|io::Error::other("Owner registry unavailable"))?.delete_chat(&member.id,member.revision).map_err(io::Error::other)?;Ok(())};
                    let result=if let Some(ingress)=self.chat_ingress(){
                        if member.state==RecordState::Deleted {tombstone()} else {ingress.coordinator.with_inactive_control(member,tombstone).and_then(|v|v)}
                    }else{tombstone()};
                    if let Err(e)=result{failure=Some(e.to_string());break}
                    if let Some(ingress)=self.chat_ingress(){let mut retired=member.clone();retired.state=RecordState::Deleted;
                        if let Err(e)=ingress.coordinator.retire(&retired){failure=Some(e.to_string());break}}
                }
                if let Some(reason)=failure{skipped.push(json!({"id":id,"reason":reason}));continue}
                for member in &group {
                    self.activities.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&member.id);
                    self.live_cursors.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&member.id);
                }
                prepared.push((group,root,refs));
            }
        } // Retired identities cannot start; do slow filesystem cleanup without
          // holding the global owner/message ingress lock.
        let mut rows=Vec::new();let mut removed_bytes=0u64;let mut removed_files=0u64;
        for (group,root,refs) in prepared {
            let ids=group.iter().map(|c|c.id.clone()).collect::<Vec<_>>();
            #[cfg(windows)]
            {
                let _jobs=self.owned_job_cleanup.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let processes=local_ai_tools::process::native_windows::cancel_chat_processes(&root.join("durable-processes"),group[0].conversation_id,5_000);
                let terminals=local_ai_tools::process::native_windows::terminal::cancel_chat_terminals(&root.join("durable-terminals"),group[0].conversation_id,jiff::Timestamp::now().as_millisecond());
                if !matches!(&processes,Ok(v)if v["complete"]==true)||!matches!(&terminals,Ok(v)if v["complete"]==true){skipped.push(json!({"ids":ids,"reason":"Owned background jobs have not finished stopping; retained data preserved"}));continue}
            }
            #[cfg(not(windows))]
            if root.join("durable-processes").exists()||root.join("durable-terminals").exists(){skipped.push(json!({"ids":ids,"reason":"Background-job data retained until native job cleanup is available on this host"}));continue}
            match purge_root(&root,&refs){
                Ok(result)=>{removed_bytes=removed_bytes.saturating_add(result.removed_logical_bytes);removed_files+=result.removed_files;
                    let remaining=measure(&root);rows.push(json!({"ids":ids,"removed":result,"remaining":remaining,"complete":remaining.file_count==0&&remaining.skipped_entries==0&&result.errors.is_empty()}));},
                Err(e)=>skipped.push(json!({"ids":ids,"reason":e.to_string()})),
            }
        }
        (200,json!({"removed_logical_bytes":removed_bytes,"removed_files":removed_files,"results":rows,"skipped":skipped,
            "project_files_removed":false,"global_memories_removed":false,"models_removed":false,
            "notice":"Permanent deletion removed exclusive inactive chat data. Project files, models, downloads/artifacts with uncertain ownership and shared references remain. Sizes are removed logical file bytes, not physical disk-space reclamation."}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bulk_purge_removes_selected_data_and_entries_across_refresh() {
        use crate::owner_ui_registry::{OwnerUiRegistry,NewChat,SelectTarget};
        use local_ai_host::private_fs;
        let temp=tempfile::tempdir().unwrap();for name in ["metadata","app","source","control"]{private_fs::create_directory(&temp.path().join(name)).unwrap();}
        let app=temp.path().join("app").canonicalize().unwrap();let source=temp.path().join("source").canonicalize().unwrap();
        fs::write(source.join("keep.txt"),b"owner project").unwrap();
        let mut registry=OwnerUiRegistry::open(&temp.path().join("metadata"),&app,"H1").unwrap();let mut ids=Vec::new();let mut roots=Vec::new();
        for i in 0..3 {
            let chat=registry.create_chat(NewChat{id:uuid::Uuid::new_v4().to_string(),name:format!("Bulk storage fixture {i}"),host_id:"H1".into(),agent_id:"D1".into(),target:SelectTarget::General(source.clone()),conversation_id:None,model:None,created_ms:1_800_000_000_000+i}).unwrap();
            let root=registry.chat_resource_root(&chat.id).unwrap();fs::create_dir_all(root.join("core")).unwrap();fs::write(root.join("core/history"),b"history").unwrap();ids.push(chat.id);roots.push(root);
        }
        let api=OwnerApi::new(registry,"H1".into(),app,temp.path().join("control").canonicalize().unwrap());
        let (code,result)=api.storage_request("POST",&serde_json::to_vec(&json!({"action":"purge","chat_ids":&ids[..2]})).unwrap());
        assert_eq!(code,200);assert_eq!(result["removed_files"],2);assert!(result["results"].as_array().unwrap().iter().all(|row|row["complete"]==true));
        for _ in 0..2 {let (_,snapshot)=api.storage_request("GET",b"");assert_eq!(snapshot["chats"].as_array().unwrap().len(),1);assert_eq!(snapshot["chats"][0]["id"],ids[2]);}
        assert!(!roots[0].join("core/history").exists());assert!(!roots[1].join("core/history").exists());
        assert_eq!(fs::read(roots[2].join("core/history")).unwrap(),b"history");assert_eq!(fs::read(source.join("keep.txt")).unwrap(),b"owner project");
    }
    #[test]
    fn listing_removal_keeps_bytes_then_explicit_purge_removes_only_exclusive_chat_root(){
        use crate::owner_ui_registry::{OwnerUiRegistry,NewChat,SelectTarget};
        use local_ai_host::private_fs;
        let temp=tempfile::tempdir().unwrap();for name in ["metadata","app","source","control"]{private_fs::create_directory(&temp.path().join(name)).unwrap();}
        let app=temp.path().join("app").canonicalize().unwrap();let source=temp.path().join("source").canonicalize().unwrap();
        fs::write(source.join("scene.cs"),b"project").unwrap();
        let mut registry=OwnerUiRegistry::open(&temp.path().join("metadata"),&app,"H1").unwrap();
        let chat=registry.create_chat(NewChat{id:uuid::Uuid::new_v4().to_string(),name:"Disposable storage fixture".into(),host_id:"H1".into(),agent_id:"D1".into(),target:SelectTarget::General(source.clone()),conversation_id:None,model:None,created_ms:1_800_000_000_000}).unwrap();
        let root=registry.chat_resource_root(&chat.id).unwrap();fs::create_dir_all(root.join("core")).unwrap();fs::write(root.join("core/history"),b"history").unwrap();
        let api=OwnerApi::new(registry,"H1".into(),app,temp.path().join("control").canonicalize().unwrap());
        let (code,value)=api.storage_request("POST",&serde_json::to_vec(&json!({"action":"delete","chat_ids":[chat.id]})).unwrap());
        assert_eq!(code,200);assert_eq!(value["files_removed"],false);assert!(root.join("core/history").exists());
        let (code,value)=api.storage_request("POST",&serde_json::to_vec(&json!({"action":"purge","chat_ids":[chat.id]})).unwrap());
        assert_eq!(code,200);assert_eq!(value["removed_files"],1,"{value}");assert_eq!(value["removed_logical_bytes"],7);assert_eq!(value["results"][0]["complete"],true);
        assert!(!root.join("core/history").exists());assert_eq!(fs::read(source.join("scene.cs")).unwrap(),b"project");
        assert_eq!(api.registry.lock().unwrap().chat(&chat.id).unwrap().state,RecordState::Deleted);
        let (_,snapshot)=api.storage_request("GET",b"");
        assert!(snapshot["chats"].as_array().unwrap().iter().all(|row|row["id"]!=chat.id),
            "permanently deleted chats must disappear from Storage, including after Refresh");
        let (_,again)=api.storage_request("POST",&serde_json::to_vec(&json!({"action":"purge","chat_ids":[chat.id]})).unwrap());assert_eq!(again["removed_files"],0);
    }
    #[test]
    fn purge_removes_owned_history_but_preserves_project_model_and_uncertain_payloads(){
        let temp=tempfile::tempdir().unwrap();let root=temp.path().join("chat");fs::create_dir_all(root.join("core/evidence")).unwrap();
        fs::write(root.join("core/evidence/receipt"),b"receipt").unwrap();fs::write(root.join("core/memory.sqlite"),b"chat memory").unwrap();
        fs::create_dir(root.join("project")).unwrap();fs::write(root.join("project/scene.cs"),b"owner source").unwrap();
        fs::create_dir(root.join("downloads")).unwrap();fs::write(root.join("downloads/unknown.bin"),b"possible model").unwrap();
        fs::write(root.join("model.gguf"),b"model").unwrap();fs::write(temp.path().join("global-memory"),b"global").unwrap();
        let result=purge_root(&root,&[root.join("project").canonicalize().unwrap()]).unwrap();
        assert_eq!(result.removed_files,2);assert_eq!(result.removed_logical_bytes,18);assert!(result.errors.is_empty());assert_eq!(result.retained.len(),3);
        assert!(!root.join("core").exists());assert!(root.join("project/scene.cs").exists());assert!(root.join("model.gguf").exists());assert!(root.join("downloads/unknown.bin").exists());assert!(temp.path().join("global-memory").exists());
    }
    #[test]
    fn hard_link_reference_and_protected_whole_root_are_preserved(){
        let temp=tempfile::tempdir().unwrap();let root=temp.path().join("chat");fs::create_dir(&root).unwrap();
        fs::write(root.join("shared"),b"shared").unwrap();fs::hard_link(root.join("shared"),temp.path().join("other-chat")).unwrap();
        assert_eq!(purge_root(&root,&[]).unwrap().removed_files,0);assert!(root.join("shared").exists());
        assert_eq!(purge_root(&root,&[root.canonicalize().unwrap()]).unwrap().removed_files,0);
    }
    #[cfg(windows)]
    #[test]
    fn locked_file_failure_does_not_claim_removed_bytes_and_retry_is_exact(){
        use std::os::windows::fs::OpenOptionsExt;
        let temp=tempfile::tempdir().unwrap();let root=temp.path();fs::write(root.join("locked"),b"locked").unwrap();fs::write(root.join("free"),b"free").unwrap();
        let lock=fs::OpenOptions::new().read(true).share_mode(1|2).open(root.join("locked")).unwrap();let result=purge_root(root,&[]).unwrap();
        assert_eq!((result.removed_logical_bytes,result.removed_files),(4,1));assert_eq!(result.errors.len(),1);drop(lock);
        let result=purge_root(root,&[]).unwrap();assert_eq!((result.removed_logical_bytes,result.removed_files),(6,1));
    }
}
