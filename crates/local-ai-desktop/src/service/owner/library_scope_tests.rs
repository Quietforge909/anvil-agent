//! CPU component checks only: owner API and the selected model-library binding
//! share real fixture SQLite records. These do not impersonate a model turn.
use super::*;
use crate::{
    cumulative_context::PersistentMemoryBinding,
    owner_ui_registry::{NewProject, OwnerUiRegistry},
    persistent_memory::{Kind, Mode, Scope, Store},
    persistent_memory_binding::BoundLibrary,
};
use local_ai_host::private_fs;
use std::path::Path;

fn owner(metadata: &Path, platform: &Path, binding: NativeOwnerLibraryBinding) -> OwnerApi {
    let registry=OwnerUiRegistry::open(metadata, platform, "H1").unwrap();
    let api=OwnerApi::new(registry,"H1".into(),platform.into(),metadata.parent().unwrap().into());
    api.attach_library(binding).unwrap();
    api
}
fn call(api: &OwnerApi, input: Value) -> Value {
    let (status,value)=api.library_control("POST","/api/library",&serde_json::to_vec(&input).unwrap());
    assert_eq!(status,200,"{value}");value
}
fn list(api: &OwnerApi, project: &str, kind: &str) -> Value {
    call(api,json!({"action":"list","kind":kind,"project":project}))
}

#[test]
fn dynamic_project_ui_and_selected_model_library_share_crud_and_restart_without_chat() {
    exercise_project_scope_crud(false);
}
#[test]
fn inherited_legacy_project_ui_and_selected_model_library_share_crud_and_restart() {
    exercise_project_scope_crud(true);
}
fn exercise_project_scope_crud(explicit_legacy: bool) {
    let temp=tempfile::tempdir().unwrap();
    let platform=temp.path().join("platform");let control=temp.path().join("control");let metadata=control.join("owner-ui");let library=temp.path().join("library");
    for path in [&platform,&control,&metadata,&library] {private_fs::create_directory(path).unwrap();}
    let mut registry=OwnerUiRegistry::open(&metadata,&platform,"H1").unwrap();
    let mut projects=Vec::new();
    for (id,name) in [("project-one","LeaseLedger café"),("project-two","Unrelated project")]{
        let root=temp.path().join(id);private_fs::create_directory(&root).unwrap();
        projects.push(registry.create_project(NewProject{id:id.into(),host_id:"H1".into(),name:name.into(),root,source_project_id:None}).unwrap());
    }
    assert!(registry.chats(true).unwrap().is_empty());drop(registry);
    let mut binding=NativeOwnerLibraryBinding{root:library.canonicalize().unwrap(),short_references:true,project_scopes:[("General".into(),"General".into())].into()};
    if explicit_legacy {binding.project_scopes.insert(projects[0].source_project_id.to_string(),"original shared legacy project".into());}
    let api=owner(&metadata,&platform,binding.clone());
    let canonical=binding.project_scope(projects[0].source_project_id).unwrap();
    assert_eq!(api.memory_scope(Some(projects[0].source_project_id)).as_deref(),Some(canonical.as_str()));
    for (kind_name,kind) in [("knowledge",Kind::Knowledge),("project",Kind::Project),("core",Kind::Core)] {
        let saved=call(&api,json!({"action":"save","kind":kind_name,"project":projects[0].id,"text":format!("{kind_name} fixture turbine threshold 17"),"sources":["fixture-read-source"],"request_id":format!("ui-add-{kind_name}")}));
        assert_eq!(saved["project"],canonical);
        let id=saved["saved"][0]["id"].as_str().unwrap().to_owned();
        assert!(list(&api,&projects[1].id,kind_name)["saved"].as_array().unwrap().is_empty());
        assert!(list(&api,&projects[0].name,kind_name)["saved"].as_array().unwrap().is_empty(),"display-name history is not silently merged");
        {
            let store=Store::open_with_short_references(&binding.root,true).unwrap();
            let rank=|_:&str,_:&str,_:&[crate::semantic_finder::Document]|Err("explicit fixture lexical fallback".into());
            let selected=BoundLibrary::select(PersistentMemoryBinding::Selected{store:&store,project:&canonical,rank:&rank},"wrong legacy label").unwrap();
            let scope=Scope{project:canonical.clone(),chat:"model-binding-fixture".into(),source:json!({"fixture":"selected-model-library-not-model-dispatch"})};
            assert_eq!(selected.store().read(&scope,&id).unwrap().unwrap().revision,1);
            selected.write(&scope,&format!("selected-replace-{kind_name}"),kind.clone(),Mode::Replace,Some(&id),"Selected model library revision two",&["fixture-read-source".into()],2).unwrap();
            if kind_name=="core" {
                let (base,delta)=store.core_frame(&scope,"fixture-epoch").unwrap();
                assert!(format!("{base}{delta}").contains("Selected model library revision two"));
            } else {
                let (recalled,status)=selected.recall(&scope,"revision two",Some(&kind)).unwrap();
                assert!(!status.is_null());
                assert!(recalled.iter().any(|entry|entry.text=="Selected model library revision two"));
            }
        }
        let current=list(&api,&projects[0].id,kind_name);
        assert_eq!(current["saved"][0]["id"],id);assert_eq!(current["saved"][0]["revision"],2);
        let edited=call(&api,json!({"action":"edit","kind":kind_name,"project":projects[0].id,"id":id,"revision":2,"text":"Owner revision three","sources":["fixture-read-source"],"request_id":format!("ui-edit-{kind_name}")}));
        assert_eq!(edited["saved"][0]["revision"],3);
        {
            let store=Store::open_with_short_references(&binding.root,true).unwrap();
            let rank=|_:&str,_:&str,_:&[crate::semantic_finder::Document]|Err("explicit fixture lexical fallback".into());
            let selected=BoundLibrary::select(PersistentMemoryBinding::Selected{store:&store,project:&canonical,rank:&rank},"wrong").unwrap();
            let scope=Scope{project:canonical.clone(),chat:"model-binding-fixture".into(),source:json!({"fixture":"selected-model-library"})};
            assert_eq!(selected.store().read(&scope,&id).unwrap().unwrap().text,"Owner revision three");
            selected.write(&scope,&format!("selected-retire-{kind_name}"),kind.clone(),Mode::Retire,Some(&id),"",&[],4).unwrap();
            assert_eq!(store.list(&canonical,Some(&kind),true).unwrap().len(),1,"retired history retained");
            let added=selected.write(&scope,&format!("selected-add-{kind_name}"),kind.clone(),Mode::Add,None,"New selected binding record",&["fixture-read-source".into()],5).unwrap();
            assert_eq!(added["status"],"saved");
        }
        let active=list(&api,&projects[0].id,kind_name);
        assert_eq!(active["saved"].as_array().unwrap().len(),1);assert_eq!(active["saved"][0]["text"],"New selected binding record");
        let row=&active["saved"][0];
        call(&api,json!({"action":"forget","kind":kind_name,"project":projects[0].id,"id":row["id"],"revision":row["revision"],"request_id":format!("ui-forget-{kind_name}")}));
    }
    let personal=call(&api,json!({"action":"save","kind":"personal","project":projects[1].id,"text":"Synthetic owner fixture preference","request_id":"personal"}));
    assert_eq!(personal["project"],"General");
    assert_eq!(list(&api,&projects[0].id,"personal")["saved"],personal["saved"]);
    // Rename and retirement never rewrite the allocated source identity or facts.
    {
        let mut registry=api.registry.lock().unwrap();
        registry.update_project(&projects[0].id,1,"Renamed Ω",&projects[0].root).unwrap();
    }
    assert_eq!(list(&api,&projects[0].id,"core")["project"],canonical);
    api.registry.lock().unwrap().retire_project(&projects[0].id,2).unwrap();
    assert_eq!(list(&api,&projects[0].id,"knowledge")["project"],canonical,"retired project history stays reviewable without moving its facts");
    drop(api);
    let api=owner(&metadata,&platform,binding);
    assert_eq!(list(&api,&projects[0].id,"knowledge")["project"],canonical);
    assert_eq!(list(&api,&projects[0].id,"personal")["saved"],personal["saved"]);
    assert!(api.registry.lock().unwrap().chats(true).unwrap().is_empty());
    assert!(!platform.join("tool-runtime").exists(),"Settings never starts a model or chat");
}

#[test]
fn explicit_legacy_scope_and_unlinked_history_remain_distinct_from_new_native_scope() {
    let source=local_ai_core::ProjectId::new();
    let binding=NativeOwnerLibraryBinding{root:PathBuf::from("unused-component-only"),short_references:true,project_scopes:[(source.to_string(),"accepted legacy scope".into())].into()};
    assert_eq!(binding.project_scope(source).unwrap(),"accepted legacy scope");
    let other=local_ai_core::ProjectId::new();
    assert_eq!(binding.project_scope(other).unwrap(),format!("native-project:{other}"));
    let v4=serde_json::from_value(json!(uuid::Uuid::new_v4().to_string())).unwrap();
    assert!(NativeOwnerLibraryBinding::native_project_scope(v4).is_err());
}
