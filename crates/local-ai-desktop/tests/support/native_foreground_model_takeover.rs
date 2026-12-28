//! Complete installed native tool runtime; only model inference is scripted.
use super::*;
use local_ai_desktop::{native_inference_recipe::NativeInferenceRecipe,native_chat_worker::NativeWorkerPhase};
struct Server {stop:Arc<AtomicBool>,thread:Option<thread::JoinHandle<()>>}
impl Drop for Server {fn drop(&mut self){self.stop.store(true,Ordering::Release);if let Some(t)=self.thread.take(){t.join().unwrap();}}}
fn pin(path:&Path)->NativeSupportingEvidence{NativeSupportingEvidence{path:path.into(),sha256:Sha256Digest::hash(&fs::read(path).unwrap())}}
fn json_private(path:&Path,value:&impl serde::Serialize){let mut f=private_fs::create_file(path,false).unwrap();f.write_all(&serde_json::to_vec(value).unwrap()).unwrap();f.sync_all().unwrap();}
fn selected_chat(service:&HttpWorkerService,id:&str)->Value{let (code,value)=service.call("GET",&format!("/api/chat/{id}"),&json!({}));assert_eq!(code,200,"{value}");value}

#[test]
#[ignore="Complete Windows runtime required; synthetic two-context profile routing only"]
fn native_defaults_do_not_rebind_saved_chat_and_takeover_resumes_same_core_on_destination_variant(){
    let (f,case)=prepare_fixture();
    let listener=TcpListener::bind("127.0.0.1:0").unwrap();listener.set_nonblocking(true).unwrap();let address=listener.local_addr().unwrap();
    let stop=Arc::new(AtomicBool::new(false));let traffic=Arc::new(Mutex::new(vec![]));
    let _server=Server{stop:stop.clone(),thread:Some(thread::spawn({let traffic=traffic.clone();move||while !stop.load(Ordering::Acquire){match listener.accept(){
        Ok((mut socket,_))=>{socket.set_read_timeout(Some(Duration::from_secs(30))).unwrap();let(header,body)=request_bytes(&mut socket);let path=header.lines().next().unwrap();
            if path.contains("/input_tokens "){reply(&mut socket,json!({"input_tokens":120}));}
            else if path.starts_with("POST /v1/chat/completions"){traffic.lock().unwrap().push(serde_json::from_slice::<Value>(&body).unwrap());stream(&mut socket);}
            else if path.starts_with("GET /slots?"){reply(&mut socket,json!([]));}
            else if path.starts_with("DELETE /v1/stream?"){socket.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").unwrap();}
            else {panic!("Unexpected synthetic route {path}")}
        },Err(e)if e.kind()==std::io::ErrorKind::WouldBlock=>thread::sleep(Duration::from_millis(10)),Err(e)=>panic!("{e}")
    }}}))};
    let original=super::skill_comparisons::recipe(&f,&case,address);
    let mut destination_recipe:NativeInferenceRecipe=serde_json::from_slice(&fs::read(&original.path).unwrap()).unwrap();
    destination_recipe.profile.context_size=24576;destination_recipe.attachment.context_size=24576;
    let path=case.join("synthetic-destination-24k-recipe.json");json_private(&path,&destination_recipe);let destination_recipe=pin(&path);
    let mut service=HttpWorkerService::start_configured(&f,&case,&original,None,false,false,|startup|{
        let mut destination=startup.clone();destination.agents[0].agent_id="P91".into();destination.agents[0].logical_profile_id=ProfileId::new();destination.agents[0].model.context_tokens=24576;destination.agents[0].inference_recipe=destination_recipe.clone();
        destination.defaults.initial_agent_id="P91".into();destination.defaults.initial_model=destination.agents[0].model.clone();
        let path=case.join("synthetic-accepted-destination-startup.json");json_private(&path,&destination);startup.profile_catalog_sources.push(pin(&path));
    });
    let (code,settings)=service.call("GET","/api/settings",&json!({}));assert_eq!(code,200,"{settings}");save(&case.join("model-settings-initial.json"),&settings);
    let destination=settings["catalog"].as_array().unwrap().iter().find(|v|v["execution_agent_id"]=="P91").unwrap()["id"].clone();
    let submitted=service.call("POST","/api/messages",&json!({"chat_id":f.chat.id,"id":f.first.request_id,"text":f.first.text,"agent_id":"D1","create_goal":false}));assert_eq!(submitted.0,200,"{submitted:?}");
    let deadline=std::time::Instant::now()+Duration::from_secs(1800);
    let first=loop{if let Some(h)=service.coordinator.handle(&f.chat).unwrap(){break h}assert!(std::time::Instant::now()<deadline);thread::sleep(Duration::from_millis(100));};
    let first_status=wait_worker(&first,&case,"takeover-source-ordinary",|s|s.phase==NativeWorkerPhase::WaitingOwner&&s.last_model_turn.is_some());
    let original_selection=service.coordinator.chat_model_selection(&{let mut c=f.chat.clone();c.model=Some(destination_recipe_model(&settings,"D1"));c}).unwrap();
    let saved=service.call("POST","/api/settings",&json!({"variant_id":destination,"logical_agent_id":"D1","revision":0}));assert_eq!(saved.0,200,"{saved:?}");assert_eq!(saved.1["saved"],true);
    let old=selected_chat(&service,&f.chat.id);assert_eq!(old["native_agent_selection"]["model"]["context_tokens"],32768);assert_eq!(old["native_agent_selection"]["variant_id"],json!(original_selection.variant.identity().unwrap()));
    let defaults_information=service.call("GET","/api/information",&json!({}));assert_eq!(defaults_information.0,200,"{defaults_information:?}");assert_eq!(defaults_information.1["profile"]["context_target"],24576);assert_eq!(defaults_information.1["profile"]["execution_agent_id"],"P91");
    let saved_information=service.call("GET",&format!("/api/information?chat_id={}",f.chat.id),&json!({}));assert_eq!(saved_information.0,200,"{saved_information:?}");assert_eq!(saved_information.1["profile"]["context_target"],32768);assert_eq!(saved_information.1["profile"]["execution_agent_id"],"D1");
    assert_eq!(traffic.lock().unwrap().len(),1,"Changing a default never starts another inference");
    let request=uuid::Uuid::new_v4().to_string();let refused=service.call("POST","/api/takeover",&json!({"chat_id":f.chat.id,"variant_id":destination,"request_id":request,"revision":old["native_agent_selection"]["chat_revision"]}));assert_eq!(refused.0,409);
    let stopped=service.call("POST","/api/stop",&json!({"chat_id":f.chat.id}));assert_eq!(stopped.0,200,"{stopped:?}");wait_returned(&first);
    let stopped=selected_chat(&service,&f.chat.id);
    let body=json!({"chat_id":f.chat.id,"variant_id":destination,"request_id":request,"revision":stopped["native_agent_selection"]["chat_revision"]});
    let applied=service.call("POST","/api/takeover",&body);assert_eq!(applied.0,200,"{applied:?}");assert_eq!(applied.1["takeover"]["phase"],"committed");assert_eq!(applied.1["takeover"]["task_id"],json!(first_status.task_id.unwrap()));
    assert_eq!(applied.1["chat"]["agent_id"],"D1");assert_eq!(applied.1["chat"]["model"]["context_tokens"],24576);
    let configured_information=service.call("GET",&format!("/api/information?chat_id={}",f.chat.id),&json!({}));assert_eq!(configured_information.0,200,"{configured_information:?}");assert_eq!(configured_information.1["profile"]["context_target"],24576);assert_eq!(configured_information.1["profile"]["runtime_generation_status"],"configured_not_launched");
    assert_eq!(traffic.lock().unwrap().len(),1,"Applying a takeover does not start inference or replay old output");
    let duplicate=service.call("POST","/api/takeover",&body);assert_eq!(duplicate.0,200,"{duplicate:?}");assert_eq!(duplicate.1["takeover"],applied.1["takeover"]);
    let resumed=service.call("POST","/api/resume",&json!({"chat_id":f.chat.id}));assert_eq!(resumed.0,200,"{resumed:?}");
    let handle=service.coordinator.handle(&f.chat).unwrap().unwrap();
    let resumed_status=wait_worker(&handle,&case,"takeover-destination-resumed",|s|s.phase==NativeWorkerPhase::WaitingOwner&&s.last_model_turn.is_some());
    assert_eq!(resumed_status.task_id,first_status.task_id);assert_eq!(resumed_status.conversation_id,first_status.conversation_id);assert_eq!(resumed_status.agent_id,"D1");assert_eq!(resumed_status.logical_profile_id,first_status.logical_profile_id);
    assert_eq!(service.coordinator.snapshot(&f.chat).unwrap().unwrap().selection.unwrap().inference_recipe_sha256,destination_recipe.sha256);
    assert_eq!(traffic.lock().unwrap().len(),1,"Settled ordinary resume must not regenerate its earlier answer");
    let followup=service.call("POST","/api/messages",&json!({"chat_id":f.chat.id,"id":uuid::Uuid::new_v4(),"text":"Confirm the same retained project without editing files.","agent_id":"D1","create_goal":false}));assert_eq!(followup.0,200,"{followup:?}");
    let final_status=wait_worker(&handle,&case,"takeover-destination-followup",|s|s.phase==NativeWorkerPhase::WaitingOwner&&s.last_model_turn!=first_status.last_model_turn&&s.last_model_turn.is_some());
    assert_eq!(final_status.task_id,first_status.task_id);assert_eq!(traffic.lock().unwrap().len(),2);
    let active_information=service.call("GET",&format!("/api/information?chat_id={}",f.chat.id),&json!({}));assert_eq!(active_information.0,200,"{active_information:?}");assert_eq!(active_information.1["profile"]["inference_recipe_sha256"],json!(destination_recipe.sha256));assert_eq!(active_information.1["profile"]["context_target"],24576);
    let stopped=service.call("POST","/api/stop",&json!({"chat_id":f.chat.id}));assert_eq!(stopped.0,200,"{stopped:?}");wait_returned(&handle);
    let metadata=service.call("GET","/api/native/owner",&json!({}));assert_eq!(metadata.0,200,"{metadata:?}");
    let retained_chat:ChatRecord=serde_json::from_value(metadata.1["chats"].as_array().unwrap().iter().find(|chat|chat["id"]==f.chat.id).unwrap().clone()).unwrap();
    let before=service.coordinator.chat_model_selection(&retained_chat).unwrap();
    let source_variant=original_selection.variant.identity().unwrap();
    let interrupted=uuid::Uuid::new_v4().to_string();
    let after=service.coordinator.select_chat_model(&retained_chat,source_variant,&interrupted).unwrap();
    let stopped_status=service.coordinator.snapshot(&retained_chat).unwrap().unwrap().worker.unwrap();
    // Exact controlled interruption: retain the real checkpoint/session and
    // owner intent, publish only its model pointer, then lose the metadata
    // commit. The following ordinary HTTP action must reconcile this journal.
    let partial=json!({"version":1,"revision":2,"request_id":interrupted,"phase":"applying","execution_host_id":retained_chat.host_id,"chat_id":retained_chat.id,"conversation_id":retained_chat.conversation_id,"task_id":stopped_status.task_id.unwrap(),"source_checkpoint_sha256":stopped_status.checkpoint.as_ref().unwrap().checkpoint.integrity_sha256,"source_session_sha256":stopped_status.session_evidence_sha256.unwrap(),"original_chat":retained_chat,"before":before,"after":after,"committed_chat_revision":null});
    json_private(&f.app.join("native-model-takeovers").join(format!("takeover-{interrupted}.json")),&partial);
    let mut partial_destination=retained_chat.clone();partial_destination.model=Some(after.variant.agent().unwrap().model.clone());
    service.coordinator.commit_chat_model(&partial_destination,Some(before.identity().unwrap()),&after).unwrap();
    let pending=selected_chat(&service,&f.chat.id);assert_eq!(pending["native_model_takeover"]["request_id"],interrupted);
    let recovered=service.call("POST","/api/takeover",&json!({"chat_id":f.chat.id,"variant_id":source_variant,"request_id":uuid::Uuid::new_v4(),"revision":retained_chat.revision}));
    assert_eq!(recovered.0,200,"{recovered:?}");assert_eq!(recovered.1["takeover"]["request_id"],interrupted);assert_eq!(recovered.1["takeover"]["phase"],"committed");assert_eq!(recovered.1["chat"]["model"]["context_tokens"],32768);
    assert_eq!(traffic.lock().unwrap().len(),2,"Reconciliation cannot replay settled model turns");
    assert_eq!(fs::read(f.source.join("owner.txt")).unwrap(),b"owner bytes remain\n");assert!(!f.source.join("TASK.md").exists());
    save(&case.join("model-takeover-result.json"),&json!({"scope":"complete Windows runtime; synthetic admitted fixture variants32K/24K only; not real-model resize/quality qualification","task_id":final_status.task_id,"default":saved.1,"takeover":applied.1,"recovered_partial_takeover":recovered.1,"source":first_status,"destination":final_status,"actual_model_calls":traffic.lock().unwrap().len()}));
    service.exit_join();println!("retained_native_model_takeover={}",case.display());
}
fn destination_recipe_model(settings:&Value,agent:&str)->local_ai_desktop::owner_ui_registry::ModelProfileReference{serde_json::from_value(settings["catalog"].as_array().unwrap().iter().find(|v|v["execution_agent_id"]==agent).unwrap()["model"].clone()).unwrap()}
