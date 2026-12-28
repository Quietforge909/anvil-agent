//! Actual production owner activation + complete native worker. The engine is
//! a fixture-owned CPU Python HTTP process, explicitly not a qualified model.
use super::*;
use local_ai_desktop::{agents, native_chat_startup::*, native_inference_recipe::NativeInferenceRecipe, native_launch_authority::NativeLaunchSelection};
use std::process::{Child, Command, Stdio};

const ENGINE: &str = r#"import json,sys,http.server
port=int(sys.argv[1]); traffic=sys.argv[2]
class Handler(http.server.BaseHTTPRequestHandler):
 def log_message(self,*args): pass
 def send_json(self,v):
  b=json.dumps(v).encode();self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(b)));self.end_headers();self.wfile.write(b)
 def do_GET(self):
  if self.path=='/health': self.send_json({'status':'ok'})
  elif self.path=='/v1/models': self.send_json({'data':[{'id':'fixture-model'}]})
  elif self.path.startswith('/slots'): self.send_json([])
  else: self.send_error(404)
 def do_DELETE(self):
  self.send_response(204);self.end_headers()
 def do_POST(self):
  b=self.rfile.read(int(self.headers.get('Content-Length','0')))
  if self.path.endswith('/input_tokens'): self.send_json({'input_tokens':120});return
  if self.path!='/v1/chat/completions': self.send_error(404);return
  with open(traffic,'a',encoding='utf-8') as f:f.write(json.dumps({'pid':__import__('os').getpid(),'request':json.loads(b)})+'\n')
  event={'id':'synthetic-production-activation','model':'fixture-model','system_fingerprint':'fixture-runtime','choices':[{'index':0,'delta':{'content':'Synthetic activation generation verified. Owner files preserved.'},'finish_reason':'stop'}],'usage':{'prompt_tokens':120,'completion_tokens':12,'total_tokens':132}}
  out=('data: '+json.dumps(event)+'\n\ndata: [DONE]\n\n').encode()
  self.send_response(200);self.send_header('Content-Type','text/event-stream');self.send_header('Content-Length',str(len(out)));self.end_headers();self.wfile.write(out)
http.server.ThreadingHTTPServer(('127.0.0.1',port),Handler).serve_forever()
"#;

const ADAPTER: &str = r#"import json,sys,os,ctypes
from ctypes import wintypes
q=json.load(sys.stdin);path=os.environ['FIXTURE_RECEIPT'];pid=int(os.environ['FIXTURE_ENGINE_PID'])
k=ctypes.WinDLL('kernel32',use_last_error=True)
k.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD];k.OpenProcess.restype=wintypes.HANDLE
k.GetProcessTimes.argtypes=[wintypes.HANDLE]+[ctypes.POINTER(wintypes.FILETIME)]*4
k.CloseHandle.argtypes=[wintypes.HANDLE]
def birth(pid):
 h=k.OpenProcess(0x1000,False,pid)
 if not h:return None
 a,b,c,d=[wintypes.FILETIME() for _ in range(4)]
 try:
  if not k.GetProcessTimes(h,ctypes.byref(a),ctypes.byref(b),ctypes.byref(c),ctypes.byref(d)):raise OSError(ctypes.get_last_error())
  return str((a.dwHighDateTime<<32)|a.dwLowDateTime)
 finally:k.CloseHandle(h)
current=json.load(open(path)) if os.path.exists(path) else None
if q['action']=='start':
 if not current:
  started=birth(pid)
  if started is None:raise RuntimeError('Owned synthetic HTTP engine is absent')
  current={'version':1,'operation_id':q['operation_id'],'service_id':q['service_id'],'descriptor_sha256':q['descriptor_sha256'],'engine_identity_sha256':q['engine_identity_sha256'],'process_id':pid,'start_identity':started}
  with open(path,'w') as f:json.dump(current,f)
  with open(os.environ['FIXTURE_START_LOG'],'a') as f:f.write(current['operation_id']+'\n')
elif current and current['operation_id']!=q['operation_id']:raise RuntimeError('Different exact operation')
if current:
 actual=birth(current['process_id'])
 if actual is None:print(json.dumps({'state':'exited','receipt':current}));sys.exit(0)
 if actual!=current['start_identity']:raise RuntimeError('Different process creation identity')
 if q['action']=='stop':
  k.TerminateProcess.argtypes=[wintypes.HANDLE,wintypes.UINT]
  h=k.OpenProcess(1,False,current['process_id'])
  if not h or not k.TerminateProcess(h,0):raise OSError(ctypes.get_last_error())
  k.CloseHandle(h);os.remove(path);current=None
if current:print(json.dumps({'state':'running','receipt':current}))
else:print(json.dumps({'state':'absent','operation_id':q['operation_id'],'definitive':True}))
"#;

struct Engine(Child);
impl Drop for Engine { fn drop(&mut self) { let _=self.0.kill();let _=self.0.wait(); } }
fn pin(path:&Path)->NativeSupportingEvidence { NativeSupportingEvidence{path:path.into(),sha256:Sha256Digest::hash(&fs::read(path).unwrap())} }
fn write_private(path:&Path,bytes:&[u8]) { let mut file=private_fs::create_file(path,false).unwrap();file.write_all(bytes).unwrap();file.sync_all().unwrap(); }
fn shell_child(parent:&Path,name:&str)->PathBuf { local_ai_host::shell_path(parent).unwrap().join(name) }
fn configure(f:&Fixture,case:&Path,recipe:&NativeSupportingEvidence,pid:u32,startup:&mut NativeChatStartupManifest) {
    let registry=f.app.join("activation-agent-registry");
    let connection=startup.defaults.connection_id.clone();
    let mut worker=startup.agents[0].clone();worker.agent_id="W1".into();
    startup.agents.push(worker);
    for agent in &startup.agents {
        agents::execute(&registry,&serde_json::to_vec(&json!({"action":"save","agent":{"id":agent.agent_id,"connection_id":connection,"gpu":"synthetic-CPU-no-model","profile":agent.model.profile_id,"context_tokens":agent.model.context_tokens,"role":"worker","temporary":false}})).unwrap()).unwrap();
    }
    agents::execute(&registry,&serde_json::to_vec(&json!({"action":"verify","ids":["D1","W1"],"evidence":case.join("synthetic-component-only-proof"),"min_free_mib":1024,"successful_turns":2,"source_commit":"0000000000000000000000000000000000000000","runtime_fingerprints":["synthetic CPU transport lifecycle only; no real model qualification"]})).unwrap()).unwrap();
    let rows=agents::inspect_readonly(&registry).unwrap().unwrap();
    let mut members=vec![];
    for agent in &mut startup.agents {
        let row=rows["agents"].as_array().unwrap().iter().find(|r|r["id"]==agent.agent_id).unwrap();
        let hash=serde_json::from_value(row["config_hash"].clone()).unwrap();
        agent.launch_authority=Some(NativeLaunchSelection::Registered{registry_root:registry.clone(),agent_id:agent.agent_id.clone(),expected_config_hash:hash});
        members.push(json!({"agent_id":agent.agent_id,"connection_id":connection,"gpu":"synthetic-CPU-no-model","config_hash":hash,"model":agent.model,"runtime_manifest_sha256":agent.runtime_manifest.sha256,"inference_recipe_sha256":agent.inference_recipe.sha256,"behavior_profile_sha256":agent.behavior_profile.manifest_sha256}));
    }
    let document:NativeInferenceRecipe=serde_json::from_slice(&fs::read(&recipe.path).unwrap()).unwrap();
    let executable=document.adapter.projection.python_executable;
    let script=case.join("activation-adapter.py");write_private(&script,ADAPTER.as_bytes());
    let descriptor=json!({"version":1,"service_id":"synthetic-http-engine","execution_host_id":f.chat.host_id,"members":members,"engine_identity_sha256":Sha256Digest::hash(&serde_json::to_vec(&document.profile.identity).unwrap()),
        "adapter":{"executable":pin(&executable),"arguments":["-I","-B",local_ai_host::shell_path(&script).unwrap()],"supporting_files":[pin(&script)],"environment":{"FIXTURE_ENGINE_PID":pid.to_string(),"FIXTURE_RECEIPT":shell_child(case,"engine-process.json"),"FIXTURE_START_LOG":shell_child(case,"engine-starts.txt")},"working_directory":case.canonicalize().unwrap(),"operation_timeout_ms":20000},
        "readiness":{"address":document.connector_address,"model_alias":document.profile.model_alias,"bearer_token_file":null}});
    let path=case.join("activation-descriptor.json");write_private(&path,&serde_json::to_vec(&descriptor).unwrap());
    startup.agent_services.insert("synthetic-http-engine".into(),pin(&path));
}
fn enable(service:&HttpWorkerService,id:&str,case:&Path)->Value {
    let (code,queued)=service.call("POST","/api/agents",&json!({"action":"enable","id":id,"enabled":true}));
    if code!=200 {
        let observations=(0..16).map(|_|match agents::inspect_readonly(&case.join("app/activation-agent-registry")){Ok(value)=>json!({"ok":true,"snapshot":value}),Err(error)=>json!({"ok":false,"error":error})}).collect::<Vec<_>>();
        save(&case.join(format!("activation-{id}-registry-diagnostics.json")),&json!({"reply":queued,"readonly_observations":observations}));
    }
    assert_eq!(code,200,"{queued}");
    let job=queued["job"]["id"].as_str().unwrap();
    let deadline=std::time::Instant::now()+Duration::from_secs(180);
    loop {
        let (code,snapshot)=service.call("GET","/api/agents",&json!({}));assert_eq!(code,200,"{snapshot}");
        let found=snapshot["jobs"].as_array().unwrap().iter().find(|j|j["id"]==job).unwrap();
        save(&case.join(format!("activation-{id}-latest.json")),found);
        if found["status"]=="complete" {return found.clone()}
        assert!(!matches!(found["status"].as_str(),Some("failed"|"needs_attention"|"cancelled")),"{found}");
        assert!(std::time::Instant::now()<deadline,"{found}");thread::sleep(Duration::from_millis(100));
    }
}

#[test]
#[ignore="Requires the retained complete Windows tool runtime; synthetic CPU transport only"]
fn production_activation_binds_real_factory_and_shared_enable_preserves_live_generation() {
    use local_ai_desktop::native_chat_worker::NativeWorkerPhase;
    use std::os::windows::process::CommandExt;
    let (f,case)=prepare_fixture();
    let complete:Value=serde_json::from_slice(&fs::read(case.join("complete-runtime-manifest.json")).unwrap()).unwrap();
    let youtube_tree:local_ai_tools::process::PinnedRuntimeTree=serde_json::from_value(complete["research"]["youtube"]["runtime_tree"].clone()).unwrap();
    local_ai_tools::process::verify_runtime_tree(&youtube_tree).unwrap();
    let reservation=TcpListener::bind("127.0.0.1:0").unwrap();let address=reservation.local_addr().unwrap();drop(reservation);
    let recipe=super::skill_comparisons::recipe(&f,&case,address);
    let original:NativeInferenceRecipe=serde_json::from_slice(&fs::read(&recipe.path).unwrap()).unwrap();
    let script=case.join("synthetic-engine.py");write_private(&script,ENGINE.as_bytes());
    let traffic=case.join("activation-engine-traffic.jsonl");
    write_private(&traffic,b"");
    let engine=Engine(Command::new(local_ai_host::shell_path(&original.adapter.projection.python_executable).unwrap()).args(["-I","-B"]).arg(local_ai_host::shell_path(&script).unwrap()).arg(address.port().to_string()).arg(local_ai_host::shell_path(&traffic).unwrap()).creation_flags(0x08000000).stdin(Stdio::null()).stdout(Stdio::null()).stderr(fs::File::create(case.join("engine-stderr.log")).unwrap()).spawn().unwrap());
    let deadline=std::time::Instant::now()+Duration::from_secs(15);
    loop {if TcpStream::connect(address).is_ok(){break}assert!(std::time::Instant::now()<deadline);thread::sleep(Duration::from_millis(20));}
    let mut service=HttpWorkerService::start_configured(&f,&case,&recipe,None,false,true,|manifest|configure(&f,&case,&recipe,engine.0.id(),manifest));
    let activated=enable(&service,"D1",&case);assert_eq!(activated["inference_started"],false);assert_eq!(fs::metadata(&traffic).unwrap().len(),0);
    let derived=service.coordinator.effective_runtime_recipe("D1",recipe.sha256).unwrap().unwrap();
    let selected:NativeInferenceRecipe=serde_json::from_slice(&fs::read(&derived.path).unwrap()).unwrap();
    assert!(selected.attachment.runtime_generation.starts_with("native-activation-"));
    let mut restored=selected.clone();restored.attachment=original.attachment.clone();restored.readiness_source=original.readiness_source.clone();restored.runtime_source=original.runtime_source.clone();assert_eq!(serde_json::to_value(restored).unwrap(),serde_json::to_value(&original).unwrap());
    assert_eq!(pin(&recipe.path).sha256,recipe.sha256);
    let submitted=service.call("POST","/api/messages",&json!({"chat_id":f.chat.id,"id":f.first.request_id,"text":f.first.text,"create_goal":false,"agent_id":"D1"}));assert_eq!(submitted.0,200,"{submitted:?}");
    let deadline=std::time::Instant::now()+Duration::from_secs(1800);
    let handle=loop {if let Some(h)=service.coordinator.handle(&f.chat).unwrap(){break h}assert!(std::time::Instant::now()<deadline);thread::sleep(Duration::from_millis(100));};
    let status=wait_worker(&handle,&case,"activation-real-worker",|s|s.phase==NativeWorkerPhase::WaitingOwner&&s.last_model_turn.is_some());
    let status_json=serde_json::to_value(&status).unwrap();save(&case.join("activation-real-worker-status.json"),&status_json);
    let consumed=service.coordinator.snapshot(&f.chat).unwrap().unwrap().selection.unwrap();
    assert_eq!(consumed.inference_recipe_sha256,derived.sha256);
    save(&case.join("activation-consumed-selection.json"),&serde_json::to_value(&consumed).unwrap());
    let blocked=service.call("POST","/api/agents",&json!({"action":"enable","id":"D1","enabled":false}));
    assert_eq!(blocked.0,422,"Changing a live selected generation must be rejected: {blocked:?}");
    let shared=enable(&service,"W1",&case);assert_eq!(shared["borrowed_process"],true);
    let actual=service.coordinator.effective_runtime_recipe("D1",recipe.sha256).unwrap().unwrap();assert_eq!(actual.path,derived.path);assert_eq!(actual.sha256,derived.sha256);
    assert_eq!(fs::read_to_string(case.join("engine-starts.txt")).unwrap().lines().count(),1);
    let calls=fs::read_to_string(&traffic).unwrap().lines().map(|line|serde_json::from_str::<Value>(line).unwrap()).collect::<Vec<_>>();assert_eq!(calls.len(),1);assert_eq!(calls[0]["pid"],engine.0.id());
    let stopped=service.call("POST","/api/stop",&json!({"chat_id":f.chat.id}));assert_eq!(stopped.0,200,"{stopped:?}");wait_returned(&handle);
    service.exit_join();
    let startup=pin(&case.join("owner-chat-startup.json"));let reopened=load_native_chat_startup(&startup,&f.app,&f.chat.host_id).unwrap();
    let observed=reopened.coordinator.effective_runtime_recipe("D1",recipe.sha256).unwrap().unwrap();assert_eq!(observed.sha256,derived.sha256);assert!(reopened.coordinator.active().is_empty());
    assert!(!reopened.coordinator.remove_runtime_recipe_if_current("D1",recipe.sha256,&recipe).unwrap());
    assert_eq!(reopened.coordinator.effective_runtime_recipe("D1",recipe.sha256).unwrap().unwrap().sha256,derived.sha256);
    assert_eq!(fs::read(f.source.join("owner.txt")).unwrap(),b"owner bytes remain\n");
    assert!(!f.source.join("TASK.md").exists());
    local_ai_tools::process::verify_runtime_tree(&youtube_tree).unwrap();
    save(&case.join("activation-result.json"),&json!({"scope":"synthetic CPU HTTP engine; complete accepted Windows tool runtime; not real-model qualification","engine_pid":engine.0.id(),"source_recipe":recipe,"effective_recipe":derived,"first_activation":activated,"shared_activation":shared,"model_turns":calls.len(),"same_task":status_json["task_id"]}));
    println!("retained_production_activation={}",case.display());
}

#[test]
#[ignore="Requires complete installed Windows tools; real owner lifecycle with synthetic CPU inference, not model qualification"]
fn ordinary_owner_new_chat_yields_idle_agent_and_resumes_original_without_replay() {
    use local_ai_desktop::native_chat_worker::NativeWorkerPhase;
    use std::os::windows::process::CommandExt;
    let (f,case)=prepare_fixture();
    let complete:Value=serde_json::from_slice(&fs::read(case.join("complete-runtime-manifest.json")).unwrap()).unwrap();
    let youtube_tree:local_ai_tools::process::PinnedRuntimeTree=serde_json::from_value(complete["research"]["youtube"]["runtime_tree"].clone()).unwrap();
    local_ai_tools::process::verify_runtime_tree(&youtube_tree).unwrap();
    let reservation=TcpListener::bind("127.0.0.1:0").unwrap();let address=reservation.local_addr().unwrap();drop(reservation);
    let recipe=super::skill_comparisons::recipe(&f,&case,address);
    let original:NativeInferenceRecipe=serde_json::from_slice(&fs::read(&recipe.path).unwrap()).unwrap();
    let script=case.join("synthetic-engine.py");
    let controlled=ENGINE.replace("  event={", "  if 'HOLD_ACTIVE_FOR_HANDOFF_FIXTURE' in b.decode('utf-8'):\n   open(traffic+'.waiting','w').close()\n   while not os.path.exists(traffic+'.release'): __import__('time').sleep(0.01)\n  event={").replace("import json,sys,http.server", "import json,sys,http.server,os");
    write_private(&script,controlled.as_bytes());
    let traffic=case.join("activation-engine-traffic.jsonl");
    write_private(&traffic,b"");
    let engine=Engine(Command::new(local_ai_host::shell_path(&original.adapter.projection.python_executable).unwrap()).args(["-I","-B"]).arg(local_ai_host::shell_path(&script).unwrap()).arg(address.port().to_string()).arg(local_ai_host::shell_path(&traffic).unwrap()).creation_flags(0x08000000).stdin(Stdio::null()).stdout(Stdio::null()).stderr(fs::File::create(case.join("engine-stderr.log")).unwrap()).spawn().unwrap());
    let deadline=std::time::Instant::now()+Duration::from_secs(15);
    loop {if TcpStream::connect(address).is_ok(){break}assert!(std::time::Instant::now()<deadline);thread::sleep(Duration::from_millis(20));}
    let mut service=HttpWorkerService::start_configured(&f,&case,&recipe,None,false,true,|manifest|{configure(&f,&case,&recipe,engine.0.id(),manifest);for agent in &mut manifest.agents {let NativeStartupMemory::Selected{scopes,..}=&agent.resources.memory else{panic!("complete memory binding")};agent.resources.communication=NativeStartupCommunication::OwnerRouted{scopes:scopes.clone()};}});

    enable(&service,"D1",&case);
    let submit=service.call("POST","/api/messages",&json!({"chat_id":f.chat.id,"id":f.first.request_id,"text":f.first.text,"create_goal":false,"agent_id":"D1"}));
    assert_eq!(submit.0,200,"{submit:?}");
    let deadline=std::time::Instant::now()+Duration::from_secs(1800);
    let first=loop {if let Some(h)=service.coordinator.handle(&f.chat).unwrap(){break h}assert!(std::time::Instant::now()<deadline);thread::sleep(Duration::from_millis(30));};
    let original=wait_worker(&first,&case,"reassign-original-answer",|s|s.phase==NativeWorkerPhase::WaitingOwner&&s.last_model_turn.is_some());
    let original_mail=f.app.join("tool-runtime/chats").join(f.chat.conversation_id.to_string()).join("communication.sqlite3");
    let old_mail=fs::read(&original_mail).unwrap();
    let active_request=uuid::Uuid::new_v4().to_string();
    let active=service.call("POST","/api/messages",&json!({"chat_id":f.chat.id,"id":active_request,"text":"HOLD_ACTIVE_FOR_HANDOFF_FIXTURE: answer this owner followup once.","create_goal":false,"agent_id":"D1"}));
    assert_eq!(active.0,200,"{active:?}");
    let waiting=PathBuf::from(format!("{}.waiting",local_ai_host::shell_path(&traffic).unwrap().display()));
    while !waiting.exists() {assert!(std::time::Instant::now()<deadline);thread::sleep(Duration::from_millis(20));}
    let id=uuid::Uuid::new_v4().to_string();
    let created=service.call("POST","/api/native/owner",&json!({"action":"chat_create","id":id,"name":"Second ordinary owner chat","agent_id":"D1","target":{"kind":"general","working_directory":f.source}}));
    assert_eq!(created.0,200,"{created:?}");
    let next:ChatRecord=serde_json::from_value(created.1["chat"].clone()).unwrap();
    let request=uuid::Uuid::new_v4().to_string();
    let accepted=service.call("POST","/api/messages",&json!({"chat_id":next.id,"id":request,"text":"Reply once in the second ordinary chat. Preserve all owner files.","create_goal":false,"agent_id":"D1"}));
    assert_eq!(accepted.0,200,"{accepted:?}");
    assert!(service.coordinator.handle(&next).unwrap().is_none(),"A live admitted inference is not preempted by another chat");
    let registry=agents::inspect_readonly(&f.app.join("activation-agent-registry")).unwrap().unwrap();
    assert_eq!(registry["agents"].as_array().unwrap().iter().find(|r|r["id"]=="D1").unwrap()["chat_id"],f.chat.id);
    assert!(!first.control.cancelled());
    fs::write(PathBuf::from(format!("{}.release",local_ai_host::shell_path(&traffic).unwrap().display())),b"release owned synthetic response").unwrap();
    let second=loop {if let Some(h)=service.coordinator.handle(&next).unwrap(){break h}assert!(std::time::Instant::now()<deadline,"{}",service.call("GET",&format!("/api/chat/{}",next.id),&json!({})).1);thread::sleep(Duration::from_millis(30));};
    let second_status=wait_worker(&second,&case,"reassign-second-answer",|s|s.phase==NativeWorkerPhase::WaitingOwner&&s.last_model_turn.is_some());
    wait_returned(&first);
    assert!(first.snapshot().idle_yielded);
    assert!(!first.control.cancelled(),"Cooperative handoff is not owner Stop");
    assert_eq!(first.snapshot().task_id,original.task_id);
    assert_eq!(first.snapshot().goal_state,original.goal_state);
    assert_eq!(fs::read(&original_mail).unwrap(),old_mail,"Original solo mail route/history is not rerouted");
    assert_eq!(fs::read_to_string(&traffic).unwrap().lines().count(),3);
    let followup=uuid::Uuid::new_v4().to_string();
    let accepted=service.call("POST","/api/messages",&json!({"chat_id":f.chat.id,"id":followup,"text":"Answer this new followup once, using the original saved chat. Do not replay the earlier reply.","create_goal":false,"agent_id":"D1"}));
    assert_eq!(accepted.0,200,"{accepted:?}");
    let resumed=loop {if let Some(h)=service.coordinator.handle(&f.chat).unwrap(){if h.control.snapshot().generation>first.control.snapshot().generation{break h}}assert!(std::time::Instant::now()<deadline,"{}",service.call("GET",&format!("/api/chat/{}",f.chat.id),&json!({})).1);thread::sleep(Duration::from_millis(30));};
    let resumed_status=wait_worker(&resumed,&case,"reassign-original-followup",|s|s.phase==NativeWorkerPhase::WaitingOwner&&s.last_model_turn.is_some()&&s.last_model_turn!=original.last_model_turn);
    assert_eq!(resumed_status.task_id,original.task_id);
    assert_eq!(resumed_status.conversation_id,original.conversation_id);
    assert_eq!(resumed_status.logical_profile_id,original.logical_profile_id);
    assert_eq!(second_status.goal_state,None);
    assert_eq!(resumed_status.goal_state,None);
    assert_eq!(fs::read_to_string(&traffic).unwrap().lines().count(),4,"Exactly original + admitted active followup + second + new followup, no settled request replay");
    assert_eq!(fs::read_to_string(case.join("engine-starts.txt")).unwrap().lines().count(),1,"One resident model connection is reused");
    assert_eq!(fs::read(f.source.join("owner.txt")).unwrap(),b"owner bytes remain\n");
    save(&case.join("owner-reassignment-result.json"),&json!({"scope":"complete Windows tool runtime; synthetic CPU inference only", "first":original,"second":second_status,"resumed_original":resumed_status,"original_mail_preserved":true,"model_generations":1,"actual_calls":4,"active_request_not_preempted":true}));
    service.exit_join();
}
