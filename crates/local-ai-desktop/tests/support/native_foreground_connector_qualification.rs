//! Actual complete native qualification pipeline; main inference is explicitly
//! a fixture-owned CPU HTTP producer. No GPU, SSH, model quality or fleet pass.
use super::*;
use local_ai_desktop::{connectors,agents,native_inference_recipe::NativeInferenceRecipe};
use std::process::{Child,Command,Stdio};
use std::os::windows::process::CommandExt;

const ADAPTER:&str=r#"import base64,ctypes,hashlib,http.server,json,os,re,sys,subprocess,uuid,urllib.request
from pathlib import Path
from ctypes import wintypes
mode=sys.argv[1];root=Path(sys.argv[2]);profile_path=root/'profile.json';state_path=root/'engine-state.json'
k=ctypes.WinDLL('kernel32',use_last_error=True)
k.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD];k.OpenProcess.restype=wintypes.HANDLE
k.GetProcessTimes.argtypes=[wintypes.HANDLE]+[ctypes.POINTER(wintypes.FILETIME)]*4;k.CloseHandle.argtypes=[wintypes.HANDLE]
def birth(pid):
 h=k.OpenProcess(0x1000,False,pid)
 if not h:return None
 a,b,c,d=[wintypes.FILETIME() for _ in range(4)]
 try:
  if not k.GetProcessTimes(h,ctypes.byref(a),ctypes.byref(b),ctypes.byref(c),ctypes.byref(d)):raise OSError(ctypes.get_last_error())
  return str((a.dwHighDateTime<<32)|a.dwLowDateTime)
 finally:k.CloseHandle(h)
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def write(p,v):p.write_text(json.dumps(v,separators=(',',':')),encoding='utf8')
def artifact_receipt(operation):
 profile=json.loads(profile_path.read_text());artifacts={}
 for name,a in profile['artifacts'].items():
  path=Path(a['path']);before=path.stat();data=path.read_bytes();after=path.stat()
  if (before.st_ino,before.st_mtime_ns,before.st_ctime_ns,before.st_size)!=(after.st_ino,after.st_mtime_ns,after.st_ctime_ns,after.st_size) or len(data)!=a['bytes'] or hashlib.sha256(data).hexdigest()!=a['sha256']:raise ValueError('Actual tiny CPU artifact changed')
  artifacts[name]={'path':str(path),'sha256':a['sha256'],'file_identity':{'device':after.st_dev,'inode':after.st_ino,'bytes':after.st_size,'mtime_ns':after.st_mtime_ns,'ctime_ns':after.st_ctime_ns,'links':after.st_nlink}}
 receipt={'version':1,'operation_id':operation,'profile_sha256':sha(profile_path),'artifacts':artifacts};raw=json.dumps(receipt,separators=(',',':')).encode();pin=hashlib.sha256(raw).hexdigest()
 return {'status':'verified_artifacts','artifact_receipt_sha256':pin,'receipt':receipt,'receipt_base64':base64.b64encode(raw).decode()}
def ram():
 class Memory(ctypes.Structure):_fields_=[('length',wintypes.DWORD),('load',wintypes.DWORD)]+[(n,ctypes.c_ulonglong) for n in ['total','free','page_total','page_free','virtual_total','virtual_free','extended']]
 m=Memory();m.length=ctypes.sizeof(m)
 if not k.GlobalMemoryStatusEx(ctypes.byref(m)):raise OSError(ctypes.get_last_error())
 return {'name':'actual host RAM, ComponentOnly CPU fixture; not GPU fit','memory_domain':'host_ram_component_only','total_mib':m.total//1048576,'free_mib':m.free//1048576}
if mode=='--engine':
 cfg=json.loads((root/'configuration.json').read_text());load=artifact_receipt(cfg['launch_operation']);identity=cfg['identity'];identity['artifact_receipt_sha256']=load['artifact_receipt_sha256'];identity['owner_start_operation_id']=cfg['launch_operation']
 write(state_path,{'identity':identity,'service_owner':{'pid':os.getpid(),'start_ticks':birth(os.getpid()),'operation_id':cfg['launch_operation']},'load':load})
 calls={}
 class Handler(http.server.BaseHTTPRequestHandler):
  def log_message(self,*a):pass
  def result(self,v):
   b=json.dumps(v).encode();self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(b)));self.end_headers();self.wfile.write(b)
  def do_GET(self):
   if self.path=='/health':self.result({'status':'ok'})
   elif self.path=='/v1/models':self.result({'data':[{'id':'fixture-model'}]})
   elif self.path.startswith('/slots'):self.result([])
   else:self.send_error(404)
  def do_DELETE(self):self.send_response(204);self.end_headers()
  def do_POST(self):
   q=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
   if self.path.endswith('/input_tokens'):self.result({'input_tokens':120});return
   if self.path!='/v1/chat/completions':self.send_error(404);return
   slot=q.get('id_slot',0);turn=calls.get(slot,0)+1;calls[slot]=turn
   with (root/'traffic.jsonl').open('a',encoding='utf8') as f:f.write(json.dumps({'pid':os.getpid(),'slot':slot,'turn':turn,'request':q})+'\n')
   def texts(v):
    if isinstance(v,str):yield v
    elif isinstance(v,list):
     for x in v:yield from texts(x)
    elif isinstance(v,dict):
     for x in v.values():yield from texts(x)
   if turn in (1,3):name='file.read';args={'path':'input.json' if turn==1 else 'result.json'}
   elif turn==2:
    text='\n'.join(texts(q['messages']));found=re.findall(r'"nonce"\s*:\s*"([0-9a-f-]{36})"',text)
    if not found:raise ValueError('The real file.read observation did not supply its nonce')
    name='file.write';args={'operation':'complete','path':'result.json','text':json.dumps({'nonce':found[-1],'row_count':5,'total_cents':5600})}
   else:name=None
   delta={'tool_calls':[{'index':0,'id':'qualification-'+str(slot)+'-'+str(turn),'type':'function','function':{'name':name,'arguments':json.dumps(args)}}]} if name else {'content':'DONE. The saved result was verified by reading it back.'}
   event={'id':'synthetic-qualification','model':'fixture-model','system_fingerprint':'fixture-runtime','choices':[{'index':0,'delta':delta,'finish_reason':'tool_calls' if name else 'stop'}],'usage':{'prompt_tokens':120,'completion_tokens':12,'total_tokens':132}}
   b=('data: '+json.dumps(event)+'\n\ndata: [DONE]\n\n').encode();self.send_response(200);self.send_header('Content-Type','text/event-stream');self.send_header('Content-Length',str(len(b)));self.end_headers();self.wfile.write(b)
 http.server.ThreadingHTTPServer(('127.0.0.1',int(sys.argv[3])),Handler).serve_forever()
else:
 q=json.load(sys.stdin);req=q['request'];source=q['source'];kind=q['kind'];operation=req.get('operation_id');action=req['action'];operation_path=root/('operation-'+str(operation)+'.json')
 if kind in ('setup','artifacts'):
  if action=='status':out=json.loads(operation_path.read_text()) if operation_path.exists() else {'state':'absent','definitive':True}
  elif action=='cancel':out=json.loads(operation_path.read_text()) if operation_path.exists() else {'state':'absent','definitive':True}
  else:
   if kind=='artifacts':result=artifact_receipt(operation);extra={'profile_sha256':sha(profile_path)}
   else:
    p=subprocess.run([sys.executable,'-I','-B',source['bundle']['files']['install.py']['path']],capture_output=True,timeout=10)
    result={'status':'installed' if p.returncode==0 else 'failed','installer_exit_code':p.returncode,'component_process':{'pid':os.getpid(),'birth':birth(os.getpid())}};extra={'installer_sha256':source['bundle']['files']['install.py']['sha256']}
   out={'state':'settled','version':1,'operation_id':operation,'adapter_sha256':source['bundle']['adapter']['sha256'],'spawn_intent':True,'result':result,**extra};write(operation_path,out)
 elif kind=='model':
  state=json.loads(state_path.read_text());owner=state['service_owner'];live=birth(owner['pid'])==owner['start_ticks']
  if action=='cancel_start':out={'cancel_requested':True,'operation_id':operation,'service_owner':owner,'service_live':live,'spawn_unresolved':False}
  elif action=='stop':raise ValueError('Borrowed fixture engine must never be stopped by qualification cleanup')
  elif action=='start':
   if req['configuration']!=state['identity']['configuration']:raise ValueError('Actual retained engine allocation mismatch')
   out={'identity':state['identity'],'service_owner':owner,'adopted':True,'boot_id':json.loads((root/'configuration.json').read_text())['boot_id']}
  else:
   current=None
   for p in root.glob('operation-*.json'):
    v=json.loads(p.read_text());r=v.get('result',{})
    if r.get('artifact_receipt_sha256')==req.get('artifact_receipt_sha256'):current=r
   if current is None:raise ValueError('Exact current artifact verification absent')
   with urllib.request.urlopen('http://127.0.0.1:'+str(state['identity']['owner_service_port'])+'/health') as r:healthy=json.load(r)['status']=='ok'
   out={'service_live':live,'healthy':healthy,'identity':state['identity'],'service_owner':owner,'boot_id':json.loads((root/'configuration.json').read_text())['boot_id'],'gpu':ram(),'artifact_load_proof':{'current':current,'loaded':state['load']}}
 else:raise ValueError('Unknown trusted component transport kind')
 print(json.dumps(out))
"#;
fn pin(path:&Path)->NativeSupportingEvidence{NativeSupportingEvidence{path:path.into(),sha256:Sha256Digest::hash(&fs::read(path).unwrap())}}
fn write(path:&Path,value:&impl serde::Serialize){let mut f=private_fs::create_file(path,false).unwrap();f.write_all(&serde_json::to_vec(value).unwrap()).unwrap();f.sync_all().unwrap();}
struct Engine(Child);impl Drop for Engine{fn drop(&mut self){let _=self.0.kill();let _=self.0.wait();}}

#[test]
#[ignore="Complete Windows runtime; real normal native qualification pipeline with synthetic CPU inference only"]
fn owner_setup_runs_full_foreground_and_admits_only_exact_off_slot_variant(){
    let(f,case)=prepare_fixture();let component=case.join("qualification-component");private(&component);let component=component.canonicalize().unwrap();
    let listener=TcpListener::bind("127.0.0.1:0").unwrap();let address=listener.local_addr().unwrap();drop(listener);
    let initial=super::skill_comparisons::recipe(&f,&case,address);let mut recipe:NativeInferenceRecipe=serde_json::from_slice(&fs::read(&initial.path).unwrap()).unwrap();
    let weights=component.join("tiny-synthetic-artifact.bin");fs::write(&weights,b"fixture-model").unwrap();private_fs::restrict(&weights).unwrap();
    let profile=json!({"profile":{"id":f.selected.id,"context_ceiling":131072},"model":{"model_id":recipe.profile.identity.model,"model_revision":recipe.profile.identity.model_revision,"model_sha256":recipe.profile.identity.artifact_sha256,"model_quantization":recipe.profile.identity.quantization,"runtime_revision":recipe.profile.identity.runtime_revision,"alias":recipe.profile.model_alias,"fingerprint":recipe.profile.expected_system_fingerprint},"artifacts":{"weights":{"path":local_ai_host::shell_path(&weights).unwrap(),"bytes":13,"sha256":pin(&weights).sha256}}});
    write(&component.join("profile.json"),&profile);
    let cfg=json!({"gpu":0,"context":32768,"contexts":[32768],"sequences":1,"checkpoints":17,"vision_placement":"cpu"});
    let mut identity=json!({"profile_registration":profile,"configuration":cfg,"owner_service_port":address.port(),"vision_placement":"cpu"});
    for field in ["model_id","model_revision","model_quantization","runtime_revision","model_sha256","alias","fingerprint"]{identity[field]=profile["model"][field].clone();}
    for(field,value)in [("model_architecture",json!("synthetic-no-GPU")),("runtime_binary_sha256",json!(recipe.adapter.projection.python_sha256)),("chat_template_sha256",json!(Sha256Digest::hash(b"synthetic-openai-template"))),("main_kv",json!("synthetic-none")),("draft_kv",json!("synthetic-none")),("spec_type",json!("none")),("spec_draft_n_max",json!(0)),("batch",json!(1024)),("microbatch",json!(128)),("host_prompt_cache_mib",json!(5184)),("kv_checkpoint_min_step",json!(1024)),("kv_checkpoint_max_count",json!(17)),("kv_checkpoint_storage",json!("host_ram")),("match_retention",json!({"policy":"synthetic-component-observation","enabled":true})),("history_capsule_policy",json!("immutable-v1")),("vision_enabled",json!(false)),("model_weight_placement",json!("cpu-component-only")),("active_kv_placement",json!("synthetic-no-KV")),("cpu_expert_offload",json!(false))]{identity[field]=value;}
    let boot=local_ai_host::boot_identity::current_boot_identity().unwrap();let boot_id=uuid::Uuid::from_bytes(*boot.identifier()).to_string();
    write(&component.join("configuration.json"),&json!({"identity":identity,"boot_id":boot_id,"launch_operation":uuid::Uuid::new_v4().to_string()}));
    let script=component.join("component-adapter.py");let mut file=private_fs::create_file(&script,false).unwrap();file.write_all(ADAPTER.as_bytes()).unwrap();drop(file);
    let installer=component.join("install.py");let mut file=private_fs::create_file(&installer,false).unwrap();file.write_all(b"print('CPU component installer completed; no models or GPU used')\n").unwrap();drop(file);
    let engine=Engine(Command::new(local_ai_host::shell_path(&recipe.adapter.projection.python_executable).unwrap()).args(["-I","-B"]).arg(local_ai_host::shell_path(&script).unwrap()).arg("--engine").arg(local_ai_host::shell_path(&component).unwrap()).arg(address.port().to_string()).creation_flags(0x08000000).stdin(Stdio::null()).stdout(Stdio::null()).stderr(fs::File::create(component.join("engine-stderr.log")).unwrap()).spawn().unwrap());
    let deadline=std::time::Instant::now()+Duration::from_secs(20);while !component.join("engine-state.json").exists(){assert!(std::time::Instant::now()<deadline);thread::sleep(Duration::from_millis(25));}
    let state:Value=serde_json::from_slice(&fs::read(component.join("engine-state.json")).unwrap()).unwrap();identity=state["identity"].clone();write(&component.join("source-runtime.json"),&identity);
    recipe.runtime_source=pin(&component.join("source-runtime.json"));recipe.attachment.runtime_evidence_sha256=recipe.runtime_source.sha256;
    write(&component.join("native-recipe.json"),&recipe);let selected=pin(&component.join("native-recipe.json"));
    let commit=Command::new("git").args(["--no-optional-locks","rev-parse","HEAD"]).current_dir(std::env::current_dir().unwrap()).output().unwrap();assert!(commit.status.success());let commit=String::from_utf8(commit.stdout).unwrap().trim().to_owned();
    let mut service=HttpWorkerService::start_configured_service(&f,&case,&selected,None,false,false,|startup|{
        startup.agents[0].resources.communication=local_ai_desktop::native_chat_startup::NativeStartupCommunication::OwnerRouted{scopes:vec![local_ai_desktop::native_chat_startup::NativeProjectScope{source_project_id:f.chat.target.source_project_id(),scope:"project".into()},local_ai_desktop::native_chat_startup::NativeProjectScope{source_project_id:None,scope:"General".into()}]};
    },|service,startup|{
        let root=case.join("http-service/connectors");connectors::execute(&root,&serde_json::to_vec(&json!({"action":"key_save","id":"component-key","name":"No credential opened","public_key":"ssh-ed25519 component-not-a-secret","fingerprint":"SHA256:component-only","credential_id":"never-opened"})).unwrap()).unwrap();
        connectors::execute(&root,&serde_json::to_vec(&json!({"action":"save","connector":{"id":"component-pod","name":"CPU model-host transport fixture","kind":"ssh","role":"worker","configuration":{"host":"component.invalid","port":22,"user":"root","key_id":"component-key","profile":f.selected.id}}})).unwrap()).unwrap();
        let catalog=json!({"version":1,"execution_host_id":f.chat.host_id,"startup_sha256":startup.sha256,"sources":[{"startup_source":startup,"source_agent_id":"D1","source_commit":commit,"model_registration":pin(&component.join("profile.json")),"bundle":{"adapter":pin(&script),"runtime_root":"/opt/local-ai-kv-retention","files":{"profile.json":pin(&component.join("profile.json")),"install.py":pin(&installer),"service-adapter.py":pin(&script)}},"component_transport":{"executable":pin(&recipe.adapter.projection.python_executable),"arguments":["-I","-B",local_ai_host::shell_path(&script).unwrap(),"--rpc",local_ai_host::shell_path(&component).unwrap()],"supporting_files":[pin(&script)],"environment":{},"working_directory":component,"operation_timeout_ms":20000}}]});
        write(&case.join("trusted-setup-catalog.json"),&catalog);service.with_native_connector_setup_sources(&pin(&case.join("trusted-setup-catalog.json"))).unwrap()
    });
    let(code,queued)=service.call("POST","/api/connections",&json!({"action":"setup","id":"component-pod"}));assert_eq!(code,200,"{queued}");save(&case.join("qualification-queued.json"),&queued);
    let deadline=std::time::Instant::now()+Duration::from_secs(1800);
    let finished=loop{
        let(code,state)=service.call("GET","/api/connections",&json!({}));assert_eq!(code,200,"{state}");save(&case.join("qualification-latest.json"),&state);
        let jobs=state["jobs"].as_array().unwrap();let job=jobs.last().unwrap();
        assert_ne!(job["detail"]["needs_reconciliation"],true,"Synthetic wiring fixture needs reconciliation: {job}");
        if job["phase"]=="ready"{break job.clone();}
        assert!(!matches!(job["phase"].as_str(),Some("failed"|"cancelled")),"{job}");
        assert!(std::time::Instant::now()<deadline,"Qualification never settled: {job}");thread::sleep(Duration::from_millis(250));
    };
    let view=agents::inspect_readonly(&case.join("http-service/agents")).unwrap().unwrap();assert_eq!(view["agents"].as_array().unwrap().len(),1);assert_eq!(view["agents"][0]["enabled"],false);assert_eq!(view["agents"][0]["verified"],true);
    let catalog=service.call("GET","/api/settings",&json!({}));assert_eq!(catalog.0,200,"{catalog:?}");assert!(catalog.1["catalog"].as_array().unwrap().iter().any(|r|r["execution_agent_id"]=="P1"));
    let traffic=fs::read_to_string(component.join("traffic.jsonl")).unwrap();assert!(traffic.lines().count()>=4);assert!(traffic.contains("file.read"));assert!(traffic.contains("file.write"));assert!(!case.join("http-service/connectors/credentials").exists());
    assert_eq!(fs::read(f.source.join("owner.txt")).unwrap(),b"owner bytes remain\n");save(&case.join("qualification-result.json"),&json!({"scope":"complete native HTTP/Core/tools/resource workflow; synthetic CPU model/process and actual host RAM telemetry; NOT real model/GPU/fleet qualification","engine_pid":engine.0.id(),"job":finished,"slots":view,"catalog":catalog.1,"model_calls":traffic.lines().count()}));
    service.exit_join();
    // Real normal service restart consumes the durable catalog, not an
    // in-memory callback, and must not replay completed install/model/tool work.
    let source=pin(&case.join("owner-chat-startup.json"));let ingress=local_ai_desktop::native_chat_startup::load_native_chat_startup(&source,&f.app,&f.chat.host_id).unwrap();
    let coordinator=ingress.coordinator.clone();
    let reopened=local_ai_desktop::service::NativeService::bind(&case.join("http-service"),"127.0.0.1:0".parse().unwrap()).unwrap().with_owner_registry(&f.app,&f.chat.host_id).unwrap().with_chat_ingress(ingress).unwrap().with_chat_startup_identity(source.sha256).unwrap().with_native_connector_jobs().unwrap();
    let reopened_address=reopened.descriptor().address;let token=reopened.owner_token().to_owned();
    let mut reopened=HttpWorkerService{address:reopened_address,token,coordinator,thread:Some(thread::spawn(move||reopened.serve().unwrap()))};
    let restored=reopened.call("GET","/api/settings",&json!({}));assert_eq!(restored.0,200,"{restored:?}");assert!(restored.1["catalog"].as_array().unwrap().iter().any(|r|r["execution_agent_id"]=="P1"));
    assert_eq!(fs::read_to_string(component.join("traffic.jsonl")).unwrap(),traffic,"Restart must not replay a completed qualifier turn");
    assert!(reopened.coordinator.active().is_empty());reopened.exit_join();println!("retained_connector_qualification={}",case.display());
}
