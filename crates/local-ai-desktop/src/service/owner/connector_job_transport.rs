//! Fixed model-host setup RPC over the existing private Windows SSH adapter.
//! Owner/browser input selects saved IDs; it cannot supply executable code.
use super::{Reply,reject,unavailable,windows};
use crate::native_runtime_profile::NativeSupportingEvidence;
use local_ai_core::Sha256Digest;
use local_ai_host::filesystem::{Root,file_state};
use serde::{Deserialize,Serialize};
use serde_json::{Value,json};
use std::{collections::BTreeMap,io::Read,path::Path};
use base64::Engine;

#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NativeSetupBundle {
    pub adapter:NativeSupportingEvidence,
    pub runtime_root:String,
    pub files:BTreeMap<String,NativeSupportingEvidence>,
}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub(super) enum NativeRemoteSetupState {Absent,Preparing,AwaitingProcessReceipt,Running,CancelRequested,Settling,Settled,NeedsReconciliation}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NativeRemoteSetupProcess {
    pub version:u16,pub kind:String,pub operation_id:String,pub process_id:u32,pub process_group:u32,
    pub start_identity:String,pub installer_sha256:Option<Sha256Digest>,pub profile_sha256:Option<Sha256Digest>,pub adapter_sha256:Sha256Digest,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NativeRemoteSetupObservation {
    pub state:NativeRemoteSetupState,
    pub version:Option<u16>,pub operation_id:Option<String>,pub definitive:Option<bool>,
    pub spawn_intent:Option<bool>,pub bundle_sha256:Option<Sha256Digest>,
    pub installer_sha256:Option<Sha256Digest>,pub adapter_sha256:Option<Sha256Digest>,
    pub profile_sha256:Option<Sha256Digest>,
    pub process:Option<NativeRemoteSetupProcess>,pub result:Option<Value>,
    #[serde(default,deserialize_with="optional_download_count",skip_serializing_if="Option::is_none")]
    pub download_bytes:Option<u64>,
    #[serde(default,deserialize_with="optional_download_count",skip_serializing_if="Option::is_none")]
    pub download_total_bytes:Option<u64>,
}
fn optional_download_count<'de,D:serde::Deserializer<'de>>(deserializer:D)->Result<Option<u64>,D::Error>{
    Ok(Value::deserialize(deserializer)?.as_u64())
}
#[derive(Clone,Copy)]
pub(super) enum NativeRemoteSetupAction {Install,Status,Cancel}
pub(super) fn pinned(pin:&NativeSupportingEvidence)->Result<Vec<u8>,(u16,Value)>{
    if !pin.path.is_absolute(){return Err(reject("Setup source requires an absolute pinned file"));}
    let root=Root::open(pin.path.parent().ok_or_else(||reject("Setup source parent is absent"))?).map_err(|_|unavailable("Unsafe setup source parent"))?;
    let name=pin.path.file_name().and_then(|n|n.to_str()).ok_or_else(||reject("Invalid setup source file"))?;
    let(mut file,before)=root.open_read(name).map_err(|_|unavailable("Setup source is unavailable"))?;
    if before.links!=1||before.size<1||before.size>8*1024*1024{return Err(reject("Setup source exceeds its single-file bound"));}
    let mut bytes=vec![];Read::by_ref(&mut file).take(8*1024*1024+1).read_to_end(&mut bytes).map_err(|_|unavailable("Setup source read failed"))?;
    if file_state(&file).map_err(|_|unavailable("Setup source changed"))?!=before||Sha256Digest::hash(&bytes)!=pin.sha256{return Err(unavailable("Setup source identity changed"));}
    Ok(bytes)
}
impl NativeSetupBundle {
    /// Model lifecycle RPC is separate from installer completion. Only the
    /// concrete trusted owner host constructs these requests; callers must
    /// verify actual process/allocation/readiness before issuing a trial permit.
    pub(super) fn model_call(&self,registry:&Path,connection:&str,configuration:&Value,request:&Value)->Result<Value,(u16,Value)>{
        self.validate()?;
        if !matches!(request["action"].as_str(),Some("status"|"start"|"stop"|"cancel_start")){return Err(reject("Unsupported model lifecycle request"));}
        if request["action"]=="cancel_start" && !request["operation_id"].as_str().is_some_and(|operation|uuid::Uuid::parse_str(operation).is_ok_and(|id|id.to_string()==operation)) {
            return Err(reject("Model-start cancellation requires its exact owner operation"));
        }
        let source=self.files.get("service-adapter.py").ok_or_else(||reject("Accepted model service adapter is absent"))?;
        let bytes=pinned(source)?;
        let encoded=base64::engine::general_purpose::STANDARD.encode(bytes);
        let payload=base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(request).map_err(|_|reject("Invalid model lifecycle payload"))?);
        let script=format!("from pathlib import Path\nimport base64,hashlib,subprocess,sys\nr=Path({root});r.mkdir(parents=True,exist_ok=True)\np=r/'setup-adapters'/{name};p.parent.mkdir(parents=True,exist_ok=True)\nb=base64.b64decode({data})\nif hashlib.sha256(b).hexdigest()!={sha}:raise ValueError('Model adapter digest changed')\nif p.is_symlink() or p.parent.resolve()!=p.parent:raise ValueError('Unsafe model adapter custody')\nif p.exists():\n if p.read_bytes()!=b:raise ValueError('Immutable model adapter changed')\nelse:\n with p.open('xb') as f:f.write(b);f.flush();__import__('os').fsync(f.fileno())\nout=subprocess.run([sys.executable,'-I','-B',str(p)],input=base64.b64decode({payload}),capture_output=True,timeout=15)\nif out.returncode:raise RuntimeError('Pinned model lifecycle adapter failed: '+out.stderr.decode(errors='replace')[-1200:])\nsys.stdout.buffer.write(out.stdout)\n",
            root=serde_json::to_string(&self.runtime_root).unwrap(),name=serde_json::to_string(&format!("model-{}.py",source.sha256)).unwrap(),data=serde_json::to_string(&encoded).unwrap(),sha=serde_json::to_string(&source.sha256.to_string()).unwrap(),payload=serde_json::to_string(&payload).unwrap());
        let(output,_)=windows::ssh_script(registry,connection,configuration,script.as_bytes())?;
        serde_json::from_slice(&output).map_err(|_|unavailable("Model lifecycle returned an invalid bounded observation"))
    }
    pub(super) fn validate(&self)->Result<(),(u16,Value)>{
        // The inherited CUDA recipe has one selected root. New arbitrary roots
        // are not inferred from a connection string or browser request.
        if self.runtime_root!="/opt/local-ai-kv-retention"||self.files.is_empty()||self.files.len()>32||!self.files.contains_key("install.py")||!self.files.contains_key("profile.json"){
            return Err(reject("Select the complete accepted llama.cpp CUDA setup bundle"));
        }
        for name in self.files.keys(){if name.starts_with('/')||name.contains('\\')||name.split('/').any(|p|p.is_empty()||p==".."||p==".")||name.len()>200
            ||!matches!(name.as_str(),"profile.json"|"combined-chat-template.jinja"|"install.py"|"service-adapter.py")&&!name.starts_with("patches/"){
            return Err(reject("Setup bundle contains an unsupported member"));
        }}
        Ok(())
    }
    fn request(&self,operation:&str,action:NativeRemoteSetupAction)->Result<Value,(u16,Value)>{
        self.validate()?;
        if !uuid::Uuid::parse_str(operation).is_ok_and(|id|id.to_string()==operation){return Err(reject("Exact setup operation identity required"));}
        let action=match action{NativeRemoteSetupAction::Install=>"install",NativeRemoteSetupAction::Status=>"status",NativeRemoteSetupAction::Cancel=>"cancel"};
        let mut request=json!({"version":1,"action":action,"operation_id":operation});
        if action=="install"{
            let mut files=serde_json::Map::new();let mut total=0usize;
            for(name,pin)in &self.files{let bytes=pinned(pin)?;total=total.checked_add(bytes.len()).ok_or_else(||reject("Setup bundle exceeds its bound"))?;if total>5*1024*1024{return Err(reject("Setup bundle exceeds its transport bound"));}
                files.insert(name.clone(),json!({"base64":base64::engine::general_purpose::STANDARD.encode(bytes),"sha256":pin.sha256}));}
            request["files"]=Value::Object(files);request["installer_sha256"]=json!(self.files["install.py"].sha256);
        }
        Ok(request)
    }
    pub(super) fn script(&self,operation:&str,action:NativeRemoteSetupAction)->Result<Vec<u8>,(u16,Value)>{self.script_request(&self.request(operation,action)?)}
    fn script_request(&self,request:&Value)->Result<Vec<u8>,(u16,Value)>{
        let source=pinned(&self.adapter)?;
        let data=base64::engine::general_purpose::STANDARD.encode(source);
        let request=base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&request).map_err(|_|reject("Invalid setup request"))?);
        // JSON string literals are data in this fixed Python adapter. No owner
        // shell/string interpolation becomes executable remote statements.
        let script=format!("from pathlib import Path\nimport base64,hashlib,subprocess,sys\nr=Path({root});r.mkdir(parents=True,exist_ok=True)\np=r/'setup-adapters'/{name};p.parent.mkdir(parents=True,exist_ok=True)\nb=base64.b64decode({data})\nif hashlib.sha256(b).hexdigest()!={sha}:raise ValueError('Setup adapter identity changed')\nif p.is_symlink() or p.parent.resolve()!=p.parent:raise ValueError('Unsafe setup adapter custody')\nif p.exists():\n if p.read_bytes()!=b:raise ValueError('Immutable setup adapter changed')\nelse:\n with p.open('xb') as f:f.write(b);f.flush();__import__('os').fsync(f.fileno())\nout=subprocess.run([sys.executable,'-I','-B',str(p),str(r)],input=base64.b64decode({request}),capture_output=True,timeout=15)\nif out.returncode:raise RuntimeError('Pinned model setup adapter failed: '+out.stderr.decode(errors='replace')[-1200:])\nsys.stdout.buffer.write(out.stdout)\n",
            root=serde_json::to_string(&self.runtime_root).unwrap(),name=serde_json::to_string(&format!("{}.py",self.adapter.sha256)).unwrap(),data=serde_json::to_string(&data).unwrap(),sha=serde_json::to_string(&self.adapter.sha256.to_string()).unwrap(),request=serde_json::to_string(&request).unwrap());
        if script.len()>8*1024*1024{return Err(reject("Setup adapter payload exceeds its transport bound"));}Ok(script.into_bytes())
    }
    pub(super) fn call(&self,registry:&Path,connection:&str,configuration:&Value,operation:&str,action:NativeRemoteSetupAction)->Result<NativeRemoteSetupObservation,(u16,Value)>{
        let script=self.script(operation,action)?;
        let(bytes,_)=windows::ssh_script(registry,connection,configuration,&script)?;
        self.decode_observation(operation,&bytes,false)
    }
    pub(super) fn artifacts_call(&self,registry:&Path,connection:&str,configuration:&Value,operation:&str,start:bool,cancel:bool)->Result<NativeRemoteSetupObservation,(u16,Value)>{
        self.validate()?;
        if !uuid::Uuid::parse_str(operation).is_ok_and(|id|id.to_string()==operation){return Err(reject("Exact artifact operation identity required"));}
        let action=if cancel{"cancel"}else if start{"verify_artifacts"}else{"status"};
        let mut request=json!({"version":1,"action":action,"operation_id":operation});if start&&!cancel{request["profile_sha256"]=json!(self.files["profile.json"].sha256);}
        let script=self.script_request(&request)?;let(bytes,_)=windows::ssh_script(registry,connection,configuration,&script)?;
        self.decode_observation(operation,&bytes,true)
    }
    pub(super) fn decode_observation(&self,operation:&str,bytes:&[u8],artifacts:bool)->Result<NativeRemoteSetupObservation,(u16,Value)>{
        decode_observation(operation,bytes,artifacts,self.adapter.sha256,self.files["install.py"].sha256,self.files["profile.json"].sha256)
    }
}

/// Shared typed protocol: local pins are real adapter/registration identities;
/// SSH callers retain their original installer/profile bundle identities.
pub(super) fn decode_observation(operation:&str,bytes:&[u8],artifacts:bool,adapter_sha256:Sha256Digest,installer_sha256:Sha256Digest,profile_sha256:Sha256Digest)->Result<NativeRemoteSetupObservation,(u16,Value)>{
        let mut result:NativeRemoteSetupObservation=serde_json::from_slice(bytes).map_err(|_|unavailable("Model setup returned an invalid bounded observation"))?;
        match (result.download_bytes,result.download_total_bytes) {
            (None,None)=>{},
            (Some(done),Some(total)) if total>0 && done<=total=>{},
            _=>{result.download_bytes=None;result.download_total_bytes=None;},
        }
        if result.state==NativeRemoteSetupState::Absent {
            if result.definitive!=Some(true)||result.process.is_some()||result.result.is_some(){return Err(unavailable("Model setup absence was not definitive"));}
        }else if result.version!=Some(1)||result.operation_id.as_deref()!=Some(operation)
            ||if artifacts{result.profile_sha256!=Some(profile_sha256)}else{result.installer_sha256!=Some(installer_sha256)}{return Err(unavailable("Model setup observation belongs to another operation"));}
        if let Some(process)=&result.process {if process.version!=1||process.operation_id!=operation||process.process_id==0||process.process_group!=process.process_id||process.start_identity.is_empty()
            ||process.adapter_sha256!=adapter_sha256
            ||if artifacts{process.kind!="artifact_verifier"||process.profile_sha256!=Some(profile_sha256)||process.installer_sha256.is_some()}else{process.kind!="installer"||process.installer_sha256!=Some(installer_sha256)||process.profile_sha256.is_some()}{return Err(unavailable("Model setup process identity changed"));}}
        if result.adapter_sha256.is_some_and(|sha|sha!=adapter_sha256){return Err(unavailable("Model setup adapter generation changed"));}
        Ok(result)
    
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn optional_download_progress_requires_paired_bounded_counts() {
        let pin=Sha256Digest::hash(b"progress fixture");let operation=uuid::Uuid::new_v4().to_string();
        let base=json!({"state":"running","version":1,"operation_id":operation,"installer_sha256":pin,"adapter_sha256":pin});
        let decode=|value:&Value|decode_observation(&operation,&serde_json::to_vec(value).unwrap(),false,pin,pin,pin);
        assert!(decode(&base).is_ok());
        let mut value=base.clone();value["download_bytes"]=json!(40);value["download_total_bytes"]=json!(100);
        assert_eq!(decode(&value).unwrap().download_bytes,Some(40));
        for (done,total) in [(json!(null),json!(100)),(json!(40),json!(null)),(json!(0),json!(0)),(json!(101),json!(100)),(json!(-1),json!(100)),(json!("bad"),json!(100)),(json!(1e30),json!(100))] {
            value["download_bytes"]=done;value["download_total_bytes"]=total;
            let observed=decode(&value).unwrap();assert!(observed.download_bytes.is_none());assert!(observed.download_total_bytes.is_none());
        }
    }
    #[test]
    fn invalid_source_and_path_cannot_reach_ssh_or_credential_opening(){
        let temp=tempfile::tempdir().unwrap();let root=temp.path().canonicalize().unwrap();let path=root.join("adapter.py");std::fs::write(&path,b"fixed adapter").unwrap();let pin=NativeSupportingEvidence{path,sha256:Sha256Digest::hash(b"fixed adapter")};
        let mut bundle=NativeSetupBundle{adapter:pin.clone(),runtime_root:"/owner-data".into(),files:BTreeMap::from([("install.py".into(),pin.clone()),("profile.json".into(),pin.clone())])};
        assert!(bundle.script(&uuid::Uuid::new_v4().to_string(),NativeRemoteSetupAction::Install).is_err());
        bundle.runtime_root="/opt/local-ai-kv-retention".into();bundle.files.insert("../owner.txt".into(),pin.clone());assert!(bundle.script(&uuid::Uuid::new_v4().to_string(),NativeRemoteSetupAction::Install).is_err());
        bundle.files.remove("../owner.txt");assert!(bundle.script("id';unsafe()",NativeRemoteSetupAction::Status).is_err());
        assert!(bundle.model_call(&root,"not-opened",&json!({}),&json!({"action":"cancel_start","pool_id":"default","operation_id":"../not-an-operation"})).is_err());
        std::fs::write(&pin.path,b"changed").unwrap();assert!(bundle.script(&uuid::Uuid::new_v4().to_string(),NativeRemoteSetupAction::Status).is_err());
        assert!(!root.join("credentials").exists());
    }
    #[test]
    fn artifact_preparing_receipt_is_exact_and_spawn_without_receipt_is_not_absence(){
        let temp=tempfile::tempdir().unwrap();let root=temp.path().canonicalize().unwrap();let path=root.join("adapter.py");std::fs::write(&path,b"component-only").unwrap();
        let pin=NativeSupportingEvidence{path,sha256:Sha256Digest::hash(b"component-only")};
        let bundle=NativeSetupBundle{adapter:pin.clone(),runtime_root:"/opt/local-ai-kv-retention".into(),files:BTreeMap::from([("install.py".into(),pin.clone()),("profile.json".into(),pin.clone())])};
        let operation=uuid::Uuid::new_v4().to_string();
        let mut observed=json!({"state":"preparing","version":1,"operation_id":operation,"profile_sha256":pin.sha256,"adapter_sha256":pin.sha256,"spawn_intent":false});
        assert_eq!(bundle.decode_observation(&operation,&serde_json::to_vec(&observed).unwrap(),true).unwrap().state,NativeRemoteSetupState::Preparing);
        observed["state"]=json!("awaiting_process_receipt");observed["spawn_intent"]=json!(true);
        let pending=bundle.decode_observation(&operation,&serde_json::to_vec(&observed).unwrap(),true).unwrap();assert_eq!(pending.state,NativeRemoteSetupState::AwaitingProcessReceipt);assert!(pending.process.is_none());
        observed["profile_sha256"]=json!(Sha256Digest::hash(b"different profile"));assert!(bundle.decode_observation(&operation,&serde_json::to_vec(&observed).unwrap(),true).is_err());
        observed=json!({"state":"absent","definitive":false});assert!(bundle.decode_observation(&operation,&serde_json::to_vec(&observed).unwrap(),true).is_err());
        assert!(!root.join("credentials").exists());
    }
    #[cfg(windows)]
    #[test]
    #[ignore = "requires stripped scripts/runtime/native_local_model_host.py"]
    fn actual_local_python_artifact_protocol_decodes_with_real_pins_without_ssh_bundle() {
        // CPU protocol integration only: actual adapter functions measure a
        // tiny fixture file, never launch WSL, a model or a qualifying turn.
        let temp=tempfile::tempdir().unwrap();let root=temp.path().canonicalize().unwrap();
        let weights=root.join("fixture-weights");std::fs::write(&weights,b"CPU fixture bytes, not a model").unwrap();
        let registration=json!({"artifacts":{"weights":{"path":weights,"bytes":std::fs::metadata(&weights).unwrap().len(),"sha256":Sha256Digest::hash(&std::fs::read(&weights).unwrap())}}});
        let profile=Sha256Digest::hash(&serde_json::to_vec(&registration).unwrap());
        let adapter=Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/runtime/native_local_model_host.py").canonicalize().unwrap();
        let adapter_sha=Sha256Digest::hash(&std::fs::read(&adapter).unwrap());let op=uuid::Uuid::new_v4().to_string();
        let python=std::env::var_os("LOCAL_AI_TEST_PYTHON").map(std::path::PathBuf::from).unwrap_or_else(||std::path::PathBuf::from(std::env::var_os("USERPROFILE").unwrap()).join("AppData/Local/Programs/Python/Python312/python.exe"));
        let code=r#"import importlib.util,json,sys
from pathlib import Path
spec=importlib.util.spec_from_file_location('actual_local_host',sys.argv[1]);host=importlib.util.module_from_spec(spec);spec.loader.exec_module(host)
root=Path(sys.argv[2]);op=sys.argv[3];registration=json.loads(sys.argv[4]);profile=sys.argv[5];adapter=sys.argv[6]
folder=root/'artifacts'/op;folder.mkdir(parents=True)
(folder/'intent.json').write_text(json.dumps({'operation_id':op}))
(folder/'owner.json').write_text(json.dumps({'pid':123,'boot_id':'cpu-fixture-boot','start_ticks':'456','operation_id':op}))
config={'registration':registration,'registration_sha256':profile}
(folder/'result.json').write_text(json.dumps(host.artifact_receipt(config,op)))
print(json.dumps(host.observed_artifacts(root,op,config,adapter),separators=(',',':')))
"#;
        let output=std::process::Command::new(python).args(["-I","-B","-c",code]).arg(&adapter).arg(&root).arg(&op).arg(registration.to_string()).arg(profile.to_string()).arg(adapter_sha.to_string()).output().unwrap();
        assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
        let observed=decode_observation(&op,&output.stdout,true,adapter_sha,adapter_sha,profile).unwrap();
        // Ordinary setup records the owner's selected artifacts. It does not
        // re-hash model payloads or turn selection into qualification.
        assert_eq!(observed.state,NativeRemoteSetupState::Settled);assert_eq!(observed.result.unwrap()["status"],"selected_artifacts");
        assert!(decode_observation(&op,&output.stdout,true,Sha256Digest::hash(b"wrong adapter"),adapter_sha,profile).is_err());
        assert!(decode_observation(&op,&output.stdout,true,adapter_sha,adapter_sha,Sha256Digest::hash(b"wrong registration")).is_err());
    }

}
