//! UI-host CPU embeddings. The existing Rust vector service keeps the index,
//! retrieval contracts and evidence; only the inference process changes OS.
use super::*;
use std::process::{Child,Command,Stdio};
use local_ai_host::windows_job::WindowsJob;
use local_ai_model::{ConnectorSseClientConfig,UnixSseClient,UnixSseLimits};

struct Running {child:Child,_job:WindowsJob,receipt:CpuEmbeddingLoadReceipt}
#[derive(Default)]
pub struct ProcessState(Mutex<Option<Running>>);
impl std::fmt::Debug for ProcessState {fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("UI-owned CPU embedding process")}}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsCpuTransport {
    pub version:u16,
    pub kind:String,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub endpoint:Option<SocketAddr>,
    pub runtime:NativeSupportingEvidence,
    pub model:PathBuf,
    pub model_bytes:u64,
    pub model_sha256:Sha256Digest,
    pub log:PathBuf,
    #[serde(skip)]
    state:Arc<ProcessState>,
}
impl WindowsCpuTransport {
    pub(super) fn endpoint(&self)->SocketAddr {self.endpoint.unwrap_or_else(||"127.0.0.1:18999".parse().unwrap())}
    pub(super) fn identity(&self)->io::Result<Sha256Digest>{Ok(Sha256Digest::hash(&serde_json::to_vec(self)?))}
    pub(super) fn validate(&self)->io::Result<()> {
        if !self.endpoint().ip().is_loopback()||self.endpoint().port()==0||self.version!=1||self.kind!="windows_cpu_embedding"||!self.runtime.path.is_absolute()||!self.model.is_absolute()||!self.log.is_absolute()
            ||self.model_sha256.to_string()!=local_ai_tools::source_discovery::EMBEDDING_SHA256
            ||std::fs::metadata(&self.model)?.len()!=self.model_bytes||!self.runtime.path.is_file() {
            return Err(invalid("Windows CPU embedding configuration or downloaded model metadata is unavailable"));
        }
        Ok(())
    }
    fn client(&self)->io::Result<UnixSseClient>{UnixSseClient::new_connector(ConnectorSseClientConfig{address:self.endpoint(),request_timeout:Duration::from_secs(90),poll_interval:Duration::from_millis(25),limits:UnixSseLimits::default()}).map_err(invalid)}
    fn observed(&self,receipt:&CpuEmbeddingLoadReceipt)->io::Result<Value>{
        let artifact=json!({"artifact_sha256":self.model_sha256,"path":self.model,"bytes":self.model_bytes,"payload_rehashed":false});
        let runtime=json!({"program_sha256":self.runtime.sha256,"path":self.runtime.path,"os":"windows","gpu_layers":0});
        let value=serde_json::to_value(receipt)?;
        let encode=|v:&Value|->io::Result<String>{Ok(base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(v)?))};
        Ok(json!({"state":"running","generation":{"version":1,"configuration_sha256":self.identity()?,"artifact_registration":artifact,"runtime_registration":runtime,"receipt":value},"raw_evidence":{"artifact_registration":encode(&artifact)?,"runtime_registration":encode(&runtime)?,"receipt":encode(&value)?}}))
    }
    pub(super) fn call_request(&self,request:&Value)->io::Result<Value>{
        let action=request["action"].as_str().ok_or_else(||invalid("CPU provider action absent"))?;
        let mut state=self.state.0.lock().map_err(|_|invalid("CPU provider process unavailable"))?;
        if state.as_mut().is_some_and(|p|p.child.try_wait().ok().flatten().is_some()){*state=None;}
        if action=="start"&&state.is_none(){
            self.validate()?;
            let output=std::fs::OpenOptions::new().create(true).append(true).open(&self.log)?;
            let mut command=Command::new(&self.runtime.path);
            command.args(["--model"]).arg(&self.model).args(["--embedding","--pooling","last","--n-gpu-layers","0","--threads","2","--threads-batch","2","--ctx-size","2048","--batch-size","512","--ubatch-size","512","--parallel","1","--host"]).arg(self.endpoint().ip().to_string()).arg("--port").arg(self.endpoint().port().to_string()).args(["--offline","--no-ui","--alias",ALIAS]);
            command.current_dir(self.runtime.path.parent().unwrap()).stdin(Stdio::null()).stdout(output.try_clone()?).stderr(output);
            let (child,job)=WindowsJob::spawn(&mut command)?;
            let birth=local_ai_host::windows_security_handle::child_birth(&child)?;
            let receipt=CpuEmbeddingLoadReceipt{version:1,locality:"local_cpu".into(),artifact_sha256:self.model_sha256,runtime_sha256:self.runtime.sha256,endpoint:self.endpoint(),dimensions:1024,pooling:"last".into(),gpu_layers:0,process_id:child.id(),process_start_identity:birth.to_string(),model_alias:ALIAS.into()};
            *state=Some(Running{child,_job:job,receipt});
        }
        let Some(running)=state.as_ref()else{return Ok(json!({"state":"absent","definitive":true}));};
        if matches!(action,"observe"|"start"){
            // A fresh owned process can still be loading. No healthy-port adoption.
            let mut c=ConnectorSseClientConfig{address:running.receipt.endpoint,request_timeout:Duration::from_secs(1),poll_interval:Duration::from_millis(25),limits:UnixSseLimits::default()};
            c.limits.max_body_bytes=1024*1024;
            let client=UnixSseClient::new_connector(c).map_err(invalid)?;
            if !client.get_json("/health",&mut||false).is_ok_and(|r|r.status_code==200){return Ok(json!({"state":"starting"}));}
            let models=client.get_json("/v1/models",&mut||false).map_err(invalid)?;
            if !models.body["data"].as_array().is_some_and(|rows|rows.iter().any(|r|r["id"]==ALIAS)){return Err(invalid("CPU embedding alias differs from selected process"));}
            return self.observed(&running.receipt);
        }
        if action!="embeddings"||request["expected"]!=serde_json::to_value(&running.receipt)?{return Err(invalid("CPU embedding request targets another generation"));}
        let raw=base64::engine::general_purpose::STANDARD.decode(request["payload_base64"].as_str().ok_or_else(||invalid("Embedding input absent"))?).map_err(invalid)?;
        if request["request_sha256"]!=json!(Sha256Digest::hash(&raw)){return Err(invalid("Embedding request metadata differs"));}
        let response=self.client()?.post_json("/v1/embeddings",&serde_json::from_slice(&raw)?,&mut||false).map_err(invalid)?;
        Ok(json!({"state":"embedding_response","request_sha256":Sha256Digest::hash(&raw),"generation":running.receipt,"status":response.status_code,"body_base64":base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&response.body)?)}))
    }
}
