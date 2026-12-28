//! Owner controls for the optional local model host. No pod transport uses WSL.
use super::*;
use std::{collections::BTreeSet,io,process::{Child,Command,Stdio},time::Duration};
use local_ai_host::windows_job::WindowsJob;
use local_ai_isolation::{BoundedChild,BoundedCommandSpec};

struct Session {child:Child,_job:WindowsJob}
#[derive(Default)]
pub(super) struct WslSessions(Mutex<BTreeMap<String,Session>>);
fn launcher()->io::Result<PathBuf>{PathBuf::from(std::env::var_os("WINDIR").ok_or_else(||io::Error::other("Windows directory unavailable"))?).join("System32/wsl.exe").canonicalize()}
fn decode(bytes:&[u8])->String {
    if bytes.contains(&0){String::from_utf16_lossy(&bytes.chunks_exact(2).map(|p|u16::from_le_bytes([p[0],p[1]])).collect::<Vec<_>>()).trim_start_matches('\u{feff}').to_owned()}
    else {String::from_utf8_lossy(bytes).into_owned()}
}
#[cfg(test)]
mod tests {
    #[test]
    fn exited_wsl_session_is_not_accepted_as_ready(){
        use super::*;
        let mut command=Command::new(PathBuf::from(std::env::var_os("WINDIR").unwrap()).join("System32/cmd.exe"));
        command.args(["/d","/c","exit 7"]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        let(mut child,job)=WindowsJob::spawn(&mut command).unwrap();assert!(!child.wait().unwrap().success());
        let sessions=WslSessions::default();sessions.0.lock().unwrap().insert("disposable-exited-session".into(),Session{child,_job:job});
        assert!(sessions.verify_alive("disposable-exited-session").unwrap_err().to_string().contains("exited before readiness"));
        assert!(sessions.verify_alive("never-started").is_err());
    }
    #[test]
    fn wsl_status_decodes_windows_utf16_and_utf8_without_starting_a_distribution(){
        let text="Ubuntu-24.04\r\n";
        let wide=text.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
        assert_eq!(super::decode(&wide),text);
        assert_eq!(super::decode(text.as_bytes()),text);
    }
}
impl WslSessions {
    fn ensure(&self,distro:&str)->io::Result<()> {
        let mut sessions=self.0.lock().map_err(|_|io::Error::other("WSL session unavailable"))?;
        if sessions.get_mut(distro).is_some_and(|s|s.child.try_wait().ok()==Some(None)){return Ok(());}
        let mut command=Command::new(launcher()?);
        command.args(["--distribution",distro,"--exec","/bin/sleep","infinity"]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        let(child,job)=WindowsJob::spawn(&mut command)?;
        sessions.insert(distro.into(),Session{child,_job:job});Ok(())
    }
    fn verify_alive(&self,distro:&str)->io::Result<()> {
        let mut sessions=self.0.lock().map_err(|_|io::Error::other("WSL session unavailable"))?;
        let session=sessions.get_mut(distro).ok_or_else(||io::Error::other("WSL session was not retained"))?;
        if let Some(exit)=session.child.try_wait()? {return Err(io::Error::other(format!("WSL session exited before readiness: {exit}")));}
        Ok(())
    }
    fn release(&self,distro:&str)->io::Result<()> {self.0.lock().map_err(|_|io::Error::other("WSL session unavailable"))?.remove(distro);Ok(())}
}
impl OwnerApi {
    pub(in crate::service) fn retain_wsl_session(&self,distro:&str)->io::Result<()> {self.wsl_sessions.ensure(distro)}
    fn wsl_command(&self,args:Vec<String>)->io::Result<String>{
        let spec=BoundedCommandSpec{program:launcher()?,arguments:args.into_iter().map(Into::into).collect(),environment:["SystemRoot","WINDIR","PATH","TEMP","TMP","USERPROFILE"].into_iter().filter_map(|k|std::env::var_os(k).map(|v|(k.into(),v))).collect(),current_directory:self.platform_root.clone(),timeout:Duration::from_secs(20),terminate_grace:Duration::from_secs(2),readiness_timeout:Duration::from_secs(1),readiness_prefix:None,max_stdout_bytes:65536,max_stderr_bytes:16384};
        let mut child=BoundedChild::spawn(&spec).map_err(io::Error::other)?;child.release(b"\n").map_err(io::Error::other)?;let result=child.wait(&mut||false).map_err(io::Error::other)?;
        if !result.passed(){
            let stderr=decode(&result.stderr.retained_bytes());let stdout=decode(&result.stdout.retained_bytes());
            return Err(io::Error::other(if !stderr.trim().is_empty(){stderr}else if !stdout.trim().is_empty(){stdout}else{"WSL command did not complete successfully".into()}));
        }
        Ok(decode(&result.stdout.retained_bytes()))
    }
    fn local_wsl_connections(&self)->io::Result<Vec<(String,String)>>{
        let(_,root)=self.native_control_roots().map_err(|(_,v)|io::Error::other(v.to_string()))?;
        let view=crate::connectors::inspect_readonly(&root).map_err(io::Error::other)?.unwrap_or(json!({}));
        Ok(view["connections"].as_array().into_iter().flatten().filter(|c|c["kind"]=="local").filter_map(|c|Some((c["id"].as_str()?.into(),c["configuration"]["distro"].as_str()?.into()))).collect())
    }
    pub(in crate::service) fn wsl_control(&self,method:&str,body:&[u8])->(u16,Value){
        let result=(||->io::Result<Value>{
            let connections=self.local_wsl_connections()?;
            if connections.is_empty(){return Ok(json!({"available":false,"distributions":[],"pod_requires_wsl":false}));}
            if method=="POST"{
                #[derive(Deserialize)] #[serde(deny_unknown_fields)] struct Request{action:String,distro:String}
                let r:Request=serde_json::from_slice(body)?;
                if !connections.iter().any(|(_,d)|*d==r.distro)||!matches!(r.action.as_str(),"start"|"stop"|"restart"){return Err(io::Error::other("Select a configured local WSL host and Start, Stop or Restart"));}
                if matches!(r.action.as_str(),"stop"|"restart"){
                    if let Some(binding)=self.chat_ingress(){
                        let chats=self.registry.lock().map_err(|_|io::Error::other("Saved chats unavailable"))?.chats(false).map_err(io::Error::other)?;
                        for chat in chats {
                            let selected=binding.retained_pinned_chat_agent(&chat).or_else(||binding.startup_configured_agent(&chat.agent_id));
                            if !selected.is_some_and(|(_,c)|connections.iter().any(|(id,d)|*id==c&&*d==r.distro)){continue;}
                            if binding.coordinator.snapshot(&chat)?.is_some_and(|s|s.preparing||s.thread.as_ref().is_some_and(|t|matches!(t.thread_state,crate::native_chat_dispatch::ThreadState::Starting|crate::native_chat_dispatch::ThreadState::Running))){
                                let(code,value)=self.chat_control("POST","/api/pause",&serde_json::to_vec(&json!({"chat_id":chat.id}))?);
                                if code!=200{return Err(io::Error::other(value.to_string()));}
                                // Pause acceptance is asynchronous. Do not remove the
                                // model host while its retained turn is still settling.
                                if binding.coordinator.after_owner_stop(&chat,||Ok(()))?.is_none(){
                                    return Err(io::Error::other("A newer owner start superseded this WSL pause; the distribution was left running"));
                                }
                            }
                        }
                    }
                    self.wsl_sessions.release(&r.distro)?;
                    self.wsl_command(vec!["--terminate".into(),r.distro.clone()])?;
                }
                if matches!(r.action.as_str(),"start"|"restart"){
                    self.retain_wsl_session(&r.distro)?;
                    // Observe a real command completing in this distribution;
                    // spawning wsl.exe alone does not establish readiness.
                    self.wsl_command(vec!["--distribution".into(),r.distro.clone(),"--exec".into(),"/bin/true".into()])?;
                    self.wsl_sessions.verify_alive(&r.distro)?;
                }
            }else if method!="GET"{return Err(io::Error::other("Use GET or POST"));}
            let running=self.wsl_command(vec!["--list".into(),"--running".into(),"--quiet".into()])?;
            let distros=connections.into_iter().map(|(_,d)|d).collect::<BTreeSet<_>>().into_iter().map(|d|json!({"running":running.lines().any(|line|line.trim()==d),"distro":d})).collect::<Vec<_>>();
            Ok(json!({"available":true,"distributions":distros,"scope":"local_model_host","pod_requires_wsl":false}))
        })();match result{Ok(v)=>(200,v),Err(e)=>(409,json!({"error":e.to_string()}))}
    }
}
