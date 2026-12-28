use super::*;
use crate::{native_chat_coordinator::{NativeChatCoordinator,NativeChatWorkerFactory,NativeChatWorkerStartRequest},native_chat_startup::NativeChatStartupAgent,
    native_chat_worker::NativeChatWorkerConfig,owner_ui_registry::{OwnerUiRegistry,ModelProfileReference},service::owner::NativeChatIngressBinding};
use local_ai_core::{ConversationId,ProjectId,Sha256Digest};
use local_ai_host::private_fs;
use std::{io::{BufRead,BufReader,Read},net::TcpListener};
struct RemoteFactory(NativeChatStartupAgent);
impl NativeChatWorkerFactory for RemoteFactory {
    fn logical_agents(&self)->io::Result<Vec<NativeChatStartupAgent>>{Ok(vec![self.0.clone()])}
    fn effective_runtime_recipe(&self,_:&str,_:Sha256Digest)->io::Result<Option<crate::native_runtime_profile::NativeSupportingEvidence>>{Ok(None)}
    fn prepare(&self,_:&NativeChatWorkerStartRequest)->io::Result<NativeChatWorkerConfig>{panic!("remote inference must not start a tools worker")}
}
#[test]
fn prepared_ssh_provider_reuses_native_health_and_canonical_claim_forward_release_without_local_descriptor() {
    let(_temp,manifest,mut source_chat)=crate::native_chat_startup::tests::fixture();let root=manifest.platform_config.state.directory.clone();
    let control=_temp.path().join("remote-control");let metadata=_temp.path().join("remote-owner");for path in [&control,&metadata]{private_fs::create_directory(path).unwrap();}
    let owner=OwnerApi::new(OwnerUiRegistry::open(&metadata,&root,"H1").unwrap(),"H1".into(),root.clone(),control.clone());
    let agent_root=control.join("agents");let connector_root=control.join("connectors");for path in [&agent_root,&connector_root]{private_fs::create_directory(path).unwrap();}
    for request in [json!({"action":"key_save","id":"key","name":"Fixture","public_key":"ssh-ed25519 fixture","fingerprint":"SHA256:fixture","credential_id":"never-open-this-key"}),
        json!({"action":"save","connector":{"id":"pod","name":"Existing SSH engine","kind":"ssh","role":"worker","configuration":{"host":"fixture.invalid","user":"root","port":22,"key_id":"key"}},"discovered":false})]{crate::connectors::execute(&connector_root,&serde_json::to_vec(&request).unwrap()).unwrap();}
    let listener=TcpListener::bind("127.0.0.1:0").unwrap();let address=listener.local_addr().unwrap();
    let exact=r#"{ "messages":[],"id_slot":0,"stream":true }"#.to_owned();let expected=exact.clone();
    let server=std::thread::spawn(move||{
        for (index,path) in ["/health","/health","/v1/chat/completions","/health"].iter().enumerate(){
            let(mut socket,_)=listener.accept().unwrap();socket.set_nonblocking(false).unwrap();socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut reader=BufReader::new(socket.try_clone().unwrap());let mut line=String::new();reader.read_line(&mut line).unwrap();assert_eq!(line.split_whitespace().nth(1),Some(*path));let mut size=0;
            loop{line.clear();reader.read_line(&mut line).unwrap();if line=="\r\n"{break}if let Some(value)=line.strip_prefix("Content-Length: "){size=value.trim().parse().unwrap();}}
            let mut body=vec![0;size];reader.read_exact(&mut body).unwrap();if index==2{assert_eq!(body,expected.as_bytes());}
            let(status,body)=if index==3{("503 Loading",r#"{"status":"loading"}"#)}else if index==2{("200 OK","data: done\n\n")}else{("200 OK",r#"{"status":"ok"}"#)};
            write!(socket,"HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
        }
    });
    let mut recipe=crate::native_inference_recipe::synthetic_fixture_recipe(&_temp.path().canonicalize().unwrap());recipe.connector_address=address;recipe.adapter.llama_cpp_slot=Some(0);
    assert!(!private_fs::is_owner_private(&recipe.selected_profile.manifest_path).unwrap(),"normal selected profile is public metadata");
    let recipe_bytes=serde_json::to_vec(&recipe).unwrap();let recipe_path=_temp.path().canonicalize().unwrap().join("private-remote-recipe.json");private_fs::create_file(&recipe_path,false).unwrap().write_all(&recipe_bytes).unwrap();
    let model=ModelProfileReference{profile_id:recipe.selected_profile.id.clone(),context_tokens:recipe.profile.context_size,manifest_sha256:Some(recipe.selected_profile.manifest_sha256)};
    crate::agents::execute(&agent_root,&serde_json::to_vec(&json!({"action":"save","agent":{"id":"M1","connection_id":"pod","gpu":"existing-pod-gpu","profile":model.profile_id,"context_tokens":model.context_tokens,"role":"manager","temporary":false}})).unwrap()).unwrap();
    let db=rusqlite::Connection::open(agent_root.join("agents.db")).unwrap();db.execute("UPDATE agents SET enabled=1 WHERE id='M1'",[]).unwrap();drop(db);
    let row=crate::agents::inspect_readonly(&agent_root).unwrap().unwrap()["agents"][0].clone();let selection=crate::native_launch_authority::NativeLaunchSelection::Registered{registry_root:agent_root.clone(),agent_id:"M1".into(),expected_config_hash:serde_json::from_value(row["config_hash"].clone()).unwrap()};
    let mut agent=manifest.agents[0].clone();agent.agent_id="M1".into();agent.connection_id=Some("pod".into());agent.model=model.clone();agent.launch_authority=Some(selection.clone());agent.inference_recipe=crate::native_runtime_profile::NativeSupportingEvidence{path:recipe_path,sha256:Sha256Digest::hash(&recipe_bytes)};
    let coordinator=Arc::new(NativeChatCoordinator::new("H1".into(),root.clone(),Arc::new(RemoteFactory(agent))).unwrap());
    owner.attach_chat_ingress(NativeChatIngressBinding{coordinator,initial_agent_id:"M1".into(),initial_model:model.clone(),general_working_directory:manifest.defaults.general_working_directory.clone(),owner_iana_zone:"America/Phoenix".into(),initial_access:crate::owner_ui_registry::OwnerAccessMode::Full,initial_thinking:crate::owner_ui_registry::OwnerThinkingEffort::High,connection_id:"pod".into(),owner_library:None,runtime_roster:None}).unwrap();
    let auth=DeviceAuthorization{peer_id:"paired-client".into(),peer_host_id:"destination".into(),permissions:crate::service::owner::devices::DevicePermissions{remote_inference:true,..Default::default()}};
    assert!(owner.agent_activation_service().is_none());let prepare=json!({"action":"prepare","agent_id":"M1"});let prepared=owner.device_inference_session_control(&auth,&serde_json::to_vec(&prepare).unwrap()).unwrap();assert_eq!(prepared.0,200,"{}",prepared.1);assert_eq!(prepared.1["ready"],true);
    // Existing normal source ownership is respected; source owner pauses/releases
    // normally before the paired client may acquire this same slot.
    source_chat.agent_id="M1".into();source_chat.model=Some(model.clone());let authority=NativeLaunchAuthority::select(selection,"H1".into(),"M1".into(),"pod".into(),model).unwrap();let normal_lease=authority.acquire(&source_chat,false).unwrap();
    let request=json!({"action":"claim","agent_id":"M1","session_id":uuid::Uuid::new_v4().to_string()});let blocked=owner.device_inference_session_control(&auth,&serde_json::to_vec(&request).unwrap()).unwrap();assert_eq!(blocked.0,409);assert_eq!(blocked.1["owner_switch_required"],true);normal_lease.release_on_terminal().unwrap();
    let claimed=owner.device_inference_session_control(&auth,&serde_json::to_vec(&request).unwrap()).unwrap();assert_eq!(claimed.0,200,"{}",claimed.1);let claim=claimed.1["claim_id"].as_str().unwrap();
    let native=owner.device_inference_prepare(&auth,&serde_json::to_vec(&json!({"agent_id":"M1","claim_id":claim,"method":"POST","path":"/v1/chat/completions","body":exact})).unwrap()).unwrap_or_else(|e|panic!("{}",e.1));let mut output=Vec::new();native.forward(&mut output).unwrap();assert!(String::from_utf8(output).unwrap().contains("data: done"));
    let released=owner.device_inference_session_control(&auth,&serde_json::to_vec(&json!({"action":"release","claim_id":claim})).unwrap()).unwrap();assert_eq!(released.0,200);assert_eq!(released.1["released"],true);
    let row=crate::agents::inspect_readonly(&agent_root).unwrap().unwrap()["agents"][0].clone();assert_eq!(row["enabled"],true);assert!(row["chat_id"].is_null());assert!(owner.claim_records().unwrap().is_empty());
    assert_eq!(owner.device_inference_session_control(&auth,&serde_json::to_vec(&prepare).unwrap()).unwrap().0,503,"loading health cannot be reported ready");server.join().unwrap();
    // Local profiles still require their existing activation actor/descriptor.
    crate::connectors::execute(&connector_root,&serde_json::to_vec(&json!({"action":"save","connector":{"id":"pod","name":"Local fixture","kind":"local","role":"worker","configuration":{}},"discovered":false})).unwrap()).unwrap();
    let local=owner.device_inference_session_control(&auth,&serde_json::to_vec(&prepare).unwrap()).unwrap();assert_eq!(local.0,503);assert!(local.1["error"].as_str().unwrap().contains("activation"));
}
