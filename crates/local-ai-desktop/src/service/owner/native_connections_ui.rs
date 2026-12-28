use super::*;

#[cfg(windows)]
#[test]
fn settings_get_and_selected_save_never_deep_check_unrelated_profiles_or_infer_chat_defaults() {
    use crate::native_chat_coordinator::{NativeChatCoordinator,NativeChatWorkerFactory,NativeChatWorkerStartRequest};
    use crate::native_chat_startup::{NativeModelChoice,NativeModelVariant,NativeChatModelSelection};
    use crate::service::{NativeChatIngressBinding,NativeOwnerRuntimeRoster};
    use std::io;
    struct MetadataOnly;
    impl NativeChatWorkerFactory for MetadataOnly {
        fn prepare(&self,_:&NativeChatWorkerStartRequest)->io::Result<crate::native_chat_worker::NativeChatWorkerConfig>{panic!("Settings must not start inference")}
        fn model_catalog(&self)->io::Result<Vec<NativeModelChoice>>{panic!("Settings must not deep-check unrelated catalog sources")}
        fn model_variant(&self,_:local_ai_core::Sha256Digest)->io::Result<NativeModelVariant>{panic!("Settings must not materialize a model variant")}
        fn logical_agents(&self)->io::Result<Vec<crate::native_chat_startup::NativeChatStartupAgent>>{panic!("Settings must not discover admitted runtime sources")}
        fn chat_model_selection(&self,_:&ChatRecord)->io::Result<NativeChatModelSelection>{panic!("A display must not infer an unpinned chat default")}
        fn verify_registered_slot(&self,_:&str,_:local_ai_core::Sha256Digest)->io::Result<()>{panic!("Metadata settings must not invoke retired qualification admission")}
    }
    let(_temp,mut manifest,chat)=crate::native_chat_startup::tests::fixture();
    let platform=manifest.platform_config.state.directory.clone();
    // This source is unrelated to the selected saved slot. Old GET eagerly
    // traversed the whole catalog before it could render any slot.
    manifest.profile_catalog_sources.push(crate::native_runtime_profile::NativeSupportingEvidence{path:platform.join("unrelated-missing-startup.json"),sha256:local_ai_core::Sha256Digest::hash(b"missing unrelated source")});
    let metadata=platform.join("settings-only-owner");local_ai_host::private_fs::create_directory(&metadata).unwrap();
    let mut registry=crate::owner_ui_registry::OwnerUiRegistry::open(&metadata,&platform,"H1").unwrap();
    registry.create_chat(crate::owner_ui_registry::NewChat{id:uuid::Uuid::new_v4().to_string(),name:"Unpinned saved chat".into(),host_id:"H1".into(),agent_id:"D1".into(),target:crate::owner_ui_registry::SelectTarget::General(chat.target.root().to_path_buf()),conversation_id:None,model:chat.model.clone(),created_ms:1}).unwrap();
    let owner=Arc::new(OwnerApi::new(registry,"H1".into(),platform.clone(),platform.join("settings-control")));
    let coordinator=Arc::new(NativeChatCoordinator::new("H1".into(),platform.clone(),Arc::new(MetadataOnly)).unwrap());
    let initial=manifest.agents[0].clone();
    owner.attach_chat_ingress(NativeChatIngressBinding{coordinator,initial_agent_id:initial.agent_id.clone(),initial_model:initial.model.clone(),general_working_directory:manifest.defaults.general_working_directory.clone(),owner_iana_zone:"America/Phoenix".into(),initial_access:crate::owner_ui_registry::OwnerAccessMode::Full,initial_thinking:crate::owner_ui_registry::OwnerThinkingEffort::High,connection_id:manifest.defaults.connection_id.clone(),owner_library:None,runtime_roster:Some(Arc::new(NativeOwnerRuntimeRoster{startup_source:None,agent_services:BTreeMap::new(),default_agent_id:initial.agent_id.clone(),agents:BTreeMap::from([(initial.agent_id.clone(),initial)])}))}).unwrap();
    let(agent_root,connector_root)=owner.native_control_roots().unwrap();
    run_connections(&connector_root,json!({"action":"save","connector":{"id":"local","name":"Metadata test","kind":"local","role":"worker","configuration":{"profile":"selected-model"}}})).unwrap();
    let agent=json!({"id":"D2","connection_id":"local","gpu":"0","profile":"selected-model","context_tokens":65536,"role":"worker"});
    run_agents(&agent_root,json!({"action":"save","agent":agent})).unwrap();
    for route in ["/api/agents","/api/connections"] {let(status,value)=owner.connection_control("GET",route,b"");assert_eq!(status,200,"{value}");}
    assert!(owner.native_agent_choices().is_ok());
    assert_eq!(owner.model_settings_control("GET","/api/settings",b"").unwrap().0,200);
    let(status,value)=owner.connection_control("POST","/api/agents",&serde_json::to_vec(&json!({"action":"save","agent":agent})).unwrap());assert_eq!(status,200,"{value}");
    let(status,value)=owner.connection_control("POST","/api/agents",br#"{"action":"enable","id":"D2","enabled":true}"#);
    assert_eq!(status,503);assert!(value["error"].as_str().unwrap().contains("Native model-service activation is not attached"));
    assert_eq!(crate::agents::inspect_readonly(&agent_root).unwrap().unwrap()["agents"][0]["enabled"],false);
}

#[cfg(windows)]
#[test]
fn job_controls_do_not_wait_for_owner_chat_registry_projection() {
    let temp=tempfile::tempdir().unwrap();
    let root=temp.path().canonicalize().unwrap();
    let platform=root.join("platform");local_ai_host::private_fs::create_directory(&platform).unwrap();
    local_ai_host::private_fs::create_directory(&root.join("owner")).unwrap();
    let registry=crate::owner_ui_registry::OwnerUiRegistry::open(&root.join("owner"),&platform,"H1").unwrap();
    let owner=Arc::new(OwnerApi::new(registry,"H1".into(),platform,root.join("control")));
    for request in [json!({"action":"cancel","job_id":"retained-job"}),json!({"action":"resume","job_id":"retained-job"}),json!({"action":"validate","ids":["P1","P2"]})] {
        let guard=owner.registry.lock().unwrap();
        let (send,receive)=std::sync::mpsc::channel();
        let worker=owner.clone();
        let thread=std::thread::spawn(move||{send.send(worker.connection_control("POST","/api/agents",&serde_json::to_vec(&request).unwrap())).unwrap();});
        let result=receive.recv_timeout(std::time::Duration::from_secs(2));
        drop(guard);thread.join().unwrap();
        assert_eq!(result.expect("Job control must report its missing worker without waiting for unrelated chat metadata").0,503);
    }
}

#[cfg(windows)]
#[test]
fn catalog_read_does_not_wait_for_chat_registry_or_ingress_lock() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let platform = root.join("platform"); local_ai_host::private_fs::create_directory(&platform).unwrap();
    let metadata = root.join("metadata"); local_ai_host::private_fs::create_directory(&metadata).unwrap();
    let owner = Arc::new(OwnerApi::new(crate::owner_ui_registry::OwnerUiRegistry::open(&metadata,&platform,"H1").unwrap(), "H1".into(), platform, root.join("control")));
    let registry = owner.registry.lock().unwrap();
    let ingress = owner.ingress_gate.lock().unwrap();
    let (send, receive) = std::sync::mpsc::channel();
    let copy = owner.clone();
    let thread = std::thread::spawn(move || { send.send(copy.connection_control("POST","/api/agents",br#"{"action":"catalog","connection_id":"missing"}"#)).unwrap(); });
    let result = receive.recv_timeout(std::time::Duration::from_secs(2));
    drop(ingress); drop(registry); thread.join().unwrap();
    assert_eq!(result.expect("Catalog must not wait for unrelated chat/control locks").0,422);
}

fn fixture() -> (tempfile::TempDir, Context) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let context = Context {
        coordinator:None,
        activation:None,
        #[cfg(windows)]
        jobs:None,
        control_root: root,
        agent_registry_root: None,
        connector_registry_root: None,
        profiles: vec![Profile {
            agent_id: "D1".into(),
            connection_id: "local".into(),
            gpu: "GPU0".into(),
            model: ModelProfileReference {
                profile_id: "retained-model".into(),
                context_tokens: 75776,
                manifest_sha256: Some(local_ai_core::Sha256Digest::hash(b"retained model profile")),
            },
            usable: false,
            verified: false,
            config_hash: None,
        }],
        chats: vec![],
        busy: BTreeSet::new(),
        busy_slots:BTreeSet::new(),
        executions: BTreeMap::new(),
        roles: BTreeMap::new(),
    };
    run_connections(&context.connector_root(),json!({"action":"save","connector":{"id":"local","name":"This PC","kind":"local","role":"unassigned","configuration":{"profile":"retained-model"}}})).unwrap();
    (temp, context)
}
fn slot() -> Slot {
    Slot {
        id: "D2".into(),
        connection_id: "local".into(),
        gpu: "GPU0".into(),
        profile: "retained-model".into(),
        context_tokens: 75776,
        role: "worker".into(),
    }
}

#[test]
fn configured_default_does_not_fabricate_slots_or_measurements() {
    let (_temp, context) = fixture();
    let agents = context.slot_snapshot().unwrap();
    assert!(agents["agents"].as_array().unwrap().is_empty());
    let catalog = context.catalog("local").unwrap();
    assert_eq!(catalog["gpus"][0]["profiles"][0]["context_ceiling"], 75776);
    assert_eq!(catalog["telemetry_available"], false);
    assert!(catalog["gpus"][0]["free_mib"].is_null());
    assert_eq!(catalog["inference_started"], false);
    let connections = context.connection_snapshot().unwrap();
    assert_eq!(connections["connections"][0]["status"], "configured");
    assert!(connections["connections"][0]["transport_online"].is_null());
    assert!(
        context
            .agent_root()
            .try_exists()
            .is_ok_and(|exists| !exists)
    );
}

#[test]
fn saving_exact_profile_stays_disabled_and_changed_context_has_no_effect() {
    let (_temp, context) = fixture();
    let saved = context
        .agent_action(AgentRequest::Save { agent: slot() })
        .unwrap();
    assert_eq!(saved["enabled"], false);
    let before = context.slots().unwrap();
    let mut changed = slot();
    changed.context_tokens = 98304;
    assert_eq!(
        context
            .agent_action(AgentRequest::Save { agent: changed })
            .unwrap_err()
            .0,
        422
    );
    assert_eq!(context.slots().unwrap(), before);
    assert_eq!(
        context.slot_snapshot().unwrap()["agents"][0]["state"],
        "disabled"
    );
    assert_eq!(
        context.slot_snapshot().unwrap()["agents"][0]["runtime_configured"],
        false
    );
}

#[test]
fn browser_cannot_submit_internal_proofs_or_lease_requests() {
    for value in [
        json!({"action":"verify","ids":["D2"],"successful_turns":1}),
        json!({"action":"lease","id":"D2","chat_id":uuid::Uuid::new_v4()}),
        json!({"action":"catalog","connection_id":"local","root":"elsewhere"}),
    ] {
        assert!(serde_json::from_value::<AgentRequest>(value).is_err());
    }
}

#[test]
fn missing_setup_worker_cannot_enable_or_create_successful_jobs() {
    let (_temp, context) = fixture();
    context
        .agent_action(AgentRequest::Save { agent: slot() })
        .unwrap();
    let before = context.slots().unwrap();
    assert_eq!(
        context
            .agent_action(AgentRequest::Enable {
                id: "D2".into(),
                enabled: true
            })
            .unwrap_err()
            .0,
        503
    );
    assert_eq!(
        context
            .agent_action(AgentRequest::Validate {
                ids: vec!["D2".into()]
            })
            .unwrap_err()
            .0,
        503
    );
    assert_eq!(context.slots().unwrap(), before);
    assert_eq!(context.slot_snapshot().unwrap()["jobs"], json!([]));
    assert_eq!(
        context
            .connection_action(ConnectionRequest::Setup { id: "local".into() })
            .unwrap_err()
            .0,
        503
    );
    assert!(
        context.connections().unwrap()["jobs"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn setup_default_edits_preserve_retained_runtime_and_dependency_cleanup() {
    let (_temp, context) = fixture();
    let before = context.connections().unwrap();
    assert_eq!(
        context
            .connection_action(ConnectionRequest::Remove { id: "local".into() })
            .unwrap_err()
            .0,
        409
    );
    let changed = json!({"id":"local","name":"Changed PC","kind":"local","role":"worker","configuration":{"profile":"other"}});
    let saved=context.connection_action(ConnectionRequest::Save {
        connection:changed,ssh_command:String::new(),api_key:String::new()
    }).unwrap();
    assert_eq!(saved["saved"],true);
    assert_eq!(context.connections().unwrap()["connections"][0]["configuration"]["profile"],"other");
    assert_eq!(before["connections"][0]["configuration"]["profile"],"retained-model");
    assert_eq!(context.profiles[0].model.profile_id,"retained-model","Saved chats keep their original runtime profile while Setup defaults change");
    context
        .connection_action(ConnectionRequest::Role {
            id: "local".into(),
            role: "manager".into(),
        })
        .unwrap();
    assert_eq!(
        context.connections().unwrap()["connections"][0]["role"],
        "manager"
    );
}

#[test]
fn rotating_ssh_key_keeps_device_binding_but_endpoint_changes_do_not() {
    let before=json!({"kind":"ssh","configuration":{"host":"pod.example","port":1969,"user":"root","gpu":"0","key_id":"old-key","profile":"model"}});
    let mut after=before.clone();after["configuration"]["key_id"]=json!("laptop-key");
    assert!(same_connection_transport(&before,&after));
    for (field,value) in [("host",json!("other.example")),("port",json!(2199)),("user",json!("other")),("gpu",json!("1"))] {
        let mut changed=after.clone();changed["configuration"][field]=value;
        assert!(!same_connection_transport(&before,&changed),"{field} changes the selected device");
    }
}

#[test]
fn estimate_requires_real_measurement_and_never_invents_capacity() {
    let (_temp, context) = fixture();
    context
        .agent_action(AgentRequest::Save { agent: slot() })
        .unwrap();
    let before = context.slots().unwrap();
    let (status, failure) = context
        .agent_action(AgentRequest::Assess {
            ids: vec!["D2".into()],
        })
        .unwrap_err();
    assert_eq!(status, 503);
    assert!(failure["error"].as_str().unwrap().contains("not attached"));
    assert!(failure.get("devices").is_none());
    assert!(failure.get("status").is_none(), "No invented estimate without a measurement worker");
    assert_eq!(context.slots().unwrap(), before);
    assert!(
        context
            .agent_action(AgentRequest::Assess {
                ids: vec!["P99".into()]
            })
            .is_err()
    );
}

#[test]
fn explicit_authority_root_never_creates_a_parallel_service_registry() {
    let (_temp, mut context) = fixture();
    let original = context.control_root.join("retained-slots");
    context.agent_registry_root = Some(original.clone());
    context
        .agent_action(AgentRequest::Save { agent: slot() })
        .unwrap();
    assert!(original.join("agents.db").exists());
    assert!(!context.control_root.join("agents").exists());
    assert_eq!(context.slot_snapshot().unwrap()["agents"][0]["id"], "D2");
    let mut selected = None;
    retain_registry_root(&mut selected, &original).unwrap();
    assert!(
        retain_registry_root(
            &mut selected,
            &context.control_root.join("different-registry")
        )
        .is_err()
    );
    assert!(!context.control_root.join("different-registry").exists());
}

#[test]
fn unbound_provider_credentials_are_rejected_without_persistence_or_echo() {
    let (_temp, context) = fixture();
    let before = context.connections().unwrap();
    let error = context.connection_action(ConnectionRequest::Save {
        connection: json!({"id":"api-new","name":"Provider","kind":"api","role":"worker","configuration":{}}),
        ssh_command: String::new(), api_key: "secret-fixture-must-never-persist".into(),
    }).unwrap_err();
    assert_eq!(error.0, 503);
    assert!(!error.1.to_string().contains("secret-fixture"));
    assert_eq!(context.connections().unwrap(), before);
    assert!(!context.connector_root().join("credentials").exists());
}

#[test]
fn takeover_busy_slot_and_connection_preserve_logical_manager_identity() {
    let (temp, mut context) = fixture();
    let metadata = temp.path().join("metadata"); let platform = temp.path().join("platform"); let project = temp.path().join("project");
    for path in [&metadata, &platform, &project] { local_ai_host::private_fs::create_directory(path).unwrap(); }
    let mut registry = crate::owner_ui_registry::OwnerUiRegistry::open(&metadata, &platform, "H1").unwrap();
    let chat = registry.create_chat(crate::owner_ui_registry::NewChat { id:uuid::Uuid::new_v4().to_string(), name:"Logical manager takeover".into(), host_id:"H1".into(), agent_id:"D1".into(), target:crate::owner_ui_registry::SelectTarget::General(project), conversation_id:None, model:Some(context.profiles[0].model.clone()), created_ms:1 }).unwrap();
    let mut execution = context.profiles[0].clone(); execution.agent_id = "P1".into();
    context.profiles.push(execution.clone());
    for (id, role) in [("D1", "manager"), ("P1", "worker")] {
        run_agents(&context.agent_root(), json!({"action":"save","agent":{"id":id,"connection_id":"local","gpu":"GPU0","profile":"retained-model","context_tokens":75776,"role":role}})).unwrap();
    }
    context.executions.insert(chat.id.clone(), ChatExecution { agent_id: "P1".into(), connection_id: "local".into(), model: execution.model.clone(), config_hash: None });
    context.roles.insert(chat.id.clone(), "manager".into());
    context.busy.insert(chat.id.clone()); context.chats.push(chat.clone());
    let value = context.slot_snapshot().unwrap();
    let rows = value["agents"].as_array().unwrap();
    let worker = rows.iter().find(|r| r["id"] == "P1").unwrap();
    let logical = rows.iter().find(|r| r["id"] == "D1").unwrap();
    assert_eq!(worker["state"], "working"); assert_eq!(worker["can_edit"], false);
    assert_eq!(logical["state"], "disabled"); assert_eq!(logical["can_edit"], true);
    assert!(context.ensure_idle_agent("P1").is_err()); assert!(context.ensure_idle_agent("D1").is_ok());
    let connections = context.connection_snapshot().unwrap();
    let session = &connections["connections"][0]["agents"][0];
    assert_eq!(session["peer_id"], "D1"); assert_eq!(session["execution_agent_id"], "P1"); assert_eq!(session["role"], "manager");
    assert_eq!(connections["managers"]["agents"][0]["peer_id"], "D1");
    assert_eq!(context.chats[0].agent_id, "D1");
    context.executions.clear();
    context.busy_slots.insert("P1".into());
    assert!(context.ensure_idle_agent("P1").is_err(),"Retained actual slot remains protected when profile projection fails");
    assert!(context.ensure_idle_agent("D1").is_ok(),"Logical peer is not the actual inference slot");
    assert!(context.ensure_idle_agent("D2").is_ok(),"Missing projection must not block another unrelated slot");
    drop(temp);
}

#[test]
fn off_verified_profile_remains_qualified_without_claiming_execution_ready() {
    let (temp, mut context) = fixture();
    context.agent_action(AgentRequest::Save { agent: slot() }).unwrap();
    let proof = temp.path().join("SYNTHETIC-projection-proof-only.json");
    std::fs::write(&proof, b"synthetic projection-only proof; not model qualification").unwrap();
    run_agents(&context.agent_root(), json!({"action":"verify","ids":["D2"],"evidence":proof,"min_free_mib":1024,"successful_turns":1,"source_commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","runtime_fingerprints":["SYNTHETIC-projection-only"]})).unwrap();
    let slots = context.slots().unwrap(); let row = &slots["agents"][0];
    let mut profile = context.profiles[0].clone(); profile.agent_id = "D2".into(); profile.verified = true;
    profile.config_hash = Some(row["config_hash"].as_str().unwrap().parse().unwrap()); context.profiles.push(profile);
    let projection = context.slot_snapshot().unwrap(); let row = &projection["agents"][0];
    assert_eq!(row["verified"], true); assert_eq!(row["enabled"], false); assert_eq!(row["runtime_verified"], true);
    assert_eq!(row["state"], "disabled"); assert_eq!(projection["execution_ready"], false);
}

#[test]
fn remote_owner_enable_does_not_require_a_qualification_proof_or_local_service_descriptor() {
    let(_temp,mut context)=fixture();
    run_connections(&context.connector_root(),json!({"action":"key_save","id":"fixture-key","name":"Synthetic only","public_key":"ssh-ed25519 fixture","fingerprint":"SHA256:fixture","credential_id":"not-opened"})).unwrap();
    run_connections(&context.connector_root(),json!({"action":"save","connector":{"id":"remote","name":"Synthetic remote","kind":"ssh","role":"worker","configuration":{"host":"fixture.invalid","port":22,"user":"root","key_id":"fixture-key"}}})).unwrap();
    run_agents(&context.agent_root(),json!({"action":"save","agent":{"id":"D2","connection_id":"remote","gpu":"GPU0","profile":"retained-model","context_tokens":75776,"role":"worker"}})).unwrap();
    assert_eq!(context.agent_action(AgentRequest::Enable{id:"D2".into(),enabled:true}).unwrap()["enabled"],true);
    assert_eq!(context.slots().unwrap()["agents"][0]["verified"],false,"Owner Enable does not fabricate qualification evidence");
    assert_eq!(context.agent_action(AgentRequest::Enable{id:"D2".into(),enabled:false}).unwrap()["enabled"],false);
    context.profiles[0].model.context_tokens+=1024;
    assert_eq!(context.agent_action(AgentRequest::Enable{id:"D2".into(),enabled:true}).unwrap()["enabled"],true,"Historical display profiles cannot veto owner eligibility; execution still binds the saved current slot");
    assert_eq!(context.slots().unwrap()["agents"][0]["context_tokens"],75776);
}
#[test]
fn paired_device_toggle_uses_external_inference_without_a_local_model_actor(){
    let(_temp,context)=fixture();run_connections(&context.connector_root(),json!({"action":"save","connector":{"id":"paired","name":"Desktop model","kind":"device","role":"worker","configuration":{"peer_id":"paired-desktop","source_agent_id":"W1"}}})).unwrap();run_agents(&context.agent_root(),json!({"action":"save","agent":{"id":"D2","connection_id":"paired","gpu":"W1","profile":"retained-model","context_tokens":75776,"role":"worker"}})).unwrap();assert!(remote_connection(&context.connector_root(),"paired").unwrap());assert_eq!(context.agent_action(AgentRequest::Enable{id:"D2".into(),enabled:true}).unwrap()["enabled"],true);assert_eq!(context.agent_action(AgentRequest::Enable{id:"D2".into(),enabled:false}).unwrap()["enabled"],false);assert_eq!(context.slots().unwrap()["agents"][0]["enabled"],false);
}

#[cfg(windows)]
#[test]
fn trusted_draft_save_accepts_new_context_canonicalizes_device_and_remains_off_without_fake_fit() {
    struct DraftSource;
    impl jobs::NativeConnectorJobHost for DraftSource {
        fn source(&self,_:&Value,_:&crate::native_launch_authority::qualification::NativeQualificationPurpose,_:&[jobs::NativeConnectorSelectedSlot])->std::io::Result<jobs::NativeConnectorSetupSource>{panic!("Save cannot install or qualify")}
        fn remote(&self,_:&jobs::NativeConnectorSetupSource,_:&Value,_:&str,_:job_transport::NativeRemoteSetupAction)->std::io::Result<job_transport::NativeRemoteSetupObservation>{panic!("Save cannot contact or start a model")}
        fn qualify(&self,_:&jobs::NativeConnectorJobIntent,_:&crate::native_runtime_profile::NativeSupportingEvidence,_:&Path)->std::io::Result<jobs::NativeConnectorQualificationObservation>{panic!("Save is unverified metadata only")}
        fn validate_slot_draft(&self,connection:&Value,profile:&str,gpu:&str,context:u32)->std::io::Result<Option<String>> {
            // Component trusted-source boundary; no GPU fit/proof fabricated.
            Ok((connection["id"]=="local"&&profile=="retained-model"&&matches!(gpu,"GPU0"|"0")&&(32768..=131072).contains(&context)&&context%1024==0).then(||"0".into()))
        }
    }
    let(_temp,mut context)=fixture();
    context.jobs=Some(Arc::new(jobs::NativeConnectorJobService::new("fixture-host".into(),&context.control_root,context.connector_root(),context.agent_root(),Arc::new(DraftSource)).unwrap()));
    let mut proposed=slot();proposed.context_tokens=98304;
    let saved=context.agent_action(AgentRequest::Save{agent:proposed}).unwrap();assert_eq!(saved["enabled"],false);assert_eq!(saved["agent"]["gpu"],"0");
    let current=context.slots().unwrap();assert_eq!(current["agents"][0]["context_tokens"],98304);assert_eq!(current["agents"][0]["verified"],false);
    assert!(context.agent_action(AgentRequest::Enable{id:"D2".into(),enabled:true}).is_err());
    let mut too_large=slot();too_large.context_tokens=132096;assert!(context.agent_action(AgentRequest::Save{agent:too_large}).is_err());assert_eq!(context.slots().unwrap(),current);
    let mut invalid=slot();invalid.context_tokens=98304;invalid.role="invalid-role".into();assert!(context.agent_action(AgentRequest::Save{agent:invalid}).is_err());assert_eq!(context.slots().unwrap(),current);
    let reopened=crate::agents::inspect_readonly(&context.agent_root()).unwrap().unwrap();assert_eq!(reopened,current,"Disabled draft survives reopen without a verification receipt or enabled inference");
}

#[test]
fn missing_local_service_descriptor_cannot_be_replaced_by_an_old_measurement() {
    struct NoEffects;
    impl activation::NativeAgentActivationHost for NoEffects {
        fn verify(&self,_:&activation::NativeAgentServiceDescriptor)->std::io::Result<()>{panic!("Unavailable resource must be rejected before activation")}
        fn idle(&self,_:&activation::NativeAgentServiceDescriptor)->std::io::Result<bool>{panic!("No process observation")}
        fn bind(&self,_:&activation::NativeServiceBindingRequest)->std::io::Result<activation::NativeServiceBindingReceipt>{panic!("No binding")}
        fn observe_binding(&self,_:&activation::NativeServiceBindingRequest)->std::io::Result<Option<activation::NativeServiceBindingReceipt>>{panic!("No binding observation")}
        fn unbind(&self,_:&activation::NativeServiceBindingRequest,_:&activation::NativeServiceBindingReceipt)->std::io::Result<()>{panic!("No unbind")}
    }
    let(_temp,mut context)=fixture();context.agent_action(AgentRequest::Save{agent:slot()}).unwrap();
    context.profiles[0].agent_id="D2".into();context.profiles[0].verified=false;
    let before=context.slots().unwrap();
    context.activation=Some(activation::NativeAgentActivationService::open(&context.control_root.join("activation"),context.agent_root(),"H1".into(),BTreeMap::new(),Arc::new(NoEffects)).unwrap());
    let error=context.agent_action(AgentRequest::Enable{id:"D2".into(),enabled:true}).unwrap_err();
    // Owner Enable must use genuine Setup when no descriptor exists; this
    // isolated fixture intentionally has no Setup bridge, so an old profile
    // measurement cannot substitute for it or enable/start anything.
    let expected=if cfg!(windows){"Model-host setup is not attached"}else{"trusted native service launch descriptor"};
    assert!(error.1["error"].as_str().unwrap().contains(expected));
    assert_eq!(context.slots().unwrap(),before);assert!(context.activation.unwrap().snapshot().unwrap()["jobs"].as_array().unwrap().is_empty());
}
#[test]
fn changing_setup_default_does_not_change_the_retained_transport() {
    let old = serde_json::json!({"kind":"ssh","configuration":{"host":"pod.example","port":1969,"key_id":"key1","profile":"old"}});
    let mut next = old.clone();
    next["configuration"]["profile"] = serde_json::json!("new");
    assert!(super::same_connection_transport(&old, &next));
    next["configuration"]["port"] = serde_json::json!(1970);
    assert!(!super::same_connection_transport(&old, &next));
    next["configuration"]["port"] = serde_json::json!(1969);
    next["configuration"]["key_id"] = serde_json::json!("key2");
    assert!(super::same_connection_transport(&old, &next),"Rotating the owner SSH key keeps the selected physical transport");
}


#[cfg(windows)]
#[test]
fn fresh_host_exposes_setup_profile_choices_before_any_connection_is_saved(){
    struct CachedSource;
    impl jobs::NativeConnectorJobHost for CachedSource {
        fn setup_model_choices(&self)->std::io::Result<Vec<Value>>{Ok(vec![json!({"id":"installed-pod-profile","name":"Pod model","kind":"ssh","source":"trusted_setup_catalog"})])}
        fn source(&self,_:&Value,_:&crate::native_launch_authority::qualification::NativeQualificationPurpose,_:&[jobs::NativeConnectorSelectedSlot])->std::io::Result<jobs::NativeConnectorSetupSource>{panic!("Listing profiles must not run Setup or scan model files")}
        fn remote(&self,_:&jobs::NativeConnectorSetupSource,_:&Value,_:&str,_:job_transport::NativeRemoteSetupAction)->std::io::Result<job_transport::NativeRemoteSetupObservation>{panic!("Listing profiles must not connect to a model host")}
        fn qualify(&self,_:&jobs::NativeConnectorJobIntent,_:&crate::native_runtime_profile::NativeSupportingEvidence,_:&Path)->std::io::Result<jobs::NativeConnectorQualificationObservation>{panic!("Listing profiles must not qualify or start a model")}
    }
    let(_temp,mut context)=fixture();run_connections(&context.connector_root(),json!({"action":"remove","id":"local"})).unwrap();context.jobs=Some(Arc::new(jobs::NativeConnectorJobService::new("fixture-host".into(),&context.control_root,context.connector_root(),context.agent_root(),Arc::new(CachedSource)).unwrap()));let snapshot=context.connection_snapshot().unwrap();assert!(snapshot["connections"].as_array().unwrap().is_empty());assert_eq!(snapshot["profiles"][0]["id"],"installed-pod-profile");assert_eq!(snapshot["profiles"][0]["kind"],"ssh");assert_eq!(snapshot["inference_started"],false);
}

#[cfg(windows)]
#[test]
fn enable_preparation_keeps_enabled_same_gpu_cohort_and_exact_owner_configurations() {
    let row=|id:&str,gpu:&str,connection:&str,enabled:bool|json!({"id":id,"gpu":gpu,"connection_id":connection,"enabled":enabled,"context_tokens":if id=="D2"{131072}else{86016},"config_hash":local_ai_core::Sha256Digest::hash(id.as_bytes()).to_string()});
    let target=row("D2","GPU0","local",false);
    let snapshot=json!({"agents":[row("D1","GPU0","local",true),target.clone(),row("D3","GPU0","local",false),row("D4","GPU1","local",true),row("P1","GPU0","pod",true)]});
    let selected=enable_setup_cohort(&snapshot,&target).unwrap();
    assert_eq!(selected.iter().map(|s|s.id.as_str()).collect::<Vec<_>>(),vec!["D1","D2"]);
    for member in selected {assert_eq!(member.config_hash,local_ai_core::Sha256Digest::hash(member.id.as_bytes()));}
    assert_eq!(snapshot["agents"][0]["context_tokens"],86016);
    assert_eq!(snapshot["agents"][1]["context_tokens"],131072);
}
