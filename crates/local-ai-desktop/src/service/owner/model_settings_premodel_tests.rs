//! CPU fixtures exercise the real Core bootstrap and takeover transaction, not
//! model admission. The destination factory deliberately never launches a model.
use super::*;
use crate::{native_chat_session::*,native_chat_worker::NativeWorkerStatus,
    owner_ui_registry::{CoreBinding,OwnerUiRegistry,OwnerAccessMode},
    native_runtime_profile::NativeSelectedProfile};
use local_ai_host::private_fs;
use std::{path::PathBuf,sync::{Mutex,atomic::{AtomicUsize,Ordering}}};
const NOW:i64=1_800_000_000_000;

#[test]
fn settled_tokenizer_transport_failure_allows_only_the_verified_unchanged_head() {
    let mut status=fixture().status;
    let sha=Sha256Digest::hash(b"verified settled session");
    let turn=local_ai_core::ModelTurnId::new();
    status.error=Some("exact token counter failed: request timed out".into());
    status.last_model_turn=Some(turn);status.session_evidence_sha256=Some(sha);
    assert!(settled_tokenizer_failure(&status,sha,Some(turn),false));
    assert!(!settled_tokenizer_failure(&status,sha,Some(turn),true),"pending side effects cannot be bypassed");
    assert!(!settled_tokenizer_failure(&status,Sha256Digest::hash(b"changed head"),Some(turn),false));
    assert!(!settled_tokenizer_failure(&status,sha,Some(local_ai_core::ModelTurnId::new()),false));
    assert!(!settled_tokenizer_failure(&status,sha,None,false));
    status.error=Some("tool dispatch needs reconciliation".into());
    assert!(!settled_tokenizer_failure(&status,sha,Some(turn),false));
    status.error=Some("exact token counter failed: request timed out".into());
    status.phase=crate::native_chat_worker::NativeWorkerPhase::NeedsReconciliation;
    assert!(!settled_tokenizer_failure(&status,sha,Some(turn),false));
}
struct Fixture { _temp:tempfile::TempDir, manifest:NativeChatStartupManifest, chat:ChatRecord,
    api:OwnerApi, status:NativeWorkerStatus, root:PathBuf, first:NativeFirstOwnerMessage }

#[test]
fn typed_predispatch_failure_allows_takeover_without_matching_display_text_and_rejects_changed_or_pending_heads() {
    use crate::native_chat_worker::recovery::{self,SettledBoundary};
    let mut status=fixture().status;
    let sha=Sha256Digest::hash(b"settled typed session");let turn=local_ai_core::ModelTurnId::new();
    let b=SettledBoundary {session_sha256:Some(sha),last_model_turn:Some(turn),checkpoint_sha256:status.checkpoint.as_ref().unwrap().checkpoint.integrity_sha256};
    status.failure=recovery::classify(&crate::platform::CumulativePlatformError::ModelPreflight("connection refused".into()),&b,&b,false,0);
    status.error=Some("Translated display detail; not an error-prefix protocol".into());
    status.session_evidence_sha256=Some(sha);status.last_model_turn=Some(turn);
    assert!(settled_tokenizer_failure(&status,sha,Some(turn),false));
    assert!(!settled_tokenizer_failure(&status,sha,Some(turn),true));
    assert!(!settled_tokenizer_failure(&status,Sha256Digest::hash(b"different"),Some(turn),false));
    assert!(recovery::safe_authorized_resume(&status,false,true));
    assert!(!recovery::safe_authorized_resume(&status,true,true),"explicit owner Stop remains authoritative");
    assert!(!recovery::safe_authorized_resume(&status,false,false),"disabled slot cannot be woken by mail");
    status.failure.as_mut().unwrap().recovery_attempts=recovery::MAX_READ_ONLY_RECOVERY_ATTEMPTS;
    assert!(!status.failure.as_ref().unwrap().retry_available(),"same-request retry budget stays exhausted");
    assert!(recovery::safe_authorized_resume(&status,false,true),"a newly authorized input/single persisted schedule recovery is distinct from another actor retry");
    assert!(settled_tokenizer_failure(&status,sha,Some(turn),false),"explicit takeover is still safe after retry exhaustion");
    status.phase=crate::native_chat_worker::NativeWorkerPhase::NeedsReconciliation;
    assert!(!settled_tokenizer_failure(&status,sha,Some(turn),false));
}

#[test]
fn legacy_preflight_failure_supports_same_safe_boundary_but_not_tool_or_pending_failure() {
    let mut status=fixture().status;let sha=Sha256Digest::hash(b"legacy settled session");let turn=local_ai_core::ModelTurnId::new();
    status.error=Some("the exact model preflight failed: request timed out".into());
    status.last_model_turn=Some(turn);status.session_evidence_sha256=Some(sha);
    assert!(settled_tokenizer_failure(&status,sha,Some(turn),false));
    assert!(!settled_tokenizer_failure(&status,sha,Some(turn),true));
    status.error=Some("tool operation may have started".into());assert!(!settled_tokenizer_failure(&status,sha,Some(turn),false));
}

#[test]
fn new_authorized_peer_input_can_wake_real_exhausted_read_only_failure_once_but_not_replay_starting_mail() {
    use crate::native_chat_worker::recovery::{self,SettledBoundary,MAX_READ_ONLY_RECOVERY_ATTEMPTS};
    let mut status=fixture().status;let sha=Sha256Digest::hash(b"exhausted saved session");let turn=local_ai_core::ModelTurnId::new();
    status.session_evidence_sha256=Some(sha);status.last_model_turn=Some(turn);
    let b=SettledBoundary {session_sha256:Some(sha),last_model_turn:Some(turn),checkpoint_sha256:status.checkpoint.as_ref().unwrap().checkpoint.integrity_sha256};
    for error in [crate::platform::CumulativePlatformError::Context(local_ai_memory::ContextCompileError::TokenCounter("request timed out".into())),
        crate::platform::CumulativePlatformError::ModelPreflight("connection refused".into())] {
        status.error=Some(error.to_string());
        status.failure=recovery::classify(&error,&b,&b,false,MAX_READ_ONLY_RECOVERY_ATTEMPTS);
        assert!(!status.failure.as_ref().unwrap().retry_available(),"neither exhausted actor nor request-layer budget is reset");
        for fresh in ["pending","activating"] {assert!(recovery::safe_new_peer_resume(&status,fresh,false,true));}
        for old in ["starting","dispatched","error","cancelled",""] {assert!(!recovery::safe_new_peer_resume(&status,old,false,true),"same mail job cannot repeatedly restart");}
        assert!(!recovery::safe_new_peer_resume(&status,"pending",true,true));
        assert!(!recovery::safe_new_peer_resume(&status,"pending",false,false));
        status.phase=crate::native_chat_worker::NativeWorkerPhase::Stopped;
        assert!(!recovery::safe_new_peer_resume(&status,"pending",false,true));
        status.phase=crate::native_chat_worker::NativeWorkerPhase::RecoverableFailure;
    }
    status.failure=recovery::classify(&crate::platform::CumulativePlatformError::ModelPreflight("invalid runtime configuration".into()),&b,&b,false,0);
    assert!(!recovery::safe_new_peer_resume(&status,"pending",false,true),"new mail does not retry a persistent dependency/configuration failure");
    status.failure=recovery::classify(&crate::platform::CumulativePlatformError::ModelPreflight("connection refused".into()),&b,&b,true,0);
    assert!(!recovery::safe_new_peer_resume(&status,"pending",false,true),"pending or ambiguous inference cannot be awakened as no-effects work");
}
fn fixture()->Fixture {
    let(temp,mut manifest,chat)=crate::native_chat_startup::tests::fixture();
    let app=manifest.platform_config.state.directory.clone();
    let path=temp.path().join("premodel-profile.json");
    let bytes=b"CPU bootstrap metadata fixture; no model requested";
    std::io::Write::write_all(&mut private_fs::create_file(&path,false).unwrap(),bytes).unwrap();
    let selected=NativeSelectedProfile{id:"premodel-fixture".into(),manifest_path:path,manifest_sha256:Sha256Digest::hash(bytes)};
    manifest.agents[0].selected_profile=selected.clone();manifest.agents[0].behavior_profile=selected;
    manifest.agents[0].model.profile_id="premodel-fixture".into();manifest.agents[0].model.manifest_sha256=Some(Sha256Digest::hash(bytes));
    manifest.defaults.initial_model=manifest.agents[0].model.clone();
    let mut registry=OwnerUiRegistry::open(&temp.path().join("metadata"),&app,"H1").unwrap();
    let chat=registry.set_chat_model(&chat.id,chat.revision,&chat.agent_id,manifest.agents[0].model.clone()).unwrap();
    let boot=local_ai_host::boot_identity::current_boot_identity().unwrap().evidence_bytes();
    let first=NativeFirstOwnerMessage {request_id:uuid::Uuid::new_v4().to_string(),text:"Exercise all tools; preserve this explicitly authorized durable task".into(),received_at_ms:NOW,owner_iana_zone:"America/Phoenix".into(),durable_authorized:true};
    let root=app.join("tool-runtime/chats").join(chat.conversation_id.to_string());
    for directory in [app.join("tool-runtime"),app.join("tool-runtime/chats"),root.clone()] {
        if !directory.exists(){private_fs::create_directory(&directory).unwrap();}
    }
    crate::native_prompt_inbox::enqueue_owner_received(&root.join("owner-prompts.sqlite"),&root,&chat,
        &first.request_id,json!({"text":first.text}),first.received_at_ms,true).unwrap();
    crate::native_prompt_inbox::claim_initial_before_bootstrap(&root.join("owner-prompts.sqlite"),&root,&chat,&first.request_id,&first).unwrap();
    std::fs::write(chat.target.root().join("owner-file.txt"),b"Owner bytes must remain exact").unwrap();
    let a=&manifest.agents[0];
    let session=NativeChatSession::open(NativeChatOpenRequest {desktop_state_root:&app,chat:&chat,config_template:&manifest.platform_config,
        logical_profile_id:a.logical_profile_id,selected_profile:&a.selected_profile,behavior_profile:&a.behavior_profile,
        owner_access:OwnerAccessMode::Full,owner_intent:crate::owner_intent::DesktopOwnerIntent::DurableOwner,first_message:Some(&first),
        host:NativeHostObservation {execution_host_id:"H1",boot_observation:&boot},now_ms:NOW,observed_at:"2027-01-15T08:00:00Z",
        remaining_attempts:u64::MAX,approved_capabilities:&a.approved_capabilities}).unwrap();
    let binding=CoreBinding {conversation_id:chat.conversation_id,source_project_id:None,session:Some(session.context.session().clone())};
    let chat=registry.bind_existing_core(&chat.id,chat.revision,binding.clone()).unwrap();
    let checkpoint=match &session.lease {NativeLeaseReadiness::Ready{lease,checkpoint}=>crate::platform::CumulativeWorkerCheckpointState {checkpoint:checkpoint.clone(),lease_head:lease.clone()},_=>panic!("initial bootstrap must be ready")};
    crate::native_prompt_inbox::NativePromptInbox::open(&root.join("owner-prompts.sqlite"),&root,&chat,
        session.context.session().task_id,"America/Phoenix",NOW).unwrap().acknowledge_initial(&first.request_id,&session.intake).unwrap();
    crate::native_prompt_inbox::enqueue_owner_received(&root.join("owner-prompts.sqlite"),&root,&chat,
        &uuid::Uuid::new_v4().to_string(),json!({"text":"Original queued followup; do not replace or replay"}),NOW+1,false).unwrap();
    let sessions=root.join("core/workflow/agent-sessions");if !sessions.exists(){private_fs::create_directory(&sessions).unwrap();}
    let status:NativeWorkerStatus=serde_json::from_value(json!({"version":1,"host_id":"H1","agent_id":"D1","chat_id":chat.id,
        "conversation_id":chat.conversation_id,"task_id":session.context.session().task_id,"logical_profile_id":a.logical_profile_id,
        "core_binding":binding,"phase":"recoverable_failure","last_model_turn":null,"session_evidence_sha256":null,
        "checkpoint":checkpoint,"goal_state":null,"error":"CPU fixture: initial tokenization failed before model preparation",
        "observed_at_ms":NOW,"task_success_verdict":false,"agent_lease":null,"owner_default_admission":null,"thinking_budget":null,"owner_access":"full"})).unwrap();
    let bytes=serde_json::to_vec(&status).unwrap();let proof=session.platform.evidence().put_bytes(&bytes).unwrap();
    let statuspath=root.join("native-worker-status.sqlite");drop(private_fs::create_file(&statuspath,false).unwrap());
    let db=rusqlite::Connection::open(&statuspath).unwrap();db.execute_batch("CREATE TABLE current(id INTEGER PRIMARY KEY,binding TEXT,status TEXT,evidence_sha256 TEXT)").unwrap();
    db.execute("INSERT INTO current VALUES(1,'CPU fixture',?,?)",rusqlite::params![String::from_utf8(bytes).unwrap(),proof.sha256.to_string()]).unwrap();drop(db);drop(session);
    let api=OwnerApi::new(registry,"H1".into(),app,temp.path().join("metadata"));
    Fixture {_temp:temp,manifest,chat,api,status,root,first}
}
struct NoModelFactory {selected:Mutex<NativeChatModelSelection>,destination:NativeModelVariant,prepares:AtomicUsize}
impl NativeChatWorkerFactory for NoModelFactory {
    fn prepare(&self,_:&crate::native_chat_coordinator::NativeChatWorkerStartRequest)->io::Result<crate::native_chat_worker::NativeChatWorkerConfig>{self.prepares.fetch_add(1,Ordering::SeqCst);Err(error("CPU fixture never launches a model"))}
    fn chat_model_selection(&self,_:&ChatRecord)->io::Result<NativeChatModelSelection>{Ok(self.selected.lock().unwrap().clone())}
    fn select_chat_model(&self,_:&ChatRecord,id:Sha256Digest,request:&str)->io::Result<NativeChatModelSelection>{let old=self.selected.lock().unwrap();let mut after=old.clone();after.revision+=1;after.previous_sha256=Some(old.identity()?);after.owner_request_id=Some(request.into());after.variant=self.destination.clone();assert_eq!(after.variant.identity()?,id);Ok(after)}
    fn commit_chat_model(&self,_:&ChatRecord,expected:Option<Sha256Digest>,selected:&NativeChatModelSelection)->io::Result<()>{let mut current=self.selected.lock().unwrap();assert_eq!(expected,Some(current.identity()?));*current=selected.clone();Ok(())}
}
#[test]
fn verified_premodel_tokenization_failure_can_take_over_same_task_without_fabricated_session_or_model() {
    let f=fixture();let boundary=f.api.settled_takeover_boundary(&f.chat).unwrap();
    let memory=f.root.join("core/memory.db");let before=local_ai_memory::ReadOnlyMemoryView::open(&memory,std::time::Duration::from_secs(1)).unwrap();
    let conversation=before.conversation(f.chat.conversation_id).unwrap();drop(before);
    let auth=crate::owner_intent::retained_goal_authorization(&f.root.join("core"),&f.chat).unwrap();assert!(f.first.durable_authorized);
    assert!(crate::native_prompt_inbox::accepted_owner_prompt(&f.root,&f.chat,&f.first.request_id).unwrap().unwrap().durable_authorized);
    let variant=NativeModelVariant {version:1,source_sha256:Sha256Digest::hash(b"first CPU selection fixture"),startup:f.manifest.clone(),source_agent_id:"D1".into()};
    let selection=NativeChatModelSelection {version:1,execution_host_id:"H1".into(),chat_id:f.chat.id.clone(),conversation_id:f.chat.conversation_id,
        revision:1,logical_agent:f.manifest.agents[0].clone(),variant:variant.clone(),previous_sha256:None,owner_request_id:None};
    let mut target=variant;target.source_sha256=Sha256Digest::hash(b"second CPU selection fixture");
    let destination_path=f._temp.path().join("destination-profile.json");let bytes=b"Second CPU profile metadata; no model";
    std::io::Write::write_all(&mut private_fs::create_file(&destination_path,false).unwrap(),bytes).unwrap();
    let destination=&mut target.startup.agents[0];destination.model.profile_id="premodel-destination".into();
    destination.model.manifest_sha256=Some(Sha256Digest::hash(bytes));
    destination.selected_profile=NativeSelectedProfile {id:destination.model.profile_id.clone(),manifest_path:destination_path,manifest_sha256:Sha256Digest::hash(bytes)};
    target.startup.defaults.initial_model=target.startup.agents[0].model.clone();
    let factory=NoModelFactory{selected:Mutex::new(selection),destination:target.clone(),prepares:AtomicUsize::new(0)};
    let queue_before=queue_rows(&f.root,&f.chat);let owner_bytes=std::fs::read(f.chat.target.root().join("owner-file.txt")).unwrap();
    let request=TakeoverRequest {chat_id:f.chat.id.clone(),variant_id:target.identity().unwrap(),request_id:uuid::Uuid::new_v4().to_string(),revision:f.chat.revision};
    let result=f.api.takeover_stopped(&request,&f.chat,&factory).unwrap();assert_eq!(result["inference_started"],false);
    assert_eq!(result["takeover"]["phase"],"committed");assert_eq!(factory.prepares.load(Ordering::SeqCst),0);
    let retained=f.api.registry.lock().unwrap().chat(&f.chat.id).unwrap();assert_eq!(retained.core_binding,f.chat.core_binding);assert_eq!(retained.conversation_id,f.chat.conversation_id);
    assert_eq!(f.api.settled_takeover_boundary(&retained).unwrap(),boundary);
    assert_eq!(f.api.takeover_stopped(&request,&retained,&factory).unwrap()["takeover"]["phase"],"committed");
    assert_eq!(std::fs::read_dir(f.root.join("core/workflow/agent-sessions")).unwrap().count(),0);
    let after=local_ai_memory::ReadOnlyMemoryView::open(&memory,std::time::Duration::from_secs(1)).unwrap();assert_eq!(after.conversation(f.chat.conversation_id).unwrap(),conversation);
    assert_eq!(crate::owner_intent::retained_goal_authorization(&f.root.join("core"),&retained).unwrap(),auth);
    assert_ne!(retained.model,f.chat.model,"Exercise actual changed selected-profile metadata, not SHA-only substitution");
    let a=&target.startup.agents[0];let boot=local_ai_host::boot_identity::current_boot_identity().unwrap().evidence_bytes();
    // Real native Core reopen with no new owner prompt. No inference/model/tool
    // adapter is invoked; this is the component resume preservation gate.
    let resumed=NativeChatSession::open(NativeChatOpenRequest {desktop_state_root:&f.manifest.platform_config.state.directory,
        chat:&retained,config_template:&f.manifest.platform_config,logical_profile_id:a.logical_profile_id,
        selected_profile:&a.selected_profile,behavior_profile:&a.behavior_profile,owner_access:OwnerAccessMode::Full,
        owner_intent:crate::owner_intent::DesktopOwnerIntent::DurableOwner,first_message:None,
        host:NativeHostObservation {execution_host_id:"H1",boot_observation:&boot},now_ms:NOW+2,observed_at:"2027-01-15T08:00:00Z",
        remaining_attempts:u64::MAX,approved_capabilities:&a.approved_capabilities}).unwrap();
    assert_eq!(resumed.context.session().task_id,boundary.0);
    assert_eq!(resumed.intake.request_id,f.first.request_id);assert!(resumed.intake.owner_durable_authorized);
    assert_eq!(queue_rows(&f.root,&retained),queue_before,"No queue claim/submission/edit/replay during takeover or Core reopen");
    assert_eq!(std::fs::read(f.chat.target.root().join("owner-file.txt")).unwrap(),owner_bytes);
    let view=local_ai_memory::ReadOnlyMemoryView::open(&memory,std::time::Duration::from_secs(1)).unwrap();
    let conversation=view.conversation(retained.conversation_id).unwrap();
    let page=view.window(retained.conversation_id,conversation.initial_branch_id,local_ai_memory::MessageWindowAnchor::Latest,20).unwrap();
    assert_eq!(page.total_records,1);assert_eq!(page.messages[0].content,f.first.text);

}
#[test]
fn missing_session_after_model_or_action_preparation_is_not_a_premodel_fallback() {
    let f=fixture();let mut s=f.status.clone();s.last_model_turn=Some(local_ai_core::ModelTurnId::new());assert!(pre_model_takeover_boundary(&f.chat,&f.root,&s).is_err());
    // Deliberately ambiguous retained Core fixtures. Even malformed-but-counted
    // preparations must reject the absence shortcut, never become new work.
    for table in ["model_turn_requests","action_attempts"] {
        let f=fixture();let db=rusqlite::Connection::open(f.root.join("core/memory.db")).unwrap();
        let cp=&f.status.checkpoint.as_ref().unwrap().checkpoint;
        if table=="model_turn_requests" {db.execute("INSERT INTO model_turn_requests VALUES(?1,?2,'background',?3,?4,1,?5,1,'background',1,2,'{}',zeroblob(32))",rusqlite::params![local_ai_core::ModelTurnId::new().to_string(),cp.task_id.to_string(),cp.worker_id.to_string(),cp.lease_id.to_string(),cp.plan_id.to_string()]).unwrap();}
        else {db.execute("INSERT INTO action_attempts VALUES(?1,?2,?3,'background',?4,?5,1,?6,1,?7,1,'file.write',1,1,2,'{}',zeroblob(32))",rusqlite::params![local_ai_core::ActionAttemptId::new().to_string(),local_ai_core::ActionId::new().to_string(),cp.task_id.to_string(),cp.worker_id.to_string(),cp.lease_id.to_string(),cp.plan_id.to_string(),f.chat.core_binding.as_ref().unwrap().session.as_ref().unwrap().node_id.to_string()]).unwrap();}
        assert!(f.api.settled_takeover_boundary(&f.chat).is_err(),"{table} must block missing-session recovery");
    }
}
#[test]
fn corrupt_or_nonempty_session_stream_checkpoint_and_scope_never_fall_back() {
    let f=fixture();let directory=f.root.join("core/workflow/agent-sessions");let marker=directory.join("corrupt-head.json");std::fs::write(&marker,b"not a session").unwrap();
    assert!(f.api.settled_takeover_boundary(&f.chat).is_err());std::fs::remove_file(marker).unwrap();
    let mut s=f.status.clone();s.checkpoint=None;assert!(pre_model_takeover_boundary(&f.chat,&f.root,&s).is_err());
    s=f.status.clone();s.checkpoint.as_mut().unwrap().checkpoint.integrity_sha256=Sha256Digest::hash(b"corrupt");assert!(pre_model_takeover_boundary(&f.chat,&f.root,&s).is_err());
    s=f.status.clone();s.task_id=Some(local_ai_core::TaskId::new());assert!(pre_model_takeover_boundary(&f.chat,&f.root,&s).is_err());
    let native=f.root.join("native-model");if !native.exists(){private_fs::create_directory(&native).unwrap();}std::io::Write::write_all(&mut private_fs::create_file(&native.join("model-stream.jsonl"),false).unwrap(),b"prior output").unwrap();
    assert!(f.api.settled_takeover_boundary(&f.chat).is_err());
}

fn queue_rows(root:&std::path::Path,chat:&ChatRecord)->serde_json::Value {
    crate::chat_queue::execute(&root.join("owner-prompts.sqlite"),&serde_json::to_vec(&json!({"action":"list","chat_id":chat.id})).unwrap()).unwrap()
}

#[test]
fn failed_model_takeover_requires_matching_clean_terminal_and_no_response() {
    use local_ai_memory::{ModelRuntimeDisposition,ModelTurnOutcome,ModelTurnTerminalResult};
    let turn=local_ai_core::ModelTurnId::new();let failure=Sha256Digest::hash(b"failed inference");
    let mut terminal=ModelTurnTerminalResult {execution_id:local_ai_core::JobId::new(),turn_id:turn,
        request_id:local_ai_core::MessageId::new(),outcome:ModelTurnOutcome::Failed,response_evidence_sha256:None,
        failure_evidence_sha256:Some(failure),cleanup_evidence_sha256:Sha256Digest::hash(b"clean terminal"),
        hosted_usage_evidence_sha256:None,runtime_disposition:ModelRuntimeDisposition::StoppedCleanly,
        completed_at_ms:NOW,integrity_sha256:Sha256Digest::hash(b"typed fixture; not admitted as evidence")};
    assert!(failed_terminal_matches(turn,ModelTurnOutcome::Failed,failure,&terminal));
    terminal.runtime_disposition=ModelRuntimeDisposition::Reusable;assert!(failed_terminal_matches(turn,ModelTurnOutcome::Failed,failure,&terminal));
    assert!(!failed_terminal_matches(local_ai_core::ModelTurnId::new(),ModelTurnOutcome::Failed,failure,&terminal));
    assert!(!failed_terminal_matches(turn,ModelTurnOutcome::Failed,Sha256Digest::hash(b"another failure"),&terminal));
    terminal.response_evidence_sha256=Some(Sha256Digest::hash(b"accepted response"));assert!(!failed_terminal_matches(turn,ModelTurnOutcome::Failed,failure,&terminal));
    terminal.response_evidence_sha256=None;terminal.runtime_disposition=ModelRuntimeDisposition::Quarantined;
    assert!(failed_terminal_matches(turn,ModelTurnOutcome::Failed,failure,&terminal),"old runtime disposition alone cannot veto owner successor selection");
    // Valid persisted quarantine receipts carry the same Quarantined outcome in
    // their settled session/head. This does not authorize old engine reuse.
    terminal.outcome=ModelTurnOutcome::Quarantined;
    assert!(failed_terminal_matches(turn,ModelTurnOutcome::Quarantined,failure,&terminal));
    assert!(!failed_terminal_matches(turn,ModelTurnOutcome::Failed,failure,&terminal),"session and terminal outcomes must still agree");
    terminal.outcome=ModelTurnOutcome::Failed;
    terminal.runtime_disposition=ModelRuntimeDisposition::StoppedCleanly;terminal.outcome=ModelTurnOutcome::Completed;assert!(!failed_terminal_matches(turn,ModelTurnOutcome::Failed,failure,&terminal));
}

#[test]
#[ignore="Read-only actual stopped Failed-inference evidence fixture, supplied explicitly"]
fn retained_failed_inference_allows_takeover_without_old_engine_but_not_unsettled_effects() {
    let root=PathBuf::from(std::env::var_os("LOCAL_AI_FAILED_TAKEOVER_CHAT_ROOT").expect("actual stopped chat root"));
    let chat_path=PathBuf::from(std::env::var_os("LOCAL_AI_FAILED_TAKEOVER_CHAT_RECORD").expect("actual chat record"));
    let chat:ChatRecord=serde_json::from_slice(&std::fs::read(chat_path).unwrap()).unwrap();
    let core=root.join("core");let evidence=EvidenceStore::open_existing(core.join("evidence"),32*1024*1024).unwrap();
    let scope=chat.core_binding.as_ref().unwrap().session.as_ref().unwrap();
    let session=CumulativeAgentSessionStore::open(core.join("workflow/agent-sessions")).unwrap().load(&evidence,scope).unwrap().unwrap();
    let mut status=crate::native_chat_worker::read_retained_status(&root,&evidence,&chat).unwrap().unwrap();
    assert!(settled_failed_model_failure(&status,&session,&evidence,&core).unwrap(),"only immutable existing Core/cleanup evidence; no model/service contact");
    let before=status.clone();
    status.checkpoint.as_mut().unwrap().checkpoint.current_action_attempt_id=Some(local_ai_core::ActionAttemptId::new());
    assert!(!settled_failed_model_failure(&status,&session,&evidence,&core).unwrap());status=before.clone();
    status.checkpoint.as_mut().unwrap().checkpoint.open_external_handles.push("job:unreconciled-fixture".into());
    assert!(!settled_failed_model_failure(&status,&session,&evidence,&core).unwrap());status=before;
    status.session_evidence_sha256=Some(Sha256Digest::hash(b"different settled head"));
    assert!(!settled_failed_model_failure(&status,&session,&evidence,&core).unwrap());
}

#[test]
#[ignore="Read-only exact imported stopped takeover fixture supplied explicitly"]
fn actual_imported_stopped_takeover_boundary_preserves_retained_snapshot_and_queue() {
    let root=PathBuf::from(std::env::var_os("LOCAL_AI_IMPORTED_HISTORY_CHAT_ROOT").expect("imported chat root")).canonicalize().unwrap();
    let record=PathBuf::from(std::env::var_os("LOCAL_AI_IMPORTED_HISTORY_CHAT_RECORD").expect("imported chat record"));
    let chat:ChatRecord=serde_json::from_slice(&std::fs::read(record).unwrap()).unwrap();
    let raw=|| {let db=rusqlite::Connection::open_with_flags(root.join("native-worker-status.sqlite"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();db.query_row::<(String,String,String),_,_>("SELECT binding,status,evidence_sha256 FROM current",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap()};
    let queued_rows=|| {
        let db=rusqlite::Connection::open_with_flags(root.join("owner-prompts.sqlite"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let mut statement=db.prepare("SELECT id,seq,revision,state,payload FROM prompts WHERE chat_id=? ORDER BY seq").unwrap();
        statement.query_map([&chat.id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?))).unwrap().collect::<std::result::Result<Vec<_>,_>>().unwrap()
    };
    let before=raw();let queued=queued_rows();let mut f=fixture();
    f.api.platform_root=root.ancestors().nth(3).unwrap().to_path_buf();f.api.host_id=chat.host_id.clone();
    let boundary=f.api.settled_takeover_boundary(&chat).expect("exact imported stopped takeover admission");
    assert_eq!(boundary.0,chat.core_binding.as_ref().unwrap().session.as_ref().unwrap().task_id);
    assert_eq!(raw(),before,"takeover admission cannot rewrite the source status snapshot");
    assert_eq!(queued_rows(),queued,"takeover admission cannot claim or replay queued owner work");
}

struct ImportedChoiceFactory {
    selected:Mutex<Option<NativeChatModelSelection>>, prepared:NativeModelTakeoverPreparation,
    commits:AtomicUsize,rollbacks:AtomicUsize,
}
impl NativeChatWorkerFactory for ImportedChoiceFactory {
    fn prepare(&self,_:&crate::native_chat_coordinator::NativeChatWorkerStartRequest)->io::Result<crate::native_chat_worker::NativeChatWorkerConfig>{panic!("Owner selection cannot run inference/tools")}
    fn retained_chat_model_selection(&self,chat:&ChatRecord)->io::Result<Option<NativeChatModelSelection>> {
        let value=self.selected.lock().unwrap().clone();if let Some(v)=&value{v.check(chat)?;}Ok(value)
    }
    fn chat_model_selection(&self,chat:&ChatRecord)->io::Result<NativeChatModelSelection> {self.retained_chat_model_selection(chat)?.ok_or_else(||error("Original source selection is absent, not Daisy"))}
    fn prepare_chat_model_takeover(&self,chat:&ChatRecord,id:Sha256Digest,request:&str)->io::Result<NativeModelTakeoverPreparation> {
        assert!(self.selected.lock().unwrap().is_none());let mut value=self.prepared.clone();
        value.imported_origin.as_ref().unwrap().validate(chat)?;assert_eq!(value.after.variant.identity()?,id);
        value.after.owner_request_id=Some(request.into());Ok(value)
    }
    fn commit_chat_model(&self,chat:&ChatRecord,expected:Option<Sha256Digest>,selected:&NativeChatModelSelection)->io::Result<()> {
        selected.check(chat)?;let mut pointer=self.selected.lock().unwrap();
        if pointer.as_ref().map(|s|s.identity()).transpose()?!=expected{return Err(error("Selection CAS changed; successor preserved"));}
        *pointer=Some(selected.clone());self.commits.fetch_add(1,Ordering::SeqCst);Ok(())
    }
    fn remove_chat_model_selection_if_current(&self,_:&ChatRecord,expected:Sha256Digest)->io::Result<()> {
        let mut pointer=self.selected.lock().unwrap();if pointer.as_ref().map(|s|s.identity()).transpose()?!=Some(expected){return Err(error("Newer successor preserved"));}
        *pointer=None;self.rollbacks.fetch_add(1,Ordering::SeqCst);Ok(())
    }
}
fn imported_choice_fixture()->(Fixture,ImportedChoiceFactory) {
    let mut f=fixture();let source=f.chat.clone();let state=f.api.platform_root.clone();
    let metadata=f._temp.path().join("destination-owner");let work=f._temp.path().join("destination-files");private_fs::create_directory(&work).unwrap();private_fs::create_directory(&metadata).unwrap();
    let mut registry=OwnerUiRegistry::open(&metadata,&state,"H2").unwrap();
    let destination=registry.create_chat(crate::owner_ui_registry::NewChat {id:source.id.clone(),name:source.name.clone(),host_id:"H2".into(),agent_id:source.agent_id.clone(),
        target:crate::owner_ui_registry::SelectTarget::General(work),conversation_id:Some(source.conversation_id),model:source.model.clone(),created_ms:NOW}).unwrap();
    let destination=registry.bind_existing_core(&destination.id,destination.revision,source.core_binding.clone().unwrap()).unwrap();
    let key=state.join("device-import-authority.key");std::io::Write::write_all(&mut private_fs::create_file(&key,false).unwrap(),&[5;32]).unwrap();
    let mut relocation=crate::service::DeviceRelocation {version:1,transfer_id:uuid::Uuid::new_v4().to_string(),manifest_sha256:Sha256Digest::hash(b"isolated imported task fixture"),
        source_state_root:state.clone(),owner_key:key,authentication:Sha256Digest::from_bytes([0;32]),source_chat:source,destination_chat:destination.clone(),destination_state_root:state.clone(),
        imported_at_ms:NOW+1,destination_grant_id:local_ai_core::WorkspaceGrantId::new(),mode:"handoff".into()};relocation.publish(&f.root).unwrap();
    let path=f.root.join("device-relocation.json");let origin=NativeImportedSelectionOrigin {relocation:crate::native_runtime_profile::NativeSupportingEvidence{sha256:Sha256Digest::hash(&std::fs::read(&path).unwrap()),path},logical_profile_id:f.manifest.agents[0].logical_profile_id,source_selection:None,source_takeover:None};
    let mut variant=NativeModelVariant{version:1,source_sha256:Sha256Digest::hash(b"destination fixture variant, no model"),startup:f.manifest.clone(),source_agent_id:"D1".into()};
    variant.startup.execution_host_id="H2".into();variant.startup.agents[0].model.profile_id="explicit-destination-model".into();
    variant.startup.agents[0].model.manifest_sha256=Some(Sha256Digest::hash(b"explicit destination identity"));
    let after=NativeChatModelSelection {version:1,execution_host_id:"H2".into(),chat_id:destination.id.clone(),conversation_id:destination.conversation_id,revision:1,
        logical_agent:f.manifest.agents[0].clone(),variant,previous_sha256:None,owner_request_id:None};
    f.api=OwnerApi::new(registry,"H2".into(),state,metadata);f.chat=destination;
    let factory=ImportedChoiceFactory {selected:Mutex::new(None),prepared:NativeModelTakeoverPreparation{before:None,after,imported_origin:Some(origin)},commits:AtomicUsize::new(0),rollbacks:AtomicUsize::new(0)};
    (f,factory)
}
#[test]
fn imported_missing_selection_owner_apply_commits_first_choice_and_replays_idempotently_without_old_model() {
    let (f,factory)=imported_choice_fixture();let queue=queue_rows(&f.root,&f.chat);
    let request=TakeoverRequest{chat_id:f.chat.id.clone(),variant_id:factory.prepared.after.variant.identity().unwrap(),request_id:uuid::Uuid::new_v4().to_string(),revision:f.chat.revision};
    let result=f.api.takeover_stopped(&request,&f.chat,&factory).unwrap();assert_eq!(result["inference_started"],false);
    let receipt=NativeModelTakeoverJournal::new(&f.api.platform_root).read(&request.request_id).unwrap().unwrap();
    assert!(receipt.before.is_none());assert_eq!(receipt.version,2);assert_eq!(receipt.phase,NativeModelTakeoverPhase::Committed);assert_eq!(factory.commits.load(Ordering::SeqCst),1);
    let current=f.api.registry.lock().unwrap().chat(&f.chat.id).unwrap();assert_eq!(current.conversation_id,f.chat.conversation_id);assert_eq!(current.core_binding,f.chat.core_binding);
    assert_eq!(f.api.takeover_stopped(&request,&current,&factory).unwrap()["currently_selected"],true);assert_eq!(factory.commits.load(Ordering::SeqCst),1);
    // Exercise the real cold-resume reader using the exact committed first-local
    // pointer/journal. It must authorize only this retained task, without a before.
    let selection_root=f.api.platform_root.join("native-model-selections");private_fs::create_directory(&selection_root).unwrap();
    let selected=factory.selected.lock().unwrap().clone().unwrap();
    std::io::Write::write_all(&mut private_fs::create_file(&selection_root.join(format!("chat-{}.json",current.id)),false).unwrap(),&serde_json::to_vec(&selected).unwrap()).unwrap();
    {let _scope=crate::native_chat_startup::NativeColdTakeoverScope::enter(&f.api.platform_root,&current).unwrap();
        assert_eq!(crate::native_chat_startup::native_cold_takeover_authorized(receipt.task_id),Some(true));
        assert_eq!(crate::native_chat_startup::native_cold_takeover_authorized(local_ai_core::TaskId::new()),Some(false));}
    assert_eq!(queue_rows(&f.root,&f.chat),queue);
}
#[test]
fn imported_missing_selection_recovers_pointer_and_registry_crash_boundaries_and_rolls_back_stale_revision() {
    for phase in ["prepared","pointer","registry","stale-prepared","stale-pointer","successor"] {
        let (f,factory)=imported_choice_fixture();let queue=queue_rows(&f.root,&f.chat);let boundary=f.api.settled_takeover_boundary(&f.chat).unwrap();
        let request=uuid::Uuid::new_v4().to_string();let mut after=factory.prepared.after.clone();after.owner_request_id=Some(request.clone());
        let mut receipt=NativeModelTakeoverReceipt{version:2,revision:1,request_id:request.clone(),phase:NativeModelTakeoverPhase::Prepared,execution_host_id:"H2".into(),chat_id:f.chat.id.clone(),conversation_id:f.chat.conversation_id,
            task_id:boundary.0,source_checkpoint_sha256:boundary.1,source_session_sha256:boundary.2,original_chat:f.chat.clone(),before:None,imported_origin:factory.prepared.imported_origin.clone(),after:after.clone(),committed_chat_revision:None};
        let journal=NativeModelTakeoverJournal::new(&f.api.platform_root);journal.save(None,&receipt).unwrap();
        if phase!="prepared"&&phase!="stale-prepared" {receipt.revision+=1;receipt.phase=NativeModelTakeoverPhase::Applying;journal.save(Some(1),&receipt).unwrap();*factory.selected.lock().unwrap()=Some(after.clone());}
        let mut current=f.chat.clone();
        if phase=="registry" {current=f.api.registry.lock().unwrap().set_chat_model(&current.id,current.revision,&current.agent_id,after.variant.agent().unwrap().model.clone()).unwrap();}
        if phase.starts_with("stale-") {current=f.api.registry.lock().unwrap().rename_chat(&current.id,current.revision,"New owner title stays").unwrap();}
        if phase=="successor" {let mut newer=after.clone();newer.owner_request_id=Some(uuid::Uuid::new_v4().to_string());*factory.selected.lock().unwrap()=Some(newer.clone());
            assert!(f.api.finish_takeover(receipt,&current,&factory).is_err());assert_eq!(factory.selected.lock().unwrap().as_ref().unwrap().identity().unwrap(),newer.identity().unwrap());assert_eq!(journal.read(&request).unwrap().unwrap().phase,NativeModelTakeoverPhase::RolledBack);assert!(journal.pending_for_chat(&current).unwrap().is_none());}
        else if phase.starts_with("stale-") {assert!(f.api.finish_takeover(receipt,&current,&factory).is_err());assert!(factory.selected.lock().unwrap().is_none());
            assert_eq!(journal.read(&request).unwrap().unwrap().phase,NativeModelTakeoverPhase::RolledBack);assert_eq!(f.api.registry.lock().unwrap().chat(&current.id).unwrap().name,"New owner title stays");}
        else {let result=f.api.finish_takeover(receipt,&current,&factory).unwrap();assert_eq!(result["currently_selected"],true);assert_eq!(journal.read(&request).unwrap().unwrap().phase,NativeModelTakeoverPhase::Committed);}
        assert_eq!(queue_rows(&f.root,&f.chat),queue);
    }
}
