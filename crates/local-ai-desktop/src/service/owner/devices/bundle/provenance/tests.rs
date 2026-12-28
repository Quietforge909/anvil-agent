use super::*;
use crate::native_chat_startup::NativeModelVariant;

fn selection(manifest: crate::native_chat_startup::NativeChatStartupManifest, chat: &ChatRecord) -> NativeChatModelSelection {
    NativeChatModelSelection { version: 1, execution_host_id: chat.host_id.clone(), chat_id: chat.id.clone(),
        conversation_id: chat.conversation_id, revision: 1, logical_agent: manifest.agents[0].clone(),
        variant: NativeModelVariant { version: 1, source_sha256: Sha256Digest::hash(b"source"), startup: manifest,
            source_agent_id: chat.agent_id.clone() }, previous_sha256: None, owner_request_id: None }
}
fn write(path: &Path, bytes: &[u8]) {
    if !path.parent().unwrap().exists() { private_fs::create_directory(path.parent().unwrap()).unwrap(); }
    let mut out=private_fs::create_file(path,false).unwrap();out.write_all(bytes).unwrap();out.sync_all().unwrap();
}
fn stage(root: &Path) -> PathBuf { let s=root.join("export"); private_fs::create_directory(&s).unwrap();private_fs::create_directory(&s.join("payload")).unwrap();s }

#[test]
fn selected_provenance_preserves_exact_raw_sha_without_catalog_or_owner_secret() {
    let (_temp, manifest, chat)=crate::native_chat_startup::tests::fixture();
    let root=manifest.platform_config.state.directory.clone();let selected=selection(manifest,&chat);
    let raw=serde_json::to_vec_pretty(&selected).unwrap();
    write(&root.join("native-model-selections").join(format!("chat-{}.json",chat.id)),&raw);
    write(&root.join("native-model-selections/chat-unselected.json"),b"other chat must never be parsed");
    write(&root.join("native-model-selections/defaults.json"),b"global defaults not portable authority");
    write(&root.join("owner-control/owner.key"),b"PRIVATE OWNER SECRET NEVER COPY");
    let staging=stage(&root);let mut files=vec![];
    snapshot(&root,&chat,&staging,&mut files).unwrap();
    assert_eq!(files.len(),1);assert_eq!(files[0].path,format!("chats/{}/device-selection-provenance/selection.json",chat.id));
    assert_eq!(files[0].sha256,Sha256Digest::hash(&raw));
    assert_eq!(fs::read(payload_path(&staging,&files[0])).unwrap(),raw);
    assert_ne!(files[0].sha256,selected.identity().unwrap());
    assert_eq!(fs::read_dir(staging.join("payload")).unwrap().count(),1);
    assert!(!root.join("device-selection-provenance").exists());
}

#[test]
fn legacy_absence_is_honest_and_mismatched_source_or_missing_journal_is_rejected() {
    let (_temp, manifest, chat)=crate::native_chat_startup::tests::fixture();
    let root=manifest.platform_config.state.directory.clone();let mut selected=selection(manifest,&chat);
    let staging=stage(&root);let mut files=vec![];snapshot(&root,&chat,&staging,&mut files).unwrap();assert!(files.is_empty());
    selected.owner_request_id=Some(uuid::Uuid::now_v7().to_string());
    let path=root.join("native-model-selections").join(format!("chat-{}.json",chat.id));
    write(&path,&serde_json::to_vec(&selected).unwrap());
    assert!(snapshot(&root,&chat,&staging,&mut files).is_err());assert!(files.is_empty());
    selected.execution_host_id="foreign-host".into();fs::remove_file(&path).unwrap();write(&path,&serde_json::to_vec(&selected).unwrap());
    assert!(snapshot(&root,&chat,&staging,&mut files).is_err());assert!(files.is_empty());
}

#[test]
fn current_committed_takeover_is_copied_exactly_and_uncommitted_rejected() {
    use crate::{owner_ui_registry::CoreBinding,cumulative_agent_session::CumulativeAgentSessionScope};
    use local_ai_core::{OwnerId,WorkbenchId,TaskId,PlanId,PlanNodeId};
    let (_temp,manifest,mut chat)=crate::native_chat_startup::tests::fixture();
    let root=manifest.platform_config.state.directory.clone();let task=TaskId::new();
    chat.core_binding=Some(CoreBinding { conversation_id:chat.conversation_id,source_project_id:None,
        session:Some(CumulativeAgentSessionScope{owner_id:OwnerId::new(),workbench_id:WorkbenchId::new(),task_id:task,
            plan_id:PlanId::new(),plan_revision:1,plan_integrity_sha256:Sha256Digest::hash(b"plan"),node_id:PlanNodeId::new()}) });
    let before=selection(manifest,&chat);let mut after=before.clone();after.revision=2;after.previous_sha256=Some(before.identity().unwrap());
    let request=uuid::Uuid::now_v7().to_string();after.owner_request_id=Some(request.clone());
    let mut receipt=NativeModelTakeoverReceipt{version:1,revision:1,request_id:request.clone(),phase:NativeModelTakeoverPhase::Committed,
        execution_host_id:chat.host_id.clone(),chat_id:chat.id.clone(),conversation_id:chat.conversation_id,task_id:task,
        source_checkpoint_sha256:Sha256Digest::hash(b"checkpoint"),source_session_sha256:Sha256Digest::hash(b"session"),
        original_chat:chat.clone(),before:Some(before),imported_origin:None,after:after.clone(),committed_chat_revision:Some(2)};
    receipt.validate().unwrap();
    write(&root.join("native-model-selections").join(format!("chat-{}.json",chat.id)),&serde_json::to_vec(&after).unwrap());
    let journal=root.join("native-model-takeovers").join(format!("takeover-{request}.json"));let raw=serde_json::to_vec_pretty(&receipt).unwrap();write(&journal,&raw);
    let staging=stage(&root);let mut files=vec![];snapshot(&root,&chat,&staging,&mut files).unwrap();
    assert_eq!(files.len(),2);assert_eq!(files[1].sha256,Sha256Digest::hash(&raw));assert_eq!(fs::read(payload_path(&staging,&files[1])).unwrap(),raw);
    fs::remove_file(&journal).unwrap();receipt.phase=NativeModelTakeoverPhase::Applying;write(&journal,&serde_json::to_vec(&receipt).unwrap());
    let mut rejected=vec![];assert!(snapshot(&root,&chat,&staging,&mut rejected).is_err());assert!(rejected.is_empty());
}

#[test]
fn repeat_transfer_does_not_relabel_prior_host_provenance_as_current() {
    let (_temp,manifest,_chat)=crate::native_chat_startup::tests::fixture();
    let root=manifest.platform_config.state.directory;let chatroot=root.join("chat");private_fs::create_directory(&chatroot).unwrap();
    write(&chatroot.join("device-selection-provenance/selection.json"),b"previous-host snapshot");
    write(&chatroot.join("core/history.txt"),b"immutable retained history");
    let staging=stage(&root);let mut files=vec![];let mut excluded=vec![];
    snapshot_tree(&chatroot,&chatroot,"chats/selected",&staging,&mut files,&mut excluded,false,true,&[]).unwrap();
    assert_eq!(files.len(),1);assert_eq!(files[0].path,"chats/selected/core/history.txt");
    assert!(excluded.iter().any(|s|s.ends_with("device-selection-provenance")));
    assert_eq!(fs::read(chatroot.join("device-selection-provenance/selection.json")).unwrap(),b"previous-host snapshot");
}
