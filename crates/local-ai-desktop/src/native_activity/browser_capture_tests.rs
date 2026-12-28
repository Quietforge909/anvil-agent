use super::*;
use local_ai_controller::ActionStatus;

fn fixture() -> (tempfile::TempDir, NativeActivityStore, EvidenceStore) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("activity");
    local_ai_host::private_fs::create_directory(&root).unwrap();
    let evidence = EvidenceStore::open(temp.path().join("evidence")).unwrap();
    let scope = ActivityScope {host_id:"host".into(),agent_id:"D1".into(),
        conversation_id:ConversationId::new(),session_id:SessionId::new(),
        task_id:TaskId::new(),workbench_id:WorkbenchId::new()};
    let store = NativeActivityStore::open(&root,scope,&evidence).unwrap();
    (temp,store,evidence)
}
fn png() -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a0l8AAAAASUVORK5CYII=").unwrap()
}
// This component fixture inserts a synthetic typed observation, not a claimed
// Core execution. The ignored retained-proof check below covers actual receipts.
fn observation(store:&NativeActivityStore,e:&EvidenceStore,tool:&str,mut output:Value)->u64 {
    if output.get("browser_session_id").is_none() {output["browser_session_id"]=json!(local_ai_core::BrowserSessionId::new());}
    let action = ActionId::new();
    let observation = ActionObservation {action_id:action,status:ActionStatus::Passed,
        summary:"Synthetic CPU capture fixture".into(),output,evidence_sha256:None};
    let proof=e.put_bytes(&serde_json::to_vec(&observation).unwrap()).unwrap();
    let args=e.put_bytes(b"{}").unwrap();
    let key=format!("fixture:{action}");
    store.upsert(&key,tool,"tool",None,None,10,|record| {
        record.sources.observation=Some(ObservationProof {sha256:proof.sha256,action_id:action,
            attempt_id:ActionAttemptId::new(),attempt_sha256:Sha256Digest::hash(b"synthetic"),
            head_sha256:Sha256Digest::hash(b"synthetic"),arguments_sha256:args.sha256,arguments_recovery_sha256:None,tool_name:tool.into()});Ok(())
    }).unwrap()
}
fn snapshot(e:&EvidenceStore,bytes:&[u8])->Value {
    let image=e.put_bytes(bytes).unwrap();
    json!({"title":"Retained café","page_id":"page-1","url":{"display_url":"http://127.0.0.1/"},
        "screenshot_bytes":bytes.len(),"screenshot_sha256":image.sha256,"screenshot_evidence_sha256":image.sha256})
}
#[test]
fn verified_capture_survives_closed_session_and_reopen_without_browser_actions() {
    let (_temp,store,e)=fixture();
    let image=png();let id=local_ai_core::BrowserSessionId::new();
    let ordinal=observation(&store,&e,"browser.action",json!({"browser_session_id":id,"snapshot":snapshot(&e,&image)}));
    let closed=observation(&store,&e,"browser.session.close",json!({"browser_session_id":id,"closed_at_ms":20,"final_snapshot_sha256":Sha256Digest::hash(b"last snapshot identity")}));
    let metadata=store.browser_snapshot(closed).unwrap().unwrap();
    assert_eq!(metadata["session_state"],"recorded_closed");assert_eq!(metadata["live_video"],false);
    assert_eq!(store.recorded_browser_capture(ordinal).unwrap(),image);
    let reopened=NativeActivityStore::open_existing(&store.root,store.scope.clone(),&e).unwrap();
    assert_eq!(reopened.recorded_browser_capture(ordinal).unwrap(),image);
}
#[test]
fn nonbrowser_missing_image_foreign_scope_and_changed_bytes_are_rejected() {
    let (_temp,store,e)=fixture();let image=png();
    let non=observation(&store,&e,"process.run",json!({"snapshot":snapshot(&e,&image)}));
    assert!(store.recorded_browser_capture(non).is_err());assert!(store.browser_snapshot(non).unwrap().is_none());
    let empty=observation(&store,&e,"browser.action",json!({"snapshot":{"title":"No image"}}));
    assert_eq!(store.browser_snapshot(empty).unwrap().unwrap()["capture_available"],false);
    assert!(store.recorded_browser_capture(empty).is_err());assert!(store.recorded_browser_capture(9999).is_err());
    let ordinal=observation(&store,&e,"browser.action",json!({"snapshot":snapshot(&e,&image)}));
    let mut foreign=store.record(ordinal).unwrap();foreign.scope.task_id=TaskId::new();
    store.connect().unwrap().execute("UPDATE activity SET record=? WHERE ordinal=?",params![serde_json::to_string(&foreign).unwrap(),i64::try_from(ordinal).unwrap()]).unwrap();
    assert!(store.recorded_browser_capture(ordinal).is_err());
    let valid=observation(&store,&e,"browser.action",json!({"snapshot":snapshot(&e,&image)}));
    let sha=Sha256Digest::hash(&image);std::fs::write(e.object_path(sha),b"changed").unwrap();
    assert!(store.recorded_browser_capture(valid).is_err());
}
#[test]
fn malformed_png_mismatched_hashes_and_oversized_receipts_are_rejected() {
    let (_temp,store,e)=fixture();
    let mut mismatched=snapshot(&e,&png());mismatched["screenshot_sha256"]=json!(Sha256Digest::hash(b"foreign"));
    for value in [snapshot(&e,b"not PNG"),mismatched] {
        let ordinal=observation(&store,&e,"browser.action",json!({"snapshot":value}));
        assert!(store.recorded_browser_capture(ordinal).is_err());
    }
    let mut value=snapshot(&e,&png());value["screenshot_bytes"]=json!(MAX_CAPTURE+1);
    let ordinal=observation(&store,&e,"browser.capture",json!({"snapshot":value}));
    assert!(store.recorded_browser_capture(ordinal).is_err());
}
#[test]
#[ignore = "Uses an explicit immutable copy of actual native browser receipt/evidence; no browser or inference"]
fn actual_retained_browser_receipt_exports_exact_capture_without_replay() {
    let manifest=std::env::var("LOCAL_AI_BROWSER_CAPTURE_FIXTURE").unwrap();
    let config:Value=serde_json::from_slice(&std::fs::read(manifest).unwrap()).unwrap();
    let root=PathBuf::from(config["root"].as_str().unwrap());
    let evidence=EvidenceStore::open_existing(root.join("core/evidence"),MAX_RECEIPT).unwrap();
    let scope:ActivityScope=serde_json::from_value(config["scope"].clone()).unwrap();
    let store=NativeActivityStore::open_existing(&root,scope,&evidence).unwrap();
    let ordinal=config["ordinal"].as_u64().unwrap();
    let bytes=store.recorded_browser_capture(ordinal).unwrap();
    assert_eq!(json!(Sha256Digest::hash(&bytes)),config["screenshot_sha256"]);
    let metadata=store.browser_snapshot(ordinal).unwrap().unwrap();
    assert_eq!(metadata["live_video"],false);assert_eq!(metadata["capture_available"],true);
    std::fs::write(config["output"].as_str().unwrap(),serde_json::to_vec_pretty(&json!({"metadata":metadata,"bytes":bytes.len(),"sha256":Sha256Digest::hash(&bytes),"browser_actions":0})).unwrap()).unwrap();
}
