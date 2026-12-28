use super::*;
use local_ai_memory::AutomaticToolLoadBinding;
use serde_json::json;

#[test]
fn late_loaded_action_requires_exact_policy_catalog_call_and_scope_proof_across_restart() {
    let (fixture, mut store) = Fixture::new();
    let worker = WorkerId::new();
    let lease = WorkerLeaseId::new();
    Fixture::register(&mut store, worker, "late-loaded-call", BASE_MS + 10);
    store.claim_worker_lease(&fixture.claim(worker, lease, 0, BASE_MS + 100), &fixture.evidence).unwrap();
    fixture.start_plan_node(&mut store, BASE_MS + 200);
    let call = ToolCallProposal {call_id: MessageId::new(), name:"process.job.start".into(), arguments:json!({"argv":["true"]})};
    let (origin, settlement) = prepare_terminal_call_with_contract(&fixture, &mut store,
        &call, &call, None, false, Some(vec![]));
    store.settle_model_turn_terminal_result(&settlement, &fixture.evidence).unwrap();
    let id = ActionAttemptId::from_uuid(call.call_id.as_uuid());
    fixture.commit_attempt_checkpoint(&mut store, worker, lease, id, BASE_MS + 400, "unit:late-load");
    let mut preparation = fixture.attempt_preparation(&store, id, ActionId::from_uuid(call.call_id.as_uuid()), BASE_MS + 450);
    preparation.attempt.model_origin = Some(origin);
    preparation.attempt.tool_name.clone_from(&call.name);
    preparation.attempt.catalog_revision = 42;
    preparation.attempt.arguments_sha256 = Sha256Digest::hash(&serde_json::to_vec(&call.arguments).unwrap());
    assert!(matches!(store.prepare_action_attempt_with_evidence(&preparation, &fixture.evidence), Err(MemoryStoreError::IntegrityMismatch)));
    let turn = store.bound_model_turn_by_id(origin.model_turn_id, &fixture.evidence).unwrap().unwrap();
    let a = &preparation.attempt;
    let proposal = json!({"version":1,"model_turn_id":origin.model_turn_id,"model_proposal":call,
        "surface":{"catalog_revision":42,"catalog_integrity_sha256":turn.binding.catalog_integrity_sha256,
            "scope":{"task_id":a.task_id,"plan_id":a.plan_id,"plan_revision":a.plan_revision,
                "plan_integrity_sha256":a.plan_integrity_sha256,"node_id":a.node_id},
            "selected_tools":[call.name],"automatic_loading":{"enabled":true,"owner_monitored":true,"capacity":1,
                "last_transition":{"call_id":call.call_id,"tool":call.name}}},
        "disposition":{"kind":"action_proposal","proposal":{"call_id":call.call_id,"catalog_revision":42,
            "name":call.name,"arguments":call.arguments}}});
    let proof = AutomaticToolLoadBinding {version:1,kind:"automatic_tool_load_binding".into(),
        model_turn_id:origin.model_turn_id,raw_call:call.clone(),proposal_evidence_sha256:put_json(&fixture.evidence,&proposal),
        catalog_revision:42,catalog_integrity_sha256:turn.binding.catalog_integrity_sha256,
        input_schema_sha256:preparation.attempt.input_schema_sha256,bound_call:None,decoding:None};
    for pointer in ["/surface/automatic_loading/enabled", "/surface/automatic_loading/owner_monitored",
        "/surface/automatic_loading/last_transition/call_id", "/surface/scope/task_id",
        "/surface/scope/plan_id", "/surface/catalog_integrity_sha256", "/model_turn_id",
        "/disposition/proposal/arguments", "/surface/selected_tools"] {
        let mut changed = proposal.clone();
        *changed.pointer_mut(pointer).unwrap() = json!("changed");
        let mut bad = proof.clone();
        bad.proposal_evidence_sha256 = put_json(&fixture.evidence, &changed);
        let mut altered = preparation.clone();
        altered.attempt.model_origin.as_mut().unwrap().controller_binding_evidence_sha256 = Some(put_json(&fixture.evidence,&bad));
        assert!(store.prepare_action_attempt_with_evidence(&altered,&fixture.evidence).is_err(),"accepted mutated proof: {pointer}");
    }
    for schema in [false, true] {
        let mut bad = proof.clone();
        if schema {bad.input_schema_sha256=Sha256Digest::hash(b"wrong schema");}
        else {bad.catalog_revision+=1;}
        let mut altered = preparation.clone();
        altered.attempt.model_origin.as_mut().unwrap().controller_binding_evidence_sha256=Some(put_json(&fixture.evidence,&bad));
        assert!(store.prepare_action_attempt_with_evidence(&altered,&fixture.evidence).is_err());
    }
    preparation.attempt.model_origin.as_mut().unwrap().controller_binding_evidence_sha256 = Some(put_json(&fixture.evidence,&proof));
    let accepted = store.prepare_action_attempt_with_evidence(&preparation,&fixture.evidence).unwrap();
    drop(store);
    let mut reopened = MemoryStore::open(&fixture.database, BASE_MS + 500).unwrap();
    assert_eq!(reopened.prepare_action_attempt_with_evidence(&preparation,&fixture.evidence).unwrap(),accepted);
    assert!(reopened.action_attempt_model_conversation(id,&fixture.evidence).unwrap().is_some());
    reopened.logical_integrity_report(&fixture.evidence).unwrap();
}

#[test]
fn late_loaded_normalization_is_bound_to_original_settings_and_survives_restart() {
    use local_ai_core::tool_interface::{NativeToolDecodeContext, decode_call};
    use local_ai_core::tool_owned_state::OwnedToolState;
    let (fixture, mut store) = Fixture::new();
    let worker = WorkerId::new(); let lease = WorkerLeaseId::new();
    Fixture::register(&mut store, worker, "late-decoded-call", BASE_MS + 10);
    store.claim_worker_lease(&fixture.claim(worker, lease, 0, BASE_MS + 100), &fixture.evidence).unwrap();
    fixture.start_plan_node(&mut store, BASE_MS + 200);
    let source = ToolDefinition {name:"process.job.start".into(), description:"Start job".into(), input_schema:json!({
        "type":"object","properties":{"argv":{"type":"array","items":{"type":"string"}},
        "environment":{"type":"object","additionalProperties":{"type":"string"}},"job_id":{"type":"string"}},
        "required":["argv","environment","job_id"],"additionalProperties":false})};
    let context = NativeToolDecodeContext {auto_thinking:true, readable_arguments:true,
        owned_tool_state:Some(OwnedToolState {workspace_revision:Sha256Digest::hash(b"frozen-workspace"),
            new_handle:"frozen-job-id".into(),open_handles:vec![],open_write_ids:None,resources:None}),
        ..NativeToolDecodeContext::default()};
    let intent = json!({"domain":"local-ai-cumulative-model-turn-intent-v1","settings":context});
    let raw = ToolCallProposal {call_id:MessageId::new(),name:source.name.clone(),
        arguments:json!({"argv":["true"],"environment":"{}","thinking":"high"})};
    let bound = decode_call(&context.project(&source).unwrap(),&raw).unwrap();
    assert_eq!(bound.arguments,json!({"argv":["true"],"environment":{},"job_id":"frozen-job-id"}));
    let (origin,settlement)=prepare_terminal_call_with_contract_and_intent(&fixture,&mut store,
        &bound,&raw,None,false,Some(vec![]),Some(&intent));
    store.settle_model_turn_terminal_result(&settlement,&fixture.evidence).unwrap();
    let id=ActionAttemptId::from_uuid(raw.call_id.as_uuid());
    fixture.commit_attempt_checkpoint(&mut store,worker,lease,id,BASE_MS+400,"unit:late-normalization");
    let mut preparation=fixture.attempt_preparation(&store,id,ActionId::from_uuid(raw.call_id.as_uuid()),BASE_MS+450);
    preparation.attempt.model_origin=Some(origin);
    preparation.attempt.tool_name.clone_from(&bound.name);preparation.attempt.catalog_revision=42;
    preparation.attempt.arguments_sha256=Sha256Digest::hash(&serde_json::to_vec(&bound.arguments).unwrap());
    preparation.attempt.input_schema_sha256=Sha256Digest::hash(&serde_json::to_vec(&source.input_schema).unwrap());
    let turn=store.bound_model_turn_by_id(origin.model_turn_id,&fixture.evidence).unwrap().unwrap();
    let a=&preparation.attempt;
    let proposal=json!({"version":1,"model_turn_id":origin.model_turn_id,"model_proposal":raw,
        "surface":{"catalog_revision":42,"catalog_integrity_sha256":turn.binding.catalog_integrity_sha256,
            "scope":{"task_id":a.task_id,"plan_id":a.plan_id,"plan_revision":a.plan_revision,
            "plan_integrity_sha256":a.plan_integrity_sha256,"node_id":a.node_id},
            "selected_tools":[raw.name],"automatic_loading":{"enabled":true,"owner_monitored":true,"capacity":1,
            "last_transition":{"call_id":raw.call_id,"tool":raw.name}}},
        "disposition":{"kind":"action_proposal","proposal":{"call_id":raw.call_id,"catalog_revision":42,
            "name":raw.name,"arguments":raw.arguments}}});
    let proof=AutomaticToolLoadBinding {version:2,kind:"automatic_tool_load_binding".into(),
        model_turn_id:origin.model_turn_id,raw_call:raw.clone(),bound_call:Some(bound.clone()),
        proposal_evidence_sha256:put_json(&fixture.evidence,&proposal),catalog_revision:42,
        catalog_integrity_sha256:turn.binding.catalog_integrity_sha256,input_schema_sha256:a.input_schema_sha256,
        decoding:Some(local_ai_memory::AutomaticToolCallDecoding {source_tool:source.clone(),
            turn_intent_json:serde_json::to_string(&intent).unwrap()})};
    assert!(proof.matches_proposal(&proposal));
    for mutation in 0..8 {
        let mut bad=proof.clone();
        match mutation {
            0 => bad.bound_call.as_mut().unwrap().arguments["job_id"]=json!("other-job"),
            1 => bad.bound_call.as_mut().unwrap().call_id=MessageId::new(),
            2 => bad.decoding.as_mut().unwrap().source_tool.input_schema["additionalProperties"]=json!(true),
            3 => bad.decoding.as_mut().unwrap().turn_intent_json.push(' '), // same JSON, different frozen bytes
            4 => bad.input_schema_sha256=Sha256Digest::hash(b"different-schema"),
            5 => bad.catalog_revision+=1,
            6 => bad.version=1, // legacy evidence must never authorize a transformation
            _ => bad.bound_call=None,
        }
        let mut altered=preparation.clone();
        altered.attempt.model_origin.as_mut().unwrap().controller_binding_evidence_sha256=Some(put_json(&fixture.evidence,&bad));
        assert!(store.prepare_action_attempt_with_evidence(&altered,&fixture.evidence).is_err(),"mutation {mutation}");
    }
    preparation.attempt.model_origin.as_mut().unwrap().controller_binding_evidence_sha256=Some(put_json(&fixture.evidence,&proof));
    let accepted=store.prepare_action_attempt_with_evidence(&preparation,&fixture.evidence).unwrap();
    drop(store);let mut reopened=MemoryStore::open(&fixture.database,BASE_MS+500).unwrap();
    assert_eq!(reopened.prepare_action_attempt_with_evidence(&preparation,&fixture.evidence).unwrap(),accepted);
    assert!(reopened.action_attempt_model_conversation(id,&fixture.evidence).unwrap().is_some());
    reopened.logical_integrity_report(&fixture.evidence).unwrap();
}
