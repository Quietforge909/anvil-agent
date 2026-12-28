use super::*;
use local_ai_memory::ActionAttemptPreparation;

fn writer_attempt(
    fixture: &Fixture,
    store: &mut MemoryStore,
    worker_id: WorkerId,
    lease_id: WorkerLeaseId,
    call: &ToolCallProposal,
    origin: ActionAttemptModelOrigin,
    settlement: &ModelTurnTerminalSettlement,
) -> ActionAttemptPreparation {
    store
        .settle_model_turn_terminal_result(settlement, &fixture.evidence)
        .unwrap();
    let attempt_id = ActionAttemptId::from_uuid(call.call_id.as_uuid());
    fixture.commit_attempt_checkpoint(
        store,
        worker_id,
        lease_id,
        attempt_id,
        BASE_MS + 400,
        "unit:writer-model-origin",
    );
    let mut preparation = fixture.attempt_preparation(
        store,
        attempt_id,
        ActionId::from_uuid(call.call_id.as_uuid()),
        BASE_MS + 450,
    );
    preparation.attempt.model_origin = Some(origin);
    preparation.attempt.tool_name.clone_from(&call.name);
    preparation.attempt.catalog_revision = 42;
    preparation.attempt.arguments_sha256 =
        Sha256Digest::hash(&serde_json::to_vec(&call.arguments).unwrap());
    preparation
}

fn writer_fixture() -> (Fixture, MemoryStore, WorkerId, WorkerLeaseId) {
    let (fixture, mut store) = Fixture::new();
    let worker_id = WorkerId::new();
    let lease_id = WorkerLeaseId::new();
    Fixture::register(&mut store, worker_id, "writer-origin-worker", BASE_MS + 10);
    store
        .claim_worker_lease(
            &fixture.claim(worker_id, lease_id, 0, BASE_MS + 100),
            &fixture.evidence,
        )
        .unwrap();
    fixture.start_plan_node(&mut store, BASE_MS + 200);
    (fixture, store, worker_id, lease_id)
}

#[test]
fn file_write_union_after_success_origin_survives_restart_and_rejects_missing_exposure() {
    // This is the exact seven-operation model definition retained at the live
    // R63.76 turn whose controller binding the old memory validator rejected.
    let original: ToolDefinition = serde_json::from_str(include_str!(
        "fixtures/file-write-r63-76-model-definition.json"
    ))
    .unwrap();
    for (variant, accepted) in [
        ("oneOf", true),
        ("anyOf", true),
        ("object", true),
        ("missing_branch_annotation", false),
        ("empty_union", false),
        ("missing_plan_control", false),
    ] {
        let (fixture, mut store, worker_id, lease_id) = writer_fixture();
        let mut writer = original.clone();
        match variant {
            "anyOf" => {
                let branches = writer.input_schema.as_object_mut().unwrap().remove("oneOf");
                writer.input_schema["anyOf"] = branches.unwrap();
            }
            "object" => writer.input_schema = writer.input_schema["oneOf"][0].clone(),
            "missing_branch_annotation" => {
                writer.input_schema["oneOf"][0]["properties"]
                    .as_object_mut()
                    .unwrap()
                    .remove("after_success_step_status");
            }
            "empty_union" => writer.input_schema["oneOf"] = serde_json::json!([]),
            _ => {}
        }
        let mut tools = vec![writer];
        if variant != "missing_plan_control" {
            tools.push(ToolDefinition {
                name: "plan.update".into(),
                description: "Result-gated execution step update".into(),
                input_schema: serde_json::json!({"type": "object"}),
            });
        }
        let call = ToolCallProposal {
            call_id: MessageId::new(),
            name: "file.write".into(),
            arguments: serde_json::json!({
                "operation": "new",
                "files": [{"path": "lease_ledger/__init__.py", "text": "from .cli import main\n", "complete": true}],
            }),
        };
        let mut raw_call = call.clone();
        raw_call.arguments["after_success_step_status"] = serde_json::json!("implemented");
        let (origin, settlement) = prepare_terminal_call_with_contract(
            &fixture,
            &mut store,
            &call,
            &raw_call,
            None,
            true,
            Some(tools),
        );
        let preparation = writer_attempt(
            &fixture,
            &mut store,
            worker_id,
            lease_id,
            &call,
            origin,
            &settlement,
        );
        let result = store.prepare_action_attempt_with_evidence(&preparation, &fixture.evidence);
        if accepted {
            let prepared = result.unwrap_or_else(|error| panic!("{variant}: {error}"));
            drop(store);
            store = MemoryStore::open(&fixture.database, BASE_MS + 500).unwrap();
            assert_eq!(
                store
                    .prepare_action_attempt_with_evidence(&preparation, &fixture.evidence)
                    .unwrap(),
                prepared
            );
            store
                .action_attempt_model_conversation(
                    preparation.attempt.attempt_id,
                    &fixture.evidence,
                )
                .unwrap()
                .unwrap();
        } else {
            assert!(
                matches!(result, Err(MemoryStoreError::IntegrityMismatch)),
                "{variant}"
            );
        }
        store.logical_integrity_report(&fixture.evidence).unwrap();
    }
}

#[test]
fn output_limited_file_write_origin_uses_retained_contract_across_restart() {
    for (operation, variant, accepted) in [
        ("new", "staged", true),
        ("append", "staged", true),
        ("stage_new", "staged", true),
        ("stage_append", "staged", true),
        ("stage_new", "changed_hash", false),
        ("stage_new", "annotation", false),
        ("new", "annotation", false),
        ("append", "wrong_kind", false),
    ] {
        let (fixture, mut store, worker_id, lease_id) = writer_fixture();
        let complete = false;
        let mut call = ToolCallProposal {
            call_id: MessageId::new(),
            name: "file.write".into(),
            arguments: if matches!(operation, "new" | "stage_new") {
                serde_json::json!({
                    "operation": if operation == "new" {"new"} else {"stage"},
                    "files": [{"path": "lease_ledger/core.py", "text": "retained line\n"}],
                })
            } else {
                serde_json::json!({
                    "operation": if operation == "append" {"append"} else {"stage"}, "write_id": MessageId::new(),
                    "offset": 912, "text": "retained line\n",
                })
            },
        };
        if operation == "new" { call.arguments["files"][0]["complete"] = complete.into(); }
        if operation == "append" { call.arguments["complete"] = complete.into(); }
        if variant == "annotation" {
            call.arguments["after_success_step_status"] = serde_json::json!("implemented");
        }
        let incomplete = if matches!(operation, "new" | "stage_new") {
            r#"{"operation":"new","after_success_step_status":"implemented","files":[{"path":"lease_ledger/core.py","text":"retained line\n"#.to_owned()
        } else {
            format!(
                r#"{{"operation":"append","write_id":{},"offset":912,"text":"retained line\n"#,
                call.arguments["write_id"]
            )
        };
        let (mut origin, settlement) =
            prepare_terminal_call_inner(&fixture, &mut store, &call, Some(&incomplete));
        if variant == "wrong_kind" {
            origin.output_limited_recovery_evidence_sha256 = Some(put_json(
                &fixture.evidence,
                &serde_json::json!({
                    "version": 1, "kind": "output_limited_draft_append_recovery",
                    "model_turn_id": origin.model_turn_id, "call_id": call.call_id,
                    "source_arguments_sha256": Sha256Digest::hash(incomplete.as_bytes()),
                    "source_arguments_bytes": incomplete.len(), "recovered_call": call,
                }),
            ));
        }
        let mut preparation = writer_attempt(
            &fixture,
            &mut store,
            worker_id,
            lease_id,
            &call,
            origin,
            &settlement,
        );
        if variant == "changed_hash" {
            preparation.attempt.arguments_sha256 = Sha256Digest::hash(b"changed recovered content");
        }
        let result = store.prepare_action_attempt_with_evidence(&preparation, &fixture.evidence);
        if accepted {
            let prepared = result.unwrap_or_else(|error| panic!("{operation}/{variant}: {error}"));
            drop(store);
            store = MemoryStore::open(&fixture.database, BASE_MS + 500).unwrap();
            assert_eq!(
                store
                    .prepare_action_attempt_with_evidence(&preparation, &fixture.evidence)
                    .unwrap(),
                prepared
            );
            store
                .action_attempt_model_conversation(
                    preparation.attempt.attempt_id,
                    &fixture.evidence,
                )
                .unwrap()
                .unwrap();
        } else {
            assert!(
                matches!(result, Err(MemoryStoreError::IntegrityMismatch)),
                "{variant}"
            );
        }
        store.logical_integrity_report(&fixture.evidence).unwrap();
    }
}
