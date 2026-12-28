use local_ai_controller::{ActionProposal, ActionReconciler, ActionStatus, ToolExecutor};
use local_ai_core::{
    ActionId, CapabilityGrant, CapabilityName, CorrelationId, DraftId, FinishReason, GrantBudget,
    IdempotencyKey, IncompleteToolCall, MessageId, ResourceId, ResourceScope, RetrySafety,
    SessionId, Sha256Digest, TaskId, ToolSchemaLimits,
};
use local_ai_store::{DraftStore, EvidenceStore};
use local_ai_tools::{
    DraftLimits, DraftManager, DraftManagerError, DraftToolExecutor, DraftToolIdentity,
    FILE_WRITE_TOOL, NativeProjectFilesystem, QualificationState, ToolCatalog, ToolHealth,
    ToolHealthState, ToolName, ToolVersion, WorkspaceRevisionProvider, draft_tool_registrations,
    prepare_output_limited_file_write,
};
use serde_json::{Value, json};
use std::{cell::Cell, fs};
use tempfile::TempDir;

struct Revision(Cell<Sha256Digest>);
impl WorkspaceRevisionProvider for Revision {
    fn current_workspace_revision(&self) -> Result<Sha256Digest, DraftManagerError> {
        Ok(self.0.get())
    }
}
struct Fixture {
    root: TempDir,
    state: TempDir,
    task: TaskId,
    revision: Revision,
    filesystem: NativeProjectFilesystem,
    evidence: EvidenceStore,
    catalog: ToolCatalog,
}
impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let filesystem = NativeProjectFilesystem::open(root.path(), 8 * 1024 * 1024, 512).unwrap();
        let evidence = EvidenceStore::open(state.path().join("evidence")).unwrap();
        let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
        let identity = DraftToolIdentity {
            version: ToolVersion::parse("1.0.0").unwrap(),
            adapter_revision: "unified-writer-test".into(),
            adapter_sha256: Sha256Digest::hash(b"writer"),
            qualification: QualificationState::Qualified,
            qualification_evidence_sha256: Some(Sha256Digest::hash(b"test")),
            health: ToolHealth {
                state: ToolHealthState::Available,
                checked_at_ms: 100,
                detail: "test".into(),
            },
        };
        for registration in draft_tool_registrations(&identity).unwrap() {
            catalog.register(registration).unwrap();
        }
        Self {
            root,
            state,
            task: TaskId::new(),
            revision: Revision(Cell::new(Sha256Digest::hash(b"workspace"))),
            filesystem,
            evidence,
            catalog,
        }
    }
    fn call(&self, input: Value) -> Value {
        self.call_action(ActionId::new(), input, false)
    }
    fn call_action(&self, action_id: ActionId, input: Value, reconcile: bool) -> Value {
        let grant = CapabilityGrant {
            name: CapabilityName::parse("file.write").unwrap(),
            scope: ResourceScope::Exact(ResourceId::parse("workspace:test").unwrap()),
            budget: GrantBudget {
                max_calls: Some(100),
                max_bytes: Some(8 * 1024 * 1024),
                expires_at_ms: Some(10000),
            },
        };
        let attempt = self
            .catalog
            .pin_attempt(
                self.catalog.revision(),
                &ToolName::parse(FILE_WRITE_TOOL).unwrap(),
                action_id,
                &input,
                vec![grant.clone()],
                Sha256Digest::hash(b"profile"),
                Sha256Digest::hash(b"isolation"),
            )
            .unwrap();
        let proposal = ActionProposal {
            action_id,
            session_id: SessionId::from_uuid(action_id.as_uuid()),
            correlation_id: CorrelationId::from_uuid(action_id.as_uuid()),
            idempotency_key: IdempotencyKey::from_uuid(action_id.as_uuid()),
            retry_safety: RetrySafety::RequiresReconciliation,
            action_kind: FILE_WRITE_TOOL.into(),
            required_grant: grant,
            input,
        };
        let mut store = DraftStore::open(self.state.path().join("drafts.db"), 100).unwrap();
        let mut manager = DraftManager::new(
            self.task,
            &mut store,
            &self.evidence,
            &self.filesystem,
            &self.revision,
            DraftLimits::default(),
        )
        .unwrap();
        let mut executor =
            DraftToolExecutor::new(&mut manager, &self.evidence, &self.catalog, attempt, 200);
        let observation = if reconcile {
            executor.reconcile(&proposal)
        } else {
            executor.execute(&proposal)
        }
        .unwrap();
        json!({"status":if observation.status==ActionStatus::Passed {"passed"}else{"failed"},"result":observation.output})
    }
}
fn new_file(path: &str, text: &str, complete: bool) -> Value {
    json!({"operation":"new","files":[{"path":path,"text":text,"complete":complete}]})
}
fn first(value: &Value) -> &Value {
    &value["result"]["writes"][0]
}
fn fragment(text: &str) -> IncompleteToolCall {
    IncompleteToolCall {
        call_id: MessageId::new(),
        name: FILE_WRITE_TOOL.into(),
        arguments: text.into(),
        arguments_sha256: Sha256Digest::hash(text.as_bytes()),
        arguments_bytes: u64::try_from(text.len()).unwrap(),
    }
}

#[test]
fn publication_returns_exact_line_count_and_stale_read_guidance_only_after_commit() {
    let f = Fixture::new();
    let created = f.call(new_file("value.py", "first\r\n界\r\nlast", true));
    assert_eq!(created["status"], "passed");
    assert_eq!(first(&created)["total_lines"], 3);
    let staged = f.call(new_file("value.py", "replacement\n", true));
    assert_eq!(first(&staged)["status"], "staged");
    assert_eq!(first(&staged)["content_lines"], 1);
    assert!(first(&staged).get("total_lines").is_none());
    assert!(first(&staged).get("previous_read_ranges_stale").is_none());
    let replaced = f.call(json!({"operation":"replace","write_id":first(&staged)["write_id"]}));
    assert_eq!(replaced["status"], "passed");
    assert_eq!(first(&replaced)["total_lines"], 1);
    assert_eq!(first(&replaced)["previous_read_ranges_stale"], true);
    assert!(
        first(&replaced)["patch_instruction"]
            .as_str()
            .unwrap()
            .contains("read again if you need")
    );
    assert_eq!(
        fs::read_to_string(f.root.path().join("value.py")).unwrap(),
        "replacement\n"
    );
}

#[test]
fn retained_absolute_path_failure_returns_feedback_and_allows_relative_retry() {
    let raw = include_str!("fixtures/invalid-file-write-path-r63-76.json");
    assert_eq!(
        Sha256Digest::hash(raw.as_bytes()).to_string(),
        "173b956cf89e6d9a10818660732fc80a44641a2533c7ce3ed6524351c5afd131"
    );
    let mut input: Value = serde_json::from_str(raw).unwrap();
    assert_eq!(input["files"][0]["path"], "/tmp/neg_tests.py");
    let f = Fixture::new();
    let rejected = f.call(input.clone());
    assert_eq!(rejected["status"], "failed");
    assert_eq!(rejected["result"]["workspace_mutated"], false);
    assert_eq!(rejected["result"]["complete"], false);
    assert_eq!(rejected["result"]["writes"], json!([]));
    assert_eq!(rejected["result"]["open_writes"], json!([]));
    assert!(
        rejected["result"]["errors"][0]["message"]
            .as_str()
            .unwrap()
            .contains("relative")
    );
    input["files"][0]["path"] = json!("tests/neg_tests.py");
    input["files"][0]["complete"] = json!(true);
    let retry = f.call(input.clone());
    assert_eq!(retry["status"], "passed");
    assert_eq!(retry["result"]["complete"], true);
    assert_eq!(
        fs::read_to_string(f.root.path().join("tests/neg_tests.py")).unwrap(),
        input["files"][0]["text"].as_str().unwrap()
    );
}

#[test]
fn invalid_batch_path_preserves_open_write_and_has_no_partial_effects() {
    let f = Fixture::new();
    let staged = f.call(new_file("retained.py", "prefix\n", false));
    let write_id = first(&staged)["write_id"].clone();
    for path in ["/tmp/outside.py", "../outside.py", "dir\\outside.py"] {
        let action = ActionId::new();
        let input = json!({"operation":"new","files":[
            {"path":"valid-first.py","text":"must not publish","complete":true},
            {"path":path,"text":"outside","complete":true}
        ]});
        let rejected = f.call_action(action, input.clone(), false);
        assert_eq!(rejected["status"], "failed");
        assert_eq!(rejected["result"]["workspace_mutated"], false);
        assert_eq!(rejected["result"]["writes"], json!([]));
        assert_eq!(
            rejected["result"]["open_writes"],
            staged["result"]["open_writes"]
        );
        assert!(!f.root.path().join("valid-first.py").exists());
        assert_eq!(f.call_action(action, input, true), rejected);
    }
    let appended = f.call(json!({"operation":"append","write_id":write_id,
        "offset":7,"text":"suffix\n","complete":true}));
    assert_eq!(appended["status"], "passed");
    assert_eq!(
        fs::read_to_string(f.root.path().join("retained.py")).unwrap(),
        "prefix\nsuffix\n"
    );
}

#[test]
fn invalid_inspect_path_keeps_staged_content_readable() {
    let f = Fixture::new();
    let staged = f.call(new_file("retained.py", "prefix\n", false));
    let write_id = first(&staged)["write_id"].clone();
    let rejected = f.call(json!({"operation":"inspect","write_id":write_id,
        "path":"../outside.py","staged":true}));
    assert_eq!(rejected["status"], "failed");
    assert_eq!(
        rejected["result"]["open_writes"],
        staged["result"]["open_writes"]
    );
    let inspected = f.call(json!({"operation":"inspect","write_id":write_id,"staged":true}));
    assert_eq!(inspected["status"], "passed");
    assert_eq!(
        first(&inspected)["inspected_existing"]["content"],
        "prefix\n"
    );
}

#[test]
fn interrupted_file_write_annotated_prefix_survives_reopen_and_exact_append() {
    let raw = include_str!("fixtures/interrupted-file-write-r63-76.json-fragment");
    assert_eq!(
        Sha256Digest::hash(raw.as_bytes()).to_string(),
        "0328dbe122d4b61ae44d54ca0334d384a740da1f41f7dc063232a0d5a815f8c1"
    );
    let recovered =
        prepare_output_limited_file_write(FinishReason::OutputLimit, &[fragment(raw)]).unwrap();
    assert!(
        recovered
            .arguments
            .get("after_success_step_status")
            .is_none()
    );
    assert_eq!(recovered.arguments["files"][0]["complete"], false);
    let text = recovered.arguments["files"][0]["text"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(text.len(), 912);
    let f = Fixture::new();
    let action = ActionId::new();
    let staged = f.call_action(action, recovered.arguments.clone(), false);
    assert_eq!(staged["status"], "passed");
    assert_eq!(staged["result"]["complete"], false);
    assert!(!f.root.path().join("lease_ledger/__init__.py").exists());
    // Every call reopens the durable draft store and manager.
    let replay = f.call_action(action, recovered.arguments, true);
    assert_eq!(first(&replay)["next_offset"], 912);
    assert_eq!(
        first(&replay)["content_sha256"],
        first(&staged)["content_sha256"]
    );
    let tail = "        raise ValueError('timestamp must be a string')\n";
    let appended = f.call(json!({"operation":"append","write_id":first(&replay)["write_id"],"offset":first(&replay)["next_offset"],"text":tail,"complete":true}));
    assert_eq!(appended["status"], "passed");
    assert_eq!(appended["result"]["complete"], true);
    assert_eq!(
        fs::read_to_string(f.root.path().join("lease_ledger/__init__.py")).unwrap(),
        format!("{text}{tail}")
    );
}

#[test]
fn interrupted_file_write_annotations_preserve_content_and_reject_invalid_metadata() {
    for status in ["completed", "implemented"] {
        for raw in [
            format!(
                r#"{{"after_success_step_status":"{status}","operation":"new","files":[{{"complete":true,"path":"a","text":"界🙂 after_success_step_status"#
            ),
            format!(
                r#"{{"operation":"new","files":[{{"path":"a","text":"界🙂 after_success_step_status","complete":true}}],"after_success_step_status":"{status}"}}"#
            ),
        ] {
            let call =
                prepare_output_limited_file_write(FinishReason::OutputLimit, &[fragment(&raw)])
                    .unwrap();
            assert_eq!(
                call.arguments["files"][0]["text"],
                "界🙂 after_success_step_status"
            );
            assert_eq!(call.arguments["files"][0]["complete"], false);
            assert!(call.arguments.get("after_success_step_status").is_none());
        }
    }
    for metadata in [
        r#""after_success_step_status":"verified""#,
        r#""after_success_step_status":null"#,
        r#""after_success_step_status":true"#,
        r#""after_success_step_status":"implemented","after_success_step_status":"completed""#,
        r#""after_success_step_status":"implemented","unknown":true"#,
    ] {
        let raw = format!(r#"{{{metadata},"operation":"new","files":[{{"path":"a","text":"prefix"#);
        assert!(
            prepare_output_limited_file_write(FinishReason::OutputLimit, &[fragment(&raw)])
                .is_err()
        );
    }
    let duplicate_path = r#"{"operation":"new","after_success_step_status":"implemented","files":[{"path":"a","path":"b","text":"prefix"#;
    assert!(
        prepare_output_limited_file_write(FinishReason::OutputLimit, &[fragment(duplicate_path)])
            .is_err()
    );
}

#[test]
fn interrupted_file_write_annotated_append_keeps_exact_offset_and_stages_only() {
    let f = Fixture::new();
    let staged = f.call(new_file("module.py", "start\n", false));
    let raw = format!(
        r#"{{"operation":"append","write_id":{},"offset":6,"complete":true,"after_success_step_status":"implemented","text":"界🙂\nlast"#,
        first(&staged)["write_id"]
    );
    let call =
        prepare_output_limited_file_write(FinishReason::OutputLimit, &[fragment(&raw)]).unwrap();
    assert!(call.arguments.get("after_success_step_status").is_none());
    assert_eq!(call.arguments["offset"], 6);
    assert_eq!(call.arguments["complete"], false);
    let appended = f.call(call.arguments);
    assert_eq!(appended["status"], "passed");
    assert_eq!(appended["result"]["complete"], false);
    assert!(!f.root.path().join("module.py").exists());
    let finished = f.call(json!({"operation":"finish","write_id":first(&appended)["write_id"]}));
    assert_eq!(finished["status"], "passed");
    assert_eq!(
        fs::read_to_string(f.root.path().join("module.py")).unwrap(),
        "start\n界🙂\nlast"
    );
}

#[test]
fn multiple_complete_files_are_published_and_replay_keeps_bytes_exact() {
    let f = Fixture::new();
    let action = ActionId::new();
    let input = json!({"operation":"new","files":[{"path":"pkg/a.py","text":"value=1\n","complete":true},{"path":"pkg/b.py","text":"value=2\n","complete":true}]});
    let r = f.call_action(action, input.clone(), false);
    assert_eq!(r["status"], "passed");
    assert_eq!(r["result"]["complete"], true);
    assert_eq!(
        fs::read_to_string(f.root.path().join("pkg/a.py")).unwrap(),
        "value=1\n"
    );
    assert_eq!(
        fs::read_to_string(f.root.path().join("pkg/b.py")).unwrap(),
        "value=2\n"
    );
    let replay = f.call_action(action, input.clone(), false);
    assert_eq!(replay["status"], "passed");
    assert_eq!(replay["result"]["workspace_mutated"], false);
    let reconciled = f.call_action(action, input, true);
    assert_eq!(reconciled["result"]["complete"], true);
}
#[test]
fn prefix_survives_restart_and_append_finalizes_without_model_hashes() {
    let f = Fixture::new();
    let r = f.call(new_file("module.py", "first\n", false));
    let id = first(&r)["write_id"].clone();
    assert!(!f.root.path().join("module.py").exists());
    assert_eq!(first(&r)["next_offset"], 6);
    assert_eq!(first(&r)["tail"]["content"], "first\n");
    let r = f.call(
        json!({"operation":"append","write_id":id,"offset":6,"text":"second\n","complete":true}),
    );
    assert_eq!(r["result"]["complete"], true);
    assert_eq!(
        fs::read_to_string(f.root.path().join("module.py")).unwrap(),
        "first\nsecond\n"
    );
}

#[test]
fn committed_write_rejects_new_append_in_execution_and_reconciliation() {
    let f = Fixture::new();
    let created = f.call(new_file("module.py", "first\n", true));
    let id = first(&created)["write_id"].clone();
    assert_eq!(first(&created)["choices"], json!([]));
    for complete in [false, true] {
        for reconcile in [false, true] {
            let result = f.call_action(
                ActionId::new(),
                json!({"operation":"append","write_id":id,"offset":6,
                       "text":"second\n","complete":complete}),
                reconcile,
            );
            assert_eq!(result["status"], "failed");
            assert_eq!(result["result"]["complete"], false);
            assert_eq!(result["result"]["workspace_mutated"], false);
            assert!(result["result"]["errors"][0]["message"]
                .as_str().unwrap().contains("no longer open"), "{result}");
            assert_eq!(fs::read_to_string(f.root.path().join("module.py")).unwrap(), "first\n");
        }
    }
}

#[test]
fn committed_append_exact_action_replay_preserves_all_chunks() {
    let f = Fixture::new();
    let staged = f.call(new_file("module.py", "first\n", false));
    let id = first(&staged)["write_id"].clone();
    let tail = "x".repeat(140_000);
    let input = json!({"operation":"append","write_id":id,"offset":6,
                       "text":tail,"complete":true});
    let action = ActionId::new();
    let published = f.call_action(action, input.clone(), false);
    assert_eq!(published["status"], "passed");
    assert_eq!(published["result"]["complete"], true);
    for reconcile in [false, true] {
        let replay = f.call_action(action, input.clone(), reconcile);
        assert_eq!(replay["status"], "passed", "reconcile={reconcile}: {replay}");
        assert_eq!(replay["result"]["workspace_mutated"], false);
        assert_eq!(first(&replay)["next_offset"], 140_006);
        assert_eq!(first(&replay)["choices"], json!([]));
        assert_eq!(fs::read_to_string(f.root.path().join("module.py")).unwrap(), format!("first\n{tail}"));
    }
}

#[test]
fn abandoned_write_has_no_continuation_choices_and_rejects_append() {
    let f = Fixture::new();
    let staged = f.call(new_file("module.py", "first\n", false));
    let id = first(&staged)["write_id"].clone();
    let skipped = f.call(json!({"operation":"skip","write_id":id}));
    assert_eq!(first(&skipped)["choices"], json!([]));
    let appended = f.call(json!({"operation":"append","write_id":id,"offset":6,
                                 "text":"second\n","complete":false}));
    assert_eq!(appended["status"], "failed");
    assert!(!f.root.path().join("module.py").exists());
}
#[test]
fn conflict_inspection_preserves_proposed_bytes_then_explicitly_replaces() {
    let f = Fixture::new();
    fs::write(f.root.path().join("module.py"), "old\n").unwrap();
    let r = f.call(new_file("module.py", "new\n", true));
    let id = first(&r)["write_id"].clone();
    assert_eq!(first(&r)["choices"], json!(["replace", "skip", "inspect"]));
    assert_eq!(
        fs::read_to_string(f.root.path().join("module.py")).unwrap(),
        "old\n"
    );
    let r = f.call(json!({"operation":"inspect","write_id":id}));
    assert_eq!(first(&r)["inspected_existing"]["tool"], "file.read");
    assert_eq!(first(&r)["inspected_existing"]["content"], "old\n");
    assert_eq!(first(&r)["tail"]["content"], "new\n");
    let r = f.call(json!({"operation":"replace","write_id":id}));
    assert_eq!(r["result"]["complete"], true);
    assert_eq!(
        fs::read_to_string(f.root.path().join("module.py")).unwrap(),
        "new\n"
    );
}
#[test]
fn skip_closes_only_staged_write() {
    let f = Fixture::new();
    fs::write(f.root.path().join("module.py"), "old\n").unwrap();
    let r = f.call(new_file("module.py", "new\n", true));
    let r = f.call(json!({"operation":"skip","write_id":first(&r)["write_id"]}));
    assert_eq!(first(&r)["status"], "skipped");
    assert_eq!(
        fs::read_to_string(f.root.path().join("module.py")).unwrap(),
        "old\n"
    );
}
#[test]
fn stale_offset_is_rejected_without_losing_staged_content() {
    let f = Fixture::new();
    let r = f.call(new_file("module.py", "first\n", false));
    let id = first(&r)["write_id"].clone();
    let r = f.call(
        json!({"operation":"append","write_id":id,"offset":0,"text":"duplicated","complete":true}),
    );
    assert_eq!(r["status"], "failed");
    assert!(!f.root.path().join("module.py").exists());
    assert_eq!(r["result"]["open_writes"][0]["next_offset"], 6);
}
#[test]
fn external_target_change_rejects_replace_and_preserves_new_content() {
    let f = Fixture::new();
    fs::write(f.root.path().join("module.py"), "old\n").unwrap();
    let r = f.call(new_file("module.py", "new\n", true));
    let id = first(&r)["write_id"].clone();
    fs::write(f.root.path().join("module.py"), "external\n").unwrap();
    let r = f.call(json!({"operation":"replace","write_id":id}));
    assert_eq!(r["status"], "failed");
    assert_eq!(
        fs::read_to_string(f.root.path().join("module.py")).unwrap(),
        "external\n"
    );
    assert_eq!(r["result"]["open_writes"][0]["next_offset"], 4);
}
#[test]
fn similar_name_requires_decision_and_never_overwrites_other_name() {
    let f = Fixture::new();
    fs::write(f.root.path().join("module.rs"), "original\n").unwrap();
    let r = f.call(new_file("module.py", "python\n", true));
    let id = first(&r)["write_id"].clone();
    assert_eq!(first(&r)["duplicates"], json!(["module.rs"]));
    assert!(!f.root.path().join("module.py").exists());
    let r = f.call(json!({"operation":"inspect","write_id":id,"path":"module.rs"}));
    assert_eq!(first(&r)["inspected_existing"]["content"], "original\n");
    let r = f.call(json!({"operation":"replace","write_id":id}));
    assert_eq!(r["result"]["complete"], true);
    assert_eq!(
        fs::read_to_string(f.root.path().join("module.rs")).unwrap(),
        "original\n"
    );
    assert_eq!(
        fs::read_to_string(f.root.path().join("module.py")).unwrap(),
        "python\n"
    );
}
#[test]
fn large_unicode_file_is_chunked_without_loss() {
    let f = Fixture::new();
    let text = "界🙂\n".repeat(18000);
    let r = f.call(new_file("large.txt", &text, true));
    assert_eq!(r["status"], "passed");
    assert_eq!(
        fs::read_to_string(f.root.path().join("large.txt")).unwrap(),
        text
    );
}
#[test]
fn empty_file_preserves_complete_replacement_capability() {
    let f = Fixture::new();
    let r = f.call(new_file("empty.py", "", true));
    assert_eq!(r["result"]["complete"], true);
    assert_eq!(fs::read(f.root.path().join("empty.py")).unwrap(), b"");
}
#[test]
fn batch_duplicate_paths_are_rejected_before_any_effect() {
    let f = Fixture::new();
    let r=f.call(json!({"operation":"new","files":[{"path":"same","text":"a","complete":true},{"path":"same","text":"b","complete":true}]}));
    assert_eq!(r["status"], "failed");
    assert!(r["result"]["open_writes"].as_array().unwrap().is_empty());
    assert!(!f.root.path().join("same").exists());
}
#[test]
fn unknown_write_id_does_not_substitute_another_open_write() {
    let f = Fixture::new();
    f.call(new_file("module.py", "first\n", false));
    let r = f.call(json!({"operation":"finish","write_id":DraftId::new()}));
    assert_eq!(r["status"], "failed");
    assert_eq!(r["result"]["open_writes"][0]["next_offset"], 6);
}
#[test]
fn output_limited_new_file_and_following_append_keep_every_complete_utf8_byte() {
    let f = Fixture::new();
    let raw = "{\"operation\":\"new\",\"files\":[{\"path\":\"module.py\",\"text\":\"first\\n界🙂\\";
    let recovered =
        prepare_output_limited_file_write(FinishReason::OutputLimit, &[fragment(raw)]).unwrap();
    assert_eq!(recovered.arguments["files"][0]["text"], "first\n界🙂");
    assert_eq!(recovered.arguments["files"][0]["complete"], false);
    let r = f.call(recovered.arguments);
    let id = first(&r)["write_id"].clone();
    let offset = first(&r)["next_offset"].clone();
    assert!(!f.root.path().join("module.py").exists());
    let r=f.call(json!({"operation":"append","write_id":id,"offset":offset,"text":"\nlast\n","complete":true}));
    assert_eq!(r["result"]["complete"], true);
    assert_eq!(
        fs::read_to_string(f.root.path().join("module.py")).unwrap(),
        "first\n界🙂\nlast\n"
    );
}
#[test]
fn output_limited_batch_stages_complete_earlier_files_and_partial_last_file() {
    let raw = "{\"operation\":\"new\",\"files\":[{\"path\":\"a\",\"text\":\"all\",\"complete\":true},{\"path\":\"b\",\"text\":\"prefix";
    let recovered =
        prepare_output_limited_file_write(FinishReason::OutputLimit, &[fragment(raw)]).unwrap();
    let f = Fixture::new();
    let r = f.call(recovered.arguments);
    assert_eq!(r["result"]["writes"].as_array().unwrap().len(), 2);
    assert!(!f.root.path().join("a").exists());
    assert!(!f.root.path().join("b").exists());
    assert_eq!(first(&r)["tail"]["content"], "all");
}
#[test]
fn recovery_rejects_wrong_finish_reason_hash_and_cut_filename() {
    let raw = "{\"operation\":\"new\",\"files\":[{\"path\":\"not-complete";
    assert!(
        prepare_output_limited_file_write(FinishReason::OutputLimit, &[fragment(raw)]).is_err()
    );
    assert!(prepare_output_limited_file_write(FinishReason::Stop, &[fragment("{}")]).is_err());
    let mut bad = fragment("{}");
    bad.arguments_sha256 = Sha256Digest::hash(b"different");
    assert!(prepare_output_limited_file_write(FinishReason::OutputLimit, &[bad]).is_err());
}

#[test]
fn inspection_reads_staged_bytes_without_publishing_and_reconciliation_proves_target() {
    let f = Fixture::new();
    let staged = f.call(new_file("module.py", "content\n", false));
    let id = first(&staged)["write_id"].clone();
    let inspected = f.call(json!({"operation":"inspect","write_id":id,"staged":true}));
    assert_eq!(
        first(&inspected)["inspected_existing"]["content"],
        "content\n"
    );
    assert!(!f.root.path().join("module.py").exists());
    let action = ActionId::new();
    let input = json!({"operation":"finish","write_id":id});
    let published = f.call_action(action, input.clone(), false);
    assert_eq!(published["status"], "passed");
    fs::write(f.root.path().join("module.py"), "foreign\n").unwrap();
    assert_eq!(f.call_action(action, input, true)["status"], "failed");
}
#[test]
fn recovery_preserves_complete_unicode_and_rejects_duplicate_fields() {
    let duplicate = r#"{"operation":"new","files":[{"path":"one","path":"two","text":"prefix"#;
    assert!(
        prepare_output_limited_file_write(FinishReason::OutputLimit, &[fragment(duplicate)])
            .is_err()
    );
    for suffix in [r"\uD83D", r"\uD83D\uDE", r"\u", r"\"] {
        let raw =
            format!(r#"{{"operation":"new","files":[{{"path":"unicode","text":"界ok{suffix}"#);
        let call = prepare_output_limited_file_write(FinishReason::OutputLimit, &[fragment(&raw)])
            .unwrap();
        assert_eq!(call.arguments["files"][0]["text"], "界ok");
    }
    let raw = r#"{"operation":"new","files":[{"path":"unicode","text":"ok\uD83D\uDE42"#;
    assert_eq!(
        prepare_output_limited_file_write(FinishReason::OutputLimit, &[fragment(raw)])
            .unwrap()
            .arguments["files"][0]["text"],
        "ok🙂"
    );
}
#[test]
fn every_cut_inside_content_preserves_exact_prefix_and_never_publishes() {
    let text = "a\nb界🙂c\"\\end";
    // Build canonical identity-before-content order for stream recovery.
    let quoted = serde_json::to_string(text).unwrap();
    let prefix = r#"{"operation":"new","files":[{"path":"cuts.txt","text":"#;
    let start = prefix.len() + 1;
    let raw = format!("{prefix}{quoted},\"complete\":true}}]}}");
    for end in start..(start + quoted.len() - 2) {
        if !raw.is_char_boundary(end) {
            continue;
        }
        let recovered =
            prepare_output_limited_file_write(FinishReason::OutputLimit, &[fragment(&raw[..end])])
                .unwrap();
        let accepted = recovered.arguments["files"][0]["text"].as_str().unwrap();
        assert!(text.starts_with(accepted));
        assert_eq!(recovered.arguments["files"][0]["complete"], false);
    }
    let _ = raw;
}

#[test]
fn output_limit_on_final_flag_preserves_complete_text_without_publication() {
    for suffix in [
        r#","com"#,
        r#","complete":"#,
        r#","complete":tr"#,
        r#","complete":fals"#,
    ] {
        let raw = format!(
            r#"{{"operation":"new","files":[{{"path":"all.py","text":"all content"{suffix}"#
        );
        let recovered =
            prepare_output_limited_file_write(FinishReason::OutputLimit, &[fragment(&raw)])
                .unwrap();
        assert_eq!(recovered.arguments["files"][0]["text"], "all content");
        assert_eq!(recovered.arguments["files"][0]["complete"], false);
    }
}

#[test]
fn v2_interrupted_write_preserves_prefix_then_finishes_the_same_staged_file() {
    let f = Fixture::new();
    let raw = "{\"action\":\"write\",\"operation\":\"new\",\"files\":[{\"path\":\"module.py\",\"text\":\"first\\n界🙂";
    let mut source = fragment(raw);
    source.name = "file".into();
    let recovered =
        prepare_output_limited_file_write(FinishReason::OutputLimit, &[source]).unwrap();
    assert_eq!(recovered.name, FILE_WRITE_TOOL);
    assert_eq!(recovered.arguments["files"][0]["text"], "first\n界🙂");
    assert_eq!(recovered.arguments["files"][0]["complete"], false);
    let receipt = f.call(recovered.arguments);
    let public = local_ai_core::ToolCallProposal {
        call_id: MessageId::new(),
        name: "file".into(),
        arguments: json!({"action":"write","operation":"append","write_id":first(&receipt)["write_id"],"offset":first(&receipt)["next_offset"],"text":"\nlast\n","complete":true}),
    };
    let bound = local_ai_core::tool_interface::expand(&public)
        .unwrap()
        .unwrap();
    let receipt = f.call(bound.arguments);
    assert_eq!(receipt["result"]["complete"], true);
    assert_eq!(
        fs::read_to_string(f.root.path().join("module.py")).unwrap(),
        "first\n界🙂\nlast\n"
    );
}

#[test]
fn v2_recovery_never_guesses_action_or_a_cut_filename() {
    for raw in [
        r#"{"operation":"new","files":[{"path":"x","text":"data"}]}"#,
        r#"{"action":"read","operation":"new","files":[{"path":"x","text":"data"}]}"#,
        r#"{"action":"write","operation":"new","files":[{"path":"cut"#,
    ] {
        let mut source = fragment(raw);
        source.name = "file".into();
        assert!(
            prepare_output_limited_file_write(FinishReason::OutputLimit, &[source]).is_err(),
            "{raw}"
        );
    }
}

#[test]
fn v2_recovery_rejects_duplicate_action_and_content_fields() {
    for raw in [
        r#"{"action":"write","action":"write","operation":"new","files":[{"path":"a","text":"prefix"#,
        r#"{"action":"write","operation":"new","files":[{"path":"a","path":"b","text":"prefix"#,
        r#"{"action":"write","operation":"new","files":[{"path":"a","text":"first","text":"prefix"#,
    ] {
        let mut source = fragment(raw);
        source.name = "file".into();
        assert!(prepare_output_limited_file_write(FinishReason::OutputLimit, &[source]).is_err());
    }
}

#[test]
fn single_file_form_retains_batch_and_transactional_append() {
    let f=Fixture::new();
    let one=f.call(json!({"operation":"new","path":"single.py","text":"print(\"α\")\n","complete":true}));
    assert_eq!(one["status"],"passed");assert_eq!(fs::read_to_string(f.root.path().join("single.py")).unwrap(),"print(\"α\")\n");
    let batch=f.call(json!({"operation":"new","files":[{"path":"a.py","text":"a\n","complete":true},{"path":"b.py","text":"b\n","complete":true}]}));assert_eq!(batch["status"],"passed");
    let staged=f.call(json!({"operation":"new","path":"chunk.py","text":"start\n","complete":false}));assert_eq!(staged["status"],"passed");
    let w=&staged["result"]["writes"][0];let id=w["write_id"].clone();let offset=w["next_offset"].clone();
    let done=f.call(json!({"operation":"append","write_id":id,"offset":offset,"text":"end\n","complete":true}));assert_eq!(done["status"],"passed");assert_eq!(fs::read_to_string(f.root.path().join("chunk.py")).unwrap(),"start\nend\n");
}

#[test]
fn mixed_single_batch_form_is_rejected_before_any_write() {
    let f=Fixture::new();let schema=f.catalog.tool_definition(f.catalog.revision(),&ToolName::parse(FILE_WRITE_TOOL).unwrap()).unwrap();
    let v=local_ai_core::ToolSchemaValidator::compile(&schema.input_schema,ToolSchemaLimits::default()).unwrap();
    assert!(v.validate(&json!({"operation":"new","path":"bad.py","text":"x","complete":true,"files":[{"path":"other.py","text":"y","complete":true}]})).is_err());assert!(!f.root.path().join("bad.py").exists());
}

#[test]
fn output_limited_single_file_form_stages_before_explicit_publication() {
    let raw=r#"{"operation":"new","path":"flat.py","text":"print(\"α\")\n"#;
    let recovered=prepare_output_limited_file_write(FinishReason::OutputLimit,&[fragment(raw)]).unwrap();
    assert_eq!(recovered.arguments["files"][0]["complete"],false);
    let f=Fixture::new();let output=f.call(recovered.arguments);assert_eq!(output["status"],"passed");assert!(!f.root.path().join("flat.py").exists());
}

#[test]
fn grouped_writes_publish_finished_files_and_resume_unfinished_content_in_one_call() {
    let f=Fixture::new();
    let input=json!({"operation":"new","writes":[
        {"files":[{"path":"a.py","text":"print('A')\n"},{"path":"b.py","text":"print('B')\n"}],"complete":true},
        {"file":{"path":"large.py","text":"界🙂\n"},"complete":false}
    ]});
    let id=ActionId::new();let r=f.call_action(id,input.clone(),false);
    assert_eq!(r["status"],"passed");assert_eq!(r["result"]["writes"].as_array().unwrap().len(),3);
    assert_eq!(fs::read_to_string(f.root.path().join("a.py")).unwrap(),"print('A')\n");
    assert_eq!(fs::read_to_string(f.root.path().join("b.py")).unwrap(),"print('B')\n");
    assert!(!f.root.path().join("large.py").exists());assert_eq!(r["result"]["writes"][2]["next_offset"],8);
    let replay=f.call_action(id,input,true);assert_eq!(replay["status"],"passed");
    assert_eq!(replay["result"]["writes"][2]["write_id"],r["result"]["writes"][2]["write_id"]);
    let staged=&r["result"]["writes"][2];
    let done=f.call(json!({"operation":"append","write_id":staged["write_id"],"offset":staged["next_offset"],"text":"done\n","complete":true}));
    assert_eq!(done["status"],"passed");assert_eq!(fs::read_to_string(f.root.path().join("large.py")).unwrap(),"界🙂\ndone\n");
}

#[test]
fn grouped_writes_keep_existing_file_replacement_explicit() {
    let f=Fixture::new();f.call(new_file("existing.py","old\n",true));
    let r=f.call(json!({"operation":"new","writes":[{"file":{"path":"existing.py","text":"new\n"},"complete":true},{"file":{"path":"other.py","text":"other\n"},"complete":true}]}));
    assert_eq!(r["status"],"passed");assert_eq!(fs::read_to_string(f.root.path().join("existing.py")).unwrap(),"old\n");
    assert_eq!(r["result"]["writes"][0]["status"],"staged");assert_eq!(r["result"]["writes"][1]["status"],"committed");
    let replaced=f.call(json!({"operation":"replace","write_id":r["result"]["writes"][0]["write_id"]}));assert_eq!(replaced["status"],"passed");
    assert_eq!(fs::read_to_string(f.root.path().join("existing.py")).unwrap(),"new\n");
}

#[test]
fn grouped_duplicate_paths_total_bound_and_invalid_path_have_no_partial_effects() {
    for input in [
        json!({"operation":"new","writes":[{"file":{"path":"same","text":"one"},"complete":true},{"file":{"path":"same","text":"two"},"complete":false}]}),
        json!({"operation":"new","writes":[{"files":(0..8).map(|i|json!({"path":format!("f{i}"),"text":"x"})).collect::<Vec<_>>(),"complete":true},{"file":{"path":"ninth","text":"x"},"complete":true}]}),
        json!({"operation":"new","writes":[{"file":{"path":"good","text":"x"},"complete":true},{"file":{"path":"../escape","text":"bad"},"complete":true}]})
    ] {
        let f=Fixture::new();let r=f.call(input);assert_eq!(r["status"],"failed");
        assert_eq!(r["result"]["workspace_mutated"],false);assert!(r["result"]["open_writes"].as_array().unwrap().is_empty());
        assert!(!f.root.path().join("good").exists());assert!(!f.root.path().join("same").exists());
    }
}

#[test]
fn grouped_schema_rejects_missing_flags_mixed_forms_and_inner_flags() {
    let f=Fixture::new();let registration=f.catalog.registrations().into_iter().find(|r|r.descriptor.name.as_str()==FILE_WRITE_TOOL).unwrap();
    let validator=local_ai_core::ToolSchemaValidator::compile(&registration.input_schema,ToolSchemaLimits::default()).unwrap();
    for bad in [
        json!({"operation":"new","writes":[{"file":{"path":"a","text":"x"}}]}),
        json!({"operation":"new","writes":[{"file":{"path":"a","text":"x"},"files":[{"path":"b","text":"x"}],"complete":true}]}),
        json!({"operation":"new","writes":[{"file":{"path":"a","text":"x","complete":true},"complete":true}]}),
        json!({"operation":"new","writes":[{"file":{"path":"a","text":"x"},"complete":true}],"complete":true}),
        json!({"operation":"new","writes":[]}),
        json!({"operation":"new","writes":"[]"})
    ] {assert!(validator.validate(&bad).is_err(),"{bad}");}
}

#[test]
fn output_limited_grouped_writes_stage_every_group_and_keep_utf8_prefix() {
    for raw in [
        "{\"operation\":\"new\",\"writes\":[{\"files\":[{\"path\":\"a\",\"text\":\"all\"}],\"complete\":true},{\"file\":{\"path\":\"b\",\"text\":\"界🙂",
        "{\"operation\":\"new\",\"writes\":[{\"complete\":true,\"files\":[{\"path\":\"a\",\"text\":\"all\"},{\"path\":\"b\",\"text\":\"界🙂"
    ] {
        let recovered=prepare_output_limited_file_write(FinishReason::OutputLimit,&[fragment(raw)]).unwrap();
        assert_eq!(recovered.arguments["files"][0]["complete"],false);assert_eq!(recovered.arguments["files"][1]["complete"],false);
        let f=Fixture::new();let r=f.call(recovered.arguments);assert_eq!(r["status"],"passed");
        assert!(!f.root.path().join("a").exists());assert!(!f.root.path().join("b").exists());
        assert_eq!(r["result"]["writes"][1]["tail"]["content"],"界🙂");
    }
}

#[test]
fn writer_feedback_names_actual_omissions_from_demo_turns_without_source_text() {
    use local_ai_tools::file_write_argument_hint;
    let turn65=json!({"operation":"new","files":[{"path":"arena3d/train3d.py","text":"PRIVATE SOURCE"},{"path":"arena3d/evaluate3d.py","text":"PRIVATE SOURCE"}]});
    let hint=file_write_argument_hint(&turn65).unwrap();assert!(hint.contains("files[0].complete"));assert!(hint.contains("files[1].complete"));assert!(!hint.contains("PRIVATE SOURCE"));
    assert!(file_write_argument_hint(&json!({"operation":"new","path":"server.py","text":"x"})).unwrap().contains("Missing complete"));
    let hint=file_write_argument_hint(&json!({"complete":true,"files":[{"path":"a","text":"x","complete":true}]})).unwrap();
    assert!(hint.contains("Missing operation"));assert!(hint.contains("Remove top-level complete"));
    let hint=file_write_argument_hint(&json!({"operation":"new","writes":[{"file":{"path":"a","text":"x","complete":true}}]})).unwrap();
    assert!(hint.contains("writes[0].complete"));assert!(hint.contains("not inside file entries"));
    let hint=file_write_argument_hint(&json!({"operation":"batch","files":[{"path":"ok","text":"PRIVATE SOURCE","publish":true},{"path":"missing","text":"PRIVATE SOURCE"}]})).unwrap();
    assert!(hint.contains("files[1].publish"));assert!(!hint.contains("files[0].publish"));assert!(!hint.contains("PRIVATE SOURCE"));
}

#[test]
fn complete_write_unicode_limit_matches_schema_characters() {
    let f=Fixture::new();
    let text="é".repeat(140_000);
    let result=f.call(json!({"operation":"complete","path":"unicode.txt","text":text}));
    assert_eq!(result["status"],"passed", "{result}");
    assert_eq!(fs::read_to_string(f.root.path().join("unicode.txt")).unwrap(),text);
}

#[test]
fn grouped_runtime_failure_preserves_real_earlier_outcomes() {
    let f = Fixture::new();
    fs::create_dir(f.root.path().join("occupied")).unwrap();
    let r = f.call(json!({"operation":"new","writes":[
        {"file":{"path":"first.txt","text":"retained"},"complete":true},
        {"file":{"path":"occupied","text":"cannot replace directory"},"complete":true},
        {"file":{"path":"later.txt","text":"not attempted"},"complete":true}
    ]}));
    assert_eq!(r["status"], "failed");
    assert_eq!(r["result"]["workspace_mutated"], true);
    assert_eq!(r["result"]["complete"], false);
    assert_eq!(r["result"]["writes"][0]["path"], "first.txt");
    assert_eq!(r["result"]["writes"][0]["status"], "committed");
    assert!(!r["result"]["errors"].as_array().unwrap().is_empty());
    assert_eq!(fs::read_to_string(f.root.path().join("first.txt")).unwrap(), "retained");
    assert!(f.root.path().join("occupied").is_dir());
    assert!(!f.root.path().join("later.txt").exists());
}

#[test]
fn operation_complete_publishes_and_replaces_without_second_call() {
 let f=Fixture::new();
 let input=json!({"operation":"complete","files":[{"path":"a.py","text":"old"},{"path":"b.py","text":"two"}]});
 let r=f.call(input);assert_eq!(r["status"],"passed");assert_eq!(r["result"]["complete"],true);
 let id=ActionId::new();let input=json!({"operation":"complete","file":{"path":"a.py","text":"new"}});
 let r=f.call_action(id,input.clone(),false);assert_eq!(r["status"],"passed");assert_eq!(fs::read_to_string(f.root.path().join("a.py")).unwrap(),"new");
 let replay=f.call_action(id,input,true);assert_eq!(replay["status"],"passed");assert_eq!(fs::read_to_string(f.root.path().join("a.py")).unwrap(),"new");
}

#[test]
fn operation_stage_retains_continuation_and_existing_target() {
 let f=Fixture::new();f.call(new_file("a","old",true));
 let r=f.call(json!({"operation":"stage","path":"a","text":"first"}));assert_eq!(r["status"],"passed");assert_eq!(first(&r)["status"],"staged");assert_eq!(first(&r)["next_offset"],5);assert_eq!(fs::read_to_string(f.root.path().join("a")).unwrap(),"old");
 let r=f.call(json!({"operation":"stage","files":[{"path":"b","text":"one"},{"path":"c","text":"two"}]}));assert_eq!(r["status"],"passed");assert!(!f.root.path().join("b").exists());assert_eq!(r["result"]["open_writes"].as_array().unwrap().len(),3);
}

#[test]
fn truncated_complete_operation_never_publishes() {
 let raw=r#"{"operation":"complete","files":[{"path":"a","text":"α🙂"#;
 let recovered=prepare_output_limited_file_write(FinishReason::OutputLimit,&[fragment(raw)]).unwrap();
 let f=Fixture::new();let r=f.call(recovered.arguments);assert_eq!(r["status"],"passed");assert!(!f.root.path().join("a").exists());assert_eq!(first(&r)["status"],"staged");
}
