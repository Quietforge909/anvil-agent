use super::*;
use local_ai_tools::FILE_PATCH_TOOL;
use std::fmt::Write as _;

const AT: &str = "2026-09-26T14:00:00Z";

#[test]
fn empty_existing_file_accepts_explicit_line_one_insertion() {
    for mode in ["insert_before", "insert_after"] {
        let mut f = Fixture::new("", &json!([]));
        f.ranges(&json!([{"start_line":1,"mode":mode,"new_lines":["first", "second"]}]));
        let result = f.execute();
        assert_eq!(result.observation.status, ActionStatus::Passed, "{:?}", result.observation.output);
        assert_eq!(f.text(), "first\nsecond\n");
        let ticket = f.project_catalog.load_mutation_ticket(f.proposal.action_id).unwrap().unwrap();
        assert_eq!(ticket.prior_path_sha256, Some(Sha256Digest::hash(b"")));
        assert_eq!(ticket.prior_path_bytes, Some(0));
    }
}

#[test]
fn empty_existing_file_rejects_invalid_or_overlapping_insertions_atomically() {
    for ranges in [
        json!([{"start_line":2,"mode":"insert_after","new_lines":["bad"]}]),
        json!([{"start_line":1,"end_line":2,"mode":"insert_before","new_lines":["bad"]}]),
        json!([{"start_line":1,"new_lines":["bad"]}]),
        json!([{"start_line":1,"mode":"insert_after","new_lines":[]}]),
        json!([{"start_line":1,"mode":"insert_before","new_lines":["one"]},
               {"start_line":1,"mode":"insert_after","new_lines":["two"]}]),
        json!([{"start_line":1,"mode":"insert_after","new_lines":["good"]},
               {"start_line":2,"mode":"insert_after","new_lines":["bad"]}]),
    ] {
        let mut f = Fixture::new("", &json!([]));
        f.ranges(&ranges);
        let result = f.execute();
        assert_eq!(result.observation.status, ActionStatus::Failed, "{:?}", result.observation.output);
        assert_eq!(f.text(), "");
        assert!(f.project_catalog.load_mutation_ticket(f.proposal.action_id).unwrap().is_none());
    }
}

#[test]
fn range_patch_unicode_limit_matches_schema_characters() {
    let replacement="é".repeat(9_000);
    let mut f=Fixture::new("original\n",&json!([]));
    f.ranges(&json!([{"start_line":1,"new_lines":[replacement]}]));
    let result=f.execute();
    assert_eq!(result.observation.status,ActionStatus::Passed,"{:?}",result.observation.output);
    assert_eq!(fs::read_to_string(f.project.path().join("value.py")).unwrap(),format!("{replacement}\n"));
}

#[test]
fn missing_patch_target_returns_creation_guidance_without_preparing_a_mutation() {
    for exact_text in [false, true] {
        let mut f = Fixture::new("original\n", &json!([]));
        if exact_text {
            f.text_edits(&json!([{"old":"original", "new":"changed"}]));
        } else {
            f.ranges(&json!([{"start_line":1,"end_line":1,"new_lines":["changed"]}]));
        }
        fs::remove_file(f.project.path().join("value.py")).unwrap();
        f.project_catalog.refresh(AT).unwrap();
        let result = f.execute();
        let output = &result.observation.output;
        assert_eq!(result.observation.status, ActionStatus::Failed);
        assert_eq!(output["error_code"], "not_found");
        assert_eq!(output["path"], "value.py");
        assert_eq!(output["next_tool"], "file.write");
        assert_eq!(output["next_operation"], "complete");
        assert_eq!(output["workspace_mutated"], false);
        let message = output["message"].as_str().unwrap();
        assert!(message.contains("value.py") && message.contains("operation=complete"));
        assert!(!f.project.path().join("value.py").exists());
        assert!(f.project_catalog.load_mutation_ticket(f.proposal.action_id).unwrap().is_none());
        assert!(result.observation.evidence_sha256.is_some());
    }
}

#[test]
fn numbered_lf_copies_patch_crlf_source_without_changing_other_bytes() {
    let source = "before\r\ndef value():\r\n    return '界'\r\nafter";
    let mut f = Fixture::new(source, &json!([]));
    let read = f.read_with(&json!({"path":"value.py","start_line":2,"end_line":3}));
    let numbered = read.output["numbered_text"].as_str().unwrap();
    let old = numbered.lines().map(|line| line.split_once(": ").unwrap().1).collect::<Vec<_>>().join("\n");
    assert_eq!(old, "def value():\n    return '界'");
    f.text_edits(&json!([{"old":old,"new":"def value():\n    return 'changed'\n    return 'more'"}]));
    let result = f.execute();
    assert_eq!(result.observation.status, ActionStatus::Passed);
    assert_eq!(f.text(), "before\r\ndef value():\r\n    return 'changed'\r\n    return 'more'\r\nafter");
    assert_eq!(result.observation.output["previews"][0]["total_lines"], 5);
    f.project_catalog = ProjectCatalog::open(f.state.path().join("project.db"),
        f.project_catalog.project_id(), f.project.path(), ProjectIndexLimits::default(), AT).unwrap();
    assert_eq!(f.execute().observation.status, ActionStatus::Passed);
    assert_eq!(f.text().matches("return 'more'").count(), 1);
}

#[test]
fn logical_newline_matching_keeps_ambiguity_and_explicit_bounds() {
    let source = "a\r\nb\r\nkeep\r\na\r\nb\r\n";
    let mut f = Fixture::new(source, &json!([]));
    f.text_edits(&json!([{"old":"a\nb","new":"x\ny"}]));
    let failed = f.execute();
    assert_eq!(failed.observation.status, ActionStatus::Failed);
    assert_eq!(failed.observation.output["reason"], "ambiguous_text");
    assert_eq!(failed.observation.output["match_count"], 2);
    assert_eq!(failed.observation.output["candidates"][0]["line"], 1);
    assert_eq!(failed.observation.output["candidates"][1]["line"], 4);
    assert_eq!(f.text(), source);
    f.text_edits(&json!([{"start_line":2,"end_line":3,"old":"a\nb","new":"x\ny"}]));
    assert_eq!(f.execute().observation.output["reason"], "text_not_found_in_range");
    assert_eq!(f.text(), source);
    f.text_edits(&json!([{"start_line":4,"end_line":5,"old":"a\nb","new":"x\ny"}]));
    assert_eq!(f.execute().observation.status, ActionStatus::Passed);
    assert_eq!(f.text(), "a\r\nb\r\nkeep\r\nx\r\ny\r\n");
}

#[test]
fn logical_newline_matching_does_not_relax_spaces_or_partial_batch_atomicity() {
    let source = "a\r\n  b\r\nlast";
    for edits in [
        json!([{"old":"a\n b","new":"changed"}]),
        json!([{"old":"a\n  b","new":"changed"},{"old":"absent","new":"no"}]),
    ] {
        let mut f = Fixture::new(source, &json!([]));
        f.text_edits(&edits);
        assert_eq!(f.execute().observation.status, ActionStatus::Failed);
        assert_eq!(f.text(), source);
    }
}

#[test]
fn exact_byte_edits_keep_eol_changes_and_mixed_copies_are_not_guessed() {
    let mut exact = Fixture::new("a\r\nb\r\n", &json!([]));
    exact.text_edits(&json!([{"old":"a\r\nb","new":"a\nb"}]));
    assert_eq!(exact.execute().observation.status, ActionStatus::Passed);
    assert_eq!(exact.text(), "a\nb\r\n");
    let mut mixed = Fixture::new("a\r\nb\n", &json!([]));
    mixed.text_edits(&json!([{"old":"a\nb\n","new":"changed"}]));
    let failed = mixed.execute();
    assert_eq!(failed.observation.status, ActionStatus::Failed);
    assert_eq!(failed.observation.output["reason"], "mixed_line_endings_need_exact_text");
    assert_eq!(mixed.text(), "a\r\nb\n");
}

#[test]
fn logical_newline_offsets_preserve_unicode_and_unterminated_eof() {
    for (source, old, new, expected) in [
        ("前\none\n二\nend", "one\r\n二", "一\r\n三", "前\n一\n三\nend"),
        ("head\r\n界\r\ntail", "界\ntail", "new\nend", "head\r\nnew\r\nend"),
    ] {
        let mut f = Fixture::new(source, &json!([]));
        f.text_edits(&json!([{"old":old,"new":new}]));
        assert_eq!(f.execute().observation.status, ActionStatus::Passed);
        assert_eq!(f.text(), expected);
    }
}

#[test]
#[ignore = "requires the exact retained A2 numbered-read/CRLF patch failure"]
fn retained_numbered_crlf_patch_replays_without_model_argument_changes() {
    let path = std::env::var_os("LOCAL_AI_RETAINED_NUMBERED_PATCH_CASE").unwrap();
    let case: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    let source = case["source"].as_str().unwrap();
    assert_eq!(Sha256Digest::hash(source.as_bytes()).to_string(), case["source_sha256"]);
    let old = case["old"].as_str().unwrap();
    let new = case["new"].as_str().unwrap();
    assert_eq!(source.matches(old).count(), 0);
    assert_eq!(source.replace("\r\n", "\n").matches(old).count(), 1);
    let expected = source.replace("\r\n", "\n").replacen(old, new, 1).replace('\n', "\r\n");
    let mut f = Fixture::new(source, &json!([]));
    f.text_edits(&json!([{"old":old,"new":new}]));
    let result = f.execute();
    assert_eq!(result.observation.status, ActionStatus::Passed);
    assert_eq!(f.text(), expected);
    assert_eq!(f.execute().observation.status, ActionStatus::Passed);
    assert_eq!(f.text(), expected);
    if let Some(path) = std::env::var_os("LOCAL_AI_RETAINED_NUMBERED_PATCH_OUTPUT") {
        use std::io::Write;
        let mut output = fs::OpenOptions::new().write(true).create_new(true).open(path).unwrap();
        output.write_all(expected.as_bytes()).unwrap();
    }
}

#[test]
#[ignore = "requires retained owner Ledger patch preimages and exact rejected calls"]
fn retained_ledger_patch_calls_preserve_bounds_and_recover_exact_text_targets() {
    let path = std::env::var_os("LOCAL_AI_RETAINED_PATCH_CASES").unwrap();
    let cases: Vec<Value> = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(cases.len(), 8);
    for case in cases {
        let source = case["source"].as_str().unwrap();
        assert_eq!(Sha256Digest::hash(source.as_bytes()).to_string(), case["source_sha256"]);
        let mut f = Fixture::new(source, &json!([]));
        f.text_edits(&case["edits"]);
        let bounded = f.execute();
        assert_eq!(bounded.observation.status, ActionStatus::Failed, "turn {}", case["turn"]);
        assert_eq!(f.text(), source);
        let mut edits = case["edits"].clone();
        for edit in edits.as_array_mut().unwrap() {
            let fields = edit.as_object_mut().unwrap();
            fields.remove("start_line");
            fields.remove("end_line");
        }
        f.text_edits(&edits);
        let exact = f.execute();
        if case["unique_text_exists"].as_bool().unwrap() {
            assert_eq!(exact.observation.status, ActionStatus::Passed, "turn {}", case["turn"]);
            let mut expected = source.to_owned();
            for edit in edits.as_array().unwrap() {
                expected = expected.replacen(edit["old"].as_str().unwrap(), edit["new"].as_str().unwrap(), 1);
            }
            assert_eq!(f.text(), expected);
        } else {
            assert_eq!(exact.observation.status, ActionStatus::Failed, "turn {}", case["turn"]);
            assert_eq!(f.text(), source);
        }
    }
}

#[test]
fn copied_read_text_patches_without_line_numbers_and_returns_post_edit_positions() {
    let mut f = Fixture::new("before\r\n界\r\n3\r\n4\r\n5\r\n6\r\n7\r\n8\r\n9\r\n10", &json!([]));
    let read = f.read_with(&json!({"path":"value.py","start_line":1,"end_line":2}));
    assert_eq!(read.output["next_start_line"], 3);
    assert_eq!(read.output["truncated"], false);
    f.text_edits(&json!([{"old":read.output["text"],"new":"after\r\nadded\r\n界\r\n"}]));
    let result = f.execute();
    assert_eq!(result.observation.status, ActionStatus::Passed);
    assert_eq!(f.text(), "after\r\nadded\r\n界\r\n3\r\n4\r\n5\r\n6\r\n7\r\n8\r\n9\r\n10");
    assert_eq!(result.observation.output["previews"][0]["total_lines"], 11);
    assert_eq!(result.observation.output["previews"][0]["next_start_line"], 7);
    // Reconciliation must acknowledge the exact original action, not apply it twice.
    let again = f.execute();
    assert_eq!(again.observation.status, ActionStatus::Passed);
    assert_eq!(f.text().matches("added").count(), 1);
}

#[test]
fn unbounded_edits_reject_ambiguity_and_explicit_bounds_never_silently_expand() {
    let mut f = Fixture::new("same\nkeep\nsame\n", &json!([]));
    f.text_edits(&json!([{"old":"same","new":"changed"}]));
    let failed = f.execute();
    assert_eq!(failed.observation.status, ActionStatus::Failed);
    assert_eq!(failed.observation.output["reason"], "ambiguous_text");
    assert_eq!(failed.observation.output["candidates"][0]["line"], 1);
    assert_eq!(failed.observation.output["candidates"][1]["line"], 3);
    assert_eq!(f.text(), "same\nkeep\nsame\n");
    f.text_edits(&json!([{"start_line":2,"end_line":2,"old":"same","new":"changed"}]));
    let failed = f.execute();
    assert_eq!(failed.observation.output["reason"], "text_not_found_in_range");
    assert_eq!(failed.observation.output["candidates"].as_array().unwrap().len(), 2);
    assert_eq!(f.text(), "same\nkeep\nsame\n");
    f.text_edits(&json!([{"start_line":3,"end_line":3,"old":"same","new":"changed"}]));
    assert_eq!(f.execute().observation.status, ActionStatus::Passed);
    assert_eq!(f.text(), "same\nkeep\nchanged\n");
}

#[test]
fn missing_unbounded_text_or_failed_later_edit_keeps_entire_file_unchanged() {
    let mut f = Fixture::new("first\nsecond\n", &json!([]));
    f.text_edits(&json!([{"old":"first","new":"changed"},{"old":"absent","new":"other"}]));
    let failed = f.execute();
    assert_eq!(failed.observation.status, ActionStatus::Failed);
    assert_eq!(failed.observation.output["reason"], "text_not_found");
    assert_eq!(failed.observation.output["hunk_index"], 1);
    assert_eq!(f.text(), "first\nsecond\n");
}

#[test]
fn default_numbered_read_supplies_patch_ranges_without_changing_source_bytes() {
    let mut f = Fixture::new("first\r\n界\r\nlast", &json!([]));
    let read = f.read_with(&json!({"path":"value.py"}));
    assert_eq!(read.status, ActionStatus::Passed);
    assert_eq!(read.output["text"], "first\r\n界\r\nlast");
    assert_eq!(read.output["total_lines"], 3);
    assert_eq!(read.output["start_line"], 1);
    assert_eq!(read.output["end_line"], 3);
    assert!(read.output["numbered_text"].as_str().unwrap().contains("2"));
    f.ranges(&json!([{"start_line":2,"end_line":2,"new_lines":["changed"]}]));
    assert_eq!(f.execute().observation.status, ActionStatus::Passed);
    assert_eq!(
        fs::read(f.project.path().join("value.py")).unwrap(),
        b"first\r\nchanged\r\nlast"
    );
}

#[test]
fn explicit_plain_read_remains_available_while_selected_ranges_are_numbered() {
    let mut f = Fixture::new("first\nsecond\n", &json!([]));
    let plain = f.read_with(&json!({"path":"value.py","line_numbers":false}));
    assert_eq!(plain.output["text"], "first\nsecond\n");
    assert!(plain.output.get("numbered_text").is_none());
    let range =
        f.read_with(&json!({"path":"value.py","line_numbers":false,"start_line":2,"end_line":99}));
    assert_eq!(range.output["total_lines"], 2);
    assert_eq!(range.output["start_line"], 2);
    assert_eq!(range.output["end_line"], 2);
    assert!(range.output["numbered_text"].is_string());
}

struct Fixture {
    project: tempfile::TempDir,
    state: tempfile::TempDir,
    filesystem: NativeProjectFilesystem,
    evidence: EvidenceStore,
    catalog: ToolCatalog,
    project_catalog: ProjectCatalog,
    proposal: ActionProposal,
    attempt: local_ai_tools::PinnedToolAttempt,
    controller: Controller,
}

impl Fixture {
    fn new(text: &str, hunks: &Value) -> Self {
        let project = tempdir().unwrap();
        let state = tempdir().unwrap();
        fs::write(project.path().join("value.py"), text).unwrap();
        let filesystem = NativeProjectFilesystem::open(project.path(), 64 * 1024, 64).unwrap();
        let evidence = EvidenceStore::open(state.path().join("evidence")).unwrap();
        let catalog = catalog_with_patch_schema(Some(
            &serde_json::from_str(include_str!("legacy-patch-schema.json")).unwrap(),
        ));
        let mut project_catalog = ProjectCatalog::open(
            state.path().join("project.db"),
            local_ai_core::ProjectId::new(),
            project.path(),
            ProjectIndexLimits::default(),
            AT,
        )
        .unwrap();
        project_catalog.refresh(AT).unwrap();
        let required = grant("file.write", "workspace:fixture/value.py");
        let input = json!({"path": "value.py", "hunks": if hunks.as_array().is_some_and(Vec::is_empty) { json!([{"old_lines":["unused"],"new_lines":[]}]) } else { hunks.clone() }});
        let id = ActionId::new();
        let attempt = pin(&catalog, FILE_PATCH_TOOL, id, &input, required.clone());
        let proposal = action(
            id,
            FILE_PATCH_TOOL,
            input,
            required.clone(),
            RetrySafety::RequiresReconciliation,
        );
        let controller = controller(state.path(), required);
        Self {
            project,
            state,
            filesystem,
            evidence,
            catalog,
            project_catalog,
            proposal,
            attempt,
            controller,
        }
    }

    fn ranges(&mut self, ranges: &Value) {
        self.catalog = catalog();
        self.proposal.action_id = ActionId::new();
        self.proposal.idempotency_key = IdempotencyKey::new();
        self.proposal.input = json!({"path": "value.py", "ranges": ranges});
        self.attempt = pin(
            &self.catalog,
            FILE_PATCH_TOOL,
            self.proposal.action_id,
            &self.proposal.input,
            self.proposal.required_grant.clone(),
        );
    }

    fn text_edits(&mut self, edits: &Value) {
        self.ranges(&json!([{"start_line":1,"end_line":1,"new_lines":[]} ]));
        self.proposal.input = json!({"path":"value.py", "edits": edits});
        self.attempt = pin(
            &self.catalog,
            FILE_PATCH_TOOL,
            self.proposal.action_id,
            &self.proposal.input,
            self.proposal.required_grant.clone(),
        );
    }

    fn inspect(&mut self) -> Value {
        self.read_with(&json!({"path": "value.py", "line_numbers": true}))
            .output
    }

    fn read_with(&mut self, input: &Value) -> ActionObservation {
        let id = ActionId::new();
        let required = grant("file.read", "workspace:fixture/value.py");
        let catalog = catalog();
        let attempt = pin(&catalog, FILE_READ_TOOL, id, input, required.clone());
        let proposal = action(
            id,
            FILE_READ_TOOL,
            input.clone(),
            required,
            RetrySafety::Idempotent,
        );
        let mut executor = FilesystemToolExecutor::new_with_project_catalog(
            &self.filesystem,
            &self.evidence,
            &catalog,
            attempt,
            &mut self.project_catalog,
            AT,
        );
        executor.execute(&proposal).unwrap()
    }

    fn execute(&mut self) -> local_ai_controller::SettledAction {
        let mut executor = FilesystemToolExecutor::new_with_project_catalog(
            &self.filesystem,
            &self.evidence,
            &self.catalog,
            self.attempt.clone(),
            &mut self.project_catalog,
            AT,
        );
        let settled = self
            .controller
            .run(&self.proposal, &mut executor, 200)
            .unwrap();
        assert_eq!(
            settled.observation.evidence_sha256,
            Some(Sha256Digest::hash(
                &serde_json::to_vec(&settled.observation.output).unwrap()
            )),
            "retained result identity must include returned previews"
        );
        settled
    }

    fn text(&self) -> String {
        fs::read_to_string(self.project.path().join("value.py")).unwrap()
    }
}

#[test]
fn patch_inspects_the_live_file_binds_its_digest_and_refreshes_project_context() {
    let original = "def replay():\n    value = 1\n    return value\n";
    let live = "def replay():   \n\tvalue = 2   \n\treturn value\n";
    let mut fixture = Fixture::new(
        original,
        &json!([{
            "context_before": ["def replay():"],
            "old_lines": ["value = 2"],
            "new_lines": ["    value = 3"],
            "context_after": ["return value"]
        }]),
    );
    // This mutation occurs after the model-facing request is prepared. The
    // patch must inspect this current preimage rather than require a stale
    // model-supplied digest or the original exact whitespace.
    fs::write(fixture.project.path().join("value.py"), live).unwrap();
    fixture.project_catalog.refresh(AT).unwrap();

    let settled = fixture.execute();
    assert_eq!(settled.observation.status, ActionStatus::Passed);
    assert_eq!(
        settled.observation.output["previous_sha256"],
        Sha256Digest::hash(live.as_bytes()).to_string()
    );
    assert_eq!(
        settled.observation.output["project_refresh"]["project_context_current"],
        true
    );
    assert_eq!(
        fixture.text(),
        "def replay():   \n    value = 3\n\treturn value\n"
    );
}

#[test]
fn ambiguity_and_late_hunk_failure_return_context_without_publishing_any_bytes() {
    for (before, hunks, reason, hunk_index) in [
        (
            "same = 1\nsame = 1\n",
            json!([{"old_lines":["same = 1"],"new_lines":["same = 2"]}]),
            "ambiguous_context",
            0,
        ),
        (
            "first = 1\nsecond = 2\n",
            json!([
                {"old_lines":["first = 1"],"new_lines":["first = 9"]},
                {"old_lines":["missing = 0"],"new_lines":["missing = 1"]}
            ]),
            "context_not_found",
            1,
        ),
    ] {
        let mut fixture = Fixture::new(before, &hunks);
        let settled = fixture.execute();
        assert_eq!(settled.observation.status, ActionStatus::Failed);
        assert_eq!(
            settled.observation.output["error_code"],
            "contextual_patch_rejected"
        );
        assert_eq!(settled.observation.output["reason"], reason);
        assert_eq!(settled.observation.output["hunk_index"], hunk_index);
        assert_eq!(settled.observation.output["workspace_mutated"], false);
        assert_eq!(fixture.text(), before);
        assert!(
            fixture
                .project_catalog
                .load_mutation_ticket(fixture.proposal.action_id)
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn successful_multi_hunk_patch_replays_without_a_second_write() {
    let before = "header\nfirst = 1\nsecond = 2\nfooter\n";
    let after = "header\nfirst = 9\ninserted = True\nfooter\n";
    let mut fixture = Fixture::new(
        before,
        &json!([
            {"context_before":["header"],"old_lines":["first = 1"],"new_lines":["first = 9"]},
            {"old_lines":["second = 2"],"new_lines":["inserted = True"]}
        ]),
    );
    let first = fixture.execute();
    assert_eq!(first.observation.status, ActionStatus::Passed);
    assert_eq!(fixture.text(), after);
    let replay = fixture.execute();
    assert!(!replay.executor_was_called);
    assert_eq!(replay.observation, first.observation);
    assert_eq!(fixture.text(), after);
}

#[test]
fn newline_delimited_patch_chunks_publish_one_atomic_normalized_edit() {
    let before = "header\r\nknown = 1\r\ncanonical = 2\r\n\r\nresource = 3\r\nfooter\r\n";
    let after = "header\r\nknown = 1\r\n\r\nresource = 4\r\nfooter\r\n";
    let mut fixture = Fixture::new(
        before,
        &json!([{
            "context_before": ["header"],
            "old_lines": ["known = 1\r\ncanonical = 2\r\n\r\nresource = 3"],
            "new_lines": ["known = 1\n\nresource = 4"],
            "context_after": ["footer"]
        }]),
    );
    let settled = fixture.execute();
    assert_eq!(settled.observation.status, ActionStatus::Passed);
    assert_eq!(fixture.text(), after);
}

#[test]
fn line_range_repairs_escaped_source_without_repeating_old_text() {
    let original = "prefix\n    r\"^(\\d+)(\\.\")?Z$\"\nlast\n";
    let mut fixture = Fixture::new(original, &json!([{"old_lines":["unused"],"new_lines":[]} ]));
    let view = fixture.inspect();
    assert_eq!(view["text"], original);
    assert!(
        view["numbered_text"]
            .as_str()
            .unwrap()
            .starts_with("1: prefix\n2: ")
    );
    fixture.ranges(
        &json!([{"start_line":2,"end_line":2,"new_lines":["    r\"^(\\d+)(\\.\\d+)?Z$\""]}]),
    );
    let result = fixture.execute();
    assert_eq!(result.observation.status, ActionStatus::Passed);
    assert_eq!(
        fixture.text(),
        "prefix\n    r\"^(\\d+)(\\.\\d+)?Z$\"\nlast\n"
    );
}

#[test]
fn stale_read_is_advisory_and_ranges_apply_to_current_source() {
    let mut fixture = Fixture::new(
        "first\nsecond\n",
        &json!([{"old_lines":["unused"],"new_lines":[]} ]),
    );
    fixture.inspect();
    fixture.project_catalog = ProjectCatalog::open(
        fixture.state.path().join("project.db"),
        fixture.project_catalog.project_id(),
        fixture.project.path(),
        ProjectIndexLimits::default(),
        AT,
    )
    .unwrap();
    fixture.ranges(&json!([{"start_line":2,"end_line":2,"new_lines":["new"]}]));
    fs::write(
        fixture.project.path().join("value.py"),
        "inserted\nfirst\nsecond\n",
    )
    .unwrap();
    // The platform knows the new workspace version, but the model's last
    // read is still old. Read history must not authorize the patch.
    fixture.project_catalog.refresh(AT).unwrap();
    let result = fixture.execute();
    assert_eq!(result.observation.status, ActionStatus::Passed);
    assert_eq!(result.observation.output["read_view_advisory"]["blocking"], false);
    assert_eq!(fixture.text(), "inserted\nnew\nsecond\n");
}

#[test]
fn line_ranges_apply_against_original_lines_preserving_crlf_and_unterminated_eof() {
    let mut fixture = Fixture::new(
        "α\r\nrepeat\r\nrepeat\r\nlast",
        &json!([{"old_lines":["unused"],"new_lines":[]} ]),
    );
    fixture.inspect();
    fixture.ranges(&json!([
        {"start_line":2,"end_line":2,"new_lines":["one","two"]},
        {"start_line":4,"end_line":4,"new_lines":["終"]}
    ]));
    let result = fixture.execute();
    assert_eq!(result.observation.status, ActionStatus::Passed);
    assert_eq!(fixture.text(), "α\r\none\r\ntwo\r\nrepeat\r\n終");
}

#[test]
fn overlapping_or_out_of_bounds_line_ranges_leave_source_unchanged() {
    for ranges in [
        json!([{"start_line":1,"end_line":2,"new_lines":["new"]},{"start_line":2,"end_line":2,"new_lines":[]}]),
        json!([{"start_line":3,"end_line":3,"new_lines":[]}]),
        json!([{"start_line":2,"end_line":1,"new_lines":[]}]),
    ] {
        let mut fixture = Fixture::new(
            "first\nsecond\n",
            &json!([{"old_lines":["unused"],"new_lines":[]} ]),
        );
        fixture.inspect();
        fixture.ranges(&ranges);
        assert_eq!(fixture.execute().observation.status, ActionStatus::Failed);
        assert_eq!(fixture.text(), "first\nsecond\n");
    }
}

#[test]
fn bounded_numbered_read_returns_only_requested_lines_and_can_patch_them() {
    let mut f = Fixture::new("outside\nα = 1\nkeep = 2\nlast\n", &json!([]));
    let read = f.read_with(&json!({"path":"value.py","start_line":2,"end_line":3}));
    assert_eq!(read.status, ActionStatus::Passed);
    assert_eq!(read.output["text"], "α = 1\nkeep = 2\n");
    assert_eq!(read.output["numbered_text"], "2: α = 1\n3: keep = 2\n");
    assert_eq!(read.output["total_lines"], 4);
    f.ranges(&json!([{"start_line":2,"end_line":2,"new_lines":["α = 9"]}]));
    let patched = f.execute();
    assert_eq!(patched.observation.status, ActionStatus::Passed);
    assert!(
        patched.observation.output["previews"][0]["numbered_text"]
            .as_str()
            .unwrap()
            .contains("2: α = 9")
    );
    assert_eq!(f.text(), "outside\nα = 9\nkeep = 2\nlast\n");
}

#[test]
fn numbered_read_clamps_past_eof_and_binds_the_actual_file_for_patch() {
    let mut original = String::new();
    for line in 1..154 {
        writeln!(original, "line {line}\r").unwrap();
    }
    original.push('終');
    let mut f = Fixture::new(&original, &json!([]));
    let read = f.read_with(&json!({"path":"value.py","start_line":120,"end_line":175}));
    assert_eq!(read.status, ActionStatus::Passed);
    assert_eq!(read.output["start_line"], 120);
    assert_eq!(read.output["end_line"], 154);
    assert_eq!(read.output["total_lines"], 154);
    assert_eq!(
        read.output["text"],
        original.split_inclusive('\n').skip(119).collect::<String>()
    );
    assert_eq!(read.output["truncated"], false);
    assert!(read.output.get("next_start_line").is_none());
    assert_eq!(
        read.output["sha256"],
        Sha256Digest::hash(original.as_bytes()).to_string()
    );
    f.ranges(&json!([{"start_line":154,"end_line":154,"new_lines":["done"]}]));
    assert_eq!(f.execute().observation.status, ActionStatus::Passed);
    assert_eq!(
        f.text(),
        original.strip_suffix('終').unwrap().to_owned() + "done"
    );
}

#[test]
fn numbered_read_wide_requests_return_bounded_continuations_without_losing_lines() {
    let mut original = String::new();
    for line in 1..=300 {
        writeln!(original, "α {line}").unwrap();
    }
    let mut f = Fixture::new(&original, &json!([]));
    let mut combined = String::new();
    for (start, end, next) in [(1, 128, Some(129)), (129, 256, Some(257)), (257, 300, None)] {
        let read =
            f.read_with(&json!({"path":"value.py","start_line":start,"end_line":usize::MAX}));
        assert_eq!(read.status, ActionStatus::Passed);
        assert_eq!(read.output["start_line"], start);
        assert_eq!(read.output["end_line"], end);
        assert_eq!(read.output["total_lines"], 300);
        assert_eq!(read.output["truncated"], next.is_some());
        assert_eq!(
            read.output.get("next_start_line"),
            next.map(|n| json!(n)).as_ref()
        );
        combined.push_str(read.output["text"].as_str().unwrap());
    }
    assert_eq!(combined, original);
    assert_eq!(f.text(), original);
}

#[test]
fn numbered_read_past_eof_returns_empty_and_does_not_block_valid_patch() {
    for (original, start, end, actual_start, actual_end) in [
        ("first\nsecond\n", 3, 100, 3, 2),
        ("first\nsecond\n", usize::MAX, usize::MAX, 3, 2),
    ] {
        let mut f = Fixture::new(original, &json!([]));
        let read = f.read_with(&json!({"path":"value.py","start_line":start,"end_line":end}));
        assert_eq!(read.status, ActionStatus::Passed);
        assert_eq!(read.output["text"], "");
        assert_eq!(read.output["numbered_text"], "");
        assert_eq!(read.output["start_line"], actual_start);
        assert_eq!(read.output["end_line"], actual_end);
        assert_eq!(read.output["total_lines"], 2);
        assert_eq!(read.output["truncated"], false);
        assert_eq!(
            f.project_catalog.inspected_file_sha256("value.py").unwrap(),
            None
        );
        f.ranges(&json!([{"start_line":1,"end_line":1,"new_lines":["changed"]}]));
        let patched = f.execute();
        assert_eq!(patched.observation.status, ActionStatus::Passed);
        assert_eq!(patched.observation.output["read_view_advisory"]["blocking"], false);
        assert_eq!(f.text(), "changed\nsecond\n");
    }
    let mut empty = Fixture::new("", &json!([]));
    let read = empty.read_with(&json!({"path":"value.py","start_line":1,"end_line":100}));
    assert_eq!(read.status, ActionStatus::Passed);
    assert_eq!(read.output["text"], "");
    assert_eq!(read.output["start_line"], 1);
    assert_eq!(read.output["end_line"], 0);
    assert_eq!(read.output["total_lines"], 0);
    assert_eq!(read.output["truncated"], false);
}

#[test]
fn range_local_fragment_changes_only_one_word_in_long_unicode_line() {
    let original = "outside timeout=30\r\nα timeout=30 untouched \\\"quoted\\\"\r\nlast";
    let mut f = Fixture::new(original, &json!([]));
    f.inspect();
    f.text_edits(&json!([{"start_line":2,"end_line":2,"old":"timeout=30","new":"timeout=60"}]));
    assert_eq!(f.execute().observation.status, ActionStatus::Passed);
    assert_eq!(
        f.text(),
        "outside timeout=30\r\nα timeout=60 untouched \\\"quoted\\\"\r\nlast"
    );
}

#[test]
fn range_text_edits_include_the_final_selected_line_terminator() {
    for (before, old, new, expected) in [
        (
            "\"\"\"Core validation, replay, and audit logic for LeaseLedger.\"\"\"\nimport json\nfrom datetime import datetime, timezone\n\nkeep\n",
            "import json\nfrom datetime import datetime, timezone\n",
            "import json\nfrom datetime import datetime, timedelta, timezone\n",
            "\"\"\"Core validation, replay, and audit logic for LeaseLedger.\"\"\"\nimport json\nfrom datetime import datetime, timedelta, timezone\n\nkeep\n",
        ),
        (
            "outside\r\nα = 1\r\nkeep = 2\r\nlast",
            "α = 1\r\nkeep = 2\r\n",
            "α = 9\r\nkeep = 2\r\n",
            "outside\r\nα = 9\r\nkeep = 2\r\nlast",
        ),
        (
            "outside\nα = 1\nkeep = 2",
            "α = 1\nkeep = 2",
            "α = 9\nkeep = 2",
            "outside\nα = 9\nkeep = 2",
        ),
    ] {
        let mut f = Fixture::new(before, &json!([]));
        let read = f.read_with(&json!({"path":"value.py","start_line":2,"end_line":3}));
        assert_eq!(read.output["text"], old);
        f.text_edits(&json!([{"start_line":2,"end_line":3,"old":old,"new":new}]));
        assert_eq!(f.execute().observation.status, ActionStatus::Passed);
        assert_eq!(f.text(), expected);
    }
}

#[test]
fn range_text_edits_keep_exact_boundaries_and_reject_terminated_duplicates() {
    for (before, start, end, old, reason) in [
        (
            "outside\nα\nlast\n",
            2,
            2,
            "α\nlast",
            "text_not_found_in_range",
        ),
        (
            "outside\r\nα\r\nlast\r\n",
            2,
            2,
            "α\n",
            "text_not_found_in_range",
        ),
        ("outside\nα", 2, 2, "α\n", "text_not_found_in_range"),
        (
            "outside\nsame\nsame\nlast\n",
            2,
            3,
            "same\n",
            "ambiguous_text_in_range",
        ),
    ] {
        let mut f = Fixture::new(before, &json!([]));
        f.inspect();
        f.text_edits(&json!([{"start_line":start,"end_line":end,"old":old,"new":"changed"}]));
        let result = f.execute();
        assert_eq!(result.observation.status, ActionStatus::Failed);
        assert_eq!(result.observation.output["reason"], reason);
        assert_eq!(result.observation.output["workspace_mutated"], false);
        assert_eq!(f.text(), before);
    }
}

#[test]
fn ambiguous_or_missing_fragments_and_late_batch_failure_publish_nothing() {
    let original = "same same\naaa\nsecond\n";
    for edits in [
        json!([{"start_line":2,"end_line":2,"old":"aa","new":"b"}]),
        json!([{"start_line":1,"end_line":1,"old":"same","new":"other"}]),
        json!([{"start_line":2,"end_line":2,"old":"same","new":"other"}]),
        json!([{"start_line":3,"end_line":3,"old":"second","new":"changed"},
               {"start_line":1,"end_line":1,"old":"absent","new":"changed"}]),
        json!([{"start_line":1,"end_line":1,"old":"same same","new":"a"},
               {"start_line":1,"end_line":1,"old":"same same","new":"b"}]),
    ] {
        let mut f = Fixture::new(original, &json!([]));
        f.inspect();
        f.text_edits(&edits);
        let result = f.execute();
        assert_eq!(result.observation.status, ActionStatus::Failed);
        assert_eq!(result.observation.output["workspace_mutated"], false);
        assert_eq!(f.text(), original);
        assert!(
            f.project_catalog
                .load_mutation_ticket(f.proposal.action_id)
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn returned_preview_supports_next_edit_with_shifted_line_numbers_without_reread() {
    let mut f = Fixture::new("first\nsecond\nthird\n", &json!([]));
    f.inspect();
    f.ranges(&json!([{"start_line":2,"end_line":2,"new_lines":["new second","inserted third"]}]));
    assert_eq!(f.execute().observation.status, ActionStatus::Passed);
    // A new request gets current numbering from the last tool result.
    f.ranges(&json!([{"start_line":4,"end_line":4,"new_lines":["new fourth"]}]));
    let result = f.execute();
    assert_eq!(result.observation.status, ActionStatus::Passed);
    assert_eq!(f.text(), "first\nnew second\ninserted third\nnew fourth\n");
    let replay = f.execute();
    assert!(!replay.executor_was_called);
    assert_eq!(replay.observation, result.observation);
}

#[test]
fn range_insertion_and_deletion_preserve_eof_and_other_bytes() {
    for (before, range, expected) in [
        (
            "first\r\nlast",
            json!({"start_line":2,"end_line":2,"mode":"insert_after","new_lines":["α","終"]}),
            "first\r\nlast\r\nα\r\n終",
        ),
        (
            "first\nlast\n",
            json!({"start_line":2,"end_line":2,"mode":"insert_before","new_lines":["inserted"]}),
            "first\ninserted\nlast\n",
        ),
        (
            "first\nlast",
            json!({"start_line":1,"end_line":2,"new_lines":[]}),
            "",
        ),
        (
            "first\nsecond\r\nlast",
            json!({"start_line":2,"end_line":2,"new_lines":["changed"]}),
            "first\nchanged\r\nlast",
        ),
    ] {
        let mut f = Fixture::new(before, &json!([]));
        f.inspect();
        f.ranges(&json!([range]));
        assert_eq!(f.execute().observation.status, ActionStatus::Passed);
        assert_eq!(f.text(), expected);
    }
}

#[test]
fn invalid_read_does_not_block_subsequent_valid_range_patch() {
    let mut f = Fixture::new("first\nsecond\n", &json!([]));
    let read = f.read_with(&json!({"path":"value.py","start_line":2,"end_line":1}));
    assert_eq!(read.status, ActionStatus::Failed);
    assert_eq!(
        f.project_catalog.inspected_file_sha256("value.py").unwrap(),
        None
    );
    f.ranges(&json!([{"start_line":1,"end_line":1,"new_lines":["changed"]}]));
    let patched = f.execute();
    assert_eq!(patched.observation.status, ActionStatus::Passed);
    assert_eq!(patched.observation.output["read_view_advisory"]["blocking"], false);
    assert_eq!(f.text(), "changed\nsecond\n");
}

#[test]
fn current_model_contract_retires_hunks_and_keeps_range_or_fragment_choices() {
    let c = catalog();
    let reg = c
        .registrations()
        .into_iter()
        .find(|r| r.descriptor.name.as_str() == FILE_PATCH_TOOL)
        .unwrap();
    assert!(reg.input_schema["properties"].get("hunks").is_none());
    assert!(reg.input_schema["properties"].get("ranges").is_some());
    assert!(reg.input_schema["properties"].get("edits").is_some());
    for good in [
        json!({"path":"value.py","edits":[{"start_line":1,"old":"a","new":"b"}]}),
        json!({"path":"value.py","ranges":[{"start_line":1,"new_lines":["b"]}]}),
    ] {
        assert!(c.pin_attempt(c.revision(), &ToolName::parse(FILE_PATCH_TOOL).unwrap(),
            ActionId::new(), &good, vec![grant("file.write", "workspace:fixture/value.py")],
            Sha256Digest::hash(b"filesystem config"), Sha256Digest::hash(b"candidate isolation")).is_ok());
    }
    for bad in [
        json!({"path":"value.py","hunks":[{"old_lines":["a"],"new_lines":["b"]}]}),
        json!({"path":"value.py","ranges":[{"start_line":1,"end_line":1,"new_lines":[]}],
            "edits":[{"start_line":1,"end_line":1,"old":"a","new":"b"}]}),
        json!({"path":"value.py","edits":[{"end_line":1,"old":"a","new":"b"}]}),
    ] {
        assert!(
            c.pin_attempt(
                c.revision(),
                &ToolName::parse(FILE_PATCH_TOOL).unwrap(),
                ActionId::new(),
                &bad,
                vec![grant("file.write", "workspace:fixture/value.py")],
                Sha256Digest::hash(b"filesystem config"),
                Sha256Digest::hash(b"candidate isolation")
            )
            .is_err()
        );
    }
}

#[test]
fn missing_read_does_not_block_ranges_or_unique_text_edits() {
    let mut range = Fixture::new("first\nsecond\n", &json!([]));
    range.ranges(&json!([{"start_line":2,"end_line":2,"new_lines":["changed"]}]));
    let patched = range.execute();
    assert_eq!(patched.observation.status, ActionStatus::Passed);
    assert_eq!(patched.observation.output["read_view_advisory"]["blocking"], false);
    assert_eq!(range.text(), "first\nchanged\n");

    let mut edit = Fixture::new("first\nsecond\n", &json!([]));
    edit.text_edits(&json!([{"start_line":2,"end_line":2,"old":"second","new":"changed"}]));
    let patched = edit.execute();
    assert_eq!(patched.observation.status, ActionStatus::Passed);
    assert_eq!(patched.observation.output["read_view_advisory"]["blocking"], false);
    assert_eq!(edit.text(), "first\nchanged\n");
}

#[test]
fn invalid_range_without_prior_read_still_returns_patch_error() {
    let mut f = Fixture::new("first\nsecond\n", &json!([]));
    f.ranges(&json!([{"start_line":3,"end_line":3,"new_lines":["changed"]}]));
    let patched = f.execute();
    assert_eq!(patched.observation.status, ActionStatus::Failed);
    assert_eq!(patched.observation.output["error_code"], "range_patch_rejected");
    assert_eq!(f.text(), "first\nsecond\n");
}

#[test]
fn start_only_patch_bounds_target_one_line_and_keep_batch_atomicity() {
    for ending in ["\n", "\r\n"] {
        let source = format!("same{ending}same{ending}last");
        let mut f = Fixture::new(&source, &json!([]));
        f.text_edits(&json!([{"start_line":2,"old":"same","new":"changed"}]));
        assert_eq!(f.execute().observation.status, ActionStatus::Passed);
        assert_eq!(f.text(), format!("same{ending}changed{ending}last"));
        for edits in [
            json!([{"start_line":2,"old":"last","new":"wrong"}]),
            json!([{"start_line":1,"old":format!("same{ending}same"),"new":"wrong"}]),
            json!([{"start_line":1,"old":"same","new":"changed"},{"start_line":3,"old":"absent","new":"wrong"}]),
        ] {
            let mut f = Fixture::new(&source, &json!([]));
            f.text_edits(&edits);
            assert_eq!(f.execute().observation.status, ActionStatus::Failed);
            assert_eq!(f.text(), source);
        }
        for (mode, expected) in [
            ("replace", format!("same{ending}changed{ending}last")),
            ("insert_before", format!("same{ending}changed{ending}same{ending}last")),
            ("insert_after", format!("same{ending}same{ending}changed{ending}last")),
        ] {
            let mut f = Fixture::new(&source, &json!([]));
            f.ranges(&json!([{"start_line":2,"new_lines":["changed"],"mode":mode}]));
            assert_eq!(f.execute().observation.status, ActionStatus::Passed);
            assert_eq!(f.text(), expected);
        }
    }
}

#[test]
fn single_edit_wire_form_is_pinned_applied_and_replayed_without_a_second_mutation() {
    for ending in ["\n","\r\n"] {
        let mut f=Fixture::new(&format!("one{ending}two{ending}"),&json!([]));
        f.ranges(&json!([{"start_line":1,"new_lines":[]} ]));
        f.proposal.input=json!({"path":"value.py","old_text":"one\ntwo","new_text":"changed\nkept"});
        f.attempt=pin(&f.catalog,FILE_PATCH_TOOL,f.proposal.action_id,&f.proposal.input,f.proposal.required_grant.clone());
        assert_eq!(f.execute().observation.status,ActionStatus::Passed);
        assert_eq!(f.text(),format!("changed{ending}kept{ending}"));
        assert_eq!(f.execute().observation.status,ActionStatus::Passed);
        assert_eq!(f.text(),format!("changed{ending}kept{ending}"));
    }
}
