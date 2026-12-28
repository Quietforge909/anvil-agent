use local_ai_controller::{
    CandidateVerification, CandidateVerifier, CodingAuditSourceFile, CodingContextRoute,
    CodingContextRoutePolicy, CodingQualificationEnvironment, CodingSlicedAuditSource,
    CodingVerifierStatus, REPOSITORY_EDIT_BATCH_TOOL, REPOSITORY_EDIT_TOOL, REPOSITORY_LIST_TOOL,
    REPOSITORY_READ_TOOL, REPOSITORY_REPLACE_TOOL, REPOSITORY_TEST_TOOL,
    REPOSITORY_TRANSACTION_TOOL, SealedRepositoryBuildError, SealedRepositoryCallError,
    SealedRepositoryEnvironment, SealedRepositoryExecutionError, SealedRepositoryFile,
    SealedRepositoryLimits, SealedRepositoryTransactionOperation,
    SealedRepositoryTransactionProposal,
};
use local_ai_core::{MessageId, Sha256Digest, ToolCallProposal};
use serde_json::{Value, json};
use std::io;

#[derive(Default)]
struct FixtureVerifier {
    runs: usize,
    fail_infrastructure: bool,
}

impl CandidateVerifier for FixtureVerifier {
    type Error = io::Error;

    fn verify(
        &mut self,
        files: &[SealedRepositoryFile],
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<CandidateVerification, Self::Error> {
        self.runs += 1;
        if self.fail_infrastructure {
            return Err(io::Error::other("fixture verifier unavailable"));
        }
        let passed = files
            .iter()
            .find(|file| file.path == "src/value.c")
            .is_some_and(|file| file.content.contains("return 37;"));
        Ok(CandidateVerification {
            passed,
            summary: if passed {
                "all hidden tests passed"
            } else {
                "hidden value test failed"
            }
            .to_owned(),
            evidence: json!({"test_count": 1}),
        })
    }
}

fn repository() -> SealedRepositoryEnvironment<FixtureVerifier> {
    SealedRepositoryEnvironment::new(
        vec![
            SealedRepositoryFile {
                path: "README.md".to_owned(),
                content: "Repair the implementation.".to_owned(),
                writable: false,
            },
            SealedRepositoryFile {
                path: "src/value.c".to_owned(),
                content: "int value(void) { return 0; }".to_owned(),
                writable: true,
            },
        ],
        SealedRepositoryLimits {
            max_file_bytes: 256,
            max_total_bytes: 1024,
        },
        FixtureVerifier::default(),
    )
    .expect("valid fixture repository")
}

fn call(name: &str, arguments: Value) -> ToolCallProposal {
    ToolCallProposal {
        call_id: MessageId::new(),
        name: name.to_owned(),
        arguments,
    }
}

fn changed_source(paths: &[(&str, usize)]) -> CodingSlicedAuditSource {
    let files = paths
        .iter()
        .map(|(path, bytes)| {
            let before = "a".repeat(*bytes);
            let after = "b".repeat(*bytes);
            CodingAuditSourceFile {
                path: (*path).to_owned(),
                prior_path: None,
                before_sha256: Some(Sha256Digest::hash(before.as_bytes())),
                after_sha256: Some(Sha256Digest::hash(after.as_bytes())),
                before_bytes: Some(*bytes as u64),
                after_bytes: Some(*bytes as u64),
                before_content: Some(before),
                after_content: Some(after),
                before_mode: Some(0o100_644),
                after_mode: Some(0o100_644),
                binary: false,
                generated: false,
            }
        })
        .collect();
    CodingSlicedAuditSource::new(
        Sha256Digest::hash(b"route-candidate"),
        Sha256Digest::hash(b"route-base"),
        true,
        files,
    )
}

#[test]
fn production_repository_context_route_is_selected_from_exact_change_shape() {
    let repository = repository().with_context_routing(CodingContextRoutePolicy::default());
    assert_eq!(
        repository.pre_completion_context_route(&changed_source(&[("src/value.c", 128)])),
        Some(CodingContextRoute::Direct)
    );
    assert_eq!(
        repository.pre_completion_context_route(&changed_source(&[
            ("src/a.c", 128),
            ("src/b.c", 128),
            ("src/c.c", 128),
        ])),
        Some(CodingContextRoute::AtomicBatch)
    );
    assert_eq!(
        repository.pre_completion_context_route(&changed_source(&[("src/value.c", 140 * 1024,)])),
        Some(CodingContextRoute::Sliced)
    );
}

#[test]
fn context_route_counts_only_the_present_side_of_added_and_deleted_files() {
    let repository = repository().with_context_routing(CodingContextRoutePolicy::default());
    let content = "owner-facing result\n";
    let added = CodingSlicedAuditSource::new(
        Sha256Digest::hash(b"added-candidate"),
        Sha256Digest::hash(b"added-base"),
        true,
        vec![CodingAuditSourceFile {
            path: "RESULT.md".to_owned(),
            prior_path: None,
            before_content: None,
            after_content: Some(content.to_owned()),
            before_sha256: None,
            after_sha256: Some(Sha256Digest::hash(content.as_bytes())),
            before_bytes: None,
            after_bytes: Some(content.len() as u64),
            before_mode: None,
            after_mode: Some(0o100_644),
            binary: false,
            generated: false,
        }],
    );
    assert_eq!(
        repository.pre_completion_context_route(&added),
        Some(CodingContextRoute::Direct)
    );

    let deleted = CodingSlicedAuditSource::new(
        Sha256Digest::hash(b"deleted-candidate"),
        Sha256Digest::hash(b"deleted-base"),
        true,
        vec![CodingAuditSourceFile {
            path: "README.md".to_owned(),
            prior_path: None,
            before_content: Some(content.to_owned()),
            after_content: None,
            before_sha256: Some(Sha256Digest::hash(content.as_bytes())),
            after_sha256: None,
            before_bytes: Some(content.len() as u64),
            after_bytes: None,
            before_mode: Some(0o100_644),
            after_mode: None,
            binary: false,
            generated: false,
        }],
    );
    assert_eq!(
        repository.pre_completion_context_route(&deleted),
        Some(CodingContextRoute::Direct)
    );
}

#[test]
fn list_read_replace_and_test_preserve_exact_candidate_state() {
    let mut repository = repository();
    let initial_digest = repository.candidate_sha256();

    let listed = repository
        .execute(&call(REPOSITORY_LIST_TOOL, json!({})), &mut || false)
        .expect("list repository");
    assert_eq!(listed.as_array().map(Vec::len), Some(2));
    let read = repository
        .execute(
            &call(REPOSITORY_READ_TOOL, json!({"path": "src/value.c"})),
            &mut || false,
        )
        .expect("read candidate");
    assert_eq!(read["content"], "int value(void) { return 0; }");

    let replaced = repository
        .execute(
            &call(
                REPOSITORY_REPLACE_TOOL,
                json!({
                    "path": "src/value.c",
                    "content": "int value(void) { return 37; }"
                }),
            ),
            &mut || false,
        )
        .expect("replace candidate");
    assert_ne!(repository.candidate_sha256(), initial_digest);
    assert_eq!(replaced["candidate"], "current-candidate");
    assert_eq!(repository.verifier_status(), CodingVerifierStatus::NotRun);

    let tested = repository
        .execute(&call(REPOSITORY_TEST_TOOL, json!({})), &mut || false)
        .expect("test candidate");
    assert_eq!(tested["passed"], true);
    assert!(tested.get("evidence").is_none());
    assert_eq!(repository.verifier_status(), CodingVerifierStatus::Passed);
    assert_eq!(repository.verifier().runs, 1);
    assert_eq!(repository.verification_history().len(), 1);
    assert_eq!(
        repository.verification_history()[0].evidence,
        json!({"test_count": 1})
    );

    repository
        .execute(
            &call(
                REPOSITORY_REPLACE_TOOL,
                json!({"path": "src/value.c", "content": "int value(void) { return 1; }"}),
            ),
            &mut || false,
        )
        .expect("replace after passing test");
    assert_eq!(repository.verifier_status(), CodingVerifierStatus::NotRun);
}

#[test]
fn checkpoint_reconstructs_settled_repository_state_without_copying_source_or_hidden_evidence() {
    let mut repository = repository();
    repository
        .execute(
            &call(
                REPOSITORY_REPLACE_TOOL,
                json!({
                    "path": "src/value.c",
                    "content": "int value(void) { return 37; }"
                }),
            ),
            &mut || false,
        )
        .expect("replace candidate");
    repository
        .execute(&call(REPOSITORY_TEST_TOOL, json!({})), &mut || false)
        .expect("verify candidate");

    let checkpoint = repository
        .model_context_checkpoint()
        .expect("sealed repository checkpoint");
    let bytes = serde_json::to_vec(&checkpoint).expect("checkpoint JSON");
    assert!(bytes.len() < 64 * 1024);
    assert_eq!(checkpoint["kind"], "sealed_repository_checkpoint_v1");
    assert_eq!(
        checkpoint["candidate_sha256"],
        json!(repository.candidate_sha256())
    );
    assert_eq!(checkpoint["verifier_status"], "passed");
    assert_eq!(checkpoint["verification_attempts"], 1);
    assert_eq!(checkpoint["latest_verification"]["passed"], true);
    assert_eq!(
        checkpoint["latest_verification"]["summary"],
        "all hidden tests passed"
    );
    assert_eq!(checkpoint["writable_files"][0]["path"], "src/value.c");
    assert_eq!(checkpoint["writable_files"][0]["bytes"], 30);
    assert!(checkpoint["writable_files"][0]["file_sha256"].is_string());
    let text = String::from_utf8(bytes).expect("checkpoint UTF-8");
    assert!(!text.contains("return 37"));
    assert!(!text.contains("test_count"));
}

#[test]
fn qualification_snapshot_retains_writable_candidate_but_not_hidden_verifier_material() {
    let mut repository = repository();
    repository
        .execute(
            &call(
                REPOSITORY_REPLACE_TOOL,
                json!({
                    "path": "src/value.c",
                    "content": "int value(void) { return 37; }"
                }),
            ),
            &mut || false,
        )
        .expect("replace candidate");
    repository
        .execute(&call(REPOSITORY_TEST_TOOL, json!({})), &mut || false)
        .expect("verify candidate");

    let snapshot = repository
        .qualification_evidence_snapshot()
        .expect("qualification evidence snapshot");
    assert_eq!(
        snapshot["kind"],
        "sealed_repository_qualification_evidence_v1"
    );
    assert_eq!(
        snapshot["candidate_sha256"],
        json!(repository.candidate_sha256())
    );
    let files = snapshot["repository_files"].as_array().expect("files");
    let readme = files
        .iter()
        .find(|file| file["path"] == "README.md")
        .expect("read-only file");
    assert!(readme.get("content").is_none());
    let source = files
        .iter()
        .find(|file| file["path"] == "src/value.c")
        .expect("writable file");
    assert_eq!(source["content"], "int value(void) { return 37; }");
    let text = serde_json::to_string(&snapshot).expect("snapshot JSON");
    assert!(!text.contains("hidden value test failed"));
    assert!(!text.contains("test_count"));
    assert!(snapshot["retained_verifications"][0]["evidence_sha256"].is_string());
}

#[test]
fn failed_verifier_observations_share_one_lineage_and_change_only_on_a_new_run() {
    let mut repository = repository();
    assert!(repository.repair_problem_observation().is_none());

    repository
        .execute(&call(REPOSITORY_TEST_TOOL, json!({})), &mut || false)
        .expect("initial failing verification");
    let initial = repository
        .repair_problem_observation()
        .expect("failed verifier repair problem");
    assert_eq!(
        initial.lineage["kind"],
        "sealed_repository_candidate_correctness_v1"
    );
    assert_eq!(initial.observation["verification_sequence"], 1);
    assert_eq!(
        initial.observation["candidate_sha256"],
        json!(repository.candidate_sha256())
    );
    assert!(initial.observation["summary_sha256"].is_string());
    assert!(initial.observation["evidence_sha256"].is_string());
    let serialized = serde_json::to_string(&initial).expect("repair problem JSON");
    assert!(!serialized.contains("hidden value test failed"));
    assert!(!serialized.contains("test_count"));

    repository
        .execute(
            &call(REPOSITORY_READ_TOOL, json!({"path": "src/value.c"})),
            &mut || false,
        )
        .expect("read failed candidate");
    assert_eq!(
        repository.repair_problem_observation(),
        Some(initial.clone())
    );

    repository
        .execute(&call(REPOSITORY_TEST_TOOL, json!({})), &mut || false)
        .expect("rerun unchanged failing candidate");
    let rerun = repository
        .repair_problem_observation()
        .expect("new verifier observation");
    assert_eq!(rerun.lineage, initial.lineage);
    assert_ne!(rerun.observation, initial.observation);
    assert_eq!(rerun.observation["verification_sequence"], 2);

    repository
        .execute(
            &call(
                REPOSITORY_REPLACE_TOOL,
                json!({
                    "path": "src/value.c",
                    "content": "int value(void) { return 37; }"
                }),
            ),
            &mut || false,
        )
        .expect("repair candidate");
    assert!(repository.repair_problem_observation().is_none());
}

#[test]
fn exact_edit_is_controller_bound_unique_and_invalidates_verification() {
    let mut repository = repository();
    let current = repository
        .execute(
            &call(REPOSITORY_READ_TOOL, json!({"path": "src/value.c"})),
            &mut || false,
        )
        .expect("read current candidate");
    assert!(current.get("file_sha256").is_none());
    let edited = repository
        .execute(
            &call(
                REPOSITORY_EDIT_TOOL,
                json!({
                    "path": "src/value.c",
                    "old": "return 0;",
                    "new": "return 37;"
                }),
            ),
            &mut || false,
        )
        .expect("edit exact unique text");
    assert_eq!(edited["bytes"], 30);
    assert_eq!(repository.verifier_status(), CodingVerifierStatus::NotRun);
    let tested = repository
        .execute(&call(REPOSITORY_TEST_TOOL, json!({})), &mut || false)
        .expect("verify edited candidate");
    assert_eq!(tested["passed"], true);

    let current_digest = Sha256Digest::hash(b"int value(void) { return 37; }");
    for (expected_file_sha256, old, expected_error) in [
        (
            "0".repeat(64),
            "return 37;",
            SealedRepositoryCallError::StaleCandidate,
        ),
        (
            current_digest.to_string(),
            "",
            SealedRepositoryCallError::EmptyEdit,
        ),
        (
            current_digest.to_string(),
            "not present",
            SealedRepositoryCallError::NonUniqueEdit,
        ),
    ] {
        let result = repository.execute(
            &call(
                REPOSITORY_EDIT_TOOL,
                json!({
                    "path": "src/value.c",
                    "expected_file_sha256": expected_file_sha256,
                    "old": old,
                    "new": "replacement"
                }),
            ),
            &mut || false,
        );
        assert!(matches!(
            result,
            Err(SealedRepositoryExecutionError::Call(actual)) if actual == expected_error
        ));
    }

    let duplicate = repository.execute(
        &call(
            REPOSITORY_EDIT_TOOL,
            json!({
                "path": "src/value.c",
                "old": " ",
                "new": "_"
            }),
        ),
        &mut || false,
    );
    assert!(matches!(
        duplicate,
        Err(SealedRepositoryExecutionError::Call(
            SealedRepositoryCallError::NonUniqueEdit
        ))
    ));
    assert_eq!(repository.verifier_status(), CodingVerifierStatus::Passed);
}

#[test]
fn batch_edit_applies_one_causal_cluster_atomically_before_verification() {
    let mut repository = SealedRepositoryEnvironment::new(
        vec![SealedRepositoryFile {
            path: "candidate.rs".to_owned(),
            content: "use Missing;\nlet tasks = parse();\nlet slot = args[2];\n".to_owned(),
            writable: true,
        }],
        SealedRepositoryLimits {
            max_file_bytes: 256,
            max_total_bytes: 256,
        },
        FixtureVerifier::default(),
    )
    .expect("batch fixture");
    let digest = Sha256Digest::hash(b"use Missing;\nlet tasks = parse();\nlet slot = args[2];\n");
    let edited = repository
        .execute(
            &call(
                REPOSITORY_EDIT_BATCH_TOOL,
                json!({
                    "path": "candidate.rs",
                    "expected_file_sha256": digest,
                    "edits": [
                        {"old": "use Missing;", "new": "use Present;"},
                        {"old": "let tasks", "new": "let mut tasks"},
                        {"old": "args[2]", "new": "args[3]"}
                    ]
                }),
            ),
            &mut || false,
        )
        .expect("atomic causal repair");
    assert_eq!(edited["edit_count"], 3);
    assert_eq!(repository.verifier_status(), CodingVerifierStatus::NotRun);
    let content = repository
        .files()
        .unwrap()
        .into_iter()
        .find(|file| file.path == "candidate.rs")
        .expect("candidate file")
        .content;
    assert_eq!(
        content,
        "use Present;\nlet mut tasks = parse();\nlet slot = args[3];\n"
    );
}

#[test]
fn batch_edit_catalog_schema_is_bounded_and_closed() {
    let repository = repository();
    let definition = repository
        .tool_definitions()
        .iter()
        .find(|definition| definition.name == REPOSITORY_EDIT_BATCH_TOOL)
        .expect("batch edit definition");
    assert!(definition.description.contains("Atomically"));
    assert_eq!(definition.input_schema["additionalProperties"], false);
    assert_eq!(
        definition.input_schema["properties"]["edits"]["minItems"],
        1
    );
    assert_eq!(
        definition.input_schema["properties"]["edits"]["maxItems"],
        8
    );
    assert_eq!(
        definition.input_schema["properties"]["edits"]["items"]["additionalProperties"],
        false
    );
    assert_eq!(
        definition.input_schema["properties"]["path"]["enum"],
        json!(["src/value.c"])
    );
}

#[test]
fn invalid_batch_edit_has_no_partial_effect() {
    let mut repository = SealedRepositoryEnvironment::new(
        vec![SealedRepositoryFile {
            path: "candidate.txt".to_owned(),
            content: "alpha beta gamma".to_owned(),
            writable: true,
        }],
        SealedRepositoryLimits {
            max_file_bytes: 64,
            max_total_bytes: 64,
        },
        FixtureVerifier::default(),
    )
    .expect("batch fixture");
    let digest = Sha256Digest::hash(b"alpha beta gamma");

    let overlapping = repository.execute(
        &call(
            REPOSITORY_EDIT_BATCH_TOOL,
            json!({
                "path": "candidate.txt",
                "expected_file_sha256": digest,
                "edits": [
                    {"old": "alpha beta", "new": "first"},
                    {"old": "beta gamma", "new": "second"}
                ]
            }),
        ),
        &mut || false,
    );
    assert!(matches!(
        overlapping,
        Err(SealedRepositoryExecutionError::Call(
            SealedRepositoryCallError::OverlappingEdits
        ))
    ));
    assert_eq!(repository.files().unwrap()[0].content, "alpha beta gamma");

    let absent_second_edit = repository.execute(
        &call(
            REPOSITORY_EDIT_BATCH_TOOL,
            json!({
                "path": "candidate.txt",
                "expected_file_sha256": digest,
                "edits": [
                    {"old": "alpha", "new": "changed"},
                    {"old": "not present", "new": "never applied"}
                ]
            }),
        ),
        &mut || false,
    );
    assert!(matches!(
        absent_second_edit,
        Err(SealedRepositoryExecutionError::Call(
            SealedRepositoryCallError::NonUniqueEdit
        ))
    ));
    assert_eq!(repository.files().unwrap()[0].content, "alpha beta gamma");
}

#[test]
fn only_no_effect_model_correctable_call_errors_become_typed_observations() {
    let repository = repository();
    let proposal = call(REPOSITORY_EDIT_TOOL, json!({}));
    for (error, error_code) in [
        (SealedRepositoryCallError::UnadmittedPath, "unadmitted_path"),
        (SealedRepositoryCallError::ReadOnlyPath, "read_only_path"),
        (SealedRepositoryCallError::StaleCandidate, "stale_candidate"),
        (SealedRepositoryCallError::EmptyEdit, "empty_edit"),
        (SealedRepositoryCallError::NonUniqueEdit, "non_unique_edit"),
        (
            SealedRepositoryCallError::OverlappingEdits,
            "overlapping_edits",
        ),
        (SealedRepositoryCallError::FileTooLarge, "file_too_large"),
        (
            SealedRepositoryCallError::RepositoryTooLarge,
            "repository_too_large",
        ),
    ] {
        let error = SealedRepositoryExecutionError::<io::Error>::Call(error);
        let observation = repository
            .recoverable_execution_failure(&proposal, &error)
            .expect("model-correctable observation");
        assert_eq!(observation["status"], "failed");
        assert_eq!(observation["error_code"], error_code);
        assert_eq!(observation["recoverable"], true);
        assert_eq!(observation["tool"], REPOSITORY_EDIT_TOOL);
        assert_eq!(observation["candidate"], "current-candidate");
        assert_eq!(observation["verifier_status"], "not_run");
        assert!(observation["detail"].as_str().is_some_and(|value| {
            !value.is_empty() && value.contains("no repository state changed")
        }));
    }

    for error in [
        SealedRepositoryCallError::InvalidArguments,
        SealedRepositoryCallError::InvalidVerification,
        SealedRepositoryCallError::VerificationHistoryFull,
        SealedRepositoryCallError::UnknownTool,
    ] {
        let error = SealedRepositoryExecutionError::<io::Error>::Call(error);
        assert!(
            repository
                .recoverable_execution_failure(&proposal, &error)
                .is_none()
        );
    }

    let verifier = SealedRepositoryExecutionError::Verifier(io::Error::other("offline"));
    assert!(
        repository
            .recoverable_execution_failure(&proposal, &verifier)
            .is_none()
    );

    let scoped_proposal = call(
        REPOSITORY_EDIT_TOOL,
        json!({
            "path": "src/value.c",
            "expected_file_sha256": repository.candidate_sha256(),
            "old": " ",
            "new": "_"
        }),
    );
    let no_effect = repository
        .recoverable_execution_failure(
            &scoped_proposal,
            &SealedRepositoryExecutionError::<io::Error>::Call(
                SealedRepositoryCallError::NonUniqueEdit,
            ),
        )
        .expect("recoverable no-effect result");
    let problem = repository
        .recoverable_tool_problem_observation(&scoped_proposal, &no_effect)
        .expect("causal tool problem");
    assert_eq!(
        problem.lineage["kind"],
        "sealed_repository_recoverable_tool_problem_v1"
    );
    assert_eq!(problem.lineage["tool"], REPOSITORY_EDIT_TOOL);
    assert_eq!(problem.lineage["error_code"], "non_unique_edit");
    assert_eq!(problem.lineage["target_path"], "src/value.c");
    assert_eq!(problem.lineage["candidate"], "current-candidate");
}

#[test]
fn construction_rejects_invalid_shapes_before_tools_exist() {
    let limits = SealedRepositoryLimits {
        max_file_bytes: 32,
        max_total_bytes: 64,
    };
    for path in ["", "/absolute", "../escape", "safe/../escape", "bad\\path"] {
        let result = SealedRepositoryEnvironment::new(
            vec![SealedRepositoryFile {
                path: path.to_owned(),
                content: "x".to_owned(),
                writable: true,
            }],
            limits,
            FixtureVerifier::default(),
        );
        assert!(matches!(
            result,
            Err(SealedRepositoryBuildError::InvalidPath { .. })
        ));
    }

    let duplicate = SealedRepositoryEnvironment::new(
        vec![
            SealedRepositoryFile {
                path: "same".to_owned(),
                content: "a".to_owned(),
                writable: true,
            },
            SealedRepositoryFile {
                path: "same".to_owned(),
                content: "b".to_owned(),
                writable: false,
            },
        ],
        limits,
        FixtureVerifier::default(),
    );
    assert!(matches!(
        duplicate,
        Err(SealedRepositoryBuildError::DuplicatePath { .. })
    ));

    let no_writes = SealedRepositoryEnvironment::new(
        vec![SealedRepositoryFile {
            path: "read-only".to_owned(),
            content: "x".to_owned(),
            writable: false,
        }],
        limits,
        FixtureVerifier::default(),
    );
    assert!(matches!(
        no_writes,
        Err(SealedRepositoryBuildError::NoWritableFiles)
    ));
}

#[test]
fn runtime_rechecks_paths_sizes_and_read_only_state() {
    let mut repository = repository();
    let unadmitted = repository.execute(
        &call(REPOSITORY_READ_TOOL, json!({"path": "../secret"})),
        &mut || false,
    );
    assert!(matches!(
        unadmitted,
        Err(SealedRepositoryExecutionError::Call(
            SealedRepositoryCallError::UnadmittedPath
        ))
    ));

    let read_only = repository.execute(
        &call(
            REPOSITORY_REPLACE_TOOL,
            json!({"path": "README.md", "content": "changed"}),
        ),
        &mut || false,
    );
    assert!(matches!(
        read_only,
        Err(SealedRepositoryExecutionError::Call(
            SealedRepositoryCallError::ReadOnlyPath
        ))
    ));

    let oversized = repository.execute(
        &call(
            REPOSITORY_REPLACE_TOOL,
            json!({"path": "src/value.c", "content": "x".repeat(257)}),
        ),
        &mut || false,
    );
    assert!(matches!(
        oversized,
        Err(SealedRepositoryExecutionError::Call(
            SealedRepositoryCallError::FileTooLarge
        ))
    ));
}

#[test]
fn exact_edit_limit_uses_the_true_post_edit_length() {
    let mut repository = SealedRepositoryEnvironment::new(
        vec![SealedRepositoryFile {
            path: "candidate.txt".to_owned(),
            content: "aaaaabbbbb".to_owned(),
            writable: true,
        }],
        SealedRepositoryLimits {
            max_file_bytes: 12,
            max_total_bytes: 12,
        },
        FixtureVerifier::default(),
    )
    .expect("repository");
    let digest = Sha256Digest::hash(b"aaaaabbbbb").to_string();
    let result = repository.execute(
        &call(
            REPOSITORY_EDIT_TOOL,
            json!({
                "path": "candidate.txt",
                "expected_file_sha256": digest,
                "old": "aaaaa",
                "new": "0123456789"
            }),
        ),
        &mut || false,
    );
    assert!(matches!(
        result,
        Err(SealedRepositoryExecutionError::Call(
            SealedRepositoryCallError::FileTooLarge
        ))
    ));
}

#[test]
fn verifier_infrastructure_failure_is_distinct_from_failed_tests() {
    let mut repository = repository();
    let failed_test = repository
        .execute(&call(REPOSITORY_TEST_TOOL, json!({})), &mut || false)
        .expect("ordinary failing test is an observation");
    assert_eq!(failed_test["passed"], false);
    assert_eq!(repository.verifier_status(), CodingVerifierStatus::Failed);

    repository.verifier_mut().fail_infrastructure = true;
    let failed_infrastructure =
        repository.execute(&call(REPOSITORY_TEST_TOOL, json!({})), &mut || false);
    assert!(matches!(
        failed_infrastructure,
        Err(SealedRepositoryExecutionError::Verifier(_))
    ));
    assert_eq!(repository.verifier_status(), CodingVerifierStatus::Failed);
}

#[test]
fn snapshot_digest_is_order_independent_but_content_and_write_state_sensitive() {
    let limits = SealedRepositoryLimits::default();
    let files = vec![
        SealedRepositoryFile {
            path: "b".to_owned(),
            content: "two".to_owned(),
            writable: false,
        },
        SealedRepositoryFile {
            path: "a".to_owned(),
            content: "one".to_owned(),
            writable: true,
        },
    ];
    let first = SealedRepositoryEnvironment::new(files.clone(), limits, FixtureVerifier::default())
        .expect("first repository");
    let mut reversed = files.clone();
    reversed.reverse();
    let second = SealedRepositoryEnvironment::new(reversed, limits, FixtureVerifier::default())
        .expect("second repository");
    assert_eq!(first.candidate_sha256(), second.candidate_sha256());

    let mut changed = files;
    changed[1].writable = false;
    changed[0].writable = true;
    let changed = SealedRepositoryEnvironment::new(changed, limits, FixtureVerifier::default())
        .expect("changed write-state repository");
    assert_ne!(first.candidate_sha256(), changed.candidate_sha256());
}

#[derive(Default)]
struct ModeSensitiveVerifier {
    runs: usize,
}

impl CandidateVerifier for ModeSensitiveVerifier {
    type Error = io::Error;

    fn verify(
        &mut self,
        _files: &[SealedRepositoryFile],
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<CandidateVerification, Self::Error> {
        Ok(CandidateVerification {
            passed: false,
            summary: "mode map was not supplied".to_owned(),
            evidence: json!({"mode_sensitive": true}),
        })
    }

    fn verify_with_modes(
        &mut self,
        files: &[SealedRepositoryFile],
        modes: &std::collections::BTreeMap<String, u32>,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<CandidateVerification, Self::Error> {
        self.runs += 1;
        let passed = modes.get("scripts/run.sh") == Some(&0o100_755)
            && files.iter().any(|file| {
                file.path == "src/renamed.rs" && file.content.contains("value() -> u8 { 2 }")
            })
            && files.iter().any(|file| file.path == "src/new.rs")
            && files.iter().all(|file| file.path != "src/delete.rs");
        Ok(CandidateVerification {
            passed,
            summary: if passed {
                "transaction candidate passed"
            } else {
                "transaction candidate failed"
            }
            .to_owned(),
            evidence: json!({"mode_sensitive": true}),
        })
    }
}

fn transaction_repository() -> SealedRepositoryEnvironment<ModeSensitiveVerifier> {
    SealedRepositoryEnvironment::new(
        vec![
            SealedRepositoryFile {
                path: "README.md".to_owned(),
                content: "fixture".to_owned(),
                writable: false,
            },
            SealedRepositoryFile {
                path: "scripts/run.sh".to_owned(),
                content: "#!/bin/sh\nexit 0\n".to_owned(),
                writable: true,
            },
            SealedRepositoryFile {
                path: "src/delete.rs".to_owned(),
                content: "obsolete\n".to_owned(),
                writable: true,
            },
            SealedRepositoryFile {
                path: "src/main.rs".to_owned(),
                content: "fn main() { println!(\"old\"); }\n".to_owned(),
                writable: true,
            },
            SealedRepositoryFile {
                path: "src/old.rs".to_owned(),
                content: "pub fn value() -> u8 { 1 }\n".to_owned(),
                writable: true,
            },
        ],
        SealedRepositoryLimits {
            max_file_bytes: 512,
            max_total_bytes: 4096,
        },
        ModeSensitiveVerifier::default(),
    )
    .expect("transaction repository")
}

#[test]
#[allow(clippy::too_many_lines)] // One scenario proves every atomic operation and provenance edge.
fn multi_file_transaction_commits_all_operation_kinds_and_preserves_audit_provenance() {
    let mut repository = transaction_repository();
    let initial_candidate = repository.candidate_sha256();
    let result = repository
        .execute(
            &call(
                REPOSITORY_TRANSACTION_TOOL,
                json!({
                    "operations": [
                        {
                            "kind": "add",
                            "path": "src/new.rs",
                            "content": "pub fn added() -> bool { true }\n",
                            "mode": 0o100_644
                        },
                        {
                            "kind": "modify",
                            "path": "src/main.rs",
                            "edits": [{"old": "old", "new": "new"}]
                        },
                        {"kind": "delete", "path": "src/delete.rs"},
                        {
                            "kind": "rename",
                            "from_path": "src/old.rs",
                            "to_path": "src/renamed.rs",
                            "edits": [{"old": "{ 1 }", "new": "{ 2 }"}]
                        },
                        {
                            "kind": "mode_change",
                            "path": "scripts/run.sh",
                            "new_mode": 0o100_755
                        }
                    ]
                }),
            ),
            &mut || false,
        )
        .expect("atomic transaction");
    assert_eq!(result["status"], "applied");
    assert_eq!(result["candidate"], "current-candidate");
    assert_eq!(result["operation_count"], 5);
    assert!(result.get("candidate_sha256").is_none());
    assert_ne!(repository.candidate_sha256(), initial_candidate);
    assert_eq!(repository.file_mode("scripts/run.sh"), Some(0o100_755));
    let files = repository.files().unwrap();
    assert!(files.iter().any(|file| file.path == "src/new.rs"));
    assert!(
        files.iter().any(|file| {
            file.path == "src/main.rs" && file.content.contains("println!(\"new\")")
        })
    );
    assert!(
        files
            .iter()
            .any(|file| { file.path == "src/renamed.rs" && file.content.contains("{ 2 }") })
    );
    assert!(files.iter().all(|file| file.path != "src/delete.rs"));
    assert!(files.iter().all(|file| file.path != "src/old.rs"));

    let read_definition = repository
        .tool_definitions()
        .iter()
        .find(|definition| definition.name == REPOSITORY_READ_TOOL)
        .expect("read definition");
    let read_paths = read_definition.input_schema["properties"]["path"]["enum"]
        .as_array()
        .expect("read path enum");
    assert!(read_paths.contains(&json!("src/new.rs")));
    assert!(read_paths.contains(&json!("src/renamed.rs")));
    assert!(!read_paths.contains(&json!("src/delete.rs")));
    assert!(!read_paths.contains(&json!("src/old.rs")));

    let tested = repository
        .execute(&call(REPOSITORY_TEST_TOOL, json!({})), &mut || false)
        .expect("mode-sensitive verification");
    assert_eq!(tested["passed"], true);
    assert_eq!(repository.verifier().runs, 1);
    let source = repository
        .sliced_pre_completion_source()
        .expect("sliced audit source");
    let renamed = source
        .files
        .iter()
        .find(|file| file.path == "src/renamed.rs")
        .expect("renamed source");
    assert_eq!(renamed.prior_path.as_deref(), Some("src/old.rs"));
    assert_eq!(renamed.before_mode, Some(0o100_644));
    assert_eq!(renamed.after_mode, Some(0o100_644));
    let deleted = source
        .files
        .iter()
        .find(|file| file.path == "src/delete.rs")
        .expect("deleted source");
    assert!(deleted.before_content.is_some());
    assert!(deleted.after_content.is_none());
    let added = source
        .files
        .iter()
        .find(|file| file.path == "src/new.rs")
        .expect("added source");
    assert!(added.before_content.is_none());
    assert!(added.after_content.is_some());
    let mode_changed = source
        .files
        .iter()
        .find(|file| file.path == "scripts/run.sh")
        .expect("mode-changed source");
    assert_eq!(mode_changed.before_mode, Some(0o100_644));
    assert_eq!(mode_changed.after_mode, Some(0o100_755));
}

#[test]
fn invalid_later_transaction_operation_leaves_candidate_verifier_and_catalog_unchanged() {
    let mut repository = repository();
    repository
        .execute(
            &call(
                REPOSITORY_REPLACE_TOOL,
                json!({"path": "src/value.c", "content": "int value(void) { return 37; }"}),
            ),
            &mut || false,
        )
        .expect("passing content");
    repository
        .execute(&call(REPOSITORY_TEST_TOOL, json!({})), &mut || false)
        .expect("passing verification");
    let candidate = repository.candidate_sha256();
    let files = repository.files().unwrap();
    let definitions = repository.tool_definitions().to_vec();
    let proposal: SealedRepositoryTransactionProposal = serde_json::from_value(json!({
        "operations": [
            {
                "kind": "add",
                "path": "src/added.c",
                "content": "int added;\n",
                "mode": 0o100_644
            },
            {
                "kind": "modify",
                "path": "src/value.c",
                "edits": [{"old": "return 37", "new": "return 38"}]
            }
        ]
    }))
    .expect("proposal");
    let mut exact = repository
        .bind_transaction_proposal(proposal)
        .expect("bind exact transaction");
    let SealedRepositoryTransactionOperation::Modify {
        expected_file_sha256,
        ..
    } = &mut exact.operations[1]
    else {
        panic!("second operation must be modify")
    };
    *expected_file_sha256 = Sha256Digest::from_bytes([0; 32]);
    assert_eq!(
        repository.apply_transaction(&exact),
        Err(SealedRepositoryCallError::StaleCandidate)
    );
    assert_eq!(repository.candidate_sha256(), candidate);
    assert_eq!(repository.files().unwrap(), files);
    assert_eq!(repository.tool_definitions(), definitions);
    assert_eq!(repository.verifier_status(), CodingVerifierStatus::Passed);
}

#[test]
fn transaction_rejects_stale_candidate_preimage_and_mode_without_effect() {
    let repository = transaction_repository();
    let proposal: SealedRepositoryTransactionProposal = serde_json::from_value(json!({
        "operations": [{
            "kind": "modify",
            "path": "src/main.rs",
            "edits": [{"old": "old", "new": "new"}]
        }]
    }))
    .expect("proposal");
    let exact = repository
        .bind_transaction_proposal(proposal)
        .expect("exact transaction");

    let mut stale_candidate = exact.clone();
    stale_candidate.expected_candidate_sha256 = Sha256Digest::from_bytes([0; 32]);
    let mut repository = repository;
    let initial = repository.candidate_sha256();
    assert_eq!(
        repository.apply_transaction(&stale_candidate),
        Err(SealedRepositoryCallError::StaleCandidate)
    );

    let mut stale_preimage = exact.clone();
    let SealedRepositoryTransactionOperation::Modify {
        expected_file_sha256,
        ..
    } = &mut stale_preimage.operations[0]
    else {
        panic!("modify operation")
    };
    *expected_file_sha256 = Sha256Digest::from_bytes([0; 32]);
    assert_eq!(
        repository.apply_transaction(&stale_preimage),
        Err(SealedRepositoryCallError::StaleCandidate)
    );

    let mut stale_mode = exact;
    let SealedRepositoryTransactionOperation::Modify { expected_mode, .. } =
        &mut stale_mode.operations[0]
    else {
        panic!("modify operation")
    };
    *expected_mode = 0o100_755;
    assert_eq!(
        repository.apply_transaction(&stale_mode),
        Err(SealedRepositoryCallError::StaleMode)
    );
    assert_eq!(repository.candidate_sha256(), initial);
}

#[test]
fn transaction_rejects_scope_collisions_read_only_and_last_writable_delete() {
    let mut repository = SealedRepositoryEnvironment::new_with_writable_roots(
        vec![
            SealedRepositoryFile {
                path: "README.md".to_owned(),
                content: "read only".to_owned(),
                writable: false,
            },
            SealedRepositoryFile {
                path: "src/only.rs".to_owned(),
                content: "fn only() {}\n".to_owned(),
                writable: true,
            },
        ],
        vec!["src".to_owned()],
        SealedRepositoryLimits::default(),
        FixtureVerifier::default(),
    )
    .expect("scoped repository");
    let initial = repository.candidate_sha256();

    let outside = repository.execute(
        &call(
            REPOSITORY_TRANSACTION_TOOL,
            json!({"operations": [{
                "kind": "add",
                "path": "outside.rs",
                "content": "x",
                "mode": 0o100_644
            }]}),
        ),
        &mut || false,
    );
    assert!(matches!(
        outside,
        Err(SealedRepositoryExecutionError::Call(
            SealedRepositoryCallError::UnadmittedDestination
        ))
    ));

    let collision = repository.execute(
        &call(
            REPOSITORY_TRANSACTION_TOOL,
            json!({"operations": [
                {"kind": "add", "path": "src/new", "content": "x", "mode": 0o100_644},
                {"kind": "add", "path": "src/new/child", "content": "y", "mode": 0o100_644}
            ]}),
        ),
        &mut || false,
    );
    assert!(matches!(
        collision,
        Err(SealedRepositoryExecutionError::Call(
            SealedRepositoryCallError::TransactionPathConflict
        ))
    ));

    let read_only = repository.execute(
        &call(
            REPOSITORY_TRANSACTION_TOOL,
            json!({"operations": [{"kind": "delete", "path": "README.md"}]}),
        ),
        &mut || false,
    );
    assert!(matches!(
        read_only,
        Err(SealedRepositoryExecutionError::Call(
            SealedRepositoryCallError::ReadOnlyPath
        ))
    ));

    let last_writable = repository.execute(
        &call(
            REPOSITORY_TRANSACTION_TOOL,
            json!({"operations": [{"kind": "delete", "path": "src/only.rs"}]}),
        ),
        &mut || false,
    );
    assert!(matches!(
        last_writable,
        Err(SealedRepositoryExecutionError::Call(
            SealedRepositoryCallError::NoWritableFiles
        ))
    ));
    assert_eq!(repository.candidate_sha256(), initial);
}

#[test]
fn transaction_schema_is_closed_bounded_and_contains_no_model_echoed_identity() {
    let repository = transaction_repository();
    let definition = repository
        .tool_definitions()
        .iter()
        .find(|definition| definition.name == REPOSITORY_TRANSACTION_TOOL)
        .expect("transaction definition");
    assert_eq!(definition.input_schema["additionalProperties"], false);
    assert_eq!(
        definition.input_schema["properties"]["operations"]["minItems"],
        1
    );
    assert_eq!(
        definition.input_schema["properties"]["operations"]["maxItems"],
        64
    );
    let variants = definition.input_schema["properties"]["operations"]["items"]["oneOf"]
        .as_array()
        .expect("operation variants");
    assert_eq!(variants.len(), 5);
    assert!(
        variants
            .iter()
            .all(|variant| variant["additionalProperties"] == false)
    );
    let serialized = serde_json::to_string(definition).expect("definition JSON");
    assert!(!serialized.contains("sha256"));
    assert!(!serialized.contains("expected_candidate"));
    assert!(!serialized.contains("expected_file"));
    assert!(serialized.contains("active preimages"));
}
