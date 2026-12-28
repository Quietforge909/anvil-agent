use super::*;
use local_ai_tools::{FILE_EDIT_TOOL, FilesystemToolExecutorError};

const AT: &str = "2026-09-13T15:00:00Z";

struct Fixture {
    project: tempfile::TempDir,
    state: tempfile::TempDir,
    filesystem: NativeProjectFilesystem,
    evidence: EvidenceStore,
    catalog: ToolCatalog,
    project_catalog: ProjectCatalog,
    project_id: local_ai_core::ProjectId,
    proposal: ActionProposal,
    attempt: local_ai_tools::PinnedToolAttempt,
    controller: Controller,
}

impl Fixture {
    fn new(text: &str, edits: Value) -> Self {
        let project = tempdir().unwrap();
        let state = tempdir().unwrap();
        fs::write(project.path().join("value.txt"), text).unwrap();
        let filesystem = NativeProjectFilesystem::open(project.path(), 4_096, 64).unwrap();
        let evidence = EvidenceStore::open(state.path().join("evidence")).unwrap();
        let catalog = catalog();
        let project_id = local_ai_core::ProjectId::new();
        let mut project_catalog = ProjectCatalog::open(
            state.path().join("project.db"),
            project_id,
            project.path(),
            ProjectIndexLimits::default(),
            AT,
        )
        .unwrap();
        project_catalog.refresh(AT).unwrap();
        let required = grant("file.write", "workspace:fixture/value.txt");
        let mut input = json!({"path": "value.txt"});
        input["edits"] = edits;
        let id = ActionId::new();
        let attempt = pin(&catalog, FILE_EDIT_TOOL, id, &input, required.clone());
        let proposal = action(
            id,
            FILE_EDIT_TOOL,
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
            project_id,
            proposal,
            attempt,
            controller,
        }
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
        self.controller
            .run(&self.proposal, &mut executor, 200)
            .unwrap()
    }

    fn text(&self) -> String {
        fs::read_to_string(self.project.path().join("value.txt")).unwrap()
    }
}

#[test]
fn exact_edits_publish_once_preserve_unrelated_text_and_refresh_project() {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    let before = "\u{feff}name = 'café'\r\nvalue = 1\r\nkeep = True\r\n";
    let after = "\u{feff}name = '茶'\r\nvalue = 2\r\nkeep = True\r\n";
    let mut fixture = Fixture::new(
        before,
        json!([
            {"old": "'café'", "new": "'茶'"}, {"old": "value = 1", "new": "value = 2"}
        ]),
    );
    #[cfg(unix)]
    fs::set_permissions(
        fixture.project.path().join("value.txt"),
        fs::Permissions::from_mode(0o640),
    )
    .unwrap();
    #[cfg(windows)]
    local_ai_host::private_fs::restrict(&fixture.project.path().join("value.txt")).unwrap();
    fixture.project_catalog.refresh(AT).unwrap();
    let result = fixture.execute();
    assert_eq!(result.observation.status, ActionStatus::Passed);
    assert_eq!(fixture.text(), after);
    assert_eq!(
        result.observation.output["previous_sha256"],
        Sha256Digest::hash(before.as_bytes()).to_string()
    );
    assert_eq!(
        result.observation.output["project_refresh"]["project_context_current"],
        true
    );
    assert_eq!(
        result.observation.output["project_refresh"]["changed_paths"],
        json!(["value.txt"])
    );
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(fixture.project.path().join("value.txt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
    #[cfg(windows)]
    assert!(local_ai_host::private_fs::is_owner_private(&fixture.project.path().join("value.txt")).unwrap());
    fixture
        .evidence
        .verify(Sha256Digest::hash(before.as_bytes()))
        .unwrap();
    let replay = fixture.execute();
    assert!(!replay.executor_was_called);
    assert_eq!(replay.observation, result.observation);
    assert_eq!(fixture.text(), after);
}

#[test]
fn ambiguous_missing_and_overlapping_edits_never_publish_a_partial_batch() {
    for (before, edits) in [
        (
            "first = 1\nsecond = 2\n",
            json!([{"old":"first = 1","new":"first = 9"},{"old":"absent","new":"x"}]),
        ),
        ("same same", json!([{"old":"same","new":"changed"}])),
        ("aaa", json!([{"old":"aa","new":"b"}])),
        (
            "abcdef",
            json!([{"old":"abc","new":"x"},{"old":"bcde","new":"y"}]),
        ),
    ] {
        let mut fixture = Fixture::new(before, edits);
        let result = fixture.execute();
        assert_eq!(result.observation.status, ActionStatus::Failed);
        assert_eq!(
            result.observation.output["error_code"],
            "exact_edit_rejected"
        );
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
fn exact_edit_preserves_protected_paths_and_file_size_limits() {
    let mut protected = Fixture::new("before", json!([{"old":"before","new":"after"}]));
    protected.filesystem = NativeProjectFilesystem::open_protected(
        protected.project.path(),
        4_096,
        64,
        vec![ProjectPath::parse("value.txt").unwrap()],
    )
    .unwrap();
    assert_eq!(
        protected.execute().observation.output["error_code"],
        "write_outside_scope"
    );
    assert_eq!(protected.text(), "before");
    let mut oversized = Fixture::new("before", json!([{"old":"before","new":"x".repeat(4_097)}]));
    assert_eq!(
        oversized.execute().observation.output["error_code"],
        "file_too_large"
    );
    assert_eq!(oversized.text(), "before");
}

struct InterruptedEdit<'a> {
    filesystem: &'a NativeProjectFilesystem,
    project: &'a mut ProjectCatalog,
    evidence: &'a EvidenceStore,
    stage: u8,
}

impl ToolExecutor for InterruptedEdit<'_> {
    type Error = FilesystemToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        if self.stage > 0 {
            let prior = self
                .filesystem
                .read_text(&ProjectPath::parse("value.txt")?)?;
            self.evidence.put_bytes(prior.text.as_bytes())?;
            self.project
                .prepare_mutation(proposal.action_id, "value.txt", AT)?;
            if self.stage > 1 {
                self.filesystem.replace_text(&FileWriteRequest {
                    operation_id: proposal.action_id,
                    path: prior.path,
                    expected_sha256: Some(prior.sha256),
                    text: "prefix after suffix".into(),
                })?;
            }
        }
        Err(FilesystemToolExecutorError::AttemptMismatch)
    }
}

#[test]
fn reopened_controller_recovers_each_edit_boundary_without_reapplying() {
    for stage in 0..=2 {
        let mut fixture = Fixture::new(
            "prefix before suffix",
            json!([{"old":"before","new":"after"}]),
        );
        let mut interrupted = InterruptedEdit {
            filesystem: &fixture.filesystem,
            project: &mut fixture.project_catalog,
            evidence: &fixture.evidence,
            stage,
        };
        fixture
            .controller
            .run(&fixture.proposal, &mut interrupted, 200)
            .unwrap_err();
        // Reopen the durable stores: no cached original text or transformed
        // arguments survive in the executor used for reconciliation.
        fixture.controller = controller(
            fixture.state.path(),
            fixture.proposal.required_grant.clone(),
        );
        fixture.project_catalog = ProjectCatalog::open(
            fixture.state.path().join("project.db"),
            fixture.project_id,
            fixture.project.path(),
            ProjectIndexLimits::default(),
            AT,
        )
        .unwrap();
        fixture.evidence = EvidenceStore::open(fixture.state.path().join("evidence")).unwrap();
        let mut inspector = FilesystemToolExecutor::new_with_project_catalog(
            &fixture.filesystem,
            &fixture.evidence,
            &fixture.catalog,
            fixture.attempt.clone(),
            &mut fixture.project_catalog,
            AT,
        );
        let recovered = fixture
            .controller
            .reconcile_action(fixture.proposal.action_id, &mut inspector, 300)
            .unwrap();
        assert_eq!(
            recovered.observation.status,
            if stage == 2 {
                ActionStatus::Passed
            } else {
                ActionStatus::Failed
            }
        );
        let replay = fixture
            .controller
            .reconcile_action(fixture.proposal.action_id, &mut inspector, 301)
            .unwrap();
        assert!(!replay.reconciler_was_called);
        assert_eq!(replay.observation, recovered.observation);
        assert_eq!(
            fixture.text(),
            if stage == 2 {
                "prefix after suffix"
            } else {
                "prefix before suffix"
            }
        );
    }
}

#[test]
fn recovery_rejects_unrelated_postimages_and_missing_retained_original() {
    for missing_evidence in [false, true] {
        let mut fixture = Fixture::new(
            "prefix before suffix",
            json!([{"old":"before","new":"after"}]),
        );
        let mut interrupted = InterruptedEdit {
            filesystem: &fixture.filesystem,
            project: &mut fixture.project_catalog,
            evidence: &fixture.evidence,
            stage: 2,
        };
        fixture
            .controller
            .run(&fixture.proposal, &mut interrupted, 200)
            .unwrap_err();
        if missing_evidence {
            fs::remove_file(
                fixture
                    .evidence
                    .object_path(Sha256Digest::hash(b"prefix before suffix")),
            )
            .unwrap();
        } else {
            fs::write(fixture.project.path().join("value.txt"), "unrelated").unwrap();
        }
        let mut inspector = FilesystemToolExecutor::new_with_project_catalog(
            &fixture.filesystem,
            &fixture.evidence,
            &fixture.catalog,
            fixture.attempt.clone(),
            &mut fixture.project_catalog,
            AT,
        );
        assert!(
            fixture
                .controller
                .reconcile_action(fixture.proposal.action_id, &mut inspector, 300)
                .is_err()
        );
        assert!(
            fixture
                .controller
                .ledger()
                .settled_action_event(fixture.proposal.action_id)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            fixture.text(),
            if missing_evidence {
                "prefix after suffix"
            } else {
                "unrelated"
            }
        );
    }
}
