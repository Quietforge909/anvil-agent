//! Actual native directory I/O for copy-free workbench creation and recovery.
use local_ai_core::{
    ActionId, BranchId, ConversationId, DispositionId, EventId, GoalId, InboxEntryId, MessageId,
    OwnerId, PlanId, PlanNodeId, ProfileId, ProjectId, Sha256Digest, TaskId, WorkbenchId,
    WorkspaceGrantId,
};
use local_ai_host::private_fs;
use local_ai_memory::{MemoryStore, PlanNodeKind};
use local_ai_project::{
    ProjectCatalog, ProjectIndexLimits, WorkspaceGrantRegistration, WorkspaceGrantStore,
};
use local_ai_store::EvidenceStore;
use local_ai_tools::workspace::{
    DESKTOP_WORKFLOW_RECEIPT_FILE, DesktopWorkflowRequest, DesktopWorkflowSource,
    WorkbenchStorageKind,
};
use local_ai_tools::{
    AgentGoalPlanProposal, AgentGoalPlanStartRequest, AgentPlanNodeBindings, AgentPlanNodeProposal,
    AgentWorkflowError, AgentWorkflowManager, AgentWorkflowProfile, FileWriteRequest,
    NativeProjectFilesystem, ProjectPath,
};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};
const T: i64 = 1_788_000_000_000;
const ISO: &str = "2026-08-28T12:00:00Z";

struct Fixture {
    source: PathBuf,
    memory: MemoryStore,
    evidence: EvidenceStore,
    workflow: AgentWorkflowManager,
    catalog: ProjectCatalog,
    grants: WorkspaceGrantStore,
    owner: OwnerId,
    profile: ProfileId,
    index: ProjectId,
    grant: WorkspaceGrantId,
    registered: bool,
    // Drop database/root handles before cleaning this owned temporary tree.
    root: tempfile::TempDir,
}
impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        private_fs::restrict(root.path()).unwrap();
        let source = root.path().join("selected-project");
        private_fs::create_directory(&source).unwrap();
        fs::write(source.join("shared.txt"), b"original\n").unwrap();
        fs::write(source.join("retained.bin"), [0, 1, 2, 255]).unwrap();
        let source = source.canonicalize().unwrap();
        let index = ProjectId::new();
        let memory = MemoryStore::open(root.path().join("memory.db"), T).unwrap();
        let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
        let workflow = AgentWorkflowManager::open(AgentWorkflowProfile {
            version: 1,
            state_root: root.path().join("workflow"),
        })
        .unwrap()
        .with_owner_monitoring(true);
        let mut catalog = ProjectCatalog::open(
            root.path().join("catalog.db"),
            index,
            &source,
            ProjectIndexLimits::default(),
            ISO,
        )
        .unwrap();
        catalog.refresh(ISO).unwrap();
        let grants = WorkspaceGrantStore::open(root.path().join("grants"), &[]).unwrap();
        Self {
            root,
            source,
            memory,
            evidence,
            workflow,
            catalog,
            grants,
            owner: OwnerId::new(),
            profile: ProfileId::new(),
            index,
            grant: WorkspaceGrantId::new(),
            registered: false,
        }
    }
    fn request(&mut self, project: bool) -> DesktopWorkflowRequest {
        let task = TaskId::new();
        let node = PlanNodeId::new();
        let conversation = ConversationId::new();
        let owner_prompt = "Work together directly in the selected shared desktop folder.";
        let proposal = AgentGoalPlanProposal {
            immutable_objective: owner_prompt.into(),
            success_criteria: vec!["Keep project changes and recovery identity.".into()],
            constraints: vec!["Use the selected execution desktop.".into()],
            non_goals: vec!["Hosted inference.".into()],
            plan_reason: "Work on the shared directory and retain durable progress.".into(),
            nodes: vec![AgentPlanNodeProposal {
                label: "work".into(),
                parent_label: None,
                dependency_labels: vec![],
                kind: PlanNodeKind::Task,
                objective: owner_prompt.into(),
                editable_scope: vec![".".into()],
                expected_artifacts: vec!["shared.txt".into()],
                verification_keys: vec!["project-test".into()],
                capability_requirements: vec!["file.write".into(), "process.run".into()],
                tool_focus: None,
                resource_requirements: vec!["cpu".into()],
            }],
        };
        let approval = AgentWorkflowManager::goal_plan_approval_proposal(
            self.owner,
            owner_prompt,
            &proposal,
            EventId::new(),
            Sha256Digest::hash(b"desktop-component-verifier"),
            T + 2,
        )
        .unwrap();
        let approval_sha = self
            .evidence
            .put_bytes(&serde_json::to_vec(&approval).unwrap())
            .unwrap()
            .sha256;
        self.workflow
            .start_approved_goal_plan(
                &mut self.memory,
                &self.evidence,
                &AgentGoalPlanStartRequest {
                    conversation_id: conversation,
                    initial_branch_id: BranchId::new(),
                    source_message_id: MessageId::new(),
                    inbox_entry_id: InboxEntryId::new(),
                    task_id: task,
                    goal_id: GoalId::new(),
                    plan_id: PlanId::new(),
                    disposition_id: DispositionId::new(),
                    plan_event_id: EventId::new(),
                    profile_id: Some(self.profile),
                    project_id: project.then_some(self.index),
                    owner_prompt: owner_prompt.into(),
                    proposal,
                    node_bindings: AgentPlanNodeBindings {
                        by_label: BTreeMap::from([("work".into(), node)]),
                    },
                    approval,
                    approval_evidence_sha256: approval_sha,
                    owner_iana_zone: "America/Phoenix".into(),
                    session_started_at_ms: T,
                    prompt_occurred_at_ms: T + 1,
                },
            )
            .unwrap();
        let source = if project {
            if !self.registered {
                self.grants
                    .register(WorkspaceGrantRegistration {
                        grant_id: self.grant,
                        owner_id: self.owner,
                        profile_id: self.profile,
                        project_id: self.index,
                        name: "shared native project".into(),
                        root_path: self.source.clone(),
                        registered_at: ISO.into(),
                    })
                    .unwrap();
                self.grants
                    .begin_index(self.grant, self.owner, ISO)
                    .unwrap();
                self.grants
                    .complete_index_from_catalog(self.grant, self.owner, &self.catalog, ISO)
                    .unwrap();
                self.registered = true;
            }
            self.grants
                .attach(self.grant, self.owner, self.profile, conversation, ISO)
                .unwrap();
            DesktopWorkflowSource::Project {
                grant_id: self.grant,
                project_id: self.index,
                canonical_root: self.source.clone(),
            }
        } else {
            DesktopWorkflowSource::General {
                index_id: self.index,
                canonical_root: self.source.clone(),
            }
        };
        let approval = AgentWorkflowManager::approval_proposal(
            &self.memory,
            task,
            node,
            EventId::new(),
            Sha256Digest::hash(b"desktop-component-verifier"),
            T + 20,
        )
        .unwrap();
        let approval_sha = self
            .evidence
            .put_bytes(&serde_json::to_vec(&approval).unwrap())
            .unwrap()
            .sha256;
        DesktopWorkflowRequest {
            workbench_id: WorkbenchId::new(),
            task_id: task,
            node_id: node,
            execution_host_id: "desktop-A".into(),
            source,
            expected_snapshot_sha256: self
                .catalog
                .current_snapshot()
                .unwrap()
                .unwrap()
                .snapshot_sha256,
            approval,
            approval_evidence_sha256: approval_sha,
            created_at_ms: T + 30,
        }
    }
    fn prepare(
        &mut self,
        request: &DesktopWorkflowRequest,
    ) -> local_ai_tools::workspace::DesktopWorkflowDispatchView {
        let grants =
            matches!(request.source, DesktopWorkflowSource::Project { .. }).then_some(&self.grants);
        self.workflow
            .prepare_desktop(
                &mut self.memory,
                &self.evidence,
                grants,
                &self.catalog,
                request,
            )
            .unwrap()
    }
}
fn files(root: &Path) -> Vec<PathBuf> {
    let mut values = vec![];
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            values.extend(files(&path))
        } else {
            values.push(path)
        }
    }
    values.sort();
    values
}

#[test]
fn two_new_sessions_share_one_directory_without_a_shadow_or_project_copy() {
    let mut f = Fixture::new();
    let a = f.request(true);
    let b = f.request(true);
    let initial = fs::read(f.source.join("shared.txt")).unwrap();
    let first = f.prepare(&a);
    let second = f.prepare(&b);
    assert_eq!(first.receipt.source.root(), f.source);
    assert_eq!(second.receipt.source.root(), f.source);
    assert_ne!(first.receipt.workbench_path, second.receipt.workbench_path);
    assert_eq!(fs::read(f.source.join("shared.txt")).unwrap(), initial);
    assert!(!f.root.path().join("shadow").exists());
    assert_eq!(
        files(f.root.path())
            .iter()
            .filter(|p| p.file_name().unwrap() == "shared.txt")
            .count(),
        1
    );
    for view in [&first, &second] {
        view.receipt.verify().unwrap();
        let json = serde_json::to_string(&view.receipt).unwrap();
        assert!(
            !json.contains("candidate_id")
                && !json.contains("shadow_receipt")
                && !json.contains("candidate_revision")
        );
        assert_eq!(
            f.workflow
                .workbench_storage_kind(view.receipt.workbench_id)
                .unwrap(),
            Some(WorkbenchStorageKind::DesktopShared)
        );
    }
    let one = f
        .workflow
        .recover_desktop_tool_binding(
            &f.memory,
            &f.evidence,
            Some(&f.grants),
            a.workbench_id,
            "desktop-A",
        )
        .unwrap();
    let two = f
        .workflow
        .recover_desktop_tool_binding(
            &f.memory,
            &f.evidence,
            Some(&f.grants),
            b.workbench_id,
            "desktop-A",
        )
        .unwrap();
    assert_eq!(one.workspace_path, two.workspace_path);
    assert_eq!(one.workspace_path, f.source);
    assert!(
        one.access()
            .grants()
            .iter()
            .any(|grant| grant.name.as_str() == "file.write")
    );
    let fs1 = NativeProjectFilesystem::open(&one.workspace_path, 1_000_000, 100).unwrap();
    let fs2 = NativeProjectFilesystem::open(&two.workspace_path, 1_000_000, 100).unwrap();
    let path = ProjectPath::parse("shared.txt").unwrap();
    let before = fs1.read_text(&path).unwrap();
    fs1.replace_text(&FileWriteRequest {
        operation_id: ActionId::new(),
        path: path.clone(),
        expected_sha256: Some(before.sha256),
        text: "from first agent\n".into(),
    })
    .unwrap();
    let observed = fs2.read_text(&path).unwrap();
    assert_eq!(observed.text, "from first agent\n");
    fs2.replace_text(&FileWriteRequest {
        operation_id: ActionId::new(),
        path: path.clone(),
        expected_sha256: Some(observed.sha256),
        text: "from second agent\n".into(),
    })
    .unwrap();
    assert_eq!(fs1.read_text(&path).unwrap().text, "from second agent\n");
    assert_eq!(
        fs::read(f.source.join("retained.bin")).unwrap(),
        [0, 1, 2, 255]
    );
    drop(fs1);
    drop(fs2);
    let workflow_state = f.workflow.profile().clone();
    let memory_path = f.root.path().join("memory.db");
    drop(f.memory);
    drop(f.workflow);
    let mut memory = MemoryStore::open(memory_path, T + 40).unwrap();
    let workflow = AgentWorkflowManager::open(workflow_state)
        .unwrap()
        .with_owner_monitoring(true);
    for original in [first, second] {
        let resumed = workflow
            .resume_desktop(
                &mut memory,
                &f.evidence,
                Some(&f.grants),
                original.receipt.workbench_id,
            )
            .unwrap();
        assert_eq!(resumed.receipt, original.receipt);
        let binding = workflow
            .recover_desktop_tool_binding(
                &memory,
                &f.evidence,
                Some(&f.grants),
                resumed.receipt.workbench_id,
                "desktop-A",
            )
            .unwrap();
        assert_eq!(binding.workspace_path, f.source);
        assert_eq!(binding.task_id, resumed.receipt.task_id);
    }
    assert_eq!(
        fs::read_to_string(f.source.join("shared.txt")).unwrap(),
        "from second agent\n"
    );
}

#[test]
fn general_keeps_no_owner_project_and_requires_the_exact_host_and_root_identity() {
    let mut f = Fixture::new();
    let request = f.request(false);
    let view = f.prepare(&request);
    assert!(!f.registered);
    assert!(
        f.memory
            .active_goal_plan(request.task_id)
            .unwrap()
            .goal
            .project_id
            .is_none()
    );
    assert!(matches!(
        view.receipt.source,
        DesktopWorkflowSource::General { .. }
    ));
    assert!(view.receipt.grant_definition_sha256.is_none());
    assert!(matches!(
        f.workflow.recover_desktop_tool_binding(
            &f.memory,
            &f.evidence,
            None,
            request.workbench_id,
            "another-desktop"
        ),
        Err(AgentWorkflowError::ScopeMismatch)
    ));
    let binding = f
        .workflow
        .recover_desktop_tool_binding(
            &f.memory,
            &f.evidence,
            None,
            request.workbench_id,
            "desktop-A",
        )
        .unwrap();
    assert_eq!(binding.source_project_id, Some(f.index)); // internal index, not goal.project_id
    assert_eq!(binding.workspace_path, f.source);
    fs::rename(&f.source, f.root.path().join("retained-original-directory")).unwrap();
    private_fs::create_directory(&f.source).unwrap();
    fs::write(f.source.join("decoy.txt"), b"different directory").unwrap();
    assert!(matches!(
        f.workflow
            .resume_desktop(&mut f.memory, &f.evidence, None, request.workbench_id),
        Err(AgentWorkflowError::AuthorizationChanged)
    ));
}

#[test]
fn native_kind_never_falls_back_after_corruption_conflict_or_changed_replay() {
    let mut f = Fixture::new();
    let request = f.request(true);
    let view = f.prepare(&request);
    let replay = f.prepare(&request);
    assert_eq!(view.receipt, replay.receipt);
    let mut changed = request.clone();
    changed.execution_host_id = "another-desktop".into();
    assert!(matches!(
        f.workflow.prepare_desktop(
            &mut f.memory,
            &f.evidence,
            Some(&f.grants),
            &f.catalog,
            &changed
        ),
        Err(AgentWorkflowError::DispatchIdentityConflict)
    ));
    let path = view.receipt.entry_path.join(DESKTOP_WORKFLOW_RECEIPT_FILE);
    let original = fs::read(&path).unwrap();
    fs::write(&path, b"{invalid native receipt").unwrap();
    assert!(
        f.workflow
            .workbench_storage_kind(request.workbench_id)
            .is_err()
    );
    assert!(
        f.workflow
            .resume_desktop(
                &mut f.memory,
                &f.evidence,
                Some(&f.grants),
                request.workbench_id
            )
            .is_err()
    );
    fs::write(&path, original).unwrap();
    let legacy = view.receipt.entry_path.join("dispatch.json");
    drop(private_fs::create_file(&legacy, false).unwrap());
    assert!(matches!(
        f.workflow.workbench_storage_kind(request.workbench_id),
        Err(AgentWorkflowError::DispatchMismatch)
    ));
    assert!(
        f.workflow
            .resume_desktop(
                &mut f.memory,
                &f.evidence,
                Some(&f.grants),
                request.workbench_id
            )
            .is_err()
    );
    assert_eq!(
        fs::read(f.source.join("shared.txt")).unwrap(),
        b"original\n"
    );
}

#[test]
fn project_grant_revocation_is_retained_without_creating_a_replacement_workspace() {
    let mut f = Fixture::new();
    let request = f.request(true);
    let view = f.prepare(&request);
    f.grants.revoke(f.grant, f.owner, ISO).unwrap();
    assert!(matches!(
        f.workflow.resume_desktop(
            &mut f.memory,
            &f.evidence,
            Some(&f.grants),
            request.workbench_id
        ),
        Err(AgentWorkflowError::AuthorizationChanged)
    ));
    assert!(view.receipt.workbench_path.exists());
    assert!(!f.root.path().join("shadow").exists());
    assert_eq!(
        files(f.root.path())
            .iter()
            .filter(|p| p.file_name().unwrap() == "shared.txt")
            .count(),
        1
    );
}

#[test]
fn creation_rejects_substituted_root_and_project_general_scope_before_publication() {
    let mut f = Fixture::new();
    let request = f.request(true);
    let other = f.root.path().join("different-folder");
    private_fs::create_directory(&other).unwrap();
    let mut wrong = request.clone();
    wrong.source = DesktopWorkflowSource::Project {
        grant_id: f.grant,
        project_id: f.index,
        canonical_root: other.canonicalize().unwrap(),
    };
    assert!(matches!(
        f.workflow.prepare_desktop(
            &mut f.memory,
            &f.evidence,
            Some(&f.grants),
            &f.catalog,
            &wrong
        ),
        Err(AgentWorkflowError::ScopeMismatch)
    ));
    assert_eq!(
        f.workflow
            .workbench_storage_kind(request.workbench_id)
            .unwrap(),
        None
    );
    let mut wrong_general = request.clone();
    wrong_general.source = DesktopWorkflowSource::General {
        index_id: f.index,
        canonical_root: f.source.clone(),
    };
    assert!(matches!(
        f.workflow
            .prepare_desktop(&mut f.memory, &f.evidence, None, &f.catalog, &wrong_general),
        Err(AgentWorkflowError::ScopeMismatch)
    ));
    assert_eq!(
        f.workflow
            .workbench_storage_kind(request.workbench_id)
            .unwrap(),
        None
    );
    assert_eq!(
        fs::read(f.source.join("shared.txt")).unwrap(),
        b"original\n"
    );
}

#[test]
fn native_project_and_general_checkpoint_close_resume_keep_one_root_and_all_ids() {
    use local_ai_controller::WorkbenchStatus;
    for project in [true, false] {
        let mut f = Fixture::new();
        let request = f.request(project);
        let original = f.prepare(&request);
        fs::write(f.source.join("shared.txt"), b"progress before pause\n").unwrap();
        let note = f.evidence.put_bytes(&serde_json::to_vec(&serde_json::json!({
            "task_id":request.task_id,"note":"Continue work from the selected shared directory."
        })).unwrap()).unwrap().sha256;
        let checkpoint = f
            .workflow
            .checkpoint_desktop(
                &f.memory,
                &f.evidence,
                Some(&f.grants),
                &mut f.catalog,
                request.workbench_id,
                note,
                "pause for restart",
                T + 60,
                ISO,
            )
            .unwrap();
        checkpoint.checkpoint.verify().unwrap();
        assert_eq!(checkpoint.checkpoint.source.root(), f.source);
        assert_eq!(checkpoint.checkpoint.working_memory_sha256, note);
        assert_ne!(
            checkpoint.checkpoint.snapshot_sha256,
            original.receipt.initial_snapshot_sha256
        );
        assert_eq!(
            f.memory
                .active_goal_plan(request.task_id)
                .unwrap()
                .goal
                .project_id,
            project.then_some(f.index)
        );
        let workflow_profile = f.workflow.profile().clone();
        let memory_path = f.root.path().join("memory.db");
        drop(f.workflow);
        drop(f.memory);
        // Another worker may legitimately advance the same project while paused.
        fs::write(
            f.source.join("peer-progress.txt"),
            b"other worker kept working",
        )
        .unwrap();
        let workflow = AgentWorkflowManager::open(workflow_profile)
            .unwrap()
            .with_owner_monitoring(true);
        let mut memory = MemoryStore::open(memory_path, T + 70).unwrap();
        let still_paused = workflow
            .resume_desktop(
                &mut memory,
                &f.evidence,
                Some(&f.grants),
                request.workbench_id,
            )
            .unwrap();
        assert_eq!(still_paused.status, WorkbenchStatus::Checkpointed);
        assert!(
            workflow
                .resume_desktop_at(
                    &mut memory,
                    &f.evidence,
                    Some(&f.grants),
                    request.workbench_id,
                    T + 59
                )
                .is_err()
        );
        let resumed = workflow
            .resume_desktop_at(
                &mut memory,
                &f.evidence,
                Some(&f.grants),
                request.workbench_id,
                T + 80,
            )
            .unwrap();
        assert_eq!(resumed.status, WorkbenchStatus::Working);
        assert_eq!(resumed.receipt, original.receipt);
        assert_eq!(
            workflow
                .retained_desktop_checkpoint(
                    &memory,
                    &f.evidence,
                    Some(&f.grants),
                    request.workbench_id
                )
                .unwrap()
                .unwrap(),
            checkpoint
        );
        let binding = workflow
            .recover_desktop_tool_binding(
                &memory,
                &f.evidence,
                Some(&f.grants),
                request.workbench_id,
                "desktop-A",
            )
            .unwrap();
        assert_eq!(binding.workspace_path, f.source);
        assert_eq!(
            fs::read(f.source.join("shared.txt")).unwrap(),
            b"progress before pause\n"
        );
        assert_eq!(
            fs::read(f.source.join("peer-progress.txt")).unwrap(),
            b"other worker kept working"
        );
        assert!(!f.root.path().join("shadow").exists());
        assert_eq!(
            files(f.root.path())
                .iter()
                .filter(|p| p.file_name().unwrap() == "shared.txt")
                .count(),
            1
        );
        // Reopen and preserve the same working state; do not resume twice.
        assert_eq!(
            workflow
                .resume_desktop_at(
                    &mut memory,
                    &f.evidence,
                    Some(&f.grants),
                    request.workbench_id,
                    T + 81
                )
                .unwrap()
                .receipt,
            original.receipt
        );
    }
}

#[test]
fn native_project_and_general_query_exact_checkpoint_evidence_before_and_after_reopen() {
    use local_ai_controller::{WorkbenchEvidenceClass, WorkbenchEvidenceQueryResult};
    use local_ai_tools::workspace::AgentWorkflowEvidenceMaterialQueryResult;
    for project in [true, false] {
        let mut f = Fixture::new();
        let request = f.request(project);
        let view = f.prepare(&request);
        let grants = project.then_some(&f.grants);
        assert!(matches!(
            f.workflow
                .query_desktop_evidence(
                    &f.memory,
                    &f.evidence,
                    grants,
                    request.workbench_id,
                    "desktop-A",
                    Some(WorkbenchEvidenceClass::Checkpoint)
                )
                .unwrap(),
            WorkbenchEvidenceQueryResult::Unknown { .. }
        ));
        assert!(matches!(
            f.workflow
                .query_desktop_evidence_material(
                    &f.memory,
                    &f.evidence,
                    grants,
                    request.workbench_id,
                    "desktop-A",
                    Some(WorkbenchEvidenceClass::Checkpoint),
                    1024 * 1024
                )
                .unwrap(),
            AgentWorkflowEvidenceMaterialQueryResult::Unknown { .. }
        ));
        // The legacy API must not manufacture or seek a shadow receipt.
        assert!(
            f.workflow
                .query_evidence(request.workbench_id, None)
                .is_err()
        );
        assert!(
            f.workflow
                .query_evidence_material(&f.evidence, request.workbench_id, None, 1024 * 1024)
                .is_err()
        );
        let note = f
            .evidence
            .put_bytes(b"retained note for checkpoint evidence")
            .unwrap()
            .sha256;
        let checkpoint = f
            .workflow
            .checkpoint_desktop(
                &f.memory,
                &f.evidence,
                grants,
                &mut f.catalog,
                request.workbench_id,
                note,
                "retain exact checkpoint",
                T + 60,
                ISO,
            )
            .unwrap();
        let references = f
            .workflow
            .query_desktop_evidence(
                &f.memory,
                &f.evidence,
                grants,
                request.workbench_id,
                "desktop-A",
                Some(WorkbenchEvidenceClass::Checkpoint),
            )
            .unwrap();
        let WorkbenchEvidenceQueryResult::Found { records } = references else {
            panic!("checkpoint reference missing")
        };
        assert!(
            records
                .iter()
                .any(|record| record.evidence_sha256 == checkpoint.evidence_sha256)
        );
        let material = f
            .workflow
            .query_desktop_evidence_material(
                &f.memory,
                &f.evidence,
                grants,
                request.workbench_id,
                "desktop-A",
                Some(WorkbenchEvidenceClass::Checkpoint),
                1024 * 1024,
            )
            .unwrap();
        let AgentWorkflowEvidenceMaterialQueryResult::Found { records } = material.clone() else {
            panic!("checkpoint bytes missing")
        };
        let bytes = &records
            .iter()
            .find(|record| record.reference.evidence_sha256 == checkpoint.evidence_sha256)
            .unwrap()
            .bytes;
        assert_eq!(Sha256Digest::hash(bytes), checkpoint.evidence_sha256);
        assert_eq!(
            serde_json::from_slice::<local_ai_tools::workspace::DesktopWorkflowCheckpoint>(bytes)
                .unwrap(),
            checkpoint.checkpoint
        );
        assert!(matches!(
            f.workflow.query_desktop_evidence_material(
                &f.memory,
                &f.evidence,
                grants,
                request.workbench_id,
                "desktop-A",
                Some(WorkbenchEvidenceClass::Checkpoint),
                1
            ),
            Err(AgentWorkflowError::LimitExceeded)
        ));
        assert!(matches!(
            f.workflow.query_desktop_evidence(
                &f.memory,
                &f.evidence,
                grants,
                request.workbench_id,
                "other-host",
                None
            ),
            Err(AgentWorkflowError::ScopeMismatch)
        ));
        let profile = f.workflow.profile().clone();
        let memory_path = f.root.path().join("memory.db");
        drop(f.workflow);
        drop(f.memory);
        // Peer writes are legitimate: retained evidence stays exactly pinned.
        fs::write(
            f.source.join("peer-progress.txt"),
            b"concurrent source progress",
        )
        .unwrap();
        let workflow = AgentWorkflowManager::open(profile)
            .unwrap()
            .with_owner_monitoring(true);
        let memory = MemoryStore::open(memory_path, T + 70).unwrap();
        assert_eq!(
            workflow
                .query_desktop_evidence_material(
                    &memory,
                    &f.evidence,
                    grants,
                    request.workbench_id,
                    "desktop-A",
                    Some(WorkbenchEvidenceClass::Checkpoint),
                    1024 * 1024
                )
                .unwrap(),
            material
        );
        assert_eq!(view.receipt.source.root(), f.source);
        assert!(!f.root.path().join("shadow").exists());
        assert!(!view.receipt.entry_path.join("dispatch.json").exists());
    }
}

#[test]
fn native_evidence_rejects_wrong_context_mixed_receipts_and_corrupt_retained_material() {
    use local_ai_controller::WorkbenchEvidenceClass;
    for project in [true, false] {
        let mut f = Fixture::new();
        let request = f.request(project);
        let view = f.prepare(&request);
        let grants = project.then_some(&f.grants);
        let other = Fixture::new();
        assert!(
            f.workflow
                .query_desktop_evidence(
                    &other.memory,
                    &f.evidence,
                    grants,
                    request.workbench_id,
                    "desktop-A",
                    None
                )
                .is_err()
        );
        let native = view.receipt.entry_path.join(DESKTOP_WORKFLOW_RECEIPT_FILE);
        let original = fs::read(&native).unwrap();
        fs::write(&native, b"{corrupt native authority").unwrap();
        assert!(
            f.workflow
                .query_desktop_evidence(
                    &f.memory,
                    &f.evidence,
                    grants,
                    request.workbench_id,
                    "desktop-A",
                    None
                )
                .is_err()
        );
        assert!(
            f.workflow
                .query_evidence(request.workbench_id, None)
                .is_err()
        );
        fs::write(&native, original).unwrap();
        let legacy = view.receipt.entry_path.join("dispatch.json");
        drop(private_fs::create_file(&legacy, false).unwrap());
        assert!(matches!(
            f.workflow.query_evidence(request.workbench_id, None),
            Err(AgentWorkflowError::DispatchMismatch)
        ));
        assert!(matches!(
            f.workflow.query_evidence_material(
                &f.evidence,
                request.workbench_id,
                None,
                1024 * 1024
            ),
            Err(AgentWorkflowError::DispatchMismatch)
        ));
        assert!(matches!(
            f.workflow.query_desktop_evidence(
                &f.memory,
                &f.evidence,
                grants,
                request.workbench_id,
                "desktop-A",
                None
            ),
            Err(AgentWorkflowError::DispatchMismatch)
        ));
        fs::remove_file(legacy).unwrap();
        let note = f
            .evidence
            .put_bytes(b"checkpoint with immutable evidence")
            .unwrap()
            .sha256;
        let checkpoint = f
            .workflow
            .checkpoint_desktop(
                &f.memory,
                &f.evidence,
                grants,
                &mut f.catalog,
                request.workbench_id,
                note,
                "verify corruption failure",
                T + 60,
                ISO,
            )
            .unwrap();
        let path = f.evidence.object_path(checkpoint.evidence_sha256);
        let bytes = fs::read(&path).unwrap();
        let mut corrupted = bytes.clone();
        corrupted[0] ^= 1;
        fs::write(&path, &corrupted).unwrap();
        assert!(
            f.workflow
                .query_desktop_evidence_material(
                    &f.memory,
                    &f.evidence,
                    grants,
                    request.workbench_id,
                    "desktop-A",
                    Some(WorkbenchEvidenceClass::Checkpoint),
                    1024 * 1024
                )
                .is_err()
        );
        fs::write(&path, &bytes).unwrap();
        assert!(
            f.workflow
                .query_desktop_evidence_material(
                    &f.memory,
                    &f.evidence,
                    grants,
                    request.workbench_id,
                    "desktop-A",
                    Some(WorkbenchEvidenceClass::Checkpoint),
                    1024 * 1024
                )
                .is_ok()
        );
        assert!(!f.root.path().join("shadow").exists());
    }
}
