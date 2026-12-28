#![cfg(target_os = "linux")]

use local_ai_controller::{
    ActionObservation, ActionProposal, ActionStatus, FailureRelation, ProjectValidationProposal,
    ProposedValidationCheck, ValidationCheckKind, WorkbenchEvidenceClass,
    WorkbenchEvidenceQueryResult, WorkbenchStatus,
};
use local_ai_core::{
    ActionId, AttachmentId, BranchId, CompletionAuditId, CompletionCandidateId,
    CompletionVerificationId, ConversationId, CorrelationId, DispositionId, EventId,
    FailureObservationId, GoalId, IdempotencyKey, InboxEntryId, MessageId, ModelTurnId,
    NotificationId, OwnerId, PlanId, PlanNodeId, ProfileId, ProjectId, RetrySafety, SessionId,
    Sha256Digest, TaskId, WorkbenchId, WorkerId, WorkerLeaseId, WorkspaceGrantId,
};
use local_ai_isolation::{LandlockAbi, SeccompProfile};
use local_ai_memory::{
    CompletionAuditDisposition, CompletionAuditPreparation, CompletionAuditRequestDraft,
    CompletionAuditSettlement, CompletionVerificationDraft, ContextScope, ConversationCreate,
    Disposition, DispositionKind, DurableGoalDraft, GoalPlanStart, MemoryStore, MessageRole,
    ModelTurnDispatch, ModelTurnOutcome, ModelTurnPriority, ModelTurnRequestDraft,
    ModelTurnSettlement, ModelTurnSubmission, NewMessage, PlanNodeDefinition, PlanNodeKind,
    PlanNodeStatus, PlanRevisionDraft, PlanVerificationEvidence, WorkerLane, WorkerLeaseClaim,
    WorkerRegistrationDraft,
};
use local_ai_project::{
    ProjectCatalog, ProjectIndexLimits, WorkspaceGrantIndexState, WorkspaceGrantRegistration,
    WorkspaceGrantStatus, WorkspaceGrantStore,
};
use local_ai_store::EvidenceStore;
use local_ai_tools::{
    AgentGoalPlanProposal, AgentGoalPlanStartRequest, AgentPlanNodeBindings, AgentPlanNodeProposal,
    AgentValidationCheckResult, AgentWorkflowAuditSettlementRequest,
    AgentWorkflowCannotExecuteRequest, AgentWorkflowError,
    AgentWorkflowEvidenceMaterialQueryResult, AgentWorkflowFailureRequest, AgentWorkflowManager,
    AgentWorkflowProfile, AgentWorkflowPromotionRequest, AgentWorkflowQualificationRequest,
    AgentWorkflowRejectRequest, AgentWorkflowReplanRequest, AgentWorkflowSubmissionRequest,
    AgentWorkflowVerificationRequest, AttachmentAgentWorkflowRequest,
    DirectoryAgentWorkflowRequest, FileWriteRequest, LinuxProjectFilesystem, PinnedExecutable,
    ProcessSandboxProfile, ProjectPath, ShadowWorkspaceManager, ShadowWorkspaceProfile,
    WorkspacePromotionReconciliationError, WorkspacePromotionReconciliationManager,
    WorkspacePromotionReconciliationProfile, WorkspacePromotionReconciliationRequest,
    WorkspacePublicationError, WorkspacePublicationManager, WorkspacePublicationProfile,
};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
};

const T0: i64 = 1_788_000_000_000;
const ISO0: &str = "2026-08-28T12:00:00Z";
const ISO1: &str = "2026-08-28T12:01:00Z";
const ISO2: &str = "2026-08-28T12:02:00Z";
const ISO3: &str = "2026-08-28T12:03:00Z";

fn pinned_executable(name: &str, path: &Path) -> PinnedExecutable {
    let path = path.canonicalize().expect("canonical executable");
    PinnedExecutable {
        name: name.to_owned(),
        sha256: Sha256Digest::hash(&fs::read(&path).expect("read executable")),
        path,
    }
}

fn process_profile(untrusted_workspace_hint: &Path) -> ProcessSandboxProfile {
    let mut programs = BTreeMap::new();
    programs.insert(
        "bash".to_owned(),
        pinned_executable("bash", Path::new("/usr/bin/bash")),
    );
    ProcessSandboxProfile {
        version: 1,
        // Construction verifies pinned identities but this test does not run
        // either fixture executable.
        bubblewrap: pinned_executable("bubblewrap", Path::new("/usr/bin/true")),
        sandbox_helper: pinned_executable("local-ai-sandbox", Path::new("/usr/bin/true")),
        programs,
        pinned_runtime_trees: Vec::new(),
        workspace_root: untrusted_workspace_hint
            .canonicalize()
            .expect("canonical untrusted workspace hint"),
        read_only_roots: vec![PathBuf::from("/usr")],
        additional_writable_roots: Vec::new(),
        root_symlinks: BTreeMap::new(),
        fixed_environment: BTreeMap::from([
            ("HOME".to_owned(), "/tmp/home".to_owned()),
            ("PATH".to_owned(), "/usr/bin".to_owned()),
            ("TMPDIR".to_owned(), "/tmp".to_owned()),
        ]),
        landlock_abi: LandlockAbi::V4,
        seccomp_profile: SeccompProfile::InferenceOfflineV1,
        maximum_timeout_ms: 10_000,
        terminate_grace_ms: 250,
        maximum_stdout_bytes: 16 * 1024,
        maximum_stderr_bytes: 16 * 1024,
    }
}

struct Fixture {
    root: tempfile::TempDir,
    source: PathBuf,
    memory_path: PathBuf,
    evidence_root: PathBuf,
    catalog_path: PathBuf,
    grant_state: PathBuf,
    shadow_state: PathBuf,
    workflow_state: PathBuf,
    owner_id: OwnerId,
    project_id: ProjectId,
    task_id: TaskId,
    node_id: PlanNodeId,
    grant_id: WorkspaceGrantId,
    workspace_revision: Sha256Digest,
}

impl Fixture {
    fn new() -> Self {
        Self::with_editable_scope(vec!["src".to_owned()])
    }

    fn new_complete() -> Self {
        Self::with_editable_scope_and_symlink(vec!["src".to_owned()], false)
    }

    fn with_editable_scope(editable_scope: Vec<String>) -> Self {
        Self::with_editable_scope_and_symlink(editable_scope, true)
    }

    #[allow(clippy::too_many_lines)]
    fn with_editable_scope_and_symlink(editable_scope: Vec<String>, include_symlink: bool) -> Self {
        let root = tempfile::tempdir().expect("workflow fixture root");
        let source = root.path().join("owner-project");
        fs::create_dir(&source).expect("owner project");
        fs::create_dir(source.join("src")).expect("source directory");
        fs::create_dir(source.join("target")).expect("generated directory");
        fs::write(source.join("src/lib.rs"), "pub fn answer() -> u32 { 42 }\n")
            .expect("owner source");
        fs::write(source.join(".env"), "TOKEN=never-copy\n").expect("secret source");
        fs::write(source.join("target/generated.txt"), "generated\n").expect("generated source");
        if include_symlink {
            symlink("src/lib.rs", source.join("linked.rs")).expect("source symlink");
        }

        let memory_path = root.path().join("memory.sqlite3");
        let evidence_root = root.path().join("evidence");
        let catalog_path = root.path().join("catalog.sqlite3");
        let grant_state = root.path().join("grants");
        let shadow_state = root.path().join("shadow");
        let workflow_state = root.path().join("workflow");
        let owner_id = OwnerId::new();
        let profile_id = ProfileId::new();
        let project_id = ProjectId::new();
        let conversation_id = ConversationId::new();
        let branch_id = BranchId::new();
        let task_id = TaskId::new();
        let node_id = PlanNodeId::new();

        let mut memory = MemoryStore::open(&memory_path, T0).expect("memory");
        let scope = ContextScope {
            owner_id,
            profile_id: Some(profile_id),
            project_id: Some(project_id),
            conversation_id: Some(conversation_id),
        };
        memory
            .create_conversation(&ConversationCreate {
                conversation_id,
                initial_branch_id: branch_id,
                scope: scope.clone(),
                temporary: false,
                contribution_enabled: true,
                created_at_ms: T0,
            })
            .expect("conversation");
        let source_message_id = MessageId::new();
        let (_, inbox, _) = memory
            .enqueue_owner_message(
                &NewMessage {
                    message_id: source_message_id,
                    conversation_id,
                    branch_id,
                    role: MessageRole::Owner,
                    content: "Update the selected project and prove it works.".to_owned(),
                    occurred_at_ms: T0 + 1,
                    parent_message_id: None,
                    retry_of_message_id: None,
                    edit_of_message_id: None,
                },
                InboxEntryId::new(),
                "America/Phoenix",
                T0 + 1,
            )
            .expect("owner message");
        let goal_id = GoalId::new();
        let plan_id = PlanId::new();
        let disposition_id = DispositionId::new();
        memory
            .start_durable_goal(&GoalPlanStart {
                scope,
                disposition: Disposition {
                    disposition_id,
                    inbox_entry_id: inbox.inbox_entry_id,
                    kind: DispositionKind::AmendActive,
                    goal_id: Some(goal_id),
                    plan_id: Some(plan_id),
                    plan_revision: Some(1),
                    occurred_at_ms: T0 + 2,
                    rationale: "owner approved forming the durable goal and plan".to_owned(),
                },
                goal: DurableGoalDraft {
                    goal_id,
                    owner_id,
                    profile_id: Some(profile_id),
                    project_id: Some(project_id),
                    conversation_id,
                    task_id,
                    source_message_id,
                    immutable_objective: "Update the selected project and prove it works."
                        .to_owned(),
                    success_criteria: vec!["The project test passes.".to_owned()],
                    constraints: vec!["Never modify the owner source directory.".to_owned()],
                    non_goals: vec!["Hosted inference.".to_owned()],
                    created_at_ms: T0 + 2,
                },
                plan: PlanRevisionDraft {
                    plan_id,
                    goal_id,
                    revision: 1,
                    previous_revision: None,
                    previous_integrity_sha256: None,
                    source_disposition_id: disposition_id,
                    reason: "Inspect, edit, execute focused checks, then submit.".to_owned(),
                    budgets: BTreeMap::from([("resource_episodes".to_owned(), 1_000)]),
                    nodes: vec![PlanNodeDefinition {
                        node_id,
                        parent_node_id: None,
                        dependencies: Vec::new(),
                        kind: PlanNodeKind::Task,
                        objective: "Implement the approved project change.".to_owned(),
                        editable_scope,
                        expected_artifacts: vec!["src/lib.rs".to_owned()],
                        verification_keys: vec!["project-test".to_owned()],
                        capability_requirements: vec![
                            "file.write".to_owned(),
                            "process.run".to_owned(),
                        ],
                        tool_focus: None,
                        resource_requirements: vec!["cpu".to_owned()],
                        attempt_limit: 1_000,
                        completion_audit_required: true,
                    }],
                    created_at_ms: T0 + 3,
                },
                event_id: EventId::new(),
            })
            .expect("durable goal and plan");
        drop(memory);

        let mut catalog = ProjectCatalog::open(
            &catalog_path,
            project_id,
            &source,
            ProjectIndexLimits::default(),
            ISO0,
        )
        .expect("catalog");
        let workspace_revision = catalog
            .refresh(ISO0)
            .expect("catalog refresh")
            .current_workspace_revision;
        let grant_id = WorkspaceGrantId::new();
        let mut grants = WorkspaceGrantStore::open(&grant_state, &[]).expect("grant store");
        grants
            .register(WorkspaceGrantRegistration {
                grant_id,
                owner_id,
                profile_id,
                project_id,
                name: "selected owner project".to_owned(),
                root_path: source.clone(),
                registered_at: ISO0.to_owned(),
            })
            .expect("register grant");
        grants
            .begin_index(grant_id, owner_id, ISO1)
            .expect("begin index");
        grants
            .complete_index_from_catalog(grant_id, owner_id, &catalog, ISO2)
            .expect("complete index");
        grants
            .attach(grant_id, owner_id, profile_id, conversation_id, ISO3)
            .expect("attach grant");

        Self {
            root,
            source,
            memory_path,
            evidence_root,
            catalog_path,
            grant_state,
            shadow_state,
            workflow_state,
            owner_id,
            project_id,
            task_id,
            node_id,
            grant_id,
            workspace_revision,
        }
    }

    fn memory(&self) -> MemoryStore {
        MemoryStore::open(&self.memory_path, T0 + 20).expect("reopen memory")
    }

    fn evidence(&self) -> EvidenceStore {
        EvidenceStore::open(&self.evidence_root).expect("reopen evidence")
    }

    fn catalog(&self) -> ProjectCatalog {
        ProjectCatalog::open(
            &self.catalog_path,
            self.project_id,
            &self.source,
            ProjectIndexLimits::default(),
            ISO3,
        )
        .expect("reopen catalog")
    }

    fn grants(&self) -> WorkspaceGrantStore {
        WorkspaceGrantStore::open(&self.grant_state, &[]).expect("reopen grants")
    }

    fn shadow(&self) -> ShadowWorkspaceManager {
        ShadowWorkspaceManager::open(ShadowWorkspaceProfile {
            version: 1,
            state_root: self.shadow_state.clone(),
            maximum_files: 1_000,
            maximum_file_bytes: 4 * 1024 * 1024,
            maximum_total_bytes: 64 * 1024 * 1024,
        })
        .expect("shadow manager")
    }

    fn shadow_v2(&self) -> ShadowWorkspaceManager {
        ShadowWorkspaceManager::open(ShadowWorkspaceProfile {
            version: 2,
            state_root: self.shadow_state.clone(),
            maximum_files: 1_000,
            maximum_file_bytes: 4 * 1024 * 1024,
            maximum_total_bytes: 64 * 1024 * 1024,
        })
        .expect("complete shadow manager")
    }

    fn publisher(&self) -> WorkspacePublicationManager {
        WorkspacePublicationManager::open(WorkspacePublicationProfile {
            version: 1,
            state_root: self.root.path().join("publication-state"),
            maximum_files: 1_000,
            maximum_entries: 2_000,
            maximum_file_bytes: 4 * 1024 * 1024,
            maximum_total_bytes: 64 * 1024 * 1024,
        })
        .expect("workspace publication manager")
    }

    fn workflow(&self) -> AgentWorkflowManager {
        AgentWorkflowManager::open(AgentWorkflowProfile {
            version: 1,
            state_root: self.workflow_state.clone(),
        })
        .expect("workflow manager")
    }

    fn approval(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
    ) -> (local_ai_tools::OwnerExecutionApproval, Sha256Digest) {
        let approval = AgentWorkflowManager::approval_proposal(
            memory,
            self.task_id,
            self.node_id,
            EventId::new(),
            Sha256Digest::hash(b"unchanged-independent-verifier-v1"),
            T0 + 10,
        )
        .expect("approval proposal");
        let receipt = evidence
            .put_bytes(&serde_json::to_vec(&approval).expect("approval JSON"))
            .expect("retain owner approval");
        (approval, receipt.sha256)
    }
}

#[test]
#[allow(clippy::too_many_lines)] // One end-to-end approval/restart boundary.
fn plain_owner_prompt_semantic_goal_and_plan_are_exactly_approved_before_execution() {
    let root = tempfile::tempdir().expect("goal-plan fixture");
    let database = root.path().join("memory.sqlite3");
    let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
    let workflow = AgentWorkflowManager::open(AgentWorkflowProfile {
        version: 1,
        state_root: root.path().join("workflow"),
    })
    .expect("workflow");
    let owner_id = OwnerId::new();
    let profile_id = ProfileId::new();
    let project_id = ProjectId::new();
    let owner_prompt = "Please update my selected project and prove the connected project works.";
    let proposal = AgentGoalPlanProposal {
        immutable_objective: "Update the selected project and prove the connected result works."
            .to_owned(),
        success_criteria: vec!["The complete project test passes.".to_owned()],
        constraints: vec![
            "Never modify the owner source directory directly.".to_owned(),
            "Never use hosted inference.".to_owned(),
        ],
        non_goals: vec!["Build a user interface.".to_owned()],
        plan_reason: "Implement in isolation, qualify, audit once, then independently verify."
            .to_owned(),
        nodes: vec![
            AgentPlanNodeProposal {
                label: "implement-project-change".to_owned(),
                parent_label: None,
                dependency_labels: Vec::new(),
                kind: PlanNodeKind::Task,
                objective: "Implement the approved connected project change.".to_owned(),
                editable_scope: vec!["src".to_owned()],
                expected_artifacts: vec!["src/lib.rs".to_owned()],
                verification_keys: vec!["project-test".to_owned()],
                capability_requirements: vec!["file.write".to_owned(), "process.run".to_owned()],
                tool_focus: None,
                resource_requirements: vec!["cpu".to_owned()],
            },
            AgentPlanNodeProposal {
                label: "retain-exit-proof".to_owned(),
                parent_label: None,
                dependency_labels: vec!["implement-project-change".to_owned()],
                kind: PlanNodeKind::Task,
                objective: "Retain the independently verified exit proof.".to_owned(),
                editable_scope: vec!["docs/evidence".to_owned()],
                expected_artifacts: vec!["docs/evidence/result.json".to_owned()],
                verification_keys: vec!["evidence-check".to_owned()],
                capability_requirements: vec!["file.write".to_owned()],
                tool_focus: None,
                resource_requirements: vec!["cpu".to_owned()],
            },
        ],
    };
    let implement_node = PlanNodeId::new();
    let evidence_node = PlanNodeId::new();
    let proposal_json = serde_json::to_string(&proposal).expect("proposal JSON");
    assert!(!proposal_json.contains(&implement_node.to_string()));
    assert!(!proposal_json.contains(&evidence_node.to_string()));
    let verifier_identity = Sha256Digest::hash(b"unchanged-independent-verifier-v1");
    let approval = AgentWorkflowManager::goal_plan_approval_proposal(
        owner_id,
        owner_prompt,
        &proposal,
        EventId::new(),
        verifier_identity,
        T0 + 2,
    )
    .expect("goal-plan approval proposal");
    let approval_evidence_sha256 = evidence
        .put_bytes(&serde_json::to_vec(&approval).expect("approval JSON"))
        .expect("retain owner approval")
        .sha256;
    let request = AgentGoalPlanStartRequest {
        conversation_id: ConversationId::new(),
        initial_branch_id: BranchId::new(),
        source_message_id: MessageId::new(),
        inbox_entry_id: InboxEntryId::new(),
        task_id: TaskId::new(),
        goal_id: GoalId::new(),
        plan_id: PlanId::new(),
        disposition_id: DispositionId::new(),
        plan_event_id: EventId::new(),
        profile_id: Some(profile_id),
        project_id: Some(project_id),
        owner_prompt: owner_prompt.to_owned(),
        proposal,
        node_bindings: AgentPlanNodeBindings {
            by_label: BTreeMap::from([
                ("implement-project-change".to_owned(), implement_node),
                ("retain-exit-proof".to_owned(), evidence_node),
            ]),
        },
        approval,
        approval_evidence_sha256,
        owner_iana_zone: "America/Phoenix".to_owned(),
        session_started_at_ms: T0,
        prompt_occurred_at_ms: T0 + 1,
    };
    let mut memory = MemoryStore::open(&database, T0).expect("memory");
    let started = workflow
        .start_approved_goal_plan(&mut memory, &evidence, &request)
        .expect("start approved goal and plan");
    drop(memory);

    let mut restarted = MemoryStore::open(&database, T0 + 3).expect("restart memory");
    assert_eq!(
        workflow
            .start_approved_goal_plan(&mut restarted, &evidence, &request)
            .expect("exact goal-plan replay after restart"),
        started
    );
    let active = restarted
        .active_goal_plan(request.task_id)
        .expect("active goal plan");
    assert_eq!(
        active.goal.immutable_objective,
        request.proposal.immutable_objective
    );
    assert_eq!(active.plan.nodes[0].node_id, implement_node);
    assert_eq!(active.plan.nodes[1].dependencies, vec![implement_node]);
    assert!(
        active
            .plan
            .nodes
            .iter()
            .all(|node| node.completion_audit_required)
    );
    let execution = AgentWorkflowManager::approval_proposal(
        &restarted,
        request.task_id,
        implement_node,
        EventId::new(),
        request.approval.verifier_identity_sha256,
        T0 + 3,
    )
    .expect("derive exact execution approval from approved current plan");
    assert_eq!(execution.verifier_identity_sha256, verifier_identity);
    let mut changed = request.clone();
    changed.owner_prompt.push_str(" Change the goal silently.");
    assert!(matches!(
        workflow.start_approved_goal_plan(&mut restarted, &evidence, &changed),
        Err(AgentWorkflowError::InvalidGoalPlan)
    ));
}

#[test]
fn verifier_bound_goal_plan_allows_dynamic_artifact_discovery() {
    let owner_id = OwnerId::new();
    let owner_prompt = "Implement the requested project and prove it works.";
    let proposal = AgentGoalPlanProposal {
        immutable_objective: owner_prompt.to_owned(),
        success_criteria: vec!["The independent project verifier passes.".to_owned()],
        constraints: Vec::new(),
        non_goals: Vec::new(),
        plan_reason: "Let the implementation choose its own source layout.".to_owned(),
        nodes: vec![AgentPlanNodeProposal {
            label: "implement-project".to_owned(),
            parent_label: None,
            dependency_labels: Vec::new(),
            kind: PlanNodeKind::Task,
            objective: "Implement and verify the project.".to_owned(),
            editable_scope: vec![".".to_owned()],
            expected_artifacts: Vec::new(),
            verification_keys: vec!["independent-project-verifier".to_owned()],
            capability_requirements: vec!["file.write".to_owned()],
            tool_focus: None,
            resource_requirements: vec!["cpu".to_owned()],
        }],
    };

    AgentWorkflowManager::goal_plan_approval_proposal(
        owner_id,
        owner_prompt,
        &proposal,
        EventId::new(),
        Sha256Digest::hash(b"unchanged-independent-verifier-v1"),
        T0,
    )
    .expect("verifier-bound plan may discover artifacts dynamically");
}

#[test]
#[allow(clippy::too_many_lines)] // One full nontechnical folder workflow proves all boundaries.
fn selected_plain_folder_reaches_a_restartable_goal_plan_workbench_without_owner_git_or_ids() {
    let fixture = Fixture::new();
    assert!(!fixture.source.join(".git").exists());
    let owner_before = fs::read(fixture.source.join("src/lib.rs")).expect("owner source before");
    let mut memory = fixture.memory();
    let evidence = fixture.evidence();
    let catalog = fixture.catalog();
    let grants = fixture.grants();
    let shadow = fixture.shadow();
    let workflow = fixture.workflow();
    let (approval, approval_sha256) = fixture.approval(&memory, &evidence);
    let workbench_id = WorkbenchId::new();
    let candidate_id = ActionId::new();
    let request = DirectoryAgentWorkflowRequest {
        workbench_id,
        candidate_id,
        task_id: fixture.task_id,
        node_id: fixture.node_id,
        grant_id: fixture.grant_id,
        expected_workspace_revision: fixture.workspace_revision,
        approval,
        approval_evidence_sha256: approval_sha256,
        created_at_ms: T0 + 11,
    };
    let view = workflow
        .prepare_directory(&mut memory, &evidence, &shadow, &grants, &catalog, &request)
        .expect("prepare directory workflow");

    assert_eq!(view.status, WorkbenchStatus::Working);
    assert_eq!(
        view.model.goal,
        "Update the selected project and prove it works."
    );
    assert_eq!(view.model.node_label, "current-plan-step");
    assert_eq!(view.model.workspace_label, "isolated-candidate");
    assert!(!view.receipt.workspace_path.starts_with(&fixture.source));
    assert!(!view.receipt.workspace_path.join(".env").exists());
    assert!(!view.receipt.workspace_path.join("target").exists());
    assert!(!view.receipt.workspace_path.join("linked.rs").exists());

    let model_json = serde_json::to_string(&view.model).expect("model view JSON");
    for opaque in [
        workbench_id.to_string(),
        candidate_id.to_string(),
        fixture.task_id.to_string(),
        fixture.node_id.to_string(),
        approval_sha256.to_string(),
    ] {
        assert!(!model_json.contains(&opaque));
    }

    let tool_filesystem = workflow
        .open_directory_filesystem(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            1024 * 1024,
            128,
        )
        .expect("workflow-bound candidate filesystem");
    let filesystem = tool_filesystem.filesystem();
    assert_eq!(filesystem.root(), view.receipt.workspace_path);
    assert_eq!(
        tool_filesystem
            .access()
            .grants()
            .iter()
            .map(|grant| grant.name.as_str())
            .collect::<Vec<_>>(),
        vec!["file.read", "file.write", "process.run"]
    );
    {
        let untrusted_profile = process_profile(&fixture.source);
        assert_eq!(untrusted_profile.workspace_root, fixture.source);
        let process = workflow
            .open_directory_process_runner(
                &mut memory,
                &evidence,
                &shadow,
                &grants,
                workbench_id,
                untrusted_profile.clone(),
            )
            .expect("workflow-bound process runner");
        assert_eq!(
            process.runner().profile().workspace_root,
            view.receipt.workspace_path
        );
        assert!(
            process
                .runner()
                .profile()
                .additional_writable_roots
                .is_empty()
        );
        assert_eq!(
            process
                .access()
                .grants()
                .iter()
                .filter(|grant| grant.name.as_str() == "process.run")
                .count(),
            1
        );
        let mut broadened_profile = untrusted_profile;
        broadened_profile
            .additional_writable_roots
            .push(fixture.source.clone());
        assert!(matches!(
            workflow.open_directory_process_runner(
                &mut memory,
                &evidence,
                &shadow,
                &grants,
                workbench_id,
                broadened_profile,
            ),
            Err(AgentWorkflowError::ProcessWorkspaceMismatch)
        ));
    }
    let prepared_tool_binding = workflow
        .prepare_directory_tool_binding(&mut memory, &evidence, &shadow, &grants, workbench_id)
        .expect("strict workflow tool binding");
    assert_eq!(prepared_tool_binding.workbench_id, workbench_id);
    assert_eq!(prepared_tool_binding.task_id, fixture.task_id);
    assert_eq!(
        prepared_tool_binding.source_project_id,
        Some(fixture.project_id)
    );
    assert_eq!(
        prepared_tool_binding.source_root.as_deref(),
        Some(
            fixture
                .source
                .canonicalize()
                .expect("canonical source")
                .as_path()
        )
    );
    assert_eq!(prepared_tool_binding.node_id, fixture.node_id);
    assert_eq!(
        prepared_tool_binding.workspace_path,
        view.receipt.workspace_path
    );
    assert_ne!(
        prepared_tool_binding.workspace_state_sha256,
        Sha256Digest::from_bytes([0; 32])
    );
    assert!(
        prepared_tool_binding
            .access()
            .grants()
            .iter()
            .any(|grant| grant.name.as_str() == "process.run")
    );
    let in_flight_path = view.receipt.workspace_path.join("src/in-flight.tmp");
    fs::write(
        &in_flight_path,
        "authorized external process is still running\n",
    )
    .expect("simulate in-flight candidate mutation");
    assert!(
        workflow
            .prepare_directory_tool_binding(&mut memory, &evidence, &shadow, &grants, workbench_id,)
            .is_err(),
        "a new effect may not start over unaccounted candidate drift"
    );
    let recovered_tool_binding = workflow
        .recover_directory_tool_binding(&memory, &evidence, &shadow, &grants, workbench_id)
        .expect("recover immutable binding around an in-flight exact handle");
    assert_eq!(recovered_tool_binding, prepared_tool_binding);
    fs::remove_file(in_flight_path).expect("restore candidate after in-flight fixture");
    assert_eq!(
        workflow
            .prepare_directory_tool_binding(&mut memory, &evidence, &shadow, &grants, workbench_id,)
            .expect("strict binding after exact restoration"),
        prepared_tool_binding
    );
    let write_grant = tool_filesystem
        .access()
        .grants()
        .iter()
        .find(|grant| grant.name.as_str() == "file.write")
        .cloned()
        .expect("bound write grant");
    let read_grant = tool_filesystem
        .access()
        .grants()
        .iter()
        .find(|grant| grant.name.as_str() == "file.read")
        .cloned()
        .expect("bound read grant");
    assert!(matches!(
        filesystem.replace_text(&FileWriteRequest {
            operation_id: ActionId::new(),
            path: ProjectPath::parse("README.md").expect("outside path"),
            expected_sha256: None,
            text: "outside approved scope\n".to_owned(),
        }),
        Err(local_ai_tools::FilesystemError::WriteOutsideScope)
    ));
    fs::write(
        view.receipt.workspace_path.join("README.md"),
        "process escaped approved source scope\n",
    )
    .expect("simulate out-of-scope process mutation");
    assert!(matches!(
        workflow.checkpoint_directory_candidate(
            &memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            "process mutation settlement",
            T0 + 12,
        ),
        Err(AgentWorkflowError::UnauthorizedCandidateChange)
    ));
    fs::remove_file(view.receipt.workspace_path.join("README.md"))
        .expect("remove rejected mutation");
    fs::create_dir(view.receipt.workspace_path.join("target")).expect("generated output directory");
    fs::write(
        view.receipt.workspace_path.join("target/build-output"),
        "generated output must be accounted for\n",
    )
    .expect("generated output");
    assert!(matches!(
        workflow.checkpoint_directory_candidate(
            &memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            "generated output outside owner scope",
            T0 + 12,
        ),
        Err(AgentWorkflowError::UnauthorizedCandidateChange)
    ));
    fs::remove_dir_all(view.receipt.workspace_path.join("target")).unwrap();
    let path = ProjectPath::parse("src/lib.rs").expect("project path");
    let prior = filesystem.read_text(&path).expect("read candidate");
    let read_action_id = ActionId::new();
    let read_action = ActionProposal {
        action_id: read_action_id,
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        retry_safety: RetrySafety::Idempotent,
        action_kind: "file.read".to_owned(),
        required_grant: read_grant,
        input: serde_json::json!({"path": path.as_str()}),
    };
    let read_output = serde_json::to_value(&prior).expect("read output");
    let read_output_evidence = evidence
        .put_bytes(&serde_json::to_vec(&read_output).expect("read output JSON"))
        .expect("retain read output");
    let read_observation = ActionObservation {
        action_id: read_action_id,
        status: ActionStatus::Passed,
        summary: "isolated file read passed".to_owned(),
        output: read_output,
        evidence_sha256: Some(read_output_evidence.sha256),
    };
    let read_settlement = workflow
        .settle_directory_action(
            &memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            &read_action,
            &read_observation,
            T0 + 11,
        )
        .expect("settle read-only action");
    assert!(read_settlement.checkpoint.is_none());
    let retained_paths = [
        "src/build/output.bin",
        "src/.venv/state.bin",
        "src/design.runs/route.dcp",
        "src/design.sim/result.bin",
        "src/.git/objects/data",
    ];
    for path in retained_paths {
        let path = view.receipt.workspace_path.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, [0, 255, 128]).unwrap();
    }
    fs::create_dir_all(view.receipt.workspace_path.join("src/design.sim/empty")).unwrap();
    let action_id = ActionId::new();
    let write = filesystem
        .replace_text(&FileWriteRequest {
            operation_id: action_id,
            path: path.clone(),
            expected_sha256: Some(prior.sha256),
            text: "pub fn answer() -> u32 { 43 }\n".to_owned(),
        })
        .expect("edit isolated candidate");
    let action = ActionProposal {
        action_id,
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        retry_safety: RetrySafety::Idempotent,
        action_kind: "file.replace".to_owned(),
        required_grant: write_grant,
        input: serde_json::json!({
            "path": path.as_str(),
            "expected_sha256": prior.sha256,
            "text": "pub fn answer() -> u32 { 43 }\n"
        }),
    };
    let output = serde_json::to_value(write).expect("write output");
    let output_evidence = evidence
        .put_bytes(&serde_json::to_vec(&output).expect("output JSON"))
        .expect("retain write output");
    let observation = ActionObservation {
        action_id,
        status: ActionStatus::Passed,
        summary: "isolated file replacement passed".to_owned(),
        output,
        evidence_sha256: Some(output_evidence.sha256),
    };
    let settlement = workflow
        .settle_directory_action(
            &memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            &action,
            &observation,
            T0 + 12,
        )
        .expect("settle changed action");
    let settlement_replay = workflow
        .settle_directory_action(
            &memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            &action,
            &observation,
            T0 + 12,
        )
        .expect("exact action settlement replay");
    assert_eq!(settlement_replay, settlement);
    let checkpoint = settlement.checkpoint.expect("changed candidate checkpoint");
    workflow
        .validate_directory_action_replay_binding(
            &memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            &action,
            prepared_tool_binding.workspace_state_sha256,
            checkpoint.snapshot.candidate_revision_sha256,
        )
        .expect("retained action proves the old-to-current revision replay binding");
    assert!(matches!(
        workflow.validate_directory_action_replay_binding(
            &memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            &action,
            Sha256Digest::hash(b"unrelated prior candidate"),
            checkpoint.snapshot.candidate_revision_sha256,
        ),
        Err(AgentWorkflowError::ActionBindingMismatch)
    ));
    for path in retained_paths {
        let file = checkpoint
            .snapshot
            .files
            .iter()
            .find(|file| file.path == path)
            .expect("all generated and hidden artifacts are in the candidate");
        assert_eq!(file.content_sha256, Sha256Digest::hash(&[0, 255, 128]));
        assert_eq!(file.size_bytes, 3);
    }
    assert!(
        checkpoint
            .snapshot
            .directories
            .iter()
            .any(|dir| dir.path == "src/design.sim/empty")
    );
    let binary = view
        .receipt
        .workspace_path
        .join("src/design.runs/route.dcp");
    fs::write(&binary, [0, 255, 129]).unwrap();
    assert!(matches!(
        workflow.resume_directory(&mut memory, &evidence, &shadow, &grants, workbench_id),
        Err(AgentWorkflowError::CandidateChanged)
    ));
    fs::write(&binary, [0, 255, 128]).unwrap();
    let hidden_link = view.receipt.workspace_path.join("src/design.runs/linked");
    symlink("/etc/passwd", &hidden_link).unwrap();
    assert!(matches!(
        workflow.resume_directory(&mut memory, &evidence, &shadow, &grants, workbench_id),
        Err(AgentWorkflowError::CandidateChanged)
    ));
    fs::remove_file(hidden_link).unwrap();
    assert_ne!(
        checkpoint.snapshot.candidate_revision_sha256,
        view.receipt.source_snapshot_sha256
    );
    fs::write(
        view.receipt.workspace_path.join("src/lib.rs"),
        "pub fn answer() -> u32 { 44 }\n",
    )
    .expect("tamper after checkpoint");
    assert!(matches!(
        workflow.resume_directory(&mut memory, &evidence, &shadow, &grants, workbench_id),
        Err(AgentWorkflowError::CandidateChanged)
    ));
    fs::write(
        view.receipt.workspace_path.join("src/lib.rs"),
        "pub fn answer() -> u32 { 43 }\n",
    )
    .expect("restore checkpointed candidate");
    assert_eq!(
        fs::read(fixture.source.join("src/lib.rs")).expect("owner source after"),
        owner_before
    );
    assert!(!fixture.source.join(".git").exists());
    let head = memory
        .plan_node_head(view.receipt.plan_id, 1, fixture.node_id)
        .expect("started node head");
    assert_eq!(head.status, PlanNodeStatus::InProgress);
    assert_eq!(head.attempt_count, 1);
    assert_eq!(
        head.workspace_revision.as_deref(),
        Some(view.receipt.workspace_revision.as_str())
    );
    drop(memory);

    let mut restarted_memory = fixture.memory();
    let restarted = fixture
        .workflow()
        .resume_directory(
            &mut restarted_memory,
            &fixture.evidence(),
            &fixture.shadow(),
            &fixture.grants(),
            workbench_id,
        )
        .expect("restart workflow");
    assert_eq!(restarted.receipt, view.receipt);
    assert_eq!(restarted.status, WorkbenchStatus::Checkpointed);
    let continued = fixture
        .workflow()
        .continue_directory(
            &mut restarted_memory,
            &fixture.evidence(),
            &fixture.shadow(),
            &fixture.grants(),
            workbench_id,
            T0 + 13,
        )
        .expect("continue verified checkpoint");
    assert_eq!(continued.status, WorkbenchStatus::Working);
    let retain = |label: &str| {
        fixture
            .evidence()
            .put_bytes(label.as_bytes())
            .expect("submission evidence")
            .sha256
    };
    let submission_request = AgentWorkflowSubmissionRequest {
        completion_candidate_id: CompletionCandidateId::new(),
        verifying_transition_event_id: EventId::new(),
        requirements_sha256: retain("frozen requirements"),
        artifact_diff_sha256: retain("frozen artifact diff"),
        unresolved_observations_sha256: retain("frozen unresolved observations"),
        deterministic_checks_sha256: retain("frozen deterministic checks"),
        audit_packet_sha256: retain("frozen audit packet"),
        repair_problem_id: None,
        repair_attempt_id: None,
        submitted_at_ms: T0 + 14,
    };
    let submission = fixture
        .workflow()
        .submit_directory_candidate(
            &mut restarted_memory,
            &fixture.evidence(),
            &fixture.shadow(),
            &fixture.grants(),
            workbench_id,
            &submission_request,
        )
        .expect("freeze and submit exact candidate");
    let submission_replay = fixture
        .workflow()
        .submit_directory_candidate(
            &mut restarted_memory,
            &fixture.evidence(),
            &fixture.shadow(),
            &fixture.grants(),
            workbench_id,
            &submission_request,
        )
        .expect("exact submission replay");
    assert_eq!(submission_replay, submission);
    let material = evidence.verify(submission.frozen_material_sha256).unwrap();
    let material: local_ai_tools::AgentFrozenCandidateMaterial = serde_json::from_slice(
        &evidence
            .read_verified(material.sha256, material.bytes, 32 * 1024 * 1024)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(material.files, checkpoint.snapshot.files);
    assert_eq!(material.directories, checkpoint.snapshot.directories);
    for path in retained_paths {
        let artifact = material
            .files
            .iter()
            .find(|file| file.path == path)
            .unwrap();
        assert_eq!(
            evidence
                .read_verified(artifact.content_sha256, artifact.size_bytes, 1024)
                .unwrap(),
            [0, 255, 128]
        );
    }
    assert_eq!(
        submission.candidate.candidate_revision_sha256,
        checkpoint.snapshot.candidate_revision_sha256
    );
    assert_eq!(
        restarted_memory
            .plan_node_head(view.receipt.plan_id, 1, fixture.node_id)
            .expect("submitted node head")
            .status,
        PlanNodeStatus::Verifying
    );
    assert_eq!(
        fixture
            .workflow()
            .resume_directory(
                &mut restarted_memory,
                &fixture.evidence(),
                &fixture.shadow(),
                &fixture.grants(),
                workbench_id,
            )
            .expect("submitted workflow restart")
            .status,
        WorkbenchStatus::Submitted
    );
    assert!(matches!(
        fixture
            .workflow()
            .query_evidence(workbench_id, Some(WorkbenchEvidenceClass::GoalPlan))
            .expect("goal evidence query"),
        WorkbenchEvidenceQueryResult::Found { records } if records.len() >= 2
    ));
    assert!(matches!(
        fixture
            .workflow()
            .query_evidence(workbench_id, Some(WorkbenchEvidenceClass::Action))
            .expect("action evidence query"),
        WorkbenchEvidenceQueryResult::Found { records } if records.len() == 2
    ));
    assert!(matches!(
        fixture
            .workflow()
            .query_evidence(workbench_id, Some(WorkbenchEvidenceClass::Research))
            .expect("missing evidence query"),
        WorkbenchEvidenceQueryResult::Unknown { .. }
    ));
    let material = fixture
        .workflow()
        .query_evidence_material(
            &evidence,
            workbench_id,
            Some(WorkbenchEvidenceClass::GoalPlan),
            1024 * 1024,
        )
        .expect("verified goal evidence material query");
    let AgentWorkflowEvidenceMaterialQueryResult::Found { records } = material else {
        panic!("goal evidence material must exist");
    };
    assert!(records.len() >= 2);
    assert!(records.iter().all(|record| {
        !record.reference.grants_authority
            && Sha256Digest::hash(&record.bytes) == record.reference.evidence_sha256
    }));
    assert!(matches!(
        fixture.workflow().query_evidence_material(
            &evidence,
            workbench_id,
            Some(WorkbenchEvidenceClass::Research),
            1024 * 1024,
        ),
        Ok(AgentWorkflowEvidenceMaterialQueryResult::Unknown { .. })
    ));
    let removed = evidence
        .verify(records[0].reference.evidence_sha256)
        .expect("verified object before missing-evidence injection");
    fs::remove_file(removed.path).expect("inject missing evidence object");
    assert!(matches!(
        fixture.workflow().query_evidence_material(
            &evidence,
            workbench_id,
            Some(WorkbenchEvidenceClass::GoalPlan),
            1024 * 1024,
        ),
        Err(AgentWorkflowError::Evidence(_))
    ));
}

#[test]
#[allow(clippy::too_many_lines)] // Repeated submissions share one intentionally complete setup.
fn four_failed_qualifications_return_the_same_assignment_without_attempt_exhaustion() {
    let fixture = Fixture::new();
    let mut memory = fixture.memory();
    let evidence = fixture.evidence();
    let catalog = fixture.catalog();
    let grants = fixture.grants();
    let shadow = fixture.shadow();
    let workflow = fixture.workflow();
    let (approval, approval_sha256) = fixture.approval(&memory, &evidence);
    let workbench_id = WorkbenchId::new();
    let prepared = workflow
        .prepare_directory(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            &catalog,
            &DirectoryAgentWorkflowRequest {
                workbench_id,
                candidate_id: ActionId::new(),
                task_id: fixture.task_id,
                node_id: fixture.node_id,
                grant_id: fixture.grant_id,
                expected_workspace_revision: fixture.workspace_revision,
                approval,
                approval_evidence_sha256: approval_sha256,
                created_at_ms: T0 + 11,
            },
        )
        .expect("prepare persistent workflow");
    let retain = |label: &str| {
        evidence
            .put_bytes(label.as_bytes())
            .expect("retain loop evidence")
            .sha256
    };
    let requirements = retain("persistent frozen requirements");
    let artifact_diff = retain("persistent artifact diff");
    let observations = retain("persistent observations");
    let checks = retain("persistent checks");
    let audit_packet = retain("persistent audit packet");
    let proposal = || ProjectValidationProposal {
        checks: vec![
            ProposedValidationCheck {
                label: "connected-project-test".to_owned(),
                kind: ValidationCheckKind::Integration,
                authorized_check_key: "project-test".to_owned(),
                covers_requirements: vec![
                    "success-criterion-1".to_owned(),
                    "expected-artifact-1".to_owned(),
                ],
                exercised_paths: vec!["src".to_owned(), "src/lib.rs".to_owned()],
            },
            ProposedValidationCheck {
                label: "unchanged-final-verifier".to_owned(),
                kind: ValidationCheckKind::FinalVerifier,
                authorized_check_key: "project-test".to_owned(),
                covers_requirements: vec![
                    "success-criterion-1".to_owned(),
                    "expected-artifact-1".to_owned(),
                ],
                exercised_paths: vec!["src".to_owned(), "src/lib.rs".to_owned()],
            },
        ],
        final_verifier_key: "project-test".to_owned(),
        rationale: "Use the connected project result before final verification.".to_owned(),
    };
    let mut prior_revision = prepared.receipt.source_snapshot_sha256;
    for ordinal in 0_i64..4 {
        let submitted_at_ms = T0 + 12 + ordinal * 2;
        let settled_at_ms = submitted_at_ms + 1;
        fs::write(
            prepared.receipt.workspace_path.join("src/lib.rs"),
            format!("pub fn answer() -> u32 {{ {} }}\n", 43 + ordinal),
        )
        .expect("revise isolated candidate");
        let submission = workflow
            .submit_directory_candidate(
                &mut memory,
                &evidence,
                &shadow,
                &grants,
                workbench_id,
                &AgentWorkflowSubmissionRequest {
                    completion_candidate_id: CompletionCandidateId::new(),
                    verifying_transition_event_id: EventId::new(),
                    requirements_sha256: requirements,
                    artifact_diff_sha256: artifact_diff,
                    unresolved_observations_sha256: observations,
                    deterministic_checks_sha256: checks,
                    audit_packet_sha256: audit_packet,
                    repair_problem_id: None,
                    repair_attempt_id: None,
                    submitted_at_ms,
                },
            )
            .expect("submit revised candidate");
        assert_ne!(
            submission.candidate.candidate_revision_sha256,
            prior_revision
        );
        prior_revision = submission.candidate.candidate_revision_sha256;
        let failed_check = evidence
            .put_bytes(format!("failed project check {ordinal}").as_bytes())
            .expect("failed check evidence")
            .sha256;
        let qualification = workflow
            .settle_directory_qualification(
                &mut memory,
                &evidence,
                &shadow,
                &grants,
                workbench_id,
                &AgentWorkflowQualificationRequest {
                    completion_candidate_id: submission.candidate.candidate_id,
                    proposal: proposal(),
                    results: vec![AgentValidationCheckResult {
                        check_label: "connected-project-test".to_owned(),
                        authorized_check_key: "project-test".to_owned(),
                        passed: false,
                        evidence_sha256: failed_check,
                        observed_at_ms: settled_at_ms,
                    }],
                    return_to_work_event_id: EventId::new(),
                    settled_at_ms,
                },
            )
            .expect("return failed qualification to same assignment");
        assert!(!qualification.passed);
        assert_eq!(qualification.status, WorkbenchStatus::Working);
        let head = memory
            .plan_node_head(
                submission.candidate.plan_id,
                submission.candidate.plan_revision,
                submission.candidate.node_id,
            )
            .expect("persistent plan head");
        assert_eq!(head.status, PlanNodeStatus::InProgress);
        assert_eq!(head.attempt_count, 1);
        assert_eq!(
            workflow
                .resume_directory(&mut memory, &evidence, &shadow, &grants, workbench_id)
                .expect("restart same assignment after failed check")
                .status,
            WorkbenchStatus::Working
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn submitted_candidate_is_qualified_audited_once_and_accepted_only_by_unchanged_verifier() {
    let fixture = Fixture::new_complete();
    fs::create_dir(fixture.source.join(".git")).expect("source Git metadata");
    fs::write(fixture.source.join(".git/index"), b"stat-cache-v1").expect("source Git index");
    let mut memory = fixture.memory();
    let evidence = fixture.evidence();
    let catalog = fixture.catalog();
    let mut grants = fixture.grants();
    let shadow = fixture.shadow_v2();
    let workflow = fixture.workflow();
    let (approval, approval_sha256) = fixture.approval(&memory, &evidence);
    let workbench_id = WorkbenchId::new();
    let prepared = workflow
        .prepare_directory(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            &catalog,
            &DirectoryAgentWorkflowRequest {
                workbench_id,
                candidate_id: ActionId::new(),
                task_id: fixture.task_id,
                node_id: fixture.node_id,
                grant_id: fixture.grant_id,
                expected_workspace_revision: fixture.workspace_revision,
                approval,
                approval_evidence_sha256: approval_sha256,
                created_at_ms: T0 + 11,
            },
        )
        .expect("prepare workflow");
    assert!(!prepared.receipt.workspace_path.join(".git").exists());
    fs::write(
        prepared.receipt.workspace_path.join("src/lib.rs"),
        "pub fn answer() -> u32 { 43 }\n",
    )
    .expect("edit isolated candidate");
    let retain = |label: &str| {
        evidence
            .put_bytes(label.as_bytes())
            .expect("retain completion input")
            .sha256
    };
    let submission = workflow
        .submit_directory_candidate(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            &AgentWorkflowSubmissionRequest {
                completion_candidate_id: CompletionCandidateId::new(),
                verifying_transition_event_id: EventId::new(),
                requirements_sha256: retain("frozen requirements"),
                artifact_diff_sha256: retain("frozen artifact diff"),
                unresolved_observations_sha256: retain("frozen unresolved observations"),
                deterministic_checks_sha256: retain("frozen deterministic checks"),
                audit_packet_sha256: retain("frozen audit packet"),
                repair_problem_id: None,
                repair_attempt_id: None,
                submitted_at_ms: T0 + 14,
            },
        )
        .expect("submit candidate");

    let result_evidence = retain("deterministic integration result");
    let qualification = workflow
        .settle_directory_qualification(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            &AgentWorkflowQualificationRequest {
                completion_candidate_id: submission.candidate.candidate_id,
                proposal: ProjectValidationProposal {
                    checks: vec![
                        ProposedValidationCheck {
                            label: "connected-project-test".to_owned(),
                            kind: ValidationCheckKind::Integration,
                            authorized_check_key: "project-test".to_owned(),
                            covers_requirements: vec![
                                "success-criterion-1".to_owned(),
                                "expected-artifact-1".to_owned(),
                            ],
                            exercised_paths: vec!["src".to_owned(), "src/lib.rs".to_owned()],
                        },
                        ProposedValidationCheck {
                            label: "unchanged-final-verifier".to_owned(),
                            kind: ValidationCheckKind::FinalVerifier,
                            authorized_check_key: "project-test".to_owned(),
                            covers_requirements: vec![
                                "success-criterion-1".to_owned(),
                                "expected-artifact-1".to_owned(),
                            ],
                            exercised_paths: vec!["src".to_owned(), "src/lib.rs".to_owned()],
                        },
                    ],
                    final_verifier_key: "project-test".to_owned(),
                    rationale: "Run the connected project check before independent verification."
                        .to_owned(),
                },
                results: vec![AgentValidationCheckResult {
                    check_label: "connected-project-test".to_owned(),
                    authorized_check_key: "project-test".to_owned(),
                    passed: true,
                    evidence_sha256: result_evidence,
                    observed_at_ms: T0 + 15,
                }],
                return_to_work_event_id: EventId::new(),
                settled_at_ms: T0 + 15,
            },
        )
        .expect("settle deterministic qualification");
    assert!(qualification.passed);
    assert_eq!(qualification.status, WorkbenchStatus::Auditing);

    let worker_id = WorkerId::new();
    memory
        .register_worker(&WorkerRegistrationDraft {
            worker_id,
            controller_instance: "agent-workflow-auditor".to_owned(),
            executable_sha256: Sha256Digest::hash(b"agent-workflow-auditor"),
            host_boot_sha256: Sha256Digest::hash(b"agent-workflow-test-boot"),
            registered_at_ms: T0 + 15,
        })
        .expect("register auditor worker");
    let lease_id = WorkerLeaseId::new();
    memory
        .claim_worker_lease(
            &WorkerLeaseClaim {
                event_id: EventId::new(),
                expiry_event_id: None,
                lease_id,
                worker_id,
                task_id: submission.candidate.task_id,
                lane: WorkerLane::Background,
                plan_id: submission.candidate.plan_id,
                plan_revision: submission.candidate.plan_revision,
                plan_integrity_sha256: submission.candidate.plan_integrity_sha256,
                expected_generation: 0,
                claimed_at_ms: T0 + 15,
                expires_at_ms: T0 + 120_000,
                hard_deadline_at_ms: T0 + 240_000,
                reconciliation: Vec::new(),
            },
            &evidence,
        )
        .expect("claim auditor lease");
    let lease = memory
        .worker_lease_head(submission.candidate.task_id, WorkerLane::Background)
        .expect("auditor lease head");
    let audit_id = CompletionAuditId::new();
    let turn_id = ModelTurnId::new();
    let auditor_identity = Sha256Digest::hash(b"independent-auditor-model-v1");
    let audit_preparation = CompletionAuditPreparation {
        candidate: submission.candidate.clone(),
        turn: ModelTurnSubmission {
            event_id: EventId::new(),
            request: ModelTurnRequestDraft {
                turn_id,
                task_id: submission.candidate.task_id,
                lane: WorkerLane::Background,
                worker_id: lease.worker_id,
                lease_id: lease.lease_id,
                lease_generation: lease.generation,
                plan_id: submission.candidate.plan_id,
                plan_revision: submission.candidate.plan_revision,
                plan_integrity_sha256: submission.candidate.plan_integrity_sha256,
                checkpoint_id: None,
                checkpoint_sha256: None,
                priority: ModelTurnPriority::Background,
                model_profile_sha256: auditor_identity,
                context_sha256: submission.candidate.audit_packet_sha256,
                queued_at_ms: T0 + 16,
                must_start_by_ms: T0 + 76_000,
                maximum_runtime_ms: 30_000,
            },
        },
        request: CompletionAuditRequestDraft {
            audit_id,
            candidate_id: submission.candidate.candidate_id,
            model_turn_id: turn_id,
            model_identity_sha256: auditor_identity,
            runtime_identity_sha256: Sha256Digest::hash(b"independent-auditor-runtime-v1"),
            request_sha256: submission.candidate.audit_packet_sha256,
            requested_at_ms: T0 + 16,
        },
    };
    let audit = workflow
        .prepare_directory_completion_audit(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            &audit_preparation,
        )
        .expect("atomically prepare completion audit");
    assert!(matches!(
        workflow
            .recover_directory_tool_binding(&memory, &evidence, &shadow, &grants, workbench_id,),
        Err(AgentWorkflowError::PlanNodeNotReady)
    ));
    let audit_runtime_binding = workflow
        .recover_directory_completion_audit_tool_binding(
            &memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
        )
        .expect("reopen exact frozen candidate for the next audit slice");
    assert_eq!(audit_runtime_binding.status, WorkbenchStatus::Auditing);
    assert_eq!(
        audit_runtime_binding.workspace_state_sha256,
        submission.candidate.candidate_revision_sha256
    );
    fs::write(
        prepared.receipt.workspace_path.join("src/lib.rs"),
        "pub fn answer() -> u32 { 44 }\n",
    )
    .expect("alter frozen audit candidate");
    assert!(matches!(
        workflow.recover_directory_completion_audit_tool_binding(
            &memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
        ),
        Err(AgentWorkflowError::CandidateChanged)
    ));
    fs::write(
        prepared.receipt.workspace_path.join("src/lib.rs"),
        "pub fn answer() -> u32 { 43 }\n",
    )
    .expect("restore exact frozen audit candidate");
    workflow
        .recover_directory_completion_audit_tool_binding(
            &memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
        )
        .expect("reopen restored frozen candidate for the next audit slice");
    assert_eq!(
        workflow
            .prepare_directory_completion_audit(
                &mut memory,
                &evidence,
                &shadow,
                &grants,
                workbench_id,
                &audit_preparation,
            )
            .expect("exact audit preparation replay"),
        audit
    );
    let mut forbidden_second_generation = audit_preparation.clone();
    forbidden_second_generation.request.audit_id = CompletionAuditId::new();
    forbidden_second_generation.request.model_turn_id = ModelTurnId::new();
    forbidden_second_generation.turn.request.turn_id =
        forbidden_second_generation.request.model_turn_id;
    forbidden_second_generation.turn.event_id = EventId::new();
    assert!(
        workflow
            .prepare_directory_completion_audit(
                &mut memory,
                &evidence,
                &shadow,
                &grants,
                workbench_id,
                &forbidden_second_generation,
            )
            .is_err()
    );

    let (permit_generation, permit_transition_count) = memory
        .model_permit_head()
        .expect("model permit")
        .map_or((0, 0), |permit| {
            (permit.generation, permit.transition_count)
        });
    let dispatched = memory
        .dispatch_model_turn(&ModelTurnDispatch {
            event_id: EventId::new(),
            turn_id,
            expected_permit_generation: permit_generation,
            expected_permit_transition_count: permit_transition_count,
            occurred_at_ms: T0 + 17,
        })
        .expect("dispatch auditor turn");
    let auditor_result = retain("typed auditor model result");
    memory
        .settle_model_turn(
            &ModelTurnSettlement {
                event_id: EventId::new(),
                notification_id: NotificationId::new(),
                turn_id,
                expected_event_count: 2,
                expected_permit_generation: Some(dispatched.permit.generation),
                expected_permit_transition_count: Some(dispatched.permit.transition_count),
                outcome: ModelTurnOutcome::Completed,
                result_sha256: Some(auditor_result),
                settlement_evidence_sha256: auditor_result,
                occurred_at_ms: T0 + 18,
                rationale: "bounded auditor turn completed".to_owned(),
            },
            &evidence,
        )
        .expect("settle auditor turn");
    let audit_result = retain("audit disposition no issue found");
    let audit_settlement = AgentWorkflowAuditSettlementRequest {
        settlement: CompletionAuditSettlement {
            audit_id,
            candidate_id: submission.candidate.candidate_id,
            disposition: CompletionAuditDisposition::NoIssueFound,
            result_sha256: audit_result,
            repair_problem: None,
            settled_at_ms: T0 + 19,
        },
        transition_event_id: EventId::new(),
    };
    let settled_audit = workflow
        .settle_directory_completion_audit(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            &audit_settlement,
        )
        .expect("settle typed completion audit");
    assert_eq!(settled_audit.status, WorkbenchStatus::Verifying);
    assert_eq!(
        workflow
            .settle_directory_completion_audit(
                &mut memory,
                &evidence,
                &shadow,
                &grants,
                workbench_id,
                &audit_settlement,
            )
            .expect("exact audit settlement replay"),
        settled_audit
    );

    let verifier_check = retain("unchanged verifier project check");
    let verifier_artifact = retain("unchanged verifier artifact check");
    let summary_sha256 = retain("unchanged verifier summary");
    let verification_evidence_sha256 = retain("unchanged verifier complete record");
    let verification_request = AgentWorkflowVerificationRequest {
        verification: CompletionVerificationDraft {
            verification_id: CompletionVerificationId::new(),
            candidate_id: submission.candidate.candidate_id,
            audit_id,
            verifier_identity_sha256: submission.candidate.verifier_identity_sha256,
            passed: true,
            evidence: vec![
                PlanVerificationEvidence {
                    evidence_id: "project-test-evidence".to_owned(),
                    verification_key: Some("project-test".to_owned()),
                    artifact_path: None,
                    sha256: verifier_check,
                    workspace_revision: submission.candidate.workspace_revision.clone(),
                    observed_at_ms: T0 + 20,
                    passed: true,
                },
                PlanVerificationEvidence {
                    evidence_id: "src-lib-artifact-evidence".to_owned(),
                    verification_key: None,
                    artifact_path: Some("src/lib.rs".to_owned()),
                    sha256: verifier_artifact,
                    workspace_revision: submission.candidate.workspace_revision.clone(),
                    observed_at_ms: T0 + 20,
                    passed: true,
                },
            ],
            summary_sha256,
            verification_evidence_sha256,
            repair_problem: None,
            verified_at_ms: T0 + 21,
        },
        transition_event_id: EventId::new(),
    };
    let verified = workflow
        .settle_directory_verification(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            &verification_request,
        )
        .expect("settle unchanged independent verifier");
    assert!(verified.verification.passed);
    assert_eq!(verified.status, WorkbenchStatus::AwaitingOwnerPromotion);
    assert_eq!(
        memory
            .plan_node_head(
                submission.candidate.plan_id,
                submission.candidate.plan_revision,
                submission.candidate.node_id,
            )
            .expect("completed node")
            .status,
        PlanNodeStatus::Completed
    );
    drop(memory);

    let mut restarted = fixture.memory();
    assert_eq!(
        fixture
            .workflow()
            .settle_directory_verification(
                &mut restarted,
                &evidence,
                &shadow,
                &grants,
                workbench_id,
                &verification_request,
            )
            .expect("verification replay after restart"),
        verified
    );
    let replay = restarted
        .completion_audit_replay_state(
            submission.candidate.plan_id,
            submission.candidate.plan_revision,
            submission.candidate.node_id,
            submission.candidate.node_attempt_count,
            submission.candidate.candidate_revision_sha256,
        )
        .expect("completion replay lookup")
        .expect("completion replay state");
    assert_eq!(
        replay.request.expect("one audit request").audit_id,
        audit_id
    );
    assert_eq!(
        replay.result.expect("one audit result").disposition,
        CompletionAuditDisposition::NoIssueFound
    );
    assert!(replay.verification.expect("one verification").passed);
    fs::write(
        prepared.receipt.workspace_path.join("src/lib.rs"),
        "post-verification mutable shadow tamper\n",
    )
    .expect("tamper mutable shadow after frozen verification");
    // A read-only Git observation may refresh only the owner-side index stat
    // cache. It must neither invalidate the candidate nor be overwritten.
    fs::write(fixture.source.join(".git/index"), b"stat-cache-v2")
        .expect("refresh source Git index cache");

    let publication_id = ActionId::new();
    let replacement_grant_id = WorkspaceGrantId::from_uuid(publication_id.as_uuid());
    let promotion_approval = workflow
        .directory_promotion_approval_proposal(
            &restarted,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            publication_id,
            EventId::new(),
            T0 + 22,
        )
        .expect("construct exact final owner promotion approval");
    assert_eq!(
        promotion_approval.replacement_grant_id,
        replacement_grant_id
    );
    assert_eq!(promotion_approval.source_grant_id, fixture.grant_id);
    assert_eq!(
        promotion_approval.rollback_policy,
        local_ai_tools::WorkspaceRollbackPolicy::RetainUntilExplicitOwnerAction
    );
    let promotion_approval_sha256 = evidence
        .put_bytes(&serde_json::to_vec(&promotion_approval).expect("promotion approval JSON"))
        .expect("retain final owner promotion approval")
        .sha256;
    let promotion_request = AgentWorkflowPromotionRequest {
        approval: promotion_approval.clone(),
        approval_evidence_sha256: promotion_approval_sha256,
        published_at_ms: T0 + 23,
    };
    let reconciliation_profile = WorkspacePromotionReconciliationProfile {
        version: 1,
        state_root: fixture.root.path().join("promotion-reconciliation-state"),
        project_limits: ProjectIndexLimits::default(),
    };
    let reconciliation_request = WorkspacePromotionReconciliationRequest {
        workbench_id,
        promotion: promotion_request.clone(),
        reindexed_at: "2026-09-08T12:00:00Z".to_owned(),
    };
    let reconciliation_manager =
        WorkspacePromotionReconciliationManager::open(reconciliation_profile.clone())
            .expect("promotion reconciler");
    let reconciliation_intent = reconciliation_manager
        .prepare(&evidence, &grants, &reconciliation_request)
        .expect("retain reconciliation intent before publication");
    assert_eq!(reconciliation_intent.request, reconciliation_request);
    drop(reconciliation_manager);
    let publisher = fixture.publisher();
    let mut changed_approval = promotion_approval;
    changed_approval.postimage_snapshot_sha256 = Sha256Digest::hash(b"changed postimage");
    let changed_approval_sha256 = evidence
        .put_bytes(&serde_json::to_vec(&changed_approval).expect("changed approval JSON"))
        .expect("retain changed approval")
        .sha256;
    assert!(matches!(
        workflow.prepare_directory_promotion(
            &restarted,
            &evidence,
            &shadow,
            &grants,
            &publisher,
            workbench_id,
            &AgentWorkflowPromotionRequest {
                approval: changed_approval,
                approval_evidence_sha256: changed_approval_sha256,
                published_at_ms: T0 + 23,
            },
        ),
        Err(AgentWorkflowError::PromotionBindingMismatch)
    ));
    assert!(
        publisher
            .pending_publications(&evidence)
            .unwrap()
            .is_empty()
    );
    let mut changed_replacement_approval = promotion_request.approval.clone();
    changed_replacement_approval.replacement_grant_id = WorkspaceGrantId::new();
    let changed_replacement_sha256 = evidence
        .put_bytes(
            &serde_json::to_vec(&changed_replacement_approval)
                .expect("changed replacement approval JSON"),
        )
        .expect("retain changed replacement approval")
        .sha256;
    assert!(matches!(
        workflow.prepare_directory_promotion(
            &restarted,
            &evidence,
            &shadow,
            &grants,
            &publisher,
            workbench_id,
            &AgentWorkflowPromotionRequest {
                approval: changed_replacement_approval,
                approval_evidence_sha256: changed_replacement_sha256,
                published_at_ms: T0 + 23,
            },
        ),
        Err(AgentWorkflowError::PromotionBindingMismatch)
    ));
    assert!(
        publisher
            .pending_publications(&evidence)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        fs::read_to_string(fixture.source.join("src/lib.rs")).expect("owner preimage"),
        "pub fn answer() -> u32 { 42 }\n"
    );

    fs::write(
        fixture.source.join("src/lib.rs"),
        "owner changed after intake\n",
    )
    .expect("drift owner source before compare-and-swap");
    assert!(matches!(
        workflow.prepare_directory_promotion(
            &restarted,
            &evidence,
            &shadow,
            &grants,
            &publisher,
            workbench_id,
            &promotion_request,
        ),
        Err(AgentWorkflowError::Publication(
            WorkspacePublicationError::SnapshotChanged
        ))
    ));
    assert!(
        publisher
            .pending_publications(&evidence)
            .unwrap()
            .is_empty()
    );
    fs::write(
        fixture.source.join("src/lib.rs"),
        "pub fn answer() -> u32 { 42 }\n",
    )
    .expect("restore exact owner preimage");

    let preparation = workflow
        .prepare_directory_promotion(
            &restarted,
            &evidence,
            &shadow,
            &grants,
            &publisher,
            workbench_id,
            &promotion_request,
        )
        .expect("stage exact verified postimage");
    let mut destination = LinuxProjectFilesystem::open(&fixture.source, 4 * 1024 * 1024, 2_000)
        .expect("open owner destination");
    let staged =
        LinuxProjectFilesystem::open(&preparation.intent.rollback_path, 4 * 1024 * 1024, 2_000)
            .expect("open staged postimage");
    destination
        .exchange_root(staged)
        .expect("simulate crash immediately after exchange");
    drop(publisher);

    let publisher = fixture.publisher();
    let publication = publisher
        .publish(&evidence, publication_id, promotion_request.published_at_ms)
        .expect("reconcile exchanged publication before workbench event");
    assert!(publication.reconciled_after_exchange);
    drop(publisher);

    let publisher = fixture.publisher();
    let promoted = workflow
        .promote_directory_candidate(
            &restarted,
            &evidence,
            &shadow,
            &grants,
            &publisher,
            workbench_id,
            &promotion_request,
        )
        .expect("resume receipt and record owner promotion exactly once");
    assert_eq!(promoted.publication, publication);
    assert_eq!(promoted.status, WorkbenchStatus::Completed);
    assert_eq!(
        fs::read_to_string(fixture.source.join("src/lib.rs")).expect("published owner project"),
        "pub fn answer() -> u32 { 43 }\n"
    );
    assert_eq!(
        fs::read(fixture.source.join(".git/index")).expect("preserved source Git index"),
        b"stat-cache-v2"
    );
    assert_eq!(
        fs::read_to_string(publication.rollback_path.join("src/lib.rs"))
            .expect("retained owner preimage"),
        "pub fn answer() -> u32 { 42 }\n"
    );
    assert_eq!(
        workflow
            .promote_directory_candidate(
                &restarted,
                &evidence,
                &shadow,
                &grants,
                &publisher,
                workbench_id,
                &promotion_request,
            )
            .expect("exact completed promotion replay"),
        promoted
    );
    let reconciliation_manager =
        WorkspacePromotionReconciliationManager::open(reconciliation_profile.clone())
            .expect("restart promotion reconciler after publication");
    let reconciliation_receipt = reconciliation_manager
        .reconcile_directory(
            &restarted,
            &evidence,
            &shadow,
            &workflow,
            &mut grants,
            &publisher,
            &reconciliation_request,
        )
        .expect("reconcile full post-publication platform state");
    assert_eq!(reconciliation_receipt.promotion, promoted);
    assert_eq!(
        reconciliation_receipt.grant_replacement.previous.status,
        WorkspaceGrantStatus::Revoked
    );
    assert_eq!(
        reconciliation_receipt
            .grant_replacement
            .replacement
            .definition
            .grant_id,
        replacement_grant_id
    );
    let replacement = grants
        .get(replacement_grant_id)
        .expect("replacement grant after reconciliation");
    assert_eq!(replacement.status, WorkspaceGrantStatus::Active);
    assert_eq!(replacement.index_state, WorkspaceGrantIndexState::Ready);
    assert_eq!(
        replacement.attached_conversations,
        reconciliation_receipt.authorized_conversations
    );
    let reconciled_catalog = ProjectCatalog::open(
        &reconciliation_receipt.catalog_state_path,
        fixture.project_id,
        &fixture.source,
        ProjectIndexLimits::default(),
        &reconciliation_request.reindexed_at,
    )
    .expect("reopen reconciled catalog");
    let inherited_conversation = *reconciliation_receipt
        .authorized_conversations
        .first()
        .expect("one inherited conversation");
    grants
        .authorize_project_read(
            replacement_grant_id,
            replacement.definition.owner_id,
            replacement.definition.profile_id,
            inherited_conversation,
            reconciliation_receipt.workspace_revision,
            &reconciled_catalog,
        )
        .expect("inherited conversation is authorized on new revision");
    drop(reconciled_catalog);
    drop(reconciliation_manager);
    drop(grants);

    let mut restarted_grants = fixture.grants();
    let restarted_reconciler =
        WorkspacePromotionReconciliationManager::open(reconciliation_profile)
            .expect("reopen completed promotion reconciler");
    assert_eq!(
        restarted_reconciler
            .reconcile_directory(
                &restarted,
                &evidence,
                &shadow,
                &workflow,
                &mut restarted_grants,
                &publisher,
                &reconciliation_request,
            )
            .expect("exact completed reconciliation replay"),
        reconciliation_receipt
    );
    let mut changed_reconciliation = reconciliation_request.clone();
    changed_reconciliation.reindexed_at = "2026-09-08T12:00:01Z".to_owned();
    assert!(matches!(
        restarted_reconciler.prepare(&evidence, &restarted_grants, &changed_reconciliation),
        Err(WorkspacePromotionReconciliationError::ChangedReplay)
    ));
    fs::write(
        fixture.source.join("src/lib.rs"),
        "owner changed after completed reconciliation\n",
    )
    .expect("change owner source after completed reconciliation");
    let stale_result = restarted_reconciler.reconcile_directory(
        &restarted,
        &evidence,
        &shadow,
        &workflow,
        &mut restarted_grants,
        &publisher,
        &reconciliation_request,
    );
    assert!(
        matches!(
            &stale_result,
            Err(WorkspacePromotionReconciliationError::Publication(
                WorkspacePublicationError::SnapshotChanged
            ))
        ),
        "unexpected stale reconciliation result: {stale_result:?}"
    );
}

#[test]
#[allow(clippy::too_many_lines)] // One causal chain proves diagnosis, replan, and restart replay.
fn causal_diagnosis_and_replan_are_bound_to_the_live_workbench_and_restart_safe() {
    let fixture = Fixture::new();
    let mut memory = fixture.memory();
    let evidence = fixture.evidence();
    let catalog = fixture.catalog();
    let grants = fixture.grants();
    let shadow = fixture.shadow();
    let workflow = fixture.workflow();
    let (approval, approval_sha256) = fixture.approval(&memory, &evidence);
    let workbench_id = WorkbenchId::new();
    workflow
        .prepare_directory(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            &catalog,
            &DirectoryAgentWorkflowRequest {
                workbench_id,
                candidate_id: ActionId::new(),
                task_id: fixture.task_id,
                node_id: fixture.node_id,
                grant_id: fixture.grant_id,
                expected_workspace_revision: fixture.workspace_revision,
                approval,
                approval_evidence_sha256: approval_sha256,
                created_at_ms: T0 + 11,
            },
        )
        .expect("prepare causal workbench");

    let compiler_evidence = evidence
        .put_bytes(b"compiler: unresolved symbol in connected project test")
        .expect("retain compiler observation");
    let observation_id = FailureObservationId::new();
    let failure_request = AgentWorkflowFailureRequest {
        observation_id,
        parent_observation_id: None,
        relation: FailureRelation::Independent,
        route_label: "compile-current-candidate".to_owned(),
        diagnosis: "The new call site is disconnected from the exported implementation.".to_owned(),
        evidence_sha256: compiler_evidence.sha256,
        discriminating_check_sha256: None,
        observed_at_ms: T0 + 12,
    };
    let diagnosed = workflow
        .observe_directory_failure(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            &failure_request,
        )
        .expect("retain causal diagnosis");
    assert_eq!(diagnosed.status, WorkbenchStatus::Working);
    assert_eq!(diagnosed.model.workbench.failures.len(), 1);
    assert_eq!(diagnosed.model.workbench.failures[0].label, "observation-1");
    let model_json = serde_json::to_string(&diagnosed.model).expect("model view JSON");
    assert!(!model_json.contains(&observation_id.to_string()));
    assert!(!model_json.contains(&compiler_evidence.sha256.to_string()));
    assert_eq!(
        workflow
            .observe_directory_failure(
                &mut memory,
                &evidence,
                &shadow,
                &grants,
                workbench_id,
                &failure_request,
            )
            .expect("exact diagnosis replay"),
        diagnosed
    );
    let mut altered_failure = failure_request.clone();
    altered_failure.diagnosis = "different diagnosis under a reused identity".to_owned();
    assert!(matches!(
        workflow.observe_directory_failure(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            &altered_failure,
        ),
        Err(AgentWorkflowError::Workbench(_))
    ));

    let rationale = evidence
        .put_bytes(b"switch from disconnected call-site patch to connected export repair")
        .expect("retain replan rationale");
    let replan_request = AgentWorkflowReplanRequest {
        prior_route_label: "compile-current-candidate".to_owned(),
        new_route_label: "repair-connected-export".to_owned(),
        rationale_sha256: rationale.sha256,
        occurred_at_ms: T0 + 13,
    };
    let replanned = workflow
        .replan_directory_route(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            &replan_request,
        )
        .expect("retain route replan");
    assert_eq!(replanned.status, WorkbenchStatus::Working);
    assert_eq!(replanned.replan.new_route_label, "repair-connected-export");
    assert_eq!(
        workflow
            .replan_directory_route(
                &mut memory,
                &evidence,
                &shadow,
                &grants,
                workbench_id,
                &replan_request,
            )
            .expect("exact replan replay"),
        replanned
    );

    let ambiguous_evidence = evidence
        .put_bytes(b"ambiguous runtime failure")
        .expect("retain ambiguous failure");
    let ambiguous = AgentWorkflowFailureRequest {
        observation_id: FailureObservationId::new(),
        parent_observation_id: Some(observation_id),
        relation: FailureRelation::Unknown,
        route_label: "repair-connected-export".to_owned(),
        diagnosis: "The observation does not yet distinguish code from environment.".to_owned(),
        evidence_sha256: ambiguous_evidence.sha256,
        discriminating_check_sha256: None,
        observed_at_ms: T0 + 14,
    };
    assert!(matches!(
        workflow.observe_directory_failure(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            &ambiguous,
        ),
        Err(AgentWorkflowError::Workbench(_))
    ));
    assert_eq!(
        workflow
            .query_evidence(workbench_id, Some(WorkbenchEvidenceClass::Failure))
            .expect("query retained failure evidence"),
        WorkbenchEvidenceQueryResult::Found {
            records: vec![
                local_ai_controller::WorkbenchEvidenceRef {
                    class: WorkbenchEvidenceClass::Failure,
                    label: "causal failure observation".to_owned(),
                    evidence_sha256: compiler_evidence.sha256,
                    grants_authority: false,
                    recorded_at_ms: T0 + 12,
                },
                local_ai_controller::WorkbenchEvidenceRef {
                    class: WorkbenchEvidenceClass::Failure,
                    label: "route replan rationale".to_owned(),
                    evidence_sha256: rationale.sha256,
                    grants_authority: false,
                    recorded_at_ms: T0 + 13,
                },
            ],
        }
    );
    drop(memory);

    let mut restarted = fixture.memory();
    assert_eq!(
        fixture
            .workflow()
            .observe_directory_failure(
                &mut restarted,
                &fixture.evidence(),
                &fixture.shadow(),
                &fixture.grants(),
                workbench_id,
                &failure_request,
            )
            .expect("diagnosis replay after restart"),
        diagnosed
    );
    assert_eq!(
        fixture
            .workflow()
            .replan_directory_route(
                &mut restarted,
                &fixture.evidence(),
                &fixture.shadow(),
                &fixture.grants(),
                workbench_id,
                &replan_request,
            )
            .expect("replan replay after restart"),
        replanned
    );
}

#[test]
#[allow(clippy::too_many_lines)] // Paired terminal paths share the same durable integration proof.
fn reject_and_cannot_execute_settle_the_workbench_and_plan_with_restart_replay() {
    let rejected_fixture = Fixture::new();
    let mut rejected_memory = rejected_fixture.memory();
    let rejected_evidence = rejected_fixture.evidence();
    let rejected_catalog = rejected_fixture.catalog();
    let rejected_grants = rejected_fixture.grants();
    let rejected_shadow = rejected_fixture.shadow();
    let rejected_workflow = rejected_fixture.workflow();
    let (rejected_approval, rejected_approval_sha256) =
        rejected_fixture.approval(&rejected_memory, &rejected_evidence);
    let rejected_workbench_id = WorkbenchId::new();
    rejected_workflow
        .prepare_directory(
            &mut rejected_memory,
            &rejected_evidence,
            &rejected_shadow,
            &rejected_grants,
            &rejected_catalog,
            &DirectoryAgentWorkflowRequest {
                workbench_id: rejected_workbench_id,
                candidate_id: ActionId::new(),
                task_id: rejected_fixture.task_id,
                node_id: rejected_fixture.node_id,
                grant_id: rejected_fixture.grant_id,
                expected_workspace_revision: rejected_fixture.workspace_revision,
                approval: rejected_approval,
                approval_evidence_sha256: rejected_approval_sha256,
                created_at_ms: T0 + 11,
            },
        )
        .expect("prepare rejected workbench");
    let reject_request = AgentWorkflowRejectRequest {
        transition_event_id: EventId::new(),
        expected_plan_status: PlanNodeStatus::InProgress,
        reason: "The approved requirement is internally contradictory.".to_owned(),
        occurred_at_ms: T0 + 12,
    };
    let rejected = rejected_workflow
        .reject_directory_assignment(
            &mut rejected_memory,
            &rejected_evidence,
            &rejected_shadow,
            &rejected_grants,
            rejected_workbench_id,
            &reject_request,
        )
        .expect("settle explicit rejection");
    assert_eq!(rejected.workbench_status, WorkbenchStatus::Rejected);
    assert_eq!(rejected.plan_status, PlanNodeStatus::Failed);
    drop(rejected_memory);
    let mut restarted_rejected_memory = rejected_fixture.memory();
    assert_eq!(
        rejected_fixture
            .workflow()
            .reject_directory_assignment(
                &mut restarted_rejected_memory,
                &rejected_fixture.evidence(),
                &rejected_fixture.shadow(),
                &rejected_fixture.grants(),
                rejected_workbench_id,
                &reject_request,
            )
            .expect("rejection replay after restart"),
        rejected
    );

    let blocked_fixture = Fixture::new();
    let mut blocked_memory = blocked_fixture.memory();
    let blocked_evidence = blocked_fixture.evidence();
    let blocked_catalog = blocked_fixture.catalog();
    let blocked_grants = blocked_fixture.grants();
    let blocked_shadow = blocked_fixture.shadow();
    let blocked_workflow = blocked_fixture.workflow();
    let (blocked_approval, blocked_approval_sha256) =
        blocked_fixture.approval(&blocked_memory, &blocked_evidence);
    let blocked_workbench_id = WorkbenchId::new();
    blocked_workflow
        .prepare_directory(
            &mut blocked_memory,
            &blocked_evidence,
            &blocked_shadow,
            &blocked_grants,
            &blocked_catalog,
            &DirectoryAgentWorkflowRequest {
                workbench_id: blocked_workbench_id,
                candidate_id: ActionId::new(),
                task_id: blocked_fixture.task_id,
                node_id: blocked_fixture.node_id,
                grant_id: blocked_fixture.grant_id,
                expected_workspace_revision: blocked_fixture.workspace_revision,
                approval: blocked_approval,
                approval_evidence_sha256: blocked_approval_sha256,
                created_at_ms: T0 + 11,
            },
        )
        .expect("prepare cannot-execute workbench");
    let boundary_evidence = blocked_evidence
        .put_bytes(b"controller could not reconstruct trustworthy sandbox observation")
        .expect("retain cannot-execute evidence");
    let cannot_execute_request = AgentWorkflowCannotExecuteRequest {
        transition_event_id: EventId::new(),
        expected_plan_status: PlanNodeStatus::InProgress,
        boundary: "sandbox observation identity failed closed".to_owned(),
        evidence_sha256: boundary_evidence.sha256,
        occurred_at_ms: T0 + 12,
    };
    let blocked = blocked_workflow
        .cannot_execute_directory_assignment(
            &mut blocked_memory,
            &blocked_evidence,
            &blocked_shadow,
            &blocked_grants,
            blocked_workbench_id,
            &cannot_execute_request,
        )
        .expect("settle cannot-execute boundary");
    assert_eq!(blocked.workbench_status, WorkbenchStatus::CannotExecute);
    assert_eq!(blocked.plan_status, PlanNodeStatus::Blocked);
    assert!(matches!(
        blocked_workflow
            .query_evidence(
                blocked_workbench_id,
                Some(WorkbenchEvidenceClass::Failure)
            )
            .expect("query cannot-execute evidence"),
        WorkbenchEvidenceQueryResult::Found { records }
            if records.iter().any(|record| {
                record.label == "cannot-execute boundary"
                    && record.evidence_sha256 == boundary_evidence.sha256
                    && !record.grants_authority
            })
    ));
    drop(blocked_memory);
    let mut restarted_blocked_memory = blocked_fixture.memory();
    assert_eq!(
        blocked_fixture
            .workflow()
            .cannot_execute_directory_assignment(
                &mut restarted_blocked_memory,
                &blocked_fixture.evidence(),
                &blocked_fixture.shadow(),
                &blocked_fixture.grants(),
                blocked_workbench_id,
                &cannot_execute_request,
            )
            .expect("cannot-execute replay after restart"),
        blocked
    );
}

#[test]
fn revoked_directory_authority_and_tampered_candidates_fail_closed_on_resume() {
    let fixture = Fixture::new();
    let mut memory = fixture.memory();
    let evidence = fixture.evidence();
    let catalog = fixture.catalog();
    let mut grants = fixture.grants();
    let shadow = fixture.shadow();
    let workflow = fixture.workflow();
    let (approval, approval_sha256) = fixture.approval(&memory, &evidence);
    let workbench_id = WorkbenchId::new();
    let view = workflow
        .prepare_directory(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            &catalog,
            &DirectoryAgentWorkflowRequest {
                workbench_id,
                candidate_id: ActionId::new(),
                task_id: fixture.task_id,
                node_id: fixture.node_id,
                grant_id: fixture.grant_id,
                expected_workspace_revision: fixture.workspace_revision,
                approval,
                approval_evidence_sha256: approval_sha256,
                created_at_ms: T0 + 11,
            },
        )
        .expect("initial directory workflow");
    fs::write(view.receipt.workspace_path.join("src/lib.rs"), "tampered\n")
        .expect("tamper uncheckpointed candidate");
    assert!(matches!(
        workflow.resume_directory(&mut memory, &evidence, &shadow, &grants, workbench_id),
        Err(AgentWorkflowError::Shadow(_))
    ));
    fs::write(
        view.receipt.workspace_path.join("src/lib.rs"),
        "pub fn answer() -> u32 { 42 }\n",
    )
    .expect("restore exact base candidate");
    workflow
        .resume_directory(&mut memory, &evidence, &shadow, &grants, workbench_id)
        .expect("restored base resumes");
    grants
        .revoke(fixture.grant_id, fixture.owner_id, "2026-08-28T12:04:00Z")
        .expect("revoke grant");
    fs::write(
        view.receipt.workspace_path.join("src/lib.rs"),
        "pub fn answer() -> u32 { 43 }\n",
    )
    .expect("post-revocation candidate change");
    assert!(matches!(
        workflow.checkpoint_directory_candidate(
            &memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            "must not settle after revocation",
            T0 + 12,
        ),
        Err(AgentWorkflowError::AuthorizationChanged)
    ));
    assert!(matches!(
        workflow.resume_directory(&mut memory, &evidence, &shadow, &grants, workbench_id),
        Err(AgentWorkflowError::AuthorizationChanged)
    ));
}

#[test]
fn attachment_dispatch_is_content_bound_idempotent_and_restartable() {
    let fixture = Fixture::new();
    let mut memory = fixture.memory();
    let evidence = fixture.evidence();
    let shadow = fixture.shadow();
    let workflow = fixture.workflow();
    let (approval, approval_sha256) = fixture.approval(&memory, &evidence);
    let payload = b"fn main() { println!(\"local\"); }\n";
    let workbench_id = WorkbenchId::new();
    let request = AttachmentAgentWorkflowRequest {
        workbench_id,
        candidate_id: ActionId::new(),
        task_id: fixture.task_id,
        node_id: fixture.node_id,
        attachment_id: AttachmentId::new(),
        relative_path: "src/main.rs".to_owned(),
        object_sha256: Sha256Digest::hash(payload),
        executable: false,
        approval,
        approval_evidence_sha256: approval_sha256,
        created_at_ms: T0 + 11,
    };
    let first = workflow
        .prepare_attachment(&mut memory, &evidence, &shadow, &request, payload)
        .expect("attachment dispatch");
    let replay = workflow
        .prepare_attachment(&mut memory, &evidence, &shadow, &request, payload)
        .expect("idempotent attachment replay");
    assert_eq!(first.receipt, replay.receipt);
    assert_eq!(
        fs::read(first.receipt.workspace_path.join("src/main.rs")).expect("candidate attachment"),
        payload
    );
    drop(memory);
    let restarted = fixture
        .workflow()
        .resume_attachment(
            &mut fixture.memory(),
            &fixture.evidence(),
            &fixture.shadow(),
            workbench_id,
        )
        .expect("restart attachment workflow");
    assert_eq!(restarted.receipt, first.receipt);

    assert!(matches!(
        workflow.prepare_attachment(
            &mut fixture.memory(),
            &evidence,
            &shadow,
            &request,
            b"different payload"
        ),
        Err(AgentWorkflowError::InvalidRequest)
    ));
}

#[test]
fn altered_owner_approval_is_rejected_before_candidate_publication() {
    let fixture = Fixture::new();
    let mut memory = fixture.memory();
    let evidence = fixture.evidence();
    let catalog = fixture.catalog();
    let grants = fixture.grants();
    let shadow = fixture.shadow();
    let workflow = fixture.workflow();
    let (mut approval, approval_sha256) = fixture.approval(&memory, &evidence);
    approval.node_objective = "broaden the approved work after authorization".to_owned();
    let candidate_id = ActionId::new();
    assert!(matches!(
        workflow.prepare_directory(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            &catalog,
            &DirectoryAgentWorkflowRequest {
                workbench_id: WorkbenchId::new(),
                candidate_id,
                task_id: fixture.task_id,
                node_id: fixture.node_id,
                grant_id: fixture.grant_id,
                expected_workspace_revision: fixture.workspace_revision,
                approval,
                approval_evidence_sha256: approval_sha256,
                created_at_ms: T0 + 11,
            },
        ),
        Err(AgentWorkflowError::InvalidApproval)
    ));
    assert!(
        !fixture
            .shadow_state
            .join("candidates")
            .join(format!("candidate-{candidate_id}"))
            .exists()
    );
}

#[test]
fn dispatch_receipt_tampering_is_rejected_before_resume() {
    let fixture = Fixture::new();
    let mut memory = fixture.memory();
    let evidence = fixture.evidence();
    let catalog = fixture.catalog();
    let grants = fixture.grants();
    let shadow = fixture.shadow();
    let workflow = fixture.workflow();
    let (approval, approval_sha256) = fixture.approval(&memory, &evidence);
    let workbench_id = WorkbenchId::new();
    let view = workflow
        .prepare_directory(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            &catalog,
            &DirectoryAgentWorkflowRequest {
                workbench_id,
                candidate_id: ActionId::new(),
                task_id: fixture.task_id,
                node_id: fixture.node_id,
                grant_id: fixture.grant_id,
                expected_workspace_revision: fixture.workspace_revision,
                approval,
                approval_evidence_sha256: approval_sha256,
                created_at_ms: T0 + 11,
            },
        )
        .expect("initial dispatch");
    let receipt_path = view.receipt.entry_path.join("dispatch.json");
    let mut receipt_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&receipt_path).expect("dispatch receipt"))
            .expect("dispatch JSON");
    receipt_json["workspace_revision"] = serde_json::Value::String("forged".to_owned());
    let mut forged = serde_json::to_vec(&receipt_json).expect("forged JSON");
    forged.push(b'\n');
    fs::write(&receipt_path, forged).expect("inject receipt corruption fixture");
    assert!(matches!(
        workflow.resume_directory(&mut memory, &evidence, &shadow, &grants, workbench_id),
        Err(AgentWorkflowError::DispatchMismatch)
    ));
}

#[test]
#[allow(clippy::too_many_lines)]
fn complete_directory_workflow_retains_original_artifacts_modes_and_empty_directories() {
    use std::os::unix::fs::PermissionsExt as _;
    let fixture = Fixture::new();
    fs::remove_file(fixture.source.join("linked.rs")).unwrap();
    fs::create_dir_all(fixture.source.join("design.runs/empty")).unwrap();
    fs::set_permissions(
        fixture.source.join("design.runs/empty"),
        fs::Permissions::from_mode(0o750),
    )
    .unwrap();
    let original = vec![128; 5 * 1024 * 1024];
    fs::write(fixture.source.join("design.runs/route.dcp"), &original).unwrap();
    fs::set_permissions(
        fixture.source.join("design.runs/route.dcp"),
        fs::Permissions::from_mode(0o660),
    )
    .unwrap();
    let mut memory = fixture.memory();
    let evidence = fixture.evidence();
    let catalog = fixture.catalog();
    let grants = fixture.grants();
    let shadow = ShadowWorkspaceManager::open(ShadowWorkspaceProfile {
        version: 2,
        state_root: fixture.shadow_state.clone(),
        maximum_files: 1000,
        maximum_file_bytes: 8 * 1024 * 1024,
        maximum_total_bytes: 64 * 1024 * 1024,
    })
    .unwrap();
    let workflow = fixture.workflow();
    let (approval, approval_sha256) = fixture.approval(&memory, &evidence);
    let workbench_id = WorkbenchId::new();
    let request = DirectoryAgentWorkflowRequest {
        workbench_id,
        candidate_id: ActionId::new(),
        task_id: fixture.task_id,
        node_id: fixture.node_id,
        grant_id: fixture.grant_id,
        expected_workspace_revision: fixture.workspace_revision,
        approval,
        approval_evidence_sha256: approval_sha256,
        created_at_ms: T0 + 11,
    };
    let prepared = workflow
        .prepare_directory(&mut memory, &evidence, &shadow, &grants, &catalog, &request)
        .unwrap();
    assert_eq!(
        workflow
            .prepare_directory(&mut memory, &evidence, &shadow, &grants, &catalog, &request)
            .unwrap(),
        prepared
    );
    let workspace = &prepared.receipt.workspace_path;
    for path in [".env", "target/generated.txt", "design.runs/route.dcp"] {
        assert_eq!(
            fs::read(workspace.join(path)).unwrap(),
            fs::read(fixture.source.join(path)).unwrap()
        );
    }
    assert_eq!(
        fs::metadata(workspace.join("design.runs/route.dcp"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o660
    );
    assert_eq!(
        fs::metadata(workspace.join("design.runs/empty"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o750
    );
    fs::write(
        workspace.join("design.runs/route.dcp"),
        b"outside approved source edit scope",
    )
    .unwrap();
    assert!(matches!(
        workflow.checkpoint_directory_candidate(
            &memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            "outside scope",
            T0 + 12
        ),
        Err(AgentWorkflowError::UnauthorizedCandidateChange)
    ));
    fs::write(workspace.join("design.runs/route.dcp"), &original).unwrap();
    fs::write(
        workspace.join("src/lib.rs"),
        "pub fn answer() -> u32 { 43 }\n",
    )
    .unwrap();
    let checkpoint = workflow
        .checkpoint_directory_candidate(
            &memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            "complete input plus authorized edit",
            T0 + 12,
        )
        .unwrap();
    assert!(
        checkpoint
            .snapshot
            .directories
            .iter()
            .any(|dir| dir.path == "design.runs/empty" && dir.mode == 0o750)
    );
    drop(memory);
    let mut restarted = fixture.memory();
    workflow
        .resume_directory(&mut restarted, &evidence, &shadow, &grants, workbench_id)
        .unwrap();
    workflow
        .continue_directory(
            &mut restarted,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            T0 + 13,
        )
        .unwrap();
    let retained = evidence
        .put_bytes(b"complete workflow submission inputs")
        .unwrap()
        .sha256;
    let submitted = workflow
        .submit_directory_candidate(
            &mut restarted,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            &AgentWorkflowSubmissionRequest {
                completion_candidate_id: CompletionCandidateId::new(),
                verifying_transition_event_id: EventId::new(),
                requirements_sha256: retained,
                artifact_diff_sha256: retained,
                unresolved_observations_sha256: retained,
                deterministic_checks_sha256: retained,
                audit_packet_sha256: retained,
                repair_problem_id: None,
                repair_attempt_id: None,
                submitted_at_ms: T0 + 14,
            },
        )
        .unwrap();
    let binary = submitted
        .snapshot
        .files
        .iter()
        .find(|file| file.path == "design.runs/route.dcp")
        .unwrap();
    assert_eq!(binary.mode, 0o660);
    assert_eq!(
        evidence
            .read_verified(binary.content_sha256, binary.size_bytes, 8 * 1024 * 1024)
            .unwrap(),
        original
    );
    assert_eq!(
        fs::read(fixture.source.join("design.runs/route.dcp")).unwrap(),
        original
    );
    fs::set_permissions(
        workspace.join("design.runs/empty"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    assert!(matches!(
        workflow.resume_directory(&mut restarted, &evidence, &shadow, &grants, workbench_id),
        Err(AgentWorkflowError::CandidateChanged)
    ));
}

#[test]
#[allow(clippy::too_many_lines)]
fn approved_candidate_root_scope_reaches_files_checkpoint_restart_and_validation() {
    let fixture = Fixture::with_editable_scope(vec![".".into()]);
    fs::remove_file(fixture.source.join("linked.rs")).unwrap();
    let mut memory = fixture.memory();
    let evidence = fixture.evidence();
    let catalog = fixture.catalog();
    let grants = fixture.grants();
    let mut profile = fixture.shadow().profile().clone();
    profile.version = 2;
    let shadow = ShadowWorkspaceManager::open(profile).unwrap();
    let workflow = fixture.workflow();
    let (approval, approval_evidence_sha256) = fixture.approval(&memory, &evidence);
    let workbench_id = WorkbenchId::new();
    let prepared = workflow
        .prepare_directory(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            &catalog,
            &DirectoryAgentWorkflowRequest {
                workbench_id,
                candidate_id: ActionId::new(),
                task_id: fixture.task_id,
                node_id: fixture.node_id,
                grant_id: fixture.grant_id,
                expected_workspace_revision: fixture.workspace_revision,
                approval,
                approval_evidence_sha256,
                created_at_ms: T0 + 11,
            },
        )
        .unwrap();
    let tools = workflow
        .open_directory_filesystem(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            1024 * 1024,
            1000,
        )
        .unwrap();
    let filesystem = tools.filesystem();
    for path in ["README.md", "new-component/main.rs", "build/output.txt"] {
        filesystem
            .replace_text(&FileWriteRequest {
                operation_id: ActionId::new(),
                path: ProjectPath::parse(path).unwrap(),
                expected_sha256: None,
                text: "complete candidate root assignment\n".into(),
            })
            .unwrap();
    }
    let checkpoint = workflow
        .checkpoint_directory_candidate(
            &memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            "approved root additions",
            T0 + 12,
        )
        .unwrap();
    assert!(
        checkpoint
            .snapshot
            .files
            .iter()
            .any(|file| file.path == "new-component/main.rs")
    );
    drop(memory);
    let mut memory = fixture.memory();
    workflow
        .resume_directory(&mut memory, &evidence, &shadow, &grants, workbench_id)
        .unwrap();
    workflow
        .continue_directory(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            T0 + 13,
        )
        .unwrap();
    let retained = evidence
        .put_bytes(b"root-scope qualification inputs")
        .unwrap()
        .sha256;
    let submission = workflow
        .submit_directory_candidate(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            &AgentWorkflowSubmissionRequest {
                completion_candidate_id: CompletionCandidateId::new(),
                verifying_transition_event_id: EventId::new(),
                requirements_sha256: retained,
                artifact_diff_sha256: retained,
                unresolved_observations_sha256: retained,
                deterministic_checks_sha256: retained,
                audit_packet_sha256: retained,
                repair_problem_id: None,
                repair_attempt_id: None,
                submitted_at_ms: T0 + 14,
            },
        )
        .unwrap();
    let checks = [
        ("connected-root-check", ValidationCheckKind::Integration),
        (
            "unchanged-final-verifier",
            ValidationCheckKind::FinalVerifier,
        ),
    ]
    .into_iter()
    .map(|(label, kind)| ProposedValidationCheck {
        label: label.into(),
        kind,
        authorized_check_key: "project-test".into(),
        covers_requirements: vec!["success-criterion-1".into(), "expected-artifact-1".into()],
        exercised_paths: vec![".".into(), "src/lib.rs".into()],
    })
    .collect();
    let qualified = workflow
        .settle_directory_qualification(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            &AgentWorkflowQualificationRequest {
                completion_candidate_id: submission.candidate.candidate_id,
                proposal: ProjectValidationProposal {
                    checks,
                    final_verifier_key: "project-test".into(),
                    rationale: "Connected candidate-root assignment and unchanged final verifier"
                        .into(),
                },
                results: vec![AgentValidationCheckResult {
                    check_label: "connected-root-check".into(),
                    authorized_check_key: "project-test".into(),
                    passed: true,
                    evidence_sha256: retained,
                    observed_at_ms: T0 + 15,
                }],
                return_to_work_event_id: EventId::new(),
                settled_at_ms: T0 + 15,
            },
        )
        .unwrap();
    assert!(qualified.passed);
    assert!(!fixture.source.join("README.md").exists());
    assert_eq!(
        fs::read_to_string(prepared.receipt.workspace_path.join("README.md")).unwrap(),
        "complete candidate root assignment\n"
    );
}

#[test]
#[allow(clippy::too_many_lines)] // Keep drift, exact action retention and replay in one real workbench.
fn owner_monitored_candidate_drift_does_not_block_tools_and_keeps_workspace_scope() {
    let fixture = Fixture::with_editable_scope(vec![".".into()]);
    fs::remove_file(fixture.source.join("linked.rs")).unwrap();
    let mut memory = fixture.memory();
    let evidence = fixture.evidence();
    let catalog = fixture.catalog();
    let grants = fixture.grants();
    let mut profile = fixture.shadow().profile().clone();
    profile.version = 2;
    let shadow = ShadowWorkspaceManager::open(profile).unwrap();
    let workflow = fixture.workflow();
    let (approval, approval_evidence_sha256) = fixture.approval(&memory, &evidence);
    let workbench_id = WorkbenchId::new();
    let prepared = workflow
        .prepare_directory(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            &catalog,
            &DirectoryAgentWorkflowRequest {
                workbench_id,
                candidate_id: ActionId::new(),
                task_id: fixture.task_id,
                node_id: fixture.node_id,
                grant_id: fixture.grant_id,
                expected_workspace_revision: fixture.workspace_revision,
                approval,
                approval_evidence_sha256,
                created_at_ms: T0 + 11,
            },
        )
        .unwrap();
    let checkpoint = workflow
        .checkpoint_directory_candidate(
            &memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            "original candidate",
            T0 + 12,
        )
        .unwrap();
    fs::create_dir(prepared.receipt.workspace_path.join(".runtime")).unwrap();
    assert!(matches!(
        workflow.prepare_directory_tool_binding(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id
        ),
        Err(AgentWorkflowError::CandidateChanged)
    ));
    let owner_monitored = fixture.workflow().with_owner_monitoring(true);
    let binding = owner_monitored
        .prepare_directory_tool_binding(&mut memory, &evidence, &shadow, &grants, workbench_id)
        .unwrap();
    assert_eq!(binding.workspace_path, prepared.receipt.workspace_path);
    assert_eq!(
        binding.workspace_state_sha256,
        checkpoint.snapshot.candidate_revision_sha256
    );
    owner_monitored
        .continue_directory(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            T0 + 13,
        )
        .unwrap();
    let filesystem = owner_monitored
        .open_directory_filesystem(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            1024 * 1024,
            1000,
        )
        .unwrap();
    let read = filesystem
        .filesystem()
        .read_text(&ProjectPath::parse("src/lib.rs").unwrap())
        .unwrap();
    let action = ActionProposal {
        action_id: ActionId::new(),
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        retry_safety: RetrySafety::Idempotent,
        action_kind: "file.read".into(),
        required_grant: binding
            .access()
            .grants()
            .iter()
            .find(|grant| grant.name.as_str() == "file.read")
            .unwrap()
            .clone(),
        input: serde_json::json!({"path": "src/lib.rs"}),
    };
    let output = serde_json::to_value(read).unwrap();
    let output_evidence = evidence
        .put_bytes(&serde_json::to_vec(&output).unwrap())
        .unwrap();
    let observation = ActionObservation {
        action_id: action.action_id,
        status: ActionStatus::Passed,
        summary: "owner-monitored read".into(),
        output,
        evidence_sha256: Some(output_evidence.sha256),
    };
    let settled = owner_monitored
        .settle_directory_action(
            &memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            &action,
            &observation,
            T0 + 13,
        )
        .unwrap();
    assert!(settled.checkpoint.is_none());
    fs::write(
        prepared.receipt.workspace_path.join(".runtime/live-data"),
        "updated",
    )
    .unwrap();
    let replay = owner_monitored
        .settle_directory_action(
            &memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            &action,
            &observation,
            T0 + 13,
        )
        .unwrap();
    assert_eq!(settled, replay);
    let mut conflicting = observation.clone();
    conflicting.summary = "changed observation".into();
    assert!(matches!(
        owner_monitored.settle_directory_action(
            &memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            &action,
            &conflicting,
            T0 + 13,
        ),
        Err(AgentWorkflowError::ActionBindingMismatch)
    ));
    assert!(prepared.receipt.workspace_path.join(".runtime").is_dir());
    assert!(memory.logical_integrity_report(&evidence).is_ok());
}

#[test]
fn root_scope_does_not_hide_invalid_additional_scope_entries() {
    let fixture = Fixture::with_editable_scope(vec![".".into(), "src//bad".into()]);
    let mut memory = fixture.memory();
    let evidence = fixture.evidence();
    let (approval, approval_evidence_sha256) = fixture.approval(&memory, &evidence);
    assert!(
        fixture
            .workflow()
            .prepare_directory(
                &mut memory,
                &evidence,
                &fixture.shadow(),
                &fixture.grants(),
                &fixture.catalog(),
                &DirectoryAgentWorkflowRequest {
                    workbench_id: WorkbenchId::new(),
                    candidate_id: ActionId::new(),
                    task_id: fixture.task_id,
                    node_id: fixture.node_id,
                    grant_id: fixture.grant_id,
                    expected_workspace_revision: fixture.workspace_revision,
                    approval,
                    approval_evidence_sha256,
                    created_at_ms: T0 + 11,
                }
            )
            .is_err()
    );
    assert_eq!(
        fs::read_dir(fixture.shadow_state.join("candidates"))
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn owner_checkpoint_retains_code_with_live_socket_and_keeps_link_checks() {
    let fixture = Fixture::with_editable_scope_and_symlink(vec![".".into()], false);
    let mut memory = fixture.memory();
    let evidence = fixture.evidence();
    let catalog = fixture.catalog();
    let grants = fixture.grants();
    let mut profile = fixture.shadow().profile().clone();
    profile.version = 2;
    let shadow = ShadowWorkspaceManager::open(profile).unwrap();
    let workflow = fixture.workflow();
    let (approval, approval_evidence_sha256) = fixture.approval(&memory, &evidence);
    let workbench_id = WorkbenchId::new();
    let prepared = workflow
        .prepare_directory(
            &mut memory,
            &evidence,
            &shadow,
            &grants,
            &catalog,
            &DirectoryAgentWorkflowRequest {
                workbench_id,
                candidate_id: ActionId::new(),
                task_id: fixture.task_id,
                node_id: fixture.node_id,
                grant_id: fixture.grant_id,
                expected_workspace_revision: fixture.workspace_revision,
                approval,
                approval_evidence_sha256,
                created_at_ms: T0 + 11,
            },
        )
        .unwrap();
    let socket_path = prepared.receipt.workspace_path.join("s");
    let _listener = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
    let venv = prepared.receipt.workspace_path.join("venv");
    fs::create_dir_all(venv.join("bin")).unwrap();
    fs::write(venv.join("pyvenv.cfg"), "home = /usr/bin\n").unwrap();
    symlink("/usr/bin/python3", venv.join("bin/python")).unwrap();
    assert!(
        workflow
            .checkpoint_directory_candidate(
                &memory,
                &evidence,
                &shadow,
                &grants,
                workbench_id,
                "historical strict snapshot",
                T0 + 12,
            )
            .is_err()
    );
    let owner = fixture.workflow().with_owner_monitoring(true);
    let checkpoint = owner
        .checkpoint_directory_candidate(
            &memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            "owner source evidence",
            T0 + 12,
        )
        .unwrap();
    assert!(!checkpoint.snapshot.files.is_empty());
    assert!(
        !checkpoint
            .snapshot
            .files
            .iter()
            .any(|file| file.path == "s")
    );
    assert!(socket_path.exists());
    assert!(!checkpoint.snapshot.files.iter().any(|file| file.path.starts_with("venv/")));
    assert!(venv.join("bin/python").symlink_metadata().unwrap().file_type().is_symlink());
    owner
        .retain_directory_checkpoint_material(
            &memory,
            &evidence,
            &shadow,
            &grants,
            workbench_id,
            &checkpoint,
        )
        .unwrap();
    owner
        .prepare_directory_tool_binding(&mut memory, &evidence, &shadow, &grants, workbench_id)
        .unwrap();
    symlink(
        "/etc/passwd",
        prepared.receipt.workspace_path.join("foreign-link"),
    )
    .unwrap();
    assert!(
        owner
            .checkpoint_directory_candidate(
                &memory,
                &evidence,
                &shadow,
                &grants,
                workbench_id,
                "reject link",
                T0 + 13,
            )
            .is_err()
    );
    assert!(memory.logical_integrity_report(&evidence).is_ok());
}
