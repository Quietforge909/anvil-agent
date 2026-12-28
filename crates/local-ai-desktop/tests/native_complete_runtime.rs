#![cfg(windows)]
//! Real installed complete native composition. No model/GPU inference and no
//! replacement search/PDF/MCP/browser/process provider. This is a retained
//! integration result, not owner admission or model-quality qualification.
use local_ai_browser::PlaywrightProcessEngine;
use local_ai_controller::{ActionObservation, ActionProposal, ActionStatus};
use local_ai_core::*;
use local_ai_desktop::cumulative_tool_surface::CumulativeToolProposalDisposition;
use local_ai_desktop::skill_runtime_binding::{SkillRuntimeBinding, SkillRuntimeResources};
use local_ai_desktop::{
    cumulative_agent_session::CumulativeAgentSessionScope,
    cumulative_context::PersistentMemoryBinding,
    execution_context::{DesktopExecutionContext, DesktopProjectTarget},
    native_runtime_profile::*,
    native_runtime_runner::with_native_runtime,
    platform::*,
    runtime_catalog::{CumulativeToolFamily, CumulativeToolRuntimeSession},
};
use local_ai_host::private_fs;
use local_ai_memory::*;
use local_ai_project::{ProjectCatalog, ProjectIndexLimits, WorkspaceGrantRegistration};
use local_ai_tools::source_discovery::SourceDiscoveryBinding;
use local_ai_tools::*;
use local_ai_vault::VaultMasterKey;
use serde::Serialize;
use serde_json::{Value, json};
use std::sync::Arc;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
const ISO: &str = "2026-12-02T08:00:00Z";
const PROCESS_JOB_START_TOOL: &str = "process.job.start";
const TERMINAL_SESSION_START_TOOL: &str = "terminal.session.start";
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}
fn json_sha256(value: &impl Serialize) -> Sha256Digest {
    Sha256Digest::hash(&serde_json::to_vec(value).unwrap())
}
fn native_starts(name: &str, input: &Value) -> bool {
    matches!(name, "process.job" | "terminal.session") && input["action"] == "start"
}
fn grant(tool: &str, workbench_id: WorkbenchId) -> CapabilityGrant {
    CapabilityGrant {
        name: CapabilityName::parse(tool).unwrap(),
        scope: ResourceScope::Exact(
            ResourceId::parse(format!("workbench:workbench-{workbench_id}")).unwrap(),
        ),
        budget: GrantBudget {
            max_calls: Some(1),
            max_bytes: Some(64 * 1024 * 1024),
            expires_at_ms: None,
        },
    }
}
#[derive(Clone)]
struct Task {
    completion_key: Option<String>,
    task_id: TaskId,
    conversation_id: ConversationId,
    plan_id: PlanId,
    plan_sha256: Sha256Digest,
    worker_id: WorkerId,
    lease_id: WorkerLeaseId,
    capsule_id: CapsuleId,
    capsule_sha256: Sha256Digest,
    node_id: PlanNodeId,
    node_attempt_count: u32,
    workbench_id: WorkbenchId,
    workspace_revision: String,
    workspace_state_sha256: Sha256Digest,
}
fn config(path: PathBuf) -> PlatformConfig {
    PlatformConfig {
        format_version: 1,
        operation: OperationConfig {
            offline_by_default: true,
            automatic_cloud_fallback: false,
        },
        state: StateConfig { directory: path },
        controller: ControllerConfig {
            sqlite_busy_timeout_ms: 5000,
            max_event_json_bytes: 1024 * 1024,
            max_evidence_bytes: 1024 * 1024 * 1024,
        },
    }
}
fn setup(
    app: &Path,
    source: &Path,
    project: bool,
    host: &str,
) -> (
    CumulativePlatform,
    PlatformConfig,
    DesktopExecutionContext,
    Task,
    ProjectCatalog,
) {
    let cid = ConversationId::new();
    let chat = app.join("tool-runtime/chats").join(cid.to_string());
    for path in [
        app.join("tool-runtime"),
        app.join("tool-runtime/chats"),
        chat.clone(),
        chat.join("core"),
    ] {
        private_fs::create_directory(&path).unwrap();
    }
    let cfg = config(chat.join("core").canonicalize().unwrap());
    let mut platform = CumulativePlatform::open_owner_monitored(&cfg, now_ms()).unwrap();
    let base = now_ms();
    let owner = platform.owner_authority().owner_id;
    let task_id = TaskId::new();
    let node = PlanNodeId::new();
    let plan = PlanId::new();
    let index = ProjectId::new();
    let profile = ProfileId::new();
    let wb = WorkbenchId::new();
    let objective = "Qualify actual installed native tools through the complete existing cumulative runtime and preserve recovery evidence.";
    let proposal = AgentGoalPlanProposal {
        immutable_objective: objective.into(),
        success_criteria: vec![
            "Retain exact actual effects and complete catalog/recovery identity.".into(),
        ],
        constraints: vec![
            "No inference or model/GPU invocation in this component composition check.".into(),
        ],
        non_goals: vec!["Full model admission.".into()],
        plan_reason: "Exercise existing native full composition without replacing its providers."
            .into(),
        nodes: vec![AgentPlanNodeProposal {
            label: "native-work".into(),
            parent_label: None,
            dependency_labels: vec![],
            kind: PlanNodeKind::Task,
            objective: objective.into(),
            editable_scope: vec![".".into()],
            expected_artifacts: vec!["native-file.txt".into()],
            verification_keys: vec!["native-complete-effects".into()],
            capability_requirements: vec![
                "file.read".into(),
                "file.write".into(),
                "process.run".into(),
                "process.job".into(),
                "process.job.start".into(),
                "process.job.status".into(),
                "process.job.cancel".into(),
                "document.office.candidate".into(),
                "research.public".into(),
            ],
            tool_focus: Some(PlanToolFocus {
                preferred_tools: vec!["file.read".into(), "file.write".into(), "process.run".into()],
                allow_additional_tool_requests: true,
                reason: "Exercise exact installed file/process/document families while retaining dynamic catalog discovery and instant controls.".into(),
            }),
            resource_requirements: vec!["cpu".into()],
        }],
    };
    let verifier = Sha256Digest::hash(&fs::read(std::env::current_exe().unwrap()).unwrap());
    let approval = AgentWorkflowManager::goal_plan_approval_proposal(
        owner,
        objective,
        &proposal,
        EventId::new(),
        verifier,
        base + 1,
    )
    .unwrap();
    let approval_sha = platform
        .retain_goal_plan_approval(&approval)
        .unwrap()
        .sha256;
    let start = platform
        .start_owner_task(&AgentGoalPlanStartRequest {
            conversation_id: cid,
            initial_branch_id: BranchId::new(),
            source_message_id: MessageId::new(),
            inbox_entry_id: InboxEntryId::new(),
            task_id,
            goal_id: GoalId::new(),
            plan_id: plan,
            disposition_id: DispositionId::new(),
            plan_event_id: EventId::new(),
            profile_id: Some(profile),
            project_id: project.then_some(index),
            owner_prompt: objective.into(),
            proposal,
            node_bindings: AgentPlanNodeBindings {
                by_label: BTreeMap::from([("native-work".into(), node)]),
            },
            approval,
            approval_evidence_sha256: approval_sha,
            owner_iana_zone: "America/Phoenix".into(),
            session_started_at_ms: base,
            prompt_occurred_at_ms: base + 1,
        })
        .unwrap();
    let mut catalog = ProjectCatalog::open(
        chat.join("project-index.sqlite3"),
        index,
        source,
        ProjectIndexLimits::default(),
        ISO,
    )
    .unwrap();
    catalog.refresh(ISO).unwrap();
    let workflow_source = if project {
        let id = WorkspaceGrantId::new();
        let activation = platform
            .activate_directory(&CumulativeDirectoryActivationRequest {
                registration: WorkspaceGrantRegistration {
                    grant_id: id,
                    owner_id: owner,
                    profile_id: profile,
                    project_id: index,
                    name: "Actual selected native fixture project".into(),
                    root_path: source.to_path_buf(),
                    registered_at: ISO.into(),
                },
                conversation_id: cid,
                catalog_installed_at: ISO.into(),
                snapshot_observed_at: ISO.into(),
                index_started_at: ISO.into(),
                index_completed_at: ISO.into(),
                attached_at: ISO.into(),
            })
            .unwrap();
        catalog = ProjectCatalog::open(
            &activation.catalog_state_path,
            index,
            source,
            ProjectIndexLimits::default(),
            ISO,
        )
        .unwrap();
        DesktopWorkflowSource::Project {
            grant_id: id,
            project_id: index,
            canonical_root: source.to_path_buf(),
        }
    } else {
        DesktopWorkflowSource::General {
            index_id: index,
            canonical_root: source.to_path_buf(),
        }
    };
    let context = DesktopExecutionContext::for_owned_chat(
        host.into(),
        "D1".into(),
        cid,
        CumulativeAgentSessionScope {
            owner_id: owner,
            workbench_id: wb,
            task_id,
            plan_id: plan,
            plan_revision: 1,
            plan_integrity_sha256: start.start.plan.integrity_sha256,
            node_id: node,
        },
        if project {
            DesktopProjectTarget::Project {
                project_id: index,
                root: source.to_path_buf(),
            }
        } else {
            DesktopProjectTarget::General {
                index_id: index,
                working_directory: source.to_path_buf(),
            }
        },
        app,
    )
    .unwrap();
    let library = PathBuf::from(
        std::env::var_os("LOCAL_AI_NATIVE_SKILL_LIBRARY")
            .expect("exact retained actual owner skill library"),
    )
    .canonicalize()
    .unwrap();
    let drafts = chat.join("skill-drafts");
    let published = app.join("published-skills");
    let aliases = app.join("owner-memory");
    for p in [&drafts, &published, &aliases] {
        private_fs::create_directory(p).unwrap();
    }
    let skills = SkillRuntimeResources::select(
        &library,
        Some(&drafts.canonicalize().unwrap()),
        Some(&published.canonicalize().unwrap()),
        true,
        true,
    )
    .unwrap()
    .with_alias_root(&aliases.canonicalize().unwrap())
    .unwrap();
    let context = context
        .with_owner_intent(local_ai_desktop::owner_intent::DesktopOwnerIntent::DurableOwner)
        .with_skill_resources(SkillRuntimeBinding::Selected(Arc::new(skills)));
    // Observe actual live SQLite sidecars before the strict operation boundary.
    // Retain the exact object identity even when unwind removes WAL/SHM files.
    let live_catalog_directory = context.platform_state_root().join("project-catalogs");
    let live_catalog_root = local_ai_host::filesystem::Root::open(&live_catalog_directory).unwrap();
    let live_objects = fs::read_dir(&live_catalog_directory).unwrap().map(|entry| {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap();
        let opened = live_catalog_root.open_read(name);
        json!({"path":path,"owner_private":private_fs::is_owner_private(&path).unwrap(),
            "readonly":fs::metadata(&path).unwrap().permissions().readonly(),
            "opened":match opened {Ok((_file,state))=>json!({"links":state.links,"device":state.device,"inode":state.inode}),Err(error)=>json!({"error":error.to_string()})}})
    }).collect::<Vec<_>>();
    fs::write(app.parent().unwrap().join("live-project-catalog-custody-before-approval.json"),
        serde_json::to_vec_pretty(&live_objects).unwrap()).unwrap();
    let approval = platform
        .execution_approval_proposal(task_id, node, EventId::new(), verifier, now_ms())
        .unwrap();
    let sha = platform
        .retain_execution_approval(&approval)
        .unwrap()
        .sha256;
    let view = platform
        .prepare_desktop_task(
            &context,
            &catalog,
            &DesktopWorkflowRequest {
                workbench_id: wb,
                task_id,
                node_id: node,
                execution_host_id: host.into(),
                source: workflow_source,
                expected_snapshot_sha256: catalog
                    .current_snapshot()
                    .unwrap()
                    .unwrap()
                    .snapshot_sha256,
                approval,
                approval_evidence_sha256: sha,
                created_at_ms: now_ms(),
            },
        )
        .unwrap();
    let capsule = platform
        .save_capsule(&CapsuleDraft {
            capsule_id: CapsuleId::new(),
            scope: ContextScope {
                owner_id: owner,
                profile_id: Some(profile),
                project_id: project.then_some(index),
                conversation_id: Some(cid),
            },
            conversation_id: cid,
            task_state: ActiveTaskState {
                task_id,
                goal_id: start.start.goal.goal_id,
                immutable_goal: objective.into(),
                active_plan_id: plan,
                plan_revision: 1,
                accepted_steps: vec![
                    "Actual selected native project and installed runtime artifacts retained."
                        .into(),
                ],
                pending_steps: vec!["Exercise real full runtime effects and reopen.".into()],
                workspace_revision: view.receipt.workspace_revision.clone(),
                important_files: vec![],
                evidence: vec![],
                failed_checks: vec![],
                unresolved_actions: vec![],
                open_drafts: vec![],
                background_processes: vec![],
                remaining_budgets: BTreeMap::from([("attempts".into(), 64)]),
            },
            expected_previous_capsule: None,
            expected_previous_workspace_revision: None,
            created_at_ms: now_ms(),
        })
        .unwrap();
    let worker = WorkerId::new();
    let lease = WorkerLeaseId::new();
    let boot = fs::read(PathBuf::from(
        std::env::var_os("LOCAL_AI_NATIVE_HOST_BOOT_EVIDENCE")
            .expect("actual OS boot observation required"),
    ))
    .unwrap();
    let bootsha = platform.evidence().put_bytes(&boot).unwrap().sha256;
    platform
        .register_worker(&WorkerRegistrationDraft {
            worker_id: worker,
            controller_instance: "native-complete-runtime-fixture".into(),
            executable_sha256: verifier,
            host_boot_sha256: bootsha,
            registered_at_ms: now_ms(),
        })
        .unwrap();
    let at = now_ms();
    platform
        .claim_worker_lease(&WorkerLeaseClaim {
            event_id: EventId::new(),
            expiry_event_id: None,
            lease_id: lease,
            worker_id: worker,
            task_id,
            lane: WorkerLane::Background,
            plan_id: plan,
            plan_revision: 1,
            plan_integrity_sha256: start.start.plan.integrity_sha256,
            expected_generation: 0,
            claimed_at_ms: at,
            // Existing bounded renewable lease episode; not a task timeout.
            expires_at_ms: at + 30 * 60 * 1000,
            hard_deadline_at_ms: at + 24 * 60 * 60 * 1000,
            reconciliation: vec![],
        })
        .unwrap();
    let task = Task {
        completion_key: Some("native-complete-effects".into()),
        task_id,
        conversation_id: cid,
        plan_id: plan,
        plan_sha256: start.start.plan.integrity_sha256,
        worker_id: worker,
        lease_id: lease,
        capsule_id: capsule.capsule_id,
        capsule_sha256: capsule.integrity_sha256,
        node_id: node,
        node_attempt_count: view.receipt.node_attempt_count,
        workbench_id: wb,
        workspace_revision: view.receipt.workspace_revision,
        workspace_state_sha256: view.receipt.initial_snapshot_sha256,
    };
    checkpoint(&mut platform, &task);
    (platform, cfg, context, task, catalog)
}
fn checkpoint(platform: &mut CumulativePlatform, t: &Task) {
    let lease = platform
        .memory()
        .worker_lease_head(t.task_id, WorkerLane::Background)
        .unwrap();
    platform
        .commit_worker_checkpoint(&WorkerCheckpointCommit {
            event_id: EventId::new(),
            checkpoint: WorkerCheckpointDraft {
                checkpoint_id: CheckpointId::new(),
                lease_id: t.lease_id,
                worker_id: t.worker_id,
                task_id: t.task_id,
                lane: WorkerLane::Background,
                generation: lease.generation,
                expected_transition_count: lease.transition_count,
                plan_id: t.plan_id,
                plan_revision: 1,
                plan_integrity_sha256: t.plan_sha256,
                capsule_id: t.capsule_id,
                capsule_integrity_sha256: t.capsule_sha256,
                expected_previous_checkpoint_id: lease.last_checkpoint_id,
                expected_previous_checkpoint_sha256: lease.last_checkpoint_sha256,
                current_action_attempt_id: None,
                open_external_handles: vec![],
                remaining_budgets: BTreeMap::from([("attempts".into(), 64)]),
                created_at_ms: now_ms(),
            },
        })
        .unwrap();
}

fn prepare_cumulative_discovered_action<S: ResearchToolService + ?Sized>(
    control: &mut CumulativeDirectoryToolControl<'_>,
    runtime: &CumulativeToolRuntimeSession<
        '_,
        '_,
        SystemResolver,
        UreqDownloadTransport,
        PlaywrightProcessEngine,
        S,
    >,
    task: &Task,
    previous: &CumulativeWorkerCheckpointState,
    call: &ToolCallProposal,
    model_turn_id: Option<local_ai_core::ModelTurnId>,
    prepared_at_ms: i64,
    remaining_attempts: u64,
) -> Result<(ActionProposal, CumulativePreparedToolAction), CumulativePlatformError> {
    let name = ToolName::parse(&call.name)
        .map_err(|_| CumulativePlatformError::InvalidCumulativeToolAction)?;
    let contract = runtime.catalog().action_contract(&name)?;
    let action_id = model_turn_id.map_or_else(ActionId::new, |_| {
        ActionId::from_uuid(call.call_id.as_uuid())
    });
    let attempt_id = ActionAttemptId::new();
    let session_id = SessionId::from_uuid(task.conversation_id.as_uuid());
    let capability_expiry = prepared_at_ms + 30 * 60 * 1_000;
    let grants = contract
        .required_capabilities
        .iter()
        .map(|name| {
            if name.as_str() == "research.public" {
                CapabilityGrant {
                    name: name.clone(),
                    scope: ResourceScope::Exact(
                        ResourceId::parse(format!("session:{session_id}"))
                            .expect("session resource"),
                    ),
                    budget: GrantBudget {
                        max_calls: Some(1),
                        max_bytes: Some(2 * 1024 * 1024),
                        expires_at_ms: Some(capability_expiry),
                    },
                }
            } else {
                grant(name.as_str(), task.workbench_id)
            }
        })
        .collect::<Vec<_>>();
    let required_grant = grants
        .first()
        .cloned()
        .ok_or(CumulativePlatformError::InvalidCumulativeToolAction)?;
    let retry_safety = contract.retry_safety;
    let evidence_key = contract.expected_evidence_key;
    let mut external_handles = previous.checkpoint.open_external_handles.clone();
    let handle = match contract.family {
        CumulativeToolFamily::ProcessDurableJobs if call.name == "process.job" => {
            native_starts(&call.name, &call.arguments).then(|| format!("job:{action_id}"))
        }
        CumulativeToolFamily::TerminalSessions if call.name == "terminal.session" => {
            native_starts(&call.name, &call.arguments).then(|| format!("terminal:{action_id}"))
        }
        CumulativeToolFamily::ProcessDurableJobs => {
            let id: JobId =
                serde_json::from_value(call.arguments["job_id"].clone()).map_err(|error| {
                    CumulativePlatformError::InvalidModelToolArguments(error.to_string())
                })?;
            Some(format!("job:{id}"))
        }
        CumulativeToolFamily::TerminalSessions => {
            let id: TerminalSessionId =
                serde_json::from_value(call.arguments["terminal_session_id"].clone()).map_err(
                    |error| CumulativePlatformError::InvalidModelToolArguments(error.to_string()),
                )?;
            Some(format!("terminal:{id}"))
        }
        _ => None,
    };
    if let Some(handle) = handle
        && !external_handles.contains(&handle)
    {
        if !matches!(
            call.name.as_str(),
            PROCESS_JOB_START_TOOL | TERMINAL_SESSION_START_TOOL
        ) && !native_starts(&call.name, &call.arguments)
        {
            return Err(CumulativePlatformError::InvalidModelToolArguments(
                "the requested durable job or terminal is not an open handle in this worker checkpoint".into(),
            ));
        }
        external_handles.push(handle);
        external_handles.sort();
    }
    // Validate the model-produced tool name and arguments before committing a
    // checkpoint that names the action. Invalid proposals become ordinary
    // controller feedback without manufacturing an unresolved action.
    let pinned = runtime.pin_attempt(&name, action_id, &call.arguments, grants)?;
    runtime.verify_attempt_runtime(&pinned)?;
    let checkpoint = control.commit_worker_checkpoint(&WorkerCheckpointCommit {
        event_id: EventId::new(),
        checkpoint: WorkerCheckpointDraft {
            checkpoint_id: CheckpointId::new(),
            lease_id: task.lease_id,
            worker_id: task.worker_id,
            task_id: task.task_id,
            lane: WorkerLane::Background,
            generation: previous.lease_head.generation,
            expected_transition_count: previous.lease_head.transition_count,
            plan_id: task.plan_id,
            plan_revision: 1,
            plan_integrity_sha256: task.plan_sha256,
            capsule_id: task.capsule_id,
            capsule_integrity_sha256: task.capsule_sha256,
            expected_previous_checkpoint_id: Some(previous.checkpoint.checkpoint_id),
            expected_previous_checkpoint_sha256: Some(previous.checkpoint.integrity_sha256),
            current_action_attempt_id: Some(attempt_id),
            open_external_handles: external_handles,
            remaining_budgets: if remaining_attempts > 0 {
                BTreeMap::from([("attempts".into(), remaining_attempts)])
            } else {
                BTreeMap::new()
            },
            created_at_ms: (prepared_at_ms - 1).max(previous.lease_head.last_heartbeat_at_ms),
        },
    })?;
    let proposal = ActionProposal {
        action_id,
        session_id,
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        retry_safety,
        action_kind: call.name.clone(),
        required_grant,
        input: call.arguments.clone(),
    };
    let preparation = ActionAttemptPreparation {
        event_id: EventId::new(),
        attempt: ActionAttemptDraft {
            model_origin: model_turn_id.map(|model_turn_id| {
                local_ai_memory::ActionAttemptModelOrigin {
                    lease_handoff_evidence_sha256: None,
                    model_turn_id,
                    call_id: call.call_id,
                    conversation_history_version: Some(1),
                    output_limited_recovery_evidence_sha256: None,
                    controller_binding_evidence_sha256: None,
                }
            }),
            attempt_id,
            controller_action_id: action_id,
            task_id: task.task_id,
            lane: WorkerLane::Background,
            worker_id: task.worker_id,
            lease_id: task.lease_id,
            lease_generation: checkpoint.lease_head.generation,
            plan_id: task.plan_id,
            plan_revision: 1,
            plan_integrity_sha256: task.plan_sha256,
            node_id: task.node_id,
            node_attempt_count: task.node_attempt_count,
            checkpoint_id: Some(checkpoint.checkpoint.checkpoint_id),
            checkpoint_sha256: Some(checkpoint.checkpoint.integrity_sha256),
            workspace_revision: task.workspace_revision.clone(),
            workspace_state_sha256: task.workspace_state_sha256,
            tool_name: pinned.tool.descriptor.name.to_string(),
            catalog_revision: pinned.catalog_revision,
            runtime_profile_evidence_sha256: pinned.runtime_profile_evidence_sha256,
            tool_descriptor_sha256: json_sha256(&pinned.tool.descriptor),
            input_schema_sha256: pinned.tool.input_schema_sha256,
            arguments_sha256: pinned.arguments_sha256,
            capability_grants_sha256: json_sha256(&pinned.required_grants),
            configuration_sha256: pinned.configuration_sha256,
            isolation_profile_sha256: pinned.isolation_profile_sha256,
            retry_safety,
            // This is evidence toward the task's completion requirement. The
            // exact tool family and observation remain in their typed receipts.
            expected_evidence_keys: vec![
                task.completion_key
                    .as_deref()
                    .unwrap_or(evidence_key)
                    .into(),
            ],
            budgets: BTreeMap::from([("resource_episodes".into(), 1)]),
            prepared_at_ms,
            hard_deadline_at_ms: prepared_at_ms + 10 * 60 * 1_000,
        },
    };
    control.prepare_tool_action_attempt(runtime, &pinned, &preparation)?;
    let action = CumulativePreparedToolAction {
        pinned_attempt: pinned,
        action_attempt_id: attempt_id,
        observed_at_ms: prepared_at_ms + 1,
    };
    Ok((proposal, action))
}

fn execute<S: ResearchToolService + ?Sized>(
    control: &mut CumulativeDirectoryToolControl<'_>,
    runtime: &mut CumulativeToolRuntimeSession<
        '_,
        '_,
        SystemResolver,
        UreqDownloadTransport,
        PlaywrightProcessEngine,
        S,
    >,
    task: &Task,
    name: &str,
    input: Value,
) -> Result<ActionObservation, CumulativePlatformError> {
    let mut t = task.clone();
    let (revision, state) = control.current_workspace_identity();
    t.workspace_revision = revision;
    t.workspace_state_sha256 = state;
    let prior = control.current_worker_checkpoint(WorkerLane::Background)?;
    let (proposal, action) = prepare_cumulative_discovered_action(
        control,
        runtime,
        &t,
        &prior,
        &ToolCallProposal {
            call_id: MessageId::new(),
            name: name.into(),
            arguments: input,
        },
        None,
        now_ms(),
        64,
    )?;
    let settled = control.run_model_tool_action(runtime, &proposal, action, &mut || false)?;
    assert_eq!(
        settled.observation.status,
        ActionStatus::Passed,
        "{name}: {:?}",
        settled.observation
    );
    Ok(settled.observation)
}
fn instant<S: ResearchToolService + ?Sized>(
    control: &mut CumulativeDirectoryToolControl<'_>,
    runtime: &CumulativeToolRuntimeSession<
        '_,
        '_,
        SystemResolver,
        UreqDownloadTransport,
        PlaywrightProcessEngine,
        S,
    >,
    task: &Task,
    name: &str,
    args: Value,
) -> Result<Value, CumulativePlatformError> {
    let mut surface =
        control.open_model_tool_surface(runtime.catalog(), task.task_id, task.node_id)?;
    let (disposition, _) = control.propose_model_tool_call(
        runtime.catalog(),
        task.task_id,
        task.node_id,
        &mut surface,
        &ToolCallProposal {
            call_id: MessageId::new(),
            name: name.into(),
            arguments: args,
        },
    )?;
    let CumulativeToolProposalDisposition::ControllerResult { result } = disposition else {
        panic!("expected real instant control for {name}")
    };
    assert!(
        !matches!(
            result["status"].as_str(),
            Some("failed" | "denied" | "unavailable" | "rejected")
        ),
        "{name}: {result}"
    );
    Ok(result)
}
#[test]
#[ignore = "requires real native manifest, actual boot observation and new retained output root; no model/GPU"]
fn actual_complete_runtime_executes_and_reopens_project_and_general() {
    let root = PathBuf::from(
        std::env::var_os("LOCAL_AI_NATIVE_COMPLETE_EVIDENCE").expect("new retained output root"),
    );
    assert!(
        !root.exists(),
        "keep prior evidence; choose a new fixture root"
    );
    private_fs::create_directory(&root).unwrap();
    let path = PathBuf::from(
        std::env::var_os("LOCAL_AI_NATIVE_RUNTIME_MANIFEST").expect("real installed manifest"),
    );
    let immutable_manifest_sha = Sha256Digest::hash(&fs::read(&path).unwrap());
    let input: NativeRuntimeManifest = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    for project in [true, false] {
        let case = root.join(if project { "project" } else { "general" });
        private_fs::create_directory(&case).unwrap();
        let app = case.join("owner-state");
        let source = case.join("selected native project \u{03a9}");
        private_fs::create_directory(&app).unwrap();
        private_fs::create_directory(&source).unwrap();
        let app = app.canonicalize().unwrap();
        let source = source.canonicalize().unwrap();
        fs::write(source.join("owner-original.txt"), b"owner preimage\n").unwrap();
        let (mut platform, cfg, context, task, mut catalog) =
            setup(&app, &source, project, &input.execution_host_id);
        let manifest = NativeRuntimeManifest::load(&path, platform.evidence()).unwrap();
        let session = SessionId::new();
        let mut memory = local_ai_desktop::persistent_memory::Store::open_with_short_references(
            &app.join("owner-memory"),
            true,
        )
        .unwrap();
        // Explicit owner-authored synthetic fixtures, never a fabricated model
        // response/turn. Positive model-origin writes need the real model run.
        let owner_memory_scope = local_ai_desktop::persistent_memory::Scope {
            project: "Native complete integration".into(),
            chat: context.conversation_id().to_string(),
            source: json!({"kind":"owner_authored_synthetic_fixture","model_invoked":false}),
        };
        for (request,kind,text,sources) in [
            ("owner-personal",local_ai_desktop::persistent_memory::Kind::Personal,"Synthetic native qualification fact: the owner fixture prefers amber pixels.",vec![]),
            ("owner-knowledge",local_ai_desktop::persistent_memory::Kind::Knowledge,"Native qualification knowledge: the complete runtime uses a selected shared execution folder.",vec![source.join("owner-original.txt").display().to_string()]),
            ("owner-project-rule",local_ai_desktop::persistent_memory::Kind::Project,"Native fixture rule: preserve owner-original.txt.",vec![]),
        ] {
            memory.write(&owner_memory_scope,request,kind,local_ai_desktop::persistent_memory::Mode::Add,None,text,&sources,now_ms()).unwrap();
        }
        fs::write(case.join("owner-authored-memory-fixture.json"),serde_json::to_vec_pretty(&memory.list("Native complete integration",None,false).unwrap()).unwrap()).unwrap();
        let rank = |_: &str,
                    _: &str,
                    _: &[local_ai_desktop::semantic_finder::Document]|
         -> Result<local_ai_desktop::semantic_finder::Ranking, String> {
            Err("No embedding/model inference in this component composition check".into())
        };
        let mut observations = Vec::new();
        with_native_runtime(&mut platform,&manifest,NativeRuntimeProfileRequest{context:&context,owner_access:NativeOwnerAccess::Full,model_session_id:session,selected_profile:&input.selected_profile,behavior_profile:&input.behavior_profile,assembled_at_ms:now_ms(),project_observed_at:ISO},PersistentMemoryBinding::Selected{store:&memory,project:"Native complete integration",rank:&rank},SourceDiscoveryBinding::Disabled,CumulativeCredentialVaultOpening::Create(VaultMasterKey::from_bytes([0x68;32])),|runtime,control|{
   assert_eq!(runtime.catalog().catalog().registrations().len(),50);assert_eq!(runtime.filesystem_root(),source);
   let selected=control.execution_context().unwrap();assert!(selected.uses_owned_chat_core());
   assert_eq!(selected.tool_presentation().unwrap().identity().source_sha256,input.behavior_profile.manifest_sha256);
   let native_tool_definitions=runtime.catalog().catalog().registrations().iter().map(|registration|runtime.catalog().catalog().tool_definition(runtime.catalog().catalog().revision(),&registration.descriptor.name)).collect::<Result<Vec<_>,_>>()?;
   observations.push(json!({"kind":"complete-runtime","descriptors":runtime.catalog().catalog().registrations().iter().map(|r| &r.descriptor).collect::<Vec<_>>(),"native_tool_definitions":native_tool_definitions,"additional_memory_contracts":local_ai_desktop::persistent_memory_tools::declared_definitions(),"installation_health_checked_at_ms":input.tools.identities.public_research.identity.health.checked_at_ms,"catalog":runtime.catalog().receipt(),"profile_evidence_sha256":runtime.runtime_profile_evidence_sha256(),"model_invoked":false,"full_admission_claimed":false}));
   fs::write(case.join("actual-complete-runtime-assembly.json"),serde_json::to_vec_pretty(&observations).unwrap()).unwrap();
   let skill_schema=local_ai_desktop::cumulative_skills::definition();assert!(serde_json::to_string(&skill_schema).unwrap().contains("create"));
   let found=instant(control,runtime,&task,"skill",json!({"operation":"search","query":"systematic debugging"}))?;assert!(found.to_string().contains("systematic-debugging"));observations.push(found);
   let created=instant(control,runtime,&task,"skill",json!({"operation":"create","name":"native-probe-skill","purpose":"Verify exact native selected skill draft storage and restart."}))?;observations.push(created);
   let draft=instant(control,runtime,&task,"skill",json!({"operation":"read_draft","name":"native-probe-skill"}))?;assert!(draft.to_string().contains("native selected skill draft storage"));observations.push(draft);
   let before_unbound_write=serde_json::to_value(memory.list("Native complete integration",None,false).unwrap()).unwrap();
   let mut negative_surface=control.open_model_tool_surface(runtime.catalog(),task.task_id,task.node_id)?;
   let (negative,_)=control.propose_model_tool_call(runtime.catalog(),task.task_id,task.node_id,&mut negative_surface,&ToolCallProposal{call_id:MessageId::new(),name:"memory.personal".into(),arguments:json!({"action":"write","text":"This unbound model write must not enter memory.","mode":"add"})})?;
   let CumulativeToolProposalDisposition::ControllerResult{result}=negative else {panic!("unbound memory write must return its real recoverable result")};
   assert_eq!(result["status"],"failed");assert_eq!(result["execution_state"],"not_replayed");assert_eq!(result["recoverable"],true);assert!(result["message"].as_str().unwrap().contains("requires a bound model turn"));
   assert_eq!(before_unbound_write,serde_json::to_value(memory.list("Native complete integration",None,false).unwrap()).unwrap());
   observations.push(json!({"kind":"expected-unbound-memory-write-rejection","result":result,"entries_unchanged":true,"positive_model_origin_write_test":"OPEN: real UI/model run required"}));
   fs::write(case.join("unbound-memory-write-negative.json"),serde_json::to_vec_pretty(observations.last().unwrap()).unwrap()).unwrap();
   let recalled=instant(control,runtime,&task,"memory.personal",json!({"action":"read","query":"amber pixels"}))?;assert!(recalled.to_string().contains("amber pixels"));observations.push(recalled);

   observations.push(serde_json::to_value(execute(control,runtime,&task,"file.write",json!({"operation":"complete","files":[{"path":"native-file.txt","text":"native full runtime\n"},{"path":"native-second.txt","text":"batch second\n"}]}))?).unwrap());
   observations.push(serde_json::to_value(execute(control,runtime,&task,"file.read",json!({"path":"native-file.txt"}))?).unwrap());
   let knowledge=instant(control,runtime,&task,"memory.knowledge",json!({"action":"read","query":"selected shared execution folder"}))?;assert!(knowledge.to_string().contains("selected shared execution folder"));observations.push(knowledge);
   let rule=instant(control,runtime,&task,"project.instruction",json!({"action":"read","query":"preserve owner-original"}))?;assert!(rule.to_string().contains("preserve owner-original.txt"));observations.push(rule);


   observations.push(serde_json::to_value(execute(control,runtime,&task,"process.run",json!({"shell":"powershell","command":"[IO.File]::WriteAllText((Join-Path (Get-Location) 'native-process.txt'),'exact native command'); Write-Output 'NATIVE_OK'","working_directory":".","timeout_ms":60000}))?).unwrap());
   observations.push(serde_json::to_value(execute(control,runtime,&task,"process.job",json!({"action":"start","name":"nativejob","process":{"shell":"powershell","command":"[IO.File]::AppendAllText((Join-Path (Get-Location) 'native-job.txt'),'one launch'+[Environment]::NewLine)","working_directory":".","timeout_ms":60000},"wait_ms":1000}))?).unwrap());
   loop {let out=execute(control,runtime,&task,"process.job",json!({"action":"use","target":"nativejob","wait_ms":1000}))?;observations.push(serde_json::to_value(out).unwrap());if source.join("native-job.txt").exists(){break;}}
   let document=runtime.catalog().catalog().registrations().into_iter().find(|r|r.descriptor.name.as_str()=="mcp.libreoffice.document_2ecreate").unwrap();
   let document_request=if document.input_schema["properties"].get("path").is_some() {
       // The owner-accepted simple contract is the current Main interface.
       json!({"path":"native-report.docx","title":"Native full runtime","style":{"title":"#1A365D","accent":"#245A81","body":"#202020","font":"Liberation Sans"},"sections":[{"title":"Actual native composition","paragraphs":["Full Rust platform and actual LibreOffice UNO MCP."],"bullets":["No model inference claimed"]}]})
   } else {
       // Explicit compatibility coverage when supplied a retained legacy profile.
       json!({"spec_version":1,"output_path":"native-report.docx","expected_sha256":null,"format":"docx","document_title":"Native full runtime","theme":{"title":"#1A365D","heading":"#245A81","body":"#202020","font_family":"Liberation Sans"},"sections":[{"heading":"Actual native composition","paragraphs":["Full Rust platform and actual LibreOffice UNO MCP."],"bullets":["No model inference claimed"]}]})
   };
   observations.push(serde_json::to_value(execute(control,runtime,&task,"mcp.libreoffice.document_2ecreate",document_request)?).unwrap());Ok(())
  }).unwrap();
        assert_eq!(
            fs::read(source.join("owner-original.txt")).unwrap(),
            b"owner preimage\n"
        );
        assert_eq!(
            fs::read_to_string(source.join("native-file.txt")).unwrap(),
            "native full runtime\n"
        );
        assert_eq!(
            fs::read_to_string(source.join("native-process.txt")).unwrap(),
            "exact native command"
        );
        assert_eq!(
            fs::read_to_string(source.join("native-job.txt")).unwrap(),
            "one launch\r\n"
        );
        let doc = fs::read(source.join("native-report.docx")).unwrap();
        assert!(doc.starts_with(b"PK"));
        assert!(doc.len() > 1000);
        let working = platform
            .evidence()
            .put_bytes(b"actual native full runtime effects retained; preserve checkpoint")
            .unwrap();
        let cp = platform
            .checkpoint_desktop_task(
                &context,
                &mut catalog,
                working.sha256,
                "actual native complete runtime effects",
                now_ms(),
                ISO,
            )
            .unwrap();
        fs::write(
            case.join("observations.json"),
            serde_json::to_vec_pretty(&observations).unwrap(),
        )
        .unwrap();
        fs::write(
            case.join("checkpoint.json"),
            serde_json::to_vec_pretty(&cp).unwrap(),
        )
        .unwrap();
        platform.verify().unwrap();
        let identity = platform.identity().clone();
        let rows = memory
            .list("Native complete integration", None, false)
            .unwrap();
        assert_eq!(
            rows.len(),
            3,
            "real personal/knowledge/project records must exist in selected library"
        );
        let draft = context
            .paths()
            .root()
            .join("skill-drafts/native-probe-skill.json");
        assert!(
            fs::read_to_string(draft)
                .unwrap()
                .contains("native selected skill draft storage")
        );
        drop(memory);
        drop(platform);
        let mut reopened = CumulativePlatform::open_owner_monitored(&cfg, now_ms()).unwrap();
        assert_eq!(reopened.identity(), &identity);
        reopened.resume_desktop_task(&context, now_ms()).unwrap();
        let manifest = NativeRuntimeManifest::load(&path, reopened.evidence()).unwrap();
        let memory = local_ai_desktop::persistent_memory::Store::open_with_short_references(
            &app.join("owner-memory"),
            true,
        )
        .unwrap();
        assert_eq!(
            memory
                .list("Native complete integration", None, false)
                .unwrap()
                .len(),
            3
        );

        with_native_runtime(
            &mut reopened,
            &manifest,
            NativeRuntimeProfileRequest {
                context: &context,
                owner_access: NativeOwnerAccess::Full,
                model_session_id: session,
                selected_profile: &input.selected_profile,
                behavior_profile: &input.behavior_profile,
                assembled_at_ms: now_ms(),
                project_observed_at: ISO,
            },
            PersistentMemoryBinding::Selected {
                store: &memory,
                project: "Native complete integration",
                rank: &rank,
            },
            SourceDiscoveryBinding::Disabled,
            CumulativeCredentialVaultOpening::Open(VaultMasterKey::from_bytes([0x68; 32])),
            |runtime, control| {
                assert_eq!(runtime.catalog().catalog().registrations().len(), 50);

                let fact = instant(
                    control,
                    runtime,
                    &task,
                    "memory.personal",
                    json!({"action":"read","query":"amber pixels"}),
                )?;
                assert!(fact.to_string().contains("amber pixels"));
                let draft = instant(
                    control,
                    runtime,
                    &task,
                    "skill",
                    json!({"operation":"read_draft","name":"native-probe-skill"}),
                )?;
                assert!(
                    draft
                        .to_string()
                        .contains("native selected skill draft storage")
                );

                let k = instant(
                    control,
                    runtime,
                    &task,
                    "memory.knowledge",
                    json!({"action":"read","query":"selected shared execution folder"}),
                )?;
                assert!(k.to_string().contains("selected shared execution folder"));
                let r = instant(
                    control,
                    runtime,
                    &task,
                    "project.instruction",
                    json!({"action":"read","query":"preserve owner-original"}),
                )?;
                assert!(r.to_string().contains("preserve owner-original.txt"));
                let assembled = runtime.catalog().receipt().assembled_at_ms;
                let original = &input.tools.identities.public_research.identity;
                assert!(assembled - original.health.checked_at_ms > 5 * 60 * 1000);
                for registration in runtime.catalog().catalog().registrations() {
                    // Each family retains its own component evidence. A current
                    // process helper need not share research's historical note.
                    let identities = &input.tools.identities;
                    let original = match registration.descriptor.name.as_str() {
                        "artifact.download" => &identities.artifact_download,
                        "artifact.import" => &identities.artifact_import,
                        name if name.starts_with("browser.") => &identities.browser,
                        name if name.starts_with("credential.") => &identities.credentials,
                        name if name.starts_with("draft.") => &identities.drafts,
                        name if name.starts_with("file.") => &identities.filesystem,
                        name if name.starts_with("mcp.libreoffice.") => &identities.mcp_documents,
                        name if name.starts_with("process.job") => &identities.process_durable_jobs,
                        "process.run" => &identities.process_immediate,
                        name if name.starts_with("project.") => &identities.project,
                        name if name.starts_with("research.") => &identities.public_research.identity,
                        name if name.starts_with("terminal.") => &identities.terminal_durable,
                        name if name.starts_with("workspace.") => &identities.workspace_git,
                        name => panic!("Unmapped component identity for {name}"),
                    };
                    assert_eq!(registration.descriptor.health.checked_at_ms, assembled);
                    assert_eq!(registration.descriptor.health.state, original.health.state);
                    if registration.descriptor.name.as_str().starts_with("mcp.libreoffice.") {
                        // A reopened runtime declares the exact pinned contract;
                        // it must not claim that this new helper has started.
                        assert!(registration.descriptor.health.detail.contains("Configured document contract matched its retained adapter source"));
                        assert!(registration.descriptor.health.detail.contains("not started by registration"));
                    } else {
                        assert_eq!(registration.descriptor.health.detail, original.health.detail);
                    }
                    assert_eq!(
                        registration.descriptor.qualification,
                        original.qualification
                    );
                }

                let out = execute(
                    control,
                    runtime,
                    &task,
                    "file.read",
                    json!({"path":"native-file.txt"}),
                )?;
                assert_eq!(out.output["text"], "native full runtime\n");
                let job = execute(
                    control,
                    runtime,
                    &task,
                    "process.job",
                    json!({"action":"use","target":"nativejob","wait_ms":0}),
                )?;
                fs::write(
                    case.join("reopened-job.json"),
                    serde_json::to_vec_pretty(&job)?,
                )?;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            Sha256Digest::hash(&fs::read(&path).unwrap()),
            immutable_manifest_sha
        );
        assert_eq!(manifest.evidence_sha256, immutable_manifest_sha);
        reopened.verify().unwrap();
        assert_eq!(
            fs::read_to_string(source.join("native-job.txt")).unwrap(),
            "one launch\r\n"
        );
        assert_eq!(
            reopened
                .memory()
                .active_goal_plan(task.task_id)
                .unwrap()
                .goal
                .project_id
                .is_some(),
            project
        );
        fs::write(case.join("effects.json"),serde_json::to_vec_pretty(&json!({"project":project,"source":source,"conversation_id":context.conversation_id(),"core_root":context.platform_state_root(),"tool_root":context.paths().root(),"document_bytes":doc.len(),"document_sha256":Sha256Digest::hash(&doc),"background_launches":1,"owner_original_preserved":true,"full_catalog_count":50,"model_invoked":false,"full_admission_claimed":false})).unwrap()).unwrap();
    }
}

fn execute_direct_research<S: ResearchToolService + ?Sized>(
 control:&mut CumulativeDirectoryToolControl<'_>,
 runtime:&mut CumulativeToolRuntimeSession<'_,'_,SystemResolver,UreqDownloadTransport,PlaywrightProcessEngine,S>,
 task:&Task,input:Value)->Result<ActionObservation,CumulativePlatformError>{
 let mut current=task.clone();let (revision,state)=control.current_workspace_identity();current.workspace_revision=revision;current.workspace_state_sha256=state;
 let prior=control.current_worker_checkpoint(WorkerLane::Background)?;
 let (proposal,action)=prepare_cumulative_discovered_action(control,runtime,&current,&prior,&ToolCallProposal{call_id:MessageId::new(),name:"research.select".into(),arguments:input},None,now_ms(),64)?;
 let capability=local_ai_research::ResearchSessionCapability{session_id:proposal.session_id.to_string(),public_read_enabled:true,expires_at_unix_ms:proposal.required_grant.budget.expires_at_ms.expect("prepared exact research expiry") as u64};
 Ok(control.run_public_research_action(runtime,&proposal,action,&capability)?.observation)
}
/// Same actual installed native composition/profile; focused direct research
/// integration only. No fake provider/model, no hosted/main inference.
#[test]
#[ignore="requires exact accepted native manifest and new evidence directory; actual public HTTP/search components, no main model/GPU"]
fn actual_native_research_reference_binding_missing_and_poisoned_env(){
 let root=PathBuf::from(std::env::var_os("LOCAL_AI_NATIVE_RESEARCH_BINDING_EVIDENCE").expect("new evidence root"));assert!(!root.exists());private_fs::create_directory(&root).unwrap();
 let poison=root.join("foreign-owner");private_fs::create_directory(&poison).unwrap();fs::write(poison.join("canary.txt"),b"foreign root remains untouched").unwrap();
 for mode in ["missing","poison"]{
  let case=root.join(mode);private_fs::create_directory(&case).unwrap();
  let mut command=std::process::Command::new(std::env::current_exe().unwrap());
  command.args(["--exact","actual_native_research_reference_binding_child","--ignored","--nocapture"])
   .env("LOCAL_AI_NATIVE_REFERENCE_CHILD",mode).env("LOCAL_AI_NATIVE_REFERENCE_CASE",&case);
  if mode=="missing"{command.env_remove("LOCAL_AI_PROJECT_MEMORY_ROOT");}else{command.env("LOCAL_AI_PROJECT_MEMORY_ROOT",&poison);}
  let output=command.output().unwrap();fs::write(case.join("child.stdout.log"),&output.stdout).unwrap();fs::write(case.join("child.stderr.log"),&output.stderr).unwrap();
  assert!(output.status.success(),"{mode}: {} {}",String::from_utf8_lossy(&output.stdout),String::from_utf8_lossy(&output.stderr));
 }
 assert_eq!(fs::read_dir(&poison).unwrap().count(),1);assert_eq!(fs::read(poison.join("canary.txt")).unwrap(),b"foreign root remains untouched");
}
#[test]
#[ignore="child of actual_native_research_reference_binding_missing_and_poisoned_env"]
fn actual_native_research_reference_binding_child(){
 let mode=std::env::var("LOCAL_AI_NATIVE_REFERENCE_CHILD").unwrap();let root=PathBuf::from(std::env::var_os("LOCAL_AI_NATIVE_REFERENCE_CASE").unwrap());
 let path=PathBuf::from(std::env::var_os("LOCAL_AI_NATIVE_RUNTIME_MANIFEST").expect("exact existing runtime manifest"));
 let original_manifest=fs::read(&path).unwrap();let manifest_sha=Sha256Digest::hash(&original_manifest);
 let expected:Sha256Digest=std::env::var("LOCAL_AI_NATIVE_RUNTIME_MANIFEST_SHA256").expect("exact accepted manifest hash").parse().unwrap();assert_eq!(manifest_sha,expected);let input:NativeRuntimeManifest=serde_json::from_slice(&original_manifest).unwrap();
 let mut shared_memory=local_ai_desktop::persistent_memory::Store::open_with_short_references(&root.join("selected-owner-memory"),true).unwrap();
 let rank=|_:&str,_:&str,_:&[local_ai_desktop::semantic_finder::Document]|->Result<local_ai_desktop::semantic_finder::Ranking,String>{Err("No embedding inference needed by focused direct-source operation".into())};
 let mut alias=String::new();let mut cursor=String::new();let mut document_sha=Value::Null;let mut receipts=Vec::new();
 for index in [0,1]{
  let case=root.join(format!("chat{index}"));private_fs::create_directory(&case).unwrap();let app=case.join("owner-state");let source=case.join("project");private_fs::create_directory(&app).unwrap();private_fs::create_directory(&source).unwrap();
  let app=app.canonicalize().unwrap();let source=source.canonicalize().unwrap();fs::write(source.join("owner-original.txt"),b"owner preimage\n").unwrap();
  let (mut platform,cfg,context,task,_catalog)=setup(&app,&source,true,&input.execution_host_id);let manifest=NativeRuntimeManifest::load(&path,platform.evidence()).unwrap();
  let session=SessionId::from_uuid(task.conversation_id.as_uuid());
  with_native_runtime(&mut platform,&manifest,NativeRuntimeProfileRequest{context:&context,owner_access:NativeOwnerAccess::Full,model_session_id:session,selected_profile:&input.selected_profile,behavior_profile:&input.behavior_profile,assembled_at_ms:now_ms(),project_observed_at:ISO},
   PersistentMemoryBinding::Selected{store:&shared_memory,project:"Native reference qualification",rank:&rank},SourceDiscoveryBinding::Disabled,CumulativeCredentialVaultOpening::Create(VaultMasterKey::from_bytes([0x68;32])),|runtime,control|{
    assert!(runtime.catalog().catalog().registrations().len()>=50);
    if index==0{
     let search=execute_direct_research(control,runtime,&task,json!({"operation":"search_web","query":format!("Local AI native selected document reference qualification {session}"),"limit":1}))?;assert_eq!(search.status,ActionStatus::Passed,"{search:?}");assert!(search.output["search_evidence_sha256"].is_string());receipts.push(serde_json::to_value(search).unwrap());
     let opened=execute_direct_research(control,runtime,&task,json!({"operation":"open_web","url":"https://www.rfc-editor.org/rfc/rfc4180.txt","max_bytes":64}))?;assert_eq!(opened.status,ActionStatus::Passed,"{opened:?}");assert_eq!(opened.output.pointer("/read/document/document/http_status"),Some(&json!(200)));
     alias=opened.output.pointer("/read/navigation/source_ref").and_then(Value::as_str).unwrap().into();assert!(alias.starts_with('s')&&!alias.starts_with("src-"));
     cursor=opened.output.pointer("/read/navigation/next_cursor").and_then(Value::as_str).unwrap().into();assert!(cursor.starts_with('c'));
     document_sha=opened.output.pointer("/read/document/document_sha256").unwrap().clone();receipts.push(serde_json::to_value(opened).unwrap());
    }else{
     let denied=execute_direct_research(control,runtime,&task,json!({"operation":"read_source","source_ref":alias,"max_bytes":64}))?;assert_eq!(denied.status,ActionStatus::Failed);receipts.push(serde_json::to_value(denied).unwrap());
    }
    Ok(())
  }).unwrap();
  platform.verify().unwrap();drop(platform);
  if index==0{
   let mut reopened=CumulativePlatform::open_owner_monitored(&cfg,now_ms()).unwrap();
   with_native_runtime(&mut reopened,&manifest,NativeRuntimeProfileRequest{context:&context,owner_access:NativeOwnerAccess::Full,model_session_id:session,selected_profile:&input.selected_profile,behavior_profile:&input.behavior_profile,assembled_at_ms:now_ms(),project_observed_at:ISO},
    PersistentMemoryBinding::Selected{store:&shared_memory,project:"Native reference qualification",rank:&rank},SourceDiscoveryBinding::Disabled,CumulativeCredentialVaultOpening::Open(VaultMasterKey::from_bytes([0x68;32])),|runtime,control|{
     let continued=execute_direct_research(control,runtime,&task,json!({"operation":"continue_source","cursor":cursor}))?;assert_eq!(continued.status,ActionStatus::Passed,"{continued:?}");assert_eq!(continued.output.pointer("/document/document_sha256"),Some(&document_sha));receipts.push(serde_json::to_value(continued).unwrap());
     let read=execute_direct_research(control,runtime,&task,json!({"operation":"read_source","source_ref":alias,"max_bytes":64}))?;assert_eq!(read.status,ActionStatus::Passed);assert_eq!(read.output.pointer("/navigation/source_ref").and_then(Value::as_str),Some(alias.as_str()));receipts.push(serde_json::to_value(read).unwrap());Ok(())
   }).unwrap();reopened.verify().unwrap();
  }
  let db=rusqlite::Connection::open_with_flags(context.platform_state_root().join("memory.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
  assert_eq!(db.query_row("SELECT count(*) FROM model_turn_requests",[],|r|r.get::<_,i64>(0)).unwrap(),0);
  assert_eq!(fs::read(source.join("owner-original.txt")).unwrap(),b"owner preimage\n");
 }
 assert_eq!(fs::read(&path).unwrap(),original_manifest);
 fs::write(root.join("research-reference-verdict.json"),serde_json::to_vec_pretty(&json!({"mode":mode,"manifest_sha256":manifest_sha,"actual_registered_native_components":true,"main_model_invoked":false,"no_provider_substitution":true,"selected_alias":alias,"continuation":cursor,"two_chat_isolation":true,"restart":true,"receipts":receipts,"scope":"Focused direct research/native owner-library composition; source ranking/embedding not exercised; not admission"})).unwrap()).unwrap();
}

#[test]
#[ignore = "Requires actual installed complete manifest and new retained output root; no model/GPU or external tools executed"]
fn actual_complete_runtime_shares_instruction_budget_between_rule_sources() {
    let root=PathBuf::from(std::env::var_os("LOCAL_AI_NATIVE_INSTRUCTION_BUDGET_EVIDENCE").expect("new retained output root"));
    assert!(!root.exists());private_fs::create_directory(&root).unwrap();
    let app=root.join("owner-state");let source=root.join("selected-project");
    private_fs::create_directory(&app).unwrap();private_fs::create_directory(&source).unwrap();
    let app=app.canonicalize().unwrap();let source=source.canonicalize().unwrap();
    fs::write(source.join("owner-original.txt"),b"preserve this synthetic fixture\n").unwrap();
    fs::write(source.join("AGENTS.md"),"Preserve the synthetic owner file and use evidence. ".repeat(96)).unwrap();
    let path=PathBuf::from(std::env::var_os("LOCAL_AI_NATIVE_RUNTIME_MANIFEST").expect("installed manifest"));
    let input:NativeRuntimeManifest=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let (mut platform,_,context,task,_catalog)=setup(&app,&source,true,&input.execution_host_id);
    let manifest=NativeRuntimeManifest::load(&path,platform.evidence()).unwrap();
    let mut memory=local_ai_desktop::persistent_memory::Store::open_with_short_references(&app.join("owner-memory"),true).unwrap();
    let scope=local_ai_desktop::persistent_memory::Scope{project:"Instruction budget fixture".into(),chat:context.conversation_id().to_string(),source:json!({"kind":"owner-authored-synthetic-fixture","model_invoked":false})};
    memory.write(&scope,"fixture-rule",local_ai_desktop::persistent_memory::Kind::Project,local_ai_desktop::persistent_memory::Mode::Add,None,"Preserve owner-original.txt and verify the resulting file before completing this task.",&[],now_ms()).unwrap();
    let rank=|_:&str,_:&str,_:&[local_ai_desktop::semantic_finder::Document]|->Result<local_ai_desktop::semantic_finder::Ranking,String>{Err("No inference in this check".into())};
    with_native_runtime(&mut platform,&manifest,NativeRuntimeProfileRequest{context:&context,owner_access:NativeOwnerAccess::Full,model_session_id:SessionId::new(),selected_profile:&input.selected_profile,behavior_profile:&input.behavior_profile,assembled_at_ms:now_ms(),project_observed_at:ISO},PersistentMemoryBinding::Selected{store:&memory,project:"Instruction budget fixture",rank:&rank},SourceDiscoveryBinding::Disabled,CumulativeCredentialVaultOpening::Create(VaultMasterKey::from_bytes([0x68;32])),|runtime,control|{
        let combined=instant(control,runtime,&task,"project.instruction",json!({"action":"read","target_path":".","token_budget":4096}))?;
        let repository=combined["repository_estimated_tokens"].as_u64().expect("repository cost");assert!(repository>0 && repository<4095);
        assert!(!combined["entries"].as_array().unwrap().is_empty(),"managed fixture must be present");
        let bounded=instant(control,runtime,&task,"project.instruction",json!({"action":"read","target_path":".","token_budget":repository+1}))?;
        assert_eq!(bounded["estimated_tokens"],repository);assert_eq!(bounded["managed_estimated_tokens"],0);
        assert!(bounded["entries"].as_array().unwrap().is_empty());assert!(!bounded["omitted_ids"].as_array().unwrap().is_empty());
        fs::write(root.join("budget-observations.json"),serde_json::to_vec_pretty(&json!({"complete_runtime_attached":true,"model_invoked":false,"combined":combined,"bounded":bounded})).unwrap()).unwrap();
        Ok(())
    }).unwrap();
}
