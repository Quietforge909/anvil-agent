#![cfg(target_os = "linux")]

use local_ai_cli::cumulative_catalog::{
    CumulativeToolCatalog, CumulativeToolCatalogPolicy, CumulativeToolFamilyRegistration,
    build_cumulative_tool_catalog,
};
use local_ai_cli::platform::{
    CumulativeBackgroundContextRequest, CumulativeForegroundContextRequest,
    CumulativeModelDispatchRequest, CumulativeModelTurnSettings, CumulativePlatform,
    CumulativePlatformError, CumulativeQueuedModelTurnReceipt,
};
use local_ai_core::{
    CapabilityName, CapsuleId, CheckpointId, ContentPart, ControllerConfig, EgressPolicy, EventId,
    FinishReason, IdempotencyKey, InferenceMode, JobId, Locality, MemoryId, ModelAdapter,
    ModelIdentity, ModelMessage, ModelRequest, ModelRequestPreflight, ModelResponse, ModelRole,
    NotificationId, OperationConfig, PlanNodeId, PlatformConfig, ProfileId, ProjectId,
    ReasoningEffort, SamplingParameters, Sha256Digest, StateConfig, TaskId, TokenUsage,
    ToolSchemaLimits, WorkerId, WorkerLeaseId, WorkingContextArtifactId,
};
use local_ai_memory::{
    ActiveTaskState, CapsuleDraft, CapsuleHead, ClaimApplicability, CompactionBlockDraft,
    CompactionBlockKind, CompactionDraft, CompactionFidelity, CompactionRevision,
    CompactionRevisionRef, ContextItem, ContextItemClass, ContextScope, EvidenceReference,
    MemoryAuthority, MemoryDraft, MemoryKind, MemoryRecord, MemoryRevisionRef, MemoryScope,
    MemoryStore, MemoryStoreError, ModelRuntimeDisposition, ModelTurnOutcome,
    ModelTurnTerminalResultDraft, ModelTurnTerminalSettlement, PlanNodeDefinition, PlanNodeKind,
    PlanToolFocus, PressureCounters, PressureObservationDraft, PressurePolicy, RecordSource,
    RetentionPolicy, RetrievalQuery, SourceType, WorkerCheckpointCommit, WorkerCheckpointDraft,
    WorkerLane, WorkerLeaseClaim, WorkerLeaseRelease, WorkerLeaseRenewal, WorkerRegistrationDraft,
    WorkingContextArtifactDraft, WorkingContextArtifactKind, WorkingContextSourceDomain,
    WorkingContextSourceRef,
};
use local_ai_tools::{
    AgentGoalPlanProposal, AgentPlanNodeProposal, EffectClass, OwnerFollowupClassificationRequest,
    OwnerFollowupDispositionKind, OwnerFollowupRequest, OwnerPlanRevisionDecisionKind,
    OwnerPlanRevisionDecisionRequest, OwnerPlanRevisionProposalRequest, OwnerTaskDecisionKind,
    OwnerTaskDecisionRequest, OwnerTaskProposalRequest, QualificationState, ToolDescriptor,
    ToolHealth, ToolHealthState, ToolName, ToolRegistration, ToolResourceCost, ToolVersion,
};
use rusqlite::Connection;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Barrier,
        atomic::{AtomicUsize, Ordering},
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    thread,
    time::Instant,
};

const T0: i64 = 1_788_950_400_000;
const STRESS_SEED: u64 = 0x5eed_5eed_cafe_f00d;

struct ExactPreflightAdapter {
    identity: ModelIdentity,
    calls: usize,
}

impl ModelAdapter for ExactPreflightAdapter {
    type Error = Infallible;

    fn identity(&self) -> &ModelIdentity {
        &self.identity
    }

    fn preflight(
        &mut self,
        request: &ModelRequest,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<ModelRequestPreflight>, Self::Error> {
        self.calls += 1;
        Ok(Some(ModelRequestPreflight {
            input_tokens: u64::from(count_messages(&request.messages).unwrap()),
            counter_identity: "stress-fixture:v1:exact-request-counter".into(),
        }))
    }

    fn infer(
        &mut self,
        _request: &ModelRequest,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelResponse, Self::Error> {
        panic!("the CPU memory stress gate must not invoke inference")
    }
}

#[allow(clippy::unnecessary_wraps)] // Match the fallible exact-counter production contract.
fn count_messages(messages: &[ModelMessage]) -> Result<u32, Infallible> {
    Ok(u32::try_from(
        serde_json::to_vec(messages)
            .expect("serialize exact stress messages")
            .len(),
    )
    .unwrap_or(u32::MAX))
}

fn config(state_root: PathBuf) -> PlatformConfig {
    PlatformConfig {
        format_version: 1,
        operation: OperationConfig {
            offline_by_default: true,
            automatic_cloud_fallback: false,
        },
        state: StateConfig {
            directory: state_root,
        },
        controller: ControllerConfig {
            sqlite_busy_timeout_ms: 5_000,
            max_event_json_bytes: 1024 * 1024,
            max_evidence_bytes: 1024 * 1024 * 1024,
        },
    }
}

fn proposal_request(key: IdempotencyKey) -> OwnerTaskProposalRequest {
    OwnerTaskProposalRequest {
        idempotency_key: key,
        profile_id: Some(ProfileId::new()),
        project_id: Some(ProjectId::new()),
        owner_prompt: "Run the deterministic full-platform memory stress gate.".into(),
        proposal: AgentGoalPlanProposal {
            immutable_objective:
                "Prove the cumulative platform remains exact under sustained memory pressure."
                    .into(),
            success_criteria: vec![
                "Every restart preserves the exact logical state digest.".into(),
                "Current corrected memory remains retrievable without stale leakage.".into(),
            ],
            constraints: vec![
                "Use no network, hosted inference, or accelerator.".into(),
                "Keep the complete accepted tool catalog connected.".into(),
            ],
            non_goals: vec!["Do not count this deterministic cell as live-model evidence.".into()],
            plan_reason: "Exercise memory, scheduling, checkpoints, and recovery together.".into(),
            nodes: vec![AgentPlanNodeProposal {
                label: "stress-memory".into(),
                parent_label: None,
                dependency_labels: Vec::new(),
                kind: local_ai_memory::PlanNodeKind::Task,
                objective: "Run the mixed deterministic memory workload.".into(),
                editable_scope: vec!["stress-state".into()],
                expected_artifacts: vec!["memory-stress-report".into()],
                verification_keys: vec!["logical-state-restart-exact".into()],
                capability_requirements: vec!["memory.read".into()],
                tool_focus: Some(local_ai_memory::PlanToolFocus {
                    preferred_tools: vec!["project.map".into()],
                    allow_additional_tool_requests: true,
                    reason: "The stress workload rotates through the admitted catalog.".into(),
                }),
                resource_requirements: vec!["cpu".into()],
            }],
        },
        verifier_identity_sha256: Sha256Digest::hash(b"full-platform-memory-stress-verifier-v1"),
        owner_iana_zone: "America/Phoenix".into(),
        session_started_at_ms: T0,
        prompt_occurred_at_ms: T0 + 1,
        proposed_at_ms: T0 + 2,
    }
}

fn complete_catalog(at_ms: i64) -> CumulativeToolCatalog {
    let policy = CumulativeToolCatalogPolicy::retained_stage5();
    let families = policy
        .required_inventory()
        .expect("retained inventory")
        .into_iter()
        .map(|(family, names)| CumulativeToolFamilyRegistration {
            family,
            registrations: names
                .into_iter()
                .map(|name| qualified_registration(name, at_ms))
                .collect(),
        })
        .collect();
    build_cumulative_tool_catalog(&policy, families, at_ms, ToolSchemaLimits::default())
        .expect("complete cumulative catalog")
}

fn qualified_registration(name: ToolName, at_ms: i64) -> ToolRegistration {
    ToolRegistration {
        descriptor: ToolDescriptor {
            name,
            version: ToolVersion::parse("1.0.0").expect("fixture version"),
            title: "Qualified stress fixture".into(),
            summary: "Qualified deterministic full-platform stress fixture.".into(),
            keywords: vec!["memory-stress".into()],
            effects: vec![EffectClass::ReadOnly],
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline,
            required_capabilities: vec![CapabilityName::parse("fixture.use").unwrap()],
            resource_cost: ToolResourceCost::default(),
            adapter_revision: "stress-fixture-r1".into(),
            adapter_sha256: Sha256Digest::hash(b"stress-fixture-adapter"),
            runtime_sha256: Some(Sha256Digest::hash(b"stress-fixture-runtime")),
            health: ToolHealth {
                state: ToolHealthState::Available,
                checked_at_ms: at_ms,
                detail: "deterministic fixture available".into(),
            },
            qualification: QualificationState::Qualified,
            qualification_evidence_sha256: Some(Sha256Digest::hash(
                b"stress-fixture-qualification",
            )),
        },
        input_schema: serde_json::json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "additionalProperties": false
        }),
        output_schema: None,
    }
}

fn model_identity() -> ModelIdentity {
    ModelIdentity {
        model: "deterministic-full-platform-memory-stress".into(),
        model_revision: "seed-5eed5eed-v1".into(),
        artifact_sha256: Sha256Digest::hash(b"cpu-only-memory-stress-model-fixture"),
        quantization: "fixture".into(),
        runtime: "deterministic-no-inference-adapter".into(),
        runtime_revision: "v1".into(),
        hardware_profile: "cpu-only".into(),
        inference_mode: InferenceMode::Resident,
        locality: Locality::SameMachine,
        egress_policy: EgressPolicy::Offline,
        multimodal_enabled: false,
    }
}

fn model_settings(
    catalog: &CumulativeToolCatalog,
    tool_ordinal: usize,
    queued_at_ms: i64,
) -> CumulativeModelTurnSettings {
    CumulativeModelTurnSettings {
        owned_tool_state: None,
        numbered_arguments: false, readable_arguments: false,
        auto_thinking: false,
        thinking_budget_percent: None,
        tool_interface_v2: false,
        idempotency_key: IdempotencyKey::new(),
        model_identity: model_identity(),
        selected_tools: vec![
            catalog.receipt().tools[tool_ordinal % catalog.receipt().tools.len()].clone(),
        ],
        historical_tool_names: Vec::new(),
        tool_call_constraint: None,
        output_constraint: None,
        reasoning_effort: ReasoningEffort::Low,
        max_reasoning_tokens: Some(128),
        summary_reserve_tokens: 0,
        generation_episode_tokens: 0,
        sampling: SamplingParameters::greedy(),
        queued_at_ms,
        must_start_by_ms: queued_at_ms + 60_000,
        maximum_runtime_ms: 30_000,
    }
}

fn dispatch_request(
    queued: &CumulativeQueuedModelTurnReceipt,
    settings: &CumulativeModelTurnSettings,
    readiness_sha256: Sha256Digest,
    occurred_at_ms: i64,
) -> CumulativeModelDispatchRequest {
    CumulativeModelDispatchRequest {
        input_idempotency_key: settings.idempotency_key,
        expected_turn_id: queued.turn.binding.turn_id,
        execution_id: JobId::new(),
        dispatch_event_id: EventId::new(),
        runtime_readiness_evidence_sha256: readiness_sha256,
        occurred_at_ms,
    }
}

fn complete_turn(
    platform: &mut CumulativePlatform,
    queued: &CumulativeQueuedModelTurnReceipt,
    settings: &CumulativeModelTurnSettings,
    dispatch: &CumulativeModelDispatchRequest,
    cleanup_sha256: Sha256Digest,
) {
    let mut adapter = ExactPreflightAdapter {
        identity: settings.model_identity.clone(),
        calls: 0,
    };
    let admitted = platform
        .admit_model_turn_dispatch(dispatch, &mut adapter, &mut || false)
        .expect("stress dispatch admission");
    assert_eq!(adapter.calls, 1);
    let response = ModelResponse {
        request_id: queued.model_request.request_id,
        model: settings.model_identity.clone(),
        message: ModelMessage {
            role: ModelRole::Assistant,
            content: vec![ContentPart::Text(format!(
                "deterministic terminal response for {}",
                queued.turn.binding.turn_id
            ))],
            reasoning_content: None,
            tool_calls: Vec::new(),
        },
        usage: TokenUsage {
            input_tokens: u64::from(queued.compiled_context.exact_input_tokens),
            output_tokens: 8,
        },
        finish_reason: FinishReason::Stop,
        incomplete_tool_calls: Vec::new(),
        retained_reasoning_sha256: None,
    };
    let response_sha256 = platform
        .evidence()
        .put_bytes(&serde_json::to_vec(&response).expect("serialize stress response"))
        .expect("retain stress response")
        .sha256;
    platform
        .record_model_turn_terminal_result(&ModelTurnTerminalResultDraft {
            execution_id: admitted.binding.execution_id,
            turn_id: admitted.binding.turn_id,
            request_id: admitted.binding.request_id,
            outcome: ModelTurnOutcome::Completed,
            response_evidence_sha256: Some(response_sha256),
            failure_evidence_sha256: None,
            hosted_usage_evidence_sha256: None,
            cleanup_evidence_sha256: cleanup_sha256,
            runtime_disposition: ModelRuntimeDisposition::StoppedCleanly,
            completed_at_ms: dispatch.occurred_at_ms + 1,
        })
        .expect("retain stress terminal result");
    let settled = platform
        .settle_model_turn_terminal_result(&ModelTurnTerminalSettlement {
            execution_id: admitted.binding.execution_id,
            event_id: EventId::new(),
            notification_id: NotificationId::new(),
            occurred_at_ms: dispatch.occurred_at_ms + 1,
            rationale: "deterministic CPU fixture completed and stopped cleanly".into(),
        })
        .expect("settle stress terminal result");
    assert!(
        settled
            .permit
            .is_some_and(|permit| permit.current_turn_id.is_none())
    );
}

fn memory_draft(
    memory_id: MemoryId,
    scope: &ContextScope,
    applicability: &ClaimApplicability,
    source: RecordSource,
    content: String,
    at_ms: i64,
) -> MemoryDraft {
    MemoryDraft {
        memory_id,
        expected_prior: None,
        scope_kind: MemoryScope::Task,
        scope: scope.clone(),
        applicability: applicability.clone(),
        kind: MemoryKind::Fact,
        content,
        sources: vec![source],
        provenance: "deterministic full-platform stress workload".into(),
        derivation: None,
        authority: MemoryAuthority::OwnerExplicit,
        created_at_ms: at_ms,
        observed_at_ms: at_ms,
        valid_from_ms: None,
        valid_until_ms: None,
        retention: RetentionPolicy {
            expires_at_ms: None,
            delete_when_all_sources_deleted: true,
        },
        supersedes: None,
        corrects: None,
    }
}

fn retrieve_term(
    memory: &MemoryStore,
    scope: &ContextScope,
    applicability: &ClaimApplicability,
    term: &str,
    at_ms: i64,
) -> Vec<local_ai_memory::RetrievalHit> {
    memory
        .retrieve(&RetrievalQuery {
            scope: scope.clone(),
            applicability: applicability.clone(),
            text: term.into(),
            limit: 2,
            applicable_at_ms: at_ms,
            include_memory: true,
            include_new_knowledge: false,
        })
        .expect("stress retrieval")
}

fn publish_compaction(
    platform: &mut CumulativePlatform,
    scope: &ContextScope,
    branch_id: local_ai_core::BranchId,
    prior: Option<&CompactionRevision>,
    at_ms: i64,
) -> CompactionRevision {
    let conversation_id = scope.conversation_id.expect("stress conversation");
    let mut messages = Vec::new();
    let mut cursor = None;
    loop {
        let page = platform
            .memory()
            .message_page(conversation_id, branch_id, cursor, 256)
            .expect("page stress messages for compaction");
        messages.extend(page.messages);
        let Some(next) = page.next_after_seq else {
            break;
        };
        cursor = Some(next);
    }
    let through_seq = messages.last().expect("nonempty stress history").seq;
    let blocks = messages
        .chunks(500)
        .enumerate()
        .map(|(ordinal, chunk)| CompactionBlockDraft {
            block_id: local_ai_core::CompactionBlockId::new(),
            kind: CompactionBlockKind::Conversation,
            fidelity: CompactionFidelity::Derived,
            content: format!(
                "stress summary block {ordinal} covering sequence {} through {}",
                chunk.first().expect("chunk start").seq,
                chunk.last().expect("chunk end").seq,
            ),
            source_message_ids: chunk.iter().map(|message| message.message_id).collect(),
        })
        .collect();
    platform
        .publish_compaction(
            &CompactionDraft {
                compaction_id: local_ai_core::CompactionId::new(),
                expected_previous: prior.map(|record| CompactionRevisionRef {
                    compaction_id: record.compaction_id,
                    version: record.version,
                    integrity_sha256: record.integrity_sha256,
                }),
                scope: scope.clone(),
                conversation_id,
                branch_id,
                through_seq,
                blocks,
                created_at_ms: at_ms,
            },
            EventId::new(),
        )
        .expect("publish complete-prefix stress compaction")
}

fn percentile_micros(samples: &[u128], percentile: usize) -> u128 {
    let mut ordered = samples.to_vec();
    ordered.sort_unstable();
    ordered[(ordered.len() - 1) * percentile / 100]
}

fn tree_bytes(path: &Path) -> u64 {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return 0;
    };
    if metadata.is_file() {
        return metadata.len();
    }
    fs::read_dir(path)
        .expect("read stress state tree")
        .map(|entry| tree_bytes(&entry.expect("stress state entry").path()))
        .sum()
}

fn peak_rss_bytes() -> u64 {
    fs::read_to_string("/proc/self/status")
        .expect("read process status")
        .lines()
        .find_map(|line| {
            line.strip_prefix("VmHWM:").and_then(|value| {
                value
                    .split_whitespace()
                    .next()
                    .and_then(|kib| kib.parse::<u64>().ok())
                    .map(|kib| kib * 1024)
            })
        })
        .expect("VmHWM in process status")
}

fn pressure_sample(
    policy: &PressurePolicy,
    evidence_sha256: Sha256Digest,
    at_ms: i64,
    healthy: bool,
) -> PressureObservationDraft {
    PressureObservationDraft {
        observation_id: EventId::new(),
        event_id: EventId::new(),
        monitor_identity_sha256: Sha256Digest::hash(b"stress-pressure-monitor"),
        cgroup_identity_sha256: Sha256Digest::hash(b"stress-pressure-cgroup"),
        evidence_sha256,
        policy: policy.clone(),
        observed_at_ms: at_ms,
        memory_available_bytes: if healthy { 20 } else { 7 } * 1024 * 1024 * 1024,
        counters: PressureCounters {
            memory_some_avg10_ppm: if healthy { 0 } else { 60_000 },
            ..PressureCounters::default()
        },
        sensors_complete: true,
        evidence_sink_healthy: true,
        runtime_identity_valid: true,
        isolation_valid: true,
        authorization_valid: true,
    }
}

#[test]
#[ignore = "explicit CPU-only fresh-state full-platform memory stress gate"]
#[allow(clippy::too_many_lines)]
fn full_platform_memory_stress_is_restart_exact_bounded_and_fail_closed() {
    const DEFAULT_CYCLES: usize = 512;
    const RESTART_INTERVAL: usize = 64;
    const BACKGROUND_INTERVAL: usize = 8;
    const CORRECTION_INTERVAL: usize = 4;

    let cycles = std::env::var("LOCAL_AI_MEMORY_STRESS_CYCLES")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(DEFAULT_CYCLES);
    assert!((8..=1_024).contains(&cycles));
    let started = Instant::now();
    let root = tempfile::tempdir().expect("fresh stress root");
    let config = config(root.path().join("state"));
    let task_key = IdempotencyKey::new();
    let request = proposal_request(task_key);
    let mut platform = CumulativePlatform::open(&config, T0).expect("open stress platform");
    let proposed = platform
        .propose_owner_task(&request)
        .expect("propose stress goal");
    let approved = platform
        .decide_owner_task(&OwnerTaskDecisionRequest {
            idempotency_key: task_key,
            expected_proposal_evidence_sha256: proposed.evidence_sha256,
            decision: OwnerTaskDecisionKind::Approve,
            decided_at_ms: T0 + 3,
        })
        .expect("approve stress goal");
    let start = approved
        .settlement
        .start
        .as_ref()
        .expect("stress task start");
    let node_id = start.node_bindings.by_label["stress-memory"];
    let worker_id = WorkerId::new();
    let background_lease_id = WorkerLeaseId::new();
    let foreground_lease_id = WorkerLeaseId::new();
    platform
        .register_worker(&WorkerRegistrationDraft {
            worker_id,
            controller_instance: "full-platform-memory-stress-seed-5eed5eed".into(),
            executable_sha256: Sha256Digest::hash(b"stress-controller-executable-v1"),
            host_boot_sha256: Sha256Digest::hash(b"stress-cpu-fixture-boot-v1"),
            registered_at_ms: T0 + 4,
        })
        .expect("register stress worker");
    for (lane, lease_id, at_ms) in [
        (WorkerLane::Background, background_lease_id, T0 + 5),
        (WorkerLane::Foreground, foreground_lease_id, T0 + 6),
    ] {
        platform
            .claim_worker_lease(&WorkerLeaseClaim {
                event_id: EventId::new(),
                expiry_event_id: None,
                lease_id,
                worker_id,
                task_id: proposed.proposal.task_id,
                lane,
                plan_id: start.start.plan.plan_id,
                plan_revision: start.start.plan.revision,
                plan_integrity_sha256: start.start.plan.integrity_sha256,
                expected_generation: 0,
                claimed_at_ms: at_ms,
                expires_at_ms: T0 + 1_800_000,
                hard_deadline_at_ms: T0 + 86_400_000,
                reconciliation: Vec::new(),
            })
            .expect("claim stress worker lane");
    }

    let mut catalog = complete_catalog(T0 + 7);
    let readiness_sha256 = platform
        .evidence()
        .put_bytes(b"deterministic CPU stress adapter ready; no model and no accelerator")
        .expect("stress readiness evidence")
        .sha256;
    let cleanup_sha256 = platform
        .evidence()
        .put_bytes(b"deterministic adapter owns no external runtime resources")
        .expect("stress cleanup evidence")
        .sha256;
    let continuation = "Continue the immutable stress goal from the durable checkpoint.";
    let continuation_sha256 = platform
        .evidence()
        .put_bytes(continuation.as_bytes())
        .expect("stress continuation evidence")
        .sha256;
    let pressure_evidence_sha256 = platform
        .evidence()
        .put_bytes(b"deterministic synthetic pressure sample; CPU-only qualification")
        .expect("pressure evidence")
        .sha256;
    let scope = ContextScope {
        owner_id: platform.owner_authority().owner_id,
        profile_id: request.profile_id,
        project_id: request.project_id,
        conversation_id: Some(proposed.proposal.conversation_id),
    };
    let applicability = ClaimApplicability {
        task_id: Some(proposed.proposal.task_id),
        branch_id: Some(proposed.proposal.initial_branch_id),
        workspace_revision: Some("stress-workspace-r1".into()),
    };
    let memory_path = platform.layout().memory.clone();
    let mut current_memories = Vec::<MemoryRecord>::with_capacity(cycles);
    let mut expected_terms = Vec::<String>::with_capacity(cycles);
    let mut compaction = None;
    let mut capsule = None::<CapsuleHead>;
    let mut cycle_latencies = Vec::with_capacity(cycles);
    let mut retrieval_latencies = Vec::with_capacity(cycles);
    let mut restart_latencies = Vec::new();
    let mut model_turns = 0_usize;
    let mut corrections = 0_usize;
    let mut restarts = 0_usize;
    let mut checkpoints = 0_usize;
    let mut exercised_tools = BTreeSet::new();
    let pressure_cycle = (cycles / 2 / BACKGROUND_INTERVAL) * BACKGROUND_INTERVAL;
    let pressure_policy = PressurePolicy {
        degraded_memory_available_bytes: 8 * 1024 * 1024 * 1024,
        pause_memory_available_bytes: 4 * 1024 * 1024 * 1024,
        degraded_some_avg10_ppm: 50_000,
        pause_some_avg10_ppm: 100_000,
        pause_full_avg10_ppm: 50_000,
        consecutive_degraded_to_pause: 3,
        consecutive_healthy_to_resume: 3,
    };

    for cycle in 0..cycles {
        let cycle_started = Instant::now();
        let ordinal = i64::try_from(cycle).expect("stress cycle ordinal");
        let at_ms = T0 + 1_000 + ordinal * 1_000;
        if at_ms - catalog.receipt().assembled_at_ms >= 240_000 {
            catalog = complete_catalog(at_ms);
        }
        let mut background = None;
        if cycle.is_multiple_of(BACKGROUND_INTERVAL) {
            let settings = model_settings(&catalog, cycle + 1, at_ms);
            exercised_tools.insert(settings.selected_tools[0].clone());
            let context = CumulativeBackgroundContextRequest {
                task_id: proposed.proposal.task_id,
                node_id,
                continuation: continuation.into(),
                continuation_evidence_sha256: continuation_sha256,
                observed_utc_ms: at_ms,
                owner_iana_zone: "America/Phoenix".into(),
                session_started_at_ms: T0,
                previous_owner_interaction_at_ms: Some(at_ms.saturating_sub(1)),
                context_window_tokens: 8_192,
                reserved_output_tokens: 512,
                recent_tool_exchanges: Vec::new(),
                additional_items: vec![ContextItem::new(
                    format!("background-cycle-{cycle:04}"),
                    ContextItemClass::CurrentEvidence,
                    format!("CURRENT_EVIDENCE: deterministic background cycle {cycle:04}"),
                    vec![format!("stress:{STRESS_SEED:x}:{cycle:04}")],
                )],
            };
            let queued = platform
                .queue_background_model_turn(&context, &settings, &catalog, count_messages)
                .expect("queue stress background turn");
            background = Some((queued, settings));
        }

        let followup_key = IdempotencyKey::new();
        let followup = platform
            .ingest_owner_followup(&OwnerFollowupRequest {
                idempotency_key: followup_key,
                task_id: proposed.proposal.task_id,
                owner_prompt: format!(
                    "Stress turn {cycle:04}: preserve goal, recall beacon{cycle:04}, and continue."
                ),
                owner_iana_zone: "America/Phoenix".into(),
                session_started_at_ms: T0,
                prompt_occurred_at_ms: at_ms + 10,
                received_at_ms: at_ms + 11,
            })
            .expect("ingest stress owner follow-up");
        let additional_items = (0..24)
            .map(|item| {
                ContextItem::new(
                    format!("pressure-{cycle:04}-{item:02}"),
                    ContextItemClass::Conversation,
                    format!(
                        "bounded context distractor cycle {cycle:04} item {item:02} {}",
                        "x".repeat(192)
                    ),
                    vec![format!("stress-context:{cycle:04}:{item:02}")],
                )
            })
            .collect();
        let foreground_context = CumulativeForegroundContextRequest {
            idempotency_key: followup_key,
            expected_followup_evidence_sha256: followup.evidence_sha256,
            node_id,
            context_window_tokens: 8_192,
            reserved_output_tokens: 512,
            additional_items,
        };
        let foreground_settings = model_settings(&catalog, cycle, at_ms + 20);
        exercised_tools.insert(foreground_settings.selected_tools[0].clone());
        let foreground = platform
            .queue_foreground_model_turn(
                &foreground_context,
                &foreground_settings,
                &catalog,
                count_messages,
            )
            .expect("queue stress foreground turn");
        assert!(!foreground.compiled_context.omitted_item_ids.is_empty());
        assert_eq!(
            platform
                .memory()
                .next_model_turn()
                .expect("next stress turn")
                .expect("queued stress turn")
                .turn_id,
            foreground.turn.binding.turn_id,
        );
        let foreground_dispatch = dispatch_request(
            &foreground,
            &foreground_settings,
            readiness_sha256,
            at_ms + 21,
        );
        complete_turn(
            &mut platform,
            &foreground,
            &foreground_settings,
            &foreground_dispatch,
            cleanup_sha256,
        );
        model_turns += 1;
        platform
            .classify_owner_followup(&OwnerFollowupClassificationRequest {
                idempotency_key: followup_key,
                expected_followup_evidence_sha256: followup.evidence_sha256,
                kind: OwnerFollowupDispositionKind::Control,
                rationale: "stress instruction preserves the active platform goal".into(),
                classified_at_ms: at_ms + 23,
            })
            .expect("classify stress follow-up");

        let source_message = platform
            .memory()
            .message(followup.followup.message_id)
            .expect("load exact owner source message");
        let source = RecordSource {
            source_type: SourceType::OwnerMessage,
            source_id: source_message.message_id.to_string(),
            source_sha256: source_message.integrity_sha256,
            provenance: "exact stress owner follow-up".into(),
        };
        let memory_id = MemoryId::new();
        let initial_term = format!("beacon{cycle:04}");
        let stale_term = format!("stalebeacon{cycle:04}");
        let draft = memory_draft(
            memory_id,
            &scope,
            &applicability,
            source.clone(),
            format!(
                "{initial_term} is the current deterministic recall key; {stale_term} is provisional."
            ),
            at_ms + 24,
        );
        let mut current = platform
            .remember_owner_memory(&draft, EventId::new())
            .expect("remember stress owner fact");
        let expected_term = if cycle.is_multiple_of(CORRECTION_INTERVAL) {
            let prior = MemoryRevisionRef {
                memory_id,
                version: current.version,
                integrity_sha256: current.integrity_sha256,
            };
            let corrected_term = format!("correctedbeacon{cycle:04}");
            let mut correction = memory_draft(
                memory_id,
                &scope,
                &applicability,
                source,
                format!("{corrected_term} replaces the provisional value for cycle {cycle:04}."),
                at_ms + 25,
            );
            correction.authority = MemoryAuthority::OwnerCorrection;
            correction.expected_prior = Some(prior);
            correction.corrects = Some(prior);
            current = platform
                .remember_owner_memory(&correction, EventId::new())
                .expect("correct stress owner fact");
            let mut changed_replay = correction;
            changed_replay.content.push_str(" changed replay");
            assert!(matches!(
                platform.remember_owner_memory(&changed_replay, EventId::new()),
                Err(CumulativePlatformError::Memory(
                    MemoryStoreError::StaleRevision
                ))
            ));
            assert!(
                retrieve_term(
                    platform.memory(),
                    &scope,
                    &applicability,
                    &stale_term,
                    at_ms + 26
                )
                .is_empty()
            );
            corrections += 1;
            corrected_term
        } else {
            initial_term
        };
        let retrieval_started = Instant::now();
        let hits = retrieve_term(
            platform.memory(),
            &scope,
            &applicability,
            &expected_term,
            at_ms + 27,
        );
        retrieval_latencies.push(retrieval_started.elapsed().as_micros());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].stable_id, memory_id.to_string());
        current_memories.push(current);
        expected_terms.push(expected_term);

        if cycle == pressure_cycle {
            for offset in 0..3 {
                platform
                    .observe_resource_pressure(&pressure_sample(
                        &pressure_policy,
                        pressure_evidence_sha256,
                        at_ms + 30 + offset,
                        false,
                    ))
                    .expect("record degraded pressure sample");
            }
            assert!(
                !platform
                    .memory()
                    .resource_pressure_dispatch(WorkerLane::Background)
                    .expect("background pressure decision")
                    .permitted
            );
            assert!(
                platform
                    .memory()
                    .resource_pressure_dispatch(WorkerLane::Foreground)
                    .expect("foreground pressure decision")
                    .permitted
            );
            let paused_integrity = platform
                .memory()
                .integrity_report()
                .expect("paused-state SQLite integrity report");
            assert_eq!(
                paused_integrity.integrity_result, "ok",
                "paused-state SQLite integrity report: {paused_integrity:?}",
            );
            assert_eq!(
                paused_integrity.foreign_key_violations, 0,
                "paused-state SQLite integrity report: {paused_integrity:?}",
            );
            assert!(
                paused_integrity.secure_delete
                    && paused_integrity.memory_fts_secure_delete
                    && paused_integrity.knowledge_fts_secure_delete,
                "paused-state SQLite integrity report: {paused_integrity:?}",
            );
            let (queued, settings) = background.as_ref().expect("pressure cycle background turn");
            let blocked_dispatch = dispatch_request(queued, settings, readiness_sha256, at_ms + 34);
            let mut adapter = ExactPreflightAdapter {
                identity: settings.model_identity.clone(),
                calls: 0,
            };
            let blocked =
                platform.admit_model_turn_dispatch(&blocked_dispatch, &mut adapter, &mut || false);
            assert!(
                matches!(
                    blocked,
                    Err(CumulativePlatformError::Memory(
                        MemoryStoreError::ResourceDispatchBlocked
                    ))
                ),
                "unexpected paused-background result: {blocked:?}",
            );
            assert_eq!(adapter.calls, 1);
            for offset in 0..3 {
                platform
                    .observe_resource_pressure(&pressure_sample(
                        &pressure_policy,
                        pressure_evidence_sha256,
                        at_ms + 35 + offset,
                        true,
                    ))
                    .expect("record healthy pressure sample");
            }
            assert!(
                platform
                    .memory()
                    .resource_pressure_dispatch(WorkerLane::Background)
                    .expect("recovered background pressure decision")
                    .permitted
            );
        }

        if let Some((queued, settings)) = background {
            let dispatch = dispatch_request(&queued, &settings, readiness_sha256, at_ms + 40);
            complete_turn(&mut platform, &queued, &settings, &dispatch, cleanup_sha256);
            model_turns += 1;
        }

        if cycle.is_multiple_of(RESTART_INTERVAL) {
            compaction = Some(publish_compaction(
                &mut platform,
                &scope,
                proposed.proposal.initial_branch_id,
                compaction.as_ref(),
                at_ms + 50,
            ));
        }

        if cycle.is_multiple_of(RESTART_INTERVAL * 2) {
            let previous_capsule = capsule.as_ref();
            let next_capsule = platform
                .save_capsule(&CapsuleDraft {
                    capsule_id: CapsuleId::new(),
                    scope: scope.clone(),
                    conversation_id: proposed.proposal.conversation_id,
                    task_state: ActiveTaskState {
                        task_id: proposed.proposal.task_id,
                        goal_id: start.start.goal.goal_id,
                        immutable_goal: start.start.goal.immutable_objective.clone(),
                        active_plan_id: start.start.plan.plan_id,
                        plan_revision: start.start.plan.revision,
                        accepted_steps: vec![format!("completed stress cycle {cycle:04}")],
                        pending_steps: vec!["continue deterministic memory stress".into()],
                        workspace_revision: "stress-workspace-r1".into(),
                        important_files: Vec::new(),
                        evidence: vec![EvidenceReference {
                            evidence_id: "stress-continuation".into(),
                            sha256: continuation_sha256,
                            bytes: u64::try_from(continuation.len())
                                .expect("continuation byte count"),
                        }],
                        failed_checks: Vec::new(),
                        unresolved_actions: Vec::new(),
                        open_drafts: Vec::new(),
                        background_processes: Vec::new(),
                        remaining_budgets: BTreeMap::from([(
                            "cycles".into(),
                            u64::try_from((cycles - cycle - 1).max(1)).expect("remaining cycles"),
                        )]),
                    },
                    expected_previous_capsule: previous_capsule.map(|value| value.capsule_id),
                    expected_previous_workspace_revision: previous_capsule
                        .map(|value| value.task_state.workspace_revision.clone()),
                    created_at_ms: at_ms + 51,
                })
                .expect("save stress continuation capsule");
            let lease = platform
                .memory()
                .worker_lease_head(proposed.proposal.task_id, WorkerLane::Background)
                .expect("background lease before checkpoint");
            platform
                .commit_worker_checkpoint(&WorkerCheckpointCommit {
                    event_id: EventId::new(),
                    checkpoint: WorkerCheckpointDraft {
                        checkpoint_id: CheckpointId::new(),
                        lease_id: background_lease_id,
                        worker_id,
                        task_id: proposed.proposal.task_id,
                        lane: WorkerLane::Background,
                        generation: lease.generation,
                        expected_transition_count: lease.transition_count,
                        plan_id: start.start.plan.plan_id,
                        plan_revision: start.start.plan.revision,
                        plan_integrity_sha256: start.start.plan.integrity_sha256,
                        capsule_id: next_capsule.capsule_id,
                        capsule_integrity_sha256: next_capsule.integrity_sha256,
                        expected_previous_checkpoint_id: lease.last_checkpoint_id,
                        expected_previous_checkpoint_sha256: lease.last_checkpoint_sha256,
                        current_action_attempt_id: None,
                        open_external_handles: Vec::new(),
                        remaining_budgets: BTreeMap::from([(
                            "cycles".into(),
                            u64::try_from((cycles - cycle - 1).max(1)).expect("remaining cycles"),
                        )]),
                        created_at_ms: at_ms + 52,
                    },
                })
                .expect("commit stress worker checkpoint");
            capsule = Some(next_capsule);
            checkpoints += 1;
        }

        if cycle.is_multiple_of(RESTART_INTERVAL) {
            let before =
                serde_json::to_vec(&platform.verify().expect("pre-restart platform audit"))
                    .expect("serialize pre-restart platform audit");
            drop(platform);
            let restart_started = Instant::now();
            platform = CumulativePlatform::open(&config, at_ms + 70).expect("restart platform");
            restart_latencies.push(restart_started.elapsed().as_micros());
            let after = platform.verify().expect("post-restart platform audit");
            assert_eq!(
                serde_json::to_vec(&after).expect("serialize post-restart platform audit"),
                before,
            );
            restarts += 1;
        }
        cycle_latencies.push(cycle_started.elapsed().as_micros());
    }

    let post_loop_at_ms = T0 + 2_000 + i64::try_from(cycles).expect("stress cycle count") * 1_000;
    for (record, term) in current_memories.iter().zip(&expected_terms) {
        assert_eq!(
            platform
                .memory()
                .current_memory(record.memory_id)
                .expect("current stress memory"),
            *record,
        );
        let hits = retrieve_term(
            platform.memory(),
            &scope,
            &applicability,
            term,
            post_loop_at_ms,
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].stable_id, record.memory_id.to_string());
    }
    let foreign_scope = ContextScope {
        owner_id: local_ai_core::OwnerId::new(),
        profile_id: None,
        project_id: None,
        conversation_id: None,
    };
    assert!(
        retrieve_term(
            platform.memory(),
            &foreign_scope,
            &ClaimApplicability::default(),
            &expected_terms[0],
            post_loop_at_ms,
        )
        .is_empty()
    );

    let final_compaction = compaction.as_ref().expect("stress compaction");
    let artifact_content = format!(
        "Restart-safe working context for seed {STRESS_SEED:x}, through message sequence {}.",
        final_compaction.through_seq
    );
    let artifact = platform
        .publish_working_context_artifact(
            &WorkingContextArtifactDraft {
                artifact_id: WorkingContextArtifactId::new(),
                scope: scope.clone(),
                applicability: applicability.clone(),
                kind: WorkingContextArtifactKind::TaskCheckpoint,
                content: artifact_content.clone(),
                sources: vec![WorkingContextSourceRef {
                    domain: WorkingContextSourceDomain::Compaction,
                    source_id: final_compaction.compaction_id.to_string(),
                    version: Some(final_compaction.version),
                    integrity_sha256: final_compaction.integrity_sha256,
                }],
                created_at_ms: post_loop_at_ms + 1,
                expires_at_ms: None,
            },
            EventId::new(),
        )
        .expect("publish final stress working context");
    let (_, decoded_artifact) = platform
        .memory()
        .read_working_context_artifact(
            artifact.artifact_id,
            &scope,
            &applicability,
            post_loop_at_ms + 2,
            platform.evidence(),
        )
        .expect("read final stress working context");
    assert_eq!(decoded_artifact, artifact_content);

    let final_at_ms = post_loop_at_ms + 1_000;
    catalog = complete_catalog(final_at_ms);
    let final_context = CumulativeBackgroundContextRequest {
        task_id: proposed.proposal.task_id,
        node_id,
        continuation: continuation.into(),
        continuation_evidence_sha256: continuation_sha256,
        observed_utc_ms: final_at_ms,
        owner_iana_zone: "America/Phoenix".into(),
        session_started_at_ms: T0,
        previous_owner_interaction_at_ms: Some(
            T0 + 1_000 + i64::try_from(cycles - 1).expect("last cycle") * 1_000 + 10,
        ),
        context_window_tokens: 8_192,
        reserved_output_tokens: 512,
        recent_tool_exchanges: Vec::new(),
        additional_items: Vec::new(),
    };
    assert_eq!(
        exercised_tools.len(),
        cycles.min(catalog.receipt().tool_count)
    );
    let final_settings = model_settings(&catalog, cycles, final_at_ms);
    let final_turn = platform
        .queue_background_model_turn(&final_context, &final_settings, &catalog, count_messages)
        .expect("queue final quarantined turn");
    let final_dispatch = dispatch_request(
        &final_turn,
        &final_settings,
        readiness_sha256,
        final_at_ms + 1,
    );
    let mut final_adapter = ExactPreflightAdapter {
        identity: final_settings.model_identity.clone(),
        calls: 0,
    };
    let final_admitted = platform
        .admit_model_turn_dispatch(&final_dispatch, &mut final_adapter, &mut || false)
        .expect("admit final quarantine fixture");
    assert_eq!(final_adapter.calls, 1);
    let failure_sha256 = platform
        .evidence()
        .put_bytes(b"stress fixture simulates ambiguous runtime ownership")
        .expect("retain quarantine failure")
        .sha256;
    let quarantine_cleanup_sha256 = platform
        .evidence()
        .put_bytes(b"stress fixture deliberately retains the runtime fence")
        .expect("retain quarantine cleanup")
        .sha256;
    platform
        .record_model_turn_terminal_result(&ModelTurnTerminalResultDraft {
            execution_id: final_admitted.binding.execution_id,
            turn_id: final_admitted.binding.turn_id,
            request_id: final_admitted.binding.request_id,
            outcome: ModelTurnOutcome::Quarantined,
            response_evidence_sha256: None,
            failure_evidence_sha256: Some(failure_sha256),
            hosted_usage_evidence_sha256: None,
            cleanup_evidence_sha256: quarantine_cleanup_sha256,
            runtime_disposition: ModelRuntimeDisposition::Quarantined,
            completed_at_ms: final_at_ms + 2,
        })
        .expect("retain final quarantine result");
    assert!(matches!(
        platform.settle_model_turn_terminal_result(&ModelTurnTerminalSettlement {
            execution_id: final_admitted.binding.execution_id,
            event_id: EventId::new(),
            notification_id: NotificationId::new(),
            occurred_at_ms: final_at_ms + 3,
            rationale: "ambiguous ownership must retain quarantine and permit".into(),
        }),
        Err(CumulativePlatformError::Memory(
            MemoryStoreError::InvalidInput("quarantined model execution requires recovery")
        ))
    ));
    assert_eq!(
        platform
            .memory()
            .model_permit_head()
            .expect("quarantine permit")
            .expect("existing quarantine permit")
            .current_turn_id,
        Some(final_turn.turn.binding.turn_id),
    );

    let before_final_restart =
        serde_json::to_vec(&platform.verify().expect("final pre-restart audit"))
            .expect("serialize final pre-restart audit");
    drop(platform);
    platform = CumulativePlatform::open(&config, final_at_ms + 10).expect("final platform restart");
    let after_final_restart = platform.verify().expect("final post-restart audit");
    assert_eq!(
        serde_json::to_vec(&after_final_restart).expect("serialize final post-restart audit"),
        before_final_restart,
    );
    assert_eq!(
        platform
            .memory()
            .model_permit_head()
            .expect("restarted quarantine permit")
            .expect("restarted existing quarantine permit")
            .current_turn_id,
        Some(final_turn.turn.binding.turn_id),
    );

    let corrupt_backup = root.path().join("corrupt-memory.sqlite3");
    platform
        .memory()
        .backup_to(&corrupt_backup)
        .expect("create isolated corruption backup");
    let corrupt_connection = Connection::open(&corrupt_backup).expect("open corruption backup");
    let (corrupt_memory_id, corrupt_version): (String, i64) = corrupt_connection
        .query_row(
            "SELECT memory_id, version FROM memory_versions ORDER BY memory_id, version LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("select corruption target");
    corrupt_connection
        .execute_batch("DROP TRIGGER memory_versions_no_update;")
        .expect("disable immutable trigger only in backup");
    assert_eq!(
        corrupt_connection
            .execute(
                "UPDATE memory_versions SET integrity_sha256 = zeroblob(32)\
                 WHERE memory_id = ?1 AND version = ?2",
                (&corrupt_memory_id, corrupt_version),
            )
            .expect("corrupt isolated memory digest"),
        1,
    );
    drop(corrupt_connection);
    let corrupt_store = MemoryStore::open(&corrupt_backup, final_at_ms + 11)
        .expect("open intentionally corrupted backup");
    assert!(matches!(
        corrupt_store.logical_integrity_report(platform.evidence()),
        Err(MemoryStoreError::IntegrityMismatch)
    ));
    drop(corrupt_store);
    let accepted = platform.verify().expect("accepted state remains clean");
    assert_eq!(
        serde_json::to_vec(&accepted).expect("serialize accepted platform audit"),
        serde_json::to_vec(&after_final_restart).expect("serialize prior platform audit"),
    );

    let checkpoint = platform
        .memory()
        .checkpoint_truncate()
        .expect("final truncate checkpoint");
    let wal_path = PathBuf::from(format!("{}-wal", memory_path.display()));
    let database_bytes = fs::metadata(&memory_path)
        .expect("stress database metadata")
        .len();
    let wal_bytes = fs::metadata(&wal_path).map_or(0, |metadata| metadata.len());
    let evidence_bytes = tree_bytes(&platform.layout().evidence);
    let total_state_bytes = tree_bytes(&config.state.directory);
    let peak_rss_bytes = peak_rss_bytes();
    let cycle_p50_micros = percentile_micros(&cycle_latencies, 50);
    let cycle_p95_micros = percentile_micros(&cycle_latencies, 95);
    let cycle_p99_micros = percentile_micros(&cycle_latencies, 99);
    let retrieval_p99_micros = percentile_micros(&retrieval_latencies, 99);
    let restart_p99_micros = percentile_micros(&restart_latencies, 99);
    assert!(total_state_bytes < 1024 * 1024 * 1024);
    assert!(peak_rss_bytes < 2 * 1024 * 1024 * 1024);
    assert!(cycle_p99_micros < 30_000_000);
    assert!(retrieval_p99_micros < 5_000_000);
    assert!(restart_p99_micros < 30_000_000);
    assert_eq!(checkpoint.log_frames, checkpoint.checkpointed_frames);

    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "profile": "full-platform-memory-stress-v1",
            "seed": format!("0x{STRESS_SEED:016x}"),
            "cycles": cycles,
            "full_catalog_tools": catalog.receipt().tool_count,
            "tools_exercised": exercised_tools.len(),
            "memories": current_memories.len(),
            "corrections": corrections,
            "model_turns": model_turns,
            "restarts": restarts + 1,
            "checkpoints": checkpoints,
            "logical_state_sha256": accepted.memory_logical_integrity.logical_state_sha256,
            "cycle_latency_micros": {
                "p50": cycle_p50_micros,
                "p95": cycle_p95_micros,
                "p99": cycle_p99_micros,
            },
            "retrieval_p99_micros": retrieval_p99_micros,
            "restart_p99_micros": restart_p99_micros,
            "peak_rss_bytes": peak_rss_bytes,
            "database_bytes": database_bytes,
            "wal_bytes_after_truncate": wal_bytes,
            "evidence_bytes": evidence_bytes,
            "total_state_bytes": total_state_bytes,
            "elapsed_millis": started.elapsed().as_millis(),
            "corrupt_backup_rejected": true,
            "quarantine_survived_restart": true,
            "gpu_used": false,
            "network_used": false,
        }))
        .expect("serialize stress report")
    );
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
enum ConcurrentActivityKind {
    Owner = 0,
    Foreground = 1,
    Background = 2,
    Memory = 3,
    Checkpoint = 4,
}

impl ConcurrentActivityKind {
    const ALL: [Self; 5] = [
        Self::Owner,
        Self::Foreground,
        Self::Background,
        Self::Memory,
        Self::Checkpoint,
    ];

    const fn label(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Foreground => "foreground",
            Self::Background => "background",
            Self::Memory => "memory",
            Self::Checkpoint => "checkpoint",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
struct ConcurrentActivity {
    kind: ConcurrentActivityKind,
    phase: usize,
    ordinal: usize,
    payload_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct ConcurrentScheduleEntry {
    sequence: usize,
    applied_at_ms: i64,
    activity: ConcurrentActivity,
}

struct ConcurrentLoadState {
    platform: CumulativePlatform,
    catalog: CumulativeToolCatalog,
    task_id: TaskId,
    node_id: PlanNodeId,
    worker_id: WorkerId,
    background_lease_id: WorkerLeaseId,
    foreground_lease_id: WorkerLeaseId,
    scope: ContextScope,
    applicability: ClaimApplicability,
    continuation: String,
    continuation_sha256: Sha256Digest,
    readiness_sha256: Sha256Digest,
    cleanup_sha256: Sha256Digest,
    capsule: Option<CapsuleHead>,
    tools_exercised: BTreeSet<ToolName>,
    memory_terms: Vec<String>,
    model_turns: usize,
    checkpoints: usize,
}

impl ConcurrentLoadState {
    fn apply(&mut self, activity: ConcurrentActivity, at_ms: i64, phase_cycles: usize) {
        match activity.kind {
            ConcurrentActivityKind::Owner => self.apply_owner(activity, at_ms),
            ConcurrentActivityKind::Foreground => {
                self.apply_foreground(activity, at_ms, phase_cycles);
            }
            ConcurrentActivityKind::Background => {
                self.apply_background(activity, at_ms, phase_cycles);
            }
            ConcurrentActivityKind::Memory => self.apply_memory(activity, at_ms),
            ConcurrentActivityKind::Checkpoint => self.apply_checkpoint(activity, at_ms),
        }
    }

    fn apply_owner(&mut self, activity: ConcurrentActivity, at_ms: i64) {
        let key = IdempotencyKey::new();
        let request = OwnerFollowupRequest {
            idempotency_key: key,
            task_id: self.task_id,
            owner_prompt: format!(
                "Concurrent owner phase {} item {:04}; retain payload {} and continue.",
                activity.phase, activity.ordinal, activity.payload_sha256
            ),
            owner_iana_zone: "America/Phoenix".into(),
            session_started_at_ms: T0,
            prompt_occurred_at_ms: at_ms,
            received_at_ms: at_ms + 1,
        };
        let followup = self
            .platform
            .ingest_owner_followup(&request)
            .expect("ingest concurrent owner activity");
        assert_eq!(
            self.platform
                .ingest_owner_followup(&request)
                .expect("replay concurrent owner activity"),
            followup
        );
        self.platform
            .classify_owner_followup(&OwnerFollowupClassificationRequest {
                idempotency_key: key,
                expected_followup_evidence_sha256: followup.evidence_sha256,
                kind: OwnerFollowupDispositionKind::Control,
                rationale: "concurrent owner activity preserves the approved goal".into(),
                classified_at_ms: at_ms + 2,
            })
            .expect("classify concurrent owner activity");
    }

    fn apply_foreground(&mut self, activity: ConcurrentActivity, at_ms: i64, phase_cycles: usize) {
        let key = IdempotencyKey::new();
        let followup = self
            .platform
            .ingest_owner_followup(&OwnerFollowupRequest {
                idempotency_key: key,
                task_id: self.task_id,
                owner_prompt: format!(
                    "Concurrent foreground phase {} item {:04}; answer only this owner turn.",
                    activity.phase, activity.ordinal
                ),
                owner_iana_zone: "America/Phoenix".into(),
                session_started_at_ms: T0,
                prompt_occurred_at_ms: at_ms,
                received_at_ms: at_ms + 1,
            })
            .expect("ingest concurrent foreground turn");
        let tool_ordinal = activity.phase * phase_cycles * 2 + activity.ordinal * 2;
        let settings = model_settings(&self.catalog, tool_ordinal, at_ms + 3);
        self.tools_exercised
            .insert(settings.selected_tools[0].clone());
        let queued = self
            .platform
            .queue_foreground_model_turn(
                &CumulativeForegroundContextRequest {
                    idempotency_key: key,
                    expected_followup_evidence_sha256: followup.evidence_sha256,
                    node_id: self.node_id,
                    context_window_tokens: 8_192,
                    reserved_output_tokens: 512,
                    additional_items: vec![ContextItem::new(
                        format!(
                            "concurrent-foreground-{}-{}",
                            activity.phase, activity.ordinal
                        ),
                        ContextItemClass::CurrentEvidence,
                        format!("CURRENT_EVIDENCE: {}", activity.payload_sha256),
                        vec![format!(
                            "concurrent:{STRESS_SEED:x}:foreground:{}:{}",
                            activity.phase, activity.ordinal
                        )],
                    )],
                },
                &settings,
                &self.catalog,
                count_messages,
            )
            .expect("queue concurrent foreground turn");
        let dispatch = dispatch_request(&queued, &settings, self.readiness_sha256, at_ms + 4);
        complete_turn(
            &mut self.platform,
            &queued,
            &settings,
            &dispatch,
            self.cleanup_sha256,
        );
        self.platform
            .classify_owner_followup(&OwnerFollowupClassificationRequest {
                idempotency_key: key,
                expected_followup_evidence_sha256: followup.evidence_sha256,
                kind: OwnerFollowupDispositionKind::AnswerOnly,
                rationale: "foreground fixture turn settled this exact owner message".into(),
                classified_at_ms: at_ms + 6,
            })
            .expect("settle concurrent foreground owner turn");
        self.model_turns += 1;
    }

    fn apply_background(&mut self, activity: ConcurrentActivity, at_ms: i64, phase_cycles: usize) {
        let previous_owner_interaction_at_ms = self
            .platform
            .memory()
            .latest_owner_message(
                self.scope
                    .conversation_id
                    .expect("concurrent conversation identity"),
            )
            .expect("latest owner interaction for concurrent background turn")
            .occurred_at_ms;
        let tool_ordinal = activity.phase * phase_cycles * 2 + activity.ordinal * 2 + 1;
        let settings = model_settings(&self.catalog, tool_ordinal, at_ms + 1);
        self.tools_exercised
            .insert(settings.selected_tools[0].clone());
        let queued = self
            .platform
            .queue_background_model_turn(
                &CumulativeBackgroundContextRequest {
                    task_id: self.task_id,
                    node_id: self.node_id,
                    continuation: self.continuation.clone(),
                    continuation_evidence_sha256: self.continuation_sha256,
                    observed_utc_ms: at_ms,
                    owner_iana_zone: "America/Phoenix".into(),
                    session_started_at_ms: T0,
                    previous_owner_interaction_at_ms: Some(previous_owner_interaction_at_ms),
                    context_window_tokens: 8_192,
                    reserved_output_tokens: 512,
                    recent_tool_exchanges: Vec::new(),
                    additional_items: vec![ContextItem::new(
                        format!(
                            "concurrent-background-{}-{}",
                            activity.phase, activity.ordinal
                        ),
                        ContextItemClass::CurrentEvidence,
                        format!("CURRENT_EVIDENCE: {}", activity.payload_sha256),
                        vec![format!(
                            "concurrent:{STRESS_SEED:x}:background:{}:{}",
                            activity.phase, activity.ordinal
                        )],
                    )],
                },
                &settings,
                &self.catalog,
                count_messages,
            )
            .expect("queue concurrent background turn");
        let dispatch = dispatch_request(&queued, &settings, self.readiness_sha256, at_ms + 2);
        complete_turn(
            &mut self.platform,
            &queued,
            &settings,
            &dispatch,
            self.cleanup_sha256,
        );
        self.model_turns += 1;
    }

    fn apply_memory(&mut self, activity: ConcurrentActivity, at_ms: i64) {
        let source_key = IdempotencyKey::new();
        let source_followup = self
            .platform
            .ingest_owner_followup(&OwnerFollowupRequest {
                idempotency_key: source_key,
                task_id: self.task_id,
                owner_prompt: format!(
                    "Remember concurrent memory phase {} item {:04} as an exact owner fact.",
                    activity.phase, activity.ordinal
                ),
                owner_iana_zone: "America/Phoenix".into(),
                session_started_at_ms: T0,
                prompt_occurred_at_ms: at_ms,
                received_at_ms: at_ms + 1,
            })
            .expect("ingest concurrent memory source");
        self.platform
            .classify_owner_followup(&OwnerFollowupClassificationRequest {
                idempotency_key: source_key,
                expected_followup_evidence_sha256: source_followup.evidence_sha256,
                kind: OwnerFollowupDispositionKind::Control,
                rationale: "this exact owner message authorizes its concurrent memory fact".into(),
                classified_at_ms: at_ms + 2,
            })
            .expect("authorize concurrent memory source");
        let source_message = self
            .platform
            .memory()
            .message(source_followup.followup.message_id)
            .expect("load concurrent memory source");
        let memory_id = MemoryId::new();
        let term = format!("concurrentbeacon{}{:04}", activity.phase, activity.ordinal);
        let draft = memory_draft(
            memory_id,
            &self.scope,
            &self.applicability,
            RecordSource {
                source_type: SourceType::OwnerMessage,
                source_id: source_message.message_id.to_string(),
                source_sha256: source_message.integrity_sha256,
                provenance: "exact concurrent owner memory control".into(),
            },
            format!(
                "{term} is the exact concurrent memory payload {}.",
                activity.payload_sha256
            ),
            at_ms + 3,
        );
        self.platform
            .remember_owner_memory(&draft, EventId::new())
            .expect("retain concurrent memory activity");
        let hits = retrieve_term(
            self.platform.memory(),
            &self.scope,
            &self.applicability,
            &term,
            at_ms + 4,
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].stable_id, memory_id.to_string());
        self.memory_terms.push(term);
    }

    fn apply_checkpoint(&mut self, activity: ConcurrentActivity, at_ms: i64) {
        let active = self
            .platform
            .memory()
            .active_goal_plan(self.task_id)
            .expect("active plan for concurrent checkpoint");
        let previous = self.capsule.as_ref();
        let workspace_revision = format!("concurrent-plan-r{}", active.plan.revision);
        let capsule = self
            .platform
            .save_capsule(&CapsuleDraft {
                capsule_id: CapsuleId::new(),
                scope: self.scope.clone(),
                conversation_id: active.goal.conversation_id,
                task_state: ActiveTaskState {
                    task_id: self.task_id,
                    goal_id: active.goal.goal_id,
                    immutable_goal: active.goal.immutable_objective.clone(),
                    active_plan_id: active.plan.plan_id,
                    plan_revision: active.plan.revision,
                    accepted_steps: vec![format!(
                        "checkpointed concurrent phase {} item {:04}",
                        activity.phase, activity.ordinal
                    )],
                    pending_steps: vec!["continue concurrent qualification".into()],
                    workspace_revision,
                    important_files: Vec::new(),
                    evidence: vec![EvidenceReference {
                        evidence_id: "concurrent-continuation".into(),
                        sha256: self.continuation_sha256,
                        bytes: u64::try_from(self.continuation.len())
                            .expect("concurrent continuation byte count"),
                    }],
                    failed_checks: Vec::new(),
                    unresolved_actions: Vec::new(),
                    open_drafts: Vec::new(),
                    background_processes: Vec::new(),
                    remaining_budgets: BTreeMap::from([("events".into(), 1)]),
                },
                expected_previous_capsule: previous.map(|value| value.capsule_id),
                expected_previous_workspace_revision: previous
                    .map(|value| value.task_state.workspace_revision.clone()),
                created_at_ms: at_ms,
            })
            .expect("save concurrent capsule");
        let lease = self
            .platform
            .memory()
            .worker_lease_head(self.task_id, WorkerLane::Background)
            .expect("background lease for concurrent checkpoint");
        self.platform
            .commit_worker_checkpoint(&WorkerCheckpointCommit {
                event_id: EventId::new(),
                checkpoint: WorkerCheckpointDraft {
                    checkpoint_id: CheckpointId::new(),
                    lease_id: self.background_lease_id,
                    worker_id: self.worker_id,
                    task_id: self.task_id,
                    lane: WorkerLane::Background,
                    generation: lease.generation,
                    expected_transition_count: lease.transition_count,
                    plan_id: active.plan.plan_id,
                    plan_revision: active.plan.revision,
                    plan_integrity_sha256: active.plan.integrity_sha256,
                    capsule_id: capsule.capsule_id,
                    capsule_integrity_sha256: capsule.integrity_sha256,
                    expected_previous_checkpoint_id: lease.last_checkpoint_id,
                    expected_previous_checkpoint_sha256: lease.last_checkpoint_sha256,
                    current_action_attempt_id: None,
                    open_external_handles: Vec::new(),
                    remaining_budgets: BTreeMap::from([("events".into(), 1)]),
                    created_at_ms: at_ms + 1,
                },
            })
            .expect("commit concurrent worker checkpoint");
        self.capsule = Some(capsule);
        self.checkpoints += 1;
    }

    #[allow(clippy::too_many_lines)]
    fn revise_plan(&mut self, at_ms: i64) {
        let before = self
            .platform
            .memory()
            .active_goal_plan(self.task_id)
            .expect("active plan before concurrent revision");
        let old_background = self
            .platform
            .memory()
            .worker_lease_head(self.task_id, WorkerLane::Background)
            .expect("old concurrent background lease");
        let old_foreground = self
            .platform
            .memory()
            .worker_lease_head(self.task_id, WorkerLane::Foreground)
            .expect("old concurrent foreground lease");
        let source_key = IdempotencyKey::new();
        let source = self
            .platform
            .ingest_owner_followup(&OwnerFollowupRequest {
                idempotency_key: source_key,
                task_id: self.task_id,
                owner_prompt:
                    "Propose the second concurrent phase without changing the universal goal."
                        .into(),
                owner_iana_zone: "America/Phoenix".into(),
                session_started_at_ms: T0,
                prompt_occurred_at_ms: at_ms,
                received_at_ms: at_ms + 1,
            })
            .expect("ingest concurrent revision source");
        let classification = self
            .platform
            .classify_owner_followup(&OwnerFollowupClassificationRequest {
                idempotency_key: source_key,
                expected_followup_evidence_sha256: source.evidence_sha256,
                kind: OwnerFollowupDispositionKind::ProposeGoalRevision,
                rationale: "retain an exact separately approved concurrent phase".into(),
                classified_at_ms: at_ms + 2,
            })
            .expect("classify concurrent revision source");
        let mut nodes = before.plan.nodes.clone();
        nodes.push(PlanNodeDefinition {
            node_id: PlanNodeId::new(),
            parent_node_id: None,
            dependencies: vec![self.node_id],
            kind: PlanNodeKind::Step,
            objective: "Reconcile the second concurrent qualification phase.".into(),
            editable_scope: vec!["stress-state".into()],
            expected_artifacts: vec!["concurrent-memory-evidence".into()],
            verification_keys: vec!["concurrent-restart-exact".into()],
            capability_requirements: vec!["memory.read".into()],
            tool_focus: Some(PlanToolFocus {
                preferred_tools: vec!["project.map".into()],
                allow_additional_tool_requests: true,
                reason: "Keep every admitted tool available in phase two.".into(),
            }),
            resource_requirements: vec!["cpu".into()],
            attempt_limit: 4,
            completion_audit_required: true,
        });
        let revision_key = IdempotencyKey::new();
        let proposal = self
            .platform
            .propose_owner_plan_revision(&OwnerPlanRevisionProposalRequest {
                idempotency_key: revision_key,
                task_id: self.task_id,
                source_followup_idempotency_key: source_key,
                expected_source_followup_evidence_sha256: source.evidence_sha256,
                expected_source_classification_evidence_sha256: classification.evidence_sha256,
                reason: "Add a materially distinct second concurrent qualification phase.".into(),
                budgets: before.plan.budgets.clone(),
                nodes,
                proposed_at_ms: at_ms + 3,
            })
            .expect("retain concurrent successor plan");
        let decision = self
            .platform
            .decide_owner_plan_revision(&OwnerPlanRevisionDecisionRequest {
                idempotency_key: revision_key,
                expected_proposal_evidence_sha256: proposal.evidence_sha256,
                decision: OwnerPlanRevisionDecisionKind::Approve,
                owner_iana_zone: "America/Phoenix".into(),
                session_started_at_ms: T0,
                decided_at_ms: at_ms + 4,
            })
            .expect("approve concurrent successor plan");
        let active = self
            .platform
            .memory()
            .active_goal_plan(self.task_id)
            .expect("active concurrent successor plan");
        assert_eq!(active.goal, before.goal);
        assert_eq!(active.plan.revision, before.plan.revision + 1);
        assert_eq!(
            decision
                .settlement
                .amendment
                .as_ref()
                .expect("concurrent plan amendment")
                .plan,
            active.plan
        );

        for (lane, lease_id, old, offset) in [
            (
                WorkerLane::Background,
                self.background_lease_id,
                old_background,
                0_i64,
            ),
            (
                WorkerLane::Foreground,
                self.foreground_lease_id,
                old_foreground,
                1_i64,
            ),
        ] {
            assert!(matches!(
                self.platform.renew_worker_lease(&WorkerLeaseRenewal {
                    event_id: EventId::new(),
                    lease_id,
                    worker_id: self.worker_id,
                    task_id: self.task_id,
                    lane,
                    generation: old.generation,
                    expected_transition_count: old.transition_count,
                    occurred_at_ms: at_ms + 5 + offset,
                    expires_at_ms: at_ms + 1_000_000,
                }),
                Err(CumulativePlatformError::Memory(
                    MemoryStoreError::StaleRevision
                ))
            ));
            let released = self
                .platform
                .release_worker_lease(&WorkerLeaseRelease {
                    event_id: EventId::new(),
                    lease_id,
                    worker_id: self.worker_id,
                    task_id: self.task_id,
                    lane,
                    generation: old.generation,
                    expected_transition_count: old.transition_count,
                    occurred_at_ms: at_ms + 7 + offset,
                    reconciliation: Vec::new(),
                    rationale: "owner-approved concurrent phase superseded this lease".into(),
                })
                .expect("release superseded concurrent lease");
            let successor_lease_id = WorkerLeaseId::new();
            self.platform
                .claim_worker_lease(&WorkerLeaseClaim {
                    event_id: EventId::new(),
                    expiry_event_id: None,
                    lease_id: successor_lease_id,
                    worker_id: self.worker_id,
                    task_id: self.task_id,
                    lane,
                    plan_id: active.plan.plan_id,
                    plan_revision: active.plan.revision,
                    plan_integrity_sha256: active.plan.integrity_sha256,
                    expected_generation: released.head.generation,
                    claimed_at_ms: at_ms + 9 + offset,
                    expires_at_ms: at_ms + 1_000_000,
                    hard_deadline_at_ms: at_ms + 2_000_000,
                    reconciliation: Vec::new(),
                })
                .expect("claim successor concurrent lease");
            match lane {
                WorkerLane::Background => self.background_lease_id = successor_lease_id,
                WorkerLane::Foreground => self.foreground_lease_id = successor_lease_id,
            }
        }
    }
}

fn concurrent_payload_digest(
    kind: ConcurrentActivityKind,
    phase: usize,
    ordinal: usize,
) -> Sha256Digest {
    let mut digest = Sha256Digest::hash(
        format!("{STRESS_SEED:016x}:{}:{phase}:{ordinal}", kind.label()).as_bytes(),
    );
    for round in 0_u64..256 {
        let mut block = [0_u8; 40];
        block[..32].copy_from_slice(digest.as_bytes());
        block[32..].copy_from_slice(&round.to_le_bytes());
        digest = Sha256Digest::hash(&block);
    }
    digest
}

#[derive(Clone)]
struct ConcurrentProducerHarness {
    phase_cycles: usize,
    sender: SyncSender<ConcurrentActivity>,
    start: Arc<Barrier>,
    overlap: Arc<Barrier>,
    phase_done: Arc<Barrier>,
    phase_resume: Arc<Barrier>,
    active: Arc<AtomicUsize>,
    maximum_active: Arc<AtomicUsize>,
}

fn spawn_activity_producer(
    kind: ConcurrentActivityKind,
    harness: ConcurrentProducerHarness,
) -> thread::JoinHandle<()> {
    thread::Builder::new()
        .name(format!("gate3-{}", kind.label()))
        .spawn(move || {
            harness.start.wait();
            for phase in 0..2 {
                let now_active = harness.active.fetch_add(1, Ordering::SeqCst) + 1;
                harness
                    .maximum_active
                    .fetch_max(now_active, Ordering::SeqCst);
                harness.overlap.wait();
                for ordinal in 0..harness.phase_cycles {
                    harness
                        .sender
                        .send(ConcurrentActivity {
                            kind,
                            phase,
                            ordinal,
                            payload_sha256: concurrent_payload_digest(kind, phase, ordinal),
                        })
                        .expect("send concurrent activity to controller");
                }
                harness.active.fetch_sub(1, Ordering::SeqCst);
                harness.phase_done.wait();
                harness.phase_resume.wait();
            }
        })
        .expect("spawn concurrent activity producer")
}

struct ConcurrentReceiveAudit {
    logical_ms: i64,
    schedule: Vec<ConcurrentScheduleEntry>,
    seen: BTreeSet<(ConcurrentActivityKind, usize, usize)>,
    last_ordinals: BTreeMap<(ConcurrentActivityKind, usize), usize>,
    event_latencies: Vec<u128>,
}

fn receive_concurrent_phase(
    receiver: &Receiver<ConcurrentActivity>,
    state: &mut ConcurrentLoadState,
    phase: usize,
    phase_cycles: usize,
    audit: &mut ConcurrentReceiveAudit,
) {
    let expected = ConcurrentActivityKind::ALL.len() * phase_cycles;
    for _ in 0..expected {
        let activity = receiver.recv().expect("receive concurrent activity");
        assert_eq!(activity.phase, phase);
        assert_eq!(
            activity.payload_sha256,
            concurrent_payload_digest(activity.kind, activity.phase, activity.ordinal)
        );
        assert!(
            audit
                .seen
                .insert((activity.kind, activity.phase, activity.ordinal))
        );
        match audit
            .last_ordinals
            .insert((activity.kind, phase), activity.ordinal)
        {
            None => assert_eq!(activity.ordinal, 0),
            Some(previous) => assert_eq!(activity.ordinal, previous + 1),
        }
        let started = Instant::now();
        state.apply(activity, audit.logical_ms, phase_cycles);
        audit.event_latencies.push(started.elapsed().as_micros());
        audit.schedule.push(ConcurrentScheduleEntry {
            sequence: audit.schedule.len(),
            applied_at_ms: audit.logical_ms,
            activity,
        });
        audit.logical_ms += 20;
    }
}

#[test]
#[ignore = "explicit CPU-only real concurrent cumulative memory gate"]
#[allow(clippy::too_many_lines)]
fn concurrent_cumulative_activity_revises_live_plan_and_reconciles_exactly() {
    const DEFAULT_PHASE_CYCLES: usize = 24;
    let phase_cycles = std::env::var("LOCAL_AI_MEMORY_CONCURRENCY_CYCLES")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(DEFAULT_PHASE_CYCLES);
    assert!((12..=128).contains(&phase_cycles));
    let started = Instant::now();
    let root = tempfile::tempdir().expect("fresh concurrent stress root");
    let config = config(root.path().join("state"));
    let task_key = IdempotencyKey::new();
    let request = proposal_request(task_key);
    let mut platform = CumulativePlatform::open(&config, T0).expect("open concurrent platform");
    let proposed = platform
        .propose_owner_task(&request)
        .expect("propose concurrent goal");
    let approved = platform
        .decide_owner_task(&OwnerTaskDecisionRequest {
            idempotency_key: task_key,
            expected_proposal_evidence_sha256: proposed.evidence_sha256,
            decision: OwnerTaskDecisionKind::Approve,
            decided_at_ms: T0 + 3,
        })
        .expect("approve concurrent goal");
    let initial = approved
        .settlement
        .start
        .as_ref()
        .expect("concurrent task start")
        .start
        .clone();
    let node_id = approved
        .settlement
        .start
        .as_ref()
        .expect("concurrent node bindings")
        .node_bindings
        .by_label["stress-memory"];
    let worker_id = WorkerId::new();
    platform
        .register_worker(&WorkerRegistrationDraft {
            worker_id,
            controller_instance: "gate3-concurrent-controller-seed-5eed5eed".into(),
            executable_sha256: Sha256Digest::hash(b"gate3-concurrent-controller-v1"),
            host_boot_sha256: Sha256Digest::hash(b"gate3-concurrent-host-boot-v1"),
            registered_at_ms: T0 + 4,
        })
        .expect("register concurrent worker");
    let background_lease_id = WorkerLeaseId::new();
    let foreground_lease_id = WorkerLeaseId::new();
    for (lane, lease_id, at_ms) in [
        (WorkerLane::Background, background_lease_id, T0 + 5),
        (WorkerLane::Foreground, foreground_lease_id, T0 + 6),
    ] {
        platform
            .claim_worker_lease(&WorkerLeaseClaim {
                event_id: EventId::new(),
                expiry_event_id: None,
                lease_id,
                worker_id,
                task_id: proposed.proposal.task_id,
                lane,
                plan_id: initial.plan.plan_id,
                plan_revision: initial.plan.revision,
                plan_integrity_sha256: initial.plan.integrity_sha256,
                expected_generation: 0,
                claimed_at_ms: at_ms,
                expires_at_ms: T0 + 1_800_000,
                hard_deadline_at_ms: T0 + 20_000_000,
                reconciliation: Vec::new(),
            })
            .expect("claim initial concurrent worker lease");
    }
    let catalog = complete_catalog(T0 + 7);
    let readiness_sha256 = platform
        .evidence()
        .put_bytes(b"CPU-only concurrent adapter ready; no inference runtime")
        .expect("retain concurrent readiness")
        .sha256;
    let cleanup_sha256 = platform
        .evidence()
        .put_bytes(b"CPU-only concurrent adapter has no external runtime resources")
        .expect("retain concurrent cleanup")
        .sha256;
    let continuation = "Continue the approved concurrent memory qualification.".to_owned();
    let continuation_sha256 = platform
        .evidence()
        .put_bytes(continuation.as_bytes())
        .expect("retain concurrent continuation")
        .sha256;
    let scope = ContextScope {
        owner_id: platform.owner_authority().owner_id,
        profile_id: request.profile_id,
        project_id: request.project_id,
        conversation_id: Some(proposed.proposal.conversation_id),
    };
    let applicability = ClaimApplicability {
        task_id: Some(proposed.proposal.task_id),
        branch_id: Some(proposed.proposal.initial_branch_id),
        workspace_revision: Some("concurrent-platform-r1".into()),
    };
    let mut state = ConcurrentLoadState {
        platform,
        catalog,
        task_id: proposed.proposal.task_id,
        node_id,
        worker_id,
        background_lease_id,
        foreground_lease_id,
        scope,
        applicability,
        continuation,
        continuation_sha256,
        readiness_sha256,
        cleanup_sha256,
        capsule: None,
        tools_exercised: BTreeSet::new(),
        memory_terms: Vec::new(),
        model_turns: 0,
        checkpoints: 0,
    };

    let (sender, receiver) = sync_channel(ConcurrentActivityKind::ALL.len() * 2);
    let start_barrier = Arc::new(Barrier::new(ConcurrentActivityKind::ALL.len() + 1));
    let overlap_barrier = Arc::new(Barrier::new(ConcurrentActivityKind::ALL.len()));
    let phase_done = Arc::new(Barrier::new(ConcurrentActivityKind::ALL.len() + 1));
    let phase_resume = Arc::new(Barrier::new(ConcurrentActivityKind::ALL.len() + 1));
    let active = Arc::new(AtomicUsize::new(0));
    let maximum_active = Arc::new(AtomicUsize::new(0));
    let producer_harness = ConcurrentProducerHarness {
        phase_cycles,
        sender,
        start: Arc::clone(&start_barrier),
        overlap: Arc::clone(&overlap_barrier),
        phase_done: Arc::clone(&phase_done),
        phase_resume: Arc::clone(&phase_resume),
        active: Arc::clone(&active),
        maximum_active: Arc::clone(&maximum_active),
    };
    let handles = ConcurrentActivityKind::ALL
        .into_iter()
        .map(|kind| spawn_activity_producer(kind, producer_harness.clone()))
        .collect::<Vec<_>>();
    drop(producer_harness);
    start_barrier.wait();

    let capacity = ConcurrentActivityKind::ALL.len() * phase_cycles * 2;
    let mut audit = ConcurrentReceiveAudit {
        logical_ms: T0 + 1_000,
        schedule: Vec::with_capacity(capacity),
        seen: BTreeSet::new(),
        last_ordinals: BTreeMap::new(),
        event_latencies: Vec::with_capacity(capacity),
    };
    for phase in 0..2 {
        receive_concurrent_phase(&receiver, &mut state, phase, phase_cycles, &mut audit);
        phase_done.wait();
        if phase == 0 {
            state.revise_plan(audit.logical_ms);
            audit.logical_ms += 20;
        }
        phase_resume.wait();
    }
    for handle in handles {
        handle.join().expect("join concurrent activity producer");
    }
    assert_eq!(active.load(Ordering::SeqCst), 0);
    assert_eq!(
        maximum_active.load(Ordering::SeqCst),
        ConcurrentActivityKind::ALL.len()
    );
    assert_eq!(
        audit.schedule.len(),
        ConcurrentActivityKind::ALL.len() * phase_cycles * 2
    );
    assert_eq!(audit.seen.len(), audit.schedule.len());
    assert_eq!(state.memory_terms.len(), phase_cycles * 2);
    assert_eq!(state.checkpoints, phase_cycles * 2);
    assert_eq!(state.model_turns, phase_cycles * 4);
    assert_eq!(
        state.tools_exercised.len(),
        state.catalog.receipt().tool_count
    );

    let active_plan = state
        .platform
        .memory()
        .active_goal_plan(state.task_id)
        .expect("final concurrent active plan");
    assert_eq!(active_plan.goal, initial.goal);
    assert_eq!(active_plan.plan.revision, 2);
    assert_eq!(
        state
            .platform
            .memory()
            .durable_plan_revision(initial.plan.plan_id, 1)
            .expect("concurrent historical plan"),
        initial.plan
    );
    for term in &state.memory_terms {
        assert_eq!(
            retrieve_term(
                state.platform.memory(),
                &state.scope,
                &state.applicability,
                term,
                audit.logical_ms,
            )
            .len(),
            1
        );
    }
    let foreign_scope = ContextScope {
        owner_id: local_ai_core::OwnerId::new(),
        profile_id: None,
        project_id: None,
        conversation_id: None,
    };
    assert!(
        retrieve_term(
            state.platform.memory(),
            &foreign_scope,
            &ClaimApplicability::default(),
            &state.memory_terms[0],
            audit.logical_ms,
        )
        .is_empty()
    );

    let schedule_bytes =
        serde_json::to_vec(&audit.schedule).expect("serialize concurrent schedule");
    let schedule_evidence = state
        .platform
        .evidence()
        .put_bytes(&schedule_bytes)
        .expect("retain exact concurrent schedule");
    let before = state
        .platform
        .verify()
        .expect("verify concurrent platform before restart");
    assert_eq!(before.owner_plan_revisions.proposals, 1);
    assert_eq!(before.owner_plan_revisions.approved, 1);
    assert_eq!(before.owner_plan_revisions.pending, 0);
    assert_eq!(before.owner_followups.followups, phase_cycles * 6 + 1);
    assert_eq!(before.memory_logical_integrity.plan_revisions, 2);
    assert_eq!(
        before.memory_logical_integrity.worker_checkpoints,
        phase_cycles * 2
    );
    assert_eq!(
        before.memory_logical_integrity.model_turn_terminal_results,
        phase_cycles * 4
    );
    assert_eq!(
        before.memory_logical_integrity.memory_versions,
        phase_cycles * 2
    );
    let memory_terms = state.memory_terms.clone();
    let scope = state.scope.clone();
    let applicability = state.applicability.clone();
    let tools_exercised = state.tools_exercised.len();
    drop(state);

    let reopened = CumulativePlatform::open(&config, audit.logical_ms + 1)
        .expect("reopen concurrent cumulative platform");
    let after = reopened
        .verify()
        .expect("verify concurrent platform after restart");
    assert_eq!(
        serde_json::to_vec(&after).expect("serialize concurrent post-restart health"),
        serde_json::to_vec(&before).expect("serialize concurrent pre-restart health")
    );
    for term in &memory_terms {
        assert_eq!(
            retrieve_term(
                reopened.memory(),
                &scope,
                &applicability,
                term,
                audit.logical_ms + 2,
            )
            .len(),
            1
        );
    }
    let checkpoint = reopened
        .memory()
        .checkpoint_truncate()
        .expect("truncate concurrent WAL after reader gap");
    assert_eq!(checkpoint.log_frames, checkpoint.checkpointed_frames);
    let event_p50_micros = percentile_micros(&audit.event_latencies, 50);
    let event_p95_micros = percentile_micros(&audit.event_latencies, 95);
    let event_p99_micros = percentile_micros(&audit.event_latencies, 99);
    let total_state_bytes = tree_bytes(&config.state.directory);
    let peak_rss_bytes = peak_rss_bytes();
    assert!(event_p99_micros < 30_000_000);
    assert!(total_state_bytes < 1024 * 1024 * 1024);
    assert!(peak_rss_bytes < 2 * 1024 * 1024 * 1024);

    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "profile": "cumulative-real-concurrency-v1",
            "seed": format!("0x{STRESS_SEED:016x}"),
            "producer_threads": ConcurrentActivityKind::ALL.len(),
            "maximum_simultaneously_active_producers": maximum_active.load(Ordering::SeqCst),
            "phase_cycles": phase_cycles,
            "operation_schedule_entries": audit.schedule.len(),
            "operation_schedule_evidence_sha256": schedule_evidence.sha256,
            "operation_schedule_evidence_bytes": schedule_evidence.bytes,
            "operation_schedule": &audit.schedule,
            "owner_followups": before.owner_followups.followups,
            "plan_revisions": before.memory_logical_integrity.plan_revisions,
            "worker_checkpoints": before.memory_logical_integrity.worker_checkpoints,
            "model_turns": before.memory_logical_integrity.model_turn_terminal_results,
            "memories": before.memory_logical_integrity.memory_versions,
            "tools_exercised": tools_exercised,
            "logical_state_sha256": after.memory_logical_integrity.logical_state_sha256,
            "event_latency_micros": {
                "p50": event_p50_micros,
                "p95": event_p95_micros,
                "p99": event_p99_micros,
            },
            "peak_rss_bytes": peak_rss_bytes,
            "total_state_bytes": total_state_bytes,
            "elapsed_millis": started.elapsed().as_millis(),
            "restart_exact": true,
            "foreign_owner_retrieval_empty": true,
            "stale_revision_renewals_rejected": 2,
            "gpu_used": false,
            "network_used": false,
        }))
        .expect("serialize concurrent stress report")
    );
}
