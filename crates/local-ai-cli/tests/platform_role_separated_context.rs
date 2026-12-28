#![cfg(target_os = "linux")]

use local_ai_cli::cumulative_catalog::{
    CumulativeToolCatalog, CumulativeToolCatalogPolicy, CumulativeToolFamilyRegistration,
    build_cumulative_tool_catalog,
};
use local_ai_cli::cumulative_project_resume::CumulativeProjectResumeCheckpointDraft;
use local_ai_cli::platform::{
    CumulativeAttachedOwnerFollowupRequest, CumulativeBackgroundContextRequest,
    CumulativeForegroundContextRequest, CumulativeHostedModelExecutionRequest,
    CumulativeModelDispatchRequest, CumulativeModelTurnSettings, CumulativePlatform,
    CumulativePlatformError, CumulativeProjectResumeAttachmentRequest,
};
use local_ai_core::{
    CapabilityName, CheckpointId, ContentPart, ControllerConfig, CredentialHandleId, EgressPolicy,
    EventId, FinishReason, IdempotencyKey, InferenceMode, JobId, Locality, ModelAdapter,
    ModelIdentity, ModelMessage, ModelRequest, ModelRequestPreflight, ModelResponse, ModelRole,
    NotificationId, OperationConfig, PlatformConfig, ProfileId, ProjectId, ReasoningEffort,
    SamplingParameters, Sha256Digest, StateConfig, TokenUsage, ToolSchemaLimits, WorkbenchId,
    WorkerId, WorkerLeaseId,
};
use local_ai_memory::{
    ContextItem, ContextItemClass, DeliveryProfileSelection, ModelDeliveryProfile,
    ModelRuntimeDisposition, ModelTurnOutcome, ModelTurnStatus, ModelTurnTerminalResultDraft,
    ModelTurnTerminalSettlement, PlanNodeKind, PlanToolFocus, WorkerLane, WorkerLeaseClaim,
    WorkerRegistrationDraft,
};
use local_ai_model::{
    OPENROUTER_ADAPTER, OPENROUTER_CREDENTIAL_FIELD, OPENROUTER_OPERATION, OpenRouterAdapter,
    OpenRouterCatalogAttestation, OpenRouterCatalogReasoning, OpenRouterContentScope,
    OpenRouterHttpResponse, OpenRouterPrivacyMode, OpenRouterProfile, OpenRouterReasoningProfile,
    OpenRouterTransport, OpenRouterTransportError, OpenRouterTransportLimits,
    UreqOpenRouterTransport, attest_openrouter_catalogs, openrouter_request_sha256,
    remote_weight_artifact_unknown_sha256,
};
use local_ai_tools::{
    AgentGoalPlanProposal, AgentPlanNodeProposal, EffectClass, OwnerFollowupClassificationRequest,
    OwnerFollowupDispositionKind, OwnerFollowupError, OwnerFollowupRequest, OwnerTaskDecisionKind,
    OwnerTaskDecisionRequest, OwnerTaskProposalRequest, QualificationState, ToolDescriptor,
    ToolHealth, ToolHealthState, ToolName, ToolRegistration, ToolResourceCost, ToolVersion,
};
use local_ai_vault::{
    CredentialMaterial, CredentialVault, OwnerPrivateFileMasterKeyProvider, SecretValue,
    VaultMasterKey,
};
use rusqlite::Connection;
use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
    fs,
    path::PathBuf,
    process::Command,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const T0: i64 = 1_788_832_800_000;

#[path = "platform_role_separated_context/tool_history.rs"]
mod tool_history;

#[path = "platform_role_separated_context/memory_maintenance.rs"]
mod memory_maintenance;

const OWNER_PROMPT: &str =
    "Keep working while I am away; this exact owner message must not become the durable goal.";
const PLATFORM_GOAL: &str =
    "Qualify the complete cumulative platform and retain every accepted capability.";
const CONTINUATION: &str =
    "Resume the current qualification step from checkpoint 7 without changing the platform goal.";
const FOLLOWUP_ONE: &str =
    "I have a new idea: propose a stronger goal revision, but do not change the current goal yet.";
const FOLLOWUP_TWO: &str = "Status check: keep the current goal and explain the latest evidence.";

struct ExactPreflightAdapter {
    identity: ModelIdentity,
    calls: usize,
    panic_on_call: bool,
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
        assert!(
            !self.panic_on_call,
            "dispatch replay must not preflight again"
        );
        self.calls += 1;
        Ok(Some(ModelRequestPreflight {
            input_tokens: u64::from(count_messages(&request.messages).unwrap()),
            counter_identity: "fixture-runtime:r1:exact-request-counter".into(),
        }))
    }

    fn infer(
        &mut self,
        _request: &ModelRequest,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelResponse, Self::Error> {
        panic!("dispatch admission must not start inference")
    }
}

const HOSTED_MODEL: &str = "qwen/qwen3-platform-fixture";
const HOSTED_CANONICAL_MODEL: &str = "qwen/qwen3-platform-fixture-20260909";
const HOSTED_PROVIDER: &str = "FixtureCloud";
const HOSTED_API_KEY: &[u8] = b"sk-or-v1-full-platform-fixture-abcdefghijklmnopqrstuvwxyz012345";

#[derive(Clone)]
struct HostedFixtureTransport {
    state: Arc<Mutex<HostedFixtureTransportState>>,
}

struct HostedFixtureTransportState {
    response: Option<Result<OpenRouterHttpResponse, OpenRouterTransportError>>,
    calls: usize,
}

impl HostedFixtureTransport {
    fn responding(response: OpenRouterHttpResponse) -> Self {
        Self {
            state: Arc::new(Mutex::new(HostedFixtureTransportState {
                response: Some(Ok(response)),
                calls: 0,
            })),
        }
    }

    fn calls(&self) -> usize {
        self.state.lock().expect("hosted fixture state").calls
    }
}

impl OpenRouterTransport for HostedFixtureTransport {
    fn post_chat_completion(
        &self,
        credential: &SecretValue,
        request_body: &[u8],
        limits: OpenRouterTransportLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<OpenRouterHttpResponse, OpenRouterTransportError> {
        assert!(!cancelled());
        assert_eq!(credential.expose(), HOSTED_API_KEY);
        assert!(!request_body.is_empty());
        assert!(request_body.len() <= limits.max_request_bytes);
        let mut state = self.state.lock().expect("hosted fixture state");
        state.calls += 1;
        state
            .response
            .take()
            .expect("one configured fixture response")
    }
}

fn wall_clock_ms() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time after epoch")
            .as_millis(),
    )
    .expect("bounded wall clock")
}

fn hosted_identity() -> ModelIdentity {
    ModelIdentity {
        model: HOSTED_MODEL.into(),
        model_revision: HOSTED_CANONICAL_MODEL.into(),
        artifact_sha256: remote_weight_artifact_unknown_sha256(),
        quantization: "remote-provider-managed-unknown".into(),
        runtime: "openrouter".into(),
        runtime_revision: "chat-completions-v1".into(),
        hardware_profile: "remote:fixture-cloud:unknown".into(),
        inference_mode: InferenceMode::HostOffload,
        locality: Locality::Remote,
        egress_policy: EgressPolicy::OwnerAuthorizedSession,
        multimodal_enabled: false,
    }
}

fn hosted_profile(session_id: local_ai_core::SessionId) -> OpenRouterProfile {
    OpenRouterProfile {
        identity: hosted_identity(),
        authorized_session_id: session_id,
        content_scope: OpenRouterContentScope::OwnerAuthorizedPrivate,
        privacy_mode: OpenRouterPrivacyMode::StrictZdr,
        model_id: HOSTED_MODEL.into(),
        accepted_response_models: BTreeSet::from([
            HOSTED_MODEL.into(),
            HOSTED_CANONICAL_MODEL.into(),
        ]),
        upstream_provider: HOSTED_PROVIDER.into(),
        catalog: OpenRouterCatalogAttestation {
            captured_at_ms: wall_clock_ms(),
            model_catalog_sha256: Sha256Digest::hash(b"hosted fixture model catalog"),
            endpoint_catalog_sha256: Sha256Digest::hash(b"hosted fixture endpoint catalog"),
            zdr_catalog_sha256: Sha256Digest::hash(b"hosted fixture ZDR catalog"),
            model_id: HOSTED_MODEL.into(),
            canonical_model: HOSTED_CANONICAL_MODEL.into(),
            upstream_provider: HOSTED_PROVIDER.into(),
            endpoint_name: "FixtureCloud | exact synthetic endpoint".into(),
            provider_tag: "fixture-cloud".into(),
            context_length: 32_768,
            max_completion_tokens: 4_096,
            quantization: "unknown".into(),
            prompt_nano_usd_per_token: 1,
            completion_nano_usd_per_token: 2,
            supported_parameters: BTreeSet::from([
                "max_tokens".into(),
                "reasoning".into(),
                "temperature".into(),
                "top_p".into(),
            ]),
            reasoning: OpenRouterCatalogReasoning {
                supported_efforts: Some(BTreeSet::from(["low".into()])),
                supports_token_budget: false,
                mandatory: false,
                default_enabled: false,
            },
            tool_choice_modes: BTreeSet::new(),
            zdr: true,
            status: 0,
        },
        catalog_max_age: Duration::from_hours(1),
        context_size: 32_768,
        reasoning: OpenRouterReasoningProfile {
            low: Some("low".into()),
            high: None,
            max: None,
            provider_default: None,
            supports_token_budget: false,
        },
        tools_enabled: false,
        structured_output_enabled: false,
        max_tools: 1,
        max_tool_calls: 1,
        max_output_bytes: 1024 * 1024,
        max_reasoning_bytes: 1024 * 1024,
        tool_schema_limits: ToolSchemaLimits::default(),
        transport_limits: OpenRouterTransportLimits {
            max_request_bytes: 2 * 1024 * 1024,
            max_response_bytes: 2 * 1024 * 1024,
            max_header_bytes: 64 * 1024,
            total_timeout: Duration::from_secs(90),
            connect_timeout: Duration::from_secs(10),
            response_timeout: Duration::from_mins(1),
            body_timeout: Duration::from_secs(20),
        },
        max_prompt_nano_usd_per_token: 1,
        max_completion_nano_usd_per_token: 2,
        max_request_nano_usd: 1_000,
        max_campaign_nano_usd: 3_000,
        authorized_public_request_sha256: BTreeSet::new(),
    }
}

fn hosted_response() -> OpenRouterHttpResponse {
    let body = serde_json::to_vec(&serde_json::json!({
        "id": "gen-full-platform-fixture",
        "model": HOSTED_MODEL,
        "provider": HOSTED_PROVIDER,
        "choices": [{
            "index": 0,
            "finish_reason": "stop",
            "message": {
                "role": "assistant",
                "content": "complete cumulative hosted fixture response",
                "reasoning": "The retained full-platform context is internally consistent.",
                "tool_calls": []
            }
        }],
        "usage": {
            "prompt_tokens": 100,
            "completion_tokens": 10,
            "total_tokens": 110,
            "cost": 0.000_000_250,
            "is_byok": false,
            "prompt_tokens_details": {"cached_tokens": 0},
            "completion_tokens_details": {"reasoning_tokens": 4},
            "cost_details": {"upstream_inference_cost": 0.000_000_200}
        }
    }))
    .expect("hosted fixture response");
    OpenRouterHttpResponse {
        status: 200,
        content_type: Some("application/json".into()),
        content_length: Some(body.len().to_string()),
        header_bytes: 256,
        body,
    }
}

fn hosted_over_budget_response() -> OpenRouterHttpResponse {
    let mut response = hosted_response();
    let mut body: serde_json::Value =
        serde_json::from_slice(&response.body).expect("parse hosted response");
    body["id"] = serde_json::json!("gen-full-platform-over-budget-fixture");
    body["usage"]["cost"] = serde_json::json!(0.000_001_250);
    body["usage"]["cost_details"]["upstream_inference_cost"] = serde_json::json!(0.000_001_200);
    response.body = serde_json::to_vec(&body).expect("encode hosted response");
    response.content_length = Some(response.body.len().to_string());
    response
}

fn hosted_vault() -> (tempfile::TempDir, CredentialVault, CredentialHandleId) {
    let root = tempfile::tempdir().expect("hosted vault root");
    let mut vault = CredentialVault::create_with_key(
        root.path().join("credentials.sqlite3"),
        VaultMasterKey::from_bytes([0x51; 32]),
    )
    .expect("hosted fixture vault");
    let material = CredentialMaterial::new(BTreeMap::from([(
        OPENROUTER_CREDENTIAL_FIELD.into(),
        SecretValue::new(HOSTED_API_KEY.to_vec()).expect("fixture secret"),
    )]))
    .expect("hosted fixture material");
    let now = wall_clock_ms();
    let record = vault
        .put("openrouter.ai", "hosted model inference", &material, now)
        .expect("fixture credential");
    let handle = vault
        .issue_handle(
            record.credential_id,
            OPENROUTER_ADAPTER,
            OPENROUTER_OPERATION,
            now,
            now + 60_000,
            1,
        )
        .expect("fixture credential handle");
    (root, vault, handle.handle_id)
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
        owner_prompt: OWNER_PROMPT.to_owned(),
        proposal: AgentGoalPlanProposal {
            immutable_objective: PLATFORM_GOAL.to_owned(),
            success_criteria: vec!["The role boundary survives restart.".to_owned()],
            constraints: vec!["Never replay the initial owner prompt as a new turn.".to_owned()],
            non_goals: vec!["Do not revise the goal during background work.".to_owned()],
            plan_reason: "Prove the cumulative background model boundary.".to_owned(),
            nodes: vec![AgentPlanNodeProposal {
                label: "compile-background-context".to_owned(),
                parent_label: None,
                dependency_labels: Vec::new(),
                kind: PlanNodeKind::Task,
                objective: "Compile a role-separated background model turn.".to_owned(),
                editable_scope: vec!["crates/local-ai-memory".to_owned()],
                expected_artifacts: vec!["role-separation-evidence".to_owned()],
                verification_keys: vec!["background-owner-prompt-absent".to_owned()],
                capability_requirements: vec!["memory.read".to_owned()],
                tool_focus: Some(PlanToolFocus {
                    preferred_tools: vec!["memory.read".to_owned()],
                    allow_additional_tool_requests: false,
                    reason: "The turn needs only retained controller state.".to_owned(),
                }),
                resource_requirements: vec!["cpu".to_owned()],
            }],
        },
        verifier_identity_sha256: Sha256Digest::hash(b"role-separation-verifier-v1"),
        owner_iana_zone: "America/Phoenix".to_owned(),
        session_started_at_ms: T0,
        prompt_occurred_at_ms: T0 + 1,
        proposed_at_ms: T0 + 2,
    }
}

#[allow(clippy::unnecessary_wraps)] // The production exact-counter trait is fallible.
fn count_messages(messages: &[ModelMessage]) -> Result<u32, Infallible> {
    Ok(u32::try_from(
        serde_json::to_vec(messages)
            .expect("serializable model messages")
            .len(),
    )
    .unwrap_or(u32::MAX))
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
            version: ToolVersion::parse("1.0.0").unwrap(),
            title: "Qualified fixture".into(),
            summary: "Qualified full-platform binding fixture.".into(),
            keywords: vec!["fixture".into()],
            effects: vec![EffectClass::ReadOnly],
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline,
            required_capabilities: vec![CapabilityName::parse("fixture.use").unwrap()],
            resource_cost: ToolResourceCost::default(),
            adapter_revision: "fixture-r1".into(),
            adapter_sha256: Sha256Digest::hash(b"fixture-adapter"),
            runtime_sha256: Some(Sha256Digest::hash(b"fixture-runtime")),
            health: ToolHealth {
                state: ToolHealthState::Available,
                checked_at_ms: at_ms,
                detail: "fixture available".into(),
            },
            qualification: QualificationState::Qualified,
            qualification_evidence_sha256: Some(Sha256Digest::hash(b"fixture-qualification")),
        },
        input_schema: serde_json::json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "additionalProperties": false
        }),
        output_schema: None,
    }
}

fn text(message: &ModelMessage) -> &str {
    let [ContentPart::Text(text)] = message.content.as_slice() else {
        panic!("expected exactly one text part")
    };
    text
}

fn run_cli(arguments: &[&str]) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_local-ai"))
        .args(arguments)
        .output()
        .expect("run shipped command");
    assert!(
        output.status.success(),
        "command {arguments:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("parse command JSON")
}

#[test]
#[allow(clippy::too_many_lines)]
fn attached_chat_routes_into_original_project_task_without_copying_history() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let config = config(parent.path().join("state"));
    let task_key = IdempotencyKey::new();
    let mut task_request = proposal_request(task_key);
    let project_id = task_request.project_id.expect("project-scoped fixture");
    let mut platform = CumulativePlatform::open(&config, T0).expect("open platform");
    let task = platform
        .propose_owner_task(&task_request)
        .expect("propose task");
    platform
        .decide_owner_task(&OwnerTaskDecisionRequest {
            idempotency_key: task_key,
            expected_proposal_evidence_sha256: task.evidence_sha256,
            decision: OwnerTaskDecisionKind::Approve,
            decided_at_ms: T0 + 3,
        })
        .expect("approve task");
    let active = platform
        .memory()
        .active_goal_plan(task.proposal.task_id)
        .expect("active task");
    let agent = platform
        .evidence()
        .put_bytes(b"settled project session for chat attachment")
        .expect("session evidence");
    let checkpoint = platform
        .project_resumes()
        .commit_checkpoint(
            platform.evidence(),
            &CumulativeProjectResumeCheckpointDraft {
                owner_id: active.goal.owner_id,
                project_id,
                workbench_id: WorkbenchId::new(),
                task_id: active.goal.task_id,
                source_conversation_id: active.goal.conversation_id,
                source_message_id: active.goal.source_message_id,
                plan_id: active.plan.plan_id,
                plan_revision: active.plan.revision,
                plan_integrity_sha256: active.plan.integrity_sha256,
                node_id: active.plan.nodes[0].node_id,
                node_attempt_count: 1,
                workspace_revision: "chat-attachment-fixture-v1".into(),
                workspace_state_sha256: Sha256Digest::hash(b"chat-attachment-workspace"),
                project_snapshot_sha256: Sha256Digest::hash(b"chat-attachment-snapshot"),
                project_workspace_revision: Sha256Digest::hash(
                    b"chat-attachment-project-workspace",
                ),
                agent_session_evidence_sha256: agent.sha256,
                agent_session_revision: 1,
                worker_checkpoint_id: CheckpointId::new(),
                worker_checkpoint_integrity_sha256: Sha256Digest::hash(b"chat-attachment-worker"),
                current_action_attempt_id: None,
                working_set_evidence_sha256: None,
                working_set_evidence_bytes: None,
                created_at_ms: T0 + 4,
            },
        )
        .expect("project checkpoint");

    task_request.idempotency_key = IdempotencyKey::new();
    task_request.owner_prompt = "Open a separate owner chat for the existing project.".into();
    task_request.proposed_at_ms = T0 + 5;
    task_request.prompt_occurred_at_ms = T0 + 5;
    let chat = platform
        .propose_owner_task(&task_request)
        .expect("create separate project chat");
    assert_ne!(chat.proposal.conversation_id, active.goal.conversation_id);
    let attachment = platform
        .attach_project_resume_checkpoint(&CumulativeProjectResumeAttachmentRequest {
            owner_id: active.goal.owner_id,
            idempotency_key: IdempotencyKey::new(),
            conversation_id: chat.proposal.conversation_id,
            checkpoint_id: checkpoint.checkpoint.checkpoint_id,
            expected_checkpoint_evidence_sha256: checkpoint.evidence_sha256,
            attached_at_ms: T0 + 6,
        })
        .expect("attach chat");
    let prompt = "Continue this exact project without rereading unchanged files.";
    let routed = platform
        .ingest_attached_owner_followup(&CumulativeAttachedOwnerFollowupRequest {
            conversation_id: chat.proposal.conversation_id,
            expected_attachment_evidence_sha256: attachment.evidence_sha256,
            followup: OwnerFollowupRequest {
                idempotency_key: IdempotencyKey::new(),
                task_id: active.goal.task_id,
                owner_prompt: prompt.into(),
                owner_iana_zone: "America/Phoenix".into(),
                session_started_at_ms: T0,
                prompt_occurred_at_ms: T0 + 7,
                received_at_ms: T0 + 7,
            },
        })
        .expect("route attached prompt");
    let retained = platform
        .memory()
        .message(routed.followup.followup.message_id)
        .expect("routed durable message");
    assert_eq!(retained.content, prompt);
    assert_eq!(retained.conversation_id, active.goal.conversation_id);
    assert_ne!(retained.conversation_id, chat.proposal.conversation_id);
    assert_eq!(routed.active_checkpoint, checkpoint.checkpoint);

    drop(platform);
    let reopened = CumulativePlatform::open(&config, T0 + 8).expect("cold reopen");
    assert_eq!(
        reopened
            .current_project_resume_attachment(chat.proposal.conversation_id)
            .expect("read attachment")
            .expect("attached chat")
            .attachment,
        attachment.attachment
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn ordinary_context_recalls_scoped_memory_capsule_and_compaction_across_restart() {
    use local_ai_core::{CapsuleId, CompactionBlockId, CompactionId, MemoryId};
    use local_ai_memory::{
        ActiveTaskState, CapsuleDraft, ClaimApplicability, CompactionBlockDraft,
        CompactionBlockKind, CompactionDraft, CompactionFidelity, ContextScope, MemoryAuthority,
        MemoryDraft, MemoryKind, MemoryScope, PlanNodeStatus, PlanNodeTransition, RecordSource,
        RetentionPolicy, SourceType,
    };
    let parent = tempfile::tempdir().expect("temporary parent");
    let config = config(parent.path().join("state"));
    let key = IdempotencyKey::new();
    let mut platform = CumulativePlatform::open(&config, T0).unwrap();
    let proposed = platform.propose_owner_task(&proposal_request(key)).unwrap();
    let approved = platform
        .decide_owner_task(&OwnerTaskDecisionRequest {
            idempotency_key: key,
            expected_proposal_evidence_sha256: proposed.evidence_sha256,
            decision: OwnerTaskDecisionKind::Approve,
            decided_at_ms: T0 + 3,
        })
        .unwrap();
    let start = approved.settlement.start.unwrap();
    let node_id = start.node_bindings.by_label["compile-background-context"];
    let active = platform
        .memory()
        .active_goal_plan(proposed.proposal.task_id)
        .unwrap();
    platform
        .transition_plan_node(&PlanNodeTransition {
            event_id: EventId::new(),
            plan_id: active.plan.plan_id,
            plan_revision: active.plan.revision,
            node_id,
            expected_status: PlanNodeStatus::Ready,
            status: PlanNodeStatus::InProgress,
            occurred_at_ms: T0 + 4,
            workspace_revision: Some("recall-workspace-r1".into()),
            evidence: Vec::new(),
            rationale: "exercise the controller-bound context revision".into(),
        })
        .unwrap();
    let scope = ContextScope {
        owner_id: active.goal.owner_id,
        profile_id: active.goal.profile_id,
        project_id: active.goal.project_id,
        conversation_id: Some(active.goal.conversation_id),
    };
    let source = platform
        .memory()
        .message(active.goal.source_message_id)
        .unwrap();
    let memory_request = platform
        .ingest_owner_followup(&OwnerFollowupRequest {
            idempotency_key: IdempotencyKey::new(),
            task_id: active.goal.task_id,
            owner_prompt: "Remember the fixture's background recall facts with their exact scopes."
                .into(),
            owner_iana_zone: "America/Phoenix".into(),
            session_started_at_ms: T0,
            prompt_occurred_at_ms: T0 + 5,
            received_at_ms: T0 + 6,
        })
        .unwrap();
    platform
        .classify_owner_followup(&OwnerFollowupClassificationRequest {
            idempotency_key: memory_request.followup.request.idempotency_key,
            expected_followup_evidence_sha256: memory_request.evidence_sha256,
            kind: OwnerFollowupDispositionKind::Control,
            rationale: "explicit owner memory instruction for the scoped fixture".into(),
            classified_at_ms: T0 + 7,
        })
        .unwrap();
    let memory_source = platform
        .memory()
        .message(memory_request.followup.message_id)
        .unwrap();
    let draft = MemoryDraft {
        memory_id: MemoryId::new(),
        expected_prior: None,
        scope_kind: MemoryScope::Task,
        scope: scope.clone(),
        applicability: ClaimApplicability {
            task_id: Some(active.goal.task_id),
            branch_id: Some(source.branch_id),
            workspace_revision: Some("recall-workspace-r1".into()),
        },
        kind: MemoryKind::Fact,
        content: "background current-memory-beacon".into(),
        sources: vec![RecordSource {
            source_type: SourceType::OwnerMessage,
            source_id: memory_source.message_id.to_string(),
            source_sha256: memory_source.integrity_sha256,
            provenance: "retained owner instruction".into(),
        }],
        provenance: "ordinary cumulative context regression".into(),
        derivation: None,
        authority: MemoryAuthority::OwnerExplicit,
        created_at_ms: T0 + 8,
        observed_at_ms: T0 + 8,
        valid_from_ms: None,
        valid_until_ms: None,
        retention: RetentionPolicy {
            expires_at_ms: None,
            delete_when_all_sources_deleted: true,
        },
        supersedes: None,
        corrects: None,
    };
    platform
        .remember_owner_memory(&draft, EventId::new())
        .unwrap();
    let mut stale = draft.clone();
    stale.memory_id = MemoryId::new();
    stale.content = "background stale-memory-canary".into();
    stale.applicability.workspace_revision = Some("recall-workspace-r0".into());
    platform
        .remember_owner_memory(&stale, EventId::new())
        .unwrap();
    let mut sibling = draft.clone();
    sibling.memory_id = MemoryId::new();
    sibling.content = "background sibling-task-canary".into();
    sibling.applicability.task_id = Some(local_ai_core::TaskId::new());
    platform
        .remember_owner_memory(&sibling, EventId::new())
        .unwrap();
    platform
        .save_capsule(&CapsuleDraft {
            capsule_id: CapsuleId::new(),
            scope: scope.clone(),
            conversation_id: active.goal.conversation_id,
            task_state: ActiveTaskState {
                task_id: active.goal.task_id,
                goal_id: active.goal.goal_id,
                immutable_goal: active.goal.immutable_objective.clone(),
                active_plan_id: active.plan.plan_id,
                plan_revision: active.plan.revision,
                accepted_steps: Vec::new(),
                pending_steps: vec!["capsule-pending-beacon".into()],
                workspace_revision: "recall-workspace-r1".into(),
                important_files: Vec::new(),
                evidence: Vec::new(),
                failed_checks: vec!["capsule-failure-beacon".into()],
                unresolved_actions: Vec::new(),
                open_drafts: Vec::new(),
                background_processes: Vec::new(),
                remaining_budgets: BTreeMap::new(),
            },
            expected_previous_capsule: None,
            expected_previous_workspace_revision: None,
            created_at_ms: T0 + 9,
        })
        .unwrap();
    platform
        .publish_compaction(
            &CompactionDraft {
                compaction_id: CompactionId::new(),
                expected_previous: None,
                scope,
                conversation_id: active.goal.conversation_id,
                branch_id: source.branch_id,
                through_seq: memory_source.seq,
                blocks: vec![CompactionBlockDraft {
                    block_id: CompactionBlockId::new(),
                    kind: CompactionBlockKind::Conversation,
                    fidelity: CompactionFidelity::Derived,
                    content: "compaction-history-beacon".into(),
                    source_message_ids: vec![source.message_id, memory_source.message_id],
                }],
                created_at_ms: T0 + 10,
            },
            EventId::new(),
        )
        .unwrap();
    let followup = platform
        .ingest_owner_followup(&OwnerFollowupRequest {
            idempotency_key: IdempotencyKey::new(),
            task_id: active.goal.task_id,
            owner_prompt: "background recent-conversation-beacon".into(),
            owner_iana_zone: "America/Phoenix".into(),
            session_started_at_ms: T0,
            prompt_occurred_at_ms: T0 + 11,
            received_at_ms: T0 + 12,
        })
        .unwrap();
    let continuation = platform
        .evidence()
        .put_bytes(CONTINUATION.as_bytes())
        .unwrap();
    let request = CumulativeBackgroundContextRequest {
        task_id: active.goal.task_id,
        node_id,
        continuation: CONTINUATION.into(),
        continuation_evidence_sha256: continuation.sha256,
        observed_utc_ms: T0 + 13,
        owner_iana_zone: "America/Phoenix".into(),
        session_started_at_ms: T0,
        previous_owner_interaction_at_ms: Some(T0 + 11),
        context_window_tokens: 32_768,
        reserved_output_tokens: 2_048,
        recent_tool_exchanges: Vec::new(),
        additional_items: Vec::new(),
    };
    let compiled = platform
        .compile_background_task_context(&request, count_messages)
        .unwrap();
    let context = text(&compiled.messages[0]);
    for beacon in [
        "current-memory-beacon",
        "capsule-pending-beacon",
        "capsule-failure-beacon",
        "compaction-history-beacon",
        "recent-conversation-beacon",
    ] {
        assert!(
            context.contains(beacon),
            "missing automatically recalled {beacon}"
        );
    }
    for canary in ["stale-memory-canary", "sibling-task-canary", OWNER_PROMPT] {
        assert!(!context.contains(canary), "incorrectly recalled {canary}");
    }
    assert!(!text(&compiled.messages[1]).contains("recent-conversation-beacon"));
    let foreground = platform
        .compile_foreground_task_context(
            &CumulativeForegroundContextRequest {
                idempotency_key: followup.followup.request.idempotency_key,
                expected_followup_evidence_sha256: followup.evidence_sha256,
                node_id,
                context_window_tokens: 32_768,
                reserved_output_tokens: 2_048,
                additional_items: Vec::new(),
            },
            count_messages,
        )
        .unwrap();
    assert!(text(&foreground.messages[0]).contains("current-memory-beacon"));
    assert!(!text(&foreground.messages[0]).contains("recent-conversation-beacon"));
    assert!(text(&foreground.messages[1]).contains("recent-conversation-beacon"));
    drop(platform);
    let mut reopened = CumulativePlatform::open(&config, T0 + 20).unwrap();
    assert_eq!(
        reopened
            .compile_background_task_context(&request, count_messages)
            .unwrap(),
        compiled
    );
    reopened
        .classify_owner_followup(&OwnerFollowupClassificationRequest {
            idempotency_key: followup.followup.request.idempotency_key,
            expected_followup_evidence_sha256: followup.evidence_sha256,
            kind: OwnerFollowupDispositionKind::RetainLater,
            rationale: "finish the earlier foreground fixture before later messages".into(),
            classified_at_ms: T0 + 21,
        })
        .unwrap();
    for index in 0..33 {
        let at = T0 + 30 + index * 2;
        let retained = reopened
            .ingest_owner_followup(&OwnerFollowupRequest {
                idempotency_key: IdempotencyKey::new(),
                task_id: active.goal.task_id,
                owner_prompt: format!("bounded-gap-history-{index}"),
                owner_iana_zone: "America/Phoenix".into(),
                session_started_at_ms: T0,
                prompt_occurred_at_ms: at,
                received_at_ms: at,
            })
            .unwrap();
        reopened
            .classify_owner_followup(&OwnerFollowupClassificationRequest {
                idempotency_key: retained.followup.request.idempotency_key,
                expected_followup_evidence_sha256: retained.evidence_sha256,
                kind: OwnerFollowupDispositionKind::RetainLater,
                rationale: "retain bounded gap fixture history".into(),
                classified_at_ms: at + 1,
            })
            .unwrap();
    }
    let mut gap_request = request.clone();
    gap_request.observed_utc_ms = T0 + 100;
    let gap_context = reopened
        .compile_background_task_context(&gap_request, count_messages)
        .unwrap();
    let system = text(&gap_context.messages[0]);
    assert!(system.contains("bounded_uncompacted_conversation_gap_v1"));
    assert!(system.contains("raw_messages_retained"));
}

#[test]
fn rolling_live_footer_passes_background_admission_and_is_packed_once() {
    let parent = tempfile::tempdir().unwrap();
    let mut platform = CumulativePlatform::open(&config(parent.path().join("state")), T0).unwrap();
    let key = IdempotencyKey::new();
    let proposed = platform.propose_owner_task(&proposal_request(key)).unwrap();
    let approved = platform
        .decide_owner_task(&OwnerTaskDecisionRequest {
            idempotency_key: key,
            expected_proposal_evidence_sha256: proposed.evidence_sha256,
            decision: OwnerTaskDecisionKind::Approve,
            decided_at_ms: T0 + 3,
        })
        .unwrap();
    let start = approved.settlement.start.as_ref().unwrap();
    let footer = ContextItem::new(
        "rolling-platform-status",
        ContextItemClass::ActiveExecutionState,
        serde_json::json!({"problems":{"open":1},"stages":{"completed":0,"total":0},
            "steps":{"completed":0,"total":0},"elapsed_work_seconds":10,
            "details":"Counts are model-declared status, not verification."})
        .to_string(),
        vec!["platform:live-work-state".into()],
    )
    .with_priority(1000);
    let continuation = platform
        .evidence()
        .put_bytes(CONTINUATION.as_bytes())
        .unwrap();
    let legacy_ids = [
        "revision-bound-mutation-working-set",
        "revision-bound-working-set-manifest",
        "recalled-task-capsule",
        "controller-task-project-map",
        "controller-project-snapshot",
    ];
    let mut additional_items = vec![footer.clone()];
    let exact_path = "firmware/pcileech-fpga-master/CaptainDMA/100t484-1/src/pcileech_fifo.sv";
    additional_items.push(ContextItem::new(
        "platform-file-facts",ContextItemClass::CurrentEvidence,
        serde_json::json!({"files":[{"path":exact_path,"delivered_ranges":[[1,128]],"freshness":"not_checked"}]}).to_string(),
        vec!["retained-file-facts".into()],
    ));
    additional_items.extend(legacy_ids.iter().map(|id| {
        ContextItem::new(
            *id,
            ContextItemClass::CurrentEvidence,
            if *id == "controller-project-snapshot" {
                serde_json::json!({"expected_workspace_revision":"live-revision",
                    "large_metadata":format!("legacy-injected-body:{id}")})
                .to_string()
            } else {
                format!("legacy-injected-body:{id}")
            },
            vec!["retained-evidence".into()],
        )
    }));
    let request = CumulativeBackgroundContextRequest {
        task_id: proposed.proposal.task_id,
        node_id: start.node_bindings.by_label["compile-background-context"],
        continuation: CONTINUATION.into(),
        continuation_evidence_sha256: continuation.sha256,
        observed_utc_ms: T0 + 10,
        owner_iana_zone: "America/Phoenix".into(),
        session_started_at_ms: T0,
        previous_owner_interaction_at_ms: Some(T0 + 1),
        context_window_tokens: 32768,
        reserved_output_tokens: 2048,
        recent_tool_exchanges: Vec::new(),
        additional_items,
    };
    let compiled = platform
        .compile_background_task_context(&request, count_messages)
        .expect("live footer must pass the same admission used by ordinary local turns");
    let packed = compiled
        .packed
        .iter()
        .filter(|item| item.stable_id == footer.stable_id)
        .collect::<Vec<_>>();
    assert_eq!(packed.len(), 1);
    assert_ne!(packed[0].integrity_sha256, footer.integrity_sha256);
    assert!(text(&compiled.messages[0]).contains("live-revision"));
    assert_eq!(
        compiled
            .recent_tool_history_packing
            .as_ref()
            .unwrap()
            .packed_exchange_count,
        0
    );
    let delivered = text(&compiled.messages[0]);
    assert!(delivered.contains(exact_path));
    assert_eq!(compiled.packed.iter().filter(|item|item.stable_id=="platform-file-facts").count(),1);
    for id in legacy_ids {
        assert!(!compiled.packed.iter().any(|item| item.stable_id == id));
        assert!(!delivered.contains(&format!("legacy-injected-body:{id}")));
    }
    // Historical/non-rolling context keeps its original contract.
    let mut legacy_request = request.clone();
    legacy_request.additional_items.remove(0);
    let legacy_compiled = platform
        .compile_background_task_context(&legacy_request, count_messages)
        .unwrap();
    for id in legacy_ids {
        assert!(
            legacy_compiled
                .packed
                .iter()
                .any(|item| item.stable_id == id)
        );
    }
    // Exercise the post-compaction boundary, not only an initial empty turn.
    let active = platform.memory().active_goal_plan(request.task_id).unwrap();
    let source = platform
        .memory()
        .message(active.goal.source_message_id)
        .unwrap();
    platform.publish_compaction(&local_ai_memory::CompactionDraft {
        compaction_id: local_ai_core::CompactionId::new(),
        expected_previous: None,
        scope: local_ai_memory::ContextScope {
            owner_id: active.goal.owner_id, profile_id: active.goal.profile_id,
            project_id: active.goal.project_id,
            conversation_id: Some(active.goal.conversation_id),
        },
        conversation_id: active.goal.conversation_id,
        branch_id: source.branch_id,
        through_seq: source.seq,
        blocks: vec![local_ai_memory::CompactionBlockDraft {
            block_id: local_ai_core::CompactionBlockId::new(),
            kind: local_ai_memory::CompactionBlockKind::Conversation,
            fidelity: local_ai_memory::CompactionFidelity::Derived,
            content: "AI_ROLLING_CONTEXT_V1\n{\"topic\":\"Build app\",\"body\":\"Keep the API; migration remains pending.\"}".into(),
            source_message_ids: vec![source.message_id],
        }],
        created_at_ms: T0 + 5,
    }, EventId::new()).unwrap();
    let after = platform
        .compile_background_task_context(&request, count_messages)
        .unwrap();
    assert_eq!(
        after
            .packed
            .iter()
            .filter(|item| item.stable_id == "rolling-context-memory")
            .count(),
        1
    );
    assert!(
        !after
            .packed
            .iter()
            .any(|item| item.stable_id == "rolling-platform-status")
    );
    let delivered = text(&after.messages[0]);
    assert!(delivered.contains(exact_path));
    assert_eq!(after.packed.iter().filter(|item|item.stable_id=="platform-file-facts").count(),1);
    assert!(delivered.contains("migration remains pending"));
    assert!(delivered.contains("live-revision"));
    assert!(!delivered.contains("legacy-injected-body"));
    let mut unknown = request;
    unknown.additional_items[0].stable_id = "unrecognized-required-state".into();
    assert!(matches!(
        platform.compile_background_task_context(&unknown, count_messages),
        Err(CumulativePlatformError::InvalidBackgroundContext)
    ));
}

#[test]
#[allow(clippy::too_many_lines)]
fn cumulative_background_context_uses_goal_without_replaying_owner_prompt() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let config = config(parent.path().join("state"));
    let key = IdempotencyKey::new();
    let proposal_request = proposal_request(key);
    let mut platform = CumulativePlatform::open(&config, T0).expect("open platform");
    let proposed = platform
        .propose_owner_task(&proposal_request)
        .expect("propose owner task");
    let approved = platform
        .decide_owner_task(&OwnerTaskDecisionRequest {
            idempotency_key: key,
            expected_proposal_evidence_sha256: proposed.evidence_sha256,
            decision: OwnerTaskDecisionKind::Approve,
            decided_at_ms: T0 + 3,
        })
        .expect("approve owner task");
    let start = approved
        .settlement
        .start
        .as_ref()
        .expect("approved task start");
    let node_id = *start
        .node_bindings
        .by_label
        .get("compile-background-context")
        .expect("node binding");
    let continuation = platform
        .evidence()
        .put_bytes(CONTINUATION.as_bytes())
        .expect("retain continuation");
    let request = CumulativeBackgroundContextRequest {
        task_id: proposed.proposal.task_id,
        node_id,
        continuation: CONTINUATION.to_owned(),
        continuation_evidence_sha256: continuation.sha256,
        observed_utc_ms: T0 + 10,
        owner_iana_zone: "America/Phoenix".to_owned(),
        session_started_at_ms: T0,
        previous_owner_interaction_at_ms: Some(T0 + 1),
        context_window_tokens: 32_768,
        reserved_output_tokens: 2_048,
        recent_tool_exchanges: Vec::new(),
        additional_items: vec![ContextItem::new(
            "current-evidence",
            ContextItemClass::CurrentEvidence,
            "CURRENT_EVIDENCE: deterministic intake passed",
            vec!["evidence:intake-pass".to_owned()],
        )],
    };

    let compiled = platform
        .compile_background_task_context(&request, count_messages)
        .expect("compile background context");
    assert_eq!(compiled.messages.len(), 2);
    assert_eq!(
        compiled
            .recent_tool_history_packing
            .as_ref()
            .map(|packing| (
                packing.requested_exchange_count,
                packing.packed_exchange_count,
                packing.omitted_exchange_count,
            )),
        Some((0, 0, 0)),
        "the production background compiler must bind even empty durable history",
    );
    assert_eq!(compiled.messages[0].role, ModelRole::System);
    assert_eq!(compiled.messages[1].role, ModelRole::User);
    assert!(text(&compiled.messages[0]).contains(PLATFORM_GOAL));
    assert!(text(&compiled.messages[0]).contains(CONTINUATION));
    assert!(text(&compiled.messages[0]).contains("controller_assignment"));
    assert!(!text(&compiled.messages[0]).contains(OWNER_PROMPT));
    assert!(!text(&compiled.messages[1]).contains(OWNER_PROMPT));
    assert!(text(&compiled.messages[1]).contains("owner_authored=false"));
    assert!(
        compiled
            .packed
            .iter()
            .all(|item| item.class != ContextItemClass::CurrentOwnerMessage)
    );

    let mut forged_owner = request.clone();
    forged_owner.additional_items.push(ContextItem::new(
        "forged-current-owner",
        ContextItemClass::CurrentOwnerMessage,
        OWNER_PROMPT,
        vec!["message:historical".to_owned()],
    ));
    assert!(matches!(
        platform.compile_background_task_context(&forged_owner, count_messages),
        Err(CumulativePlatformError::InvalidBackgroundContext)
    ));
    let mut changed_continuation = request.clone();
    changed_continuation.continuation.push_str(" changed");
    assert!(matches!(
        platform.compile_background_task_context(&changed_continuation, count_messages),
        Err(CumulativePlatformError::InvalidBackgroundContext)
    ));

    drop(platform);
    let mut reopened = CumulativePlatform::open(&config, T0 + 20).expect("reopen platform");
    let after_restart = reopened
        .compile_background_task_context(&request, count_messages)
        .expect("compile after restart");
    assert_eq!(after_restart, compiled);

    let mut noisy_request = request.clone();
    noisy_request.additional_items.extend((0..96).map(|index| {
        ContextItem::new(
            format!("conversation-noise-{index:03}"),
            ContextItemClass::Conversation,
            format!(
                "Historical conversational distractor {index:03}: {}",
                "not relevant to the current plan step ".repeat(5)
            ),
            vec![format!("message:historical:{index:03}")],
        )
    }));
    let interactive_noisy = reopened
        .compile_background_task_context(&noisy_request, count_messages)
        .expect("compile noisy interactive context");
    let prior = reopened
        .memory()
        .delivery_profile(proposed.proposal.task_id)
        .expect("load initial delivery profile");
    assert_eq!(prior.profile, ModelDeliveryProfile::Interactive);
    let selection_request = DeliveryProfileSelection {
        event_id: EventId::new(),
        task_id: proposed.proposal.task_id,
        owner_id: prior.owner_id,
        expected_revision: prior.revision,
        expected_head_sha256: prior.integrity_sha256,
        profile: ModelDeliveryProfile::FocusedExecution,
        selected_at_ms: T0 + 21,
    };
    let selection = reopened
        .select_task_delivery_profile(&selection_request)
        .expect("select focused execution");
    assert_eq!(
        reopened
            .select_task_delivery_profile(&selection_request)
            .expect("replay exact focused selection"),
        selection
    );
    let mut changed_replay = selection_request.clone();
    changed_replay.profile = ModelDeliveryProfile::Interactive;
    assert!(matches!(
        reopened.select_task_delivery_profile(&changed_replay),
        Err(CumulativePlatformError::Memory(
            local_ai_memory::MemoryStoreError::StaleRevision
        ))
    ));
    let mut stale_selection = selection_request.clone();
    stale_selection.event_id = EventId::new();
    assert!(matches!(
        reopened.select_task_delivery_profile(&stale_selection),
        Err(CumulativePlatformError::Memory(
            local_ai_memory::MemoryStoreError::StaleRevision
        ))
    ));
    let focused = reopened
        .compile_background_task_context(&noisy_request, count_messages)
        .expect("compile focused context");
    eprintln!(
        "focused_execution_metrics interactive_tokens={} focused_tokens={} interactive_packed={} focused_packed={} focused_omitted={} focused_conversation_items={}",
        interactive_noisy.exact_input_tokens,
        focused.exact_input_tokens,
        interactive_noisy.packed.len(),
        focused.packed.len(),
        focused.omitted_item_ids.len(),
        focused
            .packed
            .iter()
            .filter(|item| item.class == ContextItemClass::Conversation)
            .count()
    );
    assert_eq!(focused.delivery_profile, selection.selected_head.binding());
    assert_eq!(
        focused.delivery_profile.profile,
        ModelDeliveryProfile::FocusedExecution
    );
    assert!(text(&focused.messages[0]).contains("[DELIVERY_PROFILE focused_execution v1]"));
    assert!(text(&focused.messages[1]).contains("profile=focused_execution"));
    assert!(focused.exact_input_tokens < interactive_noisy.exact_input_tokens);
    assert!(
        focused
            .omitted_item_ids
            .iter()
            .any(|id| id.starts_with("conversation-noise-"))
    );
    assert!(focused.packed.iter().any(|item| {
        item.class == ContextItemClass::CurrentEvidence && item.stable_id == "current-evidence"
    }));
    let focused_conversation_items = focused
        .packed
        .iter()
        .filter(|item| item.class == ContextItemClass::Conversation)
        .count();
    assert!(focused_conversation_items < 96);
    assert!(focused.exact_input_tokens <= 8 * 1024);
    let profile_health = reopened.verify().expect("verify focused profile history");
    assert_eq!(
        profile_health
            .memory_logical_integrity
            .delivery_profile_events,
        2
    );
    assert_eq!(
        profile_health
            .memory_logical_integrity
            .delivery_profile_heads,
        1
    );

    drop(reopened);
    let mut after_profile_restart_platform =
        CumulativePlatform::open(&config, T0 + 22).expect("reopen focused platform");
    let after_profile_restart = after_profile_restart_platform
        .compile_background_task_context(&noisy_request, count_messages)
        .expect("compile focused context after restart");
    assert_eq!(after_profile_restart, focused);
    let focused_head = after_profile_restart_platform
        .memory()
        .delivery_profile(proposed.proposal.task_id)
        .expect("load focused head after restart");
    let interactive_selection = after_profile_restart_platform
        .select_task_delivery_profile(&DeliveryProfileSelection {
            event_id: EventId::new(),
            task_id: proposed.proposal.task_id,
            owner_id: focused_head.owner_id,
            expected_revision: focused_head.revision,
            expected_head_sha256: focused_head.integrity_sha256,
            profile: ModelDeliveryProfile::Interactive,
            selected_at_ms: T0 + 23,
        })
        .expect("return to interactive profile");
    assert_eq!(
        interactive_selection.selected_head.profile,
        ModelDeliveryProfile::Interactive
    );
    assert_eq!(
        after_profile_restart_platform
            .select_task_delivery_profile(&selection_request)
            .expect("old exact selection replays its original receipt"),
        selection
    );
    assert_eq!(
        after_profile_restart_platform
            .verify()
            .expect("verify later profile history")
            .memory_logical_integrity
            .delivery_profile_events,
        3
    );
    drop(after_profile_restart_platform);

    let raw = Connection::open(config.state.directory.join("memory.db"))
        .expect("open delivery profile corruption fixture");
    raw.execute(
        "UPDATE delivery_profile_heads SET profile = 'focused_execution' WHERE task_id = ?1",
        [proposed.proposal.task_id.to_string()],
    )
    .expect("inject delivery profile projection corruption");
    drop(raw);
    let corrupted = CumulativePlatform::open(&config, T0 + 24)
        .expect("open does not perform the explicit full logical audit");
    assert!(
        corrupted.research_gateway_runtime_receipt().is_err(),
        "the first ordinary operation must perform the process audit"
    );
    assert!(
        corrupted.verify().is_err(),
        "profile projection corruption must fail cumulative verification"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn complete_catalog_context_and_scheduler_binding_replay_as_one_model_turn() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let config = config(parent.path().join("state"));
    let key = IdempotencyKey::new();
    let proposed_request = proposal_request(key);
    let mut platform = CumulativePlatform::open(&config, T0).expect("open platform");
    let proposed = platform
        .propose_owner_task(&proposed_request)
        .expect("propose owner task");
    let approved = platform
        .decide_owner_task(&OwnerTaskDecisionRequest {
            idempotency_key: key,
            expected_proposal_evidence_sha256: proposed.evidence_sha256,
            decision: OwnerTaskDecisionKind::Approve,
            decided_at_ms: T0 + 3,
        })
        .expect("approve owner task");
    let start = approved.settlement.start.as_ref().expect("task start");
    let node_id = start.node_bindings.by_label["compile-background-context"];
    let worker_id = WorkerId::new();
    let lease_id = WorkerLeaseId::new();
    platform
        .register_worker(&WorkerRegistrationDraft {
            worker_id,
            controller_instance: "cumulative-platform-binding-test".into(),
            executable_sha256: Sha256Digest::hash(b"platform-test-executable"),
            host_boot_sha256: Sha256Digest::hash(b"platform-test-boot"),
            registered_at_ms: T0 + 4,
        })
        .expect("register worker");
    platform
        .claim_worker_lease(&WorkerLeaseClaim {
            event_id: EventId::new(),
            expiry_event_id: None,
            lease_id,
            worker_id,
            task_id: proposed.proposal.task_id,
            lane: WorkerLane::Background,
            plan_id: start.start.plan.plan_id,
            plan_revision: start.start.plan.revision,
            plan_integrity_sha256: start.start.plan.integrity_sha256,
            expected_generation: 0,
            claimed_at_ms: T0 + 5,
            expires_at_ms: T0 + 600_000,
            hard_deadline_at_ms: T0 + 1_200_000,
            reconciliation: Vec::new(),
        })
        .expect("claim background worker");
    let foreground_lease_id = WorkerLeaseId::new();
    platform
        .claim_worker_lease(&WorkerLeaseClaim {
            event_id: EventId::new(),
            expiry_event_id: None,
            lease_id: foreground_lease_id,
            worker_id,
            task_id: proposed.proposal.task_id,
            lane: WorkerLane::Foreground,
            plan_id: start.start.plan.plan_id,
            plan_revision: start.start.plan.revision,
            plan_integrity_sha256: start.start.plan.integrity_sha256,
            expected_generation: 0,
            claimed_at_ms: T0 + 6,
            expires_at_ms: T0 + 600_000,
            hard_deadline_at_ms: T0 + 1_200_000,
            reconciliation: Vec::new(),
        })
        .expect("claim foreground worker");
    let continuation = platform
        .evidence()
        .put_bytes(CONTINUATION.as_bytes())
        .expect("retain continuation");
    let context_request = CumulativeBackgroundContextRequest {
        task_id: proposed.proposal.task_id,
        node_id,
        continuation: CONTINUATION.to_owned(),
        continuation_evidence_sha256: continuation.sha256,
        observed_utc_ms: T0 + 10,
        owner_iana_zone: "America/Phoenix".to_owned(),
        session_started_at_ms: T0,
        previous_owner_interaction_at_ms: Some(T0 + 1),
        context_window_tokens: 32_768,
        reserved_output_tokens: 2_048,
        recent_tool_exchanges: Vec::new(),
        additional_items: vec![ContextItem::new(
            "bound-evidence",
            ContextItemClass::CurrentEvidence,
            "CURRENT_EVIDENCE: complete catalog verified from its retained inventory",
            vec!["evidence:complete-catalog".into()],
        )],
    };
    let catalog = complete_catalog(T0 + 10);
    let interactive_preview = platform
        .compile_background_task_context(&context_request, count_messages)
        .expect("compile complete-platform interactive preview");
    let prior_delivery = platform
        .memory()
        .delivery_profile(proposed.proposal.task_id)
        .expect("load complete-platform delivery profile");
    let focused_selection = platform
        .select_task_delivery_profile(&DeliveryProfileSelection {
            event_id: EventId::new(),
            task_id: proposed.proposal.task_id,
            owner_id: prior_delivery.owner_id,
            expected_revision: prior_delivery.revision,
            expected_head_sha256: prior_delivery.integrity_sha256,
            profile: ModelDeliveryProfile::FocusedExecution,
            selected_at_ms: T0 + 9,
        })
        .expect("select focused delivery for complete platform");
    let focused_preview = platform
        .compile_background_task_context(&context_request, count_messages)
        .expect("compile complete-platform focused preview");
    assert_eq!(
        focused_preview.delivery_profile,
        focused_selection.selected_head.binding()
    );
    assert_ne!(
        focused_preview.integrity_sha256,
        interactive_preview.integrity_sha256
    );
    assert_eq!(
        focused_preview
            .packed
            .iter()
            .map(|item| (&item.stable_id, item.class))
            .collect::<Vec<_>>(),
        interactive_preview
            .packed
            .iter()
            .map(|item| (&item.stable_id, item.class))
            .collect::<Vec<_>>(),
        "focused delivery must not omit relevant complete-platform context"
    );
    let settings = CumulativeModelTurnSettings {
        owned_tool_state: None,
        numbered_arguments: false, readable_arguments: false,
        auto_thinking: false,
        thinking_budget_percent: None,
        tool_interface_v2: false,
        idempotency_key: IdempotencyKey::new(),
        model_identity: ModelIdentity {
            model: "qualified-local-fixture".into(),
            model_revision: "r1".into(),
            artifact_sha256: Sha256Digest::hash(b"fixture-model-artifact"),
            quantization: "fixture".into(),
            runtime: "fixture-runtime".into(),
            runtime_revision: "r1".into(),
            hardware_profile: "cpu-only-test".into(),
            inference_mode: InferenceMode::Resident,
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline,
            multimodal_enabled: false,
        },
        selected_tools: [
            "project.map",
            "file.read",
            "file.list",
            "file.replace",
            "catalog.search",
            "catalog.load",
            "catalog.request",
        ]
        .into_iter()
        .map(|name| ToolName::parse(name).unwrap())
        .collect(),
        historical_tool_names: Vec::new(),
        tool_call_constraint: None,
        output_constraint: None,
        reasoning_effort: ReasoningEffort::Low,
        max_reasoning_tokens: None,
        summary_reserve_tokens: 0,
        generation_episode_tokens: 0,
        sampling: SamplingParameters::greedy(),
        queued_at_ms: T0 + 10,
        must_start_by_ms: T0 + 60_000,
        maximum_runtime_ms: 60_000,
    };
    let mut too_many_action_tools = settings.clone();
    too_many_action_tools.idempotency_key = IdempotencyKey::new();
    too_many_action_tools.selected_tools.extend([
        ToolName::parse("process.run").unwrap(),
        ToolName::parse("file.edit").unwrap(),
    ]);
    // The accepted cache supports five actions; six exceeds that bound.
    assert!(matches!(
        platform.queue_background_model_turn(
            &context_request,
            &too_many_action_tools,
            &catalog,
            count_messages,
        ),
        Err(CumulativePlatformError::InvalidModelTurn)
    ));
    let queued = platform
        .queue_background_model_turn(&context_request, &settings, &catalog, count_messages)
        .expect("queue complete-platform model turn");
    assert_eq!(
        queued.turn.binding.conversation.unwrap().source_message_id,
        platform
            .memory()
            .active_goal_plan(context_request.task_id)
            .unwrap()
            .goal
            .source_message_id
    );
    assert_eq!(
        queued.turn.binding.catalog_revision,
        catalog.receipt().catalog_revision
    );
    assert_eq!(
        queued.turn.request.context_sha256,
        queued.turn.binding.model_request_sha256
    );
    assert_eq!(queued.model_request.tools.len(), 7);
    for definition in local_ai_tools::catalog_control_definitions(true) {
        assert!(queued.model_request.tools.contains(&definition));
    }
    assert_eq!(
        queued
            .model_request
            .tools
            .iter()
            .map(|definition| definition.name.as_str())
            .collect::<Vec<_>>(),
        [
            "catalog.load",
            "catalog.request",
            "catalog.search",
            "file.list",
            "file.read",
            "file.replace",
            "project.map",
        ]
    );
    assert_eq!(queued.compiled_context, focused_preview);
    assert_eq!(
        queued.model_request.reasoning_effort,
        settings.reasoning_effort
    );
    assert_eq!(queued.model_request.sampling, settings.sampling);
    assert!(
        queued
            .model_request
            .messages
            .iter()
            .all(|message| !text(message).contains(OWNER_PROMPT))
    );
    assert_eq!(
        platform
            .verify()
            .expect("verify atomic binding")
            .memory_logical_integrity
            .model_turn_bindings,
        1
    );

    let followup_key = IdempotencyKey::new();
    let followup = platform
        .ingest_owner_followup(&OwnerFollowupRequest {
            idempotency_key: followup_key,
            task_id: proposed.proposal.task_id,
            owner_prompt: FOLLOWUP_TWO.to_owned(),
            owner_iana_zone: "America/Phoenix".to_owned(),
            session_started_at_ms: T0,
            prompt_occurred_at_ms: T0 + 20,
            received_at_ms: T0 + 21,
        })
        .expect("ingest foreground follow-up");
    let foreground_context = CumulativeForegroundContextRequest {
        idempotency_key: followup_key,
        expected_followup_evidence_sha256: followup.evidence_sha256,
        node_id,
        context_window_tokens: 16_384,
        reserved_output_tokens: 1_024,
        additional_items: Vec::new(),
    };
    let foreground_catalog = complete_catalog(T0 + 30);
    let mut foreground_settings = settings.clone();
    foreground_settings.idempotency_key = IdempotencyKey::new();
    foreground_settings.selected_tools = Vec::new();
    foreground_settings.queued_at_ms = T0 + 30;
    foreground_settings.must_start_by_ms = T0 + 60_000;
    let foreground = platform
        .queue_foreground_model_turn(
            &foreground_context,
            &foreground_settings,
            &foreground_catalog,
            count_messages,
        )
        .expect("queue foreground owner turn");
    assert_eq!(
        foreground
            .turn
            .binding
            .conversation
            .unwrap()
            .source_message_id,
        followup.followup.message_id
    );
    assert_eq!(foreground.model_request.messages[1].role, ModelRole::User);
    assert_eq!(text(&foreground.model_request.messages[1]), FOLLOWUP_TWO);
    assert_eq!(
        platform
            .memory()
            .next_model_turn()
            .unwrap()
            .unwrap()
            .turn_id,
        foreground.turn.binding.turn_id,
        "foreground work must preempt an earlier queued background turn",
    );
    assert_eq!(
        platform
            .verify()
            .expect("verify both bound lanes")
            .memory_logical_integrity
            .model_turn_bindings,
        2
    );
    let runtime_readiness = platform
        .evidence()
        .put_bytes(b"deterministic CPU fixture runtime is ready")
        .expect("retain runtime readiness");
    let dispatch_request = CumulativeModelDispatchRequest {
        input_idempotency_key: foreground_settings.idempotency_key,
        expected_turn_id: foreground.turn.binding.turn_id,
        execution_id: JobId::new(),
        dispatch_event_id: EventId::new(),
        runtime_readiness_evidence_sha256: runtime_readiness.sha256,
        occurred_at_ms: T0 + 40,
    };
    let mut wrong_identity = foreground_settings.model_identity.clone();
    wrong_identity.model_revision = "different-revision".into();
    let mut wrong_adapter = ExactPreflightAdapter {
        identity: wrong_identity,
        calls: 0,
        panic_on_call: false,
    };
    assert!(matches!(
        platform.admit_model_turn_dispatch(&dispatch_request, &mut wrong_adapter, &mut || false,),
        Err(CumulativePlatformError::ModelAdapterIdentityMismatch)
    ));
    assert_eq!(wrong_adapter.calls, 0);
    assert_eq!(
        platform
            .verify()
            .expect("identity mismatch is atomic")
            .memory_logical_integrity
            .model_turn_dispatch_bindings,
        0
    );
    let mut adapter = ExactPreflightAdapter {
        identity: foreground_settings.model_identity.clone(),
        calls: 0,
        panic_on_call: false,
    };
    let dispatched = platform
        .admit_model_turn_dispatch(&dispatch_request, &mut adapter, &mut || false)
        .expect("admit exact local dispatch");
    assert_eq!(adapter.calls, 1);
    assert_eq!(
        dispatched.binding.execution_id,
        dispatch_request.execution_id
    );
    assert_eq!(
        platform
            .verify()
            .expect("verify admitted dispatch")
            .memory_logical_integrity
            .model_turn_dispatch_bindings,
        1
    );
    let mut changed_dispatch = dispatch_request.clone();
    changed_dispatch.execution_id = JobId::new();
    assert!(matches!(
        platform.admit_model_turn_dispatch(&changed_dispatch, &mut adapter, &mut || false),
        Err(CumulativePlatformError::ModelDispatchIdentityConflict)
    ));

    let response = ModelResponse {
        request_id: foreground.model_request.request_id,
        model: foreground_settings.model_identity.clone(),
        message: ModelMessage {
            role: ModelRole::Assistant,
            content: vec![ContentPart::Text(
                "complete-platform terminal fixture response".into(),
            )],
            reasoning_content: None,
            tool_calls: Vec::new(),
        },
        usage: TokenUsage {
            input_tokens: u64::from(foreground.compiled_context.exact_input_tokens),
            output_tokens: 5,
        },
        finish_reason: FinishReason::Stop,
        incomplete_tool_calls: Vec::new(),
        retained_reasoning_sha256: None,
    };
    let response_receipt = platform
        .evidence()
        .put_bytes(&serde_json::to_vec(&response).expect("serialize fixture response"))
        .expect("retain terminal response");
    let cleanup_receipt = platform
        .evidence()
        .put_bytes(b"fixture runtime stopped cleanly and released its process resources")
        .expect("retain runtime cleanup evidence");
    let terminal = platform
        .record_model_turn_terminal_result(&ModelTurnTerminalResultDraft {
            execution_id: dispatched.binding.execution_id,
            turn_id: foreground.turn.binding.turn_id,
            request_id: foreground.model_request.request_id,
            outcome: ModelTurnOutcome::Completed,
            response_evidence_sha256: Some(response_receipt.sha256),
            failure_evidence_sha256: None,
            hosted_usage_evidence_sha256: None,
            cleanup_evidence_sha256: cleanup_receipt.sha256,
            runtime_disposition: ModelRuntimeDisposition::StoppedCleanly,
            completed_at_ms: T0 + 41,
        })
        .expect("retain immutable terminal result");
    assert_eq!(terminal.execution_id, dispatched.binding.execution_id);
    drop(platform);
    let mut platform = CumulativePlatform::open(&config, T0 + 100)
        .expect("restart between terminal capture and settlement");
    let settled = platform
        .settle_model_turn_terminal_result(&ModelTurnTerminalSettlement {
            execution_id: dispatched.binding.execution_id,
            event_id: EventId::new(),
            notification_id: NotificationId::new(),
            occurred_at_ms: T0 + 41,
            rationale: "settle only after terminal response and clean-stop evidence".into(),
        })
        .expect("settle retained terminal result");
    assert_eq!(settled.head.status, ModelTurnStatus::Completed);
    assert_eq!(settled.permit.as_ref().unwrap().current_turn_id, None);
    let reply_message_id =
        local_ai_core::MessageId::from_uuid(foreground.turn.binding.turn_id.as_uuid());
    let saved_message = platform
        .memory()
        .message(reply_message_id)
        .expect("settlement publishes conversation reply");
    assert_eq!(saved_message.role, local_ai_memory::MessageRole::Assistant);
    assert_eq!(
        saved_message.parent_message_id,
        Some(followup.followup.message_id)
    );
    assert_eq!(
        saved_message.branch_id,
        foreground.turn.binding.conversation.unwrap().branch_id
    );
    let reply_content: serde_json::Value = serde_json::from_str(&saved_message.content).unwrap();
    assert_eq!(
        reply_content["text"],
        "complete-platform terminal fixture response"
    );
    assert_eq!(
        platform
            .verify()
            .expect("verify settled dispatch")
            .memory_logical_integrity
            .model_turn_terminal_results,
        1
    );

    drop(platform);
    let mut reopened = CumulativePlatform::open(&config, T0 + 101).expect("reopen platform");
    assert_eq!(
        reopened.memory().message(reply_message_id).unwrap(),
        saved_message
    );
    let mut after_reply_context = context_request.clone();
    after_reply_context.observed_utc_ms = T0 + 101;
    let after_reply = reopened
        .compile_background_task_context(&after_reply_context, count_messages)
        .expect("ordinary compiler recalls the settled reply after restart");
    assert!(
        after_reply
            .messages
            .iter()
            .any(|message| text(message).contains("complete-platform terminal fixture response"))
    );
    let replay = reopened
        .queue_background_model_turn(
            &context_request,
            &settings,
            &catalog,
            |_: &[ModelMessage]| -> Result<u32, Infallible> {
                panic!("exact idempotent replay must not recompile context")
            },
        )
        .expect("replay queued turn");
    assert_eq!(replay, queued);
    let foreground_replay = reopened
        .queue_foreground_model_turn(
            &foreground_context,
            &foreground_settings,
            &foreground_catalog,
            |_: &[ModelMessage]| -> Result<u32, Infallible> {
                panic!("foreground replay must not recompile context")
            },
        )
        .expect("replay foreground turn");
    assert_eq!(
        foreground_replay.compiled_context,
        foreground.compiled_context
    );
    assert_eq!(foreground_replay.model_request, foreground.model_request);
    assert_eq!(foreground_replay.turn.binding, foreground.turn.binding);
    assert_eq!(
        foreground_replay.turn.head.status,
        ModelTurnStatus::Completed
    );
    let mut replay_adapter = ExactPreflightAdapter {
        identity: foreground_settings.model_identity.clone(),
        calls: 0,
        panic_on_call: true,
    };
    let dispatch_replay = reopened
        .admit_model_turn_dispatch(&dispatch_request, &mut replay_adapter, &mut || false)
        .expect("replay admitted dispatch without touching runtime");
    assert_eq!(dispatch_replay.binding, dispatched.binding);
    assert_eq!(dispatch_replay.request, dispatched.request);
    assert_eq!(dispatch_replay.head.status, ModelTurnStatus::Completed);
    assert_eq!(replay_adapter.calls, 0);

    let mut changed = settings.clone();
    changed.reasoning_effort = ReasoningEffort::High;
    assert!(matches!(
        reopened.queue_background_model_turn(&context_request, &changed, &catalog, count_messages,),
        Err(CumulativePlatformError::ModelTurnIdempotencyConflict)
    ));
}

#[test]
#[allow(clippy::too_many_lines)]
fn hosted_execution_uses_full_platform_and_restart_cannot_redispatch() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let config = config(parent.path().join("state"));
    let key = IdempotencyKey::new();
    let mut platform = CumulativePlatform::open(&config, T0).expect("open platform");
    let proposed = platform
        .propose_owner_task(&proposal_request(key))
        .expect("propose owner task");
    let approved = platform
        .decide_owner_task(&OwnerTaskDecisionRequest {
            idempotency_key: key,
            expected_proposal_evidence_sha256: proposed.evidence_sha256,
            decision: OwnerTaskDecisionKind::Approve,
            decided_at_ms: T0 + 3,
        })
        .expect("approve owner task");
    let start = approved.settlement.start.as_ref().expect("task start");
    let node_id = start.node_bindings.by_label["compile-background-context"];
    let worker_id = WorkerId::new();
    let lease_id = WorkerLeaseId::new();
    platform
        .register_worker(&WorkerRegistrationDraft {
            worker_id,
            controller_instance: "cumulative-hosted-platform-test".into(),
            executable_sha256: Sha256Digest::hash(b"hosted-platform-test-executable"),
            host_boot_sha256: Sha256Digest::hash(b"hosted-platform-test-boot"),
            registered_at_ms: T0 + 4,
        })
        .expect("register worker");
    platform
        .claim_worker_lease(&WorkerLeaseClaim {
            event_id: EventId::new(),
            expiry_event_id: None,
            lease_id,
            worker_id,
            task_id: proposed.proposal.task_id,
            lane: WorkerLane::Background,
            plan_id: start.start.plan.plan_id,
            plan_revision: start.start.plan.revision,
            plan_integrity_sha256: start.start.plan.integrity_sha256,
            expected_generation: 0,
            claimed_at_ms: T0 + 5,
            expires_at_ms: T0 + 600_000,
            hard_deadline_at_ms: T0 + 1_200_000,
            reconciliation: Vec::new(),
        })
        .expect("claim background worker");
    let continuation = platform
        .evidence()
        .put_bytes(CONTINUATION.as_bytes())
        .expect("retain continuation");
    let context_request = CumulativeBackgroundContextRequest {
        task_id: proposed.proposal.task_id,
        node_id,
        continuation: CONTINUATION.into(),
        continuation_evidence_sha256: continuation.sha256,
        observed_utc_ms: T0 + 10,
        owner_iana_zone: "America/Phoenix".into(),
        session_started_at_ms: T0,
        previous_owner_interaction_at_ms: Some(T0 + 1),
        context_window_tokens: 32_768,
        reserved_output_tokens: 2_048,
        recent_tool_exchanges: Vec::new(),
        additional_items: vec![ContextItem::new(
            "hosted-full-platform-evidence",
            ContextItemClass::CurrentEvidence,
            "CURRENT_EVIDENCE: complete cumulative platform inventory is active",
            vec!["evidence:hosted-full-platform".into()],
        )],
    };
    let catalog = complete_catalog(T0 + 10);
    let settings = CumulativeModelTurnSettings {
        owned_tool_state: None,
        numbered_arguments: false, readable_arguments: false,
        auto_thinking: false,
        thinking_budget_percent: None,
        tool_interface_v2: false,
        idempotency_key: IdempotencyKey::new(),
        model_identity: hosted_identity(),
        selected_tools: Vec::new(),
        historical_tool_names: Vec::new(),
        tool_call_constraint: None,
        output_constraint: None,
        reasoning_effort: ReasoningEffort::Low,
        max_reasoning_tokens: None,
        summary_reserve_tokens: 0,
        generation_episode_tokens: 0,
        sampling: SamplingParameters::greedy(),
        queued_at_ms: T0 + 10,
        must_start_by_ms: T0 + 60_000,
        maximum_runtime_ms: 60_000,
    };
    let queued = platform
        .queue_background_model_turn(&context_request, &settings, &catalog, count_messages)
        .expect("queue hosted turn through full platform");
    assert_eq!(
        queued.turn.binding.catalog_revision,
        catalog.receipt().catalog_revision
    );
    assert!(text(&queued.model_request.messages[0]).contains(PLATFORM_GOAL));
    assert!(!text(&queued.model_request.messages[0]).contains(OWNER_PROMPT));
    let hosted_profile = hosted_profile(queued.model_request.session_id);
    let (_vault_root, mut vault, handle_id) = hosted_vault();
    let transport = HostedFixtureTransport::responding(hosted_response());
    let observer = transport.clone();
    let mut adapter =
        OpenRouterAdapter::new(hosted_profile.clone(), &mut vault, handle_id, transport)
            .expect("hosted fixture adapter");
    let readiness = platform
        .evidence()
        .put_bytes(b"full-platform hosted adapter ready; fixture credential handle scoped")
        .expect("retain hosted readiness");
    let dispatch_request = CumulativeModelDispatchRequest {
        input_idempotency_key: settings.idempotency_key,
        expected_turn_id: queued.turn.binding.turn_id,
        execution_id: JobId::new(),
        dispatch_event_id: EventId::new(),
        runtime_readiness_evidence_sha256: readiness.sha256,
        occurred_at_ms: T0 + 20,
    };
    let dispatched = platform
        .admit_openrouter_model_turn_dispatch(&dispatch_request, &adapter)
        .expect("durably reserve before egress");
    assert_eq!(observer.calls(), 0, "admission must not touch the network");
    assert_eq!(
        platform
            .memory()
            .hosted_campaign_cost(proposed.proposal.task_id, platform.evidence())
            .unwrap()
            .active_reservation_nano_usd,
        1_000
    );
    assert_eq!(
        platform
            .admit_openrouter_model_turn_dispatch(&dispatch_request, &adapter)
            .expect("exact admission replay"),
        dispatched
    );
    assert_eq!(observer.calls(), 0);
    let execution_request = CumulativeHostedModelExecutionRequest {
        turn_id: dispatched.binding.turn_id,
        execution_id: dispatched.binding.execution_id,
    };
    let mut completed_at_ms = || {
        assert_eq!(observer.calls(), 1, "completion must be sampled after I/O");
        T0 + 21
    };
    let execution = platform
        .execute_admitted_openrouter_model_turn(
            &execution_request,
            &mut adapter,
            &mut || false,
            &mut completed_at_ms,
        )
        .expect("execute one hosted request");
    assert_eq!(execution.terminal.outcome, ModelTurnOutcome::Completed);
    assert_eq!(execution.response.as_ref().unwrap().usage.input_tokens, 100);
    assert_eq!(execution.usage.as_ref().unwrap().cost_nano_usd, 250);
    assert!(!execution.replayed);
    assert_eq!(observer.calls(), 1);
    let known_cost = platform
        .memory()
        .hosted_campaign_cost(proposed.proposal.task_id, platform.evidence())
        .expect("durable known cost");
    assert_eq!(known_cost.known_cost_nano_usd, 250);
    assert_eq!(known_cost.total_exposure_nano_usd, 250);
    let replayed_execution = platform
        .execute_admitted_openrouter_model_turn(
            &execution_request,
            &mut adapter,
            &mut || panic!("terminal replay must not invoke cancellation or network"),
            &mut || panic!("terminal replay must not sample a new completion time"),
        )
        .expect("replay retained terminal execution");
    assert!(replayed_execution.replayed);
    assert_eq!(replayed_execution.response, execution.response);
    assert_eq!(observer.calls(), 1);
    let settled = platform
        .settle_model_turn_terminal_result(&ModelTurnTerminalSettlement {
            execution_id: execution.terminal.execution_id,
            event_id: EventId::new(),
            notification_id: NotificationId::new(),
            occurred_at_ms: T0 + 21,
            rationale: "native usage and raw provider response retained after close".into(),
        })
        .expect("settle hosted completion");
    assert_eq!(settled.head.status, ModelTurnStatus::Completed);
    drop(adapter);

    let mut cancelled_context = context_request.clone();
    cancelled_context.observed_utc_ms = T0 + 24;
    let cancelled_catalog = complete_catalog(T0 + 24);
    let mut cancelled_settings = settings.clone();
    cancelled_settings.idempotency_key = IdempotencyKey::new();
    cancelled_settings.queued_at_ms = T0 + 24;
    cancelled_settings.must_start_by_ms = T0 + 60_000;
    let cancelled_queued = platform
        .queue_background_model_turn(
            &cancelled_context,
            &cancelled_settings,
            &cancelled_catalog,
            count_messages,
        )
        .expect("queue pre-dispatch cancellation turn");
    let cancelled_readiness = platform
        .evidence()
        .put_bytes(b"hosted cancellation fixture ready")
        .expect("retain cancellation readiness");
    let cancelled_dispatch_request = CumulativeModelDispatchRequest {
        input_idempotency_key: cancelled_settings.idempotency_key,
        expected_turn_id: cancelled_queued.turn.binding.turn_id,
        execution_id: JobId::new(),
        dispatch_event_id: EventId::new(),
        runtime_readiness_evidence_sha256: cancelled_readiness.sha256,
        occurred_at_ms: T0 + 25,
    };
    let cancelled_transport = HostedFixtureTransport::responding(hosted_response());
    let cancelled_observer = cancelled_transport.clone();
    let mut cancelled_adapter = OpenRouterAdapter::new(
        hosted_profile.clone(),
        &mut vault,
        handle_id,
        cancelled_transport,
    )
    .expect("cancelled adapter");
    let cancelled_dispatched = platform
        .admit_openrouter_model_turn_dispatch(&cancelled_dispatch_request, &cancelled_adapter)
        .expect("admit cancellation fixture");
    let cancelled_execution = platform
        .execute_admitted_openrouter_model_turn(
            &CumulativeHostedModelExecutionRequest {
                turn_id: cancelled_dispatched.binding.turn_id,
                execution_id: cancelled_dispatched.binding.execution_id,
            },
            &mut cancelled_adapter,
            &mut || true,
            &mut || T0 + 26,
        )
        .expect("retain cancellation before credential resolution");
    assert_eq!(
        cancelled_execution.terminal.outcome,
        ModelTurnOutcome::Cancelled
    );
    assert!(cancelled_execution.usage.is_none());
    assert_eq!(cancelled_observer.calls(), 0);
    assert_eq!(
        platform
            .memory()
            .hosted_campaign_cost(proposed.proposal.task_id, platform.evidence())
            .unwrap()
            .total_exposure_nano_usd,
        250,
        "a proven pre-dispatch cancellation must release its reservation"
    );
    let cancelled_settled = platform
        .settle_model_turn_terminal_result(&ModelTurnTerminalSettlement {
            execution_id: cancelled_execution.terminal.execution_id,
            event_id: EventId::new(),
            notification_id: NotificationId::new(),
            occurred_at_ms: T0 + 26,
            rationale: "cancelled before credential resolution and network egress".into(),
        })
        .expect("settle pre-dispatch cancellation");
    assert_eq!(cancelled_settled.head.status, ModelTurnStatus::Cancelled);
    drop(cancelled_adapter);

    let mut over_budget_context = context_request.clone();
    over_budget_context.observed_utc_ms = T0 + 30;
    let over_budget_catalog = complete_catalog(T0 + 30);
    let mut over_budget_settings = settings.clone();
    over_budget_settings.idempotency_key = IdempotencyKey::new();
    over_budget_settings.queued_at_ms = T0 + 30;
    over_budget_settings.must_start_by_ms = T0 + 60_000;
    let over_budget_queued = platform
        .queue_background_model_turn(
            &over_budget_context,
            &over_budget_settings,
            &over_budget_catalog,
            count_messages,
        )
        .expect("queue known-cost rejection turn");
    let over_budget_readiness = platform
        .evidence()
        .put_bytes(b"hosted over-budget fixture ready")
        .expect("retain over-budget readiness");
    let over_budget_dispatch_request = CumulativeModelDispatchRequest {
        input_idempotency_key: over_budget_settings.idempotency_key,
        expected_turn_id: over_budget_queued.turn.binding.turn_id,
        execution_id: JobId::new(),
        dispatch_event_id: EventId::new(),
        runtime_readiness_evidence_sha256: over_budget_readiness.sha256,
        occurred_at_ms: T0 + 31,
    };
    let (_over_vault_root, mut over_vault, over_handle_id) = hosted_vault();
    let over_transport = HostedFixtureTransport::responding(hosted_over_budget_response());
    let over_observer = over_transport.clone();
    let mut over_adapter = OpenRouterAdapter::new(
        hosted_profile.clone(),
        &mut over_vault,
        over_handle_id,
        over_transport,
    )
    .expect("over-budget adapter");
    let over_dispatched = platform
        .admit_openrouter_model_turn_dispatch(&over_budget_dispatch_request, &over_adapter)
        .expect("reserve known-cost rejection turn");
    let over_execution = platform
        .execute_admitted_openrouter_model_turn(
            &CumulativeHostedModelExecutionRequest {
                turn_id: over_dispatched.binding.turn_id,
                execution_id: over_dispatched.binding.execution_id,
            },
            &mut over_adapter,
            &mut || false,
            &mut || T0 + 32,
        )
        .expect("retain usage even when the local cost gate rejects output");
    assert_eq!(over_execution.terminal.outcome, ModelTurnOutcome::Failed);
    assert!(over_execution.response.is_none());
    assert_eq!(over_execution.usage.as_ref().unwrap().cost_nano_usd, 1_250);
    assert_eq!(over_observer.calls(), 1);
    let rejected_cost = platform
        .memory()
        .hosted_campaign_cost(proposed.proposal.task_id, platform.evidence())
        .expect("rejected result still retains charged cost");
    assert_eq!(rejected_cost.known_cost_nano_usd, 1_500);
    assert_eq!(rejected_cost.total_exposure_nano_usd, 1_500);
    let over_settled = platform
        .settle_model_turn_terminal_result(&ModelTurnTerminalSettlement {
            execution_id: over_execution.terminal.execution_id,
            event_id: EventId::new(),
            notification_id: NotificationId::new(),
            occurred_at_ms: T0 + 32,
            rationale: "charged usage retained although over-budget output was rejected".into(),
        })
        .expect("settle known-cost failure");
    assert_eq!(over_settled.head.status, ModelTurnStatus::Failed);
    drop(over_adapter);

    let mut late_context = context_request.clone();
    late_context.observed_utc_ms = T0 + 35;
    let late_catalog = complete_catalog(T0 + 35);
    let mut late_settings = settings.clone();
    late_settings.idempotency_key = IdempotencyKey::new();
    late_settings.queued_at_ms = T0 + 35;
    late_settings.must_start_by_ms = T0 + 36;
    late_settings.maximum_runtime_ms = 1;
    let late_queued = platform
        .queue_background_model_turn(&late_context, &late_settings, &late_catalog, count_messages)
        .expect("queue post-I/O deadline turn");
    let late_readiness = platform
        .evidence()
        .put_bytes(b"hosted late-response fixture ready")
        .expect("retain late-response readiness");
    let (_late_vault_root, mut late_vault, late_handle_id) = hosted_vault();
    let late_transport = HostedFixtureTransport::responding(hosted_response());
    let late_observer = late_transport.clone();
    let mut late_adapter = OpenRouterAdapter::new(
        hosted_profile.clone(),
        &mut late_vault,
        late_handle_id,
        late_transport,
    )
    .expect("late-response adapter");
    let late_dispatched = platform
        .admit_openrouter_model_turn_dispatch(
            &CumulativeModelDispatchRequest {
                input_idempotency_key: late_settings.idempotency_key,
                expected_turn_id: late_queued.turn.binding.turn_id,
                execution_id: JobId::new(),
                dispatch_event_id: EventId::new(),
                runtime_readiness_evidence_sha256: late_readiness.sha256,
                occurred_at_ms: T0 + 36,
            },
            &late_adapter,
        )
        .expect("admit post-I/O deadline turn");
    let late_execution = platform
        .execute_admitted_openrouter_model_turn(
            &CumulativeHostedModelExecutionRequest {
                turn_id: late_dispatched.binding.turn_id,
                execution_id: late_dispatched.binding.execution_id,
            },
            &mut late_adapter,
            &mut || false,
            &mut || {
                assert_eq!(late_observer.calls(), 1, "clock must follow provider I/O");
                T0 + 38
            },
        )
        .expect("retain a provider response that arrived after the durable deadline");
    assert_eq!(late_execution.terminal.outcome, ModelTurnOutcome::TimedOut);
    assert!(late_execution.response.is_none());
    assert_eq!(late_execution.usage.as_ref().unwrap().cost_nano_usd, 250);
    let late_settled = platform
        .settle_model_turn_terminal_result(&ModelTurnTerminalSettlement {
            execution_id: late_execution.terminal.execution_id,
            event_id: EventId::new(),
            notification_id: NotificationId::new(),
            occurred_at_ms: T0 + 38,
            rationale: "provider response arrived after the durable scheduler deadline".into(),
        })
        .expect("settle post-I/O timeout");
    assert_eq!(late_settled.head.status, ModelTurnStatus::TimedOut);
    drop(late_adapter);

    let mut second_context = context_request.clone();
    second_context.observed_utc_ms = T0 + 40;
    let second_catalog = complete_catalog(T0 + 40);
    let mut second_settings = settings.clone();
    second_settings.idempotency_key = IdempotencyKey::new();
    second_settings.queued_at_ms = T0 + 40;
    second_settings.must_start_by_ms = T0 + 60_000;
    let second_queued = platform
        .queue_background_model_turn(
            &second_context,
            &second_settings,
            &second_catalog,
            count_messages,
        )
        .expect("queue crash-window hosted turn");
    let second_readiness = platform
        .evidence()
        .put_bytes(b"second hosted fixture ready before simulated controller crash")
        .expect("retain second readiness");
    let second_dispatch_request = CumulativeModelDispatchRequest {
        input_idempotency_key: second_settings.idempotency_key,
        expected_turn_id: second_queued.turn.binding.turn_id,
        execution_id: JobId::new(),
        dispatch_event_id: EventId::new(),
        runtime_readiness_evidence_sha256: second_readiness.sha256,
        occurred_at_ms: T0 + 50,
    };
    let unused_transport = HostedFixtureTransport::responding(hosted_response());
    let unused_observer = unused_transport.clone();
    let second_adapter = OpenRouterAdapter::new(
        hosted_profile.clone(),
        &mut vault,
        handle_id,
        unused_transport,
    )
    .expect("second hosted adapter");
    let second_dispatched = platform
        .admit_openrouter_model_turn_dispatch(&second_dispatch_request, &second_adapter)
        .expect("admit before simulated crash");
    assert_eq!(unused_observer.calls(), 0);
    drop(second_adapter);
    drop(platform);

    let mut reopened = CumulativePlatform::open(&config, T0 + 100).expect("restart platform");
    let restart_transport = HostedFixtureTransport::responding(hosted_response());
    let restart_observer = restart_transport.clone();
    let mut restart_adapter =
        OpenRouterAdapter::new(hosted_profile, &mut vault, handle_id, restart_transport)
            .expect("restart adapter");
    let reconcile_request = CumulativeHostedModelExecutionRequest {
        turn_id: second_dispatched.binding.turn_id,
        execution_id: second_dispatched.binding.execution_id,
    };
    assert!(matches!(
        reopened.execute_admitted_openrouter_model_turn(
            &reconcile_request,
            &mut restart_adapter,
            &mut || false,
            &mut || panic!("restart without execution authority must not sample completion"),
        ),
        Err(CumulativePlatformError::HostedExecutionAuthorityUnavailable)
    ));
    assert_eq!(restart_observer.calls(), 0, "restart must not redispatch");
    let quarantined = reopened
        .reconcile_in_doubt_openrouter_model_turn(&reconcile_request, T0 + 101)
        .expect("conservatively reconcile unknown outcome");
    assert_eq!(quarantined.terminal.outcome, ModelTurnOutcome::Quarantined);
    assert_eq!(
        quarantined.terminal.runtime_disposition,
        ModelRuntimeDisposition::Quarantined
    );
    assert_eq!(restart_observer.calls(), 0);
    let exposure = reopened
        .memory()
        .hosted_campaign_cost(proposed.proposal.task_id, reopened.evidence())
        .expect("restart-safe cost exposure");
    assert_eq!(exposure.known_cost_nano_usd, 1_750);
    assert_eq!(exposure.quarantined_reservation_nano_usd, 1_000);
    assert_eq!(exposure.total_exposure_nano_usd, 2_750);
    let health = reopened
        .verify()
        .expect("full cumulative integrity after quarantine");
    assert_eq!(health.memory_logical_integrity.model_turn_bindings, 5);
    assert_eq!(
        health.memory_logical_integrity.model_turn_dispatch_bindings,
        5
    );
    assert_eq!(
        health.memory_logical_integrity.model_turn_terminal_results,
        5
    );
}

#[test]
fn owner_message_queued_during_inference_keeps_original_time_and_delivers_after_restart() {
    let root = tempfile::tempdir().unwrap();
    let config = config(root.path().join("state"));
    let mut platform = CumulativePlatform::open(&config, T0).unwrap();
    let key = IdempotencyKey::new();
    let proposed = platform.propose_owner_task(&proposal_request(key)).unwrap();
    let approved = platform.decide_owner_task(&OwnerTaskDecisionRequest {
        idempotency_key:key, expected_proposal_evidence_sha256:proposed.evidence_sha256,
        decision:OwnerTaskDecisionKind::Approve, decided_at_ms:T0+3,
    }).unwrap();
    let node_id = approved.settlement.start.as_ref().unwrap().node_bindings.by_label["compile-background-context"];
    let active = platform.memory().active_goal_plan(proposed.proposal.task_id).unwrap();
    let parent = platform.memory().message(proposed.proposal.source_message_id).unwrap();
    let assistant_id = local_ai_core::MessageId::new();
    drop(platform);
    let mut memory = local_ai_memory::MemoryStore::open(config.state.directory.join("memory.db"),T0+30).unwrap();
    memory.append_message(&local_ai_memory::NewMessage {
        message_id:assistant_id,conversation_id:parent.conversation_id,branch_id:parent.branch_id,
        role:local_ai_memory::MessageRole::Assistant,content:"Response finished after the owner's new idea arrived.".into(),
        occurred_at_ms:T0+30,parent_message_id:Some(parent.message_id),
        retry_of_message_id:None,edit_of_message_id:None,
    }).unwrap();
    drop(memory);
    let mut platform = CumulativePlatform::open(&config,T0+31).unwrap();
    let request = OwnerFollowupRequest {
        idempotency_key:IdempotencyKey::new(),task_id:proposed.proposal.task_id,
        owner_prompt:FOLLOWUP_ONE.into(),owner_iana_zone:"America/Phoenix".into(),
        session_started_at_ms:T0,prompt_occurred_at_ms:T0+20,received_at_ms:T0+21,
    };
    let receipt = platform.ingest_owner_followup(&request).unwrap();
    assert_eq!(receipt.followup.parent_message_id,assistant_id);
    assert_eq!(receipt.followup.request.prompt_occurred_at_ms,T0+20);
    assert_eq!(platform.memory().time_context(receipt.followup.message_id).unwrap().observed_utc_ms,T0+20);
    drop(platform);
    let mut platform = CumulativePlatform::open(&config,T0+40).unwrap();
    assert_eq!(platform.ingest_owner_followup(&request).unwrap().evidence_sha256,receipt.evidence_sha256);
    let context = platform.compile_foreground_task_context(&CumulativeForegroundContextRequest {
        idempotency_key:request.idempotency_key,expected_followup_evidence_sha256:receipt.evidence_sha256,
        node_id,context_window_tokens:8000,reserved_output_tokens:512,additional_items:Vec::new(),
    },count_messages).unwrap();
    assert_eq!(context.messages[1].role,ModelRole::User);
    assert_eq!(text(&context.messages[1]),FOLLOWUP_ONE);
    assert_eq!(platform.memory().active_goal_plan(request.task_id).unwrap().goal.integrity_sha256,
        active.goal.integrity_sha256);
    let mut out_of_order = request.clone();
    out_of_order.idempotency_key = IdempotencyKey::new();
    out_of_order.prompt_occurred_at_ms = T0+19;
    assert!(matches!(platform.ingest_owner_followup(&out_of_order),
        Err(CumulativePlatformError::OwnerFollowup(OwnerFollowupError::InvalidRequest))));
}

#[test]
#[allow(clippy::too_many_lines)]
fn fresh_followups_are_fifo_foreground_turns_and_cannot_rewrite_the_goal() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let config = config(parent.path().join("state"));
    let task_key = IdempotencyKey::new();
    let mut platform = CumulativePlatform::open(&config, T0).expect("open platform");
    let proposed = platform
        .propose_owner_task(&proposal_request(task_key))
        .expect("propose owner task");
    let approved = platform
        .decide_owner_task(&OwnerTaskDecisionRequest {
            idempotency_key: task_key,
            expected_proposal_evidence_sha256: proposed.evidence_sha256,
            decision: OwnerTaskDecisionKind::Approve,
            decided_at_ms: T0 + 3,
        })
        .expect("approve owner task");
    let start = approved
        .settlement
        .start
        .as_ref()
        .expect("approved task start");
    let node_id = start.node_bindings.by_label["compile-background-context"];
    let initial_active = platform
        .memory()
        .active_goal_plan(proposed.proposal.task_id)
        .expect("initial active goal");

    let first_key = IdempotencyKey::new();
    let first_request = OwnerFollowupRequest {
        idempotency_key: first_key,
        task_id: proposed.proposal.task_id,
        owner_prompt: FOLLOWUP_ONE.to_owned(),
        owner_iana_zone: "America/Phoenix".to_owned(),
        session_started_at_ms: T0,
        prompt_occurred_at_ms: T0 + 10,
        received_at_ms: T0 + 11,
    };
    let first = platform
        .ingest_owner_followup(&first_request)
        .expect("ingest first follow-up");
    assert_eq!(
        platform
            .memory()
            .message(first.followup.message_id)
            .expect("first durable message")
            .content,
        FOLLOWUP_ONE
    );
    assert_eq!(
        first.followup.parent_message_id,
        proposed.proposal.source_message_id
    );
    assert_eq!(first.followup.previous_owner_interaction_at_ms, T0 + 1);
    let mut changed_first = first_request.clone();
    changed_first.owner_prompt.push_str(" changed");
    assert!(matches!(
        platform.ingest_owner_followup(&changed_first),
        Err(CumulativePlatformError::OwnerFollowup(
            OwnerFollowupError::IdempotencyConflict
        ))
    ));

    let second_key = IdempotencyKey::new();
    let second = platform
        .ingest_owner_followup(&OwnerFollowupRequest {
            idempotency_key: second_key,
            task_id: proposed.proposal.task_id,
            owner_prompt: FOLLOWUP_TWO.to_owned(),
            owner_iana_zone: "America/Phoenix".to_owned(),
            session_started_at_ms: T0,
            prompt_occurred_at_ms: T0 + 20,
            received_at_ms: T0 + 21,
        })
        .expect("ingest second follow-up");
    assert_eq!(second.followup.parent_message_id, first.followup.message_id);
    assert_eq!(second.followup.previous_owner_interaction_at_ms, T0 + 10);

    let second_context_request = CumulativeForegroundContextRequest {
        idempotency_key: second_key,
        expected_followup_evidence_sha256: second.evidence_sha256,
        node_id,
        context_window_tokens: 8_000,
        reserved_output_tokens: 512,
        additional_items: Vec::new(),
    };
    assert!(matches!(
        platform.compile_foreground_task_context(&second_context_request, count_messages),
        Err(CumulativePlatformError::OwnerFollowup(
            OwnerFollowupError::NotPending
        ))
    ));

    let first_context_request = CumulativeForegroundContextRequest {
        idempotency_key: first_key,
        expected_followup_evidence_sha256: first.evidence_sha256,
        node_id,
        context_window_tokens: 8_000,
        reserved_output_tokens: 512,
        additional_items: Vec::new(),
    };
    let foreground = platform
        .compile_foreground_task_context(&first_context_request, count_messages)
        .expect("compile first foreground turn");
    assert_eq!(foreground.messages[0].role, ModelRole::System);
    assert_eq!(foreground.messages[1].role, ModelRole::User);
    assert!(text(&foreground.messages[0]).contains(PLATFORM_GOAL));
    assert!(!text(&foreground.messages[0]).contains(FOLLOWUP_ONE));
    assert_eq!(text(&foreground.messages[1]), FOLLOWUP_ONE);
    assert_eq!(
        platform
            .compile_foreground_task_context(&first_context_request, count_messages)
            .expect("exact foreground replay"),
        foreground
    );

    let classification_request = OwnerFollowupClassificationRequest {
        idempotency_key: first_key,
        expected_followup_evidence_sha256: first.evidence_sha256,
        kind: OwnerFollowupDispositionKind::ProposeGoalRevision,
        rationale: "The message requests a separately approved goal revision proposal.".to_owned(),
        classified_at_ms: T0 + 30,
    };
    let classified = platform
        .classify_owner_followup(&classification_request)
        .expect("classify revision proposal");
    assert_eq!(
        classified.classification.disposition.kind,
        local_ai_memory::DispositionKind::Control
    );
    assert_eq!(
        platform
            .memory()
            .active_goal_plan(proposed.proposal.task_id)
            .expect("goal after classification"),
        initial_active
    );
    assert!(matches!(
        platform.compile_foreground_task_context(&first_context_request, count_messages),
        Err(CumulativePlatformError::OwnerFollowup(
            OwnerFollowupError::NotPending
        ))
    ));

    let second_foreground = platform
        .compile_foreground_task_context(&second_context_request, count_messages)
        .expect("second becomes FIFO foreground turn");
    assert_eq!(text(&second_foreground.messages[1]), FOLLOWUP_TWO);
    let health = platform.verify().expect("verify follow-up state");
    assert_eq!(health.owner_followups.followups, 2);
    assert_eq!(health.owner_followups.pending, 1);
    assert_eq!(health.owner_followups.revision_proposals, 1);

    drop(platform);
    let mut reopened = CumulativePlatform::open(&config, T0 + 100).expect("reopen platform");
    assert_eq!(
        reopened
            .classify_owner_followup(&classification_request)
            .expect("replay exact classification"),
        classified
    );
    assert_eq!(
        reopened
            .compile_foreground_task_context(&second_context_request, count_messages)
            .expect("second foreground after restart"),
        second_foreground
    );
}

#[test]
fn followup_journal_recovers_staging_and_rejects_tampering() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let config = config(parent.path().join("state"));
    let task_key = IdempotencyKey::new();
    let mut platform = CumulativePlatform::open(&config, T0).expect("open platform");
    let proposed = platform
        .propose_owner_task(&proposal_request(task_key))
        .expect("propose owner task");
    platform
        .decide_owner_task(&OwnerTaskDecisionRequest {
            idempotency_key: task_key,
            expected_proposal_evidence_sha256: proposed.evidence_sha256,
            decision: OwnerTaskDecisionKind::Approve,
            decided_at_ms: T0 + 3,
        })
        .expect("approve owner task");
    let invalid_key = IdempotencyKey::new();
    assert!(matches!(
        platform.ingest_owner_followup(&OwnerFollowupRequest {
            idempotency_key: invalid_key,
            task_id: proposed.proposal.task_id,
            owner_prompt: FOLLOWUP_ONE.to_owned(),
            owner_iana_zone: "not/a-time-zone".to_owned(),
            session_started_at_ms: T0,
            prompt_occurred_at_ms: T0 + 10,
            received_at_ms: T0 + 11,
        }),
        Err(CumulativePlatformError::OwnerFollowup(
            OwnerFollowupError::InvalidRequest
        ))
    ));
    assert!(
        !platform
            .owner_followups()
            .root()
            .join(format!("followup-{invalid_key}.json"))
            .exists()
    );
    let key = IdempotencyKey::new();
    let followup = platform
        .ingest_owner_followup(&OwnerFollowupRequest {
            idempotency_key: key,
            task_id: proposed.proposal.task_id,
            owner_prompt: FOLLOWUP_ONE.to_owned(),
            owner_iana_zone: "America/Phoenix".to_owned(),
            session_started_at_ms: T0,
            prompt_occurred_at_ms: T0 + 10,
            received_at_ms: T0 + 11,
        })
        .expect("ingest follow-up");
    let root = platform.owner_followups().root().to_owned();
    let followup_path = root.join(format!("followup-{key}.json"));
    let followup_staging = root.join(format!(".followup-{key}.json.staging"));
    drop(platform);
    fs::rename(&followup_path, &followup_staging).expect("stage follow-up publication");

    let mut recovered = CumulativePlatform::open(&config, T0 + 20).expect("recover follow-up");
    assert!(followup_path.is_file());
    assert!(!followup_staging.exists());
    let classification_request = OwnerFollowupClassificationRequest {
        idempotency_key: key,
        expected_followup_evidence_sha256: followup.evidence_sha256,
        kind: OwnerFollowupDispositionKind::Control,
        rationale: "The message guides the current goal without revising it.".to_owned(),
        classified_at_ms: T0 + 30,
    };
    recovered
        .classify_owner_followup(&classification_request)
        .expect("classify recovered follow-up");
    let classification_path = root.join(format!("classification-{key}.json"));
    let classification_staging = root.join(format!(".classification-{key}.json.staging"));
    drop(recovered);
    fs::rename(&classification_path, &classification_staging)
        .expect("stage classification publication");

    let verified = CumulativePlatform::open(&config, T0 + 40).expect("recover classification");
    assert!(classification_path.is_file());
    assert!(!classification_staging.exists());
    assert_eq!(
        verified
            .verify()
            .expect("verify recovered journal")
            .owner_followups
            .controls,
        1
    );
    drop(verified);

    let mut changed: serde_json::Value =
        serde_json::from_slice(&fs::read(&followup_path).expect("read retained follow-up"))
            .expect("parse retained follow-up");
    changed["request"]["owner_prompt"] = serde_json::json!("tampered prompt");
    fs::write(
        &followup_path,
        serde_json::to_vec_pretty(&changed).expect("serialize tamper"),
    )
    .expect("tamper retained follow-up");
    assert!(matches!(
        CumulativePlatform::open(&config, T0 + 50),
        Err(CumulativePlatformError::OwnerFollowup(
            OwnerFollowupError::InvalidRecord | OwnerFollowupError::EvidenceMismatch
        ))
    ));
}

#[test]
#[allow(clippy::too_many_lines)] // Keep the CLI retain, classify, and restart audit together.
fn shipped_followup_commands_retain_and_classify_without_goal_mutation() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let state_root = parent.path().join("state");
    let config = config(state_root.clone());
    let task_key = IdempotencyKey::new();
    let mut platform =
        CumulativePlatform::open_owner_monitored(&config, T0).expect("open platform");
    let proposed = platform
        .propose_owner_task(&proposal_request(task_key))
        .expect("propose owner task");
    platform
        .decide_owner_task(&OwnerTaskDecisionRequest {
            idempotency_key: task_key,
            expected_proposal_evidence_sha256: proposed.evidence_sha256,
            decision: OwnerTaskDecisionKind::Approve,
            decided_at_ms: T0 + 3,
        })
        .expect("approve owner task");
    let expected_goal = platform
        .memory()
        .active_goal_plan(proposed.proposal.task_id)
        .expect("active goal before CLI follow-up");
    drop(platform);

    let config_path = parent.path().join("platform.toml");
    fs::write(
        &config_path,
        format!(
            r"format_version = 1

[operation]
offline_by_default = true
automatic_cloud_fallback = false

[state]
directory = {state_root:?}

[controller]
sqlite_busy_timeout_ms = 5000
max_event_json_bytes = 1048576
max_evidence_bytes = 1073741824
",
        ),
    )
    .expect("write platform config");
    let followup_key = IdempotencyKey::new();
    let request_path = parent.path().join("followup.json");
    fs::write(
        &request_path,
        serde_json::to_vec_pretty(&OwnerFollowupRequest {
            idempotency_key: followup_key,
            task_id: proposed.proposal.task_id,
            owner_prompt: FOLLOWUP_TWO.to_owned(),
            owner_iana_zone: "America/Phoenix".to_owned(),
            session_started_at_ms: T0,
            prompt_occurred_at_ms: T0 + 10,
            received_at_ms: T0 + 11,
        })
        .expect("serialize follow-up request"),
    )
    .expect("write follow-up request");
    let retained = run_cli(&[
        "ingest-owner-followup",
        config_path.to_str().expect("config path"),
        request_path.to_str().expect("request path"),
    ]);
    assert_eq!(retained["status"], "retained");
    assert_eq!(
        retained["receipt"]["followup"]["request"]["owner_prompt"],
        FOLLOWUP_TWO
    );

    let classification_path = parent.path().join("classification.json");
    fs::write(
        &classification_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "idempotency_key": followup_key,
            "expected_followup_evidence_sha256": retained["receipt"]["evidence_sha256"],
            "kind": "answer_only",
            "rationale": "This owner turn requests a status answer, not a goal revision.",
            "classified_at_ms": T0 + 20,
        }))
        .expect("serialize classification request"),
    )
    .expect("write classification request");
    let classified = run_cli(&[
        "classify-owner-followup",
        config_path.to_str().expect("config path"),
        classification_path.to_str().expect("classification path"),
    ]);
    assert_eq!(classified["status"], "classified");
    assert_eq!(
        classified["receipt"]["classification"]["request"]["kind"],
        "answer_only"
    );

    let reopened =
        CumulativePlatform::open_owner_monitored(&config, T0 + 30).expect("reopen platform");
    assert_eq!(
        reopened
            .memory()
            .active_goal_plan(proposed.proposal.task_id)
            .expect("active goal after CLI classification"),
        expected_goal
    );
    let health = reopened.verify().expect("verify CLI follow-up");
    assert_eq!(health.owner_followups.followups, 1);
    assert_eq!(health.owner_followups.answered, 1);
    assert_eq!(health.owner_followups.pending, 0);
}

const LIVE_GEMMA_MODEL: &str = "google/gemma-4-31b-it:free";
const LIVE_GEMMA_PROVIDER: &str = "Google AI Studio";
const LIVE_MODEL_MARKER: &str = "PLATFORM_MODEL_QUALIFIER_OK";

fn required_live_path(name: &str) -> PathBuf {
    PathBuf::from(
        std::env::var_os(name)
            .unwrap_or_else(|| panic!("{name} must name an exact qualification file")),
    )
}

struct LiveCatalogSnapshot {
    bytes: Vec<u8>,
    modified_at_ms: i64,
}

fn read_live_catalog(name: &str) -> LiveCatalogSnapshot {
    let path = required_live_path(name);
    let metadata = fs::symlink_metadata(&path).expect("live catalog metadata");
    assert!(metadata.is_file());
    assert!(!metadata.file_type().is_symlink());
    assert!(metadata.len() <= 16 * 1024 * 1024);
    let modified_at_ms = i64::try_from(
        metadata
            .modified()
            .expect("live catalog modification time")
            .duration_since(UNIX_EPOCH)
            .expect("live catalog timestamp after epoch")
            .as_millis(),
    )
    .expect("bounded live catalog timestamp");
    LiveCatalogSnapshot {
        bytes: fs::read(path).expect("read bounded live catalog"),
        modified_at_ms,
    }
}

fn live_proposal_request(key: IdempotencyKey, at_ms: i64) -> OwnerTaskProposalRequest {
    OwnerTaskProposalRequest {
        idempotency_key: key,
        profile_id: Some(ProfileId::new()),
        project_id: Some(ProjectId::new()),
        owner_prompt: "Start one explicitly authorized public synthetic model qualifier."
            .to_owned(),
        proposal: AgentGoalPlanProposal {
            immutable_objective: format!(
                "For public synthetic qualification only, return exactly {LIVE_MODEL_MARKER}."
            ),
            success_criteria: vec![format!(
                "The hosted response is exactly {LIVE_MODEL_MARKER}, and platform evidence settles once."
            )],
            constraints: vec![
                "Send no repository, memory, school, owner, or credential content.".to_owned(),
                "Use the exact free model and exact upstream provider without fallback.".to_owned(),
            ],
            non_goals: vec![
                "Do not qualify local GPU behavior or promote Stage 6.".to_owned(),
                "Do not diagnose the common platform from model output quality alone.".to_owned(),
            ],
            plan_reason: "Separate hosted transport/platform behavior from exact-model behavior."
                .to_owned(),
            nodes: vec![AgentPlanNodeProposal {
                label: "public-synthetic-hosted-qualifier".to_owned(),
                parent_label: None,
                dependency_labels: Vec::new(),
                kind: PlanNodeKind::Task,
                objective: format!("Return exactly {LIVE_MODEL_MARKER}."),
                editable_scope: vec!["synthetic-evidence".to_owned()],
                expected_artifacts: vec!["hosted-model-scorecard".to_owned()],
                verification_keys: vec!["exact-marker-oracle".to_owned()],
                capability_requirements: vec!["model.remote.public-synthetic".to_owned()],
                tool_focus: None,
                resource_requirements: vec!["cpu".to_owned(), "public-network".to_owned()],
            }],
        },
        verifier_identity_sha256: Sha256Digest::hash(
            b"local-ai:public-synthetic-exact-marker-verifier:v1",
        ),
        owner_iana_zone: "America/Phoenix".to_owned(),
        session_started_at_ms: at_ms,
        prompt_occurred_at_ms: at_ms + 1,
        proposed_at_ms: at_ms + 2,
    }
}

#[test]
fn live_public_synthetic_proposal_passes_the_deterministic_workflow_boundary() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let config = config(parent.path().join("state"));
    let mut platform = CumulativePlatform::open(&config, T0).expect("open cumulative platform");
    let proposed = platform
        .propose_owner_task(&live_proposal_request(IdempotencyKey::new(), T0))
        .expect("propose public synthetic task");
    assert_eq!(
        proposed.proposal.request.proposal.nodes[0].editable_scope,
        ["synthetic-evidence"]
    );
    platform
        .verify()
        .expect("verify deterministic proposal boundary");
}

#[test]
#[ignore = "explicit owner-authorized OpenRouter public-synthetic live call using persistent encrypted credential"]
#[allow(clippy::too_many_lines)] // Preserve one auditable queue/admit/execute/scorecard path.
fn live_gemma_uses_cumulative_platform_and_retains_separate_model_attribution() {
    let config_path = required_live_path("LOCAL_AI_OPENROUTER_LIVE_CONFIG");
    let master_key_path = required_live_path("LOCAL_AI_OPENROUTER_LIVE_MASTER_KEY");
    let config = PlatformConfig::from_toml(
        &fs::read_to_string(config_path).expect("read live platform config"),
    )
    .expect("parse live platform config");
    assert!(config.operation.offline_by_default);
    assert!(!config.operation.automatic_cloud_fallback);
    let model_catalog = read_live_catalog("LOCAL_AI_OPENROUTER_MODEL_CATALOG");
    let endpoint_catalog = read_live_catalog("LOCAL_AI_OPENROUTER_ENDPOINT_CATALOG");
    let zdr_catalog = read_live_catalog("LOCAL_AI_OPENROUTER_ZDR_CATALOG");
    let started_at_ms = wall_clock_ms();
    let catalog_captured_at_ms = [
        model_catalog.modified_at_ms,
        endpoint_catalog.modified_at_ms,
        zdr_catalog.modified_at_ms,
    ]
    .into_iter()
    .max()
    .expect("three catalog timestamps");
    assert!(catalog_captured_at_ms <= started_at_ms);
    assert!(started_at_ms - catalog_captured_at_ms <= 5 * 60 * 1_000);
    let catalog_attestation = attest_openrouter_catalogs(
        &model_catalog.bytes,
        &endpoint_catalog.bytes,
        &zdr_catalog.bytes,
        LIVE_GEMMA_MODEL,
        LIVE_GEMMA_PROVIDER,
        catalog_captured_at_ms,
    )
    .expect("attest exact current OpenRouter catalogs");
    assert_eq!(catalog_attestation.prompt_nano_usd_per_token, 0);
    assert_eq!(catalog_attestation.completion_nano_usd_per_token, 0);
    assert!(!catalog_attestation.zdr);

    let model_identity = ModelIdentity {
        model: LIVE_GEMMA_MODEL.to_owned(),
        model_revision: catalog_attestation.canonical_model.clone(),
        artifact_sha256: remote_weight_artifact_unknown_sha256(),
        quantization: "remote-provider-managed-unknown".to_owned(),
        runtime: "openrouter".to_owned(),
        runtime_revision: "chat-completions-v1".to_owned(),
        hardware_profile: format!("remote:{}:unknown", catalog_attestation.provider_tag),
        inference_mode: InferenceMode::HostOffload,
        locality: Locality::Remote,
        egress_policy: EgressPolicy::OwnerAuthorizedSession,
        multimodal_enabled: false,
    };

    let mut platform =
        CumulativePlatform::open(&config, started_at_ms).expect("open persistent platform");
    let task_key = IdempotencyKey::new();
    let proposed = platform
        .propose_owner_task(&live_proposal_request(task_key, started_at_ms))
        .expect("propose public synthetic task");
    let approved = platform
        .decide_owner_task(&OwnerTaskDecisionRequest {
            idempotency_key: task_key,
            expected_proposal_evidence_sha256: proposed.evidence_sha256,
            decision: OwnerTaskDecisionKind::Approve,
            decided_at_ms: started_at_ms + 3,
        })
        .expect("approve public synthetic task");
    let start = approved.settlement.start.as_ref().expect("start live task");
    let node_id = start.node_bindings.by_label["public-synthetic-hosted-qualifier"];
    let worker_id = WorkerId::new();
    platform
        .register_worker(&WorkerRegistrationDraft {
            worker_id,
            controller_instance: "cumulative-openrouter-live-qualifier".to_owned(),
            executable_sha256: Sha256Digest::hash(b"cumulative-openrouter-live-qualifier-v1"),
            host_boot_sha256: Sha256Digest::hash(b"remote-model-no-local-accelerator"),
            registered_at_ms: started_at_ms + 4,
        })
        .expect("register live qualifier worker");
    platform
        .claim_worker_lease(&WorkerLeaseClaim {
            event_id: EventId::new(),
            expiry_event_id: None,
            lease_id: WorkerLeaseId::new(),
            worker_id,
            task_id: proposed.proposal.task_id,
            lane: WorkerLane::Background,
            plan_id: start.start.plan.plan_id,
            plan_revision: start.start.plan.revision,
            plan_integrity_sha256: start.start.plan.integrity_sha256,
            expected_generation: 0,
            claimed_at_ms: started_at_ms + 5,
            expires_at_ms: started_at_ms + 300_000,
            hard_deadline_at_ms: started_at_ms + 600_000,
            reconciliation: Vec::new(),
        })
        .expect("claim live qualifier worker");
    let continuation =
        format!("PUBLIC_SYNTHETIC_TEST: Reply with exactly {LIVE_MODEL_MARKER} and nothing else.");
    let continuation_receipt = platform
        .evidence()
        .put_bytes(continuation.as_bytes())
        .expect("retain synthetic continuation");
    let context_request = CumulativeBackgroundContextRequest {
        task_id: proposed.proposal.task_id,
        node_id,
        continuation,
        continuation_evidence_sha256: continuation_receipt.sha256,
        observed_utc_ms: started_at_ms + 10,
        owner_iana_zone: "America/Phoenix".to_owned(),
        session_started_at_ms: started_at_ms,
        previous_owner_interaction_at_ms: Some(started_at_ms + 1),
        context_window_tokens: 32_768,
        reserved_output_tokens: 128,
        recent_tool_exchanges: Vec::new(),
        additional_items: vec![ContextItem::new(
            "public-synthetic-scope",
            ContextItemClass::CurrentEvidence,
            "PUBLIC_SYNTHETIC_SCOPE: no private content; exact-output oracle is active",
            vec!["policy:public-synthetic-non-zdr".to_owned()],
        )],
    };
    let tool_catalog = complete_catalog(started_at_ms + 10);
    let settings = CumulativeModelTurnSettings {
        owned_tool_state: None,
        numbered_arguments: false, readable_arguments: false,
        auto_thinking: false,
        thinking_budget_percent: None,
        tool_interface_v2: false,
        idempotency_key: IdempotencyKey::new(),
        model_identity: model_identity.clone(),
        selected_tools: Vec::new(),
        historical_tool_names: Vec::new(),
        tool_call_constraint: None,
        output_constraint: None,
        reasoning_effort: ReasoningEffort::Low,
        max_reasoning_tokens: None,
        summary_reserve_tokens: 0,
        generation_episode_tokens: 0,
        sampling: SamplingParameters::greedy(),
        queued_at_ms: started_at_ms + 10,
        must_start_by_ms: started_at_ms + 60_000,
        maximum_runtime_ms: 120_000,
    };
    let queued = platform
        .queue_background_model_turn(&context_request, &settings, &tool_catalog, count_messages)
        .expect("queue hosted turn through cumulative platform");
    let encoded_messages =
        serde_json::to_vec(&queued.model_request.messages).expect("encode model messages");
    assert!(
        !encoded_messages
            .windows(OWNER_PROMPT.len())
            .any(|window| window == OWNER_PROMPT.as_bytes())
    );

    let reasoning = if catalog_attestation
        .reasoning
        .supported_efforts
        .as_ref()
        .is_some_and(|efforts| efforts.contains("low"))
    {
        OpenRouterReasoningProfile {
            low: Some("low".to_owned()),
            high: None,
            max: None,
            provider_default: None,
            supports_token_budget: false,
        }
    } else {
        assert!(catalog_attestation.reasoning.supported_efforts.is_none());
        assert!(!catalog_attestation.reasoning.mandatory);
        assert!(!catalog_attestation.reasoning.default_enabled);
        OpenRouterReasoningProfile {
            low: None,
            high: None,
            max: None,
            provider_default: Some(ReasoningEffort::Low),
            supports_token_budget: false,
        }
    };
    let mut hosted_profile = OpenRouterProfile {
        identity: model_identity,
        authorized_session_id: queued.model_request.session_id,
        content_scope: OpenRouterContentScope::PublicSynthetic,
        privacy_mode: OpenRouterPrivacyMode::PublicSyntheticNonZdr,
        model_id: LIVE_GEMMA_MODEL.to_owned(),
        accepted_response_models: BTreeSet::from([
            LIVE_GEMMA_MODEL.to_owned(),
            catalog_attestation.canonical_model.clone(),
        ]),
        upstream_provider: LIVE_GEMMA_PROVIDER.to_owned(),
        context_size: 32_768,
        catalog: catalog_attestation,
        catalog_max_age: Duration::from_mins(5),
        reasoning,
        tools_enabled: false,
        structured_output_enabled: false,
        max_tools: 1,
        max_tool_calls: 1,
        max_output_bytes: 256 * 1024,
        max_reasoning_bytes: 256 * 1024,
        tool_schema_limits: ToolSchemaLimits::default(),
        transport_limits: OpenRouterTransportLimits {
            max_request_bytes: 2 * 1024 * 1024,
            max_response_bytes: 2 * 1024 * 1024,
            max_header_bytes: 64 * 1024,
            total_timeout: Duration::from_secs(90),
            connect_timeout: Duration::from_secs(10),
            response_timeout: Duration::from_secs(70),
            body_timeout: Duration::from_secs(20),
        },
        max_prompt_nano_usd_per_token: 0,
        max_completion_nano_usd_per_token: 0,
        max_request_nano_usd: 0,
        max_campaign_nano_usd: 0,
        authorized_public_request_sha256: BTreeSet::new(),
    };
    let provider_request_sha256 = openrouter_request_sha256(&hosted_profile, &queued.model_request)
        .expect("preauthorize exact public request");
    hosted_profile
        .authorized_public_request_sha256
        .insert(provider_request_sha256);

    let master_key = OwnerPrivateFileMasterKeyProvider::load_or_initialize(
        platform.identity().integrity_sha256,
        &master_key_path,
        true,
    )
    .expect("load persistent vault master key");
    let mut vault = CredentialVault::open_with_key(
        platform.layout().tool_runtime.join("credentials.sqlite3"),
        master_key.key,
    )
    .expect("open persistent encrypted credential vault");
    let credentials = vault.list().expect("list credential identities");
    let [credential] = credentials.as_slice() else {
        panic!(
            "expected exactly one imported credential, found {}",
            credentials.len()
        )
    };
    assert_eq!(credential.service, "openrouter.ai");
    assert_eq!(credential.purpose, "hosted model inference");
    let dispatch_at_ms = wall_clock_ms();
    let handle = vault
        .issue_handle(
            credential.credential_id,
            OPENROUTER_ADAPTER,
            OPENROUTER_OPERATION,
            dispatch_at_ms,
            dispatch_at_ms + 300_000,
            1,
        )
        .expect("issue one-resolution hosted handle");
    let mut adapter = OpenRouterAdapter::new(
        hosted_profile,
        &mut vault,
        handle.handle_id,
        UreqOpenRouterTransport,
    )
    .expect("open exact live hosted adapter");
    let readiness = platform
        .evidence()
        .put_bytes(
            &serde_json::to_vec(&serde_json::json!({
                "schema": "local-ai.openrouter-live-readiness.v1",
                "model": LIVE_GEMMA_MODEL,
                "provider": LIVE_GEMMA_PROVIDER,
                "provider_request_sha256": provider_request_sha256,
                "tool_count": tool_catalog.receipt().tool_count,
                "gpu_used": false,
                "scope": "public_synthetic_non_zdr",
            }))
            .expect("encode readiness"),
        )
        .expect("retain live readiness");
    let dispatch_request = CumulativeModelDispatchRequest {
        input_idempotency_key: settings.idempotency_key,
        expected_turn_id: queued.turn.binding.turn_id,
        execution_id: JobId::new(),
        dispatch_event_id: EventId::new(),
        runtime_readiness_evidence_sha256: readiness.sha256,
        occurred_at_ms: dispatch_at_ms,
    };
    let dispatched = platform
        .admit_openrouter_model_turn_dispatch(&dispatch_request, &adapter)
        .expect("durably admit exact hosted request before egress");
    let execution_request = CumulativeHostedModelExecutionRequest {
        turn_id: dispatched.binding.turn_id,
        execution_id: dispatched.binding.execution_id,
    };
    let execution = platform
        .execute_admitted_openrouter_model_turn(
            &execution_request,
            &mut adapter,
            &mut || false,
            &mut wall_clock_ms,
        )
        .expect("retain live hosted terminal result");
    drop(adapter);
    let scheduler_disposition = if execution.terminal.outcome == ModelTurnOutcome::Quarantined {
        assert_eq!(
            execution.terminal.runtime_disposition,
            ModelRuntimeDisposition::Quarantined
        );
        "quarantine_retained_permit_fenced"
    } else {
        platform
            .settle_model_turn_terminal_result(&ModelTurnTerminalSettlement {
                execution_id: execution.terminal.execution_id,
                event_id: EventId::new(),
                notification_id: NotificationId::new(),
                occurred_at_ms: execution.terminal.completed_at_ms,
                rationale: "settle exact public synthetic qualifier before model-quality oracle"
                    .to_owned(),
            })
            .expect("settle live hosted result");
        "settled"
    };

    let observed_text = execution.response.as_ref().map(|response| {
        let [ContentPart::Text(text)] = response.message.content.as_slice() else {
            panic!("hosted adapter must emit one text content part")
        };
        text.clone()
    });
    let model_behavior_passed = execution.terminal.outcome == ModelTurnOutcome::Completed
        && observed_text.as_deref().map(str::trim) == Some(LIVE_MODEL_MARKER);
    let failure = execution.terminal.failure_evidence_sha256.map(|digest| {
        let receipt = platform.evidence().verify(digest).expect("failure receipt");
        let bytes = platform
            .evidence()
            .read_verified(digest, receipt.bytes, 1024 * 1024)
            .expect("read retained failure");
        serde_json::from_slice::<serde_json::Value>(&bytes).expect("failure JSON")
    });
    let failure_diagnostic = failure
        .as_ref()
        .and_then(|value| value["diagnostic"].as_str())
        .unwrap_or_default();
    let attribution = if model_behavior_passed {
        "passed"
    } else if execution.terminal.outcome == ModelTurnOutcome::Completed {
        "model"
    } else if failure_diagnostic.contains("HTTP status 429")
        || failure_diagnostic.contains("HTTP status 5")
    {
        "provider"
    } else if execution.terminal.outcome == ModelTurnOutcome::TimedOut {
        "provider_or_network"
    } else {
        "unresolved_adapter_provider_or_model"
    };
    let health = platform
        .verify()
        .expect("verify platform after live result");
    let scorecard = serde_json::json!({
        "schema": "local-ai.hosted-model-qualification-scorecard.v1",
        "source_commit": std::env::var("LOCAL_AI_SOURCE_COMMIT").ok(),
        "platform_identity_sha256": platform.identity().integrity_sha256,
        "platform_integrity": "passed",
        "tool_catalog_count": tool_catalog.receipt().tool_count,
        "tool_catalog_receipt_sha256": queued.turn.binding.catalog_receipt_sha256,
        "task_id": proposed.proposal.task_id,
        "turn_id": execution.terminal.turn_id,
        "execution_id": execution.terminal.execution_id,
        "requested_model": LIVE_GEMMA_MODEL,
        "canonical_model": execution.response.as_ref().map(|response| &response.model.model_revision),
        "upstream_provider": LIVE_GEMMA_PROVIDER,
        "content_scope": "public_synthetic",
        "privacy_mode": "public_synthetic_non_zdr",
        "fallback_allowed": false,
        "gpu_used": false,
        "catalog_captured_at_ms": catalog_captured_at_ms,
        "model_catalog_sha256": Sha256Digest::hash(&model_catalog.bytes),
        "endpoint_catalog_sha256": Sha256Digest::hash(&endpoint_catalog.bytes),
        "zdr_catalog_sha256": Sha256Digest::hash(&zdr_catalog.bytes),
        "provider_request_sha256": provider_request_sha256,
        "terminal_outcome": execution.terminal.outcome,
        "scheduler_disposition": scheduler_disposition,
        "usage": execution.usage,
        "expected_text": LIVE_MODEL_MARKER,
        "observed_text": observed_text,
        "model_behavior_passed": model_behavior_passed,
        "failure": failure,
        "attribution": attribution,
        "memory_logical_state_sha256": health.memory_logical_integrity.logical_state_sha256,
    });
    let scorecard_bytes = serde_json::to_vec_pretty(&scorecard).expect("encode scorecard");
    let scorecard_receipt = platform
        .evidence()
        .put_bytes(&scorecard_bytes)
        .expect("retain hosted model scorecard");
    println!(
        "{}",
        serde_json::json!({
            "scorecard": scorecard,
            "scorecard_sha256": scorecard_receipt.sha256,
            "scorecard_bytes": scorecard_receipt.bytes,
        })
    );
    assert!(
        model_behavior_passed,
        "exact model behavior did not pass; attribution={attribution}; scorecard={} ",
        scorecard_receipt.sha256
    );
}

#[test]
#[ignore = "report one already-retained OpenRouter terminal without credential access or redispatch"]
#[allow(clippy::too_many_lines)] // Keep the evidence reload and scorecard checks auditable together.
fn report_existing_gemma_quarantine_without_redispatch() {
    let config_path = required_live_path("LOCAL_AI_OPENROUTER_LIVE_CONFIG");
    let config = PlatformConfig::from_toml(
        &fs::read_to_string(config_path).expect("read live platform config"),
    )
    .expect("parse live platform config");
    let execution_id: JobId = serde_json::from_value(serde_json::Value::String(
        std::env::var("LOCAL_AI_OPENROUTER_EXISTING_EXECUTION_ID")
            .expect("existing execution ID must be explicit"),
    ))
    .expect("parse existing execution ID");
    let platform = CumulativePlatform::open(&config, wall_clock_ms())
        .expect("open persistent platform without hosted adapter");
    let health = platform.verify().expect("verify retained platform state");
    let terminal = platform
        .memory()
        .model_turn_terminal_result(execution_id, platform.evidence())
        .expect("load verified terminal")
        .expect("existing terminal result");
    assert_eq!(terminal.outcome, ModelTurnOutcome::Quarantined);
    assert_eq!(
        terminal.runtime_disposition,
        ModelRuntimeDisposition::Quarantined
    );
    let request = platform
        .memory()
        .model_turn_request(terminal.turn_id)
        .expect("load exact model request");
    let dispatch = platform
        .memory()
        .bound_model_dispatch(terminal.turn_id, platform.evidence())
        .expect("load verified dispatch")
        .expect("existing dispatch binding");
    let admission = dispatch
        .hosted_admission
        .as_ref()
        .expect("existing hosted admission");
    assert_eq!(admission.provider, "openrouter.ai");
    assert_eq!(admission.upstream_provider, LIVE_GEMMA_PROVIDER);
    assert_eq!(admission.provider_model, LIVE_GEMMA_MODEL);
    let failure_sha256 = terminal
        .failure_evidence_sha256
        .expect("quarantine failure evidence");
    let failure_receipt = platform
        .evidence()
        .verify(failure_sha256)
        .expect("verify retained failure");
    let failure_bytes = platform
        .evidence()
        .read_verified(failure_sha256, failure_receipt.bytes, 1024 * 1024)
        .expect("read retained failure");
    let failure: serde_json::Value =
        serde_json::from_slice(&failure_bytes).expect("parse retained failure JSON");
    let diagnostic = failure["diagnostic"]
        .as_str()
        .expect("retained failure diagnostic");
    assert!(diagnostic.contains("HTTP 429"));
    let head = platform
        .memory()
        .model_turn_head(terminal.turn_id)
        .expect("load quarantined turn head");
    assert_eq!(head.status, ModelTurnStatus::Running);
    let permit = platform
        .memory()
        .model_permit_head()
        .expect("load model permit")
        .expect("quarantine retains model permit");
    assert_eq!(permit.current_turn_id, Some(terminal.turn_id));
    let cost = platform
        .memory()
        .hosted_campaign_cost(request.task_id, platform.evidence())
        .expect("load hosted exposure");
    assert_eq!(cost.quarantined_request_count, 1);
    let scorecard = serde_json::json!({
        "schema": "local-ai.hosted-model-qualification-scorecard.v1",
        "evidence_mode": "existing_terminal_no_credential_no_redispatch",
        "source_commit": std::env::var("LOCAL_AI_SOURCE_COMMIT").ok(),
        "platform_identity_sha256": platform.identity().integrity_sha256,
        "platform_integrity": "passed",
        "platform_execution_path": "passed_through_durable_admission_and_terminal_retention",
        "task_id": request.task_id,
        "turn_id": terminal.turn_id,
        "execution_id": terminal.execution_id,
        "requested_model": admission.provider_model,
        "upstream_provider": admission.upstream_provider,
        "provider_request_sha256": admission.provider_request_sha256,
        "terminal_outcome": terminal.outcome,
        "scheduler_disposition": "quarantine_retained_permit_fenced",
        "failure_evidence_sha256": failure_sha256,
        "failure": failure,
        "model_behavior_evaluated": false,
        "model_behavior_passed": false,
        "attribution": "provider",
        "credential_resolved_by_reporting_step": false,
        "network_request_sent_by_reporting_step": false,
        "gpu_used": false,
        "hosted_exposure": cost,
        "memory_logical_state_sha256": health.memory_logical_integrity.logical_state_sha256,
    });
    let scorecard_bytes = serde_json::to_vec_pretty(&scorecard).expect("encode scorecard");
    let scorecard_receipt = platform
        .evidence()
        .put_bytes(&scorecard_bytes)
        .expect("retain existing terminal scorecard");
    platform
        .verify()
        .expect("verify platform after no-redispatch reporting");
    println!(
        "{}",
        serde_json::json!({
            "scorecard": scorecard,
            "scorecard_sha256": scorecard_receipt.sha256,
            "scorecard_bytes": scorecard_receipt.bytes,
        })
    );
}
