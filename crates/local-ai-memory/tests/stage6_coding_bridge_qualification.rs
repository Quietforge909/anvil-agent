use local_ai_controller::{
    CodingAuditSourceFile, CodingCompletionVerification, CodingPreCompletionAuditPacket,
    CodingPreCompletionCandidate, CodingQualificationBoundary, CodingQualificationBoundaryKind,
    CodingQualificationEnvironment, CodingQualificationFailure, CodingQualificationObserver,
    CodingQualificationScenario, CodingRecoveredPreCompletionAudit,
    CodingRecoveredPreCompletionAuditRequest, CodingSlicedAuditSource,
    CodingSlicedAuditTurnAuthorization, CodingSlicedAuditTurnRequestEvidence, CodingVerifierStatus,
    qualify_coding_environment_with_observer,
};
use local_ai_core::{
    BranchId, ContentPart, ConversationId, DispositionId, EgressPolicy, EventId, FinishReason,
    GoalId, InboxEntryId, InferenceMode, Locality, MessageId, ModelAdapter, ModelIdentity,
    ModelMessage, ModelRequest, ModelResponse, ModelRole, ModelTurnId, NotificationId, OwnerId,
    PlanId, PlanNodeId, ProfileId, ProjectId, ReasoningEffort, SamplingParameters, Sha256Digest,
    TaskId, TokenUsage, ToolCallProposal, ToolDefinition, WorkerId, WorkerLeaseId,
};
use local_ai_memory::{
    CompletionAuditDisposition, ContextScope, ConversationCreate, Disposition, DispositionKind,
    DurableCodingAuditConfig, DurableCodingQualificationObserver, DurableGoalDraft, GoalPlanStart,
    GoalPlanStartReceipt, MemoryStore, MessageRole, ModelTurnDispatch, ModelTurnOutcome,
    ModelTurnPriority, ModelTurnRequestDraft, ModelTurnSettlement, ModelTurnSubmission, NewMessage,
    PlanNodeDefinition, PlanNodeKind, PlanNodeStatus, PlanNodeTransition, PlanRevisionDraft,
    WorkerLane, WorkerLeaseClaim, WorkerRegistrationDraft,
};
use local_ai_store::EvidenceStore;
use serde_json::{Value, json};
use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
use std::io;
use tempfile::TempDir;

const BASE_MS: i64 = 1_820_000_000_000;
const WORKSPACE: &str = "coding-bridge-workspace-r1";

struct BridgeFixture {
    _root: TempDir,
    evidence: EvidenceStore,
    task_id: TaskId,
    start: GoalPlanStartReceipt,
    node_id: PlanNodeId,
    worker_id: WorkerId,
    lease_id: WorkerLeaseId,
}

impl BridgeFixture {
    #[allow(clippy::too_many_lines)]
    fn new() -> (Self, MemoryStore) {
        let root = TempDir::new().expect("bridge fixture root");
        let evidence = EvidenceStore::open(root.path().join("evidence")).expect("evidence");
        let mut store =
            MemoryStore::open(root.path().join("memory.sqlite3"), BASE_MS).expect("memory store");
        let conversation_id = ConversationId::new();
        let branch_id = BranchId::new();
        let scope = ContextScope {
            owner_id: OwnerId::new(),
            profile_id: Some(ProfileId::new()),
            project_id: Some(ProjectId::new()),
            conversation_id: Some(conversation_id),
        };
        store
            .create_conversation(&ConversationCreate {
                conversation_id,
                initial_branch_id: branch_id,
                scope: scope.clone(),
                temporary: false,
                contribution_enabled: true,
                created_at_ms: BASE_MS,
            })
            .expect("conversation");
        let source_message_id = MessageId::new();
        let (_, inbox, _) = store
            .enqueue_owner_message(
                &NewMessage {
                    message_id: source_message_id,
                    conversation_id,
                    branch_id,
                    role: MessageRole::Owner,
                    content: "Run the production coding audit bridge.".into(),
                    occurred_at_ms: BASE_MS + 1,
                    parent_message_id: None,
                    retry_of_message_id: None,
                    edit_of_message_id: None,
                },
                InboxEntryId::new(),
                "America/Phoenix",
                BASE_MS + 1,
            )
            .expect("owner message");
        let task_id = TaskId::new();
        let goal_id = GoalId::new();
        let plan_id = PlanId::new();
        let node_id = PlanNodeId::new();
        let disposition_id = DispositionId::new();
        let start = store
            .start_durable_goal(&GoalPlanStart {
                scope: scope.clone(),
                disposition: Disposition {
                    disposition_id,
                    inbox_entry_id: inbox.inbox_entry_id,
                    kind: DispositionKind::AmendActive,
                    goal_id: Some(goal_id),
                    plan_id: Some(plan_id),
                    plan_revision: Some(1),
                    occurred_at_ms: BASE_MS + 2,
                    rationale: "owner-authorized bridge qualification".into(),
                },
                goal: DurableGoalDraft {
                    goal_id,
                    owner_id: scope.owner_id,
                    profile_id: scope.profile_id,
                    project_id: scope.project_id,
                    conversation_id,
                    task_id,
                    source_message_id,
                    immutable_objective: "Qualify the integrated audit bridge.".into(),
                    success_criteria: vec!["Only the unchanged verifier completes.".into()],
                    constraints: vec!["No second audit for one revision.".into()],
                    non_goals: vec!["Hosted inference.".into()],
                    created_at_ms: BASE_MS + 2,
                },
                plan: PlanRevisionDraft {
                    plan_id,
                    goal_id,
                    revision: 1,
                    previous_revision: None,
                    previous_integrity_sha256: None,
                    source_disposition_id: disposition_id,
                    reason: "One integrated consequential coding node.".into(),
                    budgets: BTreeMap::from([("repairs".into(), 3)]),
                    nodes: vec![PlanNodeDefinition {
                        node_id,
                        parent_node_id: None,
                        dependencies: Vec::new(),
                        kind: PlanNodeKind::Task,
                        objective: "Freeze, audit, verify, and complete.".into(),
                        editable_scope: vec!["src".into()],
                        expected_artifacts: vec!["src/result.rs".into()],
                        verification_keys: vec!["hidden-test".into()],
                        capability_requirements: vec!["command.isolated".into()],
                        tool_focus: None,
                        resource_requirements: vec!["cpu".into()],
                        attempt_limit: 1,
                        completion_audit_required: true,
                    }],
                    created_at_ms: BASE_MS + 3,
                },
                event_id: EventId::new(),
            })
            .expect("goal and plan");
        let worker_id = WorkerId::new();
        let lease_id = WorkerLeaseId::new();
        store
            .register_worker(&WorkerRegistrationDraft {
                worker_id,
                controller_instance: "coding-bridge-test".into(),
                executable_sha256: Sha256Digest::hash(b"coding-bridge-test"),
                host_boot_sha256: Sha256Digest::hash(b"coding-bridge-boot"),
                registered_at_ms: BASE_MS + 4,
            })
            .expect("worker");
        store
            .claim_worker_lease(
                &WorkerLeaseClaim {
                    event_id: EventId::new(),
                    expiry_event_id: None,
                    lease_id,
                    worker_id,
                    task_id,
                    lane: WorkerLane::Background,
                    plan_id,
                    plan_revision: 1,
                    plan_integrity_sha256: start.plan.integrity_sha256,
                    expected_generation: 0,
                    claimed_at_ms: BASE_MS + 5,
                    expires_at_ms: BASE_MS + 1_000_000,
                    hard_deadline_at_ms: BASE_MS + 2_000_000,
                    reconciliation: Vec::new(),
                },
                &evidence,
            )
            .expect("worker lease");
        transition(
            &mut store,
            &evidence,
            plan_id,
            node_id,
            PlanNodeStatus::Ready,
            PlanNodeStatus::InProgress,
            BASE_MS + 10,
        );
        transition(
            &mut store,
            &evidence,
            plan_id,
            node_id,
            PlanNodeStatus::InProgress,
            PlanNodeStatus::Verifying,
            BASE_MS + 11,
        );
        (
            Self {
                _root: root,
                evidence,
                task_id,
                start,
                node_id,
                worker_id,
                lease_id,
            },
            store,
        )
    }

    fn config(&self) -> DurableCodingAuditConfig {
        DurableCodingAuditConfig {
            task_id: self.task_id,
            goal_id: self.start.goal.goal_id,
            plan_id: self.start.plan.plan_id,
            plan_revision: 1,
            plan_integrity_sha256: self.start.plan.integrity_sha256,
            node_id: self.node_id,
            node_attempt_count: 1,
            workspace_revision: WORKSPACE.into(),
            worker_id: self.worker_id,
            lease_id: self.lease_id,
            lease_generation: 1,
            lane: WorkerLane::Background,
            priority: ModelTurnPriority::Background,
            verifier_identity_sha256: Sha256Digest::hash(b"bridge-hidden-verifier-v1"),
            audit_runtime_identity_sha256: Sha256Digest::hash(b"bridge-runtime-v1"),
            queue_grace_ms: 60_000,
            maximum_runtime_ms: 60_000,
            repair_problem: None,
        }
    }
}

fn transition(
    store: &mut MemoryStore,
    evidence: &EvidenceStore,
    plan_id: PlanId,
    node_id: PlanNodeId,
    expected_status: PlanNodeStatus,
    status: PlanNodeStatus,
    at_ms: i64,
) {
    store
        .transition_plan_node(
            &PlanNodeTransition {
                event_id: EventId::new(),
                plan_id,
                plan_revision: 1,
                node_id,
                expected_status,
                status,
                occurred_at_ms: at_ms,
                workspace_revision: Some(WORKSPACE.into()),
                evidence: Vec::new(),
                rationale: "coding bridge qualification transition".into(),
            },
            evidence,
        )
        .expect("plan transition");
}

enum ScriptedTurn {
    Tool {
        call_id: MessageId,
        name: &'static str,
        arguments: Value,
    },
    Final(&'static str),
}

struct ScriptedAdapter {
    identity: ModelIdentity,
    turns: VecDeque<ScriptedTurn>,
    requests: Vec<ModelRequest>,
}

impl ScriptedAdapter {
    fn new(responses: impl IntoIterator<Item = &'static str>) -> Self {
        Self::with_turns(responses.into_iter().map(ScriptedTurn::Final))
    }

    fn with_turns(turns: impl IntoIterator<Item = ScriptedTurn>) -> Self {
        Self {
            identity: ModelIdentity {
                model: "fixture/durable-coding-bridge".into(),
                model_revision: "1".into(),
                artifact_sha256: Sha256Digest::hash(b"bridge-model"),
                quantization: "fixture".into(),
                runtime: "scripted".into(),
                runtime_revision: "1".into(),
                hardware_profile: "test".into(),
                inference_mode: InferenceMode::Resident,
                locality: Locality::SameProcess,
                egress_policy: EgressPolicy::Offline,
                multimodal_enabled: false,
            },
            turns: turns.into_iter().collect(),
            requests: Vec::new(),
        }
    }
}

impl ModelAdapter for ScriptedAdapter {
    type Error = io::Error;

    fn identity(&self) -> &ModelIdentity {
        &self.identity
    }

    fn infer(
        &mut self,
        request: &ModelRequest,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelResponse, Self::Error> {
        self.requests.push(request.clone());
        let turn = self
            .turns
            .pop_front()
            .ok_or_else(|| io::Error::other("script exhausted"))?;
        let (message, finish_reason) = match turn {
            ScriptedTurn::Tool {
                call_id,
                name,
                arguments,
            } => (
                ModelMessage {
                    role: ModelRole::Assistant,
                    content: Vec::new(),
                    reasoning_content: Some("apply the audit repair, then verify it".into()),
                    tool_calls: vec![ToolCallProposal {
                        call_id,
                        name: name.into(),
                        arguments,
                    }],
                },
                FinishReason::ToolCalls,
            ),
            ScriptedTurn::Final(text) => (
                ModelMessage {
                    role: ModelRole::Assistant,
                    content: vec![ContentPart::Text(text.into())],
                    reasoning_content: None,
                    tool_calls: Vec::new(),
                },
                FinishReason::Stop,
            ),
        };
        Ok(ModelResponse {
            request_id: request.request_id,
            model: self.identity.clone(),
            message,
            incomplete_tool_calls: Vec::new(),
            finish_reason,
            usage: TokenUsage {
                input_tokens: 32,
                output_tokens: 8,
            },
            retained_reasoning_sha256: None,
        })
    }
}

struct SlicedBridgeAdapter {
    identity: ModelIdentity,
    requests: Vec<ModelRequest>,
    malformed_reviews: bool,
    find_unmarked_candidate: bool,
    repair_phase: u8,
    repair_applied: bool,
}

impl SlicedBridgeAdapter {
    fn new() -> Self {
        Self {
            identity: ScriptedAdapter::new([]).identity,
            requests: Vec::new(),
            malformed_reviews: false,
            find_unmarked_candidate: false,
            repair_phase: 0,
            repair_applied: false,
        }
    }

    fn with_malformed_reviews() -> Self {
        Self {
            malformed_reviews: true,
            ..Self::new()
        }
    }

    fn with_repair_finding() -> Self {
        Self {
            find_unmarked_candidate: true,
            ..Self::new()
        }
    }

    fn text_response(&self, request: &ModelRequest, text: String) -> ModelResponse {
        ModelResponse {
            request_id: request.request_id,
            model: self.identity.clone(),
            message: ModelMessage {
                role: ModelRole::Assistant,
                content: vec![ContentPart::Text(text)],
                reasoning_content: None,
                tool_calls: Vec::new(),
            },
            incomplete_tool_calls: Vec::new(),
            finish_reason: FinishReason::Stop,
            usage: TokenUsage {
                input_tokens: 64,
                output_tokens: 16,
            },
            retained_reasoning_sha256: None,
        }
    }

    fn tool_response(&self, request: &ModelRequest, name: &str, arguments: Value) -> ModelResponse {
        ModelResponse {
            request_id: request.request_id,
            model: self.identity.clone(),
            message: ModelMessage {
                role: ModelRole::Assistant,
                content: Vec::new(),
                reasoning_content: Some("apply the sliced-audit repair in one action".into()),
                tool_calls: vec![ToolCallProposal {
                    call_id: MessageId::new(),
                    name: name.into(),
                    arguments,
                }],
            },
            incomplete_tool_calls: Vec::new(),
            finish_reason: FinishReason::ToolCalls,
            usage: TokenUsage {
                input_tokens: 64,
                output_tokens: 16,
            },
            retained_reasoning_sha256: None,
        }
    }
}

impl ModelAdapter for SlicedBridgeAdapter {
    type Error = io::Error;

    fn identity(&self) -> &ModelIdentity {
        &self.identity
    }

    fn infer(
        &mut self,
        request: &ModelRequest,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ModelResponse, Self::Error> {
        self.requests.push(request.clone());
        let user = request
            .messages
            .iter()
            .rev()
            .find(|message| message.role == ModelRole::User)
            .and_then(|message| message.content.first())
            .and_then(|part| match part {
                ContentPart::Text(text) => Some(text.as_str()),
                _ => None,
            })
            .ok_or_else(|| io::Error::other("sliced bridge user message missing"))?;
        if let Some(raw) = user.strip_prefix("FROZEN SLICED AUDIT REVIEW PACKET\n") {
            if self.malformed_reviews {
                return Ok(self.text_response(request, "not-json".into()));
            }
            let packet: Value = serde_json::from_str(raw)?;
            let slice = &packet["slice"];
            let observed_span_label = slice["after_span"]["label"]
                .as_str()
                .or_else(|| slice["before_span"]["label"].as_str())
                .ok_or_else(|| io::Error::other("sliced bridge span label missing"))?;
            let needs_repair = self.find_unmarked_candidate
                && !self.repair_applied
                && slice["after_content"]
                    .as_str()
                    .is_some_and(|content| !content.contains("return 37;"));
            let findings = if needs_repair {
                vec![json!({
                    "category": "incomplete_requirement",
                    "severity": "medium",
                    "causal_description": "the required audit marker is absent",
                    "affected_requirement": "retain an audit marker",
                    "causal_symbol_span_labels": [observed_span_label],
                    "evidence_span_labels": [observed_span_label],
                    "proposed_repair": "add the marker without changing behavior",
                })]
            } else {
                Vec::new()
            };
            return Ok(self.text_response(
                request,
                serde_json::to_string(&json!({
                    "schema_version": 1,
                    "observed_span_labels": [observed_span_label],
                    "logic_note": if needs_repair {
                        "reviewed the complete result function; audit marker is missing"
                    } else {
                        "reviewed the complete result function; no issue remains"
                    },
                    "unresolved_context": [],
                    "findings": findings,
                }))?,
            ));
        }
        if let Some(raw) = user.strip_prefix("FROZEN SLICED AUDIT RECONCILIATION PACKET\n") {
            let packet: Value = serde_json::from_str(raw)?;
            if self.find_unmarked_candidate && packet["finding_count"].as_u64() != Some(0) {
                let finding_label = packet["findings"][0]["label"]
                    .as_str()
                    .ok_or_else(|| io::Error::other("sliced bridge finding label missing"))?;
                self.repair_phase = 1;
                return Ok(self.text_response(
                    request,
                    serde_json::to_string(&json!({
                        "disposition": "repair_required",
                        "finding_labels": [finding_label],
                    }))?,
                ));
            }
            return Ok(self.text_response(request, r#"{"disposition":"no_issue_found"}"#.into()));
        }
        if self.repair_phase == 1 {
            self.repair_phase = 2;
            self.repair_applied = true;
            return Ok(self.tool_response(
                request,
                "repository_replace",
                json!({
                    "path": "src/result.rs",
                    "content": "/* audited */ fn result() -> u8 { return 37; }",
                }),
            ));
        }
        if self.repair_phase == 2 {
            self.repair_phase = 3;
            return Ok(self.tool_response(request, "repository_test", json!({})));
        }
        if self.repair_phase == 3 {
            self.repair_phase = 0;
        }
        Ok(self.text_response(request, "DONE".into()))
    }
}

struct InterruptAfterFirstSlicedProgress<O> {
    inner: O,
    interrupted: bool,
}

impl<O> CodingQualificationObserver for InterruptAfterFirstSlicedProgress<O>
where
    O: CodingQualificationObserver,
{
    fn recover_pre_completion_audit(
        &mut self,
        packet: &CodingPreCompletionAuditPacket,
        packet_sha256: Sha256Digest,
    ) -> Result<Option<CodingRecoveredPreCompletionAudit>, String> {
        self.inner
            .recover_pre_completion_audit(packet, packet_sha256)
    }

    fn recover_pending_pre_completion_audit_request(
        &mut self,
        packet: &CodingPreCompletionAuditPacket,
        packet_sha256: Sha256Digest,
    ) -> Result<Option<CodingRecoveredPreCompletionAuditRequest>, String> {
        self.inner
            .recover_pending_pre_completion_audit_request(packet, packet_sha256)
    }

    fn authorize_sliced_pre_completion_audit_turn(
        &mut self,
        turn: &CodingSlicedAuditTurnRequestEvidence,
    ) -> Result<CodingSlicedAuditTurnAuthorization, String> {
        self.inner.authorize_sliced_pre_completion_audit_turn(turn)
    }

    fn settle_sliced_pre_completion_audit_turn(
        &mut self,
        turn: &CodingSlicedAuditTurnRequestEvidence,
        response: &ModelResponse,
        response_sha256: Sha256Digest,
    ) -> Result<(), String> {
        self.inner
            .settle_sliced_pre_completion_audit_turn(turn, response, response_sha256)
    }

    fn observe(&mut self, boundary: CodingQualificationBoundary<'_>) -> Result<(), String> {
        self.inner.observe(boundary)?;
        if !self.interrupted
            && boundary.kind == CodingQualificationBoundaryKind::PreCompletionAuditProgress
        {
            self.interrupted = true;
            return Err("injected controller restart after one settled slice".into());
        }
        Ok(())
    }
}

struct InterruptBeforeAuditSettlement<O> {
    inner: O,
    interrupted: bool,
}

impl<O> CodingQualificationObserver for InterruptBeforeAuditSettlement<O>
where
    O: CodingQualificationObserver,
{
    fn recover_pre_completion_audit(
        &mut self,
        packet: &CodingPreCompletionAuditPacket,
        packet_sha256: Sha256Digest,
    ) -> Result<Option<CodingRecoveredPreCompletionAudit>, String> {
        self.inner
            .recover_pre_completion_audit(packet, packet_sha256)
    }

    fn recover_pending_pre_completion_audit_request(
        &mut self,
        packet: &CodingPreCompletionAuditPacket,
        packet_sha256: Sha256Digest,
    ) -> Result<Option<CodingRecoveredPreCompletionAuditRequest>, String> {
        self.inner
            .recover_pending_pre_completion_audit_request(packet, packet_sha256)
    }

    fn authorize_sliced_pre_completion_audit_turn(
        &mut self,
        turn: &CodingSlicedAuditTurnRequestEvidence,
    ) -> Result<CodingSlicedAuditTurnAuthorization, String> {
        self.inner.authorize_sliced_pre_completion_audit_turn(turn)
    }

    fn settle_sliced_pre_completion_audit_turn(
        &mut self,
        turn: &CodingSlicedAuditTurnRequestEvidence,
        response: &ModelResponse,
        response_sha256: Sha256Digest,
    ) -> Result<(), String> {
        self.inner
            .settle_sliced_pre_completion_audit_turn(turn, response, response_sha256)
    }

    fn observe(&mut self, boundary: CodingQualificationBoundary<'_>) -> Result<(), String> {
        if self.interrupted {
            return Ok(());
        }
        if boundary.kind == CodingQualificationBoundaryKind::PreCompletionAuditSettled {
            self.interrupted = true;
            return Err("injected crash before typed audit settlement".into());
        }
        self.inner.observe(boundary)
    }
}

struct BridgeEnvironment {
    definitions: Vec<ToolDefinition>,
    candidate: String,
    candidate_revision: u8,
    status: CodingVerifierStatus,
    verifier_fails_infrastructure: bool,
    completion_verifier_failures_remaining: u8,
    omit_artifact_projection: bool,
    sliced_audit: bool,
    sliced_source_calls: Cell<u8>,
    mutate_sliced_source_on_call: Option<u8>,
    verification_evidence: BTreeMap<(u8, bool), (Sha256Digest, Sha256Digest)>,
}

impl BridgeEnvironment {
    fn passing(evidence: &EvidenceStore) -> Self {
        let mut verification_evidence = BTreeMap::new();
        for (revision, candidate) in [
            (1, "fn result() -> u8 { 37 }"),
            (2, "/* audited */ fn result() -> u8 { return 37; }"),
        ] {
            let artifact = evidence
                .put_bytes(candidate.as_bytes())
                .expect("artifact verifier evidence");
            for passed in [false, true] {
                let check = evidence
                    .put_bytes(
                        format!("hidden-test:revision-{revision}:passed-{passed}").as_bytes(),
                    )
                    .expect("hidden verifier evidence");
                verification_evidence.insert((revision, passed), (check.sha256, artifact.sha256));
            }
        }
        Self {
            definitions: vec![
                ToolDefinition {
                    name: "repository_replace".into(),
                    description: "Apply the exact audit repair to the candidate".into(),
                    input_schema: json!({
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "type": "object",
                        "properties": {
                            "path": {"const": "src/result.rs"},
                            "content": {"type": "string", "maxLength": 256}
                        },
                        "required": ["path", "content"],
                        "additionalProperties": false
                    }),
                },
                ToolDefinition {
                    name: "repository_test".into(),
                    description: "Run the unchanged deterministic candidate verifier".into(),
                    input_schema: json!({
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "type": "object",
                        "properties": {},
                        "additionalProperties": false
                    }),
                },
            ],
            candidate: "fn result() -> u8 { 37 }".into(),
            candidate_revision: 1,
            status: CodingVerifierStatus::Passed,
            verifier_fails_infrastructure: false,
            completion_verifier_failures_remaining: 0,
            omit_artifact_projection: false,
            sliced_audit: false,
            sliced_source_calls: Cell::new(0),
            mutate_sliced_source_on_call: None,
            verification_evidence,
        }
    }

    fn candidate_sha256(&self) -> Sha256Digest {
        match self.candidate_revision {
            1 => Sha256Digest::hash(b"bridge-candidate-v1"),
            2 => Sha256Digest::hash(b"bridge-candidate-v2"),
            revision => Sha256Digest::hash(format!("bridge-candidate-v{revision}").as_bytes()),
        }
    }

    fn enable_sliced_audit(&mut self) {
        self.sliced_audit = true;
    }

    fn mutate_sliced_source_on_call(&mut self, call: u8) {
        self.mutate_sliced_source_on_call = Some(call);
    }
}

impl CodingQualificationEnvironment for BridgeEnvironment {
    type Error = io::Error;

    fn tool_definitions(&self) -> &[ToolDefinition] {
        &self.definitions
    }

    fn execute(
        &mut self,
        call: &ToolCallProposal,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Value, Self::Error> {
        match call.name.as_str() {
            "repository_replace" => {
                self.candidate = call.arguments["content"]
                    .as_str()
                    .ok_or_else(|| io::Error::other("replacement content is missing"))?
                    .into();
                self.candidate_revision = self.candidate_revision.saturating_add(1);
                self.status = CodingVerifierStatus::NotRun;
                Ok(json!({"replaced": true, "revision": self.candidate_revision}))
            }
            "repository_test" => {
                self.status = if self.candidate.contains("37") {
                    CodingVerifierStatus::Passed
                } else {
                    CodingVerifierStatus::Failed
                };
                Ok(json!({"passed": self.status == CodingVerifierStatus::Passed}))
            }
            _ => Err(io::Error::other("unknown bridge fixture tool")),
        }
    }

    fn verifier_status(&self) -> CodingVerifierStatus {
        self.status
    }

    fn pre_completion_candidate(&self) -> Option<CodingPreCompletionCandidate> {
        (self.status == CodingVerifierStatus::Passed).then(|| CodingPreCompletionCandidate {
            candidate_revision_sha256: self.candidate_sha256(),
            artifact_manifest: json!([{"path":"src/result.rs","sha256":"fixture"}]),
            candidate_material: json!([{"path":"src/result.rs","content":self.candidate}]),
            unresolved_observations: json!([]),
            deterministic_checks: json!({
                "compile": true,
                "hidden_test": true,
                "candidate_revision": self.candidate_revision,
            }),
        })
    }

    fn sliced_pre_completion_source(&self) -> Option<CodingSlicedAuditSource> {
        self.sliced_audit.then(|| {
            let call = self.sliced_source_calls.get().saturating_add(1);
            self.sliced_source_calls.set(call);
            let mutated = self
                .mutate_sliced_source_on_call
                .is_some_and(|threshold| call >= threshold);
            let before = "fn result() -> u8 { 0 }\n";
            let after = if mutated {
                format!("{}\n// mutation during audit", self.candidate)
            } else {
                self.candidate.clone()
            };
            let candidate_revision_sha256 = if mutated {
                Sha256Digest::hash(b"bridge-candidate-mutated-during-audit")
            } else {
                self.candidate_sha256()
            };
            CodingSlicedAuditSource::new(
                candidate_revision_sha256,
                Sha256Digest::hash(b"bridge-sliced-base-v1"),
                true,
                vec![CodingAuditSourceFile {
                    path: "src/result.rs".into(),
                    prior_path: None,
                    before_content: Some(before.into()),
                    after_content: Some(after.clone()),
                    before_sha256: Some(Sha256Digest::hash(before.as_bytes())),
                    after_sha256: Some(Sha256Digest::hash(after.as_bytes())),
                    before_bytes: Some(before.len() as u64),
                    after_bytes: Some(after.len() as u64),
                    before_mode: Some(0o644),
                    after_mode: Some(0o644),
                    binary: false,
                    generated: false,
                }],
            )
        })
    }

    fn independently_verify_completion(
        &mut self,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<CodingCompletionVerification>, Self::Error> {
        if self.verifier_fails_infrastructure {
            return Err(io::Error::other("injected verifier interruption"));
        }
        let forced_failure = self.completion_verifier_failures_remaining > 0;
        self.completion_verifier_failures_remaining = self
            .completion_verifier_failures_remaining
            .saturating_sub(1);
        let passed = self.status == CodingVerifierStatus::Passed && !forced_failure;
        self.status = if passed {
            CodingVerifierStatus::Passed
        } else {
            CodingVerifierStatus::Failed
        };
        let (check_sha256, artifact_sha256) = self
            .verification_evidence
            .get(&(self.candidate_revision, passed))
            .copied()
            .ok_or_else(|| io::Error::other("missing typed verifier evidence"))?;
        let mut observations = vec![
            json!({
                "evidence_id": format!("hidden-test-r{}", self.candidate_revision),
                "verification_key": "hidden-test",
                "artifact_path": null,
                "sha256": check_sha256,
                "observed_at_ms": BASE_MS + 12 + i64::from(self.candidate_revision),
                "passed": passed,
            }),
            json!({
                "evidence_id": format!("artifact-result-r{}", self.candidate_revision),
                "verification_key": null,
                "artifact_path": "src/result.rs",
                "sha256": artifact_sha256,
                "observed_at_ms": BASE_MS + 12 + i64::from(self.candidate_revision),
                "passed": passed,
            }),
        ];
        if self.omit_artifact_projection {
            observations.pop();
        }
        Ok(Some(CodingCompletionVerification {
            candidate_revision_sha256: self.candidate_sha256(),
            passed,
            summary: "unchanged hidden verifier evaluated the exact candidate".into(),
            evidence: json!({
                "schema_version": 1,
                "workspace_revision": WORKSPACE,
                "observations": observations,
            }),
        }))
    }
}

fn scenario() -> CodingQualificationScenario {
    CodingQualificationScenario {
        name: "durable-coding-bridge-fixture".into(),
        system_prompt: Some("Complete only through the controller audit.".into()),
        user_prompt: "Return DONE after the already verified candidate.".into(),
        expected_final_text: "DONE".into(),
        reasoning_effort: ReasoningEffort::Low,
        max_reasoning_tokens_per_turn: None,
        max_audit_reasoning_tokens_per_turn: None,
        sampling: SamplingParameters::greedy(),
        max_model_turns: 8,
        max_tool_calls: 4,
        max_output_tokens_per_turn: 256,
        context_budget_tokens: 4_096,
        context_checkpoint_trigger_tokens: None,
    }
}

fn clock(start: i64) -> impl FnMut() -> i64 {
    let mut current = start;
    move || {
        let observed = current;
        current += 1;
        observed
    }
}

fn occupy_model_permit(
    fixture: &BridgeFixture,
    store: &mut MemoryStore,
    at_ms: i64,
) -> (ModelTurnId, u64, u64) {
    let turn_id = ModelTurnId::new();
    store
        .submit_model_turn(&ModelTurnSubmission {
            event_id: EventId::new(),
            request: ModelTurnRequestDraft {
                turn_id,
                task_id: fixture.task_id,
                lane: WorkerLane::Background,
                worker_id: fixture.worker_id,
                lease_id: fixture.lease_id,
                lease_generation: 1,
                plan_id: fixture.start.plan.plan_id,
                plan_revision: 1,
                plan_integrity_sha256: fixture.start.plan.integrity_sha256,
                checkpoint_id: None,
                checkpoint_sha256: None,
                priority: ModelTurnPriority::Background,
                model_profile_sha256: Sha256Digest::hash(b"permit-blocker-model"),
                context_sha256: Sha256Digest::hash(b"permit-blocker-context"),
                queued_at_ms: at_ms,
                must_start_by_ms: at_ms + 60_000,
                maximum_runtime_ms: 60_000,
            },
        })
        .expect("queue permit blocker");
    let dispatch = store
        .dispatch_model_turn(&ModelTurnDispatch {
            event_id: EventId::new(),
            turn_id,
            expected_permit_generation: 0,
            expected_permit_transition_count: 0,
            occurred_at_ms: at_ms + 1,
        })
        .expect("dispatch permit blocker");
    (
        turn_id,
        dispatch.permit.generation,
        dispatch.permit.transition_count,
    )
}

fn release_model_permit(
    fixture: &BridgeFixture,
    store: &mut MemoryStore,
    turn_id: ModelTurnId,
    permit_generation: u64,
    permit_transition_count: u64,
    at_ms: i64,
) {
    let evidence = fixture
        .evidence
        .put_bytes(b"permit blocker cancelled after crash-window injection")
        .expect("blocker settlement evidence");
    store
        .settle_model_turn(
            &ModelTurnSettlement {
                event_id: EventId::new(),
                notification_id: NotificationId::new(),
                turn_id,
                expected_event_count: 2,
                expected_permit_generation: Some(permit_generation),
                expected_permit_transition_count: Some(permit_transition_count),
                outcome: ModelTurnOutcome::Cancelled,
                result_sha256: None,
                settlement_evidence_sha256: evidence.sha256,
                occurred_at_ms: at_ms,
                rationale: "release injected permit blocker".into(),
            },
            &fixture.evidence,
        )
        .expect("release permit blocker");
}

#[test]
fn production_bridge_persists_request_before_generation_and_completes_only_after_verifier() {
    let (fixture, mut store) = BridgeFixture::new();
    let mut adapter = ScriptedAdapter::new(["DONE", r#"{"disposition":"no_issue_found"}"#]);
    let mut environment = BridgeEnvironment::passing(&fixture.evidence);
    let mut observer = DurableCodingQualificationObserver::new(
        &mut store,
        &fixture.evidence,
        fixture.config(),
        clock(BASE_MS + 20),
    );
    let report = qualify_coding_environment_with_observer(
        &mut adapter,
        &mut environment,
        &scenario(),
        &mut observer,
        &mut || false,
    );
    drop(observer);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(adapter.requests.len(), 2);
    assert_eq!(report.pre_completion_audit_requests.len(), 1);
    assert_eq!(report.pre_completion_audits.len(), 1);
    assert_eq!(report.completion_verifications.len(), 1);
    assert_eq!(
        store
            .plan_node_head(fixture.start.plan.plan_id, 1, fixture.node_id)
            .expect("completed node")
            .status,
        PlanNodeStatus::Completed
    );
    let integrity = store
        .logical_integrity_report(&fixture.evidence)
        .expect("bridge logical integrity");
    assert_eq!(integrity.completion_candidates, 1);
    assert_eq!(integrity.completion_audit_requests, 1);
    assert_eq!(integrity.completion_audit_results, 1);
    assert_eq!(integrity.completion_verifications, 1);
}

#[test]
fn verifier_projection_must_cover_each_exact_plan_key_and_artifact() {
    let (fixture, mut store) = BridgeFixture::new();
    let mut adapter = ScriptedAdapter::new(["DONE", r#"{"disposition":"no_issue_found"}"#]);
    let mut environment = BridgeEnvironment::passing(&fixture.evidence);
    environment.omit_artifact_projection = true;
    let mut observer = DurableCodingQualificationObserver::new(
        &mut store,
        &fixture.evidence,
        fixture.config(),
        clock(BASE_MS + 450),
    );
    let report = qualify_coding_environment_with_observer(
        &mut adapter,
        &mut environment,
        &scenario(),
        &mut observer,
        &mut || false,
    );
    drop(observer);

    assert!(!report.passed());
    assert_eq!(report.pre_completion_audits.len(), 1);
    assert_eq!(report.completion_verifications.len(), 1);
    assert_eq!(
        store
            .plan_node_head(fixture.start.plan.plan_id, 1, fixture.node_id)
            .expect("incomplete verifier node")
            .status,
        PlanNodeStatus::Verifying
    );
    let integrity = store
        .logical_integrity_report(&fixture.evidence)
        .expect("strict projection integrity");
    assert_eq!(integrity.completion_verifications, 0);
}

#[test]
fn failed_verifier_cannot_be_replaced_by_a_same_candidate_rerun() {
    let (fixture, mut store) = BridgeFixture::new();
    let mut adapter = ScriptedAdapter::with_turns([
        ScriptedTurn::Final("DONE"),
        ScriptedTurn::Final(r#"{"disposition":"no_issue_found"}"#),
        ScriptedTurn::Tool {
            call_id: MessageId::new(),
            name: "repository_test",
            arguments: json!({}),
        },
        ScriptedTurn::Final("DONE"),
    ]);
    let mut environment = BridgeEnvironment::passing(&fixture.evidence);
    environment.completion_verifier_failures_remaining = 1;
    let mut observer = DurableCodingQualificationObserver::new(
        &mut store,
        &fixture.evidence,
        fixture.config(),
        clock(BASE_MS + 470),
    );
    let report = qualify_coding_environment_with_observer(
        &mut adapter,
        &mut environment,
        &scenario(),
        &mut observer,
        &mut || false,
    );
    drop(observer);

    assert!(!report.passed());
    assert_eq!(report.pre_completion_audits.len(), 1);
    assert_eq!(report.pre_completion_audit_replays.len(), 1);
    assert_eq!(report.completion_verifications.len(), 2);
    let replay = store
        .completion_audit_replay_state(
            fixture.start.plan.plan_id,
            1,
            fixture.node_id,
            1,
            Sha256Digest::hash(b"bridge-candidate-v1"),
        )
        .expect("failed verifier replay query")
        .expect("failed verifier candidate");
    assert!(!replay.verification.expect("durable rejection").passed);
    assert_eq!(
        store
            .plan_node_head(fixture.start.plan.plan_id, 1, fixture.node_id)
            .expect("failed verifier node")
            .status,
        PlanNodeStatus::Verifying
    );
    let integrity = store
        .logical_integrity_report(&fixture.evidence)
        .expect("same-candidate rerun integrity");
    assert_eq!(integrity.completion_audit_requests, 1);
    assert_eq!(integrity.completion_audit_results, 1);
    assert_eq!(integrity.completion_verifications, 1);
}

#[test]
fn restart_resumes_exact_queued_audit_request_once_after_atomic_prepare() {
    let (fixture, mut store) = BridgeFixture::new();
    let (blocker_turn, blocker_generation, blocker_transition) =
        occupy_model_permit(&fixture, &mut store, BASE_MS + 490);
    let mut first_adapter = ScriptedAdapter::new(["DONE"]);
    let mut first_environment = BridgeEnvironment::passing(&fixture.evidence);
    let mut first_observer = DurableCodingQualificationObserver::new(
        &mut store,
        &fixture.evidence,
        fixture.config(),
        clock(BASE_MS + 500),
    );
    let first = qualify_coding_environment_with_observer(
        &mut first_adapter,
        &mut first_environment,
        &scenario(),
        &mut first_observer,
        &mut || false,
    );
    drop(first_observer);
    assert!(!first.passed());
    assert_eq!(first_adapter.requests.len(), 1);
    assert_eq!(first.pre_completion_audit_requests.len(), 1);
    assert!(first.pre_completion_audits.is_empty());
    let replay = store
        .completion_audit_replay_state(
            fixture.start.plan.plan_id,
            1,
            fixture.node_id,
            1,
            Sha256Digest::hash(b"bridge-candidate-v1"),
        )
        .expect("queued replay query")
        .expect("queued candidate");
    let queued_request = replay.request.expect("atomic durable audit request");
    assert!(replay.result.is_none());
    assert_eq!(
        store
            .model_turn_head(queued_request.model_turn_id)
            .expect("queued audit turn")
            .status,
        local_ai_memory::ModelTurnStatus::Queued
    );

    release_model_permit(
        &fixture,
        &mut store,
        blocker_turn,
        blocker_generation,
        blocker_transition,
        BASE_MS + 510,
    );
    let mut resumed_adapter = ScriptedAdapter::new(["DONE", r#"{"disposition":"no_issue_found"}"#]);
    let mut resumed_environment = BridgeEnvironment::passing(&fixture.evidence);
    let mut resumed_observer = DurableCodingQualificationObserver::new(
        &mut store,
        &fixture.evidence,
        fixture.config(),
        clock(BASE_MS + 520),
    );
    let resumed = qualify_coding_environment_with_observer(
        &mut resumed_adapter,
        &mut resumed_environment,
        &scenario(),
        &mut resumed_observer,
        &mut || false,
    );
    drop(resumed_observer);

    assert!(resumed.passed(), "{:#?}", resumed.failure);
    assert_eq!(resumed_adapter.requests.len(), 2);
    assert_eq!(resumed.pre_completion_audit_requests.len(), 1);
    assert_eq!(resumed.pre_completion_audits.len(), 1);
    assert_eq!(resumed.completion_verifications.len(), 1);
    assert_eq!(
        resumed.pre_completion_audit_requests[0].request_sha256,
        queued_request.request_sha256
    );
    let integrity = store
        .logical_integrity_report(&fixture.evidence)
        .expect("queued-recovery integrity");
    assert_eq!(integrity.completion_candidates, 1);
    assert_eq!(integrity.completion_audit_requests, 1);
    assert_eq!(integrity.completion_audit_results, 1);
    assert_eq!(integrity.completion_verifications, 1);
}

#[test]
fn restart_replays_settled_slice_then_queues_only_the_next_generation_turn() {
    let (fixture, mut store) = BridgeFixture::new();
    let mut first_adapter = SlicedBridgeAdapter::new();
    let mut first_environment = BridgeEnvironment::passing(&fixture.evidence);
    first_environment.enable_sliced_audit();
    let durable = DurableCodingQualificationObserver::new(
        &mut store,
        &fixture.evidence,
        fixture.config(),
        clock(BASE_MS + 560),
    );
    let mut interrupted = InterruptAfterFirstSlicedProgress {
        inner: durable,
        interrupted: false,
    };
    let first = qualify_coding_environment_with_observer(
        &mut first_adapter,
        &mut first_environment,
        &scenario(),
        &mut interrupted,
        &mut || false,
    );
    drop(interrupted);

    assert!(!first.passed());
    assert_eq!(first_adapter.requests.len(), 2);
    assert_eq!(first.sliced_pre_completion_audits.len(), 1);
    assert_eq!(first.sliced_pre_completion_audits[0].requests.len(), 1);
    assert_eq!(first.sliced_pre_completion_audits[0].turns.len(), 1);
    assert!(first.pre_completion_audits.is_empty());
    let first_request_id = first.sliced_pre_completion_audits[0].turns[0].request_id;

    let mut resumed_adapter = SlicedBridgeAdapter::new();
    let mut resumed_environment = BridgeEnvironment::passing(&fixture.evidence);
    resumed_environment.enable_sliced_audit();
    let mut resumed_observer = DurableCodingQualificationObserver::new(
        &mut store,
        &fixture.evidence,
        fixture.config(),
        clock(BASE_MS + 580),
    );
    let resumed = qualify_coding_environment_with_observer(
        &mut resumed_adapter,
        &mut resumed_environment,
        &scenario(),
        &mut resumed_observer,
        &mut || false,
    );
    drop(resumed_observer);

    assert!(resumed.passed(), "{:#?}", resumed.failure);
    assert_eq!(resumed_adapter.requests.len(), 2);
    let sliced = &resumed.sliced_pre_completion_audits[0];
    assert_eq!(sliced.requests.len(), 2);
    assert_eq!(sliced.turns.len(), 2);
    assert_eq!(sliced.turns[0].request_id, first_request_id);
    assert_eq!(resumed.pre_completion_audits.len(), 1);
    assert_eq!(resumed.completion_verifications.len(), 1);
    let integrity = store
        .logical_integrity_report(&fixture.evidence)
        .expect("sliced restart integrity");
    assert_eq!(integrity.completion_candidates, 1);
    assert_eq!(integrity.completion_audit_requests, 1);
    assert_eq!(integrity.completion_audit_generation_turns, 1);
    assert_eq!(integrity.completion_audit_results, 1);
    assert_eq!(integrity.completion_verifications, 1);
}

#[test]
fn sliced_audit_fails_closed_when_candidate_changes_after_a_review_turn() {
    let (fixture, mut store) = BridgeFixture::new();
    let mut adapter = SlicedBridgeAdapter::new();
    let mut environment = BridgeEnvironment::passing(&fixture.evidence);
    environment.enable_sliced_audit();
    // Source call 1 freezes the packet, call 2 is the pre-inference recheck,
    // and call 3 is the post-inference recheck.
    environment.mutate_sliced_source_on_call(3);
    let mut observer = DurableCodingQualificationObserver::new(
        &mut store,
        &fixture.evidence,
        fixture.config(),
        clock(BASE_MS + 590),
    );
    let report = qualify_coding_environment_with_observer(
        &mut adapter,
        &mut environment,
        &scenario(),
        &mut observer,
        &mut || false,
    );
    drop(observer);

    assert!(!report.passed());
    assert!(matches!(
        report.failure,
        Some(CodingQualificationFailure::PreCompletionCandidateChanged)
    ));
    assert_eq!(adapter.requests.len(), 2);
    assert_eq!(report.sliced_pre_completion_audits.len(), 1);
    assert_eq!(report.sliced_pre_completion_audits[0].requests.len(), 1);
    assert!(report.sliced_pre_completion_audits[0].turns.is_empty());
    assert!(report.pre_completion_audits.is_empty());
    assert!(report.completion_verifications.is_empty());
    let integrity = store
        .logical_integrity_report(&fixture.evidence)
        .expect("mutated sliced-audit integrity");
    assert_eq!(integrity.completion_audit_requests, 1);
    assert_eq!(integrity.completion_audit_generation_turns, 0);
    assert_eq!(integrity.completion_audit_results, 0);
    assert_eq!(integrity.completion_verifications, 0);
}

#[test]
fn malformed_sliced_review_stays_in_one_generation_until_the_episode_budget() {
    let (fixture, mut store) = BridgeFixture::new();
    let mut adapter = SlicedBridgeAdapter::with_malformed_reviews();
    let mut environment = BridgeEnvironment::passing(&fixture.evidence);
    environment.enable_sliced_audit();
    let mut observer = DurableCodingQualificationObserver::new(
        &mut store,
        &fixture.evidence,
        fixture.config(),
        clock(BASE_MS + 595),
    );
    let malformed_scenario = scenario();
    let report = qualify_coding_environment_with_observer(
        &mut adapter,
        &mut environment,
        &malformed_scenario,
        &mut observer,
        &mut || false,
    );
    drop(observer);

    assert!(!report.passed());
    assert!(
        matches!(
            report.failure,
            Some(CodingQualificationFailure::ModelTurnBudgetExceeded)
        ),
        "{:#?}",
        report.failure
    );
    assert_eq!(
        adapter.requests.len(),
        usize::from(malformed_scenario.max_model_turns)
    );
    assert_eq!(report.sliced_pre_completion_audits.len(), 1);
    assert_eq!(
        report.sliced_pre_completion_audits[0].requests.len(),
        usize::from(malformed_scenario.max_model_turns - 1)
    );
    assert!(report.sliced_pre_completion_audits[0].turns.is_empty());
    assert_eq!(
        report.sliced_pre_completion_audits[0]
            .rejected_responses
            .len(),
        usize::from(malformed_scenario.max_model_turns - 1)
    );
    assert!(report.pre_completion_audits.is_empty());
    assert!(report.completion_verifications.is_empty());
    let integrity = store
        .logical_integrity_report(&fixture.evidence)
        .expect("malformed sliced-audit integrity");
    assert_eq!(integrity.completion_audit_requests, 1);
    assert_eq!(
        integrity.completion_audit_generation_turns,
        usize::from(malformed_scenario.max_model_turns - 2)
    );
    assert_eq!(integrity.completion_audit_results, 0);
    assert_eq!(integrity.completion_verifications, 0);
}

#[test]
fn sliced_finding_uses_shared_repair_budget_then_requires_a_fresh_audit() {
    let (fixture, mut store) = BridgeFixture::new();
    let mut adapter = SlicedBridgeAdapter::with_repair_finding();
    let mut environment = BridgeEnvironment::passing(&fixture.evidence);
    environment.enable_sliced_audit();
    let mut observer = DurableCodingQualificationObserver::new(
        &mut store,
        &fixture.evidence,
        fixture.config(),
        clock(BASE_MS + 598),
    );
    let mut repair_scenario = scenario();
    repair_scenario.max_model_turns = 12;
    let report = qualify_coding_environment_with_observer(
        &mut adapter,
        &mut environment,
        &repair_scenario,
        &mut observer,
        &mut || false,
    );
    drop(observer);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(environment.candidate_revision, 2);
    assert_eq!(report.sliced_pre_completion_audits.len(), 2);
    assert_eq!(report.pre_completion_audits.len(), 2);
    assert_eq!(report.repair_problems.len(), 1);
    assert_eq!(report.repair_problems[0].repair_attempt, 0);
    assert_eq!(report.completion_verifications.len(), 1);
    assert_eq!(adapter.requests.len(), 8);
    let integrity = store
        .logical_integrity_report(&fixture.evidence)
        .expect("sliced repair-budget integrity");
    assert_eq!(integrity.completion_candidates, 2);
    assert_eq!(integrity.completion_audit_requests, 2);
    assert_eq!(integrity.completion_audit_generation_turns, 2);
    assert_eq!(integrity.completion_audit_results, 2);
    assert_eq!(integrity.repair_problems, 1);
    assert_eq!(integrity.repair_attempts, 1);
    assert_eq!(integrity.completion_verifications, 1);
}

#[test]
fn restart_refuses_a_second_generation_when_prior_audit_turn_is_in_doubt() {
    let (fixture, mut store) = BridgeFixture::new();
    let mut first_adapter = ScriptedAdapter::new(["DONE"]);
    let mut first_environment = BridgeEnvironment::passing(&fixture.evidence);
    let mut first_observer = DurableCodingQualificationObserver::new(
        &mut store,
        &fixture.evidence,
        fixture.config(),
        clock(BASE_MS + 600),
    );
    let first = qualify_coding_environment_with_observer(
        &mut first_adapter,
        &mut first_environment,
        &scenario(),
        &mut first_observer,
        &mut || false,
    );
    drop(first_observer);
    assert!(!first.passed());
    assert_eq!(first_adapter.requests.len(), 2);
    assert_eq!(first.pre_completion_audit_requests.len(), 1);
    assert!(first.pre_completion_audits.is_empty());
    let replay = store
        .completion_audit_replay_state(
            fixture.start.plan.plan_id,
            1,
            fixture.node_id,
            1,
            Sha256Digest::hash(b"bridge-candidate-v1"),
        )
        .expect("in-doubt replay query")
        .expect("in-doubt candidate");
    let request = replay.request.expect("in-doubt request");
    assert_eq!(
        store
            .model_turn_head(request.model_turn_id)
            .expect("in-doubt turn")
            .status,
        local_ai_memory::ModelTurnStatus::Running
    );

    let mut resumed_adapter = ScriptedAdapter::new(["DONE", r#"{"disposition":"no_issue_found"}"#]);
    let mut resumed_environment = BridgeEnvironment::passing(&fixture.evidence);
    let mut resumed_observer = DurableCodingQualificationObserver::new(
        &mut store,
        &fixture.evidence,
        fixture.config(),
        clock(BASE_MS + 700),
    );
    let resumed = qualify_coding_environment_with_observer(
        &mut resumed_adapter,
        &mut resumed_environment,
        &scenario(),
        &mut resumed_observer,
        &mut || false,
    );
    drop(resumed_observer);

    assert!(!resumed.passed());
    assert_eq!(resumed_adapter.requests.len(), 1);
    assert!(resumed.pre_completion_audit_requests.is_empty());
    let integrity = store
        .logical_integrity_report(&fixture.evidence)
        .expect("in-doubt integrity");
    assert_eq!(integrity.completion_candidates, 1);
    assert_eq!(integrity.completion_audit_requests, 1);
    assert_eq!(integrity.completion_audit_results, 0);
    assert_eq!(integrity.completion_verifications, 0);
}

#[test]
fn restart_reuses_settled_audit_and_runs_no_second_audit_generation() {
    let (fixture, mut store) = BridgeFixture::new();
    let mut first_adapter = ScriptedAdapter::new(["DONE", r#"{"disposition":"no_issue_found"}"#]);
    let mut interrupted_environment = BridgeEnvironment::passing(&fixture.evidence);
    interrupted_environment.verifier_fails_infrastructure = true;
    let mut first_observer = DurableCodingQualificationObserver::new(
        &mut store,
        &fixture.evidence,
        fixture.config(),
        clock(BASE_MS + 100),
    );
    let first = qualify_coding_environment_with_observer(
        &mut first_adapter,
        &mut interrupted_environment,
        &scenario(),
        &mut first_observer,
        &mut || false,
    );
    drop(first_observer);
    assert!(!first.passed());
    assert_eq!(first.pre_completion_audits.len(), 1);
    assert_eq!(first.completion_verifications.len(), 0);
    assert_eq!(
        store
            .plan_node_head(fixture.start.plan.plan_id, 1, fixture.node_id)
            .expect("still verifying")
            .status,
        PlanNodeStatus::Verifying
    );

    let mut resumed_adapter = ScriptedAdapter::new(["DONE"]);
    let mut resumed_environment = BridgeEnvironment::passing(&fixture.evidence);
    let mut resumed_observer = DurableCodingQualificationObserver::new(
        &mut store,
        &fixture.evidence,
        fixture.config(),
        clock(BASE_MS + 200),
    );
    let resumed = qualify_coding_environment_with_observer(
        &mut resumed_adapter,
        &mut resumed_environment,
        &scenario(),
        &mut resumed_observer,
        &mut || false,
    );
    drop(resumed_observer);

    assert!(resumed.passed(), "{:#?}", resumed.failure);
    assert_eq!(resumed_adapter.requests.len(), 1);
    assert!(resumed.pre_completion_audit_requests.is_empty());
    assert_eq!(resumed.pre_completion_audit_replays.len(), 1);
    assert_eq!(resumed.completion_verifications.len(), 1);
    assert_eq!(
        store
            .plan_node_head(fixture.start.plan.plan_id, 1, fixture.node_id)
            .expect("completed after restart")
            .status,
        PlanNodeStatus::Completed
    );
    let integrity = store
        .logical_integrity_report(&fixture.evidence)
        .expect("restart bridge integrity");
    assert_eq!(integrity.completion_audit_requests, 1);
    assert_eq!(integrity.completion_audit_results, 1);
    assert_eq!(integrity.completion_verifications, 1);
    assert_eq!(
        store
            .completion_audit_replay_state(
                fixture.start.plan.plan_id,
                1,
                fixture.node_id,
                1,
                Sha256Digest::hash(b"bridge-candidate-v1"),
            )
            .expect("replay state")
            .expect("candidate")
            .result
            .expect("audit result")
            .disposition,
        CompletionAuditDisposition::NoIssueFound
    );
}

#[test]
fn restart_parses_retained_completed_response_without_new_generation() {
    let (fixture, mut store) = BridgeFixture::new();
    let mut first_adapter = ScriptedAdapter::new(["DONE", r#"{"disposition":"no_issue_found"}"#]);
    let mut first_environment = BridgeEnvironment::passing(&fixture.evidence);
    let durable = DurableCodingQualificationObserver::new(
        &mut store,
        &fixture.evidence,
        fixture.config(),
        clock(BASE_MS + 800),
    );
    let mut interrupted_observer = InterruptBeforeAuditSettlement {
        inner: durable,
        interrupted: false,
    };
    let first = qualify_coding_environment_with_observer(
        &mut first_adapter,
        &mut first_environment,
        &scenario(),
        &mut interrupted_observer,
        &mut || false,
    );
    drop(interrupted_observer);
    assert!(!first.passed());
    assert_eq!(first_adapter.requests.len(), 2);
    assert_eq!(first.pre_completion_audits.len(), 1);
    let pending = store
        .completion_audit_replay_state(
            fixture.start.plan.plan_id,
            1,
            fixture.node_id,
            1,
            Sha256Digest::hash(b"bridge-candidate-v1"),
        )
        .expect("completed response replay query")
        .expect("completed response candidate");
    assert!(pending.result.is_none());
    assert_eq!(
        store
            .model_turn_head(pending.request.expect("audit request").model_turn_id)
            .expect("completed audit turn")
            .status,
        local_ai_memory::ModelTurnStatus::Completed
    );

    let mut resumed_adapter = ScriptedAdapter::new(["DONE"]);
    let mut resumed_environment = BridgeEnvironment::passing(&fixture.evidence);
    let mut resumed_observer = DurableCodingQualificationObserver::new(
        &mut store,
        &fixture.evidence,
        fixture.config(),
        clock(BASE_MS + 900),
    );
    let resumed = qualify_coding_environment_with_observer(
        &mut resumed_adapter,
        &mut resumed_environment,
        &scenario(),
        &mut resumed_observer,
        &mut || false,
    );
    drop(resumed_observer);

    assert!(resumed.passed(), "{:#?}", resumed.failure);
    assert_eq!(resumed_adapter.requests.len(), 1);
    assert!(resumed.pre_completion_audit_requests.is_empty());
    assert_eq!(resumed.pre_completion_audit_replays.len(), 1);
    let integrity = store
        .logical_integrity_report(&fixture.evidence)
        .expect("completed response recovery integrity");
    assert_eq!(integrity.completion_audit_requests, 1);
    assert_eq!(integrity.completion_audit_results, 1);
    assert_eq!(integrity.completion_verifications, 1);
}

#[test]
fn repair_audit_stays_in_one_causal_budget_then_revised_candidate_completes() {
    let (fixture, mut store) = BridgeFixture::new();
    let mut adapter = ScriptedAdapter::with_turns([
        ScriptedTurn::Final("DONE"),
        ScriptedTurn::Final(
            r#"{"disposition":"repair_required","affected_requirement":"retain an audit marker","evidence":{"path":"src/result.rs","missing":"audit marker"},"proposed_repair":"add the marker without changing behavior"}"#,
        ),
        ScriptedTurn::Tool {
            call_id: MessageId::new(),
            name: "repository_replace",
            arguments: json!({
                "path": "src/result.rs",
                "content": "/* audited */ fn result() -> u8 { return 37; }"
            }),
        },
        ScriptedTurn::Tool {
            call_id: MessageId::new(),
            name: "repository_test",
            arguments: json!({}),
        },
        ScriptedTurn::Final("DONE"),
        ScriptedTurn::Final(r#"{"disposition":"no_issue_found"}"#),
    ]);
    let mut environment = BridgeEnvironment::passing(&fixture.evidence);
    let mut observer = DurableCodingQualificationObserver::new(
        &mut store,
        &fixture.evidence,
        fixture.config(),
        clock(BASE_MS + 300),
    );
    let report = qualify_coding_environment_with_observer(
        &mut adapter,
        &mut environment,
        &scenario(),
        &mut observer,
        &mut || false,
    );
    drop(observer);

    assert!(report.passed(), "{:#?}", report.failure);
    assert_eq!(report.pre_completion_audits.len(), 2);
    assert_eq!(report.repair_problems.len(), 1);
    assert_eq!(report.repair_problems[0].repair_attempt, 0);
    assert_eq!(report.completion_verifications.len(), 1);
    assert_eq!(environment.candidate_revision, 2);
    assert_eq!(
        store
            .plan_node_head(fixture.start.plan.plan_id, 1, fixture.node_id)
            .expect("completed repaired node")
            .status,
        PlanNodeStatus::Completed
    );
    let integrity = store
        .logical_integrity_report(&fixture.evidence)
        .expect("repair bridge logical integrity");
    assert_eq!(integrity.completion_candidates, 2);
    assert_eq!(integrity.completion_audit_requests, 2);
    assert_eq!(integrity.completion_audit_results, 2);
    assert_eq!(integrity.repair_problems, 1);
    assert_eq!(integrity.repair_attempts, 1);
    assert_eq!(integrity.completion_verifications, 1);
}

#[test]
fn abort_audit_is_durably_typed_and_never_completes_the_node() {
    let (fixture, mut store) = BridgeFixture::new();
    let mut adapter = ScriptedAdapter::new([
        "DONE",
        r#"{"disposition":"abort","reason":"candidate cannot be supported safely"}"#,
    ]);
    let mut environment = BridgeEnvironment::passing(&fixture.evidence);
    let mut observer = DurableCodingQualificationObserver::new(
        &mut store,
        &fixture.evidence,
        fixture.config(),
        clock(BASE_MS + 400),
    );
    let report = qualify_coding_environment_with_observer(
        &mut adapter,
        &mut environment,
        &scenario(),
        &mut observer,
        &mut || false,
    );
    drop(observer);

    assert!(!report.passed());
    assert_eq!(report.pre_completion_audits.len(), 1);
    assert!(report.completion_verifications.is_empty());
    assert_eq!(
        store
            .plan_node_head(fixture.start.plan.plan_id, 1, fixture.node_id)
            .expect("aborted node remains uncompleted")
            .status,
        PlanNodeStatus::Verifying
    );
    let replay = store
        .completion_audit_replay_state(
            fixture.start.plan.plan_id,
            1,
            fixture.node_id,
            1,
            Sha256Digest::hash(b"bridge-candidate-v1"),
        )
        .expect("abort replay query")
        .expect("aborted candidate");
    assert_eq!(
        replay.result.expect("typed abort result").disposition,
        CompletionAuditDisposition::Abort
    );
    assert!(replay.verification.is_none());
}
