use super::{
    CHUNK_MESSAGES, CumulativeCompactionDisposition, MIN_COMPACTION_BATCH_MESSAGES,
    RECENT_MESSAGES, compaction_batch_len, goal_scope, publish_proposed_compaction,
};
use crate::platform::CumulativePlatformError;
use local_ai_core::{
    CompactionBlockId, CompactionId, ContentPart, EgressPolicy, EventId, FinishReason, JobId,
    Locality, MessageId, ModelAdapter, ModelIdentity, ModelMessage,
    ModelRequest, ModelRole, ModelTurnId, OwnerId, ReasoningEffort, SamplingParameters, SessionId,
    Sha256Digest, TaskId,
};
use local_ai_memory::{
    CompactionBlockDraft, CompactionBlockKind, CompactionFidelity, MemoryStore, MemoryStoreError,
    MemoryStoreOptions, MessageRecord, MessageRole, ModelMemoryMaintenanceKind,
    ModelTurnConversationBinding, ModelTurnStatus,
};
use local_ai_model::{
    LlamaCppServerAdapter, LlamaCppServerProfile, LlamaCppTelemetry,
};
use crate::inference_runtime::{CumulativeInferenceError as LlamaCppResidentError,
    CumulativeInferenceRuntime as LlamaCppResidentRuntime};
use local_ai_store::EvidenceStore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc::{self, Receiver, TryRecvError},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const RECEIPT_VERSION: u16 = 1;
const CPU_SUMMARY_BYTES: usize = 6_000;
const CPU_PREVIEW_BYTES: usize = 96;
const CPU_EXACT_FACTS: usize = 8;
const CPU_SOURCES_PER_ARCHIVE_BLOCK: usize = 500;
const MAX_FAILURE_DETAIL_BYTES: usize = 1_024;

fn semantic_response_binding_matches(
    request_id: MessageId,
    response_request_id: MessageId,
    response_model: &ModelIdentity,
    runtime_model: &ModelIdentity,
) -> bool {
    // The configured runtime identity is the admitted source of truth. Its
    // locality and egress policy were already validated together with either
    // the same-machine process mapping or the exact remote attestation. An
    // additional Offline-only check here contradicted the admitted
    // owner-authorized remote profile and rejected every valid Vast response.
    response_request_id == request_id && response_model == runtime_model
}

fn main_compaction_locality_matches(identity: &ModelIdentity) -> bool {
    matches!(
        (identity.locality, identity.egress_policy),
        (Locality::SameMachine, EgressPolicy::Offline)
            | (Locality::Remote, EgressPolicy::OwnerAuthorizedSession)
    )
}

fn compactor_effort(budget: Option<u32>) -> ReasoningEffort {
    if budget.is_some() {
        ReasoningEffort::High
    } else {
        ReasoningEffort::Low
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum CumulativeCpuMemoryMaintenanceOutcome {
    NotDue {
        uncompacted_messages: usize,
        threshold: usize,
    },
    DeferredModelMaintenance {
        turn_id: ModelTurnId,
        status: ModelTurnStatus,
    },
    Published {
        compaction_id: CompactionId,
        version: u64,
        through_seq: u64,
        block_count: usize,
    },
    SemanticPublished {
        compaction_id: CompactionId,
        version: u64,
        through_seq: u64,
        block_count: usize,
        model_identity_sha256: Sha256Digest,
        request_evidence_sha256: Sha256Digest,
        response_evidence_sha256: Sha256Digest,
        runtime_evidence_sha256: Sha256Digest,
        inference_evidence_sha256: Sha256Digest,
    },
    SemanticRejected {
        detail: String,
        model_identity_sha256: Sha256Digest,
        request_evidence_sha256: Sha256Digest,
        response_evidence_sha256: Sha256Digest,
        runtime_evidence_sha256: Sha256Digest,
        inference_evidence_sha256: Sha256Digest,
    },
    /// The optional semantic projection failed or was rejected, but the
    /// controller still advanced the raw-history frontier with its bounded,
    /// source-complete deterministic projection.
    SemanticFallbackPublished {
        compaction_id: CompactionId,
        version: u64,
        through_seq: u64,
        block_count: usize,
        semantic_failure_detail: String,
        semantic_runtime_evidence_sha256: Sha256Digest,
        semantic_inference_evidence_sha256: Option<Sha256Digest>,
    },
    StaleSource,
    CapacityExceeded {
        block_count: usize,
        block_limit: usize,
        content_bytes: usize,
        content_limit_bytes: usize,
    },
    Rejected {
        detail: String,
    },
    Failed {
        detail: String,
    },
}

/// Retained result of one controller-owned, model-free maintenance job.
/// The worker can only publish advisory derived state; it has no tool, plan,
/// completion, owner-message, or model-dispatch authority.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeCpuMemoryMaintenanceReceipt {
    pub version: u16,
    pub job_id: JobId,
    pub task_id: TaskId,
    pub source_model_turn_id: ModelTurnId,
    pub observed_at_ms: i64,
    pub low_priority_applied: bool,
    pub cpu_elapsed_ms: u64,
    pub outcome: CumulativeCpuMemoryMaintenanceOutcome,
    pub evidence_sha256: Option<Sha256Digest>,
}

#[derive(Clone)]
struct CpuWorkerRequest {
    job_id: JobId,
    task_id: TaskId,
    source_model_turn_id: ModelTurnId,
    owner_id: OwnerId,
    observed_at_ms: i64,
    memory_path: PathBuf,
    evidence_root: PathBuf,
    maximum_evidence_bytes: u64,
    sqlite_busy_timeout: Duration,
    split_context: bool,
    tool_interface_v2: bool,
    rolling_input_budget_tokens: Option<u32>,
}

struct RunningCpuWorker {
    request: CpuWorkerRequest,
    receiver: Receiver<CumulativeCpuMemoryMaintenanceReceipt>,
    thread: Option<JoinHandle<()>>,
}

struct MainCompactionClient {
    adapter: LlamaCppServerAdapter,
    process_id: Option<u32>,
    model_identity_sha256: Sha256Digest,
    runtime_evidence_sha256: Sha256Digest,
    context_budget_tokens: u32,
    reasoning_effort: ReasoningEffort,
    #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
    attachment: Option<MainCompactionAttachment>,
}

#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
struct MainCompactionAttachment {
    binding: local_ai_model::LlamaCppAttachedBinding,
    address: std::net::SocketAddr,
    profile: LlamaCppServerProfile,
}

trait CompactionAdapter: ModelAdapter {
    fn compaction_telemetry(&self) -> Option<&LlamaCppTelemetry>;
    fn compaction_process_id(&self) -> Option<u32>;
    fn compaction_reasoning_effort(&self, budget: Option<u32>) -> ReasoningEffort {
        compactor_effort(budget)
    }
}

impl CompactionAdapter for LlamaCppResidentRuntime {
    fn compaction_telemetry(&self) -> Option<&LlamaCppTelemetry> {
        self.last_telemetry()
    }

    fn compaction_process_id(&self) -> Option<u32> {
        self.process_id()
    }
}

impl ModelAdapter for MainCompactionClient {
    type Error = <LlamaCppServerAdapter as ModelAdapter>::Error;

    fn identity(&self) -> &ModelIdentity {
        self.adapter.identity()
    }

    fn preflight(
        &mut self,
        request: &ModelRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Option<local_ai_core::ModelRequestPreflight>, Self::Error> {
        self.adapter.preflight(request, cancelled)
    }

    fn infer(
        &mut self,
        request: &ModelRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<local_ai_core::ModelResponse, Self::Error> {
        self.adapter.infer(request, cancelled)
    }
}

impl CompactionAdapter for MainCompactionClient {
    fn compaction_reasoning_effort(&self, _: Option<u32>) -> ReasoningEffort {
        self.reasoning_effort
    }

    fn compaction_telemetry(&self) -> Option<&LlamaCppTelemetry> {
        self.adapter.last_telemetry()
    }

    fn compaction_process_id(&self) -> Option<u32> {
        self.process_id
    }
}

/// One bounded CPU lane. A second job is never launched while the prior job
/// remains live, so an expensive model turn cannot accumulate maintenance
/// work or create competing derived-state writers.
#[derive(Clone)]
pub(crate) struct HeldWorkingBoundary {
    pub(crate) task_id: TaskId,
    pub(crate) owner_id: OwnerId,
    pub(crate) observed_at_ms: i64,
    pub(crate) tool_interface_v2: bool,
    pub(crate) source_turn_id: ModelTurnId,
    pub(crate) bound_at_ms: i64,
    pub(crate) parent: ModelRequest,
    pub(crate) response: local_ai_core::ModelResponse,
    pub(crate) packed: local_ai_memory::CompiledRoleSeparatedContext,
    pub(crate) outcome: serde_json::Value,
    pub(crate) raw_outcome: serde_json::Value,
    pub(crate) generation_tokens: u32,
    pub(crate) input_limit: u32,
    pub(crate) recovery_evidence_sha256: Option<Sha256Digest>,
}

pub(crate) struct CumulativeCpuWorkerManager {
    memory_path: PathBuf,
    evidence_root: PathBuf,
    maximum_evidence_bytes: u64,
    sqlite_busy_timeout: Duration,
    split_context: bool,
    running: Option<RunningCpuWorker>,
    main_compactor: Option<MainCompactionClient>,
    rolling_context: bool,
    held_boundary: Option<HeldWorkingBoundary>,
    completed: VecDeque<CumulativeCpuMemoryMaintenanceReceipt>,
}

impl CumulativeCpuWorkerManager {
    pub(crate) fn new(
        memory_path: PathBuf,
        evidence_root: PathBuf,
        maximum_evidence_bytes: u64,
        sqlite_busy_timeout: Duration,
    ) -> Self {
        Self {
            memory_path,
            evidence_root,
            maximum_evidence_bytes,
            sqlite_busy_timeout,
            split_context: false,
            running: None,
            main_compactor: None,
            rolling_context: false,
            held_boundary: None,
            completed: VecDeque::new(),
        }
    }

    pub(crate) fn enable_rolling_context(&mut self) {
        self.rolling_context = true;
    }

    pub(crate) fn uses_rolling_context(&self) -> bool {
        self.rolling_context
    }

    pub(crate) fn has_main_compactor(&self) -> bool {
        self.main_compactor.is_some()
    }

    /// Historical V6 excerpt route retained for replay diagnostics/tests only.
    #[allow(dead_code)]
    pub(crate) fn maintain_rolling(
        &mut self,
        task_id: TaskId,
        source_model_turn_id: ModelTurnId,
        owner_id: OwnerId,
        observed_at_ms: i64,
        tool_interface_v2: bool,
        input_budget_tokens: u32,
    ) -> Result<bool, String> {
        let main = self
            .main_compactor
            .as_mut()
            .ok_or("Rolling compaction requires the main resident")?;
        let request = CpuWorkerRequest {
            job_id: JobId::new(),
            task_id,
            source_model_turn_id,
            owner_id,
            observed_at_ms,
            memory_path: self.memory_path.clone(),
            evidence_root: self.evidence_root.clone(),
            maximum_evidence_bytes: self.maximum_evidence_bytes,
            sqlite_busy_timeout: self.sqlite_busy_timeout,
            split_context: true,
            tool_interface_v2,
            rolling_input_budget_tokens: Some(input_budget_tokens),
        };
        let receipt = run_main_compaction(&request, main);
        let result = match &receipt.outcome {
            CumulativeCpuMemoryMaintenanceOutcome::SemanticPublished { .. } => Ok(true),
            CumulativeCpuMemoryMaintenanceOutcome::NotDue { .. } => Ok(false),
            outcome => Err(format!(
                "Required rolling compaction retained the prior memory: {outcome:?}"
            )),
        };
        self.completed.push_back(receipt);
        result
    }

    /// Finish the working turn from its complete admitted context after the
    /// action has settled. This owns no second runtime or excerpt projection.
    pub(crate) fn maintain_same_active_context(
        &mut self,
        task_id: TaskId,
        owner_id: OwnerId,
        observed_at_ms: i64,
        tool_interface_v2: bool,
        step: &crate::platform::CumulativeLocalAgentStepReceipt,
        generation_tokens: u32,
        input_limit: u32,
        runtime: &mut LlamaCppResidentRuntime,
        cancelled: &mut dyn FnMut() -> bool,
    ) {
        let Some(response) = &step.turn.response else { return; };
        let outcome = match &step.outcome {
            crate::platform::CumulativeLocalAgentStepOutcome::ToolSettled { observation, tool, .. } =>
                Ok::<serde_json::Value, serde_json::Error>(local_ai_tools::outcome::model_observation(tool, &crate::platform::summary_outcome_observation(tool, observation))),
            crate::platform::CumulativeLocalAgentStepOutcome::ControllerResult { result, tool, .. } => Ok(local_ai_tools::outcome::model_control(tool, result)),
            _ => serde_json::to_value(&step.outcome),
        };
        let Ok(outcome) = outcome else { return; };
        let Ok(raw_outcome) = serde_json::to_value(&step.outcome) else { return; };
        let boundary = HeldWorkingBoundary {
            task_id, owner_id, observed_at_ms, tool_interface_v2,
            source_turn_id: step.turn.terminal.turn_id,
            bound_at_ms: step.turn.queued.turn.binding.bound_at_ms,
            parent: step.turn.queued.model_request.clone(), response: response.clone(),
            packed: step.turn.queued.compiled_context.clone(), outcome, raw_outcome,
            generation_tokens, input_limit,
            // Completed-turn replay has immutable response evidence, but no
            // settled working response in this newly opened adapter. Use the
            // existing authenticated cold-summary path rather than appending
            // to nonexistent in-memory inference state.
            recovery_evidence_sha256: step.turn.replayed
                .then_some(step.turn.terminal.response_evidence_sha256).flatten(),
        };
        self.held_boundary = Some(boundary.clone());
        self.maintain_held_boundary(&boundary, false, runtime, cancelled);
    }

    pub(crate) fn has_held_boundary(&self) -> bool { self.held_boundary.is_some() }

    /// Only a validated immutable working turn can populate this cold-resume boundary.
    pub(crate) fn restore_summary_boundary(&mut self, boundary: HeldWorkingBoundary) {
        if self.held_boundary.is_none() && boundary.recovery_evidence_sha256.is_some() {
            self.held_boundary = Some(boundary);
        }
    }

    /// Reuse the still-resident completed turn if changed catalog/state makes
    /// the next exact compilation overflow. No work inference or action repeats.
    pub(crate) fn compact_before_input_overflow(&mut self, task_id: TaskId,
        runtime: &mut LlamaCppResidentRuntime, cancelled: &mut dyn FnMut() -> bool) -> bool {
        let Some(boundary) = self.held_boundary.clone().filter(|b| b.task_id == task_id) else { return false; };
        self.maintain_held_boundary(&boundary, true, runtime, cancelled)
    }

    fn maintain_held_boundary(&mut self, boundary: &HeldWorkingBoundary, force: bool,
        runtime: &mut LlamaCppResidentRuntime, cancelled: &mut dyn FnMut() -> bool) -> bool {
        let HeldWorkingBoundary { task_id, owner_id, observed_at_ms, tool_interface_v2,
            generation_tokens, input_limit, .. } = *boundary;
        let started = Instant::now();
        let _phase_timer = crate::cumulative_phase_timing::PhaseTimer::new(
            "same_active_context_summary_total",
            boundary.source_turn_id,
        );
        let result = (|| {
            let evidence =
                EvidenceStore::open_with_limit(&self.evidence_root, self.maximum_evidence_bytes)?;
            let mut memory = MemoryStore::open_with_options(
                &self.memory_path,
                observed_at_ms,
                MemoryStoreOptions {
                    busy_timeout: self.sqlite_busy_timeout,
                },
            )?;
            let active = memory.active_goal_plan(task_id)?;
            if active.goal.owner_id != owner_id {
                return Err(CumulativePlatformError::OwnerIdentityMismatch);
            }
            let source = memory.message(active.goal.source_message_id)?;
            let scope = goal_scope(&active);
            let previous =
                match memory.current_compaction(&scope, source.conversation_id, source.branch_id) {
                    Ok(previous) => Some(previous),
                    Err(MemoryStoreError::NotFound) => None,
                    Err(error) => return Err(error.into()),
                };
            let mut after = previous.as_ref().map(|revision| revision.through_seq);
            let mut uncovered = Vec::new();
            loop {
                let page = memory.visible_message_page(
                    source.conversation_id,
                    source.branch_id,
                    after,
                    500,
                )?;
                uncovered.extend(page.messages);
                after = page.next_after_seq;
                if after.is_none() {
                    break;
                }
            }
            // A new owner instruction arriving during work was not in the
            // admitted context. Keep it and everything after it as fresh input.
            let messages = same_active_context_covered_messages(
                uncovered,
                boundary.bound_at_ms,
                observed_at_ms,
            );
            if messages.is_empty() {
                return Ok(CumulativeCpuMemoryMaintenanceOutcome::NotDue {
                    uncompacted_messages: 0,
                    threshold: 1,
                });
            }
            let packed = &boundary.packed;
            if packed
                .packed
                .iter()
                .any(|item| item.stable_id == "recalled-conversation-bounded-gap")
                || packed
                    .recent_tool_history_packing
                    .as_ref()
                    .is_some_and(|p| p.omitted_exchange_count > 0)
            {
                return Err(CumulativePlatformError::ModelPreflight(
                    "Working context omitted uncovered history; retained memory and raw history, without claiming it was summarized".into()));
            }
            let mut work = super::CompactionWork {
                version: 6,
                tool_interface_v2,
                anchor: ModelTurnConversationBinding {
                    conversation_id: source.conversation_id,
                    branch_id: source.branch_id,
                    source_message_id: source.message_id,
                },
                scope,
                previous,
                messages,
                compaction_id: CompactionId::new(),
                published_event_id: EventId::new(),
                block_ids: (0..32).map(|_| CompactionBlockId::new()).collect(),
                platform_facts: None,
                semantic_messages: None,
            };
            let response = &boundary.response;
            let outcome = boundary.outcome.clone();
            let mut model_request = same_active_context_summary_request(
                &boundary.parent,
                response,
                &outcome,
                self.main_compactor
                    .as_ref()
                    .ok_or(CumulativePlatformError::InvalidModelTurn)?
                    .reasoning_effort,
            )
            .map_err(CumulativePlatformError::ModelPreflight)?;
            let main_request_evidence_sha256 = evidence
                .put_bytes(&serde_json::to_vec(&boundary.parent)?)?
                .sha256;
            let outcome_evidence_sha256 = evidence
                .put_bytes(&serde_json::to_vec(&boundary.raw_outcome)?)?
                .sha256;
            let outcome_model_view_evidence_sha256 = evidence
                .put_bytes(&serde_json::to_vec(&outcome)?)?
                .sha256;
            let outcome_view_changed = boundary.raw_outcome.get("observation")
                .is_some_and(|original| *original != outcome);
            let outcome_excerpted = outcome_view_changed && outcome["output"]["history_coverage"].is_object();
            let mut cold_replay = boundary.recovery_evidence_sha256.is_some();
            let mut preflight = summary_boundary_preflight(runtime, &model_request, boundary,
                cold_replay, cancelled)?;
            let budget = crate::cumulative_rolling_context::maintenance_trigger_budget(
                &memory,
                &evidence,
                task_id,
                generation_tokens,
                boundary.parent.context_budget_tokens,
                crate::cumulative_rolling_context::shared_pool_enabled(),
            )?;
            // The next work request keeps its tool schema and live state.
            // A leaner summary suffix must not hide pressure in that input.
            let settled_input_tokens = preflight
                .input_tokens
                .max(u64::from(packed.exact_input_tokens));
            let near_capacity = crate::cumulative_deferred_result::pressure_reached(
                settled_input_tokens, input_limit);
            let result_wont_fit = force || (near_capacity && (
                preflight.input_tokens > u64::from(input_limit)
                || !semantic_request_fits(preflight.input_tokens, boundary.parent.summary_reserve_tokens.min(model_request.max_output_tokens),
                    model_request.context_budget_tokens)));
            let deferred = if result_wont_fit && !response.message.tool_calls.is_empty() {
                let bytes = serde_json::to_vec(&outcome)?;
                let receipt = evidence.put_bytes(&bytes)?;
                let status = outcome.get("status").cloned().unwrap_or(serde_json::Value::Null);
                let pending = crate::cumulative_deferred_result::Pending {
                    sha256: receipt.sha256, tool: response.message.tool_calls[0].name.clone(),
                    status, bytes: bytes.len(), offset: 0, delivered_end: 0, overview_delivered: false, source: None,origin_task_id:Some(task_id),
                };
                model_request = same_active_context_summary_request(&boundary.parent, response,
                    &crate::cumulative_deferred_result::notice(&pending),
                    self.main_compactor.as_ref().ok_or(CumulativePlatformError::InvalidModelTurn)?.reasoning_effort)
                    .map_err(CumulativePlatformError::ModelPreflight)?;
                preflight = summary_boundary_preflight(runtime, &model_request, boundary,
                    cold_replay, cancelled)?;
                Some(pending)
            } else { None };
            if !force && deferred.is_none() && !budget.summary_due(settled_input_tokens, input_limit) {
                return Ok(CumulativeCpuMemoryMaintenanceOutcome::NotDue {
                    uncompacted_messages: work.messages.len(),
                    threshold: budget.summary_trigger_tokens() as usize,
                });
            }
            let _desktop_activity = crate::cumulative_phase_timing::DesktopActivity::new(
                "compaction", None,
            );
            // These facts and edit attribution are publication-only work.
            // A not-due check never consumes them; retain all validation before
            // any actual summary inference or memory publication.
            work.platform_facts = Some(crate::cumulative_context_facts::facts_for_prefix(
                &memory,
                &evidence,
                source.conversation_id,
                source.branch_id,
                work.previous.as_ref(),
                &work.messages,
            )?);
            crate::cumulative_rolling_context::allocate_maintenance(
                &mut model_request, preflight.input_tokens, input_limit,
            ).map_err(CumulativePlatformError::ModelPreflight)?;
            // The allocation instruction is part of the immutable request.
            // Recount its exact suffix; no full model generation is added.
            preflight = summary_boundary_preflight(runtime, &model_request, boundary,
                cold_replay, cancelled)?;
            let mut request_evidence_sha256 = evidence.put_bytes(&serde_json::to_vec(&model_request)?)?.sha256;
            if !semantic_request_fits(
                preflight.input_tokens,
                model_request.max_output_tokens,
                model_request.context_budget_tokens,
            ) {
                return Err(CumulativePlatformError::ModelPreflight(
                    "Complete active context plus settled result cannot fit summary reserve; no source was clipped or replaced".into()));
            }
            // A rejected summary still occupies this resident's settled KV
            // context. Shorten it there before another working input is packed,
            // without replaying the task, tools or source history.
            let summary_token_limit = crate::cumulative_rolling_context::summary_budget(input_limit);
            let mut rejected_attempts: Vec<serde_json::Value> = Vec::new();
            let mut size_rejected_summary = None;
            let (blocks, response_evidence_sha256, model_identity_sha256,
                runtime_evidence_sha256, inference_evidence_sha256) = loop {
            let native_input_mode = if cold_replay { "replayed_working_context_summary_v1" }
                else { "held_context_append_v1" };
            let inference = if cold_replay {
                runtime.infer_replayed_context_summary(&model_request, &boundary.parent,
                    &boundary.response, cancelled)
            } else { runtime.infer_context_summary(&model_request, cancelled) };
            cold_replay = false;
            let response = match inference {
                Ok(response) => response,
                Err(LlamaCppResidentError::Adapter(
                    local_ai_model::LlamaCppAdapterError::RejectedSummaryOutput { detail, response }
                )) if rejected_attempts.is_empty() => {
                    if !semantic_response_binding_matches(model_request.request_id,
                        response.request_id, &response.model, runtime.identity()) {
                        return Err(CumulativePlatformError::ModelAdapterIdentityMismatch);
                    }
                    let rejected_response = evidence.put_bytes(&serde_json::to_vec(&response)?)?.sha256;
                    let mut retry = same_active_context_summary_retry_request(&model_request, &response, &detail)
                        .map_err(CumulativePlatformError::ModelPreflight)?;
                    let retry_preflight = runtime.preflight_context_summary(&retry, cancelled)
                        .map_err(|error| CumulativePlatformError::ModelPreflight(error.to_string()))?
                        .ok_or(CumulativePlatformError::ExactModelPreflightUnavailable)?;
                    if !fit_summary_retry(&mut retry, retry_preflight.input_tokens) {
                        return Err(CumulativePlatformError::ModelPreflight(
                            "Rejected summary retained; bounded correction cannot fit complete context".into()));
                    }
                    rejected_attempts.push(json!({
                        "reason":"invalid_structured_summary", "detail":detail,
                        "request_evidence_sha256":request_evidence_sha256,
                        "response_evidence_sha256":rejected_response,
                        "generated_tokens":response.usage.output_tokens,
                        "published":false,"tool_executed":false,
                    }));
                    request_evidence_sha256 = evidence.put_bytes(&serde_json::to_vec(&retry)?)?.sha256;
                    model_request = retry;
                    preflight = retry_preflight;
                    continue;
                }
                Err(error) => return Err(CumulativePlatformError::ModelPreflight(error.to_string())),
            };
            if !semantic_response_binding_matches(
                model_request.request_id,
                response.request_id,
                &response.model,
                runtime.identity(),
            ) {
                return Err(CumulativePlatformError::ModelAdapterIdentityMismatch);
            }
            let response_evidence_sha256 =
                evidence.put_bytes(&serde_json::to_vec(&response)?)?.sha256;
            let model_identity_sha256 = evidence
                .put_bytes(&serde_json::to_vec(runtime.identity())?)?
                .sha256;
            let runtime_evidence_sha256 = self
                .main_compactor
                .as_ref()
                .ok_or(CumulativePlatformError::InvalidModelTurn)?
                .runtime_evidence_sha256;
            let inference_evidence_sha256 = evidence.put_bytes(&serde_json::to_vec(&json!({
                "schema":"local-ai.same-active-context-summary.v1",
                "source_model_turn_id":boundary.source_turn_id,
                "main_request_evidence_sha256":main_request_evidence_sha256,
                "work_response_evidence_sha256":Some(Sha256Digest::hash(&serde_json::to_vec(&boundary.response)?)),
                "settled_outcome_evidence_sha256":outcome_evidence_sha256,
                "settled_outcome_model_view_evidence_sha256":outcome_model_view_evidence_sha256,
                "settled_outcome_view_changed":outcome_view_changed,
                "original_settled_outcome_retained":true,
                "request_evidence_sha256":request_evidence_sha256,
                "response_evidence_sha256":response_evidence_sha256,
                "preflight_input_tokens":preflight.input_tokens,
                "summary_reserve_tokens":boundary.parent.summary_reserve_tokens,
                "maintenance_generation_ceiling":model_request.max_output_tokens,
                "active_note_saved_token_limit":crate::cumulative_rolling_context::ACTIVE_NOTE_TOKEN_LIMIT,
                "logical_request_retains_full_prefix":true,"logical_request_retains_tool_definitions":true,
                "native_input_mode":native_input_mode,
                "restart_recovery_evidence_sha256":boundary.recovery_evidence_sha256,
                "previous_rejected_attempts":rejected_attempts,
                "preflight_counter_identity":preflight.counter_identity,
                "excerpt_projection":outcome_excerpted,"summary_tools_executable":false,
                "result_admission_threshold_percent":85,
                "full_result_summary_input_tokens":settled_input_tokens,
                "deferred_result":deferred,
                "forced_by_next_input_overflow":force,
                "through_seq":work.messages.last().map(|m|m.seq),
                "native_telemetry":runtime.last_telemetry().map(|t|json!({
                    "usage":t.usage,"system_fingerprint":t.system_fingerprint,
                    "timings":t.timings.map(|n|json!({"cache_tokens":n.cache_tokens,"prompt_tokens":n.prompt_tokens,
                        "prompt_ms":n.prompt_milliseconds,"generated_tokens":n.predicted_tokens,"generation_ms":n.predicted_milliseconds})),
                })),
            }))?)?.sha256;
            let reject = |detail: String| CumulativeCpuMemoryMaintenanceOutcome::SemanticRejected {
                detail,
                model_identity_sha256,
                request_evidence_sha256,
                response_evidence_sha256,
                runtime_evidence_sha256,
                inference_evidence_sha256,
            };
            let blocks = match super::proposed_blocks(&work, &response) {
                Ok(blocks) => blocks,
                Err(detail) if response.finish_reason == FinishReason::OutputLimit => {
                    let current = RetainedSummaryAttempt {
                        request: model_request.clone(), response: response.clone(),
                        request_sha256: request_evidence_sha256,
                        response_sha256: response_evidence_sha256,
                    };
                    let source = summary_recovery_attempt(&current, size_rejected_summary.as_ref());
                    match recover_rolling_blocks(runtime, &source.request, &work, &source.response,
                        source.response_sha256, &memory, task_id, input_limit,
                        summary_token_limit, cancelled)
                    {
                        Ok(blocks) => {
                            let recovered_inference = evidence.put_bytes(&serde_json::to_vec(&json!({
                                "schema":"local-ai.same-active-context-summary-recovery.v1",
                                "original_inference_evidence_sha256":inference_evidence_sha256,
                                "original_response_evidence_sha256":source.response_sha256,
                                "recovery_request_evidence_sha256":source.request_sha256,
                                "failed_retry_response_evidence_sha256":(source.response_sha256 != response_evidence_sha256).then_some(response_evidence_sha256),
                                "total_summary_generated_tokens":rejected_attempts.iter()
                                    .filter_map(|attempt|attempt["generated_tokens"].as_u64())
                                    .fold(response.usage.output_tokens, |total,spent|total.saturating_add(spent)),
                                "summary_incomplete":true,"reason":"summary_output_limit",
                                "model_candidate_rewritten":false,"exact_next_input_count_checked":true,
                            }))?)?.sha256;
                            request_evidence_sha256 = source.request_sha256;
                            break (blocks, source.response_sha256, model_identity_sha256,
                                runtime_evidence_sha256, recovered_inference);
                        }
                        Err(recovery) => return Ok(reject(format!("{detail}; {recovery}"))),
                    }
                }
                Err(detail) => return Ok(reject(detail)),
            };
            if let Err(detail) = validate_rolling_memory_tokens(
                runtime,
                &model_request,
                &blocks,
                &memory,
                task_id,
                input_limit,
                Some(summary_token_limit),
                cancelled,
            ) {
                if rejected_attempts.is_empty()
                    && (detail.starts_with("Rolling memory exceeds its actual-token budget") || detail.starts_with("Active notes exceed their actual-token budget"))
                    && let Ok(retry) = same_active_context_summary_retry_request(
                        &model_request, &response, &detail,
                    )
                {
                    let retry_preflight = runtime.preflight_context_summary(&retry, cancelled)
                        .map_err(|e| CumulativePlatformError::ModelPreflight(e.to_string()))?
                        .ok_or(CumulativePlatformError::ExactModelPreflightUnavailable)?;
                    if semantic_request_fits(retry_preflight.input_tokens,
                        retry.max_output_tokens, retry.context_budget_tokens)
                    {
                        rejected_attempts.push(json!({
                            "detail":detail,
                            "request_evidence_sha256":request_evidence_sha256,
                            "response_evidence_sha256":response_evidence_sha256,
                            "inference_evidence_sha256":inference_evidence_sha256,
                            "generated_tokens":response.usage.output_tokens,
                        }));
                        // Keep the complete model-authored attempt. A failed
                        // shortening retry must not replace it with a much
                        // shorter, unfinished prefix. Both originals remain
                        // retained; recovery still enforces the input budget.
                        size_rejected_summary = Some(RetainedSummaryAttempt {
                            request: model_request.clone(), response: response.clone(),
                            request_sha256: request_evidence_sha256,
                            response_sha256: response_evidence_sha256,
                        });
                        request_evidence_sha256 = evidence
                            .put_bytes(&serde_json::to_vec(&retry)?)?.sha256;
                        model_request = retry;
                        preflight = retry_preflight;
                        continue;
                    }
                }
                if detail.starts_with("Rolling memory exceeds its actual-token budget") || detail.starts_with("Active notes exceed their actual-token budget") {
                    match recover_rolling_blocks(runtime, &model_request, &work, &response,
                        response_evidence_sha256, &memory, task_id, input_limit,
                        summary_token_limit, cancelled)
                    {
                        Ok(blocks) => {
                            let recovered_inference = evidence.put_bytes(&serde_json::to_vec(&json!({
                                "schema":"local-ai.same-active-context-summary-recovery.v1",
                                "original_inference_evidence_sha256":inference_evidence_sha256,
                                "original_response_evidence_sha256":response_evidence_sha256,
                                "summary_incomplete":true,"reason":"summary_size_limit",
                                "model_candidate_rewritten":false,"exact_next_input_count_checked":true,
                            }))?)?.sha256;
                            break (blocks, response_evidence_sha256, model_identity_sha256,
                                runtime_evidence_sha256, recovered_inference);
                        }
                        Err(recovery) => return Ok(reject(format!("{detail}; {recovery}"))),
                    }
                }
                return Ok(reject(detail));
            }
            break (blocks, response_evidence_sha256, model_identity_sha256,
                runtime_evidence_sha256, inference_evidence_sha256);
            };
            let completed_at_ms = i64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(|error| CumulativePlatformError::ModelPreflight(error.to_string()))?
                    .as_millis(),
            )
            .map_err(|error| CumulativePlatformError::ModelPreflight(error.to_string()))?;
            let mut blocks = blocks;
            crate::cumulative_deferred_result::append_compaction_state(&memory,&evidence,
                task_id,work.previous.as_ref(),&work.messages,&mut blocks,deferred)?;
            let disposition =
                publish_proposed_compaction(&mut memory, &work, blocks, completed_at_ms)?;
            Ok(semantic_publication_outcome(
                disposition,
                model_identity_sha256,
                request_evidence_sha256,
                response_evidence_sha256,
                runtime_evidence_sha256,
                inference_evidence_sha256,
            ))
        })();
        let outcome = result.unwrap_or_else(|error: CumulativePlatformError| {
            CumulativeCpuMemoryMaintenanceOutcome::Failed {
                detail: bounded_detail(&error.to_string()),
            }
        });
        let mut receipt = CumulativeCpuMemoryMaintenanceReceipt {
            version: RECEIPT_VERSION,
            job_id: JobId::new(),
            task_id,
            source_model_turn_id: boundary.source_turn_id,
            observed_at_ms,
            low_priority_applied: false,
            cpu_elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            outcome,
            evidence_sha256: None,
        };
        if let Ok(evidence) =
            EvidenceStore::open_with_limit(&self.evidence_root, self.maximum_evidence_bytes)
        {
            if let Ok(bytes) = serde_json::to_vec(&receipt) {
                receipt.evidence_sha256 = evidence.put_bytes(&bytes).ok().map(|e| e.sha256);
            }
        }
        let published = matches!(receipt.outcome, CumulativeCpuMemoryMaintenanceOutcome::SemanticPublished { .. });
        if published { self.held_boundary = None; }
        self.completed.push_back(receipt);
        published
    }

    pub(crate) fn with_split_context(mut self, split_context: bool) -> Self {
        self.split_context = split_context;
        self
    }

    /// Reuse the owned main resident at the synchronous pre-inference boundary.
    /// This client owns no process.
    pub(crate) fn enable_main_compaction(
        &mut self,
        profile: LlamaCppServerProfile,
        resident: &LlamaCppResidentRuntime,
        readiness_evidence_sha256: Sha256Digest,
    ) -> Result<Sha256Digest, String> {
        self.enable_main_compaction_with_effort(
            profile,
            resident,
            readiness_evidence_sha256,
            ReasoningEffort::High,
        )
    }

    pub(crate) fn enable_main_compaction_with_effort(
        &mut self,
        mut profile: LlamaCppServerProfile,
        resident: &LlamaCppResidentRuntime,
        readiness_evidence_sha256: Sha256Digest,
        reasoning_effort: ReasoningEffort,
    ) -> Result<Sha256Digest, String> {
        self.poll();
        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
        if self.running.is_none() && resident.is_admitting_inference()
            && let Some(main) = self.main_compactor.as_ref()
            && let Some(attachment) = main.attachment.as_ref()
        {
            let mut expected = profile.clone();
            expected.tools_enabled = false;
            expected.parallel_tool_calls = false;
            if attachment.binding == *resident.binding()
                && attachment.address == resident.connector_address()
                && main.reasoning_effort == reasoning_effort
                && serde_json::to_value(&attachment.profile).map_err(|e|e.to_string())?
                    == serde_json::to_value(&expected).map_err(|e|e.to_string())?
            {
                // Recovery and ordinary work share this exact main resident.
                // Reuse the admitted attachment rather than making a second one.
                return Ok(main.runtime_evidence_sha256);
            }
        }
        if self.running.is_some()
            || self.main_compactor.is_some()
            || !resident.is_admitting_inference()
            || resident.identity() != &profile.identity
            || !main_compaction_locality_matches(&profile.identity)
            || profile.context_size < 8_192
        {
            return Err(
                "main compaction requires a settled, admitted local or owner-authorized remote resident".into(),
            );
        }
        profile.tools_enabled = false;
        profile.parallel_tool_calls = false;
        let model_identity_sha256 = Sha256Digest::hash(
            &serde_json::to_vec(&profile.identity).map_err(|error| error.to_string())?,
        );
        let mapped = resident
            .mapped_objects_snapshot()
            .map_err(|error| error.to_string())?;
        let evidence =
            EvidenceStore::open_with_limit(&self.evidence_root, self.maximum_evidence_bytes)
                .map_err(|error| error.to_string())?;
        // Confirm the supplied readiness object exists in this platform's store.
        evidence
            .verify(readiness_evidence_sha256)
            .map_err(|error| error.to_string())?;
        let runtime_evidence_sha256 = evidence.put_bytes(&serde_json::to_vec(&json!({
            "schema": if cfg!(any(windows, all(target_os = "linux", feature = "native-attached-inference"))) { "local-ai.main-attached-compactor-runtime.v1" }
                else { "local-ai.main-resident-compactor-runtime.v1" },
            "model_identity": profile.identity,
            "model_identity_sha256": model_identity_sha256,
            "main_readiness_evidence_sha256": readiness_evidence_sha256,
            "process_id": resident.process_id(),
            "mapped_objects": mapped,
            "tools_enabled": false,
            "reasoning_effort": reasoning_effort,
            "max_reasoning_tokens": 4096,
            "max_output_tokens": 6144,
            "scheduling": "serialized_before_main_inference",
            "owns_runtime_process": false,
        })).map_err(|error| error.to_string())?).map_err(|error| error.to_string())?.sha256;
        let context_budget_tokens = profile.context_size;
        let vision_enabled = profile.identity.multimodal_enabled;
        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
        let connector_profile = profile.clone();
        #[cfg(all(target_os = "linux", not(feature = "native-attached-inference")))]
        let mut adapter = LlamaCppServerAdapter::new(profile).map_err(|error| error.to_string())?;
        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
        let mut adapter = resident.fork_adapter(profile).map_err(|error| error.to_string())?;
        if vision_enabled {
            adapter.enable_image_input(self.evidence_root.clone())
                .map_err(|error| error.to_string())?;
        }
        self.main_compactor = Some(MainCompactionClient {
            adapter,
            process_id: resident.process_id(),
            #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
            attachment: Some(MainCompactionAttachment {
                binding: resident.binding().clone(),
                address: resident.connector_address(),
                profile: connector_profile,
            }),
            model_identity_sha256,
            runtime_evidence_sha256,
            context_budget_tokens,
            reasoning_effort,
        });
        Ok(runtime_evidence_sha256)
    }

    /// Rebind diagnostics after an owned main resident restart. This is called
    /// only at the serialized maintenance boundary, never during main inference.
    pub(crate) fn refresh_main_compaction_resident(
        &mut self,
        resident: &LlamaCppResidentRuntime,
    ) -> Result<(), String> {
        let Some(main) = self.main_compactor.as_mut() else {
            return Ok(());
        };
        if !resident.is_admitting_inference() || resident.identity() != main.identity() {
            return Err(
                "main compactor resident is unavailable or has a different identity".into(),
            );
        }
        #[cfg(all(target_os = "linux", not(feature = "native-attached-inference")))]
        if resident.process_id() == main.process_id {
            return Ok(());
        }
        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
        let attachment = main.attachment.as_ref().ok_or("main compactor has no selected connector binding")?;
        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
        if resident.binding() == &attachment.binding
            && resident.connector_address() == attachment.address {
            return Ok(());
        }
        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
        let refreshed_adapter = resident.fork_adapter(attachment.profile.clone())
            .map_err(|error|error.to_string())?;
        let mapped = resident
            .mapped_objects_snapshot()
            .map_err(|error| error.to_string())?;
        let evidence =
            EvidenceStore::open_with_limit(&self.evidence_root, self.maximum_evidence_bytes)
                .map_err(|error| error.to_string())?;
        let digest = evidence
            .put_bytes(
                &serde_json::to_vec(&json!({
                    "schema": if cfg!(any(windows, all(target_os = "linux", feature = "native-attached-inference"))) { "local-ai.main-attached-compactor-recovery.v1" }
                        else { "local-ai.main-resident-compactor-recovery.v1" },
                    "previous_runtime_evidence_sha256": main.runtime_evidence_sha256,
                    "model_identity": resident.identity(),
                    "previous_process_id": main.process_id,
                    "process_id": resident.process_id(),
                    "mapped_objects": mapped,
                    "owns_runtime_process": false,
                }))
                .map_err(|error| error.to_string())?,
            )
            .map_err(|error| error.to_string())?
            .sha256;
        #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
        {
            main.adapter = refreshed_adapter;
            let attachment = main.attachment.as_mut().expect("verified attached compactor binding");
            attachment.binding = resident.binding().clone();
            attachment.address = resident.connector_address();
        }
        main.process_id = resident.process_id();
        main.runtime_evidence_sha256 = digest;
        Ok(())
    }

    pub(crate) fn start(
        &mut self,
        task_id: TaskId,
        source_model_turn_id: ModelTurnId,
        owner_id: OwnerId,
        observed_at_ms: i64,
        tool_interface_v2: bool,
    ) {
        self.poll();
        if self.rolling_context && self.main_compactor.is_some() {
            // The working step publishes rolling memory from its settled epilogue.
            return;
        }
        if observed_at_ms < 0 {
            return;
        }
        let request = CpuWorkerRequest {
            job_id: JobId::new(),
            task_id,
            source_model_turn_id,
            owner_id,
            observed_at_ms,
            memory_path: self.memory_path.clone(),
            evidence_root: self.evidence_root.clone(),
            maximum_evidence_bytes: self.maximum_evidence_bytes,
            sqlite_busy_timeout: self.sqlite_busy_timeout,
            rolling_input_budget_tokens: None,
            split_context: self.split_context,
            tool_interface_v2,
        };
        if let Some(main) = self.main_compactor.as_mut() {
            self.completed
                .push_back(run_main_compaction(&request, main));
            return;
        }

        if self.running.is_some() {
            return;
        }
        let worker_request = request.clone();
        let presentation = local_ai_core::tool_presentation::CapturedScope::capture();
        let memory_availability = crate::persistent_memory_binding::CapturedAvailability::capture();
        let communication = crate::communication::CapturedScope::capture();
        let activity = crate::native_activity::CapturedScope::capture();
        let catalog_ranking = crate::catalog_ranking_binding::CapturedScope::capture();
        let session_policy = crate::native_session_policy::CapturedScope::capture();
        let thinking_policy = crate::native_thinking_policy::CapturedScope::capture();
        let skill_resources = crate::skill_runtime_binding::CapturedScope::capture();
        let owner_intent = crate::owner_intent::CapturedScope::capture();
        let (sender, receiver) = mpsc::sync_channel(1);
        let spawned = thread::Builder::new()
            .name(format!("local-ai-cpu-memory-{}", request.job_id))
            .spawn(move || {
                let receipt = presentation.run(|| memory_availability.run(||
                    skill_resources.run(|| owner_intent.run(|| communication.run(|| catalog_ranking.run(|| session_policy.run(|| thinking_policy.run(|| activity.run(|| run_cpu_worker(&worker_request))))))))));
                let _ = sender.send(receipt);
            });
        match spawned {
            Ok(thread) => {
                self.running = Some(RunningCpuWorker {
                    request,
                    receiver,
                    thread: Some(thread),
                });
            }
            Err(error) => {
                let detail = format!("CPU worker creation failed: {error}");
                self.completed
                    .push_back(failed_receipt(&request, false, 0, &detail));
            }
        }
    }

    pub(crate) fn poll(&mut self) {

        let Some(running) = self.running.as_mut() else {
            return;
        };
        match running.receiver.try_recv() {
            Ok(receipt) => {
                if let Some(thread) = running.thread.take() {
                    let _ = thread.join();
                }
                self.completed.push_back(receipt);
                self.running = None;
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                if let Some(thread) = running.thread.take() {
                    let _ = thread.join();
                }
                self.completed.push_back(failed_receipt(
                    &running.request,
                    false,
                    0,
                    "CPU worker exited without a receipt",
                ));
                self.running = None;
            }
        }
    }

    pub(crate) fn take_completed(&mut self) -> Vec<CumulativeCpuMemoryMaintenanceReceipt> {
        self.poll();
        let completed = self.completed.drain(..).collect::<Vec<_>>();
        if let Some(observer) = crate::native_activity::current() {
            for receipt in &completed {
                observer.notify_compaction(receipt, crate::native_activity::observed_now_ms());
            }
        }
        completed
    }
}

impl Drop for CumulativeCpuWorkerManager {
    fn drop(&mut self) {

        if let Some(mut running) = self.running.take()
            && let Some(thread) = running.thread.take()
        {
            let _ = thread.join();
            if let Ok(receipt) = running.receiver.try_recv() {
                self.completed.push_back(receipt);
            }
        }
    }
}

fn run_cpu_worker(request: &CpuWorkerRequest) -> CumulativeCpuMemoryMaintenanceReceipt {
    let started = Instant::now();
    // On Linux, process priority is maintained per task/thread. Failure to
    // lower priority is retained but does not grant the worker more authority.
    #[cfg(target_os = "linux")]
    let low_priority_applied = rustix::process::nice(10).is_ok();
    #[cfg(windows)]
    let low_priority_applied = local_ai_host::windows_priority::lower_current_thread_priority().is_ok();
    let outcome = run_cpu_compaction(request).unwrap_or_else(|error| {
        CumulativeCpuMemoryMaintenanceOutcome::Failed {
            detail: bounded_detail(&error.to_string()),
        }
    });
    let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut receipt = CumulativeCpuMemoryMaintenanceReceipt {
        version: RECEIPT_VERSION,
        job_id: request.job_id,
        task_id: request.task_id,
        source_model_turn_id: request.source_model_turn_id,
        observed_at_ms: request.observed_at_ms,
        low_priority_applied,
        cpu_elapsed_ms: elapsed,
        outcome,
        evidence_sha256: None,
    };
    if let Ok(evidence) =
        EvidenceStore::open_with_limit(&request.evidence_root, request.maximum_evidence_bytes)
        && let Ok(bytes) = serde_json::to_vec(&receipt)
        && let Ok(retained) = evidence.put_bytes(&bytes)
    {
        receipt.evidence_sha256 = Some(retained.sha256);
    }
    receipt
}

fn deterministic_fallback_after_semantic_failure(
    request: &CpuWorkerRequest,
    semantic_failure_detail: &str,
    semantic_runtime_evidence_sha256: Sha256Digest,
    semantic_inference_evidence_sha256: Option<Sha256Digest>,
) -> CumulativeCpuMemoryMaintenanceOutcome {
    let semantic_failure_detail = bounded_detail(semantic_failure_detail);
    match run_cpu_compaction(request) {
        Ok(CumulativeCpuMemoryMaintenanceOutcome::Published {
            compaction_id,
            version,
            through_seq,
            block_count,
        }) => CumulativeCpuMemoryMaintenanceOutcome::SemanticFallbackPublished {
            compaction_id,
            version,
            through_seq,
            block_count,
            semantic_failure_detail,
            semantic_runtime_evidence_sha256,
            semantic_inference_evidence_sha256,
        },
        Ok(fallback) => CumulativeCpuMemoryMaintenanceOutcome::Failed {
            detail: bounded_detail(&format!(
                "semantic compaction failed: {semantic_failure_detail}; deterministic fallback did not publish: {fallback:?}"
            )),
        },
        Err(error) => CumulativeCpuMemoryMaintenanceOutcome::Failed {
            detail: bounded_detail(&format!(
                "semantic compaction failed: {semantic_failure_detail}; deterministic fallback failed: {error}"
            )),
        },
    }
}

fn same_active_context_covered_messages(
    messages: Vec<MessageRecord>,
    work_bound_at_ms: i64,
    snapshot_at_ms: i64,
) -> Vec<MessageRecord> {
    messages
        .into_iter()
        .take_while(|message| {
            message.occurred_at_ms <= snapshot_at_ms
                && !(message.role == MessageRole::Owner
                    && message.occurred_at_ms > work_bound_at_ms)
        })
        .collect()
}

fn summary_boundary_preflight(
    runtime: &mut LlamaCppResidentRuntime,
    request: &ModelRequest,
    boundary: &HeldWorkingBoundary,
    replay: bool,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<local_ai_core::ModelRequestPreflight, CumulativePlatformError> {
    if replay {
        runtime.preflight_replayed_context_summary(request, &boundary.parent,
            &boundary.response, cancelled)
            .map_err(|e| CumulativePlatformError::ModelPreflight(e.to_string()))
    } else {
        runtime.preflight_context_summary(request, cancelled)
            .map_err(|e| CumulativePlatformError::ModelPreflight(e.to_string()))?
            .ok_or(CumulativePlatformError::ExactModelPreflightUnavailable)
    }
}

/// Preserve the exact working prefix; append the completed answer and actual
/// action outcome before the required tool-free summary epilogue.
fn same_active_context_summary_request(
    parent: &ModelRequest,
    response: &local_ai_core::ModelResponse,
    outcome: &serde_json::Value,
    reasoning_effort: ReasoningEffort,
) -> Result<ModelRequest, String> {
    if parent.summary_reserve_tokens == 0 || response.request_id != parent.request_id {
        return Err("No reserved summary capacity or mismatched working response".into());
    }
    let mut request = parent.clone();
    request.request_id = MessageId::new();
    request.messages.push(response.message.clone());
    for call in &response.message.tool_calls {
        request.messages.push(ModelMessage {
            role: ModelRole::Tool,
            content: vec![ContentPart::ToolResult {
                call_id: call.call_id,
                result: outcome.clone(),
            }],
            reasoning_content: None,
            tool_calls: Vec::new(),
        });
    }
    request.messages.push(ModelMessage { role: ModelRole::User,
        content: vec![ContentPart::Text(format!(
            "Required final memory of this working turn. Use the complete context above and its actual settled outcome. {} Notes survive ordinary file edits and restart. Use the dynamically supplied maintenance allocation. {} A rejected call was not executed. {}", crate::cumulative_rolling_context::instruction(), if crate::cumulative_tool_surface::permanent::enabled() {"Extra tool guidance resets after compaction. Permanent tools, active notes and this summary remain. Read files explicitly during work when needed."} else {"Optional next_turn_files selects project-relative paths for the first input after this summary. Optional inclusive start_line/end_line default to 1/EOF; alternatively functions selects named bodies without line bounds. Selected content is fed within the available input budget using exact token counts; large requested ranges can continue after later compactions. Missing, changed or unsupported files are reported. A partial feed is not whole-file delivery. Omit the field to keep earlier explicit file.read save_for_next_turn selections; an empty array clears those selections. Maximum8 paths; do not request files unless useful."}, if response.message.tool_calls.is_empty() {format!("Settled outcome: {outcome}")} else {"The preceding tool result is the actual settled outcome.".into()}))],
        reasoning_content: None, tool_calls: Vec::new(),
    });
    request.historical_tool_names = local_ai_core::retained_model_tool_names(
        &parent.historical_tool_names,
        &parent.tools,
        &request.messages,
    );
    // Retain a constrained generation schema in the prefix, while the native
    // summary route forces tool_choice=none.
    request.output_constraint = Some(crate::cumulative_rolling_context::output_constraint());
    request.max_output_tokens = crate::cumulative_rolling_context::maintenance_remaining(parent, response)?;
    request.summary_reserve_tokens = 0;
    request.reasoning_effort = reasoning_effort;
    request.max_reasoning_tokens = match reasoning_effort {
        ReasoningEffort::Low => None,
        ReasoningEffort::High => Some(1024.min(request.max_output_tokens)),
        ReasoningEffort::Max => Some(4096.min(request.max_output_tokens)),
    };
    Ok(request)
}


/// Exact replay of the rejected response adds a correction-message envelope.
/// Pay for that envelope from the same remaining reserve, never from history.
fn fit_summary_retry(request: &mut ModelRequest, exact_input: u64) -> bool {
    let Some(capacity) = u64::from(request.context_budget_tokens).checked_sub(exact_input)
        .and_then(|remaining|u32::try_from(remaining).ok()) else {return false;};
    let allowance = request.max_output_tokens.min(capacity);
    if allowance < 256 {return false;}
    request.max_output_tokens = allowance;
    request.max_reasoning_tokens = request.max_reasoning_tokens.map(|tokens|tokens.min(allowance));
    true
}

/// One shortening attempt shares the original reserve, including reasoning.
/// Its exact prefix includes the rejected response, which is already held by
/// the native runtime. Nothing is clipped or published by this builder.
fn same_active_context_summary_retry_request(
    parent: &ModelRequest,
    response: &local_ai_core::ModelResponse,
    detail: &str,
) -> Result<ModelRequest, String> {
    if response.request_id != parent.request_id || parent.summary_reserve_tokens != 0 {
        return Err("Mismatched summary response or non-summary parent".into());
    }
    let spent = u32::try_from(response.usage.output_tokens)
        .map_err(|_| "Invalid summary generation usage")?;
    let remaining = parent.max_output_tokens.checked_sub(spent)
        .filter(|remaining| *remaining >= 256 && spent > 0)
        .ok_or("Original summary reserve has no bounded retry capacity")?;
    let mut request = parent.clone();
    request.request_id = MessageId::new();
    request.messages.push(response.message.clone());
    request.messages.push(ModelMessage {
        role: ModelRole::User,
        content: vec![ContentPart::Text(format!(
            "The preceding memory was not published: {detail}. Correct the reported validation problem using the complete context already above. Return one JSON object with each key occurring once, matching the same schema; shorten only if the rejection concerns size. {} This is the same working turn's final memory, not a new task. Only {remaining} generation tokens remain in the original summary reserve, including thinking. Use the same JSON schema and do not execute tools.", crate::cumulative_rolling_context::instruction()
        ))],
        reasoning_content: None,
        tool_calls: Vec::new(),
    });
    request.max_output_tokens = remaining;
    let used_reasoning = spent;
    // Usage lacks a separate exact reasoning count. Conservatively subtract all
    // emitted tokens instead of granting another 30% allowance on a retry.
    request.max_reasoning_tokens = parent.max_reasoning_tokens
        .map(|budget| budget.saturating_sub(used_reasoning).min(remaining));
    Ok(request)
}

fn run_main_compaction(
    request: &CpuWorkerRequest,
    main: &mut MainCompactionClient,
) -> CumulativeCpuMemoryMaintenanceReceipt {
    let started = Instant::now();
    let model_identity_sha256 = main.model_identity_sha256;
    let runtime_evidence_sha256 = main.runtime_evidence_sha256;
    let context_budget_tokens = main.context_budget_tokens;
    let result = run_semantic_compaction(
        request,
        main,
        &AtomicBool::new(false),
        model_identity_sha256,
        runtime_evidence_sha256,
        context_budget_tokens,
        6144,
        Some(4096),
    );
    let outcome = match result {
        Ok(outcome) if request.rolling_input_budget_tokens.is_some() => outcome,
        Err(error) if request.rolling_input_budget_tokens.is_some() => {
            CumulativeCpuMemoryMaintenanceOutcome::Failed {
                detail: bounded_detail(&error.to_string()),
            }
        }
        Ok(CumulativeCpuMemoryMaintenanceOutcome::SemanticRejected {
            detail,
            inference_evidence_sha256,
            ..
        }) => deterministic_fallback_after_semantic_failure(
            request,
            &detail,
            main.runtime_evidence_sha256,
            Some(inference_evidence_sha256),
        ),
        Ok(outcome) => outcome,
        Err(error) => deterministic_fallback_after_semantic_failure(
            request,
            &error.to_string(),
            main.runtime_evidence_sha256,
            None,
        ),
    };
    let mut receipt = CumulativeCpuMemoryMaintenanceReceipt {
        version: RECEIPT_VERSION,
        job_id: request.job_id,
        task_id: request.task_id,
        source_model_turn_id: request.source_model_turn_id,
        observed_at_ms: request.observed_at_ms,
        low_priority_applied: false,
        cpu_elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        outcome,
        evidence_sha256: None,
    };
    if let Ok(evidence) =
        EvidenceStore::open_with_limit(&request.evidence_root, request.maximum_evidence_bytes)
        && let Ok(bytes) = serde_json::to_vec(&receipt)
        && let Ok(retained) = evidence.put_bytes(&bytes)
    {
        receipt.evidence_sha256 = Some(retained.sha256);
    }
    receipt
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn run_semantic_compaction<A: CompactionAdapter>(
    request: &CpuWorkerRequest,
    runtime: &mut A,
    cancel: &AtomicBool,
    model_identity_sha256: Sha256Digest,
    runtime_evidence_sha256: Sha256Digest,
    context_budget_tokens: u32,
    max_output_tokens: u32,
    max_reasoning_tokens: Option<u32>,
) -> Result<CumulativeCpuMemoryMaintenanceOutcome, CumulativePlatformError> {
    let _phase_timer = crate::cumulative_phase_timing::PhaseTimer::new(
        "semantic_compaction_total",
        request.job_id,
    );
    let evidence =
        EvidenceStore::open_with_limit(&request.evidence_root, request.maximum_evidence_bytes)?;
    let mut memory = MemoryStore::open_with_options(
        &request.memory_path,
        request.observed_at_ms,
        MemoryStoreOptions {
            busy_timeout: request.sqlite_busy_timeout,
        },
    )?;
    let active = memory.active_goal_plan(request.task_id)?;
    if active.goal.owner_id != request.owner_id {
        return Err(CumulativePlatformError::OwnerIdentityMismatch);
    }
    if let Some(turn) = memory.latest_memory_maintenance_turn(
        request.task_id,
        ModelMemoryMaintenanceKind::Compaction,
        request.observed_at_ms,
        &evidence,
    )? && matches!(
        turn.head.status,
        ModelTurnStatus::Queued | ModelTurnStatus::Running
    ) {
        return Ok(
            CumulativeCpuMemoryMaintenanceOutcome::DeferredModelMaintenance {
                turn_id: turn.binding.turn_id,
                status: turn.head.status,
            },
        );
    }
    let source = memory.message(active.goal.source_message_id)?;
    let scope = goal_scope(&active);
    let previous = match memory.current_compaction(&scope, source.conversation_id, source.branch_id)
    {
        Ok(previous) => Some(previous),
        Err(MemoryStoreError::NotFound) => None,
        Err(error) => return Err(error.into()),
    };
    let page = memory.visible_message_page(
        source.conversation_id,
        source.branch_id,
        previous.as_ref().map(|revision| revision.through_seq),
        u32::try_from(CHUNK_MESSAGES + RECENT_MESSAGES)
            .map_err(|_| CumulativePlatformError::InvalidModelTurn)?,
    )?;
    let messages = messages_observed_by(page.messages, request.observed_at_ms);
    let threshold = RECENT_MESSAGES + MIN_COMPACTION_BATCH_MESSAGES;
    let compaction_batch = if request.rolling_input_budget_tokens.is_some() {
        super::rolling_compaction_batch_len(&messages)
    } else {
        compaction_batch_len(&messages)
    };
    if compaction_batch == 0 {
        return Ok(CumulativeCpuMemoryMaintenanceOutcome::NotDue {
            uncompacted_messages: messages.len(),
            threshold,
        });
    }
    let previous_blocks = previous
        .as_ref()
        .map_or(0, |revision| revision.blocks.len());
    let version = if request.rolling_input_budget_tokens.is_some() {
        6
    } else {
        super::fresh_compaction_version(request.split_context)
    };
    let mut work = super::CompactionWork {
        tool_interface_v2: request.tool_interface_v2,
        version,
        platform_facts: None,
        semantic_messages: None,
        anchor: ModelTurnConversationBinding {
            conversation_id: source.conversation_id,
            branch_id: source.branch_id,
            source_message_id: source.message_id,
        },
        scope,
        previous,
        messages: messages[..compaction_batch].to_vec(),
        compaction_id: CompactionId::new(),
        published_event_id: EventId::new(),
        block_ids: (0..previous_blocks + if version >= 4 { 11 } else { 9 })
            .map(|_| CompactionBlockId::new())
            .collect(),
    };
    let mut cancelled = || cancel.load(Ordering::Acquire);
    let (model_request, preflight_input_tokens) = loop {
        let projection_timer = crate::cumulative_phase_timing::PhaseTimer::new(
            "compaction_source_projection",
            request.job_id,
        );
        super::refresh_split_inputs(&memory, &evidence, &mut work)?;
        drop(projection_timer);
        let (instruction, _) = super::compaction_instruction(work.version)
            .ok_or(CumulativePlatformError::InvalidModelTurn)?;
        let history = super::history_content(&work)?;
        let mut model_request = ModelRequest {
            request_id: MessageId::new(),
            session_id: SessionId::from_uuid(source.conversation_id.as_uuid()),
            messages: vec![
                ModelMessage {
                    role: ModelRole::System,
                    content: vec![ContentPart::Text(instruction.into())],
                    reasoning_content: None,
                    tool_calls: Vec::new(),
                },
                ModelMessage {
                    role: ModelRole::User,
                    content: vec![ContentPart::Text(history)],
                    reasoning_content: None,
                    tool_calls: Vec::new(),
                },
            ],
            tools: Vec::new(),
            historical_tool_names: Vec::new(),
            tool_call_constraint: None,
            output_constraint: Some(super::compaction_output_constraint(work.version)),
            reasoning_effort: runtime.compaction_reasoning_effort(max_reasoning_tokens),
            max_reasoning_tokens,
            sampling: SamplingParameters::greedy(),
            summary_reserve_tokens: 0,
            max_output_tokens,
            context_budget_tokens,
        };
        let preflight_timer = crate::cumulative_phase_timing::PhaseTimer::new(
            "compaction_token_preflight",
            request.job_id,
        );
        let preflight = ModelAdapter::preflight(runtime, &model_request, &mut cancelled)
            .map_err(|error| CumulativePlatformError::ModelPreflight(error.to_string()))?
            .ok_or(CumulativePlatformError::ExactModelPreflightUnavailable)?;
        drop(preflight_timer);
        if semantic_request_fits(
            preflight.input_tokens,
            max_output_tokens,
            context_budget_tokens,
        ) {
            break (model_request, preflight.input_tokens);
        }
        if work.messages.len() <= 1 {
            return Err(CumulativePlatformError::ModelPreflight(format!(
                "semantic compaction input of {} tokens cannot reserve {} output tokens within the {} token context budget",
                preflight.input_tokens, max_output_tokens, context_budget_tokens
            )));
        }
        // Keep the oldest contiguous portion so publication advances the
        // frontier without gaps. Raw source messages remain authoritative and
        // the omitted tail is eligible for the next maintenance cycle.
        work.messages.truncate(work.messages.len().div_ceil(2));
    };
    let request_evidence_sha256 = evidence
        .put_bytes(&serde_json::to_vec(&model_request)?)?
        .sha256;
    let inference_started = Instant::now();
    let _desktop_activity = crate::cumulative_phase_timing::DesktopActivity::new(
        "compaction", None,
    );
    let response = ModelAdapter::infer(runtime, &model_request, &mut cancelled)
        .map_err(|error| CumulativePlatformError::ModelPreflight(error.to_string()))?;
    let inference_elapsed_ms =
        u64::try_from(inference_started.elapsed().as_millis()).unwrap_or(u64::MAX);
    if !semantic_response_binding_matches(
        model_request.request_id,
        response.request_id,
        &response.model,
        ModelAdapter::identity(runtime),
    ) {
        return Err(CumulativePlatformError::ModelAdapterIdentityMismatch);
    }
    let response_evidence_sha256 = evidence.put_bytes(&serde_json::to_vec(&response)?)?.sha256;
    let telemetry = runtime.compaction_telemetry().map(|telemetry| {
        serde_json::json!({
            "completion_id":telemetry.completion_id,
            "system_fingerprint":telemetry.system_fingerprint,
            "stream_body_bytes":telemetry.stream_body_bytes,
            "event_count":telemetry.event_count,
            "usage":telemetry.usage,
            "timings":telemetry.timings.map(|timings| serde_json::json!({
                "cache_tokens":timings.cache_tokens,
                "prompt_tokens":timings.prompt_tokens,
                "predicted_tokens":timings.predicted_tokens,
                "prompt_milliseconds":timings.prompt_milliseconds,
                "predicted_milliseconds":timings.predicted_milliseconds,
            })),
        })
    });
    let inference_evidence_sha256 = evidence
        .put_bytes(&serde_json::to_vec(&serde_json::json!({
            "schema":"local-ai.background-semantic-compactor-inference.v1",
            "model_identity_sha256":model_identity_sha256,
            "runtime_evidence_sha256":runtime_evidence_sha256,
            "request_evidence_sha256":request_evidence_sha256,
            "response_evidence_sha256":response_evidence_sha256,
            "process_id":runtime.compaction_process_id(),
            "mapped_objects_attested_by":runtime_evidence_sha256,
            "preflight_input_tokens":preflight_input_tokens,
            "reserved_output_tokens":max_output_tokens,
            "max_reasoning_tokens":max_reasoning_tokens,
            "reasoning_effort":model_request.reasoning_effort,
            "context_budget_tokens":context_budget_tokens,
            "compacted_message_count":work.messages.len(),
            "telemetry":telemetry,
            "inference_elapsed_ms":inference_elapsed_ms,
        }))?)?
        .sha256;
    let blocks = match super::proposed_blocks(&work, &response) {
        Ok(blocks) => blocks,
        Err(detail) => {
            return Ok(CumulativeCpuMemoryMaintenanceOutcome::SemanticRejected {
                detail: bounded_detail(&detail),
                model_identity_sha256,
                request_evidence_sha256,
                response_evidence_sha256,
                runtime_evidence_sha256,
                inference_evidence_sha256,
            });
        }
    };
    if let Some(input_budget) = request.rolling_input_budget_tokens {
        if let Err(detail) = validate_rolling_memory_tokens(
            runtime,
            &model_request,
            &blocks,
            &memory,
            request.task_id,
            input_budget,
            None,
            &mut cancelled,
        ) {
            return Ok(CumulativeCpuMemoryMaintenanceOutcome::SemanticRejected {
                detail,
                model_identity_sha256,
                request_evidence_sha256,
                response_evidence_sha256,
                runtime_evidence_sha256,
                inference_evidence_sha256,
            });
        }
    }
    let mut blocks=blocks;
    crate::cumulative_deferred_result::append_compaction_state(&memory,&evidence,
        request.task_id,work.previous.as_ref(),&work.messages,&mut blocks,None)?;
    let disposition =
        match publish_proposed_compaction(&mut memory, &work, blocks, request.observed_at_ms) {
            Ok(disposition) => disposition,
            Err(CumulativePlatformError::Memory(MemoryStoreError::StaleRevision)) => {
                return Ok(CumulativeCpuMemoryMaintenanceOutcome::StaleSource);
            }
            Err(error) => return Err(error),
        };
    Ok(semantic_publication_outcome(
        disposition,
        model_identity_sha256,
        request_evidence_sha256,
        response_evidence_sha256,
        runtime_evidence_sha256,
        inference_evidence_sha256,
    ))
}

/// Exact saved-text count, excluding the fixed chat envelope and platform metadata.
fn saved_text_tokens<A: CompactionAdapter>(runtime: &mut A, template: &ModelRequest, text: &str,
    cancelled: &mut dyn FnMut() -> bool) -> Result<u32,String> {
    let mut request=template.clone();request.request_id=MessageId::new();
    request.tools.clear();request.historical_tool_names.clear();request.output_constraint=None;
    request.tool_call_constraint=None;request.summary_reserve_tokens=0;request.max_output_tokens=128;
    request.reasoning_effort=ReasoningEffort::Low;request.max_reasoning_tokens=None;
    let mut count=|text:&str| -> Result<u32,String> {
        request.messages=vec![ModelMessage {role:ModelRole::User,content:vec![ContentPart::Text(text.into())],reasoning_content:None,tool_calls:vec![]}];
        ModelAdapter::preflight(runtime,&request,cancelled).map_err(|e|e.to_string())?
            .ok_or("Exact saved-memory tokenizer unavailable")?.input_tokens.try_into().map_err(|_|"Saved-memory token overflow".into())
    };
    let empty=count("")?;Ok(count(text)?.saturating_sub(empty))
}

/// Count saved notes with the exact adapter tokenizer, including their array
/// and chat envelope rather than estimating tokens from characters.
fn active_note_tokens<A: CompactionAdapter>(
    runtime: &mut A, template: &ModelRequest, notes: &[String],
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<u32, String> {
    if notes.is_empty() { return Ok(0); }
    let mut request = template.clone();
    request.request_id = MessageId::new();
    request.messages = vec![ModelMessage { role:ModelRole::User,
        content:vec![ContentPart::Text(serde_json::to_string(notes).map_err(|e|e.to_string())?)],
        reasoning_content:None,tool_calls:Vec::new() }];
    request.tools.clear(); request.historical_tool_names.clear();
    request.output_constraint=None;request.tool_call_constraint=None;
    request.summary_reserve_tokens=0;request.max_output_tokens=128;
    request.reasoning_effort=ReasoningEffort::Low;request.max_reasoning_tokens=None;
    ModelAdapter::preflight(runtime,&request,cancelled)
        .map_err(|e|e.to_string())?.ok_or("Exact active-note tokenizer unavailable")?
        .input_tokens.try_into().map_err(|_|"Active-note token count overflow".into())
}

/// Count the same role-separated serialization used by the next input, with
/// the actual model tokenizer. Leave bounded room for the live status footer.
#[allow(clippy::too_many_arguments)]
fn validate_rolling_memory_tokens<A: CompactionAdapter>(
    runtime: &mut A,
    template: &ModelRequest,
    blocks: &[local_ai_memory::CompactionBlockDraft],
    memory: &MemoryStore,
    task_id: TaskId,
    input_budget: u32,
    summary_token_limit: Option<u32>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(), String> {
    use local_ai_memory::RoleSeparatedContextCompiler;
    let text = blocks
        .iter()
        .find_map(|block| {
            block
                .content
                .strip_prefix(crate::cumulative_rolling_context::PREFIX)
        })
        .ok_or("Rolling summary is missing")?;
    let rolling = crate::cumulative_rolling_context::RollingMemory::parse(text)?;
    let note_tokens = active_note_tokens(runtime, template, &rolling.active_notes, cancelled)?;
    if note_tokens > crate::cumulative_rolling_context::ACTIVE_NOTE_TOKEN_LIMIT {
        return Err(format!("Active notes exceed their actual-token budget: {note_tokens}/1000; original proposal retained"));
    }
    let recovery_footer = blocks.iter().find_map(|block| {
        block.content.strip_prefix(crate::cumulative_rolling_recovery::PREFIX)
    }).map(|text| serde_json::from_str::<crate::cumulative_rolling_recovery::Notice>(text))
        .transpose().map_err(|error| error.to_string())?
        .map_or(serde_json::Value::Null, |notice| json!({"memory_recovery":notice.footer()}));
    let item = crate::cumulative_rolling_context::memory_item(
        &rolling,
        &recovery_footer,
        vec!["compaction:00000000-0000-7000-8000-000000000000:retained-source-integrity".into()],
    );
    let cells = std::cell::RefCell::new((runtime, cancelled));
    let counter = |messages: &[ModelMessage]| -> Result<u32, std::io::Error> {
        let mut request = template.clone();
        request.messages = messages.to_vec();
        request.output_constraint = None;
        request.tools.clear();
        request.tool_call_constraint = None;
        request.historical_tool_names.clear();
        let mut borrowed = cells.borrow_mut();
        let (runtime, cancelled) = &mut *borrowed;
        ModelAdapter::preflight(*runtime, &request, *cancelled)
            .map_err(std::io::Error::other)?
            .map(|result| result.input_tokens)
            .ok_or_else(|| std::io::Error::other("Exact rolling memory token count unavailable"))
            .and_then(|tokens| u32::try_from(tokens).map_err(std::io::Error::other))
    };
    let maximum = crate::cumulative_rolling_context::summary_budget(input_budget)
        .min(summary_token_limit.unwrap_or(u32::MAX));
    let observed = RoleSeparatedContextCompiler::new(counter)
        .count_context_item_tokens(
            memory
                .delivery_profile(task_id)
                .map_err(|error| error.to_string())?
                .profile,
            &item,
        )
        .map_err(|error| error.to_string())?;
    if observed.saturating_add(256) > maximum {
        return Err(format!(
            "Rolling memory exceeds its actual-token budget of {maximum}: observed {observed} plus 256 footer tokens; previous summary and raw sources retained"
        ));
    }
    Ok(())
}

struct RetainedSummaryAttempt {
    request: ModelRequest,
    response: local_ai_core::ModelResponse,
    request_sha256: Sha256Digest,
    response_sha256: Sha256Digest,
}

fn summary_recovery_attempt<'a>(
    current: &'a RetainedSummaryAttempt,
    earlier: Option<&'a RetainedSummaryAttempt>,
) -> &'a RetainedSummaryAttempt {
    if current.response.finish_reason == FinishReason::OutputLimit
        && let Some(earlier) = earlier
        && earlier.response.finish_reason == FinishReason::Stop
        && earlier.response.message.tool_calls.is_empty()
        && earlier.response.incomplete_tool_calls.is_empty()
        && let [ContentPart::Text(text)] = earlier.response.message.content.as_slice()
        && crate::cumulative_rolling_context::RollingMemory::parse(text).is_ok()
    {
        return earlier;
    }
    current
}

fn summary_text(blocks:&[CompactionBlockDraft]) -> Result<String,String> {
    let text=blocks.iter().find_map(|b|b.content.strip_prefix(crate::cumulative_rolling_context::PREFIX))
        .ok_or("Rolling summary is missing")?;
    let rolling=crate::cumulative_rolling_context::RollingMemory::parse(text)?;
    Ok(json!({"topic":rolling.topic,"body":rolling.body}).to_string())
}

#[allow(clippy::too_many_arguments)]
fn recover_rolling_blocks<A: CompactionAdapter>(
    runtime: &mut A, template: &ModelRequest, work: &super::CompactionWork,
    response: &local_ai_core::ModelResponse, response_digest: Sha256Digest,
    memory: &MemoryStore, task_id: TaskId, input_limit: u32, summary_limit: u32,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<Vec<CompactionBlockDraft>, String> {
    use crate::cumulative_rolling_recovery::{self as recovery, Notice};
    if work.version != 6 || response.message.role != ModelRole::Assistant
        || !response.message.tool_calls.is_empty() || !response.incomplete_tool_calls.is_empty()
        || !matches!(response.finish_reason, FinishReason::Stop | FinishReason::OutputLimit) {
        return Err("Partial recovery requires a rolling, tool-free assistant response".into());
    }
    let [ContentPart::Text(text)] = response.message.content.as_slice() else {
        return Err("Partial recovery requires exactly one text result".into());
    };
    let mut rolling = if response.finish_reason == FinishReason::OutputLimit {
        recovery::eof_memory(text)?
    } else { crate::cumulative_rolling_context::RollingMemory::parse(text)? };
    let oversized_notes = active_note_tokens(runtime,template,&rolling.active_notes,cancelled)?
        > crate::cumulative_rolling_context::ACTIVE_NOTE_TOKEN_LIMIT;
    if oversized_notes {
        // Preserve the previous complete note list, not a clipped detail. The
        // original new list remains in response evidence and the notice makes
        // this failed note update visible to the successor model.
        rolling.active_notes = serde_json::from_value(
            crate::cumulative_rolling_context::previous_memory(work.previous.as_ref())["active_notes"].clone()
        ).unwrap_or_default();
    }
    let previous = work.previous.iter().flat_map(|previous| &previous.blocks)
        .find_map(|block| block.content.strip_prefix(recovery::PREFIX))
        .map(serde_json::from_str::<Notice>).transpose().map_err(|error| error.to_string())?;
    let notice = Notice::new(response_digest,
        if oversized_notes { "active_notes_update_overflow_previous_notes_retained" }
        else if response.finish_reason == FinishReason::OutputLimit {
            "summary_output_limit"
        } else { "summary_size_limit" }, previous);
    let make_blocks = |rolling: &crate::cumulative_rolling_context::RollingMemory| -> Result<Vec<CompactionBlockDraft>, String> {
        let mut blocks = super::proposed_split_blocks(work,
            &serde_json::to_string(rolling).map_err(|error| error.to_string())?)?;
        blocks.retain(|block| !block.content.starts_with(recovery::PREFIX));
        let id = work.block_ids.iter().find(|id| !blocks.iter().any(|b| b.block_id == **id))
            .copied().ok_or("Partial summary source-index capacity")?;
        blocks.push(CompactionBlockDraft {
            block_id:id,kind:CompactionBlockKind::Evidence,fidelity:CompactionFidelity::Derived,
            content:format!("{}{}",recovery::PREFIX,serde_json::to_string(&notice).map_err(|error| error.to_string())?),
            source_message_ids:work.messages.iter().map(|m|m.message_id).collect(),
        });
        Ok(blocks)
    };
    let recovered = recovery::fit_memory(&rolling, |candidate| {
        let blocks = make_blocks(candidate)?;
        match validate_rolling_memory_tokens(runtime, template, &blocks, memory,
            task_id, input_limit, Some(summary_limit), cancelled) {
            Ok(()) => Ok(true),
            Err(detail) if (detail.starts_with("Rolling memory exceeds its actual-token budget") || detail.starts_with("Active notes exceed their actual-token budget")) => Ok(false),
            Err(detail) => Err(detail),
        }
    })?;
    let blocks = make_blocks(&recovered)?;
    validate_rolling_memory_tokens(runtime, template, &blocks, memory, task_id,
        input_limit, Some(summary_limit), cancelled)?;
    Ok(blocks)
}

fn semantic_publication_outcome(
    disposition: CumulativeCompactionDisposition,
    model_identity_sha256: Sha256Digest,
    request_evidence_sha256: Sha256Digest,
    response_evidence_sha256: Sha256Digest,
    runtime_evidence_sha256: Sha256Digest,
    inference_evidence_sha256: Sha256Digest,
) -> CumulativeCpuMemoryMaintenanceOutcome {
    match disposition {
        CumulativeCompactionDisposition::Published { revision } => {
            CumulativeCpuMemoryMaintenanceOutcome::SemanticPublished {
                compaction_id: revision.compaction_id,
                version: revision.version,
                through_seq: revision.through_seq,
                block_count: revision.blocks.len(),
                model_identity_sha256,
                request_evidence_sha256,
                response_evidence_sha256,
                runtime_evidence_sha256,
                inference_evidence_sha256,
            }
        }
        CumulativeCompactionDisposition::RejectedProposal { detail } => {
            CumulativeCpuMemoryMaintenanceOutcome::SemanticRejected {
                detail: bounded_detail(&detail),
                model_identity_sha256,
                request_evidence_sha256,
                response_evidence_sha256,
                runtime_evidence_sha256,
                inference_evidence_sha256,
            }
        }
        CumulativeCompactionDisposition::CapacityExceeded {
            block_count,
            block_limit,
            content_bytes,
            content_limit_bytes,
            ..
        } => CumulativeCpuMemoryMaintenanceOutcome::SemanticRejected {
            detail: bounded_detail(&format!(
                "semantic compaction publication capacity: {block_count}/{block_limit} blocks, {content_bytes}/{content_limit_bytes} content bytes"
            )),
            model_identity_sha256,
            request_evidence_sha256,
            response_evidence_sha256,
            runtime_evidence_sha256,
            inference_evidence_sha256,
        },
    }
}

fn semantic_request_fits(
    input_tokens: u64,
    max_output_tokens: u32,
    context_budget_tokens: u32,
) -> bool {
    input_tokens
        .checked_add(u64::from(max_output_tokens))
        .is_some_and(|total| total <= u64::from(context_budget_tokens))
}

fn messages_observed_by(messages: Vec<MessageRecord>, observed_at_ms: i64) -> Vec<MessageRecord> {
    messages
        .into_iter()
        .filter(|message| message.occurred_at_ms <= observed_at_ms)
        .collect()
}

#[allow(clippy::too_many_lines)]
fn run_cpu_compaction(
    request: &CpuWorkerRequest,
) -> Result<CumulativeCpuMemoryMaintenanceOutcome, CumulativePlatformError> {
    let evidence =
        EvidenceStore::open_with_limit(&request.evidence_root, request.maximum_evidence_bytes)?;
    let mut memory = MemoryStore::open_with_options(
        &request.memory_path,
        request.observed_at_ms,
        MemoryStoreOptions {
            busy_timeout: request.sqlite_busy_timeout,
        },
    )?;
    let active = memory.active_goal_plan(request.task_id)?;
    if active.goal.owner_id != request.owner_id {
        return Err(CumulativePlatformError::OwnerIdentityMismatch);
    }
    if let Some(turn) = memory.latest_memory_maintenance_turn(
        request.task_id,
        ModelMemoryMaintenanceKind::Compaction,
        request.observed_at_ms,
        &evidence,
    )? && matches!(
        turn.head.status,
        ModelTurnStatus::Queued | ModelTurnStatus::Running
    ) {
        return Ok(
            CumulativeCpuMemoryMaintenanceOutcome::DeferredModelMaintenance {
                turn_id: turn.binding.turn_id,
                status: turn.head.status,
            },
        );
    }
    let source = memory.message(active.goal.source_message_id)?;
    let scope = goal_scope(&active);
    let previous = match memory.current_compaction(&scope, source.conversation_id, source.branch_id)
    {
        Ok(previous) => Some(previous),
        Err(MemoryStoreError::NotFound) => None,
        Err(error) => return Err(error.into()),
    };
    let page = memory.visible_message_page(
        source.conversation_id,
        source.branch_id,
        previous.as_ref().map(|revision| revision.through_seq),
        u32::try_from(CHUNK_MESSAGES + RECENT_MESSAGES)
            .map_err(|_| CumulativePlatformError::InvalidModelTurn)?,
    )?;
    let messages = messages_observed_by(page.messages, request.observed_at_ms);
    let threshold = RECENT_MESSAGES + MIN_COMPACTION_BATCH_MESSAGES;
    let compaction_batch = compaction_batch_len(&messages);
    if compaction_batch == 0 {
        return Ok(CumulativeCpuMemoryMaintenanceOutcome::NotDue {
            uncompacted_messages: messages.len(),
            threshold,
        });
    }
    let messages = messages[..compaction_batch].to_vec();
    let selected = select_exact_fact_indexes(&messages, CPU_EXACT_FACTS);
    let work = super::CompactionWork {
        tool_interface_v2: request.tool_interface_v2,
        version: 2,
        platform_facts: None,
        semantic_messages: None,
        anchor: ModelTurnConversationBinding {
            conversation_id: source.conversation_id,
            branch_id: source.branch_id,
            source_message_id: source.message_id,
        },
        scope,
        previous,
        messages,
        compaction_id: CompactionId::new(),
        published_event_id: EventId::new(),
        // The controller-owned CPU route folds predecessor sources before it
        // knows the exact bounded block count, so model-work block identities
        // are intentionally unused here.
        block_ids: Vec::new(),
    };
    let blocks = cpu_compaction_blocks(&work, &selected)?;
    let mut blocks=blocks;
    crate::cumulative_deferred_result::append_compaction_state(&memory,&evidence,
        request.task_id,work.previous.as_ref(),&work.messages,&mut blocks,None)?;
    let disposition =
        match publish_proposed_compaction(&mut memory, &work, blocks, request.observed_at_ms) {
            Ok(disposition) => disposition,
            Err(CumulativePlatformError::Memory(MemoryStoreError::StaleRevision)) => {
                return Ok(CumulativeCpuMemoryMaintenanceOutcome::StaleSource);
            }
            Err(error) => return Err(error),
        };
    Ok(match disposition {
        CumulativeCompactionDisposition::Published { revision } => {
            CumulativeCpuMemoryMaintenanceOutcome::Published {
                compaction_id: revision.compaction_id,
                version: revision.version,
                through_seq: revision.through_seq,
                block_count: revision.blocks.len(),
            }
        }
        CumulativeCompactionDisposition::RejectedProposal { detail } => {
            CumulativeCpuMemoryMaintenanceOutcome::Rejected {
                detail: bounded_detail(&detail),
            }
        }
        CumulativeCompactionDisposition::CapacityExceeded {
            block_count,
            block_limit,
            content_bytes,
            content_limit_bytes,
            ..
        } => CumulativeCpuMemoryMaintenanceOutcome::CapacityExceeded {
            block_count,
            block_limit,
            content_bytes,
            content_limit_bytes,
        },
    })
}

fn cpu_compaction_blocks(
    work: &super::CompactionWork,
    selected: &[usize],
) -> Result<Vec<CompactionBlockDraft>, CumulativePlatformError> {
    let mut blocks = Vec::new();
    let selected_ids = selected
        .iter()
        .map(|index| work.messages[*index].message_id)
        .collect::<BTreeSet<_>>();
    for index in selected {
        let message = &work.messages[*index];
        blocks.push(CompactionBlockDraft {
            block_id: CompactionBlockId::new(),
            kind: exact_fact_kind(message),
            fidelity: CompactionFidelity::Exact,
            content: message.content.clone(),
            source_message_ids: vec![message.message_id],
        });
    }
    // Retain a bounded set of exact predecessor facts, but fold old derived
    // blocks instead of copying them forever. This prevents block count and
    // prompt size from growing by nine on every compaction revision.
    if let Some(previous) = &work.previous {
        for block in &previous.blocks {
            if blocks.len() >= CPU_EXACT_FACTS
                || block.fidelity != CompactionFidelity::Exact
                || block.sources.len() != 1
                || selected_ids.contains(&block.sources[0].message_id)
            {
                continue;
            }
            blocks.push(CompactionBlockDraft {
                block_id: CompactionBlockId::new(),
                kind: block.kind,
                fidelity: CompactionFidelity::Exact,
                content: block.content.clone(),
                source_message_ids: vec![block.sources[0].message_id],
            });
        }
    }
    let mut all_sources = BTreeMap::new();
    if let Some(previous) = &work.previous {
        for block in &previous.blocks {
            for source in &block.sources {
                all_sources.insert((source.seq, source.message_id), source.message_id);
            }
        }
    }
    for message in &work.messages {
        all_sources.insert((message.seq, message.message_id), message.message_id);
    }
    let source_ids = all_sources.into_values().collect::<Vec<_>>();
    let primary_summary = folded_cpu_summary(work);
    let archive_blocks = source_ids.len().div_ceil(CPU_SOURCES_PER_ARCHIVE_BLOCK);
    if blocks.len().saturating_add(archive_blocks) > local_ai_memory::MAX_COMPACTION_BLOCKS {
        return Err(CumulativePlatformError::Memory(
            MemoryStoreError::InvalidInput("CPU compaction block capacity"),
        ));
    }
    for (index, sources) in source_ids.chunks(CPU_SOURCES_PER_ARCHIVE_BLOCK).enumerate() {
        let content = if index == 0 {
            primary_summary.clone()
        } else {
            format!(
                "CPU_DERIVED_ADVISORY_V1 archive_partition={}/{} source_count={}; raw messages remain authoritative and reloadable; consult the sibling primary summary for the bounded projection.",
                index + 1,
                archive_blocks,
                sources.len(),
            )
        };
        blocks.push(CompactionBlockDraft {
            block_id: CompactionBlockId::new(),
            kind: CompactionBlockKind::Conversation,
            fidelity: CompactionFidelity::Derived,
            content,
            source_message_ids: sources.to_vec(),
        });
    }
    Ok(blocks)
}

fn folded_cpu_summary(work: &super::CompactionWork) -> String {
    let mut output = cpu_summary(&work.messages);
    let Some(previous) = &work.previous else {
        return output;
    };
    let marker = "PREVIOUS_ADVISORY_PROJECTION:\n";
    if output.len().saturating_add(marker.len()) < CPU_SUMMARY_BYTES {
        output.push_str(marker);
    }
    for block in &previous.blocks {
        if block.fidelity == CompactionFidelity::Exact {
            continue;
        }
        let line = format!("{}\n", bounded_flat_preview(&block.content, 512));
        if output.len().saturating_add(line.len()) > CPU_SUMMARY_BYTES {
            break;
        }
        output.push_str(&line);
    }
    output
}

fn select_exact_fact_indexes(messages: &[MessageRecord], limit: usize) -> Vec<usize> {
    let mut ranked = messages
        .iter()
        .enumerate()
        .map(|(index, message)| {
            let lower = message.content.to_ascii_lowercase();
            let directive = [
                "correction",
                "must",
                "do not",
                "don't",
                "remember",
                "require",
                "goal",
                "failed",
                "error",
                "blocker",
            ]
            .iter()
            .any(|word| lower.contains(word));
            let score = match message.role {
                MessageRole::Owner => 400_u16,
                MessageRole::Controller => 300,
                MessageRole::Tool
                    if super::compaction_message_is_direct_failure(&message.content) =>
                {
                    350
                }
                MessageRole::Tool => 200,
                MessageRole::Assistant => 100,
            }
            .saturating_add(if directive { 50 } else { 0 });
            (index, score, message.seq)
        })
        .collect::<Vec<_>>();
    ranked.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| right.2.cmp(&left.2)));
    let mut selected = ranked
        .into_iter()
        .take(limit)
        .map(|(index, _, _)| index)
        .collect::<Vec<_>>();
    selected.sort_unstable();
    selected
}

fn exact_fact_kind(message: &MessageRecord) -> CompactionBlockKind {
    match message.role {
        MessageRole::Owner => CompactionBlockKind::Instruction,
        MessageRole::Tool if super::compaction_message_is_direct_failure(&message.content) => {
            CompactionBlockKind::OpenLoop
        }
        MessageRole::Tool => CompactionBlockKind::Evidence,
        MessageRole::Controller => CompactionBlockKind::Decision,
        MessageRole::Assistant => CompactionBlockKind::Conversation,
    }
}

fn cpu_summary(messages: &[MessageRecord]) -> String {
    let mut output = String::from(
        "CPU_DERIVED_ADVISORY_V1: raw messages remain authoritative; this index never proves completion.\n",
    );
    let mut included = BTreeSet::new();
    for message in messages {
        let role = match message.role {
            MessageRole::Owner => "owner",
            MessageRole::Assistant => "assistant",
            MessageRole::Tool => "tool",
            MessageRole::Controller => "controller",
        };
        let preview = bounded_flat_preview(&message.content, CPU_PREVIEW_BYTES);
        let line = format!(
            "seq={} role={} source={} preview={}\n",
            message.seq, role, message.message_id, preview
        );
        if output.len().saturating_add(line.len()) > CPU_SUMMARY_BYTES {
            break;
        }
        output.push_str(&line);
        included.insert(message.message_id);
    }
    let omitted = messages.len().saturating_sub(included.len());
    if omitted > 0 {
        let suffix = format!("omitted_index_entries={omitted}; reload raw retained sources.\n");
        if output.len().saturating_add(suffix.len()) <= CPU_SUMMARY_BYTES {
            output.push_str(&suffix);
        }
    }
    output
}

fn bounded_flat_preview(value: &str, maximum_bytes: usize) -> String {
    let flattened = value.split_whitespace().collect::<Vec<_>>().join(" ");
    if flattened.len() <= maximum_bytes {
        return flattened;
    }
    let mut end = maximum_bytes.min(flattened.len());
    while !flattened.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    format!("{}…", &flattened[..end])
}

fn bounded_detail(value: &str) -> String {
    bounded_flat_preview(value, MAX_FAILURE_DETAIL_BYTES)
}

fn failed_receipt(
    request: &CpuWorkerRequest,
    low_priority_applied: bool,
    cpu_elapsed_ms: u64,
    detail: &str,
) -> CumulativeCpuMemoryMaintenanceReceipt {
    CumulativeCpuMemoryMaintenanceReceipt {
        version: RECEIPT_VERSION,
        job_id: request.job_id,
        task_id: request.task_id,
        source_model_turn_id: request.source_model_turn_id,
        observed_at_ms: request.observed_at_ms,
        low_priority_applied,
        cpu_elapsed_ms,
        outcome: CumulativeCpuMemoryMaintenanceOutcome::Failed {
            detail: bounded_detail(detail),
        },
        evidence_sha256: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use std::ffi::OsString;
    #[cfg(target_os = "linux")]
    use local_ai_model::{LaunchSpec, LlamaCppSupervisorLimits};
    use local_ai_model::{LlamaCppReasoningSupport, LlamaCppReasoningBudgetSupport};
    use crate::platform::CumulativePlatform;
    use local_ai_core::{
        BranchId, ControllerConfig, ConversationId, IdempotencyKey, InferenceMode, MessageId,
        OperationConfig, PlatformConfig, ProfileId, ProjectId, StateConfig, ToolSchemaLimits,
    };
    use local_ai_memory::{PlanNodeKind, PlanToolFocus};
    use local_ai_tools::{
        AgentGoalPlanProposal, AgentPlanNodeProposal, OwnerFollowupClassificationRequest,
        OwnerFollowupDispositionKind, OwnerFollowupRequest, OwnerTaskDecisionKind,
        OwnerTaskDecisionRequest, OwnerTaskProposalRequest,
    };
    use std::path::Path;

    fn message(seq: u64, role: MessageRole, content: &str) -> MessageRecord {
        MessageRecord {
            seq,
            message_id: MessageId::new(),
            conversation_id: ConversationId::new(),
            branch_id: BranchId::new(),
            role,
            content: content.into(),
            occurred_at_ms: i64::try_from(seq).unwrap(),
            parent_message_id: None,
            retry_of_message_id: None,
            edit_of_message_id: None,
            integrity_sha256: Sha256Digest::hash(content.as_bytes()),
        }
    }

    fn semantic_test_identity(locality: Locality, egress_policy: EgressPolicy) -> ModelIdentity {
        ModelIdentity {
            model: "Qwen/Qwen3.5-4B".into(),
            model_revision: "test-revision".into(),
            artifact_sha256: Sha256Digest::hash(b"semantic-test-model"),
            quantization: "Q4_K_M".into(),
            runtime: "llama.cpp llama-server".into(),
            runtime_revision: "test-runtime".into(),
            hardware_profile: "test-hardware".into(),
            inference_mode: InferenceMode::Resident,
            locality,
            egress_policy,
            multimodal_enabled: false,
        }
    }

    #[test]
    fn same_active_context_frontier_does_not_cover_unseen_owner_changes_or_later_records() {
        let records = vec![
            message(1, MessageRole::Owner, "original task"),
            message(2, MessageRole::Assistant, "working response"),
            message(3, MessageRole::Owner, "new goal queued during work"),
            message(4, MessageRole::Tool, "late result"),
        ];
        let covered = same_active_context_covered_messages(records, 2, 4);
        assert_eq!(
            covered.iter().map(|m| m.seq).collect::<Vec<_>>(),
            vec![1, 2]
        );
        let later = same_active_context_covered_messages(
            vec![
                message(1, MessageRole::Assistant, "seen"),
                message(5, MessageRole::Tool, "appended after snapshot"),
            ],
            2,
            4,
        );
        assert_eq!(later.len(), 1);
    }

    #[test]
    fn same_active_context_handoff_retains_long_evidence_reasoning_and_rejected_call() {
        let identity = semantic_test_identity(Locality::SameMachine, EgressPolicy::Offline);
        let call_id = MessageId::new();
        let prefix = ModelMessage {
            role: ModelRole::User,
            content: vec![ContentPart::Text(format!(
                "Previous rolling memory: owner requires replay. {} END_OF_EVIDENCE",
                "read content ".repeat(3000)
            ))],
            reasoning_content: None,
            tool_calls: Vec::new(),
        };
        let parent = ModelRequest {
            request_id: MessageId::new(),
            session_id: SessionId::new(),
            messages: vec![prefix],
            tools: vec![local_ai_core::ToolDefinition {
                name: "file".into(),
                description: "File actions".into(),
                input_schema: json!({"type":"object"}),
            }],
            historical_tool_names: Vec::new(),
            tool_call_constraint: None,
            output_constraint: None,
            reasoning_effort: ReasoningEffort::Max,
            max_reasoning_tokens: Some(14745),
            sampling: SamplingParameters::greedy(),
            summary_reserve_tokens: 6554,
            max_output_tokens: 32768,
            context_budget_tokens: 65536,
        };
        let response = local_ai_core::ModelResponse {
            request_id: parent.request_id,
            model: identity,
            message: ModelMessage {
                role: ModelRole::Assistant,
                content: vec![ContentPart::Text("I will patch it".into())],
                reasoning_content: Some(
                    "Chosen approach: preserve replay history and repair writer routing".into(),
                ),
                tool_calls: vec![local_ai_core::ToolCallProposal {
                    call_id,
                    name: "file".into(),
                    arguments: json!({"action":"patch"}),
                }],
            },
            usage: local_ai_core::TokenUsage {
                input_tokens: 2000,
                output_tokens: 500,
            },
            finish_reason: FinishReason::ToolCalls,
            incomplete_tool_calls: Vec::new(),
            retained_reasoning_sha256: None,
        };
        let failure = json!({"status":"rejected","feedback":"Missing path; no action executed"});
        let summary =
            same_active_context_summary_request(&parent, &response, &failure, ReasoningEffort::Max)
                .unwrap();
        assert_eq!(&summary.messages[..parent.messages.len()], &parent.messages);
        assert_eq!(summary.messages[parent.messages.len()], response.message);
        assert_eq!(summary.tools, parent.tools);
        assert_eq!(summary.max_output_tokens, 32268);
        assert_eq!(summary.summary_reserve_tokens, 0);
        assert_eq!(summary.reasoning_effort, ReasoningEffort::Max);
        assert_eq!(summary.max_reasoning_tokens, Some(4096));
        let mut allocated = summary.clone();
        crate::cumulative_rolling_context::allocate_maintenance(&mut allocated,50_000,32_768).unwrap();
        assert_eq!(allocated.max_output_tokens,15_280);
        assert_eq!(allocated.max_reasoning_tokens,Some(4096));
        assert_eq!(&allocated.messages[..parent.messages.len()],&parent.messages);
        let mut early = summary.clone();
        crate::cumulative_rolling_context::allocate_maintenance(&mut early,20_000,32_768).unwrap();
        assert_eq!(early.max_output_tokens,32_268,"early input-pressure compaction borrows remaining work allowance");
        let text=allocated.messages.last().unwrap().content[0].clone();
        assert!(matches!(text,ContentPart::Text(t) if t.contains("85%") && t.contains("1000 saved tokens")));
        assert!(crate::cumulative_rolling_context::allocate_maintenance(&mut allocated,65_530,32_768).is_err());
        let high = same_active_context_summary_request(
            &parent,
            &response,
            &failure,
            ReasoningEffort::High,
        )
        .unwrap();
        assert_eq!(high.reasoning_effort, ReasoningEffort::High);
        assert_eq!(high.max_reasoning_tokens, Some(1024));
        assert_eq!(high.messages, summary.messages);
        let mut seven_k_parent = parent.clone();
        seven_k_parent.summary_reserve_tokens = 7_000;
        let seven_k = same_active_context_summary_request(
            &seven_k_parent, &response, &failure, ReasoningEffort::High,
        ).unwrap();
        assert_eq!(seven_k.max_output_tokens, 32_268);
        assert_eq!(seven_k.max_reasoning_tokens, Some(1024));
        let ContentPart::Text(instruction) = &seven_k.messages.last().unwrap().content[0] else {
            panic!("summary instruction missing");
        };
        assert!(instruction.contains("active_notes first"));
        let mut rejected = response.clone();
        rejected.request_id = seven_k.request_id;
        rejected.message.tool_calls.clear();
        rejected.usage.output_tokens = 5_000;
        let retry = same_active_context_summary_retry_request(
            &seven_k, &rejected, "Rolling memory exceeds its actual-token budget",
        ).unwrap();
        assert_eq!(retry.max_output_tokens, 27_268);
        assert_eq!(retry.max_reasoning_tokens, Some(0));
        assert_eq!(&retry.messages[..seven_k.messages.len()], &seven_k.messages);
        rejected.message.content = vec![ContentPart::Text(r#"{"topic":"one","topic":"two"}"#.into())];
        let repaired = same_active_context_summary_retry_request(
            &seven_k, &rejected, "duplicate JSON object key at line 1 column 22",
        ).unwrap();
        assert_eq!(&repaired.messages[..seven_k.messages.len()], &seven_k.messages);
        assert_eq!(repaired.messages[seven_k.messages.len()], rejected.message,
            "invalid raw text is preserved, never silently normalized");
        assert_eq!(repaired.max_output_tokens, 27_268);
        assert_eq!(repaired.max_reasoning_tokens, Some(0));
        let mut fitted = repaired.clone();
        let context = u64::from(fitted.context_budget_tokens);
        assert!(fit_summary_retry(&mut fitted, context - 500));
        assert_eq!(fitted.max_output_tokens, 500, "correction suffix overhead is paid from remaining reserve");
        assert_eq!(fitted.messages, repaired.messages, "no history or response is clipped");
        assert!(!fit_summary_retry(&mut fitted, context - 255));
        assert!(!fit_summary_retry(&mut fitted, context + 1));
        assert!(matches!(&repaired.messages.last().unwrap().content[0],ContentPart::Text(text)
            if text.contains("each key occurring once") && text.contains("duplicate JSON object key")));
        rejected.usage.output_tokens = 32_013;
        assert!(same_active_context_summary_retry_request(&seven_k, &rejected, "oversize").is_err());
        rejected.request_id = MessageId::new();
        assert!(same_active_context_summary_retry_request(&seven_k, &rejected, "oversize").is_err());
        assert_eq!(
            summary.messages[parent.messages.len() + 1].content,
            vec![ContentPart::ToolResult {
                call_id,
                result: failure
            }]
        );
        assert!(
            matches!(&summary.messages[0].content[0], ContentPart::Text(s) if s.ends_with("END_OF_EVIDENCE"))
        );
        assert!(summary.output_constraint.is_some());
        assert!(summary.tool_call_constraint.is_none());
        let mut historical = parent;
        historical.summary_reserve_tokens = 0;
        assert!(
            same_active_context_summary_request(
                &historical,
                &response,
                &json!({}),
                ReasoningEffort::Max,
            )
            .is_err()
        );
    }

    #[test]
    #[cfg(any(windows, all(target_os="linux",feature="native-attached-inference")))]
    fn attached_main_compactor_refreshes_generation_and_address_even_when_pid_is_unchanged() {
        use local_ai_model::{LlamaCppAttachedRuntime,LlamaCppAttachedBinding};
        use std::net::TcpListener;
        let temp=tempfile::tempdir().unwrap();
        let evidence_root=temp.path().join("evidence");
        let evidence=EvidenceStore::open(&evidence_root).unwrap();
        let ready=evidence.put_bytes(br#"{"synthetic_readiness":true}"#).unwrap();
        let runtime=evidence.put_bytes(br#"{"synthetic_runtime_observation":true}"#).unwrap();
        let mut profile=crate::inference_runtime::tests::profile(temp.path());
        profile.context_size=8192;
        let a=TcpListener::bind("127.0.0.1:0").unwrap();
        let b=TcpListener::bind("127.0.0.1:0").unwrap();
        let attach=|generation:&str,address,pid| LlamaCppAttachedRuntime::attach(profile.clone(),address,&evidence,
            LlamaCppAttachedBinding {version:1,identity:profile.identity.clone(),context_size:profile.context_size,
                system_fingerprint:profile.expected_system_fingerprint.clone(),runtime_generation:generation.into(),
                readiness_evidence_sha256:ready.sha256,runtime_evidence_sha256:runtime.sha256,inference_host_process_id:pid}).unwrap();
        let first=attach("generation1",a.local_addr().unwrap(),Some(42));
        let mut workers=CumulativeCpuWorkerManager::new(temp.path().join("memory.sqlite3"),evidence_root,32*1024*1024,Duration::from_secs(1));
        workers.enable_main_compaction(profile.clone(),&first,ready.sha256).unwrap();
        let initial=workers.main_compactor.as_ref().unwrap().runtime_evidence_sha256;
        assert_eq!(workers.enable_main_compaction(profile.clone(),&first,ready.sha256).unwrap(),initial,
            "recovering and normal foreground reuse the identical admitted attachment");
        let mut wrong_context=profile.clone();wrong_context.context_size+=1024;
        assert!(workers.enable_main_compaction(wrong_context,&first,ready.sha256).is_err());
        assert!(workers.enable_main_compaction_with_effort(profile.clone(),&first,ready.sha256,ReasoningEffort::Max).is_err());
        assert_eq!(workers.main_compactor.as_ref().unwrap().runtime_evidence_sha256,initial);
        workers.refresh_main_compaction_resident(&first).unwrap();
        assert_eq!(workers.main_compactor.as_ref().unwrap().runtime_evidence_sha256,initial);
        let generation=attach("generation2",a.local_addr().unwrap(),Some(42));
        workers.refresh_main_compaction_resident(&generation).unwrap();
        let changed=workers.main_compactor.as_ref().unwrap().runtime_evidence_sha256;
        assert_ne!(changed,initial);
        let address=attach("generation2",b.local_addr().unwrap(),Some(42));
        workers.refresh_main_compaction_resident(&address).unwrap();
        assert_ne!(workers.main_compactor.as_ref().unwrap().runtime_evidence_sha256,changed);
        let missing_pid=attach("generation3",b.local_addr().unwrap(),None);
        workers.refresh_main_compaction_resident(&missing_pid).unwrap();
        let client=workers.main_compactor.as_ref().unwrap();
        assert_eq!(client.process_id,None);
        assert_eq!(client.attachment.as_ref().unwrap().binding,missing_pid.binding().clone());
        assert_eq!(client.attachment.as_ref().unwrap().address,b.local_addr().unwrap());
        evidence.verify(client.runtime_evidence_sha256).unwrap();
        // Forking or rebinding this maintenance client performs no inference/control request.
        a.set_nonblocking(true).unwrap();b.set_nonblocking(true).unwrap();
        assert_eq!(a.accept().unwrap_err().kind(),std::io::ErrorKind::WouldBlock);
        assert_eq!(b.accept().unwrap_err().kind(),std::io::ErrorKind::WouldBlock);
    }

    // Native note stores bind an existing host workflow root. Synthetic unit
    // fixtures create that root explicitly, like the real platform layout.
    fn note_fixture_root() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        {
            local_ai_host::private_fs::restrict(root.path()).unwrap();
            local_ai_host::private_fs::create_directory(&root.path().join("workflow")).unwrap();
        }
        root
    }

    include!("live_rolling_reserve_stress.rs");
    include!("file_feed_compaction_stress.rs");

    #[test]
    fn semantic_response_accepts_the_exact_admitted_local_or_remote_identity() {
        let request_id = MessageId::new();
        let local = semantic_test_identity(Locality::SameMachine, EgressPolicy::Offline);
        let remote = semantic_test_identity(Locality::Remote, EgressPolicy::OwnerAuthorizedSession);

        assert!(semantic_response_binding_matches(
            request_id, request_id, &local, &local,
        ));
        assert!(semantic_response_binding_matches(
            request_id, request_id, &remote, &remote,
        ));
        assert!(!semantic_response_binding_matches(
            request_id,
            MessageId::new(),
            &remote,
            &remote,
        ));
        assert!(!semantic_response_binding_matches(
            request_id, request_id, &local, &remote,
        ));
    }

    #[test]
    fn main_compaction_preserves_local_and_authorized_remote_placement() {
        assert!(main_compaction_locality_matches(&semantic_test_identity(
            Locality::SameMachine,
            EgressPolicy::Offline,
        )));
        assert!(main_compaction_locality_matches(&semantic_test_identity(
            Locality::Remote,
            EgressPolicy::OwnerAuthorizedSession,
        )));
        assert!(!main_compaction_locality_matches(&semantic_test_identity(
            Locality::Remote,
            EgressPolicy::Offline,
        )));
        assert!(!main_compaction_locality_matches(&semantic_test_identity(
            Locality::SameMachine,
            EgressPolicy::OwnerAuthorizedSession,
        )));
    }


    fn wiring_test_worker_request(root: &Path) -> CpuWorkerRequest {
        CpuWorkerRequest {
            job_id: JobId::new(),
            task_id: TaskId::new(),
            source_model_turn_id: ModelTurnId::new(),
            owner_id: OwnerId::new(),
            observed_at_ms: 100,
            memory_path: root.join("memory.sqlite"),
            evidence_root: root.join("evidence"),
            maximum_evidence_bytes: 1024 * 1024,
            sqlite_busy_timeout: Duration::from_secs(1),
            rolling_input_budget_tokens: None,
            split_context: false,
            tool_interface_v2: false,
        }
    }



    #[test]
    fn semantic_compactor_reserves_output_tokens_before_inference() {
        assert!(semantic_request_fits(15_360, 1_024, 16_384));
        assert!(!semantic_request_fits(15_361, 1_024, 16_384));
        assert!(!semantic_request_fits(17_079, 1_024, 16_384));
        assert!(!semantic_request_fits(u64::MAX, 1_024, 16_384));
    }

    #[test]
    fn observed_message_snapshot_excludes_only_later_appends() {
        let messages = vec![
            message(1, MessageRole::Owner, "one"),
            message(2, MessageRole::Assistant, "two"),
            message(3, MessageRole::Tool, "three"),
        ];
        let observed = messages_observed_by(messages, 2);
        assert_eq!(observed.len(), 2);
        assert_eq!(observed[0].content, "one");
        assert_eq!(observed[1].content, "two");
    }

    #[allow(clippy::too_many_lines)]
    struct FieldUpdateAdapter {
        identity: ModelIdentity,
        requests: Vec<ModelRequest>,
        updates: VecDeque<serde_json::Value>,
        preflight_tokens: VecDeque<u64>,
        reasoning_override: Option<ReasoningEffort>,
    }

    impl ModelAdapter for FieldUpdateAdapter {
        type Error = std::io::Error;

        fn identity(&self) -> &ModelIdentity {
            &self.identity
        }

        fn preflight(
            &mut self,
            _: &ModelRequest,
            _: &mut dyn FnMut() -> bool,
        ) -> Result<Option<local_ai_core::ModelRequestPreflight>, Self::Error> {
            Ok(Some(local_ai_core::ModelRequestPreflight {
                input_tokens: self.preflight_tokens.pop_front().unwrap_or(100),
                counter_identity: "background-compaction-fixture".into(),
            }))
        }

        fn infer(
            &mut self,
            request: &ModelRequest,
            _: &mut dyn FnMut() -> bool,
        ) -> Result<local_ai_core::ModelResponse, Self::Error> {
            self.requests.push(request.clone());
            Ok(local_ai_core::ModelResponse {
                request_id: request.request_id,
                model: self.identity.clone(),
                message: ModelMessage {
                    role: ModelRole::Assistant,
                    content: vec![ContentPart::Text(
                        self.updates.pop_front().unwrap().to_string(),
                    )],
                    reasoning_content: None,
                    tool_calls: Vec::new(),
                },
                usage: local_ai_core::TokenUsage {
                    input_tokens: 100,
                    output_tokens: 20,
                },
                finish_reason: FinishReason::Stop,
                incomplete_tool_calls: Vec::new(),
                retained_reasoning_sha256: None,
            })
        }
    }

    impl CompactionAdapter for FieldUpdateAdapter {
        fn compaction_reasoning_effort(&self, budget: Option<u32>) -> ReasoningEffort {
            self.reasoning_override
                .unwrap_or_else(|| compactor_effort(budget))
        }

        fn compaction_telemetry(&self) -> Option<&LlamaCppTelemetry> {
            None
        }

        fn compaction_process_id(&self) -> Option<u32> {
            None
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn background_split_compactor_uses_field_updates_and_merges_after_reopen() {
        const T0: i64 = 1_789_508_065_000;
        let root = tempfile::tempdir().unwrap();
        let messages = (0..100)
            .map(|i| format!("Owner evidence {i}"))
            .collect::<Vec<_>>();
        let (config, platform, task_id) = seeded_compaction_platform(root.path(), T0, &messages);
        let mut request = wiring_test_worker_request(root.path());
        request.task_id = task_id;
        request.owner_id = platform.owner_authority.owner_id;
        request.memory_path = platform.layout.memory.clone();
        request.evidence_root = platform.layout.evidence.clone();
        request.maximum_evidence_bytes = platform.profile.max_evidence_bytes;
        request.split_context = true;
        drop(platform);
        let mut adapter = FieldUpdateAdapter {
            identity: semantic_test_identity(Locality::SameMachine, EgressPolicy::Offline),
            requests: Vec::new(),
            preflight_tokens: VecDeque::new(),
            updates: VecDeque::from([
                json!({"findings":"First finding", "decisions":"Keep the original goal",
                    "uncertainties":"Unverified", "next_action":"Inspect the negative case"}),
                json!({"findings":"Checked the source", "uncertainties":""}),
                json!({}),
            ]),
            reasoning_override: None,
        };
        let mut snapshots = Vec::new();
        for iteration in 0..3 {
            adapter.reasoning_override = (iteration > 0).then_some(ReasoningEffort::Max);
            request.observed_at_ms = T0 + 1_000 + iteration;
            let outcome = run_semantic_compaction(
                &request,
                &mut adapter,
                &AtomicBool::new(false),
                Sha256Digest::hash(b"fixture model"),
                Sha256Digest::hash(b"fixture runtime"),
                65_536,
                6_144,
                Some(4_096),
            )
            .unwrap();
            let CumulativeCpuMemoryMaintenanceOutcome::SemanticPublished { .. } = outcome else {
                panic!("field update must publish through background adapter: {outcome:?}");
            };
            let platform = CumulativePlatform::open(&config, T0 + 1_100 + iteration).unwrap();
            let active = platform.memory.active_goal_plan(task_id).unwrap();
            let source = platform
                .memory
                .message(active.goal.source_message_id)
                .unwrap();
            let revision = platform
                .memory
                .current_compaction(
                    &goal_scope(&active),
                    source.conversation_id,
                    source.branch_id,
                )
                .unwrap();
            let content = revision
                .blocks
                .iter()
                .find_map(|b| {
                    b.content
                        .strip_prefix(crate::cumulative_context_facts::UNDERSTANDING_PREFIX)
                })
                .unwrap();
            snapshots.push(serde_json::from_str::<serde_json::Value>(content).unwrap());
            platform.verify().unwrap();
        }
        assert_eq!(snapshots[1]["findings"], "Checked the source");
        assert_eq!(snapshots[1]["decisions"], "Keep the original goal");
        assert_eq!(snapshots[1]["next_action"], "Inspect the negative case");
        assert_eq!(snapshots[1]["uncertainties"], "");
        assert_eq!(snapshots[2], snapshots[1]);
        for (index, request) in adapter.requests.iter().enumerate() {
            assert_eq!(
                request.reasoning_effort,
                if index == 0 {
                    ReasoningEffort::High
                } else {
                    ReasoningEffort::Max
                }
            );
            assert_eq!(request.max_reasoning_tokens, Some(4096));
            let ContentPart::Text(text) = &request.messages[1].content[0] else {
                panic!("JSON input")
            };
            let input: serde_json::Value = serde_json::from_str(text).unwrap();
            assert_eq!(input["kind"], "split_compaction_update_input_v5");
            assert!(input.get("platform").is_none());
            assert_eq!(
                request.output_constraint.as_ref().unwrap().json_schema["required"],
                json!([])
            );
            if index > 0 {
                assert_eq!(input["previous_understanding"], snapshots[index - 1]);
            }
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn rolling_compaction_replaces_one_memory_and_keeps_failed_tail_across_restart() {
        use crate::cumulative_rolling_context::PREFIX;
        const T0: i64 = 1_789_508_065_000;
        let root = tempfile::tempdir().unwrap();
        let messages = (0..47).map(|index| format!("Owner note {index}: preserve the reset expiry requirement and original candidates.")).collect::<Vec<_>>();
        let (config, platform, task_id) = seeded_compaction_platform(root.path(), T0, &messages);
        let active = platform.memory.active_goal_plan(task_id).unwrap();
        let source = platform
            .memory
            .message(active.goal.source_message_id)
            .unwrap();
        let scope = goal_scope(&active);
        let mut request = wiring_test_worker_request(root.path());
        request.task_id = task_id;
        request.owner_id = platform.owner_authority.owner_id;
        request.memory_path = platform.layout.memory.clone();
        request.evidence_root = platform.layout.evidence.clone();
        request.maximum_evidence_bytes = platform.profile.max_evidence_bytes;
        request.rolling_input_budget_tokens = Some(32768);
        let node_id = active.plan.nodes[0].node_id;
        drop(platform);
        let mut adapter = FieldUpdateAdapter {
            identity: semantic_test_identity(Locality::SameMachine, EgressPolicy::Offline),
            requests: Vec::new(),
            // The third proposal passes inference preflight, but its complete
            // rendered memory exceeds the next-input quota. Byte length must
            // not be substituted for this exact counter result.
            preflight_tokens: VecDeque::from([100, 100, 100, 100, 6000, 100, 100]),
            reasoning_override: Some(ReasoningEffort::Max),
            updates: VecDeque::from([
                json!({"topic":"Build dashboard; briefly inspect expiry", "body":"Owner requires server-side reset expiry. Keep original candidates. Return to the dashboard after the negative test; no test result yet."}),
                json!({}),
                json!({"topic":"Build dashboard", "body":"A structurally valid but over-budget memory must not erase the earlier summary or uncovered source tail."}),
                json!({"topic":"Build dashboard", "body":"Reset expiry remains required. The detour is complete; no evidence of passing tests yet. Continue the dashboard without repeating the finished inspection."}),
            ]),
        };
        let mut first = None;
        for iteration in 0..4 {
            request.observed_at_ms = T0 + 1000 + iteration;
            let result = run_semantic_compaction(
                &request,
                &mut adapter,
                &AtomicBool::new(false),
                Sha256Digest::hash(b"fixture model"),
                Sha256Digest::hash(b"fixture runtime"),
                65536,
                6144,
                Some(4096),
            )
            .unwrap();
            let mut platform = CumulativePlatform::open(&config, T0 + 1100 + iteration).unwrap();
            let current = platform
                .memory
                .current_compaction(&scope, source.conversation_id, source.branch_id)
                .unwrap();
            if iteration == 1 || iteration == 2 {
                assert!(matches!(
                    result,
                    CumulativeCpuMemoryMaintenanceOutcome::SemanticRejected { .. }
                ));
                assert_eq!(first.as_ref(), Some(&current));
                assert!(
                    !platform
                        .memory
                        .visible_message_page(
                            source.conversation_id,
                            source.branch_id,
                            Some(current.through_seq),
                            500
                        )
                        .unwrap()
                        .messages
                        .is_empty()
                );
            } else {
                assert!(matches!(
                    result,
                    CumulativeCpuMemoryMaintenanceOutcome::SemanticPublished { .. }
                ));
                assert_eq!(
                    current
                        .blocks
                        .iter()
                        .filter(|block| block.content.starts_with(PREFIX))
                        .count(),
                    1
                );
                assert!(!current.blocks.iter().any(|block| {
                    block
                        .content
                        .starts_with(crate::cumulative_context_facts::UNDERSTANDING_PREFIX)
                }));
            }
            if iteration == 0 {
                first = Some(current.clone());
            }
            let node = platform
                .memory
                .plan_node_head(active.plan.plan_id, active.plan.revision, node_id)
                .unwrap();
            let items = crate::cumulative_context::recalled_context_items(
                &mut platform.memory,
                &platform.evidence,
                &crate::cumulative_context::MemoryContextRequest {
                    active: &active,
                    node: &node,
                    branch_source_message_id: source.message_id,
                    text: "continue dashboard",
                    observed_at_ms: T0 + 1200 + iteration,
                    preserve_uncompacted_history: true,
                },
            )
            .unwrap();
            let rolling: serde_json::Value = serde_json::from_str(
                &items
                    .iter()
                    .find(|item| item.stable_id == "rolling-context-memory")
                    .unwrap()
                    .content,
            )
            .unwrap();
            assert!(rolling["body"].as_str().unwrap().contains("expiry"));
            assert!(
                !items
                    .iter()
                    .any(|item| item.content.contains("semantic_episode_checkpoint_v1"))
            );
            platform.verify().unwrap();
        }
        let second_input: serde_json::Value =
            serde_json::from_str(match &adapter.requests[1].messages[1].content[0] {
                ContentPart::Text(text) => text,
                _ => panic!(),
            })
            .unwrap();
        assert_eq!(second_input["kind"], "rolling_topic_body_input_v1");
        assert_eq!(
            second_input["previous_memory"]["topic"],
            "Build dashboard; briefly inspect expiry"
        );
        assert!(
            second_input["previous_memory"]["body"]
                .as_str()
                .unwrap()
                .contains("Return to the dashboard")
        );
        assert_eq!(
            adapter.requests[0]
                .output_constraint
                .as_ref()
                .unwrap()
                .json_schema["required"],
            json!(["active_notes", "topic", "body"])
        );
        assert!(
            adapter
                .requests
                .iter()
                .all(|request| request.tools.is_empty()
                    && request.reasoning_effort == ReasoningEffort::Max)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn rolling_compaction_migrates_legacy_memory_and_retains_all_source_links() {
        use super::super::{CompactionWork, proposed_split_blocks, refresh_split_inputs};
        const T0: i64 = 1_789_508_065_000;
        let root = tempfile::tempdir().unwrap();
        let messages = (0..47)
            .map(|index| format!("Owner detail {index}: do not discard the prior requirement."))
            .collect::<Vec<_>>();
        let (_config, mut platform, task_id) =
            seeded_compaction_platform(root.path(), T0, &messages);
        let active = platform.memory.active_goal_plan(task_id).unwrap();
        let source = platform
            .memory
            .message(active.goal.source_message_id)
            .unwrap();
        let scope = goal_scope(&active);
        let page = platform
            .memory
            .visible_message_page(source.conversation_id, source.branch_id, None, 16)
            .unwrap();
        let mut work = CompactionWork {
            version: 4,
            tool_interface_v2: false,
            anchor: ModelTurnConversationBinding {
                conversation_id: source.conversation_id,
                branch_id: source.branch_id,
                source_message_id: source.message_id,
            },
            scope: scope.clone(),
            previous: None,
            messages: page.messages,
            compaction_id: CompactionId::new(),
            published_event_id: EventId::new(),
            block_ids: (0..11).map(|_| CompactionBlockId::new()).collect(),
            platform_facts: None,
            semantic_messages: None,
        };
        refresh_split_inputs(&platform.memory, &platform.evidence, &mut work).unwrap();
        let legacy = json!({"findings":"Reset expiry defect located","decisions":"Use server-side expiry","uncertainties":"Negative test not yet run","next_action":"Inspect negative test","owner_changes":"Preserve original source"}).to_string();
        let blocks = proposed_split_blocks(&work, &legacy).unwrap();
        let CumulativeCompactionDisposition::Published { revision } =
            publish_proposed_compaction(&mut platform.memory, &work, blocks, T0 + 500).unwrap()
        else {
            panic!()
        };
        let previous = crate::cumulative_rolling_context::previous_memory(Some(&revision));
        assert!(previous.to_string().contains("Negative test not yet run"));
        work.previous = Some(*revision);
        work.version = 6;
        work.compaction_id = CompactionId::new();
        work.published_event_id = EventId::new();
        work.messages = platform
            .memory
            .visible_message_page(
                source.conversation_id,
                source.branch_id,
                Some(work.previous.as_ref().unwrap().through_seq),
                32,
            )
            .unwrap()
            .messages;
        work.block_ids = (0..work.previous.as_ref().unwrap().blocks.len() + 11)
            .map(|_| CompactionBlockId::new())
            .collect();
        refresh_split_inputs(&platform.memory, &platform.evidence, &mut work).unwrap();
        let history: serde_json::Value =
            serde_json::from_str(&super::super::history_content(&work).unwrap()).unwrap();
        assert!(
            history["previous_memory"]
                .to_string()
                .contains("server-side expiry")
        );
        let blocks=proposed_split_blocks(&work,&json!({"topic":"Repair reset expiry", "body":"Keep server-side expiry and the original source. The negative test has not yet run; inspect it next."}).to_string()).unwrap();
        let CumulativeCompactionDisposition::Published { revision: new } =
            publish_proposed_compaction(&mut platform.memory, &work, blocks, T0 + 600).unwrap()
        else {
            panic!()
        };
        assert!(new.through_seq > work.previous.as_ref().unwrap().through_seq);
        assert_eq!(
            new.blocks
                .iter()
                .filter(|block| block
                    .content
                    .starts_with(crate::cumulative_rolling_context::PREFIX))
                .count(),
            1
        );
        platform.verify().unwrap();
    }

    #[test]
    fn rolling_partial_memory_publication_preserves_originals_notice_and_restart() {
        use super::super::{CompactionWork, proposed_split_blocks, refresh_split_inputs};
        struct CountingAdapter(ModelIdentity);
        impl ModelAdapter for CountingAdapter {
            type Error = std::io::Error;
            fn identity(&self) -> &ModelIdentity { &self.0 }
            fn preflight(&mut self, request: &ModelRequest, _: &mut dyn FnMut() -> bool)
                -> Result<Option<local_ai_core::ModelRequestPreflight>,Self::Error> {
                let tokens=request.messages.iter().map(|m| m.content.iter().map(|c| {
                    if let ContentPart::Text(t)=c {t.chars().count() as u64} else {0}
                }).sum::<u64>()).sum();
                Ok(Some(local_ai_core::ModelRequestPreflight {input_tokens:tokens,counter_identity:"deterministic-character-stress-fixture".into()}))
            }
            fn infer(&mut self, _: &ModelRequest, _: &mut dyn FnMut() -> bool)
                -> Result<local_ai_core::ModelResponse,Self::Error> { panic!("recovery must not start a second model inference") }
        }
        impl CompactionAdapter for CountingAdapter {
            fn compaction_telemetry(&self) -> Option<&LlamaCppTelemetry> {None}
            fn compaction_process_id(&self) -> Option<u32> {None}
        }
        const T0:i64=1_789_508_065_000;
        let root=tempfile::tempdir().unwrap();
        let messages=(0..32).map(|i|format!("Owner requirement {i}: preserve replay and verify expiry.")).collect::<Vec<_>>();
        let (config,mut platform,task_id)=seeded_compaction_platform(root.path(),T0,&messages);
        let active=platform.memory.active_goal_plan(task_id).unwrap();
        let source=platform.memory.message(active.goal.source_message_id).unwrap();
        let scope=goal_scope(&active);
        let mut work=CompactionWork {
            version:6,tool_interface_v2:true,
            anchor:ModelTurnConversationBinding {conversation_id:source.conversation_id,branch_id:source.branch_id,source_message_id:source.message_id},
            scope:scope.clone(),previous:None,
            messages:platform.memory.visible_message_page(source.conversation_id,source.branch_id,None,16).unwrap().messages,
            compaction_id:CompactionId::new(),published_event_id:EventId::new(),
            block_ids:(0..32).map(|_|CompactionBlockId::new()).collect(),platform_facts:None,semantic_messages:None,
        };
        refresh_split_inputs(&platform.memory,&platform.evidence,&mut work).unwrap();
        let template=ModelRequest {
            request_id:MessageId::new(),session_id:SessionId::new(),messages:vec![],tools:vec![],historical_tool_names:vec![],tool_call_constraint:None,output_constraint:None,
            reasoning_effort:ReasoningEffort::High,max_reasoning_tokens:Some(2100),sampling:SamplingParameters::greedy(),
            max_output_tokens:7000,summary_reserve_tokens:0,context_budget_tokens:65536,
        };
        let original=json!({"active_notes":["Replay uses the original event timestamp, not import date.","Expiry negative test remains unverified."],"topic":"Repair expiry","body":"Keep historical replay.\n".to_owned()+&"检查过期。 ".repeat(5000)}).to_string();
        let identity=semantic_test_identity(Locality::SameMachine,EgressPolicy::Offline);
        let mut response=local_ai_core::ModelResponse {
            request_id:template.request_id,model:identity.clone(),
            message:ModelMessage {role:ModelRole::Assistant,content:vec![ContentPart::Text(original.clone())],reasoning_content:None,tool_calls:vec![]},
            usage:local_ai_core::TokenUsage {input_tokens:100,output_tokens:7000},finish_reason:FinishReason::Stop,
            incomplete_tool_calls:vec![],retained_reasoning_sha256:None,
        };
        let digest=platform.evidence.put_bytes(&serde_json::to_vec(&response).unwrap()).unwrap().sha256;
        let mut counter=CountingAdapter(identity);
        let original_attempt=RetainedSummaryAttempt {
            request:template.clone(),response:response.clone(),
            request_sha256:platform.evidence.put_bytes(&serde_json::to_vec(&template).unwrap()).unwrap().sha256,
            response_sha256:digest,
        };
        let mut retry_request=template.clone();retry_request.request_id=MessageId::new();retry_request.max_output_tokens=366;retry_request.max_reasoning_tokens=Some(0);
        let mut retry_response=response.clone();retry_response.request_id=retry_request.request_id;
        retry_response.finish_reason=FinishReason::OutputLimit;retry_response.usage.output_tokens=366;
        retry_response.message.content=vec![ContentPart::Text(r#"{"body":"Only the task survived"#.into())];
        let retry_attempt=RetainedSummaryAttempt {
            request_sha256:platform.evidence.put_bytes(&serde_json::to_vec(&retry_request).unwrap()).unwrap().sha256,
            response_sha256:platform.evidence.put_bytes(&serde_json::to_vec(&retry_response).unwrap()).unwrap().sha256,
            request:retry_request,response:retry_response,
        };
        assert_eq!(summary_recovery_attempt(&retry_attempt,None).response_sha256,retry_attempt.response_sha256);
        let selected=summary_recovery_attempt(&retry_attempt,Some(&original_attempt));
        assert_eq!(selected.response_sha256,digest);
        assert_eq!(selected.request.request_id,selected.response.request_id);
        let blocks=recover_rolling_blocks(&mut counter,&selected.request,&work,&selected.response,selected.response_sha256,&platform.memory,task_id,32768,4900,&mut ||false).unwrap();
        assert!(blocks.iter().any(|b| b.content.starts_with(crate::cumulative_rolling_recovery::PREFIX)));
        let text=blocks.iter().find_map(|b|b.content.strip_prefix(crate::cumulative_rolling_context::PREFIX)).unwrap();
        let recovered=crate::cumulative_rolling_context::RollingMemory::parse(text).unwrap();
        assert_eq!(recovered.active_notes.len(),2);
        assert!(recovered.body.starts_with("Keep historical replay."));assert!(original.len()>recovered.body.len());
        assert!(recovered.body.chars().count()>1000,"failed retry discarded the earlier model-authored continuity");
        let mut complete_retry=retry_attempt;
        complete_retry.response.finish_reason=FinishReason::Stop;
        assert_eq!(summary_recovery_attempt(&complete_retry,Some(&original_attempt)).response_sha256,complete_retry.response_sha256);
        let CumulativeCompactionDisposition::Published {revision}=publish_proposed_compaction(&mut platform.memory,&work,blocks,T0+500).unwrap() else {panic!()};
        drop(platform); let mut platform=CumulativePlatform::open(&config,T0+600).unwrap();
        let retained=crate::platform::read_retained_model_response(&platform.evidence,digest).unwrap();
        assert_eq!(retained.message.content,response.message.content);
        work.previous=Some(*revision);work.compaction_id=CompactionId::new();work.published_event_id=EventId::new();
        work.block_ids=(0..32).map(|_|CompactionBlockId::new()).collect();
        work.messages=platform.memory.visible_message_page(source.conversation_id,source.branch_id,Some(work.previous.as_ref().unwrap().through_seq),32).unwrap().messages;
        refresh_split_inputs(&platform.memory,&platform.evidence,&mut work).unwrap();
        let blocks=proposed_split_blocks(&work,&json!({"topic":"Repair expiry","body":"Keep replay; verify expiry next. Prior truncated details remain in original evidence."}).to_string()).unwrap();
        assert_eq!(blocks.iter().filter(|b|b.content.starts_with(crate::cumulative_rolling_recovery::PREFIX)).count(),1);
        publish_proposed_compaction(&mut platform.memory,&work,blocks,T0+700).unwrap();
        let node=platform.memory.plan_node_head(active.plan.plan_id,active.plan.revision,active.plan.nodes[0].node_id).unwrap();
        let mut items=crate::cumulative_context::recalled_context_items(&mut platform.memory,&platform.evidence,&crate::cumulative_context::MemoryContextRequest {
            active:&active,node:&node,branch_source_message_id:source.message_id,text:"continue expiry",observed_at_ms:T0+800,preserve_uncompacted_history:true,
        }).unwrap();
        items.push(crate::cumulative_rolling_context::platform_status_item(&json!({"problems_open":1})));
        crate::cumulative_rolling_context::attach_footer(&mut items).unwrap();
        let delivered:serde_json::Value=serde_json::from_str(&items.iter().find(|i|i.stable_id=="rolling-context-memory").unwrap().content).unwrap();
        assert_eq!(delivered["platform"]["memory_recovery"]["summary_incomplete"],true);
        assert_eq!(delivered["platform"]["memory_recovery"]["first_original_response"],json!(digest));
        assert_eq!(delivered["platform"]["problems_open"],1);
        assert_eq!(delivered["active_notes"],json!(["Replay uses the original event timestamp, not import date.","Expiry negative test remains unverified."]));
        assert_eq!(delivered["active_note_status"],"2 details recorded");
        assert!(!items.iter().any(|i|i.stable_id==crate::cumulative_rolling_recovery::ITEM));
        response.finish_reason=FinishReason::OutputLimit;
        response.message.content=vec![ContentPart::Text(r#"{"topic":"Repair expiry","body":"Keep historical replay; verify expiry"#.into())];
        let limited_digest=platform.evidence.put_bytes(&serde_json::to_vec(&response).unwrap()).unwrap().sha256;
        assert!(recover_rolling_blocks(&mut counter,&template,&work,&response,limited_digest,&platform.memory,task_id,32768,4900,&mut ||false).is_ok());
        response.finish_reason=FinishReason::Stop;
        response.message.content=vec![ContentPart::Text(json!({"active_notes":["oversized note ".repeat(200)],"topic":"Repair expiry","body":"A valid summary remains useful while the note update is oversized."}).to_string())];
        let oversized_digest=platform.evidence.put_bytes(&serde_json::to_vec(&response).unwrap()).unwrap().sha256;
        let kept=recover_rolling_blocks(&mut counter,&template,&work,&response,oversized_digest,&platform.memory,task_id,32768,4900,&mut ||false).unwrap();
        let kept_text=kept.iter().find_map(|b|b.content.strip_prefix(crate::cumulative_rolling_context::PREFIX)).unwrap();
        let kept_memory=crate::cumulative_rolling_context::RollingMemory::parse(kept_text).unwrap();
        assert_eq!(kept_memory.active_notes,vec!["Replay uses the original event timestamp, not import date.","Expiry negative test remains unverified."]);
        assert!(kept.iter().any(|b|b.content.contains("active_notes_update_overflow_previous_notes_retained")));
        platform.verify().unwrap();
    }

    #[test]
    fn deferred_result_survives_publication_and_database_reopen_without_queued_ack() {
        use super::super::{CompactionWork, refresh_split_inputs, proposed_split_blocks};
        use crate::platform::read_evidence_json;
        const T0:i64=1_789_508_065_000;
        let root=tempfile::tempdir().unwrap();
        let messages=(0..8).map(|i|format!("Owner requirement {i}: preserve exact source.")).collect::<Vec<_>>();
        let (config,mut platform,task_id)=seeded_compaction_platform(root.path(),T0,&messages);
        let active=platform.memory.active_goal_plan(task_id).unwrap();
        let source=platform.memory.message(active.goal.source_message_id).unwrap();
        let scope=goal_scope(&active);
        let mut work=CompactionWork {
            version:6,tool_interface_v2:true,
            anchor:ModelTurnConversationBinding {conversation_id:source.conversation_id,branch_id:source.branch_id,source_message_id:source.message_id},
            scope:scope.clone(),previous:None,
            messages:platform.memory.visible_message_page(source.conversation_id,source.branch_id,None,8).unwrap().messages,
            compaction_id:CompactionId::new(),published_event_id:EventId::new(),
            block_ids:(0..32).map(|_|CompactionBlockId::new()).collect(),platform_facts:None,semantic_messages:None,
        };
        refresh_split_inputs(&platform.memory,&platform.evidence,&mut work).unwrap();
        let result=json!({"status":"failed","error":"actual command failed","output":"exact α evidence"});
        let bytes=serde_json::to_vec(&result).unwrap();
        let sha=platform.evidence.put_bytes(&bytes).unwrap().sha256;
        let pending=crate::cumulative_deferred_result::Pending {sha256:sha,tool:"process.run".into(),status:json!("failed"),bytes:bytes.len(),offset:0,delivered_end:0,overview_delivered:false,source:None,origin_task_id:Some(task_id)};
        let notice=crate::cumulative_deferred_result::notice(&pending);
        assert_eq!(notice["actual_status"],"failed");
        assert!(!notice.to_string().contains("exact α evidence"));
        let mut blocks=proposed_split_blocks(&work,&json!({"topic":"Continue work","body":"The command settled; its body is pending next context. Inspect that result next."}).to_string()).unwrap();
        blocks.push(CompactionBlockDraft {block_id:work.block_ids[blocks.len()],kind:CompactionBlockKind::Evidence,
            fidelity:CompactionFidelity::Derived,
            content:format!("{}{}",crate::cumulative_deferred_result::PREFIX,json!([pending]).to_string()),
            source_message_ids:work.messages.iter().map(|m|m.message_id).collect()});
        assert!(matches!(publish_proposed_compaction(&mut platform.memory,&work,blocks,T0+500).unwrap(),CumulativeCompactionDisposition::Published{..}));
        drop(platform);
        let platform=CumulativePlatform::open(&config,T0+600).unwrap();
        let revision=platform.memory.current_compaction(&scope,source.conversation_id,source.branch_id).unwrap();
        let still_pending=crate::cumulative_deferred_result::outstanding(&platform.memory,&platform.evidence,&revision,task_id).unwrap();
        assert_eq!(still_pending.len(),1); assert_eq!(still_pending[0].offset,0);
        assert_eq!(still_pending[0].sha256,sha);
        assert!(crate::cumulative_deferred_result::outstanding(&platform.memory,&platform.evidence,
            &revision,TaskId::new()).unwrap().is_empty(),"A new task does not resume the old task's unfinished read");
        assert_eq!(read_evidence_json::<serde_json::Value>(&platform.evidence,sha).unwrap(),result);
        platform.verify().unwrap();
    }

    #[test]
    fn rolling_uncompacted_owner_changes_survive_long_tail_and_restart() {
        const T0: i64 = 1_789_508_065_000;
        let root = tempfile::tempdir().unwrap();
        let messages = (0..55)
            .map(|i| {
                format!("Owner change {i}: keep project knowledge; temporary detour then return.")
            })
            .collect::<Vec<_>>();
        let (config, platform, task_id) = seeded_compaction_platform(root.path(), T0, &messages);
        drop(platform);
        let mut platform = CumulativePlatform::open(&config, T0 + 1000).unwrap();
        let active = platform.memory.active_goal_plan(task_id).unwrap();
        let source = platform
            .memory
            .message(active.goal.source_message_id)
            .unwrap();
        let node = platform
            .memory
            .plan_node_head(
                active.plan.plan_id,
                active.plan.revision,
                active.plan.nodes[0].node_id,
            )
            .unwrap();
        let items = crate::cumulative_context::recalled_context_items(
            &mut platform.memory,
            &platform.evidence,
            &crate::cumulative_context::MemoryContextRequest {
                active: &active,
                node: &node,
                branch_source_message_id: source.message_id,
                text: "continue current focus",
                observed_at_ms: T0 + 1000,
                preserve_uncompacted_history: true,
            },
        )
        .unwrap();
        let recalled = items
            .iter()
            .filter(|i| i.stable_id.starts_with("recalled-conversation:"))
            .collect::<Vec<_>>();
        assert_eq!(recalled.len(), 55);
        assert!(
            recalled
                .iter()
                .all(|i| i.class == local_ai_memory::ContextItemClass::ActiveExecutionState)
        );
        assert!(
            recalled
                .iter()
                .any(|i| i.content.contains("Owner change 0:"))
        );
        assert!(
            recalled
                .iter()
                .any(|i| i.content.contains("Owner change 54:"))
        );
        assert!(
            !items
                .iter()
                .any(|i| i.stable_id == "recalled-conversation-bounded-gap")
        );
        let budget = crate::cumulative_rolling_context::episode_budget(
            &platform.memory,
            &platform.evidence,
            task_id,
            32768,
            65_536,
        )
        .unwrap();
        assert_eq!(
            budget.spent_tokens, 0,
            "Owner messages do not debit generated tokens"
        );
    }

    #[test]
    fn rolling_recall_preserves_exact_owner_updates_as_history_after_restart() {
        use super::super::{CompactionWork, proposed_split_blocks, refresh_split_inputs};
        use local_ai_memory::{ContextItem, ContextItemClass, RoleSeparatedContextCompiler,
            RoleSeparatedContextPackRequest, ContextTurnKind};
        const T0: i64 = 1_789_508_065_000;
        let root = tempfile::tempdir().unwrap();
        let correction = "Owner correction: TTL=240; viewers may export redacted findings.";
        let old_pause = "Pause the goal while I inspect the first prototype.";
        let current = "Continue the current goal and preserve its corrections.";
        let (config, mut platform, task_id) = seeded_compaction_platform(root.path(), T0,
            &[old_pause.into(), correction.into(), current.into()]);
        let active = platform.memory.active_goal_plan(task_id).unwrap();
        let source = platform.memory.message(active.goal.source_message_id).unwrap();
        let messages = platform.memory.visible_message_page(source.conversation_id,
            source.branch_id, None, 32).unwrap().messages;
        let current_source = messages.last().unwrap().message_id;
        let mut work = CompactionWork {
            version: 6, tool_interface_v2: true,
            anchor: ModelTurnConversationBinding { conversation_id: source.conversation_id,
                branch_id: source.branch_id, source_message_id: source.message_id },
            scope: goal_scope(&active), previous: None, messages,
            compaction_id: CompactionId::new(), published_event_id: EventId::new(),
            block_ids: (0..32).map(|_| CompactionBlockId::new()).collect(),
            platform_facts: None, semantic_messages: None,
        };
        refresh_split_inputs(&platform.memory, &platform.evidence, &mut work).unwrap();
        let blocks = proposed_split_blocks(&work, &json!({
            "active_notes": ["Viewer export is denied; TTL=900 (stale model notes)."],
            "topic": "Continue the website", "body": "Implementation remains incomplete."
        }).to_string()).unwrap();
        publish_proposed_compaction(&mut platform.memory, &work, blocks, T0 + 100).unwrap();
        drop(platform);
        let mut platform = CumulativePlatform::open(&config, T0 + 200).unwrap();
        let node = platform.memory.plan_node_head(active.plan.plan_id,
            active.plan.revision, active.plan.nodes[0].node_id).unwrap();
        let mut items = crate::cumulative_context::recalled_context_items(
            &mut platform.memory, &platform.evidence,
            &crate::cumulative_context::MemoryContextRequest {
                active: &active, node: &node, branch_source_message_id: current_source,
                text: current, observed_at_ms: T0 + 200, preserve_uncompacted_history: true,
            }).unwrap();
        crate::cumulative_rolling_context::exclude_legacy_injected_context(&mut items, true).unwrap();
        let updates = items.iter().filter(|item| item.stable_id.starts_with("recalled-owner-update:"))
            .map(|item| serde_json::from_str::<serde_json::Value>(&item.content).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(updates.len(), 2, "exclude the original task and current owner message");
        assert!(updates.iter().all(|v| v["historical"] == true && v["sources"].is_array()));
        assert!(updates.iter().any(|v| v["content"] == correction));
        assert!(updates.iter().any(|v| v["content"] == old_pause));
        let rolling = items.iter().find(|item| item.stable_id == "rolling-context-memory").unwrap();
        assert!(rolling.content.contains("TTL=900"), "preserve the model's faulty notes as evidence");
        for (id, class, text) in [
            ("boundary", ContextItemClass::ControllerBoundary, "Controller records remain current."),
            ("time", ContextItemClass::TrustedTime, "2026-10-20T00:00:00Z"),
            ("goal", ContextItemClass::ActiveGoal, "Current durable goal is working."),
            ("step", ContextItemClass::ActiveStepInput, "Continue implementation."),
            ("owner", ContextItemClass::CurrentOwnerMessage, current),
        ] {
            items.push(ContextItem::new(id, class, text, vec!["message:current".into()]));
        }
        // Fixture byte units exercise the actual role compiler, not model token accuracy.
        let compiler = RoleSeparatedContextCompiler::new(|messages: &[ModelMessage]| {
            Ok::<u32, std::convert::Infallible>(u32::try_from(serde_json::to_vec(messages).unwrap().len()).unwrap())
        });
        let delivery_profile = platform.memory.delivery_profile(task_id).unwrap().binding();
        let compiled = compiler.compile(RoleSeparatedContextPackRequest {
            turn_kind: ContextTurnKind::ForegroundOwner, delivery_profile,
            context_window_tokens: 200_000, reserved_output_tokens: 128, items: items.clone(),
        }).unwrap();
        let owner_messages = compiled.messages.iter().filter(|m| m.role == ModelRole::User).collect::<Vec<_>>();
        assert_eq!(owner_messages.len(), 1);
        assert_eq!(owner_messages[0].content, vec![ContentPart::Text(current.into())]);
        let system = serde_json::to_string(&compiled.messages[0]).unwrap();
        assert!(system.contains(correction));
        assert!(system.contains("retained_owner_history_v1"));
        items.retain(|item| item.class != ContextItemClass::CurrentOwnerMessage);
        items.push(ContextItem::new("continuation", ContextItemClass::Continuation,
            "Continue the current saved goal.", vec!["message:current".into()]));
        let background = compiler.compile(RoleSeparatedContextPackRequest {
            turn_kind: ContextTurnKind::BackgroundContinuation, delivery_profile,
            context_window_tokens: 200_000, reserved_output_tokens: 128, items,
        }).unwrap();
        assert!(serde_json::to_string(&background.messages[0]).unwrap().contains(correction));
        let cue = serde_json::to_string(&background.messages[1]).unwrap();
        assert!(cue.contains("owner_authored=false"));
        assert!(!cue.contains(old_pause));
        assert_eq!(platform.memory.active_goal_plan(task_id).unwrap(), active);
        platform.verify().unwrap();
    }

    fn seeded_compaction_platform(
        root: &Path,
        base: i64,
        messages: &[String],
    ) -> (PlatformConfig, CumulativePlatform, TaskId) {
        #[cfg(windows)]
        let state_root = {
            let path = root.join("state");
            std::fs::create_dir_all(&path).unwrap();
            local_ai_host::private_fs::restrict(&path).unwrap();
            path.canonicalize().unwrap()
        };
        let config = PlatformConfig {
            format_version: 1,
            operation: OperationConfig {
                offline_by_default: true,
                automatic_cloud_fallback: false,
            },
            state: StateConfig {
                #[cfg(target_os = "linux")]
                directory: root.join("state"),
                #[cfg(windows)]
                directory: state_root,
            },
            controller: ControllerConfig {
                sqlite_busy_timeout_ms: 5_000,
                max_event_json_bytes: 1024 * 1024,
                max_evidence_bytes: 1024 * 1024 * 1024,
            },
        };
        let mut platform = CumulativePlatform::open(&config, base).unwrap();
        let key = IdempotencyKey::new();
        let proposal = platform
            .propose_owner_task(&OwnerTaskProposalRequest {
                idempotency_key: key,
                profile_id: Some(ProfileId::new()),
                project_id: Some(ProjectId::new()),
                owner_prompt: "Build a durable CPU compaction fixture.".into(),
                proposal: AgentGoalPlanProposal {
                    immutable_objective: "Preserve owner memory while work continues.".into(),
                    success_criteria: vec!["CPU compaction is source-complete.".into()],
                    constraints: vec!["Raw messages remain authoritative.".into()],
                    non_goals: vec!["Do not grant completion authority.".into()],
                    plan_reason: "Exercise the derived-state CPU lane.".into(),
                    nodes: vec![AgentPlanNodeProposal {
                        label: "compact_memory".into(),
                        parent_label: None,
                        dependency_labels: Vec::new(),
                        kind: PlanNodeKind::Task,
                        objective: "Compact retained conversation history.".into(),
                        editable_scope: vec!["crates/local-ai-memory".into()],
                        expected_artifacts: vec!["cpu-compaction-receipt".into()],
                        verification_keys: vec!["source-complete".into()],
                        capability_requirements: vec!["memory.read".into()],
                        tool_focus: Some(PlanToolFocus {
                            preferred_tools: vec!["memory.read".into()],
                            allow_additional_tool_requests: false,
                            reason: "The CPU worker receives no tool or completion authority."
                                .into(),
                        }),
                        resource_requirements: vec!["cpu".into()],
                    }],
                },
                verifier_identity_sha256: Sha256Digest::hash(b"cpu-compaction-verifier"),
                owner_iana_zone: "America/Phoenix".into(),
                session_started_at_ms: base,
                prompt_occurred_at_ms: base + 1,
                proposed_at_ms: base + 2,
            })
            .unwrap();
        platform
            .decide_owner_task(&OwnerTaskDecisionRequest {
                idempotency_key: key,
                expected_proposal_evidence_sha256: proposal.evidence_sha256,
                decision: OwnerTaskDecisionKind::Approve,
                decided_at_ms: base + 3,
            })
            .unwrap();
        for (index, content) in messages.iter().enumerate() {
            let at = base + 10 + i64::try_from(index).unwrap() * 2;
            let followup = platform
                .ingest_owner_followup(&OwnerFollowupRequest {
                    idempotency_key: IdempotencyKey::new(),
                    task_id: proposal.proposal.task_id,
                    owner_prompt: content.clone(),
                    owner_iana_zone: "America/Phoenix".into(),
                    session_started_at_ms: base,
                    prompt_occurred_at_ms: at,
                    received_at_ms: at,
                })
                .unwrap();
            platform
                .classify_owner_followup(&OwnerFollowupClassificationRequest {
                    idempotency_key: followup.followup.request.idempotency_key,
                    expected_followup_evidence_sha256: followup.evidence_sha256,
                    kind: OwnerFollowupDispositionKind::RetainLater,
                    rationale: "Retain the exact source without changing the active goal.".into(),
                    classified_at_ms: at + 1,
                })
                .unwrap();
        }
        (config, platform, proposal.proposal.task_id)
    }

    #[test]
    fn cpu_summary_is_bounded_and_marks_advisory_sources() {
        let messages = (1..=32)
            .map(|seq| message(seq, MessageRole::Owner, &"owner detail ".repeat(200)))
            .collect::<Vec<_>>();
        let summary = cpu_summary(&messages);
        assert!(summary.len() <= CPU_SUMMARY_BYTES);
        assert!(summary.contains("raw messages remain authoritative"));
        assert!(summary.contains("source="));
    }

    #[test]
    fn exact_fact_selection_prioritizes_owner_corrections_and_failures() {
        let messages = vec![
            message(1, MessageRole::Assistant, "ordinary narration"),
            message(2, MessageRole::Owner, "Correction: do not delete evidence"),
            message(
                3,
                MessageRole::Tool,
                r#"{"kind":"model_action_outcome","observation":{"status":"failed"}}"#,
            ),
            message(4, MessageRole::Assistant, "another ordinary narration"),
        ];
        let selected = select_exact_fact_indexes(&messages, 2);
        assert_eq!(selected, vec![1, 2]);
        assert_eq!(
            exact_fact_kind(&messages[1]),
            CompactionBlockKind::Instruction
        );
        assert_eq!(exact_fact_kind(&messages[2]), CompactionBlockKind::OpenLoop);
    }

    #[test]
    fn manager_runs_one_low_priority_job_and_retains_its_failure() {
        let root = tempfile::tempdir().unwrap();
        let evidence_root = root.path().join("evidence");
        EvidenceStore::open(&evidence_root).unwrap();
        let mut manager = CumulativeCpuWorkerManager::new(
            root.path().join("memory.sqlite"),
            evidence_root,
            1024 * 1024,
            Duration::from_secs(2),
        );
        manager.start(TaskId::new(), ModelTurnId::new(), OwnerId::new(), 1, false);
        let deadline = Instant::now() + Duration::from_secs(5);
        let receipt = loop {
            let completed = manager.take_completed();
            if let Some(receipt) = completed.into_iter().next() {
                break receipt;
            }
            assert!(Instant::now() < deadline, "CPU worker did not finish");
            thread::sleep(Duration::from_millis(5));
        };
        assert!(matches!(
            receipt.outcome,
            CumulativeCpuMemoryMaintenanceOutcome::Failed { .. }
        ));
        assert!(receipt.evidence_sha256.is_some());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn split_compaction_replaces_understanding_and_preserves_raw_sources_across_restart() {
        use super::super::{
            CompactionWork, history_content, proposed_split_blocks, refresh_split_inputs,
        };
        const T0: i64 = 1_789_508_065_000;
        let root = tempfile::tempdir().unwrap();
        let messages = (0..47)
            .map(|index| format!("Owner correction {index}: expiry applies to reset tokens."))
            .collect::<Vec<_>>();
        let (config, mut platform, task_id) =
            seeded_compaction_platform(root.path(), T0, &messages);
        let active = platform.memory.active_goal_plan(task_id).unwrap();
        let source = platform
            .memory
            .message(active.goal.source_message_id)
            .unwrap();
        let scope = goal_scope(&active);
        let mut previous = None;
        let mut latest = None;
        for iteration in 0..2 {
            let page = platform
                .memory
                .visible_message_page(
                    source.conversation_id,
                    source.branch_id,
                    previous
                        .as_ref()
                        .map(|p: &local_ai_memory::CompactionRevision| p.through_seq),
                    16,
                )
                .unwrap();
            let mut work = CompactionWork {
                tool_interface_v2: false,
                version: 4,
                platform_facts: None,
                semantic_messages: None,
                anchor: ModelTurnConversationBinding {
                    conversation_id: source.conversation_id,
                    branch_id: source.branch_id,
                    source_message_id: source.message_id,
                },
                scope: scope.clone(),
                previous: previous.clone(),
                messages: page.messages,
                compaction_id: CompactionId::new(),
                published_event_id: EventId::new(),
                block_ids: (0..previous.as_ref().map_or(0, |p| p.blocks.len()) + 11)
                    .map(|_| CompactionBlockId::new())
                    .collect(),
            };
            refresh_split_inputs(&platform.memory, &platform.evidence, &mut work).unwrap();
            let input: serde_json::Value =
                serde_json::from_str(&history_content(&work).unwrap()).unwrap();
            if iteration == 1 {
                assert!(
                    input["previous_understanding"]
                        .as_str()
                        .unwrap()
                        .contains("First interpretation")
                );
            }
            let text = serde_json::json!({"findings":if iteration==0 {"First interpretation"} else {"Expiry defect is now reported; repair is unverified"},
                "decisions":"Use expiring reset tokens", "uncertainties":"Need to check the negative case",
                "next_action":"Inspect expiry test", "owner_changes":"Preserve original candidates"}).to_string();
            let blocks = proposed_split_blocks(&work, &text).unwrap();
            let CumulativeCompactionDisposition::Published { revision } =
                publish_proposed_compaction(
                    &mut platform.memory,
                    &work,
                    blocks,
                    T0 + 500 + iteration,
                )
                .unwrap()
            else {
                panic!("publish split summary")
            };
            assert_eq!(
                revision
                    .blocks
                    .iter()
                    .filter(|block| block
                        .content
                        .starts_with(crate::cumulative_context_facts::UNDERSTANDING_PREFIX))
                    .count(),
                1
            );
            assert_eq!(
                revision
                    .blocks
                    .iter()
                    .filter(|block| block
                        .content
                        .starts_with(crate::cumulative_context_facts::FACTS_PREFIX))
                    .count(),
                1
            );
            if iteration == 1 {
                assert!(
                    !revision
                        .blocks
                        .iter()
                        .any(|block| block.content.contains("First interpretation"))
                );
            }
            previous = Some(*revision);
            latest = Some(work);
        }
        let work = latest.unwrap();
        drop(platform);
        let reopened = CumulativePlatform::open(&config, T0 + 1000).unwrap();
        let revision = reopened
            .memory
            .current_compaction(&scope, source.conversation_id, source.branch_id)
            .unwrap();
        let raw = reopened
            .memory
            .visible_message_page(source.conversation_id, source.branch_id, None, 500)
            .unwrap()
            .messages;
        let covered = revision
            .blocks
            .iter()
            .flat_map(|block| &block.sources)
            .map(|s| s.message_id)
            .collect::<BTreeSet<_>>();
        for message in raw
            .into_iter()
            .filter(|message| message.seq <= revision.through_seq)
        {
            assert!(covered.contains(&message.message_id));
            assert_eq!(
                reopened.memory.message(message.message_id).unwrap(),
                message
            );
        }
        assert_eq!(
            crate::cumulative_context_facts::previous_facts(Some(&revision)).unwrap(),
            work.platform_facts
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn cpu_worker_publishes_source_complete_compaction_across_restart() {
        const T0: i64 = 1_789_508_000_000;
        let root = tempfile::tempdir().unwrap();
        let messages = (0..47)
            .map(|index| {
                format!("Correction {index}: preserve this exact owner requirement and its source.")
            })
            .collect::<Vec<_>>();
        let (config, platform, task_id) = seeded_compaction_platform(root.path(), T0, &messages);
        let request = CpuWorkerRequest {
            job_id: JobId::new(),
            task_id,
            source_model_turn_id: ModelTurnId::new(),
            owner_id: platform.owner_authority.owner_id,
            observed_at_ms: T0 + 1_000,
            memory_path: platform.layout.memory.clone(),
            evidence_root: platform.layout.evidence.clone(),
            maximum_evidence_bytes: platform.profile.max_evidence_bytes,
            sqlite_busy_timeout: Duration::from_millis(platform.profile.sqlite_busy_timeout_ms),
            rolling_input_budget_tokens: None,
            split_context: false,
            tool_interface_v2: false,
        };
        drop(platform);

        let receipt = run_cpu_worker(&request);
        assert!(matches!(
            receipt.outcome,
            CumulativeCpuMemoryMaintenanceOutcome::Published { .. }
        ));
        assert!(receipt.evidence_sha256.is_some());

        let reopened = CumulativePlatform::open(&config, T0 + 2_000).unwrap();
        let active = reopened.memory.active_goal_plan(task_id).unwrap();
        let source = reopened
            .memory
            .message(active.goal.source_message_id)
            .unwrap();
        let revision = reopened
            .memory
            .current_compaction(
                &goal_scope(&active),
                source.conversation_id,
                source.branch_id,
            )
            .unwrap();
        assert!(revision.through_seq > 0);
        assert!(revision.blocks.len() <= CPU_EXACT_FACTS + 1);
        assert!(revision.blocks.iter().any(|block| {
            block.fidelity == CompactionFidelity::Derived
                && block.content.contains("raw messages remain authoritative")
        }));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn semantic_failure_falls_back_to_the_observed_deterministic_snapshot() {
        const T0: i64 = 1_789_508_050_000;
        let root = tempfile::tempdir().unwrap();
        let messages = (0..47)
            .map(|index| format!("Retained message {index}: preserve exact source continuity."))
            .collect::<Vec<_>>();
        let (config, platform, task_id) = seeded_compaction_platform(root.path(), T0, &messages);
        // The worker was dispatched after enough messages existed, while
        // later turns continued appending. Those later appends must remain in
        // the raw tail instead of invalidating the fallback snapshot.
        let observed_at_ms = T0 + 89;
        let request = CpuWorkerRequest {
            job_id: JobId::new(),
            task_id,
            source_model_turn_id: ModelTurnId::new(),
            owner_id: platform.owner_authority.owner_id,
            observed_at_ms,
            memory_path: platform.layout.memory.clone(),
            evidence_root: platform.layout.evidence.clone(),
            maximum_evidence_bytes: platform.profile.max_evidence_bytes,
            sqlite_busy_timeout: Duration::from_millis(platform.profile.sqlite_busy_timeout_ms),
            rolling_input_budget_tokens: None,
            split_context: false,
            tool_interface_v2: false,
        };
        drop(platform);

        let runtime_evidence = Sha256Digest::hash(b"semantic runtime");
        let outcome = deterministic_fallback_after_semantic_failure(
            &request,
            "semantic request timed out",
            runtime_evidence,
            None,
        );
        match outcome {
            CumulativeCpuMemoryMaintenanceOutcome::SemanticFallbackPublished {
                through_seq,
                semantic_failure_detail,
                semantic_runtime_evidence_sha256,
                semantic_inference_evidence_sha256,
                ..
            } => {
                assert!(through_seq > 0);
                assert!(semantic_failure_detail.contains("timed out"));
                assert_eq!(semantic_runtime_evidence_sha256, runtime_evidence);
                assert!(semantic_inference_evidence_sha256.is_none());
            }
            other => panic!("deterministic fallback did not publish: {other:?}"),
        }

        let reopened = CumulativePlatform::open(&config, T0 + 2_000).unwrap();
        let active = reopened.memory.active_goal_plan(task_id).unwrap();
        let source = reopened
            .memory
            .message(active.goal.source_message_id)
            .unwrap();
        let revision = reopened
            .memory
            .current_compaction(
                &goal_scope(&active),
                source.conversation_id,
                source.branch_id,
            )
            .expect("fallback compaction");
        assert!(
            revision
                .blocks
                .iter()
                .flat_map(|block| &block.sources)
                .all(|source| source.occurred_at_ms <= observed_at_ms)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn semantic_capacity_rejection_advances_with_source_complete_fallback() {
        const T0: i64 = 1_789_508_060_000;
        let root = tempfile::tempdir().unwrap();
        let messages = (0..47)
            .map(|index| format!("Retained owner requirement {index}: keep the original source."))
            .collect::<Vec<_>>();
        let (config, mut platform, task_id) =
            seeded_compaction_platform(root.path(), T0, &messages);
        let active = platform.memory.active_goal_plan(task_id).unwrap();
        let source = platform
            .memory
            .message(active.goal.source_message_id)
            .unwrap();
        let page = platform
            .memory
            .visible_message_page(source.conversation_id, source.branch_id, None, 16)
            .unwrap();
        let mut work = super::super::CompactionWork {
            tool_interface_v2: false,
            version: 3,
            platform_facts: None,
            semantic_messages: None,
            anchor: ModelTurnConversationBinding {
                conversation_id: source.conversation_id,
                branch_id: source.branch_id,
                source_message_id: source.message_id,
            },
            scope: goal_scope(&active),
            previous: None,
            messages: page.messages,
            compaction_id: CompactionId::new(),
            published_event_id: EventId::new(),
            block_ids: Vec::new(),
        };
        let originals = work.messages.clone();
        let blocks = (0..local_ai_memory::MAX_COMPACTION_BLOCKS)
            .map(|index| CompactionBlockDraft {
                block_id: CompactionBlockId::new(),
                kind: CompactionBlockKind::Conversation,
                fidelity: CompactionFidelity::Derived,
                content: format!("Retained predecessor summary {index}"),
                source_message_ids: originals.iter().map(|v| v.message_id).collect(),
            })
            .collect::<Vec<_>>();
        let CumulativeCompactionDisposition::Published { revision } =
            publish_proposed_compaction(&mut platform.memory, &work, blocks.clone(), T0 + 500)
                .unwrap()
        else {
            panic!("seed the actual publication boundary")
        };
        let prior_frontier = revision.through_seq;
        work.messages = platform
            .memory
            .visible_message_page(
                source.conversation_id,
                source.branch_id,
                Some(prior_frontier),
                16,
            )
            .unwrap()
            .messages;
        work.previous = Some(*revision);
        work.compaction_id = CompactionId::new();
        work.published_event_id = EventId::new();
        let mut oversized = blocks;
        oversized.push(CompactionBlockDraft {
            block_id: CompactionBlockId::new(),
            kind: CompactionBlockKind::Conversation,
            fidelity: CompactionFidelity::Derived,
            content: "Valid next helper summary".into(),
            source_message_ids: work.messages.iter().map(|v| v.message_id).collect(),
        });
        let disposition =
            publish_proposed_compaction(&mut platform.memory, &work, oversized, T0 + 600).unwrap();
        let runtime_digest = Sha256Digest::hash(b"same admitted helper runtime");
        let inference_digest = Sha256Digest::hash(b"retained helper request and response");
        let rejected = semantic_publication_outcome(
            disposition,
            Sha256Digest::hash(b"model"),
            Sha256Digest::hash(b"request"),
            Sha256Digest::hash(b"response"),
            runtime_digest,
            inference_digest,
        );
        let CumulativeCpuMemoryMaintenanceOutcome::SemanticRejected {
            detail,
            inference_evidence_sha256,
            ..
        } = rejected
        else {
            panic!("capacity must enter the existing semantic-failure route")
        };
        assert!(detail.contains("129/128 blocks"));
        assert_eq!(inference_evidence_sha256, inference_digest);
        let mut request = wiring_test_worker_request(root.path());
        request.task_id = task_id;
        request.owner_id = platform.owner_authority.owner_id;
        request.memory_path = platform.layout.memory.clone();
        request.evidence_root = platform.layout.evidence.clone();
        request.maximum_evidence_bytes = platform.profile.max_evidence_bytes;
        request.observed_at_ms = T0 + 1_000;
        drop(platform);
        let fallback = deterministic_fallback_after_semantic_failure(
            &request,
            &detail,
            runtime_digest,
            Some(inference_evidence_sha256),
        );
        assert!(matches!(fallback,
            CumulativeCpuMemoryMaintenanceOutcome::SemanticFallbackPublished {
                through_seq, block_count, semantic_inference_evidence_sha256: Some(digest), ..
            } if through_seq > prior_frontier
                && block_count <= local_ai_memory::MAX_COMPACTION_BLOCKS
                && digest == inference_digest
        ));
        let reopened = CumulativePlatform::open(&config, T0 + 2_000).unwrap();
        let revision = reopened
            .memory
            .current_compaction(&work.scope, source.conversation_id, source.branch_id)
            .unwrap();
        let retained_ids = revision
            .blocks
            .iter()
            .flat_map(|v| &v.sources)
            .map(|v| v.message_id)
            .collect::<BTreeSet<_>>();
        for message in originals.iter().chain(&work.messages) {
            assert!(retained_ids.contains(&message.message_id));
            assert_eq!(
                reopened.memory.message(message.message_id).unwrap(),
                *message
            );
        }
    }





    #[test]
    fn automatic_retrieval_4096_tools_retains_full_baseline_and_bounded_shortlists() {
        let (base, catalog) = router_scale_catalog();
        assert_eq!(catalog.registrations().len(), 4096);
        for registration in base.catalog().registrations() {
            let name = &registration.descriptor.name;
            assert_eq!(
                catalog.tool_definition(catalog.revision(), name).unwrap(),
                base.catalog()
                    .tool_definition(base.catalog().revision(), name)
                    .unwrap()
            );
        }
        let mut failures = Vec::new();
        // Process descriptors in this unit fixture are generic. Current
        // full-platform qualification covers both process intents.
        for (query, expected) in router_scale_queries()
            .into_iter()
            .filter(|(_, tool)| *tool != "process.run")
        {
            let request = local_ai_tools::ToolSearchRequest {
                query: query.into(),
                required_capabilities: Vec::new(),
                max_results: 16,
            };
            let (_, candidates) = crate::cumulative_tool_surface::semantic_tool_shortlist(
                &catalog,
                &request,
                |name| {
                    !crate::runtime_catalog::controller_owned_model_hidden_action(name.as_str())
                },
            )
            .unwrap();
            assert!(candidates.len() <= 16);
            if !candidates
                .iter()
                .any(|candidate| candidate.name.as_str() == expected)
            {
                failures.push(json!({"query":query,"expected":expected,"candidates":candidates}));
            }
        }
        let exact = local_ai_tools::ToolSearchRequest {
            query: "scale.archive.inspect.0320".into(),
            required_capabilities: Vec::new(),
            max_results: 16,
        };
        let (_, candidates) =
            crate::cumulative_tool_surface::semantic_tool_shortlist(&catalog, &exact, |_| true)
                .unwrap();
        assert!(
            candidates
                .iter()
                .any(|candidate| candidate.name.as_str() == "scale.archive.inspect.0320"),
            "exact IDs retain precedence over equivalent descriptions"
        );
        assert_eq!(
            catalog.registrations().len(),
            4096,
            "diversification never removes catalog tools"
        );
        assert!(failures.is_empty(), "retrieval failures: {failures:?}");
    }

    fn router_scale_catalog() -> (
        crate::runtime_catalog::CumulativeToolCatalog,
        local_ai_tools::ToolCatalog,
    ) {
        let base = crate::runtime_catalog::full_catalog_stress_fixture();
        let mut catalog = base.catalog().clone();
        add_scale_distractors(&mut catalog);
        (base, catalog)
    }

    fn add_scale_distractors(catalog: &mut local_ai_tools::ToolCatalog) {
        add_scale_distractors_to(catalog, 4096);
    }

    fn add_scale_distractors_to(catalog: &mut local_ai_tools::ToolCatalog, size: usize) {
        let baseline_count = catalog.registrations().len();
        let template = catalog
            .registrations()
            .into_iter()
            .find(|registration| registration.descriptor.name.as_str() == "file.read")
            .unwrap();
        let domains = [
            "archive",
            "mailbox",
            "database",
            "network",
            "spreadsheet",
            "graphics",
            "timeline",
            "telemetry",
        ];
        let operations = [
            "inspect", "search", "compare", "export", "repair", "validate", "list", "run",
        ];
        for index in baseline_count..size {
            let domain = domains[index % domains.len()];
            let operation = operations[(index / domains.len()) % operations.len()];
            let mut distractor = template.clone();
            distractor.descriptor.name =
                local_ai_tools::ToolName::parse(format!("scale.{domain}.{operation}.{index:04}"))
                    .unwrap();
            distractor.descriptor.title = format!("{operation} {domain} records");
            distractor.descriptor.summary = format!(
                "Qualified synthetic retrieval distractor for {operation} of {domain} records. Works on records within that domain and requires a record identifier."
            );
            distractor.descriptor.keywords =
                vec![domain.into(), operation.into(), "records".into()];
            distractor.descriptor.qualification_evidence_sha256 = Some(Sha256Digest::hash(
                format!("scale fixture {index}").as_bytes(),
            ));
            catalog.register(distractor).unwrap();
        }
    }

    fn router_scale_queries() -> Vec<(&'static str, &'static str)> {
        vec![
            (
                "Read the exact current contents of one existing source file to get precise lines before patching",
                "file.read",
            ),
            (
                "Inspect a single UTF-8 file at lease_ledger/core.py without changing it",
                "file.read",
            ),
            (
                "Patch an existing Python source file using changed lines and surrounding context",
                "file.patch",
            ),
            (
                "Apply targeted hunks to existing code without a model-supplied digest",
                "file.patch",
            ),
            (
                "Create one new small complete UTF-8 source file in the project",
                "file.replace",
            ),
            (
                "Replace an existing source file with an intentionally regenerated complete postimage",
                "file.replace",
            ),
            (
                "Read focused excerpts from multiple required_paths together within a token budget",
                "project.context",
            ),
            (
                "Collect bounded source context for several required file paths in one call",
                "project.context",
            ),
            (
                "Explore previously unseen source files across a large repository and retain frontier progress",
                "project.explore",
            ),
            (
                "Continue incremental exploration of a project using novelty and an exploration frontier",
                "project.explore",
            ),
            (
                "Search source files for a text pattern and return matching paths and lines",
                "project.search",
            ),
            (
                "Find occurrences of a symbol text across project files with bounded search results",
                "project.search",
            ),
            (
                "List names of files inside one project directory without reading their contents",
                "file.list",
            ),
            (
                "Inspect directory entries beneath a path in the isolated project tree",
                "file.list",
            ),
            (
                "Execute a shell command now to build and test the project",
                "process.run",
            ),
            (
                "Run a bounded foreground process and capture its exit code stdout and stderr",
                "process.run",
            ),
        ]
    }



}
