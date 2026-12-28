//! Actual long-lived owner chat over the existing cumulative native engine.
//! The inbox supplies retained owner data; only this worker dispatches steps.
use crate::{
    catalog_ranking_binding::CatalogRankingBinding,
    communication::CommunicationBinding,
    cumulative_action_meta::parse_action_meta,
    cumulative_context::PersistentMemoryBinding,
    cumulative_goal_control::{GoalRunDirective, GoalState},
    execution_context::DesktopExecutionContext,
    native_activity::{ActivityScope, NativeActivityStore, observed_now_ms},
    native_chat_dispatch::{NativeChatDispatcher, WorkerBinding, WorkerControl},
    native_chat_session::{
        NativeChatOpenRequest, NativeChatSession, NativeFirstOwnerMessage, NativeHostObservation,
        NativeLeaseReadiness,
    },
    native_foreground::{NativeForeground, with_native_foreground},
    native_inference_recipe::{NativeGenerationSessionInput, NativeInferenceRecipe},
    native_model_session::NativeModelSession,
    native_prompt_inbox::{AdmittedFollowup, NativePromptInbox},
    native_runtime_profile::{
        NativeRuntimeManifest, NativeRuntimeProfileRequest, NativeSelectedProfile,
        NativeSupportingEvidence,
    },
    native_session_policy::NativeSessionPolicy,
    native_thinking_policy::NativeThinkingPolicy,
    owner_intent::DesktopOwnerIntent,
    owner_ui_registry::{ChatRecord, CoreBinding, OwnerAccessMode, OwnerThinkingEffort},
    platform::{
        CumulativeCredentialVaultOpening, CumulativePlatformError, CumulativeWorkerCheckpointState,
    },
    semantic_finder::{Document, Ranking},
    skill_runtime_binding::{SkillRuntimeBinding, SkillRuntimeResources},
};
use local_ai_core::{
    ContentPart, ConversationId, FinishReason, ModelResponse, ModelRole, ModelTurnId,
    PlatformConfig, ProfileId, SessionId, Sha256Digest, TaskId,
};
use local_ai_host::{filesystem::Root, private_fs};
use local_ai_memory::{ContextItem, ExternalHandleReconciliation, WorkerLane};
pub(crate) mod handle_recovery;
pub(crate) mod recovery;
use local_ai_model::{LlamaCppInitialMessage, LlamaCppTurnKind, LlamaCppTurnMetadata};
use local_ai_store::EvidenceStore;
use local_ai_tools::{
    OwnerFollowupClassificationRequest, OwnerFollowupDispositionKind,
    source_discovery::SourceDiscoveryBinding,
};
use serde::{Deserialize, Serialize};
use std::{
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
/// Observation cadence bound only, never a command or task deadline.
pub const MAX_NATIVE_WORKER_IDLE_POLL_INTERVAL_MS: u64 = 60_000;
/// A secret-opening provider, not a task/tool execution callback. Reopening a
/// resource episode must use the same existing vault and explicit owner key.
pub trait NativeWorkerVaultProvider: Send + Sync {
    fn opening(
        &self,
        existing: bool,
    ) -> std::result::Result<CumulativeCredentialVaultOpening, String>;
}
impl<F> NativeWorkerVaultProvider for F
where
    F: Fn(bool) -> std::result::Result<CumulativeCredentialVaultOpening, String> + Send + Sync,
{
    fn opening(
        &self,
        existing: bool,
    ) -> std::result::Result<CumulativeCredentialVaultOpening, String> {
        self(existing)
    }
}
pub enum NativeWorkerMemory {
    Disabled,
    Selected {
        root: PathBuf,
        project: String,
        short_references: bool,
        rank: CatalogRankingBinding,
    },
}
pub enum NativeWorkerSkills {
    Disabled,
    Selected {
        library: PathBuf,
        published: PathBuf,
        alias_root: PathBuf,
        staged: bool,
        extend_instructions: bool,
    },
}
pub struct NativeWorkerResources {
    pub memory: NativeWorkerMemory,
    pub skills: NativeWorkerSkills,
    pub communication: CommunicationBinding,
    pub catalog_ranking: CatalogRankingBinding,
    pub source_discovery: SourceDiscoveryBinding,
    pub session_policy: NativeSessionPolicy,
    pub thinking_policy: NativeThinkingPolicy,
}
pub struct NativeChatWorkerConfig {
    pub desktop_state_root: PathBuf,
    pub chat: ChatRecord,
    /// Verified execution-slot view for lease admission; logical Core/chat identity stays unchanged.
    pub execution_chat: Option<ChatRecord>,
    /// Explicit registered slot admission. None is for component/legacy callers;
    /// production startup requires an owner-selected authority.
    pub launch_authority: Option<crate::native_launch_authority::NativeLaunchAuthority>,
    pub platform_config: PlatformConfig,
    pub logical_profile_id: ProfileId,
    pub selected_profile: NativeSelectedProfile,
    pub behavior_profile: NativeSelectedProfile,
    pub owner_access: OwnerAccessMode,
    pub owner_intent: DesktopOwnerIntent,
    pub first_message: Option<NativeFirstOwnerMessage>,
    /// The initial UI queue request is acknowledged by actual OwnerIntake, never
    /// re-ingested as a second follow-up. None is explicit legacy/no-initial-queue.
    pub initial_client_request_id: Option<String>,
    pub queue_database: PathBuf,
    pub runtime_manifest: NativeSupportingEvidence,
    pub inference_recipe: NativeSupportingEvidence,
    pub approved_capabilities: Vec<String>,
    pub owner_iana_zone: String,
    pub project_observed_at: String,
    pub remaining_attempts: u64,
    pub resources: NativeWorkerResources,
    pub vault: Arc<dyn NativeWorkerVaultProvider>,
    /// Observation/wake cadence only; never a model/tool/task lifetime.
    pub idle_poll_interval: Duration,
    /// Exact already observed handle evidence for an interrupted resource owner.
    /// Core verifies it; an empty list never asserts running handles are gone.
    pub takeover_reconciliation: Vec<ExternalHandleReconciliation>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeWorkerPhase {
    Preparing,
    Working,
    Recovering,
    WaitingOwner,
    WaitingGoal,
    GoalTerminal,
    Stopped,
    NeedsReconciliation,
    RecoverableFailure,
    ReconfigureReady,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeWorkerStatus {
    pub version: u16,
    pub host_id: String,
    pub agent_id: String,
    pub chat_id: String,
    pub conversation_id: ConversationId,
    pub task_id: Option<TaskId>,
    pub logical_profile_id: ProfileId,
    pub core_binding: Option<CoreBinding>,
    pub phase: NativeWorkerPhase,
    pub last_model_turn: Option<ModelTurnId>,
    pub session_evidence_sha256: Option<Sha256Digest>,
    pub checkpoint: Option<CumulativeWorkerCheckpointState>,
    pub goal_state: Option<GoalState>,
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<recovery::NativeWorkerFailure>,
    pub observed_at_ms: i64,
    /// This describes foreground worker state, never a task-success verdict or
    /// proof that all separately retained background jobs have stopped.
    pub task_success_verdict: bool,
    #[serde(default)]
    pub idle_yielded: bool,
    pub agent_lease: Option<crate::native_agent_authority::NativeAgentLeaseReceipt>,
    pub owner_default_admission:
        Option<crate::native_owner_default_authority::NativeOwnerDefaultReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualification_admission: Option<crate::native_launch_authority::NativeQualificationReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking_budget: Option<crate::native_thinking_policy::NativeThinkingBudgetSelection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_access: Option<OwnerAccessMode>,
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
enum IdleYieldState {None,Requested,Committed}
fn deliver_idle_wake(state:&Mutex<IdleYieldState>,signal:&WorkerControl)->bool {
    let mut state=state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if *state==IdleYieldState::Committed {return false;}
    *state=IdleYieldState::None;
    signal.wake();
    true
}
fn commit_idle_yield(state:&Mutex<IdleYieldState>,signal:&WorkerControl,boundary_wake:u64)->bool {
    let mut state=state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if *state!=IdleYieldState::Requested || signal.snapshot().wake_sequence!=boundary_wake {return false;}
    *state=IdleYieldState::Committed;
    true
}
#[derive(Clone)]
pub struct NativeChatWorkerHandle {
    pub control: WorkerControl,
    status: Arc<Mutex<NativeWorkerStatus>>,
    activity: Arc<Mutex<Option<Arc<NativeActivityStore>>>>,
    reconfigure: Arc<AtomicBool>,
    idle_yield: Arc<Mutex<IdleYieldState>>,
    clock: crate::native_goal_timing::ClockObserver,
    model_observation:Arc<Mutex<Option<Sha256Digest>>>,
}
impl NativeChatWorkerHandle {
    pub(crate) fn model_observation_identity(&self)->Option<Sha256Digest>{self.model_observation.lock().ok().and_then(|v|*v)}
    pub(crate) fn live_work_time(&self)->Option<crate::native_goal_timing::LiveObservation> {
        crate::native_goal_timing::live_observation(&self.clock)
    }
    pub(crate) fn request_idle_yield(&self) {
        let mut state=self.idle_yield.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if *state==IdleYieldState::None {*state=IdleYieldState::Requested;}
        self.control.wake();
    }
    pub(crate) fn idle_yield_committed(&self)->bool {
        *self.idle_yield.lock().unwrap_or_else(std::sync::PoisonError::into_inner)==IdleYieldState::Committed
    }
    /// Queue publication precedes this call. Delivery and commit use the same
    /// short lock, so a racing owner/peer delivery either wakes this actor or
    /// observes committed handoff and retains its normal saved launch intent.
    pub(crate) fn wake_for_delivery(&self)->bool {
        deliver_idle_wake(&self.idle_yield,&self.control)
    }
    pub fn reconfigure_requested(&self) -> bool {
        self.reconfigure.load(Ordering::Acquire)
    }
    pub fn request_reconfigure(&self) {
        self.reconfigure.store(true, Ordering::Release);
        self.control.wake();
    }
    pub fn snapshot(&self) -> NativeWorkerStatus {
        self.status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    pub fn status(&self) -> NativeWorkerStatus {
        self.snapshot()
    }
    pub fn activity(&self) -> Option<Arc<NativeActivityStore>> {
        self.activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}
fn safely_settled_lease(status: &NativeWorkerStatus) -> bool {
    status.error.is_none()
        && matches!(
            status.phase,
            NativeWorkerPhase::Stopped
                | NativeWorkerPhase::ReconfigureReady
                | NativeWorkerPhase::GoalTerminal
        )
        && status
            .checkpoint
            .as_ref()
            .is_some_and(|checkpoint| checkpoint.checkpoint.open_external_handles.is_empty())
}
/// Root metadata/first-request persistence precedes this call. The dispatcher
/// reuses an active chat; a successor opens the SAME Core/bootstrap identities.
pub fn start_native_chat_worker(
    dispatcher: &NativeChatDispatcher,
    config: NativeChatWorkerConfig,
) -> io::Result<NativeChatWorkerHandle> {
    if matches!(
        config.resources.source_discovery,
        SourceDiscoveryBinding::LegacyEnvironment
    ) || matches!(
        config.resources.communication,
        CommunicationBinding::LegacyEnvironment
    ) || config.idle_poll_interval.is_zero()
        || config.idle_poll_interval
            > Duration::from_millis(MAX_NATIVE_WORKER_IDLE_POLL_INTERVAL_MS)
    {
        return Err(io::Error::other(
            "Native worker requires explicit resource bindings and bounded observation cadence",
        ));
    }
    let binding = WorkerBinding {
        host_id: config.chat.host_id.clone(),
        agent_id: config.chat.agent_id.clone(),
        chat_id: config.chat.id.clone(),
        conversation_id: config.chat.conversation_id,
    };
    let status = Arc::new(Mutex::new(NativeWorkerStatus {
        version: 1,
        host_id: binding.host_id.clone(),
        agent_id: binding.agent_id.clone(),
        chat_id: binding.chat_id.clone(),
        conversation_id: binding.conversation_id,
        task_id: None,
        logical_profile_id: config.logical_profile_id,
        core_binding: None,
        phase: NativeWorkerPhase::Preparing,
        last_model_turn: None,
        session_evidence_sha256: None,
        checkpoint: None,
        goal_state: None,
        error: None,
        failure: None,
        observed_at_ms: observed_now_ms(),
        task_success_verdict: false,
        idle_yielded: false,
        agent_lease: None,
        owner_default_admission: None,
        qualification_admission: None,
        thinking_budget: None,
        owner_access: Some(config.owner_access),
    }));
    let shared = status.clone();
    let activity = Arc::new(Mutex::new(None));
    let active = activity.clone();
    let reconfigure = Arc::new(AtomicBool::new(false));
    let reconfigure_worker = reconfigure.clone();
    let idle_yield=Arc::new(Mutex::new(IdleYieldState::None));let idle_yield_worker=idle_yield.clone();
    let clock=Arc::new(Mutex::new(None));
    let clock_worker=clock.clone();
    let model_observation=Arc::new(Mutex::new(None));let model_observation_worker=model_observation.clone();
    let start = dispatcher.start(binding, move |signal| {
        let authority = config.launch_authority.clone();
        let selected_chat = config.execution_chat.clone().unwrap_or_else(||config.chat.clone());
        let mut lease = None;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if signal.cancelled() {
                shared.lock().unwrap_or_else(std::sync::PoisonError::into_inner).phase = NativeWorkerPhase::Stopped;
                return Ok(());
            }
            let _takeover_scope=crate::native_chat_startup::NativeColdTakeoverScope::enter(&config.desktop_state_root,&config.chat)?;
            if let Some(authority) = authority {
                authority.verify_artifact_binding(&config.runtime_manifest,&config.inference_recipe,config.behavior_profile.manifest_sha256)?;
                lease = Some(authority.acquire(&selected_chat, signal.cancelled()).map_err(io::Error::other)?);
                let mut status = shared.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                status.agent_lease = lease.as_ref().and_then(|held| held.registered_receipt().cloned());
                status.owner_default_admission = lease.as_ref().and_then(|held| held.owner_default_receipt().cloned());
                status.qualification_admission = lease.as_ref().and_then(|held| held.qualification_receipt().cloned());
            }
            if let Some(held) = lease.as_ref() {
                held.recheck(&selected_chat, signal.cancelled()).map_err(io::Error::other)?;
            }
            run(config, &signal, &shared, &active, &reconfigure_worker, &idle_yield_worker, lease.as_ref(), clock_worker, model_observation_worker)
        }));
        // Dispatcher marks this thread terminal only AFTER this cleanup. A
        // successor can therefore never lose its same-chat lease to this owner.
        // Ambiguous failures/inference/external handles retain the reservation.
        let cleanup = if matches!(&result, Ok(Ok(())))
            && safely_settled_lease(&shared.lock().unwrap_or_else(std::sync::PoisonError::into_inner)) {
            lease.take().map(|held| held.release_on_terminal()).transpose().map(|_| ()).map_err(io::Error::other)
        } else { Ok(()) };
        let result = match cleanup { Ok(()) => result, Err(error) => Ok(Err(error.into())) };
        match result {
            Ok(Ok(())) => Ok(()),
            result => {
                let error=match result{Ok(Err(error))=>error.to_string(),Err(_)=>"Native worker unwound; exact Core evidence and pending effects are retained for recovery.".into(),Ok(Ok(()))=>unreachable!()};
                let mut s = shared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                s.phase = NativeWorkerPhase::RecoverableFailure;
                s.error = Some(bounded(&error.to_string()));
                s.observed_at_ms = observed_now_ms();
                Err(())
            }
        }
    })?;
    // A reused worker belongs to an earlier handle. Never expose a new fabricated
    // Preparing status in place of its actual state; caller must keep that handle.
    if start.reused {
        return Err(io::Error::other(
            "Native chat already has an active worker; retain its existing handle",
        ));
    }
    Ok(NativeChatWorkerHandle {
        control: start.control,
        status,
        activity,
        reconfigure,
        idle_yield,
        clock,
        model_observation,
    })
}
fn bounded(s: &str) -> String {
    s.chars().take(2048).collect()
}
// A settled tool result may fail, but delivery means the exact model response
// consumed its retained prompt. Failed/cancelled inference never acknowledges.
fn completed_mail_boundary(outcome:local_ai_memory::ModelTurnOutcome,response:bool,settled:bool)->bool {
    outcome==local_ai_memory::ModelTurnOutcome::Completed && response && settled
}
fn acknowledge_completed_mail(step:&crate::platform::CumulativeLocalAgentSessionStepReceipt)->std::result::Result<(),CumulativePlatformError>{
    let turn=&step.step.turn;
    if completed_mail_boundary(turn.terminal.outcome,turn.response.is_some(),turn.settlement.is_some()) {
        crate::communication::acknowledge_completed_context(&turn.queued.compiled_context,&turn.terminal.turn_id.to_string()).map_err(fault)?;
    }
    Ok(())
}
fn fault(e: impl std::fmt::Display) -> CumulativePlatformError {
    CumulativePlatformError::IncompleteAgentWork(bounded(&e.to_string()))
}
fn private_directory(path: &Path) -> io::Result<()> {
    if !path.exists() {
        private_fs::create_directory(path)?;
    }
    let root = Root::open(path)?;
    if !private_fs::is_owner_private(root.path())? {
        return Err(io::Error::other(
            "Native worker private-state custody mismatch",
        ));
    }
    Ok(())
}
/// Rebuildable one-row status; Core checkpoints, session and response evidence
/// remain authoritative. No transcript or substitute task state is stored.
struct StatusStore {
    db: rusqlite::Connection,
    binding: String,
    expected_binding: String,
    clock: Option<crate::native_goal_timing::WorkClock>,
}
type StatusBinding=(String,String,String,ConversationId,Option<TaskId>);
fn status_binding(status:&NativeWorkerStatus)->StatusBinding {
    (status.host_id.clone(),status.agent_id.clone(),status.chat_id.clone(),status.conversation_id,status.task_id)
}
fn chat_status_binding(chat:&ChatRecord)->StatusBinding {
    (chat.host_id.clone(),chat.agent_id.clone(),chat.id.clone(),chat.conversation_id,
        chat.core_binding.as_ref().and_then(|b|b.session.as_ref()).map(|scope|scope.task_id))
}
fn imported_status_relocation(root:&Path,current:&StatusBinding)->Result<Option<crate::service::DeviceRelocation>> {
    let state=root.ancestors().nth(3).ok_or("Imported status state root is absent")?;
    let Some(relocation)=crate::service::read_device_relocation(root,state)? else {return Ok(None)};
    if chat_status_binding(&relocation.destination_chat)!=*current {
        return Err("Imported worker status authorization belongs to another destination/task".into());
    }
    Ok(Some(relocation))
}
/// Optional presentation continuity only; callers must not turn timing errors
/// into model/tool admission gates. The alias comes from signed import authority.
pub(crate) fn validated_clock_alias(root:&Path,current:&str)->Result<Option<String>> {
    let current:StatusBinding=serde_json::from_str(current)?;
    imported_status_relocation(root,&current)?.map(|receipt|serde_json::to_string(&chat_status_binding(&receipt.source_chat)).map_err(Into::into)).transpose()
}
impl StatusStore {
    fn open(root: &Path, status: &NativeWorkerStatus) -> Result<Self> {
        let root = Root::open(root)?;
        let path = root.path().join("native-worker-status.sqlite");
        if !path.exists() {
            let f = root.create_private_child("native-worker-status.sqlite", false)?;
            f.sync_all()?;
        }
        let (f, state) = root.open_read("native-worker-status.sqlite")?;
        if state.links != 1 || !private_fs::is_owner_private(&path)? {
            return Err("Native worker status custody mismatch".into());
        }
        drop(f);
        let db = rusqlite::Connection::open(&path)?;
        db.busy_timeout(Duration::from_secs(10))?;
        db.execute_batch("PRAGMA synchronous=FULL;CREATE TABLE IF NOT EXISTS current(id INTEGER PRIMARY KEY CHECK(id=1),binding TEXT NOT NULL,status TEXT NOT NULL,evidence_sha256 TEXT NOT NULL);")?;
        let binding = serde_json::to_string(&(
            &status.host_id,
            &status.agent_id,
            &status.chat_id,
            status.conversation_id,
            status.task_id,
        ))?;
        let old: Option<String> = db
            .query_row("SELECT binding FROM current WHERE id=1", [], |r| r.get(0))
            .optional()?;
        if let Some(old)=old.as_ref().filter(|old|*old!=&binding) {
            let original:StatusBinding=serde_json::from_str(old)?;
            let relocation=imported_status_relocation(root.path(),&status_binding(status))?
                .ok_or("Native worker retained status belongs to another chat/task")?;
            if original!=chat_status_binding(&relocation.source_chat) {
                return Err("Native worker retained status belongs to another chat/task".into());
            }
        }
        let expected_binding=old.unwrap_or_else(||binding.clone());
        // Timing is owner presentation, never an additional execution gate.
        // Missing/corrupt timing remains unavailable in its read projection.
        let source_clock_binding=validated_clock_alias(root.path(),&binding).ok().flatten();
        let clock = crate::native_goal_timing::WorkClock::open_with_binding_alias(
            root.path(), &binding, source_clock_binding.as_deref(), observed_now_ms()).ok();
        Ok(Self { db, binding, expected_binding, clock })
    }
    fn publish(&self, status: &NativeWorkerStatus, evidence: &EvidenceStore) -> Result<()> {
        let raw = serde_json::to_vec(status)?;
        let proof = evidence.put_bytes(&raw)?;
        let changed=self.db.execute("INSERT INTO current VALUES(1,?,?,?) ON CONFLICT(id) DO UPDATE SET binding=excluded.binding,status=excluded.status,evidence_sha256=excluded.evidence_sha256 WHERE current.binding=excluded.binding OR current.binding=?4",rusqlite::params![self.binding,String::from_utf8(raw)?,proof.sha256.to_string(),self.expected_binding])?;
        if changed!=1 {return Err("Native worker status changed before projection publication".into());}
        if let Some(clock) = &self.clock {
            let _ = clock.observe(
                matches!(
                    status.phase,
                    NativeWorkerPhase::Working | NativeWorkerPhase::Recovering
                ),
                status.observed_at_ms,
            );
        }
        Ok(())
    }
}
use rusqlite::OptionalExtension;

/// A verified saved observation, never proof that its process is still alive.
/// Callers use retained stop/failure states to avoid automatic resubmission.
pub(crate) fn read_retained_status(
    root: &Path,
    evidence: &EvidenceStore,
    chat: &ChatRecord,
) -> Result<Option<NativeWorkerStatus>> {
    let directory = Root::open(root)?;
    let path = directory.path().join("native-worker-status.sqlite");
    if !path.try_exists()? {
        return Ok(None);
    }
    let (_file, stamp) = directory.open_read("native-worker-status.sqlite")?;
    if stamp.links != 1 || !private_fs::is_owner_private(&path)? {
        return Err("Native worker status custody mismatch".into());
    }
    let db = rusqlite::Connection::open_with_flags(
        &path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let row: Option<(String, String)> = db
        .query_row(
            "SELECT status,evidence_sha256 FROM current WHERE id=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((raw, sha)) = row else {
        return Ok(None);
    };
    if raw.len() > 1024 * 1024 || Sha256Digest::hash(raw.as_bytes()).to_string() != sha {
        return Err("Native worker status evidence mismatch".into());
    }
    let digest: Sha256Digest = serde_json::from_value(serde_json::json!(sha))?;
    let proof = evidence.verify(digest)?;
    if evidence.read_verified(digest, proof.bytes, 1024 * 1024)? != raw.as_bytes() {
        return Err("Native worker status evidence changed".into());
    }
    let mut status: NativeWorkerStatus = serde_json::from_str(&raw)?;
    if status.host_id != chat.host_id
        || status.agent_id != chat.agent_id
        || status.chat_id != chat.id
        || status.conversation_id != chat.conversation_id
    {
        let relocation=imported_status_relocation(directory.path(),&chat_status_binding(chat))?
            .ok_or("Native worker status belongs to another chat")?;
        if status_binding(&status)!=chat_status_binding(&relocation.source_chat)
            || status.core_binding!=relocation.source_chat.core_binding
            || chat.target!=relocation.destination_chat.target
            || chat.core_binding!=relocation.destination_chat.core_binding {
            return Err("Native worker status belongs to another chat".into());
        }
        // Return a signed destination view only. The retained snapshot and its
        // immutable evidence remain unchanged until a real new worker publishes.
        status.host_id=chat.host_id.clone();status.agent_id=chat.agent_id.clone();
    }
    Ok(Some(status))
}
fn publish(
    shared: &Arc<Mutex<NativeWorkerStatus>>,
    store: &StatusStore,
    evidence: &EvidenceStore,
    phase: NativeWorkerPhase,
    checkpoint: Option<CumulativeWorkerCheckpointState>,
    session: Option<Sha256Digest>,
    turn: Option<ModelTurnId>,
    goal: Option<GoalState>,
    error: Option<String>,
) -> Result<()> {
    let mut state = shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if state.phase == phase
        && state.checkpoint == checkpoint
        && state.session_evidence_sha256 == session
        && state.last_model_turn == turn
        && state.goal_state == goal
        && state.error == error
    {
        return Ok(());
    }
    state.phase = phase;
    state.checkpoint = checkpoint;
    state.session_evidence_sha256 = session;
    state.last_model_turn = turn;
    state.goal_state = goal;
    state.error = error;
    state.observed_at_ms = observed_now_ms();
    let snapshot = state.clone();
    drop(state);
    store.publish(&snapshot, evidence)
}
fn publish_recovery_status(shared:&Arc<Mutex<NativeWorkerStatus>>,store:&StatusStore,evidence:&EvidenceStore,attempts:u8,error:&str)->Result<()> {
    let snapshot={
        let mut saved=shared.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        saved.failure.as_mut().unwrap().recovery_attempts=attempts;
        saved.phase=NativeWorkerPhase::Recovering;saved.error=Some(bounded(error));saved.observed_at_ms=observed_now_ms();
        saved.clone()
    };
    // Observation/cancellation must not wait for evidence, SQLite or timing I/O.
    store.publish(&snapshot,evidence)
}
fn selected_context(
    config: &NativeChatWorkerConfig,
    base: &DesktopExecutionContext,
) -> Result<DesktopExecutionContext> {
    let skills = match &config.resources.skills {
        NativeWorkerSkills::Disabled => SkillRuntimeBinding::Disabled,
        NativeWorkerSkills::Selected {
            library,
            published,
            alias_root,
            staged,
            extend_instructions,
        } => {
            let drafts = base.paths().root().join("skill-drafts");
            for p in [&drafts, published, alias_root] {
                private_directory(p)?;
            }
            SkillRuntimeBinding::Selected(Arc::new(
                SkillRuntimeResources::select(
                    library,
                    Some(&drafts.canonicalize()?),
                    Some(&published.canonicalize()?),
                    *staged,
                    *extend_instructions,
                )?
                .with_alias_root(&alias_root.canonicalize()?)?,
            ))
        }
    };
    let pref = config
        .chat
        .preferences
        .as_ref()
        .and_then(|p| p.thinking_effort);
    let thinking = if pref.is_some() {
        NativeThinkingPolicy::new(pref, config.resources.thinking_policy.shares())
            .map_err(io::Error::other)?
    } else {
        config.resources.thinking_policy
    };
    let context = base
        .clone()
        .with_skill_resources(skills)
        .with_communication(config.resources.communication.clone())
        .with_catalog_ranking(config.resources.catalog_ranking.clone())
        .with_session_policy(config.resources.session_policy)
        .with_thinking_policy(thinking);
    Ok(context)
}
/// Actual integration diagnostic: construct the same complete tool/runtime
/// resources as the worker, but never attach a model or dispatch any step.
#[cfg(test)]
pub(crate) fn construct_runtime_without_work(config:&NativeChatWorkerConfig)->Result<usize> {
    let boot=local_ai_host::boot_identity::current_boot_identity()?.evidence_bytes();
    let mut chat=NativeChatSession::open(NativeChatOpenRequest{desktop_state_root:&config.desktop_state_root,chat:&config.chat,config_template:&config.platform_config,
        logical_profile_id:config.logical_profile_id,selected_profile:&config.selected_profile,behavior_profile:&config.behavior_profile,owner_access:config.owner_access,
        owner_intent:config.owner_intent,first_message:None,host:NativeHostObservation{execution_host_id:&config.chat.host_id,boot_observation:&boot},now_ms:observed_now_ms(),
        observed_at:&config.project_observed_at,remaining_attempts:config.remaining_attempts,approved_capabilities:&config.approved_capabilities})?;
    let context=selected_context(config,&chat.context)?;
    let manifest=NativeRuntimeManifest::load(&config.runtime_manifest.path,chat.platform.evidence())?;
    let store=match &config.resources.memory{NativeWorkerMemory::Disabled=>None,NativeWorkerMemory::Selected{root,short_references,..}=>Some(crate::persistent_memory::Store::open_with_short_references(root,*short_references)?)};
    let rank=|domain:&str,query:&str,documents:&[Document]|->std::result::Result<Ranking,String>{match &config.resources.memory{
        NativeWorkerMemory::Selected{rank:CatalogRankingBinding::Client(client),..}=>crate::semantic_finder::rank_with_client(client,domain,query,documents),
        _=>Err("No vector ranking selected".into())}};
    let memory=match(&config.resources.memory,store.as_ref()){
        (NativeWorkerMemory::Selected{project,..},Some(store))=>PersistentMemoryBinding::Selected{store,project,rank:&rank},
        (NativeWorkerMemory::Disabled,None)=>PersistentMemoryBinding::Disabled,_=>return Err("Selected owner memory binding missing".into())};
    let vault=config.vault.opening(chat.platform.credential_vault_path()?.exists()).map_err(io::Error::other)?;
    let count=crate::native_runtime_runner::with_native_runtime(&mut chat.platform,&manifest,
        NativeRuntimeProfileRequest{context:&context,owner_access:config.owner_access,model_session_id:SessionId::from_uuid(config.chat.conversation_id.as_uuid()),
            selected_profile:&config.selected_profile,behavior_profile:&config.behavior_profile,assembled_at_ms:observed_now_ms(),project_observed_at:&config.project_observed_at},
        memory,config.resources.source_discovery.clone(),vault,|runtime,_control|{assert_eq!(runtime.catalog().receipt().family_tools.len(),crate::runtime_catalog::REQUIRED_FAMILIES.len(),"all accepted runtime capability families stay connected");Ok(runtime.catalog().receipt().tool_count)})?;
    Ok(count)
}
/// Empty/tool/metadata-only/cancelled/output-limit frames never finish an owner
/// request. This is observation of an actual settled response, not a verdict.
fn ordinary_reply(response: &ModelResponse) -> bool {
    response.message.role == ModelRole::Assistant
        && response.finish_reason == FinishReason::Stop
        && response.message.tool_calls.is_empty()
        && response.incomplete_tool_calls.is_empty()
        && parse_action_meta(&response.message)
            .ok()
            .flatten()
            .is_none()
        && response
            .message
            .content
            .iter()
            .any(|p| matches!(p,ContentPart::Text(s)if !s.trim().is_empty()))
}
fn effective_thinking(
    base: NativeThinkingPolicy,
    active: Option<&AdmittedFollowup>,
) -> Result<NativeThinkingPolicy> {
    match active.and_then(|a| a.prepared.thinking_effort.as_ref()) {
        None => Ok(base),
        Some(raw) => {
            let choice: OwnerThinkingEffort =
                serde_json::from_value(serde_json::Value::String(raw.clone()))?;
            Ok(NativeThinkingPolicy::new(Some(choice), base.shares()).map_err(io::Error::other)?)
        }
    }
}
#[derive(Debug)]
enum LoopExit {
    Stopped,
    Rollover,
    Reconfigure,
    NeedsReconciliation(String),
}
fn run(
    mut config: NativeChatWorkerConfig,
    signal: &WorkerControl,
    shared: &Arc<Mutex<NativeWorkerStatus>>,
    activity_shared: &Arc<Mutex<Option<Arc<NativeActivityStore>>>>,
    reconfigure: &Arc<AtomicBool>,
    idle_yield: &Arc<Mutex<IdleYieldState>>,
    agent_lease: Option<&crate::native_launch_authority::NativeLaunchLease>,
    clock_observer: crate::native_goal_timing::ClockObserver,
    model_observation:Arc<Mutex<Option<Sha256Digest>>>,
) -> Result<()> {
    if config.chat.core_binding.is_some() {
        let root = config
            .desktop_state_root
            .join("tool-runtime/chats")
            .join(config.chat.conversation_id.to_string());
        // Owner ingress publishes before newer FIFO acceptance. Direct
        // team/access restart may bypass ingress, including an accepted Save
        // interrupted before its first Core goal commit.
        crate::owner_intent::publish_pending_goal_edit(&root.join("core"), &root, &config.chat)?;
        if crate::owner_intent::retained_goal_authorization(&root.join("core"), &config.chat)? {
            config.owner_intent = DesktopOwnerIntent::DurableOwner;
        } else if config.owner_intent == DesktopOwnerIntent::Ordinary
            && crate::native_prompt_inbox::first_eligible_owner_prompt(
                &config.queue_database,
                &root,
                &config.chat,
            )?
            .is_some_and(|first| first.durable_authorized)
        {
            // The original explicit owner authorization is retained evidence;
            // absence of first_message on recovery does not turn it ordinary.
            config.owner_intent = DesktopOwnerIntent::DurableOwner;
        }
    }
    if let (Some(initial), Some(first)) = (&config.initial_client_request_id, &config.first_message)
    {
        let chat_root = config
            .desktop_state_root
            .join("tool-runtime/chats")
            .join(config.chat.conversation_id.to_string());
        crate::native_prompt_inbox::claim_initial_before_bootstrap(
            &config.queue_database,
            &chat_root,
            &config.chat,
            initial,
            first,
        )?;
    }
    let boot = local_ai_host::boot_identity::current_boot_identity()?.evidence_bytes();
    let mut reopening = false;
    let mut rollover = false;
    let mut orphan_recovery_attempted = false;
    loop {
        if let Some(held) = agent_lease {
            held.recheck(
                config.execution_chat.as_ref().unwrap_or(&config.chat),
                signal.cancelled(),
            )
            .map_err(io::Error::other)?;
        }
        let mut chat = NativeChatSession::open(NativeChatOpenRequest {
            desktop_state_root: &config.desktop_state_root,
            chat: &config.chat,
            config_template: &config.platform_config,
            logical_profile_id: config.logical_profile_id,
            selected_profile: &config.selected_profile,
            behavior_profile: &config.behavior_profile,
            owner_access: config.owner_access,
            owner_intent: config.owner_intent,
            first_message: if reopening {
                None
            } else {
                config.first_message.as_ref()
            },
            host: NativeHostObservation {
                execution_host_id: &config.chat.host_id,
                boot_observation: &boot,
            },
            now_ms: observed_now_ms(),
            observed_at: &config.project_observed_at,
            remaining_attempts: config.remaining_attempts,
            approved_capabilities: &config.approved_capabilities,
        })?;
        {
            let mut s = shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            s.task_id = Some(chat.context.session().task_id);
            s.core_binding = Some(CoreBinding {
                conversation_id: config.chat.conversation_id,
                source_project_id: config.chat.target.source_project_id(),
                session: Some(chat.context.session().clone()),
            });
        }
        let initial_status = shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let state = StatusStore::open(chat.context.paths().root(), &initial_status)?;
        if let Some(clock)=&state.clock {clock.attach(clock_observer.clone());}
        let mut inherited_recovery_attempts=0;
        if let Ok(Some(previous)) = read_retained_status(
            chat.context.paths().root(),
            chat.platform.evidence(),
            &config.chat,
        ) {
            let mut saved=shared.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            saved.thinking_budget = previous.thinking_budget;
            inherited_recovery_attempts=previous.failure.as_ref().map_or(0,|failure|
                if failure.retry_available() {failure.recovery_attempts.saturating_add(1)} else {failure.recovery_attempts});
            // A prior read-only cause must never relabel a new constructor or
            // dependency failure. Carry only its bounded attempt count.
            saved.failure=None;
        }
        let activity = Arc::new(NativeActivityStore::open(
            chat.context.paths().root(),
            ActivityScope {
                host_id: config.chat.host_id.clone(),
                agent_id: config.chat.agent_id.clone(),
                conversation_id: config.chat.conversation_id,
                session_id: SessionId::from_uuid(config.chat.conversation_id.as_uuid()),
                task_id: chat.context.session().task_id,
                workbench_id: chat.context.session().workbench_id,
            },
            chat.platform.evidence(),
        )?);
        *activity_shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(activity.clone());
        let _activity = activity.enter();
        let checkpoint = match &chat.lease {
            NativeLeaseReadiness::Ready { lease, checkpoint } => {
                Some(CumulativeWorkerCheckpointState {
                    lease_head: lease.clone(),
                    checkpoint: checkpoint.clone(),
                })
            }
            NativeLeaseReadiness::Reconciliation {
                lease, checkpoint, ..
            } => checkpoint
                .as_ref()
                .map(|c| CumulativeWorkerCheckpointState {
                    lease_head: lease.clone(),
                    checkpoint: c.clone(),
                }),
        };
        publish(
            shared,
            &state,
            chat.platform.evidence(),
            NativeWorkerPhase::Preparing,
            checkpoint,
            None,
            None,
            None,
            None,
        )?;
        // Runtime/profile verification has no model/tool execution effect. A
        // restart must observe retained handles before claiming a new episode.
        // Reuse this same verified manifest for the later full foreground.
        let context = selected_context(&config, &chat.context)?;
        let evidence = chat.platform.evidence().clone();
        let manifest = NativeRuntimeManifest::load(&config.runtime_manifest.path, &evidence)?;
        if manifest.evidence_sha256 != config.runtime_manifest.sha256 {
            return Err("Native worker complete runtime manifest pin changed".into());
        }
        let reconcile = match &chat.lease {
            NativeLeaseReadiness::Reconciliation { lease, .. } => Some(lease.lease_id),
            NativeLeaseReadiness::Ready { lease, .. } if rollover => Some(lease.lease_id),
            _ => None,
        };
        let recipe = NativeInferenceRecipe::load(&config.inference_recipe, &evidence)?;
        recipe.verify_runtime_manifest(&manifest)?;
        if config
            .chat
            .model
            .as_ref()
            .is_some_and(|saved| saved.context_tokens != recipe.recipe().profile.context_size)
        {
            return Err("Saved chat context differs from the selected inference recipe".into());
        }

        let template = recipe.recipe().generation.clone();
        let profile = recipe.recipe().profile.clone();
        let turn = LlamaCppTurnMetadata {
            kind: match config.owner_intent {
                DesktopOwnerIntent::Ordinary => LlamaCppTurnKind::Ordinary,
                DesktopOwnerIntent::DurableOwner => LlamaCppTurnKind::DurableOwner,
            },
            initial_message: LlamaCppInitialMessage::Chat,
            protocol: recipe.recipe().adapter.protocol,
            llama_cpp_slot: recipe.recipe().adapter.llama_cpp_slot,
        };
        let input = recipe.prepare(&context, &evidence, signal.cancellation(), turn)?;
        let mut model = NativeModelSession::attach(input, &evidence)?;
        let observation=activity.observe_model_binding(model.configuration_evidence_sha256(),model.observation_profile());
        *model_observation.lock().unwrap_or_else(std::sync::PoisonError::into_inner)=observation;
        let started = chat.intake.start.start.goal.created_at_ms;
        let inbox = NativePromptInbox::open(
            &config.queue_database,
            context.paths().root(),
            &config.chat,
            context.session().task_id,
            &config.owner_iana_zone,
            started,
        )?;
        if let Some(initial) = &config.initial_client_request_id {
            inbox.acknowledge_initial(initial, &chat.intake)?;
        }
        let memory = match &config.resources.memory {
            NativeWorkerMemory::Disabled => None,
            NativeWorkerMemory::Selected {
                root,
                short_references,
                ..
            } => Some(crate::persistent_memory::Store::open_with_short_references(
                root,
                *short_references,
            )?),
        };
        let ranker = |domain: &str,
                      query: &str,
                      documents: &[Document]|
         -> std::result::Result<Ranking, String> {
            match &config.resources.memory{
                NativeWorkerMemory::Selected{rank:CatalogRankingBinding::Client(client),..}=>crate::semantic_finder::rank_with_client(client,domain,query,documents),
                NativeWorkerMemory::Selected{rank:CatalogRankingBinding::Disabled,..}=>Err("Owner memory vector ranking is explicitly disabled; retain the existing keyword path.".into()),
                NativeWorkerMemory::Disabled=>Err("Owner memory is explicitly disabled for this worker.".into()),
            }
        };
        let binding = match (&config.resources.memory, memory.as_ref()) {
            (NativeWorkerMemory::Selected { project, .. }, Some(store)) => {
                PersistentMemoryBinding::Selected {
                    store,
                    project,
                    rank: &ranker,
                }
            }
            (NativeWorkerMemory::Disabled, None) => PersistentMemoryBinding::Disabled,
            _ => {
                return Err(
                    "Selected owner memory did not produce its exact runtime binding".into(),
                );
            }
        };
        if let Some(lease) = reconcile {
            // Recover the old completed response under its original episode
            // before takeover. A backend update must not strand a prepared
            // tool call behind the pending-turn/resource-owner interlock.
            let recovery_vault = config.vault.opening(
                chat.platform.credential_vault_path()?.exists(),
            ).map_err(io::Error::other)?;
            let orphan_settled = with_native_foreground(
                &mut chat.platform, &manifest,
                NativeRuntimeProfileRequest {
                    context: &context, owner_access: config.owner_access,
                    model_session_id: SessionId::from_uuid(config.chat.conversation_id.as_uuid()),
                    selected_profile: &config.selected_profile,
                    behavior_profile: &config.behavior_profile,
                    assembled_at_ms: observed_now_ms(),
                    project_observed_at: &config.project_observed_at,
                }, binding, config.resources.source_discovery.clone(),
                recovery_vault, &mut model, signal,
                |foreground| {
                    if let Some(step)=foreground.recover_completed_pending_turn()? {
                        acknowledge_completed_mail(&step)?;
                        return settled_orphaned_attachment(&step,&evidence);
                    }
                    Ok(false)
                },
            )?;
            if orphan_settled && !orphan_recovery_attempted && !signal.cancelled() {
                // The recovery detached only this interrupted attachment. Drop
                // its managers/Core lock and reopen before normal lease handoff.
                orphan_recovery_attempted=true;
                reopening=true;
                rollover=true;
                continue;
            }
            let explicit = if rollover { &[][..] } else { config.takeover_reconciliation.as_slice() };
            let head = chat.platform.memory().worker_lease_head(
                context.session().task_id, WorkerLane::Background)?;
            let retained_checkpoint = head.last_checkpoint_id
                .map(|id| chat.platform.memory().worker_checkpoint_record(id)).transpose()?;
            let checkpoint = retained_checkpoint.as_ref();
            let reports = if explicit.is_empty() && checkpoint.is_some_and(|c| !c.open_external_handles.is_empty()) {
                let profiles=manifest.build(NativeRuntimeProfileRequest {context:&context,owner_access:config.owner_access,
                    model_session_id:SessionId::from_uuid(config.chat.conversation_id.as_uuid()),selected_profile:&config.selected_profile,
                    behavior_profile:&config.behavior_profile,assembled_at_ms:observed_now_ms(),project_observed_at:&config.project_observed_at},&evidence)?;
                handle_recovery::observe(&chat.platform,&context,&profiles.tools,checkpoint.unwrap(),observed_now_ms())?
            } else { explicit.to_vec() };
            let next = chat.reconcile_worker_episode(
                lease,
                NativeHostObservation {
                    execution_host_id: &config.chat.host_id,
                    boot_observation: &boot,
                },
                &reports,
                observed_now_ms(),
            )?;
            if let NativeLeaseReadiness::Reconciliation { reason, .. } = next {
                let current = shared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                publish(
                    shared,
                    &state,
                    chat.platform.evidence(),
                    NativeWorkerPhase::NeedsReconciliation,
                    current.checkpoint,
                    None,
                    None,
                    None,
                    Some(reason),
                )?;
                return Ok(());
            }
        }
        let vault = config
            .vault
            .opening(
                chat.platform.credential_vault_path()?.exists(),
            )
            .map_err(io::Error::other)?;
        let result = with_native_foreground(
            &mut chat.platform,
            &manifest,
            NativeRuntimeProfileRequest {
                context: &context,
                owner_access: config.owner_access,
                model_session_id: SessionId::from_uuid(config.chat.conversation_id.as_uuid()),
                selected_profile: &config.selected_profile,
                behavior_profile: &config.behavior_profile,
                assembled_at_ms: observed_now_ms(),
                project_observed_at: &config.project_observed_at,
            },
            binding,
            config.resources.source_discovery.clone(),
            vault,
            &mut model,
            signal,
            |foreground| {
                worker_loop(
                    foreground,
                    signal,
                    &config,
                    &inbox,
                    &template,
                    &profile,
                    &chat.initial_continuation,
                    chat.initial_continuation_evidence_sha256,
                    started,
                    &context,
                    &evidence,
                    &state,
                    shared,
                    reconfigure,
                    idle_yield,
                    inherited_recovery_attempts,
                    &mut orphan_recovery_attempted,
                )
            },
        );
        match result {
            Err(e) => {
                let snapshot = shared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                publish(
                    shared,
                    &state,
                    &evidence,
                    NativeWorkerPhase::RecoverableFailure,
                    snapshot.checkpoint,
                    snapshot.session_evidence_sha256,
                    snapshot.last_model_turn,
                    snapshot.goal_state,
                    Some(bounded(&e.to_string())),
                )?;
                return Err(e.into());
            }
            Ok(LoopExit::Reconfigure) => {
                let s = shared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                publish(
                    shared,
                    &state,
                    &evidence,
                    NativeWorkerPhase::ReconfigureReady,
                    s.checkpoint,
                    s.session_evidence_sha256,
                    s.last_model_turn,
                    s.goal_state,
                    None,
                )?;
                return Ok(());
            }
            Ok(LoopExit::Stopped) => {
                let s = shared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                publish(
                    shared,
                    &state,
                    &evidence,
                    NativeWorkerPhase::Stopped,
                    s.checkpoint,
                    s.session_evidence_sha256,
                    s.last_model_turn,
                    s.goal_state,
                    None,
                )?;
                return Ok(());
            }
            Ok(LoopExit::NeedsReconciliation(reason)) => {
                let s = shared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                publish(
                    shared,
                    &state,
                    &evidence,
                    NativeWorkerPhase::NeedsReconciliation,
                    s.checkpoint,
                    s.session_evidence_sha256,
                    s.last_model_turn,
                    s.goal_state,
                    Some(reason),
                )?;
                return Ok(());
            }
            Ok(LoopExit::Rollover) => {
                // Drop managers and this Core lock, then reconstruct the exact
                // current workbench/plan before changing its resource episode.
                reopening = true;
                rollover = true;
            }
        }
    }
}
#[allow(clippy::too_many_arguments)]
fn worker_loop(
    fg: &mut NativeForeground<'_, '_, '_, '_>,
    signal: &WorkerControl,
    config: &NativeChatWorkerConfig,
    inbox: &NativePromptInbox,
    template: &crate::native_inference_recipe::NativeGenerationTemplate,
    profile: &local_ai_model::LlamaCppServerProfile,
    initial: &str,
    initial_sha: Sha256Digest,
    started: i64,
    context: &DesktopExecutionContext,
    evidence: &EvidenceStore,
    state: &StatusStore,
    shared: &Arc<Mutex<NativeWorkerStatus>>,
    reconfigure: &Arc<AtomicBool>,
    idle_yield: &Arc<Mutex<IdleYieldState>>,
    initial_recovery_attempts: u8,
    orphan_recovery_attempted: &mut bool,
) -> std::result::Result<LoopExit, CumulativePlatformError> {
    let mut last_renew = observed_now_ms();
    let mut read_only_recovery_attempts=initial_recovery_attempts;
    // Immutable Core head identities invalidate this small observation cache.
    // An idle owner window must not rehash a large retained reply every poll.
    let mut verified_head: Option<Option<Sha256Digest>> = None;
    let mut last_response: Option<(ModelTurnId, ModelResponse)> = None;
    let mut last_owner_selection: Option<Sha256Digest> = None;

    let base_thinking = context
        .thinking_policy()
        .ok_or_else(|| fault("missing actual native thinking selection"))?;
    loop {
        let boundary_wake=signal.snapshot().wake_sequence;
        let current = fg.control().current_agent_session()?;
        if let Some(actual) = &current {
            let mut snapshot = shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(binding) = snapshot.core_binding.as_mut() {
                binding.session = Some(actual.record.scope.clone());
            }
        }

        let pending = current
            .as_ref()
            .is_some_and(|s| s.record.pending_turn.is_some());
        let cp = fg
            .control()
            .current_worker_checkpoint(WorkerLane::Background)?;
        let session_sha = current.as_ref().map(|s| s.evidence_sha256);
        let last_turn = current
            .as_ref()
            .and_then(|s| s.record.last_step.as_ref().map(|s| s.model_turn_id()));
        // Stop/reconfigure can return before the normal progress publication.
        // Terminal cleanup must see this actual boundary's handle inventory,
        // rather than an earlier status projection that may predate a tool.
        {
            let mut snapshot = shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            snapshot.checkpoint = Some(cp.clone());
            snapshot.session_evidence_sha256 = session_sha;
            snapshot.last_model_turn = last_turn;
            // A later queue/dependency failure must not inherit a previous
            // iteration's read-only error classification. The retry budget is
            // held separately and a new proof is captured only at fg.step.
            snapshot.failure = None;
        }
        if signal.cancelled() {
            return Ok(if pending {
                LoopExit::NeedsReconciliation("Owner stop preserved an unresolved retained inference; no new request was dispatched.".into())
            } else {
                LoopExit::Stopped
            });
        }
        // Startup/session admission owns the registry check. Running turns use
        // explicit owner Stop/reconfigure signals, not a repeated SQLite read.
        if !pending && reconfigure.load(Ordering::Acquire) {
            return Ok(LoopExit::Reconfigure);
        }
        if !pending && observed_now_ms().saturating_add(60_000) >= cp.lease_head.hard_deadline_at_ms
        {
            // The outer rollover path independently reobserves every retained
            // handle and adopts only exact live ownership. Do not stop a
            // legitimate long-running job merely because the episode expires.
            return Ok(LoopExit::Rollover);
        }
        if !pending && verified_head != Some(session_sha) {
            last_response = fg.control().current_agent_session_last_response()?;
            last_owner_selection = if last_response.is_some() {
                fg.control().current_agent_session_last_owner_followup()?
            } else {
                None
            };
            verified_head = Some(session_sha);
        }
        let mut queue_warning = None;
        // Recovery owns its retained request before any new owner/peer delivery.
        if !pending {
            if let Some((turn, response)) = last_response.as_ref() {
                if ordinary_reply(response) {
                    if let Some(active) = inbox.latest_unanswered().map_err(fault)? {
                        if last_owner_selection == Some(active.receipt.evidence_sha256) {
                            inbox
                                .mark_answered(&active, *turn, response)
                                .map_err(fault)?;
                        }
                    }
                }
            }
            let prepared = match inbox.poll_boundary() {
                Ok(value) => value,
                Err(crate::native_prompt_inbox::PromptInboxError::AttachmentsNotReady) => {
                    queue_warning=Some("Queued attachments are awaiting their retained resolver; this request was not admitted.".into());
                    None
                }
                Err(crate::native_prompt_inbox::PromptInboxError::MissingAcceptance) => {
                    queue_warning=Some("This legacy queued request has no retained acceptance time; it remains unadmitted and editable.".into());
                    None
                }
                Err(error) => return Err(fault(error)),
            };
            if let Some(prepared) = prepared {
                let receipt = fg.control().ingest_owner_followup(&prepared.request)?;
                fg.control().classify_owner_followup(&OwnerFollowupClassificationRequest{idempotency_key:prepared.request.idempotency_key,expected_followup_evidence_sha256:receipt.evidence_sha256,kind:OwnerFollowupDispositionKind::AnswerOnly,rationale:"Owner-authenticated ordinary chat continuation; existing goal/plan authority is unchanged.".into(),classified_at_ms:prepared.request.received_at_ms.saturating_add(1)})?;
                fg.control().reopen_desktop_completion(
                    receipt.followup.request_sha256,
                    receipt.evidence_sha256,
                    observed_now_ms(),
                )?;
                inbox
                    .acknowledge_admitted(&prepared, &receipt)
                    .map_err(fault)?;
            }
            fg.control().prepare_communication(observed_now_ms())?;
        }
        let active = inbox.latest_unanswered().map_err(fault)?;
        let foreground = active
            .as_ref()
            .map(|a| {
                fg.control()
                    .owner_conversation_preempts_goal(a.prepared.request.received_at_ms)
            })
            .transpose()?
            .unwrap_or(false);
        if config.owner_intent == DesktopOwnerIntent::DurableOwner
            && fg.control().current_durable_goal()?.is_none()
        {
            fg.control().initialize_owner_task_goal(observed_now_ms())?;
        }
        let directive = fg
            .control()
            .poll_durable_goal(observed_now_ms(), foreground)?;
        let goal = match &directive {
            GoalRunDirective::Idle { goal } => Some(goal.state),
            GoalRunDirective::Run { goal, .. } | GoalRunDirective::Foreground { goal } => {
                goal.as_ref().map(|g| g.state)
            }
        };
        let already_replied = !pending
            && last_response
                .as_ref()
                .is_some_and(|(_, r)| ordinary_reply(r));
        let peer = crate::communication::has_pending();
        let idle_goal = matches!(directive, GoalRunDirective::Idle { .. });
        let ordinary_wait = config.owner_intent == DesktopOwnerIntent::Ordinary
            && already_replied
            && active.is_none()
            && !peer;
        let completion_wait = !pending
            && current
                .as_ref()
                .and_then(|s| s.record.last_step.as_ref())
                .is_some_and(|s| s.proposes_completion())
            && !foreground
            && !peer;
        if !pending && (idle_goal || ordinary_wait || completion_wait) {
            // Never yield before processing the current boundary's owner/peer
            // work. A racing delivery cancels request1 or observes committed2
            // and retains an automatic launch intent for the same saved FIFO.
            if active.is_none() && !peer && commit_idle_yield(idle_yield,signal,boundary_wake) {
                shared.lock().unwrap_or_else(std::sync::PoisonError::into_inner).idle_yielded=true;
                return Ok(LoopExit::Reconfigure);
            }
            let phase = if matches!(goal, Some(GoalState::Completed | GoalState::Cancelled)) {
                NativeWorkerPhase::GoalTerminal
            } else if idle_goal {
                NativeWorkerPhase::WaitingGoal
            } else {
                NativeWorkerPhase::WaitingOwner
            };
            publish(
                shared,
                state,
                evidence,
                phase,
                Some(cp),
                session_sha,
                last_turn,
                goal,
                queue_warning.clone(),
            )
            .map_err(fault)?;
            let now = observed_now_ms();
            if now.saturating_sub(last_renew) >= 60_000 {
                fg.renew_worker(now)?;
                last_renew = now;
            }
            let wake = signal.snapshot().wake_sequence;
            signal.wait_for_wake(wake, config.idle_poll_interval);
            continue;
        }
        let (boundary_policy, budget) = crate::native_thinking_policy::policy_at_boundary(
            base_thinking,
            &config.desktop_state_root,
            &config.chat.host_id,
            pending,
        )
        .map_err(fault)?;
        let thinking = effective_thinking(boundary_policy, active.as_ref()).map_err(fault)?;
        if !pending {
            use crate::native_thinking_policy::NativeThinkingBudgetSelection;
            shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .thinking_budget = Some(match &budget {
                Some(budget) => NativeThinkingBudgetSelection::saved(budget, thinking),
                None => NativeThinkingBudgetSelection::profile(thinking),
            });
        }
        publish(
            shared,
            state,
            evidence,
            if pending {
                NativeWorkerPhase::Recovering
            } else {
                NativeWorkerPhase::Working
            },
            Some(cp.clone()),
            session_sha,
            last_turn,
            goal,
            queue_warning.clone(),
        )
        .map_err(fault)?;
        let mut additional = inbox.attachment_context_items().map_err(fault)?;
        if let Some(a) = &active {
            additional.push(a.context_item());
        }
        let policy = template
            .bind(
                profile,
                NativeGenerationSessionInput {
                    initial_continuation: initial.into(),
                    initial_continuation_evidence_sha256: initial_sha,
                    owner_iana_zone: config.owner_iana_zone.clone(),
                    session_started_at_ms: started,
                    previous_owner_interaction_at_ms: active
                        .as_ref()
                        .map(|a| a.prepared.request.received_at_ms),
                    additional_items: additional,
                    required_tool_call: None,
                },
            )
            .map_err(fault)?;
        if !pending && reconfigure.load(Ordering::Acquire) {
            return Ok(LoopExit::Reconfigure);
        }
        let _thinking = crate::native_thinking_policy::enter(Some(thinking));
        let before=recovery::SettledBoundary {session_sha256:session_sha,last_model_turn:last_turn,checkpoint_sha256:cp.checkpoint.integrity_sha256};
        let step=match fg.step(&policy) {
            Ok(step)=>{read_only_recovery_attempts=0;shared.lock().unwrap_or_else(std::sync::PoisonError::into_inner).failure=None;step},
            Err(error)=>{
                // Observe actual durable state after the error. A stale UI
                // projection cannot prove a request/action was never launched.
                let actual=fg.control().current_agent_session();
                let checkpoint=fg.control().current_worker_checkpoint(WorkerLane::Background);
                if let (Ok(actual),Ok(checkpoint))=(actual,checkpoint) {
                    let after=recovery::SettledBoundary {session_sha256:actual.as_ref().map(|s|s.evidence_sha256),
                        last_model_turn:actual.as_ref().and_then(|s|s.record.last_step.as_ref().map(|s|s.model_turn_id())),
                        checkpoint_sha256:checkpoint.checkpoint.integrity_sha256};
                    let pending=actual.as_ref().is_some_and(|s|s.record.pending_turn.is_some());
                    let failure=recovery::classify(&error,&before,&after,pending,read_only_recovery_attempts);
                    if signal.cancelled() && failure.is_some() {
                        shared.lock().unwrap_or_else(std::sync::PoisonError::into_inner).failure=None;
                        return Ok(LoopExit::Stopped);
                    }
                    let retry=failure.as_ref().is_some_and(|f|f.retry_available())&&!signal.cancelled();
                    {
                        let mut saved=shared.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                        saved.checkpoint=Some(checkpoint);saved.session_evidence_sha256=after.session_sha256;
                        saved.last_model_turn=after.last_model_turn;saved.failure=failure;
                    }
                    if retry {
                        read_only_recovery_attempts+=1;
                        publish_recovery_status(shared,state,evidence,read_only_recovery_attempts,&error.to_string()).map_err(fault)?;
                        let wake=signal.snapshot().wake_sequence;
                        signal.wait_for_wake(wake,Duration::from_secs(1));
                        continue;
                    }
                }
                return Err(error);
            }
        };
        match step {
            None => return Ok(LoopExit::Stopped),
            Some(step) => {
                acknowledge_completed_mail(&step)?;
                publish(
                    shared,
                    state,
                    evidence,
                    NativeWorkerPhase::Working,
                    Some(
                        fg.control()
                            .current_worker_checkpoint(WorkerLane::Background)?,
                    ),
                    Some(step.session_evidence_sha256),
                    step.session.last_step.as_ref().map(|s| s.model_turn_id()),
                    goal,
                    None,
                )
                .map_err(fault)?;
                if let crate::platform::CumulativeLocalAgentStepOutcome::ModelTerminal {
                    outcome,
                    ..
                } = &step.step.outcome
                {
                    if signal.cancelled() {
                        return Ok(LoopExit::Stopped);
                    }
                    // The exact interrupted request has already been settled by
                    // Core. Reopen the attachment once; never resubmit its request
                    // or interpret the retained partial stream as a tool call.
                    if !*orphan_recovery_attempted && settled_orphaned_attachment(&step,evidence)? {
                        *orphan_recovery_attempted=true;
                        return Ok(LoopExit::Rollover);
                    }
                    return Ok(LoopExit::NeedsReconciliation(format!(
                        "The retained model turn ended with {outcome:?}; reconcile its exact evidence before continuing"
                    )));
                }
            }
        }
    }
}

fn settled_orphaned_attachment(step:&crate::platform::CumulativeLocalAgentSessionStepReceipt,
    evidence:&EvidenceStore)->std::result::Result<bool,CumulativePlatformError> {
    if !step.replayed_pending_turn || step.session.pending_turn.is_some()
        || !matches!(step.step.outcome,crate::platform::CumulativeLocalAgentStepOutcome::ModelTerminal {
            outcome:local_ai_memory::ModelTurnOutcome::Failed,..}) {return Ok(false);}
    let Some(sha)=step.step.turn.terminal.failure_evidence_sha256 else{return Ok(false)};
    let receipt=evidence.verify(sha).map_err(fault)?;
    let bytes=evidence.read_verified(sha,receipt.bytes,1024*1024).map_err(fault)?;
    let failure:serde_json::Value=serde_json::from_slice(&bytes).map_err(fault)?;
    Ok(orphaned_attachment_failure(&failure,step.step.turn.terminal.execution_id,
        step.step.turn.terminal.request_id))
}

fn orphaned_attachment_failure(value:&serde_json::Value,execution_id:local_ai_core::JobId,
    request_id:local_ai_core::MessageId)->bool {
    value["schema"]=="local-ai.attached-model-failure.v1"
        && value["disposition"]=="dispatched_outcome_unknown"
        && value["original_request_replayed"]==false
        && value["execution_id"]==serde_json::json!(execution_id)
        && value["request_id"]==serde_json::json!(request_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use local_ai_core::{
        EgressPolicy, IncompleteToolCall, InferenceMode, Locality, MessageId, ModelIdentity,
        ModelMessage, TokenUsage, ToolCallProposal,
    };
    #[test]
    fn orphan_rollover_requires_the_exact_settled_request_failure() {
        let execution=local_ai_core::JobId::new();
        let request=MessageId::new();
        let mut failure=serde_json::json!({"schema":"local-ai.attached-model-failure.v1",
            "disposition":"dispatched_outcome_unknown","original_request_replayed":false,
            "execution_id":execution,"request_id":request});
        assert!(orphaned_attachment_failure(&failure,execution,request));
        assert!(!orphaned_attachment_failure(&failure,local_ai_core::JobId::new(),request));
        assert!(!orphaned_attachment_failure(&failure,execution,MessageId::new()));
        failure["disposition"]=serde_json::json!("transport_failure");
        assert!(!orphaned_attachment_failure(&failure,execution,request));
    }
    #[test]
    fn mail_delivery_requires_a_completed_response_and_durable_settlement(){
        use local_ai_memory::ModelTurnOutcome;
        assert!(completed_mail_boundary(ModelTurnOutcome::Completed,true,true));
        assert!(!completed_mail_boundary(ModelTurnOutcome::Completed,false,true));
        assert!(!completed_mail_boundary(ModelTurnOutcome::Completed,true,false));
        for outcome in [ModelTurnOutcome::Failed,ModelTurnOutcome::Cancelled,ModelTurnOutcome::TimedOut,ModelTurnOutcome::Quarantined] {
            assert!(!completed_mail_boundary(outcome,true,true));
        }
    }
    fn response() -> ModelResponse {
        ModelResponse {
            request_id: MessageId::new(),
            model: ModelIdentity {
                model: "synthetic/worker-predicate-unit".into(),
                model_revision: "fixture".into(),
                artifact_sha256: Sha256Digest::hash(b"no real model"),
                quantization: "synthetic".into(),
                runtime: "fixture".into(),
                runtime_revision: "fixture".into(),
                hardware_profile: "no GPU".into(),
                inference_mode: InferenceMode::Resident,
                locality: Locality::SameMachine,
                egress_policy: EgressPolicy::Offline,
                multimodal_enabled: false,
            },
            message: ModelMessage {
                role: ModelRole::Assistant,
                content: vec![ContentPart::Text("The requested answer is ready.".into())],
                reasoning_content: None,
                tool_calls: vec![],
            },
            usage: TokenUsage {
                input_tokens: 1,
                output_tokens: 1,
            },
            finish_reason: FinishReason::Stop,
            incomplete_tool_calls: vec![],
            retained_reasoning_sha256: None,
        }
    }
    #[test]
    fn owner_reply_boundary_rejects_tool_metadata_output_limit_and_incomplete_frames() {
        let r = response();
        assert!(ordinary_reply(&r));
        let mut tool = r.clone();
        tool.message.tool_calls.push(ToolCallProposal {
            call_id: MessageId::new(),
            name: "file.read".into(),
            arguments: serde_json::json!({"path":"owner.txt"}),
        });
        assert!(!ordinary_reply(&tool));
        let mut note = r.clone();
        note.message.content = vec![ContentPart::Text(
            r#"{"active_note":{"op":"replace","text":"Continue checking the actual evidence."}}"#
                .into(),
        )];
        assert!(!ordinary_reply(&note));
        for reason in [
            FinishReason::OutputLimit,
            FinishReason::Cancelled,
            FinishReason::RuntimeError,
        ] {
            let mut limited = r.clone();
            limited.finish_reason = reason;
            assert!(!ordinary_reply(&limited));
        }
        let mut incomplete = r.clone();
        incomplete.incomplete_tool_calls.push(IncompleteToolCall {
            call_id: MessageId::new(),
            name: "file.write".into(),
            arguments_sha256: Sha256Digest::hash(b"{"),
            arguments_bytes: 1,
            arguments: "{".into(),
        });
        assert!(!ordinary_reply(&incomplete));
        let mut thinking = r;
        thinking.message.content = vec![];
        thinking.message.reasoning_content = Some("not an owner-facing answer".into());
        assert!(!ordinary_reply(&thinking));
    }
    fn status() -> NativeWorkerStatus {
        NativeWorkerStatus {
            version: 1,
            host_id: "H1".into(),
            agent_id: "D1".into(),
            chat_id: "fixture-owner-chat".into(),
            conversation_id: ConversationId::new(),
            task_id: Some(TaskId::new()),
            logical_profile_id: ProfileId::new(),
            core_binding: None,
            phase: NativeWorkerPhase::Preparing,
            last_model_turn: None,
            session_evidence_sha256: None,
            checkpoint: None,
            goal_state: None,
            error: None,
            failure: None,
            observed_at_ms: 1,
            task_success_verdict: false,
        idle_yielded: false,
            agent_lease: None,
            owner_default_admission: None,
            qualification_admission: None,
            thinking_budget: None,
            owner_access: None,
        }
    }
    #[test]
    fn signed_imported_status_is_a_read_only_view_until_real_projection_publication() {
        // Isolated projection/authorization fixture; no model/tool is launched.
        let f=crate::native_owner_intake::tests::fixture();let root=&f.chat_root;
        let evidence=f.platform().evidence();let mut original=f.chat.clone();let mut saved=status();
        saved.chat_id=original.id.clone();saved.conversation_id=original.conversation_id;
        let scope=crate::cumulative_agent_session::CumulativeAgentSessionScope {owner_id:local_ai_core::OwnerId::new(),
            workbench_id:local_ai_core::WorkbenchId::new(),task_id:saved.task_id.unwrap(),plan_id:local_ai_core::PlanId::new(),
            plan_revision:1,plan_integrity_sha256:Sha256Digest::hash(b"projection-only task metadata"),node_id:local_ai_core::PlanNodeId::new()};
        original.core_binding=Some(CoreBinding {conversation_id:original.conversation_id,source_project_id:original.target.source_project_id(),session:Some(scope)});
        saved.core_binding=original.core_binding.clone();saved.phase=NativeWorkerPhase::WaitingOwner;
        let store=StatusStore::open(root,&saved).unwrap();store.publish(&saved,evidence).unwrap();drop(store);
        let row=|| {let db=rusqlite::Connection::open_with_flags(root.join("native-worker-status.sqlite"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();db.query_row("SELECT binding,status,evidence_sha256 FROM current",[],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?))).unwrap()};
        let before=row();let state=root.ancestors().nth(3).unwrap().to_path_buf();let work=state.join("imported-work");private_directory(&work).unwrap();
        let mut destination=original.clone();destination.host_id="H2".into();
        if let crate::owner_ui_registry::ChatTarget::General {working_directory,..}=&mut destination.target {*working_directory=work;}
        assert!(read_retained_status(root,evidence,&destination).is_err());
        let key=state.join("device-import-authority.key");std::io::Write::write_all(&mut private_fs::create_file(&key,false).unwrap(),&[7;32]).unwrap();
        let mut relocation=crate::service::DeviceRelocation {version:1,transfer_id:uuid::Uuid::new_v4().to_string(),manifest_sha256:Sha256Digest::hash(b"projection fixture bundle"),
            source_state_root:state.clone(),owner_key:key,authentication:Sha256Digest::from_bytes([0;32]),source_chat:original.clone(),
            destination_chat:destination.clone(),destination_state_root:state,imported_at_ms:1_800_000_000_100,
            destination_grant_id:local_ai_core::WorkspaceGrantId::new(),mode:"handoff".into()};
        relocation.publish(root).unwrap();let receipt=root.join("device-relocation.json");let authorized=std::fs::read(&receipt).unwrap();
        let mut derived=read_retained_status(root,evidence,&destination).unwrap().unwrap();
        assert_eq!(derived.host_id,"H2");assert_eq!(derived.task_id,saved.task_id);assert_eq!(row(),before,"reading imported status must preserve raw snapshot and evidence");
        let mut foreign=destination.clone();foreign.agent_id="W9".into();assert!(read_retained_status(root,evidence,&foreign).is_err());
        let mut tampered:serde_json::Value=serde_json::from_slice(&authorized).unwrap();tampered["source_chat"]["host_id"]=serde_json::json!("forged");
        std::fs::write(&receipt,serde_json::to_vec(&tampered).unwrap()).unwrap();assert!(read_retained_status(root,evidence,&destination).is_err());std::fs::write(&receipt,&authorized).unwrap();
        let destination_binding=serde_json::to_string(&status_binding(&derived)).unwrap();
        assert_eq!(validated_clock_alias(root,&destination_binding).unwrap(),Some(before.0.clone()));
        derived.phase=NativeWorkerPhase::Preparing;let resumed=StatusStore::open(root,&derived).unwrap();
        assert!(resumed.clock.is_some(),"signed timing continuity remains available after import");
        assert_eq!(row(),before,"admission alone cannot rewrite retained status");
        resumed.publish(&derived,evidence).unwrap();drop(resumed);
        assert_eq!(read_retained_status(root,evidence,&destination).unwrap().unwrap().host_id,"H2");
        let old_sha:Sha256Digest=serde_json::from_value(serde_json::json!(before.2)).unwrap();
        assert_eq!(evidence.read_verified(old_sha,before.1.len() as u64,1024*1024).unwrap(),before.1.as_bytes(),"original source snapshot remains immutable evidence");
        assert!(StatusStore::open(root,&derived).is_ok());derived.task_id=Some(TaskId::new());assert!(StatusStore::open(root,&derived).is_err());
    }
    #[test]
    fn recovery_snapshot_remains_responsive_while_real_status_publication_waits_for_sqlite_writer() {
        let temp=tempfile::tempdir().unwrap();let root=temp.path().join("private");private_directory(&root).unwrap();
        let evidence=EvidenceStore::open(root.join("evidence")).unwrap();let mut initial=status();
        let boundary=recovery::SettledBoundary{session_sha256:Some(Sha256Digest::hash(b"same retained session")),last_model_turn:Some(ModelTurnId::new()),checkpoint_sha256:Sha256Digest::hash(b"same retained checkpoint")};
        initial.failure=Some(recovery::NativeWorkerFailure{version:1,kind:recovery::FailureKind::ModelPreflight,execution_boundary:boundary.clone(),retry_provenance:recovery::RetryProvenance::ReadOnlyBoundary,recovery_attempts:0});
        let store=StatusStore::open(&root,&initial).unwrap();store.publish(&initial,&evidence).unwrap();
        let blocker=rusqlite::Connection::open(root.join("native-worker-status.sqlite")).unwrap();blocker.execute_batch("BEGIN IMMEDIATE;").unwrap();
        let shared=Arc::new(Mutex::new(initial));let worker_status=shared.clone();let(tx,rx)=std::sync::mpsc::channel();
        let worker=std::thread::spawn(move||{let result=publish_recovery_status(&worker_status,&store,&evidence,1,"connection refused").map_err(|e|e.to_string());tx.send(result).unwrap();});
        let deadline=std::time::Instant::now()+Duration::from_secs(2);let mut observed=None;
        while std::time::Instant::now()<deadline {
            if let Ok(snapshot)=shared.try_lock(){if snapshot.phase==NativeWorkerPhase::Recovering{observed=Some(snapshot.clone());break;}}
            std::thread::sleep(Duration::from_millis(2));
        }
        let pending=matches!(rx.try_recv(),Err(std::sync::mpsc::TryRecvError::Empty));
        blocker.execute_batch("COMMIT;").unwrap();rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap();worker.join().unwrap();
        let observed=observed.expect("UI status mutex must remain available while real publication is blocked");assert!(pending,"publication waits for the held SQLite writer");
        assert_eq!(observed.error.as_deref(),Some("connection refused"));let failure=observed.failure.as_ref().unwrap();assert_eq!(failure.recovery_attempts,1);assert_eq!(failure.execution_boundary,boundary);
        let raw:String=blocker.query_row("SELECT status FROM current WHERE id=1",[],|row|row.get(0)).unwrap();let published:NativeWorkerStatus=serde_json::from_str(&raw).unwrap();
        assert_eq!(serde_json::to_value(published).unwrap(),serde_json::to_value(observed).unwrap(),"cached and durable statuses preserve identical errors and recovery evidence");
    }
    #[test]
    fn retained_worker_projection_reopens_exact_scope_and_never_replaces_other_task() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("private");
        private_directory(&root).unwrap();
        let evidence = EvidenceStore::open(root.join("evidence")).unwrap();
        let mut s = status();
        let db = StatusStore::open(&root, &s).unwrap();
        db.publish(&s, &evidence).unwrap();
        s.phase = NativeWorkerPhase::WaitingOwner;
        s.last_model_turn = Some(ModelTurnId::new());
        db.publish(&s, &evidence).unwrap();
        drop(db);
        let reopened = StatusStore::open(&root, &s).unwrap();
        let (raw, sha): (String, String) = reopened
            .db
            .query_row(
                "SELECT status,evidence_sha256 FROM current WHERE id=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            serde_json::from_str::<NativeWorkerStatus>(&raw)
                .unwrap()
                .phase,
            NativeWorkerPhase::WaitingOwner
        );
        assert_eq!(Sha256Digest::hash(raw.as_bytes()).to_string(), sha);
        assert!(
            !serde_json::from_str::<NativeWorkerStatus>(&raw)
                .unwrap()
                .task_success_verdict
        );
        let count: i64 = reopened
            .db
            .query_row("SELECT COUNT(*) FROM current", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1);
        let metadata = temp.path().join("owner-ui");
        private_directory(&metadata).unwrap();
        let mut registry = crate::owner_ui_registry::OwnerUiRegistry::open(
            &metadata,
            &root.canonicalize().unwrap(),
            &s.host_id,
        )
        .unwrap();
        let chat = registry
            .create_chat(crate::owner_ui_registry::NewChat {
                id: s.chat_id.clone(),
                name: "Saved status test".into(),
                host_id: s.host_id.clone(),
                agent_id: s.agent_id.clone(),
                target: crate::owner_ui_registry::SelectTarget::General(root.clone()),
                conversation_id: Some(s.conversation_id),
                model: None,
                created_ms: 1,
            })
            .unwrap();
        let saved = read_retained_status(&root, &evidence, &chat)
            .unwrap()
            .unwrap();
        assert_eq!(saved.phase, NativeWorkerPhase::WaitingOwner);
        let mut foreign = chat.clone();
        foreign.agent_id = "W2".into();
        assert!(read_retained_status(&root, &evidence, &foreign).is_err());
        reopened
            .db
            .execute("UPDATE current SET status='{}' WHERE id=1", [])
            .unwrap();
        assert!(
            read_retained_status(&root, &evidence, &chat).is_err(),
            "Saved status without matching evidence must not authorize recovery"
        );
        reopened
            .db
            .execute("UPDATE current SET status=? WHERE id=1", [&raw])
            .unwrap();
        drop(reopened);
        let mut other = s;
        other.task_id = Some(TaskId::new());
        assert!(StatusStore::open(&root, &other).is_err());
    }
    #[test]
    fn idle_yield_delivery_and_commit_are_one_boundary_without_a_lost_wake() {
        // Real dispatcher control signal, no Core/model/tool execution.
        let dispatcher=NativeChatDispatcher::new("H1").unwrap();
        let status=status();
        let control=dispatcher.start(WorkerBinding{host_id:status.host_id.clone(),agent_id:status.agent_id.clone(),chat_id:status.chat_id.clone(),conversation_id:status.conversation_id},|_|Ok(())).unwrap().control;
        let handle=NativeChatWorkerHandle{control,status:Arc::new(Mutex::new(status)),activity:Arc::new(Mutex::new(None)),reconfigure:Arc::new(AtomicBool::new(false)),idle_yield:Arc::new(Mutex::new(IdleYieldState::None)),clock:Arc::new(Mutex::new(None)),model_observation:Arc::new(Mutex::new(None))};
        handle.request_idle_yield();
        let old_boundary=handle.control.snapshot().wake_sequence;
        assert!(handle.wake_for_delivery());
        // Exact old race: another chat requests yield after delivery, before
        // the worker attempts to commit using its stale queue/wake snapshot.
        handle.request_idle_yield();
        assert!(!commit_idle_yield(&handle.idle_yield,&handle.control,old_boundary));
        assert!(!handle.idle_yield_committed());
        let fresh_boundary=handle.control.snapshot().wake_sequence;
        assert!(commit_idle_yield(&handle.idle_yield,&handle.control,fresh_boundary));
        assert!(!handle.wake_for_delivery(),"Delivery after commit must retain its automatic launch intent, never pretend this actor accepted it");
        assert_eq!(fresh_boundary,handle.control.snapshot().wake_sequence);
        assert!(!handle.control.cancelled(),"Idle yield never means owner Stop");
    }
    #[test]
    fn concurrent_idle_commit_or_delivery_has_exactly_one_winner() {
        let dispatcher=NativeChatDispatcher::new("H1").unwrap();let status=status();
        let control=dispatcher.start(WorkerBinding{host_id:status.host_id.clone(),agent_id:status.agent_id.clone(),chat_id:status.chat_id.clone(),conversation_id:status.conversation_id},|_|Ok(())).unwrap().control;
        for _ in 0..32 {
            let state=Arc::new(Mutex::new(IdleYieldState::Requested));
            let boundary=control.snapshot().wake_sequence;let barrier=Arc::new(std::sync::Barrier::new(2));
            let delivered=std::thread::spawn({let s=state.clone();let c=control.clone();let gate=barrier.clone();move||{gate.wait();deliver_idle_wake(&s,&c)}});
            barrier.wait();let committed=commit_idle_yield(&state,&control,boundary);let delivered=delivered.join().unwrap();
            assert_ne!(committed,delivered,"The saved owner delivery is either woken or retained for the successor, never lost or accepted by both");
        }
        assert!(!control.cancelled());
    }

}
