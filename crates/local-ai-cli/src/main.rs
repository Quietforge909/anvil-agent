use clap::{Parser, Subcommand, ValueEnum};
use local_ai_cli::cumulative::{
    print_cumulative_admission_report, print_cumulative_main_test_admission,
};
#[cfg(target_os = "linux")]
use local_ai_cli::platform::{
    CumulativeAttachedOwnerFollowupRequest, CumulativeCredentialImportVaultOpening,
    CumulativeDirectoryActivationRequest, CumulativeOpenRouterCredentialImportRequest,
    CumulativePlatform, CumulativeProjectResumeAttachmentRequest,
};
use local_ai_controller::{ActionObservation, ActionProposal, WorkbenchEvidenceClass};
use local_ai_core::{
    ActionId, ArtifactLifecycle, ArtifactManifest, ArtifactPromotionReceipt,
    ArtifactSnapshotReceipt, CapabilitySet, CapacityDecision, CorrelationId, FilesystemCapacity,
    IdempotencyKey, MessageEnvelope, ModelIdentity, ModelRequest, ModelResponse, PlatformConfig,
    PromotionMethod, SessionId, StorageBudget, StoragePlan, StorageTopology, WorkbenchId,
    plan_storage, probe_filesystem_capacity, scan_artifact_snapshot,
};
use local_ai_memory::{
    CapsuleDraft, CompactionDraft, CompactionRevision, ContextPackRequest,
    ConversationDeletionReceipt, ConversationDeletionRequest, Disposition, HotTopicManifest,
    HotTopicManifestRequest, KnowledgeDraft, KnowledgeTransition, MemoryDraft, MemoryStorageQuota,
    MemoryStorageQuotaUpdate, MemoryStorageUsage, MemoryStore, MemoryTransition, RetrievalAudit,
    RetrievalAuditRequest, RoleSeparatedContextPackRequest, SearchProjectionRebuildReceipt,
    TimeContext, WorkingContextArtifact, WorkingContextArtifactDraft,
    WorkingContextArtifactTransition,
};
use local_ai_tools::{
    AgentGoalPlanApproval, AgentGoalPlanStartRequest, AttachmentAgentWorkflowRequest,
    DirectoryAgentWorkflowRequest, OwnerExecutionApproval, OwnerFollowupClassificationRequest,
    OwnerFollowupRequest, OwnerPlanRevisionDecisionRequest, OwnerPlanRevisionProposalRequest,
    OwnerTaskDecisionRequest, OwnerTaskProposalRequest, RuntimeTreeLimits, measure_runtime_tree,
};
use schemars::schema_for;
use serde::de::DeserializeOwned;
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::fs::File;
use std::fs::OpenOptions;
use std::io::Read as _;
use std::io::Write as _;
#[cfg(target_os = "linux")]
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

mod promotion_journal;
mod transport_metadata_journal;

use promotion_journal::{promote_with_journal, resume_with_journal};
use transport_metadata_journal::{detach_with_journal, resume_detach_with_journal};

const MAX_OPERATOR_JSON_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Parser)]
#[command(name = "local-ai", version, about = "Local AI controller operator CLI")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Owner-only shared personal, knowledge and project-rule administration.
    #[cfg(target_os="linux")]
    ProjectMemory { root:PathBuf },
    /// Process one authenticated desktop memory Settings request from standard input.
    DesktopMemory { root: PathBuf },
    /// Owner-only registration and inspection of project peer destinations.
    #[cfg(target_os = "linux")]
    Communication { database: PathBuf },
    #[command(hide = true)]
    DesktopSkillBuilder { drafts: PathBuf, published: PathBuf, base: PathBuf },
    /// Initialize the complete cumulative durable platform core.
    Init { config: PathBuf },
    /// Verify every durable subsystem in the cumulative platform core.
    Verify { config: PathBuf },
    /// Create and verify an online `SQLite` backup.
    Backup {
        config: PathBuf,
        destination: PathBuf,
    },
    /// Create and verify an online backup of durable memory/context state.
    BackupMemory {
        config: PathBuf,
        destination: PathBuf,
    },
    /// Canonically retain one exact owner-approved goal/plan document.
    RetainGoalPlanApproval { config: PathBuf, approval: PathBuf },
    /// Start or exactly replay one approved durable owner task.
    StartOwnerTask { config: PathBuf, request: PathBuf },
    /// Retain one owner message and a separate non-authorizing goal/plan proposal.
    ProposeOwnerTask { config: PathBuf, request: PathBuf },
    /// Approve or reject one exact retained owner-task proposal.
    DecideOwnerTask { config: PathBuf, request: PathBuf },
    /// Retain one fresh owner message without changing the durable goal or plan.
    IngestOwnerFollowup { config: PathBuf, request: PathBuf },
    /// Attach an owner chat to the latest exact checkpoint of an existing project task.
    AttachProjectResume { config: PathBuf, request: PathBuf },
    /// Route one owner message from an attached chat into its existing project task.
    IngestAttachedOwnerFollowup { config: PathBuf, request: PathBuf },
    /// Classify one exact retained follow-up without granting goal-revision authority.
    ClassifyOwnerFollowup { config: PathBuf, request: PathBuf },
    /// Restore the last settled step after an unqueued model preparation failed.
    AbandonUnboundPreparation { config: PathBuf, request: PathBuf },
    /// Retain a non-authorizing exact successor-plan proposal.
    ProposeOwnerPlanRevision { config: PathBuf, request: PathBuf },
    /// Approve or reject one exact retained successor-plan proposal.
    DecideOwnerPlanRevision { config: PathBuf, request: PathBuf },
    /// Register, index, and attach one owner-approved directory source.
    ActivateDirectory { config: PathBuf, request: PathBuf },
    /// Import an owner-staged `OpenRouter` key into the cumulative encrypted vault.
    #[command(name = "import-openrouter-credential")]
    ImportOpenRouterCredential {
        config: PathBuf,
        request: PathBuf,
        #[arg(long)]
        master_key: PathBuf,
    },
    /// Create one durable non-secret request for an `OpenRouter` credential import.
    #[command(name = "prepare-openrouter-credential-import")]
    PrepareOpenRouterCredentialImport {
        config: PathBuf,
        staged_source: PathBuf,
        destination: PathBuf,
    },
    /// Canonically retain one exact current-node execution approval.
    RetainExecutionApproval { config: PathBuf, approval: PathBuf },
    /// Create or exactly replay a directory-backed isolated task.
    PrepareDirectoryTask { config: PathBuf, request: PathBuf },
    /// Create or exactly replay an attachment-backed isolated task.
    PrepareAttachmentTask {
        config: PathBuf,
        request: PathBuf,
        payload: PathBuf,
    },
    /// Freeze the exact current directory candidate into a durable checkpoint.
    CheckpointDirectoryTask {
        config: PathBuf,
        workbench_id: String,
        reason: String,
        observed_at_ms: i64,
    },
    /// Freeze the exact current attachment candidate into a durable checkpoint.
    CheckpointAttachmentTask {
        config: PathBuf,
        workbench_id: String,
        reason: String,
        observed_at_ms: i64,
    },
    /// Reconcile and resume a durable directory-backed task.
    ResumeDirectoryTask {
        config: PathBuf,
        workbench_id: String,
        resumed_at_ms: i64,
    },
    /// Reconcile and resume a durable attachment-backed task.
    ResumeAttachmentTask {
        config: PathBuf,
        workbench_id: String,
        resumed_at_ms: i64,
    },
    /// Return exact verified evidence bytes for one durable task.
    QueryTaskEvidence {
        config: PathBuf,
        workbench_id: String,
        #[arg(long, value_enum)]
        class: Option<EvidenceClassArgument>,
        #[arg(long, default_value_t = 32 * 1024 * 1024)]
        maximum_total_bytes: u64,
    },
    /// Print the versioned model/tool contract schemas as JSON.
    Contracts,
    /// Parse and semantically validate a platform TOML configuration.
    CheckConfig { config: PathBuf },
    /// Validate an immutable manifest and calculate an exact filesystem intake plan.
    PlanArtifactIntake {
        manifest: PathBuf,
        volume: PathBuf,
        #[arg(long, value_enum, default_value_t = PromotionArgument::AtomicRename)]
        promotion: PromotionArgument,
        #[arg(long, default_value_t = 0)]
        qualified_reusable_bytes: u64,
        #[arg(long)]
        transfer_cache_bytes: u64,
        #[arg(long)]
        transfer_scratch_bytes: u64,
        #[arg(long)]
        verification_scratch_bytes: u64,
        #[arg(long)]
        runtime_work_bytes: u64,
        #[arg(long)]
        evidence_bytes: u64,
        #[arg(long)]
        minimum_remaining_bytes: u64,
    },
    /// Hash every file and reconcile an exact staged artifact with its manifest.
    VerifyArtifactSnapshot { manifest: PathBuf, root: PathBuf },
    /// Seal, hash, flush, and atomically promote an exact staged artifact.
    PromoteArtifactSnapshot {
        manifest: PathBuf,
        source: PathBuf,
        destination: PathBuf,
        #[arg(long)]
        receipt_directory: PathBuf,
    },
    /// Resume or recover a prepared artifact promotion journal.
    ResumeArtifactPromotion {
        manifest: PathBuf,
        receipt_directory: PathBuf,
    },
    /// Detach downloader metadata from an artifact tree with a durable journal.
    DetachArtifactTransportMetadata {
        manifest: PathBuf,
        artifact_root: PathBuf,
        destination: PathBuf,
        #[arg(long)]
        receipt_directory: PathBuf,
    },
    /// Resume or verify a prepared transport-metadata detachment journal.
    ResumeArtifactTransportMetadata {
        manifest: PathBuf,
        receipt_directory: PathBuf,
    },
    /// Measure an exact external SDK or tool runtime tree without changing it.
    InspectRuntimeTree { root: PathBuf },
    /// Report cumulative platform capability admission and main-test blockers.
    CumulativeStatus,
    /// Fail unless the complete cumulative platform is admitted for a main test.
    CumulativeCheck,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum PromotionArgument {
    AtomicRename,
    HardLink,
    Reflink,
    Copy,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum EvidenceClassArgument {
    GoalPlan,
    SourceSnapshot,
    Action,
    Diff,
    Research,
    Check,
    Telemetry,
    Failure,
    Audit,
    Verifier,
    Checkpoint,
}

impl From<EvidenceClassArgument> for WorkbenchEvidenceClass {
    fn from(value: EvidenceClassArgument) -> Self {
        match value {
            EvidenceClassArgument::GoalPlan => Self::GoalPlan,
            EvidenceClassArgument::SourceSnapshot => Self::SourceSnapshot,
            EvidenceClassArgument::Action => Self::Action,
            EvidenceClassArgument::Diff => Self::Diff,
            EvidenceClassArgument::Research => Self::Research,
            EvidenceClassArgument::Check => Self::Check,
            EvidenceClassArgument::Telemetry => Self::Telemetry,
            EvidenceClassArgument::Failure => Self::Failure,
            EvidenceClassArgument::Audit => Self::Audit,
            EvidenceClassArgument::Verifier => Self::Verifier,
            EvidenceClassArgument::Checkpoint => Self::Checkpoint,
        }
    }
}

impl From<PromotionArgument> for PromotionMethod {
    fn from(value: PromotionArgument) -> Self {
        match value {
            PromotionArgument::AtomicRename => Self::AtomicRename,
            PromotionArgument::HardLink => Self::HardLink,
            PromotionArgument::Reflink => Self::Reflink,
            PromotionArgument::Copy => Self::Copy,
        }
    }
}

#[allow(clippy::too_many_lines)] // Keep one exhaustive, auditable command-to-handler dispatch.
fn main() -> Result<(), Box<dyn Error>> {
    let cli = Cli::parse();
    match cli.command {
        #[cfg(target_os="linux")]
        Command::ProjectMemory { root } => {
            let mut data=Vec::new();std::io::stdin().take(MAX_OPERATOR_JSON_BYTES+1).read_to_end(&mut data)?;
            if data.len() as u64>MAX_OPERATOR_JSON_BYTES{return Err("Memory administration request too large".into())}
            let result=local_ai_cli::persistent_memory_admin::operate(&root,&serde_json::from_slice(&data)?,unix_time_ms()?)?;
            serde_json::to_writer(std::io::stdout().lock(),&result)?;
        }
        #[cfg(target_os = "linux")]
        Command::Communication { database } => {
            let mut data=Vec::new();
            std::io::stdin().take(32769).read_to_end(&mut data)?;
            if data.len()>32768 {return Err("Communication administration request too large".into());}
            let result=local_ai_cli::communication::administer(&database,&serde_json::from_slice(&data)?)?;
            serde_json::to_writer(std::io::stdout().lock(),&result)?;
        }
        Command::DesktopMemory { root } => {
            let mut data = Vec::new();
            std::io::stdin().take(8193).read_to_end(&mut data)?;
            if data.len() > 8192 {
                return Err("The desktop memory request is too large.".into());
            }
            let operation = serde_json::from_slice(&data)?;
            let entries = local_ai_cli::desktop_memory::operate(&root, operation, unix_time_ms()?)?;
            serde_json::to_writer(std::io::stdout().lock(), &entries)?;
        }
        Command::DesktopSkillBuilder { drafts, published, base } => {
            let mut data = Vec::new();
            std::io::stdin().take(8193).read_to_end(&mut data)?;
            if data.len() > 8192 { return Err("The skill builder request is too large.".into()); }
            let request = serde_json::from_slice(&data)?;
            let result = local_ai_cli::cumulative_skills::builder::owner_request(&drafts, &published, &base, request)?;
            serde_json::to_writer(std::io::stdout().lock(), &result)?;
        }
        Command::Init { config } => initialize_state(&config)?,
        Command::Verify { config } => verify_state(&config)?,
        Command::Backup {
            config,
            destination,
        } => backup_state(&config, &destination)?,
        Command::BackupMemory {
            config,
            destination,
        } => backup_memory(&config, &destination)?,
        Command::RetainGoalPlanApproval { config, approval } => {
            retain_goal_plan_approval(&config, &approval)?;
        }
        Command::StartOwnerTask { config, request } => start_owner_task(&config, &request)?,
        Command::ProposeOwnerTask { config, request } => {
            propose_owner_task(&config, &request)?;
        }
        Command::DecideOwnerTask { config, request } => {
            decide_owner_task(&config, &request)?;
        }
        Command::IngestOwnerFollowup { config, request } => {
            ingest_owner_followup(&config, &request)?;
        }
        Command::AttachProjectResume { config, request } => {
            attach_project_resume(&config, &request)?;
        }
        Command::IngestAttachedOwnerFollowup { config, request } => {
            ingest_attached_owner_followup(&config, &request)?;
        }
        Command::ClassifyOwnerFollowup { config, request } => {
            classify_owner_followup(&config, &request)?;
        }
        Command::AbandonUnboundPreparation { config, request } => {
            let configuration=load_config(&config)?;
            let mut platform=CumulativePlatform::open_owner_monitored(&configuration,unix_time_ms()?)?;
            let request:local_ai_cli::platform::CumulativeUnboundPreparationAbandonRequest=read_bounded_json(&request)?;
            println!("{}",platform.abandon_directory_unbound_preparation(&request)?);
        }
        Command::ProposeOwnerPlanRevision { config, request } => {
            propose_owner_plan_revision(&config, &request)?;
        }
        Command::DecideOwnerPlanRevision { config, request } => {
            decide_owner_plan_revision(&config, &request)?;
        }
        Command::ActivateDirectory { config, request } => {
            activate_directory(&config, &request)?;
        }
        Command::ImportOpenRouterCredential {
            config,
            request,
            master_key,
        } => import_openrouter_credential(&config, &request, &master_key)?,
        Command::PrepareOpenRouterCredentialImport {
            config,
            staged_source,
            destination,
        } => prepare_openrouter_credential_import(&config, &staged_source, &destination)?,
        Command::RetainExecutionApproval { config, approval } => {
            retain_execution_approval(&config, &approval)?;
        }
        Command::PrepareDirectoryTask { config, request } => {
            prepare_directory_task(&config, &request)?;
        }
        Command::PrepareAttachmentTask {
            config,
            request,
            payload,
        } => prepare_attachment_task(&config, &request, &payload)?,
        Command::CheckpointDirectoryTask {
            config,
            workbench_id,
            reason,
            observed_at_ms,
        } => checkpoint_directory_task(&config, &workbench_id, &reason, observed_at_ms)?,
        Command::CheckpointAttachmentTask {
            config,
            workbench_id,
            reason,
            observed_at_ms,
        } => checkpoint_attachment_task(&config, &workbench_id, &reason, observed_at_ms)?,
        Command::ResumeDirectoryTask {
            config,
            workbench_id,
            resumed_at_ms,
        } => resume_directory_task(&config, &workbench_id, resumed_at_ms)?,
        Command::ResumeAttachmentTask {
            config,
            workbench_id,
            resumed_at_ms,
        } => resume_attachment_task(&config, &workbench_id, resumed_at_ms)?,
        Command::QueryTaskEvidence {
            config,
            workbench_id,
            class,
            maximum_total_bytes,
        } => query_task_evidence(
            &config,
            &workbench_id,
            class.map(Into::into),
            maximum_total_bytes,
        )?,
        Command::Contracts => println!("{}", String::from_utf8(contract_bytes()?)?),
        Command::CheckConfig { config } => {
            let parsed = PlatformConfig::from_toml(&fs::read_to_string(&config)?)?;
            println!(
                "{}",
                serde_json::json!({
                    "status": "passed",
                    "config": config,
                    "format_version": parsed.format_version,
                    "offline_by_default": parsed.operation.offline_by_default,
                    "automatic_cloud_fallback": parsed.operation.automatic_cloud_fallback,
                })
            );
        }
        Command::PlanArtifactIntake {
            manifest,
            volume,
            promotion,
            qualified_reusable_bytes,
            transfer_cache_bytes,
            transfer_scratch_bytes,
            verification_scratch_bytes,
            runtime_work_bytes,
            evidence_bytes,
            minimum_remaining_bytes,
        } => {
            plan_artifact_intake(
                &manifest,
                &volume,
                StorageTopology {
                    same_filesystem: true,
                    promotion_method: promotion.into(),
                    qualified_reusable_bytes,
                },
                StorageBudget {
                    transfer_cache_bytes,
                    transfer_scratch_bytes,
                    verification_scratch_bytes,
                    runtime_work_bytes,
                    evidence_bytes,
                    minimum_remaining_bytes,
                },
            )?;
        }
        Command::VerifyArtifactSnapshot { manifest, root } => {
            verify_artifact_snapshot(&manifest, &root)?;
        }
        Command::PromoteArtifactSnapshot {
            manifest,
            source,
            destination,
            receipt_directory,
        } => {
            promote_artifact(&manifest, &source, &destination, &receipt_directory)?;
        }
        Command::ResumeArtifactPromotion {
            manifest,
            receipt_directory,
        } => {
            resume_artifact_promotion(&manifest, &receipt_directory)?;
        }
        Command::DetachArtifactTransportMetadata {
            manifest,
            artifact_root,
            destination,
            receipt_directory,
        } => {
            detach_artifact_transport_metadata(
                &manifest,
                &artifact_root,
                &destination,
                &receipt_directory,
            )?;
        }
        Command::ResumeArtifactTransportMetadata {
            manifest,
            receipt_directory,
        } => {
            resume_artifact_transport_metadata(&manifest, &receipt_directory)?;
        }
        Command::InspectRuntimeTree { root } => inspect_runtime_tree(&root)?,
        Command::CumulativeStatus => print_cumulative_admission_report()?,
        Command::CumulativeCheck => print_cumulative_main_test_admission()?,
    }
    Ok(())
}

fn inspect_runtime_tree(root: &Path) -> Result<(), Box<dyn Error>> {
    let identity = measure_runtime_tree(root, RuntimeTreeLimits::default())?;
    println!("{}", serde_json::to_string(&identity)?);
    Ok(())
}

#[cfg(target_os = "linux")]
fn retain_goal_plan_approval(
    config_path: &Path,
    approval_path: &Path,
) -> Result<(), Box<dyn Error>> {
    let config = load_config(config_path)?;
    let platform = CumulativePlatform::open_owner_monitored(&config, unix_time_ms()?)?;
    let approval: AgentGoalPlanApproval = read_bounded_json(approval_path)?;
    let receipt = platform.retain_goal_plan_approval(&approval)?;
    println!(
        "{}",
        serde_json::json!({
            "status": "retained",
            "kind": "goal_plan_approval",
            "sha256": receipt.sha256,
            "bytes": receipt.bytes,
            "already_present": receipt.already_present,
            "platform_identity": platform.identity(),
        })
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn import_openrouter_credential(
    config_path: &Path,
    request_path: &Path,
    master_key_path: &Path,
) -> Result<(), Box<dyn Error>> {
    let config = load_config(config_path)?;
    let mut platform = CumulativePlatform::open_owner_monitored(&config, unix_time_ms()?)?;
    let request: CumulativeOpenRouterCredentialImportRequest = read_bounded_json(request_path)?;
    let settlement = platform.import_openrouter_credential(
        &request,
        CumulativeCredentialImportVaultOpening::OwnerPrivateFile(master_key_path.to_path_buf()),
        unix_time_ms()?,
    )?;
    settlement.evidence.verify()?;
    platform.evidence().verify(settlement.evidence_sha256)?;
    println!(
        "{}",
        serde_json::json!({
            "status": "imported",
            "kind": "openrouter_credential",
            "disposition": settlement.disposition,
            "evidence": settlement.evidence,
            "evidence_sha256": settlement.evidence_sha256,
            "ledger_event_seq": settlement.ledger_event_seq,
            "platform_identity": platform.identity(),
        })
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn prepare_openrouter_credential_import(
    config_path: &Path,
    staged_source: &Path,
    destination: &Path,
) -> Result<(), Box<dyn Error>> {
    if !staged_source.is_absolute() || !destination.is_absolute() {
        return Err("credential import source and request destination must be absolute".into());
    }
    let config = load_config(config_path)?;
    let platform = CumulativePlatform::open_owner_monitored(&config, unix_time_ms()?)?;
    let requested_at_ms = unix_time_ms()?;
    let request = CumulativeOpenRouterCredentialImportRequest {
        owner_id: platform.owner_authority().owner_id,
        action_id: ActionId::new(),
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        staged_source: staged_source.to_path_buf(),
        requested_at_ms,
    };
    let encoded = serde_json::to_vec_pretty(&request)?;
    let parent = destination
        .parent()
        .ok_or("credential import request destination has no parent")?;
    let mut output = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(destination)?;
    output.write_all(&encoded)?;
    output.sync_all()?;
    File::open(parent)?.sync_all()?;
    println!(
        "{}",
        serde_json::json!({
            "status": "prepared",
            "kind": "openrouter_credential_import_request",
            "request": request,
            "destination": destination,
            "platform_identity": platform.identity(),
        })
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn start_owner_task(config_path: &Path, request_path: &Path) -> Result<(), Box<dyn Error>> {
    let config = load_config(config_path)?;
    let mut platform = CumulativePlatform::open_owner_monitored(&config, unix_time_ms()?)?;
    let request: AgentGoalPlanStartRequest = read_bounded_json(request_path)?;
    let receipt = platform.start_owner_task(&request)?;
    println!(
        "{}",
        serde_json::json!({
            "status": "started",
            "receipt": receipt,
            "platform_identity": platform.identity(),
        })
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn propose_owner_task(config_path: &Path, request_path: &Path) -> Result<(), Box<dyn Error>> {
    let config = load_config(config_path)?;
    let mut platform = CumulativePlatform::open_owner_monitored(&config, unix_time_ms()?)?;
    let request: OwnerTaskProposalRequest = read_bounded_json(request_path)?;
    let receipt = platform.propose_owner_task(&request)?;
    println!(
        "{}",
        serde_json::json!({
            "status": "proposed",
            "receipt": receipt,
            "platform_identity": platform.identity(),
            "owner_authority": platform.owner_authority(),
        })
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn decide_owner_task(config_path: &Path, request_path: &Path) -> Result<(), Box<dyn Error>> {
    let config = load_config(config_path)?;
    let mut platform = CumulativePlatform::open_owner_monitored(&config, unix_time_ms()?)?;
    let request: OwnerTaskDecisionRequest = read_bounded_json(request_path)?;
    let receipt = platform.decide_owner_task(&request)?;
    println!(
        "{}",
        serde_json::json!({
            "status": "decided",
            "receipt": receipt,
            "platform_identity": platform.identity(),
            "owner_authority": platform.owner_authority(),
        })
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn ingest_owner_followup(config_path: &Path, request_path: &Path) -> Result<(), Box<dyn Error>> {
    let config = load_config(config_path)?;
    let mut platform = CumulativePlatform::open_owner_monitored(&config, unix_time_ms()?)?;
    let request: OwnerFollowupRequest = read_bounded_json(request_path)?;
    let receipt = platform.ingest_owner_followup(&request)?;
    println!(
        "{}",
        serde_json::json!({
            "status": "retained",
            "kind": "owner_followup",
            "receipt": receipt,
            "platform_identity": platform.identity(),
            "owner_authority": platform.owner_authority(),
        })
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn attach_project_resume(config_path: &Path, request_path: &Path) -> Result<(), Box<dyn Error>> {
    let config = load_config(config_path)?;
    let mut platform = CumulativePlatform::open_owner_monitored(&config, unix_time_ms()?)?;
    let request: CumulativeProjectResumeAttachmentRequest = read_bounded_json(request_path)?;
    let receipt = platform.attach_project_resume_checkpoint(&request)?;
    println!(
        "{}",
        serde_json::json!({
            "status": "attached",
            "kind": "project_resume",
            "receipt": receipt,
            "platform_identity": platform.identity(),
            "owner_authority": platform.owner_authority(),
        })
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn ingest_attached_owner_followup(
    config_path: &Path,
    request_path: &Path,
) -> Result<(), Box<dyn Error>> {
    let config = load_config(config_path)?;
    let mut platform = CumulativePlatform::open_owner_monitored(&config, unix_time_ms()?)?;
    let request: CumulativeAttachedOwnerFollowupRequest = read_bounded_json(request_path)?;
    let receipt = platform.ingest_attached_owner_followup(&request)?;
    println!(
        "{}",
        serde_json::json!({
            "status": "retained",
            "kind": "attached_owner_followup",
            "receipt": receipt,
            "platform_identity": platform.identity(),
            "owner_authority": platform.owner_authority(),
        })
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn classify_owner_followup(config_path: &Path, request_path: &Path) -> Result<(), Box<dyn Error>> {
    let config = load_config(config_path)?;
    let mut platform = CumulativePlatform::open_owner_monitored(&config, unix_time_ms()?)?;
    let request: OwnerFollowupClassificationRequest = read_bounded_json(request_path)?;
    let receipt = platform.classify_owner_followup(&request)?;
    println!(
        "{}",
        serde_json::json!({
            "status": "classified",
            "kind": "owner_followup",
            "receipt": receipt,
            "platform_identity": platform.identity(),
            "owner_authority": platform.owner_authority(),
        })
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn propose_owner_plan_revision(
    config_path: &Path,
    request_path: &Path,
) -> Result<(), Box<dyn Error>> {
    let config = load_config(config_path)?;
    let platform = CumulativePlatform::open_owner_monitored(&config, unix_time_ms()?)?;
    let request: OwnerPlanRevisionProposalRequest = read_bounded_json(request_path)?;
    let receipt = platform.propose_owner_plan_revision(&request)?;
    println!(
        "{}",
        serde_json::json!({
            "status": "proposed",
            "kind": "owner_plan_revision",
            "receipt": receipt,
            "platform_identity": platform.identity(),
            "owner_authority": platform.owner_authority(),
        })
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn decide_owner_plan_revision(
    config_path: &Path,
    request_path: &Path,
) -> Result<(), Box<dyn Error>> {
    let config = load_config(config_path)?;
    let mut platform = CumulativePlatform::open_owner_monitored(&config, unix_time_ms()?)?;
    let request: OwnerPlanRevisionDecisionRequest = read_bounded_json(request_path)?;
    let receipt = platform.decide_owner_plan_revision(&request)?;
    println!(
        "{}",
        serde_json::json!({
            "status": "decided",
            "kind": "owner_plan_revision",
            "receipt": receipt,
            "platform_identity": platform.identity(),
            "owner_authority": platform.owner_authority(),
        })
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn activate_directory(config_path: &Path, request_path: &Path) -> Result<(), Box<dyn Error>> {
    let config = load_config(config_path)?;
    let mut platform = CumulativePlatform::open_owner_monitored(&config, unix_time_ms()?)?;
    let request: CumulativeDirectoryActivationRequest = read_bounded_json(request_path)?;
    let receipt = platform.activate_directory(&request)?;
    println!(
        "{}",
        serde_json::json!({
            "status": "activated",
            "receipt": receipt,
            "platform_identity": platform.identity(),
        })
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn retain_execution_approval(
    config_path: &Path,
    approval_path: &Path,
) -> Result<(), Box<dyn Error>> {
    let config = load_config(config_path)?;
    let platform = CumulativePlatform::open_owner_monitored(&config, unix_time_ms()?)?;
    let approval: OwnerExecutionApproval = read_bounded_json(approval_path)?;
    let receipt = platform.retain_execution_approval(&approval)?;
    println!(
        "{}",
        serde_json::json!({
            "status": "retained",
            "kind": "execution_approval",
            "sha256": receipt.sha256,
            "bytes": receipt.bytes,
            "already_present": receipt.already_present,
            "platform_identity": platform.identity(),
        })
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn prepare_directory_task(config_path: &Path, request_path: &Path) -> Result<(), Box<dyn Error>> {
    let config = load_config(config_path)?;
    let mut platform = CumulativePlatform::open_owner_monitored(&config, unix_time_ms()?)?;
    let request: DirectoryAgentWorkflowRequest = read_bounded_json(request_path)?;
    let view = platform.prepare_directory_task(&request)?;
    println!(
        "{}",
        serde_json::json!({
            "status": "prepared",
            "dispatch": view,
            "platform_identity": platform.identity(),
        })
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn prepare_attachment_task(
    config_path: &Path,
    request_path: &Path,
    payload_path: &Path,
) -> Result<(), Box<dyn Error>> {
    let config = load_config(config_path)?;
    let mut platform = CumulativePlatform::open_owner_monitored(&config, unix_time_ms()?)?;
    let request: AttachmentAgentWorkflowRequest = read_bounded_json(request_path)?;
    let payload = read_bounded_file(payload_path, platform.profile().shadow_maximum_file_bytes)?;
    let view = platform.prepare_attachment_task(&request, &payload)?;
    println!(
        "{}",
        serde_json::json!({
            "status": "prepared",
            "dispatch": view,
            "platform_identity": platform.identity(),
        })
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn checkpoint_directory_task(
    config_path: &Path,
    workbench_id: &str,
    reason: &str,
    observed_at_ms: i64,
) -> Result<(), Box<dyn Error>> {
    let config = load_config(config_path)?;
    let platform = CumulativePlatform::open_owner_monitored(&config, unix_time_ms()?)?;
    let workbench_id = parse_json_id(workbench_id)?;
    let checkpoint = platform.checkpoint_directory_task(workbench_id, reason, observed_at_ms)?;
    println!(
        "{}",
        serde_json::json!({
            "status": "checkpointed",
            "checkpoint": checkpoint,
            "platform_identity": platform.identity(),
        })
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn checkpoint_attachment_task(
    config_path: &Path,
    workbench_id: &str,
    reason: &str,
    observed_at_ms: i64,
) -> Result<(), Box<dyn Error>> {
    let config = load_config(config_path)?;
    let platform = CumulativePlatform::open_owner_monitored(&config, unix_time_ms()?)?;
    let workbench_id = parse_json_id(workbench_id)?;
    let checkpoint = platform.checkpoint_attachment_task(workbench_id, reason, observed_at_ms)?;
    println!(
        "{}",
        serde_json::json!({
            "status": "checkpointed",
            "checkpoint": checkpoint,
            "platform_identity": platform.identity(),
        })
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn resume_directory_task(
    config_path: &Path,
    workbench_id: &str,
    resumed_at_ms: i64,
) -> Result<(), Box<dyn Error>> {
    let config = load_config(config_path)?;
    let mut platform = CumulativePlatform::open_owner_monitored(&config, unix_time_ms()?)?;
    let workbench_id = parse_json_id(workbench_id)?;
    let view = platform.resume_directory_task(workbench_id, resumed_at_ms)?;
    println!(
        "{}",
        serde_json::json!({
            "status": "resumed",
            "dispatch": view,
            "platform_identity": platform.identity(),
        })
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn resume_attachment_task(
    config_path: &Path,
    workbench_id: &str,
    resumed_at_ms: i64,
) -> Result<(), Box<dyn Error>> {
    let config = load_config(config_path)?;
    let mut platform = CumulativePlatform::open_owner_monitored(&config, unix_time_ms()?)?;
    let workbench_id = parse_json_id(workbench_id)?;
    let view = platform.resume_attachment_task(workbench_id, resumed_at_ms)?;
    println!(
        "{}",
        serde_json::json!({
            "status": "resumed",
            "dispatch": view,
            "platform_identity": platform.identity(),
        })
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn query_task_evidence(
    config_path: &Path,
    workbench_id: &str,
    class: Option<WorkbenchEvidenceClass>,
    maximum_total_bytes: u64,
) -> Result<(), Box<dyn Error>> {
    let config = load_config(config_path)?;
    let platform = CumulativePlatform::open_owner_monitored(&config, unix_time_ms()?)?;
    let workbench_id = parse_json_id(workbench_id)?;
    let result = platform.query_task_evidence_material(workbench_id, class, maximum_total_bytes)?;
    println!(
        "{}",
        serde_json::json!({
            "status": "queried",
            "result": result,
            "platform_identity": platform.identity(),
        })
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn parse_json_id(value: &str) -> Result<WorkbenchId, serde_json::Error> {
    serde_json::from_value(serde_json::Value::String(value.to_owned()))
}

fn read_bounded_json<T: DeserializeOwned>(path: &Path) -> Result<T, Box<dyn Error>> {
    Ok(serde_json::from_slice(&read_bounded_file(
        path,
        MAX_OPERATOR_JSON_BYTES,
    )?)?)
}

fn read_bounded_file(path: &Path, maximum_bytes: u64) -> Result<Vec<u8>, Box<dyn Error>> {
    if maximum_bytes == 0 {
        return Err("operator input limit must be nonzero".into());
    }
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > maximum_bytes {
        return Err(format!(
            "operator input {} is not a regular file within the {maximum_bytes}-byte limit",
            path.display()
        )
        .into());
    }
    let mut bytes = Vec::new();
    file.take(maximum_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > maximum_bytes {
        return Err(format!("operator input {} exceeds its byte limit", path.display()).into());
    }
    Ok(bytes)
}

fn backup_state(config_path: &Path, destination: &Path) -> Result<(), Box<dyn Error>> {
    let config = load_config(config_path)?;
    let platform = CumulativePlatform::open_owner_monitored(&config, unix_time_ms()?)?;
    let health = platform.verify()?;
    platform.ledger().backup_to(destination)?;
    println!(
        "{}",
        serde_json::json!({
            "status": "passed",
            "source": platform.layout().ledger,
            "backup": destination,
            "platform_identity": platform.identity(),
            "cumulative_admission": health.admission,
        })
    );
    Ok(())
}

fn backup_memory(config_path: &Path, destination: &Path) -> Result<(), Box<dyn Error>> {
    let config = load_config(config_path)?;
    let platform = CumulativePlatform::open_owner_monitored(&config, unix_time_ms()?)?;
    let health = platform.verify()?;
    let source_logical = platform
        .memory()
        .logical_integrity_report(platform.evidence())?;
    platform.memory().backup_to(destination)?;
    let backup = MemoryStore::open(destination, unix_time_ms()?)?;
    let backup_logical = backup.logical_integrity_report(platform.evidence())?;
    if source_logical != backup_logical {
        return Err("memory backup logical state differs from its source".into());
    }
    println!(
        "{}",
        serde_json::json!({
            "status": "passed",
            "source": platform.layout().memory,
            "backup": destination,
            "logical_integrity": source_logical,
            "platform_identity": platform.identity(),
            "cumulative_admission": health.admission,
        })
    );
    Ok(())
}

fn initialize_state(config_path: &Path) -> Result<(), Box<dyn Error>> {
    let config = load_config(config_path)?;
    let platform = CumulativePlatform::open_owner_monitored(&config, unix_time_ms()?)?;
    let health = platform.verify()?;
    println!(
        "{}",
        serde_json::json!({
            "status": "initialized",
            "state_dir": platform.profile().state_root,
            "layout": platform.layout(),
            "platform": health,
        })
    );
    Ok(())
}

fn verify_state(config_path: &Path) -> Result<(), Box<dyn Error>> {
    let config = load_config(config_path)?;
    let platform = CumulativePlatform::open_owner_monitored(&config, unix_time_ms()?)?;
    let health = platform.verify()?;
    println!(
        "{}",
        serde_json::json!({
            "status": "passed",
            "state_dir": platform.profile().state_root,
            "layout": platform.layout(),
            "platform": health,
        })
    );
    Ok(())
}

fn plan_artifact_intake(
    manifest_path: &Path,
    volume: &Path,
    topology: StorageTopology,
    budget: StorageBudget,
) -> Result<(), Box<dyn Error>> {
    let manifest = ArtifactManifest::from_json(&fs::read(manifest_path)?)?;
    let manifest_sha256 = manifest.digest()?;
    let capacity = probe_filesystem_capacity(volume)?;
    let plan = plan_storage(&manifest, topology, budget, &capacity)?;
    println!(
        "{}",
        serde_json::json!({
            "status": if plan.decision == CapacityDecision::Approved {
                "approved"
            } else {
                "refused"
            },
            "manifest_sha256": manifest_sha256,
            "source": manifest.source,
            "filesystem": capacity,
            "plan": plan,
        })
    );
    if plan.decision != CapacityDecision::Approved {
        return Err("artifact intake capacity plan was refused".into());
    }
    Ok(())
}

fn verify_artifact_snapshot(manifest_path: &Path, root: &Path) -> Result<(), Box<dyn Error>> {
    let manifest = ArtifactManifest::from_json(&fs::read(manifest_path)?)?;
    let receipt = scan_artifact_snapshot(root, &manifest, unix_time_ms()?)?;
    println!(
        "{}",
        serde_json::json!({
            "status": "passed",
            "root": root,
            "receipt": receipt,
        })
    );
    Ok(())
}

fn promote_artifact(
    manifest_path: &Path,
    source: &Path,
    destination: &Path,
    receipt_directory: &Path,
) -> Result<(), Box<dyn Error>> {
    let summary = promote_with_journal(
        manifest_path,
        source,
        destination,
        receipt_directory,
        unix_time_ms()?,
    )?;
    println!("{}", serde_json::to_string(&summary)?);
    Ok(())
}

fn resume_artifact_promotion(
    manifest_path: &Path,
    receipt_directory: &Path,
) -> Result<(), Box<dyn Error>> {
    let summary = resume_with_journal(manifest_path, receipt_directory)?;
    println!("{}", serde_json::to_string(&summary)?);
    Ok(())
}

fn detach_artifact_transport_metadata(
    manifest_path: &Path,
    artifact_root: &Path,
    destination: &Path,
    receipt_directory: &Path,
) -> Result<(), Box<dyn Error>> {
    let summary = detach_with_journal(
        manifest_path,
        artifact_root,
        destination,
        receipt_directory,
        unix_time_ms()?,
    )?;
    println!("{}", serde_json::to_string(&summary)?);
    Ok(())
}

fn resume_artifact_transport_metadata(
    manifest_path: &Path,
    receipt_directory: &Path,
) -> Result<(), Box<dyn Error>> {
    let summary = resume_detach_with_journal(manifest_path, receipt_directory)?;
    println!("{}", serde_json::to_string(&summary)?);
    Ok(())
}

fn contract_bytes() -> Result<Vec<u8>, serde_json::Error> {
    let schemas = BTreeMap::from([
        ("action_observation", schema_for!(ActionObservation)),
        ("action_proposal", schema_for!(ActionProposal)),
        ("artifact_lifecycle", schema_for!(ArtifactLifecycle)),
        ("artifact_manifest", schema_for!(ArtifactManifest)),
        (
            "artifact_promotion_receipt",
            schema_for!(ArtifactPromotionReceipt),
        ),
        (
            "artifact_snapshot_receipt",
            schema_for!(ArtifactSnapshotReceipt),
        ),
        ("capability_set", schema_for!(CapabilitySet)),
        ("filesystem_capacity", schema_for!(FilesystemCapacity)),
        ("model_identity", schema_for!(ModelIdentity)),
        ("model_request", schema_for!(ModelRequest)),
        ("model_response", schema_for!(ModelResponse)),
        ("memory_draft", schema_for!(MemoryDraft)),
        ("memory_storage_quota", schema_for!(MemoryStorageQuota)),
        (
            "memory_storage_quota_update",
            schema_for!(MemoryStorageQuotaUpdate),
        ),
        ("memory_storage_usage", schema_for!(MemoryStorageUsage)),
        ("memory_transition", schema_for!(MemoryTransition)),
        ("knowledge_draft", schema_for!(KnowledgeDraft)),
        ("knowledge_transition", schema_for!(KnowledgeTransition)),
        ("continuation_capsule", schema_for!(CapsuleDraft)),
        (
            "conversation_deletion_request",
            schema_for!(ConversationDeletionRequest),
        ),
        (
            "conversation_deletion_receipt",
            schema_for!(ConversationDeletionReceipt),
        ),
        ("compaction_draft", schema_for!(CompactionDraft)),
        ("compaction_revision", schema_for!(CompactionRevision)),
        ("context_pack_request", schema_for!(ContextPackRequest)),
        (
            "role_separated_context_pack_request",
            schema_for!(RoleSeparatedContextPackRequest),
        ),
        (
            "retrieval_audit_request",
            schema_for!(RetrievalAuditRequest),
        ),
        ("retrieval_audit", schema_for!(RetrievalAudit)),
        (
            "search_projection_rebuild_receipt",
            schema_for!(SearchProjectionRebuildReceipt),
        ),
        (
            "hot_topic_manifest_request",
            schema_for!(HotTopicManifestRequest),
        ),
        ("hot_topic_manifest", schema_for!(HotTopicManifest)),
        (
            "working_context_artifact_draft",
            schema_for!(WorkingContextArtifactDraft),
        ),
        (
            "working_context_artifact",
            schema_for!(WorkingContextArtifact),
        ),
        (
            "working_context_artifact_transition",
            schema_for!(WorkingContextArtifactTransition),
        ),
        ("prompt_disposition", schema_for!(Disposition)),
        ("trusted_time_context", schema_for!(TimeContext)),
        ("platform_config", schema_for!(PlatformConfig)),
        ("storage_budget", schema_for!(StorageBudget)),
        ("storage_plan", schema_for!(StoragePlan)),
        ("storage_topology", schema_for!(StorageTopology)),
        (
            "message_envelope_artifact_lifecycle",
            schema_for!(MessageEnvelope<ArtifactLifecycle>),
        ),
    ]);
    serde_json::to_vec_pretty(&schemas)
}

fn load_config(path: &Path) -> Result<PlatformConfig, Box<dyn Error>> {
    Ok(PlatformConfig::from_toml(&fs::read_to_string(path)?)?)
}

fn unix_time_ms() -> Result<i64, Box<dyn Error>> {
    let duration = SystemTime::now().duration_since(UNIX_EPOCH)?;
    Ok(i64::try_from(duration.as_millis())?)
}
