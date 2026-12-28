//! Copy-free desktop workbench creation and restart binding.
//!
//! The directory is shared by team members. Only private workbench metadata is
//! published here; legacy shadow dispatch receipts retain their own exact path.
use super::agent::{
    ActiveBinding, AgentWorkflowError, AgentWorkflowManager, AgentWorkflowModelView,
    AgentWorkflowToolBinding, OwnerExecutionApproval, RECEIPT_FILE, create_bound_workbench,
    load_approval, model_view, path_entry_exists, read_bounded, sync_directory,
    sync_directory_tree, tool_access_for_workbench, validate_active_binding,
    validate_json_evidence, validate_private_directory, validate_private_file,
};
use local_ai_controller::{PersistentWorkbench, WorkbenchEvidenceClass, WorkbenchEvidenceQueryResult, WorkbenchStatus};
use local_ai_core::{
    ConversationId, EventId, GoalId, OwnerId, PlanId, PlanNodeId, ProjectId, Sha256Digest, TaskId,
    WorkbenchId, WorkspaceGrantId,
};
use local_ai_host::{filesystem::Root, private_fs};
use local_ai_memory::{MemoryStore, PlanNodeStatus, PlanNodeTransition};
use local_ai_project::{ProjectCatalog, WorkspaceGrantStatus, WorkspaceGrantStore};
use local_ai_store::EvidenceStore;
use serde::{Deserialize, Serialize};
use std::{
    io::Write as _,
    path::{Path, PathBuf},
};

pub const DESKTOP_WORKFLOW_RECEIPT_FILE: &str = "desktop-dispatch.json";
const VERSION: u16 = 1;
const MAX_RECEIPT_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkbenchStorageKind {
    LegacyShadow,
    DesktopShared,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DesktopWorkflowSource {
    Project {
        grant_id: WorkspaceGrantId,
        project_id: ProjectId,
        canonical_root: PathBuf,
    },
    /// An internal index identity is not an owner project or inference profile.
    General {
        index_id: ProjectId,
        canonical_root: PathBuf,
    },
}
impl DesktopWorkflowSource {
    pub fn root(&self) -> &Path {
        match self {
            Self::Project { canonical_root, .. } | Self::General { canonical_root, .. } => {
                canonical_root
            }
        }
    }
    pub const fn index_id(&self) -> ProjectId {
        match self {
            Self::Project { project_id, .. } => *project_id,
            Self::General { index_id, .. } => *index_id,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopWorkflowRequest {
    pub workbench_id: WorkbenchId,
    pub task_id: TaskId,
    pub node_id: PlanNodeId,
    pub execution_host_id: String,
    pub source: DesktopWorkflowSource,
    pub expected_snapshot_sha256: Sha256Digest,
    pub approval: OwnerExecutionApproval,
    pub approval_evidence_sha256: Sha256Digest,
    pub created_at_ms: i64,
}

/// Native root identity units come from the host filesystem implementation.
/// They are not a claim that Windows supports POSIX ownership or permissions.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopRootIdentity {
    pub platform: String,
    pub device: u64,
    pub inode: u64,
}

/// Truthful dispatch metadata: no candidate ID, copied workspace, or shadow
/// digest is needed to retain task, plan, workbench and recovery identities.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopWorkflowDispatchReceipt {
    pub version: u16,
    pub workbench_id: WorkbenchId,
    pub owner_id: OwnerId,
    pub conversation_id: ConversationId,
    pub execution_host_id: String,
    pub task_id: TaskId,
    pub goal_id: GoalId,
    pub goal_integrity_sha256: Sha256Digest,
    pub plan_id: PlanId,
    pub plan_revision: u64,
    pub plan_integrity_sha256: Sha256Digest,
    pub node_id: PlanNodeId,
    pub node_attempt_count: u32,
    pub source: DesktopWorkflowSource,
    pub root_identity: DesktopRootIdentity,
    pub grant_definition_sha256: Option<Sha256Digest>,
    pub initial_snapshot_sha256: Sha256Digest,
    pub workspace_revision: String,
    pub request_sha256: Sha256Digest,
    pub approval_evidence_sha256: Sha256Digest,
    pub goal_plan_evidence_sha256: Sha256Digest,
    pub source_evidence_sha256: Sha256Digest,
    pub entry_path: PathBuf,
    pub workbench_path: PathBuf,
    pub workbench_definition_sha256: Sha256Digest,
    pub start_event_id: EventId,
    pub created_at_ms: i64,
    pub profile_sha256: Sha256Digest,
    pub integrity_sha256: Sha256Digest,
}
impl DesktopWorkflowDispatchReceipt {
    pub fn verify(&self) -> Result<(), AgentWorkflowError> {
        let mut unsigned = self.clone();
        unsigned.integrity_sha256 = zero();
        if self.version != VERSION
            || !self.workbench_id.is_v7()
            || !self.owner_id.is_v7()
            || !self.conversation_id.is_v7()
            || !self.task_id.is_v7()
            || !self.goal_id.is_v7()
            || !self.plan_id.is_v7()
            || !self.node_id.is_v7()
            || !self.start_event_id.is_v7()
            || self.plan_revision == 0
            || self.node_attempt_count == 0
            || self.created_at_ms < 0
            || !valid_host(&self.execution_host_id)
            || !self.source.index_id().is_v7()
            || !self.source.root().is_absolute()
            || !self.entry_path.is_absolute()
            || self.workbench_path != self.entry_path.join("workbench")
            || self.workspace_revision.is_empty()
            || self.root_identity.platform != std::env::consts::OS
            || [
                self.initial_snapshot_sha256,
                self.request_sha256,
                self.approval_evidence_sha256,
                self.goal_plan_evidence_sha256,
                self.source_evidence_sha256,
                self.workbench_definition_sha256,
                self.profile_sha256,
                self.integrity_sha256,
            ]
            .contains(&zero())
            || self.integrity_sha256 != digest(&unsigned)?
            || self.grant_definition_sha256 == Some(zero())
            || matches!(&self.source,DesktopWorkflowSource::Project{grant_id,..} if !grant_id.is_v7())
            || matches!(
                (&self.source, self.grant_definition_sha256),
                (DesktopWorkflowSource::Project { .. }, None)
                    | (DesktopWorkflowSource::General { .. }, Some(_))
            )
        {
            return Err(AgentWorkflowError::DispatchMismatch);
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct DesktopWorkflowDispatchView {
    pub receipt: DesktopWorkflowDispatchReceipt,
    pub model: AgentWorkflowModelView,
    pub status: WorkbenchStatus,
}

/// A checkpoint describes the actual shared project and private working note.
/// It grants no authority and contains no isolated-candidate or promotion claim.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopWorkflowCheckpoint {
    pub version: u16,
    pub workbench_id: WorkbenchId,
    pub dispatch_sha256: Sha256Digest,
    pub source: DesktopWorkflowSource,
    pub root_identity: DesktopRootIdentity,
    pub snapshot_sha256: Sha256Digest,
    pub snapshot_evidence_sha256: Sha256Digest,
    pub workspace_revision: Sha256Digest,
    pub working_memory_sha256: Sha256Digest,
    pub reason: String,
    pub observed_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}
impl DesktopWorkflowCheckpoint {
    pub fn verify(&self) -> Result<(), AgentWorkflowError> {
        let mut unsigned = self.clone();
        unsigned.integrity_sha256 = zero();
        if self.version != VERSION
            || !self.workbench_id.is_v7()
            || !self.source.index_id().is_v7()
            || !self.source.root().is_absolute()
            || self.root_identity.platform != std::env::consts::OS
            || self.observed_at_ms < 0
            || self.reason.trim().is_empty()
            || self.reason.len() > 4096
            || [
                self.dispatch_sha256,
                self.snapshot_sha256,
                self.snapshot_evidence_sha256,
                self.workspace_revision,
                self.working_memory_sha256,
                self.integrity_sha256,
            ]
            .contains(&zero())
            || self.integrity_sha256 != digest(&unsigned)?
        {
            return Err(AgentWorkflowError::DispatchMismatch);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopWorkflowCheckpointReceipt {
    pub checkpoint: DesktopWorkflowCheckpoint,
    pub evidence_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct DesktopSourceEvidence {
    source: DesktopWorkflowSource,
    root_identity: DesktopRootIdentity,
    grant_definition_sha256: Option<Sha256Digest>,
    initial_snapshot_sha256: Sha256Digest,
}

#[derive(Clone,Debug,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct DesktopDeviceRelocation {
    version:u16, original:DesktopWorkflowDispatchReceipt,
    effective:DesktopWorkflowDispatchReceipt, authorization_sha256:Sha256Digest,
}
const DEVICE_RELOCATION_RECEIPT:&str="desktop-device-relocation.json";

impl AgentWorkflowManager {
    /// Rebind an owner-imported paused workbench to a destination directory.
    /// Historical request/receipt and workbench IDs remain unchanged. This is
    /// controller-only and is never exposed as a model tool.
    pub fn authorize_desktop_device_relocation(
        &self,memory:&MemoryStore,evidence:&EvidenceStore,grants:Option<&WorkspaceGrantStore>,
        id:WorkbenchId,execution_host_id:&str,source:DesktopWorkflowSource,authorization_sha256:Sha256Digest,
    )->Result<(),AgentWorkflowError>{
        if !valid_host(execution_host_id)||authorization_sha256==zero(){return Err(AgentWorkflowError::InvalidRequest)}
        evidence.verify(authorization_sha256)?;
        let entry=self.desktop_entry_path(id);validate_private_directory(&entry)?;
        let path=entry.join(DESKTOP_WORKFLOW_RECEIPT_FILE);validate_private_file(&path)?;
        let original:DesktopWorkflowDispatchReceipt=serde_json::from_slice(&read_bounded(&path,MAX_RECEIPT_BYTES)?)?;
        original.verify()?;
        let overlay=entry.join(DEVICE_RELOCATION_RECEIPT);
        if path_entry_exists(&overlay)? {
            let prior:DesktopDeviceRelocation=serde_json::from_slice(&read_bounded(&overlay,MAX_RECEIPT_BYTES)?)?;
            if prior.original!=original||prior.effective.source!=source||prior.effective.execution_host_id!=execution_host_id||prior.authorization_sha256!=authorization_sha256{return Err(AgentWorkflowError::DispatchMismatch)}
            self.open_desktop(memory,evidence,grants,id)?;return Ok(())
        }
        if original.workbench_id!=id||original.source.index_id()!=source.index_id(){return Err(AgentWorkflowError::ScopeMismatch)}
        let approval=load_approval(evidence,original.approval_evidence_sha256)?;
        let binding=validate_active_binding(memory,evidence,original.task_id,original.node_id,&approval,original.approval_evidence_sha256,original.created_at_ms,true,false)?;
        let mut effective=original.clone();
        effective.source=source;effective.execution_host_id=execution_host_id.into();
        effective.entry_path=entry.clone();effective.workbench_path=entry.join("workbench");effective.profile_sha256=self.profile_sha256;
        effective.root_identity=root_identity(&pin_root(&effective.source)?)?;
        effective.grant_definition_sha256=validate_source(grants,&effective.source,&binding,None)?;
        let object=evidence.verify(original.request_sha256)?;
        let mut request:DesktopWorkflowRequest=serde_json::from_slice(&evidence.read_verified(object.sha256,object.bytes,MAX_RECEIPT_BYTES)?)?;
        request.source=effective.source.clone();request.execution_host_id=effective.execution_host_id.clone();
        effective.request_sha256=evidence.put_bytes(&serde_json::to_vec(&request)?)?.sha256;
        effective.source_evidence_sha256=evidence.put_bytes(&serde_json::to_vec(&DesktopSourceEvidence{source:effective.source.clone(),root_identity:effective.root_identity.clone(),grant_definition_sha256:effective.grant_definition_sha256,initial_snapshot_sha256:effective.initial_snapshot_sha256})?)?.sha256;
        effective.integrity_sha256=zero();effective.integrity_sha256=digest(&effective)?;effective.verify()?;
        let relocation=DesktopDeviceRelocation{version:1,original,effective,authorization_sha256};
        let mut file=private_fs::create_file(&overlay,false)?;file.write_all(&serde_json::to_vec(&relocation)?)?;file.sync_all()?;drop(file);sync_directory(&entry)?;
        self.open_desktop(memory,evidence,grants,id)?;Ok(())
    }

    /// Read a sealed workbench kind. Corrupt or conflicting metadata never
    /// downgrades a desktop session to the legacy shadow path.
    pub fn workbench_storage_kind(
        &self,
        id: WorkbenchId,
    ) -> Result<Option<WorkbenchStorageKind>, AgentWorkflowError> {
        if !id.is_v7() {
            return Err(AgentWorkflowError::InvalidRequest);
        }
        let entry = self.desktop_entry_path(id);
        if !path_entry_exists(&entry)? {
            return Ok(None);
        }
        validate_private_directory(&entry)?;
        let desktop = path_entry_exists(&entry.join(DESKTOP_WORKFLOW_RECEIPT_FILE))?;
        let legacy = path_entry_exists(&entry.join(RECEIPT_FILE))?;
        match (desktop, legacy) {
            (true, false) => {
                self.load_desktop_receipt(id)?;
                Ok(Some(WorkbenchStorageKind::DesktopShared))
            }
            (false, true) => {
                self.load_receipt(id)?;
                Ok(Some(WorkbenchStorageKind::LegacyShadow))
            }
            _ => Err(AgentWorkflowError::DispatchMismatch),
        }
    }

    /// Query native retained workbench evidence after validating the exact
    /// DesktopShared receipt, current core/source authority and execution host.
    /// Shared project contents may legitimately advance between checkpoints.
    pub fn query_desktop_evidence(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        grants: Option<&WorkspaceGrantStore>,
        id: WorkbenchId,
        execution_host_id: &str,
        class: Option<WorkbenchEvidenceClass>,
    ) -> Result<WorkbenchEvidenceQueryResult, AgentWorkflowError> {
        let workbench = self.open_desktop_evidence_workbench(memory,evidence,grants,id,execution_host_id)?;
        Ok(workbench.query_evidence(class))
    }

    /// Same exact verified retained bytes/limit contract as legacy evidence,
    /// without loading or inventing a legacy shadow dispatch receipt.
    #[allow(clippy::too_many_arguments)]
    pub fn query_desktop_evidence_material(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        grants: Option<&WorkspaceGrantStore>,
        id: WorkbenchId,
        execution_host_id: &str,
        class: Option<WorkbenchEvidenceClass>,
        maximum_total_bytes: u64,
    ) -> Result<super::agent::AgentWorkflowEvidenceMaterialQueryResult, AgentWorkflowError> {
        let workbench = self.open_desktop_evidence_workbench(memory,evidence,grants,id,execution_host_id)?;
        super::agent::query_workbench_evidence_material(&workbench,evidence,class,maximum_total_bytes)
    }

    fn open_desktop_evidence_workbench(
        &self, memory: &MemoryStore, evidence: &EvidenceStore,
        grants: Option<&WorkspaceGrantStore>, id: WorkbenchId, execution_host_id: &str,
    ) -> Result<PersistentWorkbench,AgentWorkflowError> {
        if self.workbench_storage_kind(id)? != Some(WorkbenchStorageKind::DesktopShared) {
            return Err(AgentWorkflowError::DispatchMismatch);
        }
        let (receipt,_,workbench)=self.open_desktop(memory,evidence,grants,id)?;
        if receipt.execution_host_id != execution_host_id {return Err(AgentWorkflowError::ScopeMismatch);}
        Ok(workbench)
    }

    /// Publish only private state for a new chat's exact selected host folder.
    /// No project directory is materialized and no source file is copied.
    pub fn prepare_desktop(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        grants: Option<&WorkspaceGrantStore>,
        catalog: &ProjectCatalog,
        request: &DesktopWorkflowRequest,
    ) -> Result<DesktopWorkflowDispatchView, AgentWorkflowError> {
        if !request.workbench_id.is_v7()
            || !request.task_id.is_v7()
            || !request.node_id.is_v7()
            || !valid_host(&request.execution_host_id)
            || request.created_at_ms < 0
            || request.expected_snapshot_sha256 == zero()
        {
            return Err(AgentWorkflowError::InvalidRequest);
        }
        let request_bytes = serde_json::to_vec(request)?;
        if request_bytes.len() as u64 > MAX_RECEIPT_BYTES {
            return Err(AgentWorkflowError::LimitExceeded);
        }
        let request_sha256 = Sha256Digest::hash(&request_bytes);
        if let Some(kind) = self.workbench_storage_kind(request.workbench_id)? {
            if kind != WorkbenchStorageKind::DesktopShared {
                return Err(AgentWorkflowError::SourceKindMismatch);
            }
            let retained = self.load_desktop_receipt(request.workbench_id)?;
            if retained.request_sha256 != request_sha256 {
                return Err(AgentWorkflowError::DispatchIdentityConflict);
            }
            return self.resume_desktop(memory, evidence, grants, request.workbench_id);
        }
        let binding = validate_active_binding(
            memory,
            evidence,
            request.task_id,
            request.node_id,
            &request.approval,
            request.approval_evidence_sha256,
            request.created_at_ms,
            false,
            false,
        )?;
        let pinned = pin_root(&request.source)?;
        if catalog.project_root() != pinned.path()
            || catalog.project_id() != request.source.index_id()
        {
            return Err(AgentWorkflowError::ScopeMismatch);
        }
        let snapshot = catalog
            .current_snapshot()
            .map_err(|_| AgentWorkflowError::DispatchMismatch)?
            .ok_or(AgentWorkflowError::DispatchMismatch)?;
        if snapshot.snapshot_sha256 != request.expected_snapshot_sha256 {
            return Err(AgentWorkflowError::DispatchMismatch);
        }
        let grant_definition_sha256 = validate_source(grants, &request.source, &binding, None)?;
        let identity = root_identity(&pinned)?;
        let source = DesktopSourceEvidence {
            source: request.source.clone(),
            root_identity: identity.clone(),
            grant_definition_sha256,
            initial_snapshot_sha256: snapshot.snapshot_sha256,
        };
        evidence.put_bytes(&request_bytes)?;
        let goal_evidence = evidence.put_bytes(&serde_json::to_vec(&binding.active)?)?;
        let source_evidence = evidence.put_bytes(&serde_json::to_vec(&source)?)?;
        let revision = format!(
            "desktop:{}:{}",
            request.source.index_id(),
            snapshot.workspace_revision
        );
        let final_entry = self.desktop_entry_path(request.workbench_id);
        let staging = tempfile::Builder::new()
            .prefix(".desktop-dispatch-")
            .tempdir_in(&self.entries_root)?;
        private_fs::restrict(staging.path())?;
        let mut workbench = create_bound_workbench(
            &staging.path().join("workbench"),
            &binding,
            request.workbench_id,
            revision.clone(),
            snapshot.snapshot_sha256,
            request.approval_evidence_sha256,
            request.created_at_ms,
        )?;
        for (class, label, sha) in [
            (
                WorkbenchEvidenceClass::GoalPlan,
                "approved task and current plan",
                goal_evidence.sha256,
            ),
            (
                WorkbenchEvidenceClass::GoalPlan,
                "owner execution approval",
                request.approval_evidence_sha256,
            ),
            (
                WorkbenchEvidenceClass::SourceSnapshot,
                "shared desktop project identity and initial index",
                source_evidence.sha256,
            ),
        ] {
            workbench.record_evidence(class, label, sha, request.created_at_ms)?;
        }
        let mut receipt = DesktopWorkflowDispatchReceipt {
            version: VERSION,
            workbench_id: request.workbench_id,
            owner_id: binding.active.goal.owner_id,
            conversation_id: binding.active.goal.conversation_id,
            execution_host_id: request.execution_host_id.clone(),
            task_id: request.task_id,
            goal_id: binding.active.goal.goal_id,
            goal_integrity_sha256: binding.active.goal.integrity_sha256,
            plan_id: binding.active.plan.plan_id,
            plan_revision: binding.active.plan.revision,
            plan_integrity_sha256: binding.active.plan.integrity_sha256,
            node_id: request.node_id,
            node_attempt_count: binding.node_attempt_count,
            source: request.source.clone(),
            root_identity: identity,
            grant_definition_sha256,
            initial_snapshot_sha256: snapshot.snapshot_sha256,
            workspace_revision: revision,
            request_sha256,
            approval_evidence_sha256: request.approval_evidence_sha256,
            goal_plan_evidence_sha256: goal_evidence.sha256,
            source_evidence_sha256: source_evidence.sha256,
            entry_path: final_entry.clone(),
            workbench_path: final_entry.join("workbench"),
            workbench_definition_sha256: workbench.definition().integrity_sha256,
            start_event_id: EventId::new(),
            created_at_ms: request.created_at_ms,
            profile_sha256: self.profile_sha256,
            integrity_sha256: zero(),
        };
        receipt.integrity_sha256 = digest(&receipt)?;
        receipt.verify()?;
        let mut file =
            private_fs::create_file(&staging.path().join(DESKTOP_WORKFLOW_RECEIPT_FILE), false)?;
        file.write_all(&serde_json::to_vec(&receipt)?)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        drop(file);
        drop(workbench);
        sync_directory_tree(staging.path())?;
        let parent = Root::open(&self.entries_root).map_err(native_io)?;
        let staging_name = staging
            .path()
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or(AgentWorkflowError::UnsafeStateObject)?;
        let target = final_entry
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or(AgentWorkflowError::UnsafeStateObject)?;
        if let Err(error) = parent.rename_child_no_replace(staging_name, target) {
            if !path_entry_exists(&final_entry)? {
                return Err(native_io(error).into());
            }
            // Another exact publication may win; never replace its record.
            let existing = self.load_desktop_receipt(request.workbench_id)?;
            if existing.request_sha256 != request_sha256 {
                return Err(AgentWorkflowError::DispatchIdentityConflict);
            }
        } else {
            let _ = staging.keep();
        }
        sync_directory(&self.entries_root)?;
        self.resume_desktop(memory, evidence, grants, request.workbench_id)
    }

    /// Resume the same task/workbench IDs and shared directory after a restart.
    pub fn resume_desktop(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        grants: Option<&WorkspaceGrantStore>,
        id: WorkbenchId,
    ) -> Result<DesktopWorkflowDispatchView, AgentWorkflowError> {
        let (receipt, binding, mut workbench) = self.open_desktop(memory, evidence, grants, id)?;
        memory.transition_plan_node(
            &PlanNodeTransition {
                event_id: receipt.start_event_id,
                plan_id: receipt.plan_id,
                plan_revision: receipt.plan_revision,
                node_id: receipt.node_id,
                expected_status: PlanNodeStatus::Ready,
                status: PlanNodeStatus::InProgress,
                occurred_at_ms: receipt.created_at_ms,
                workspace_revision: Some(receipt.workspace_revision.clone()),
                evidence: vec![],
                rationale: "start owner-selected shared desktop workbench".into(),
            },
            evidence,
        )?;
        if workbench.status() == WorkbenchStatus::Ready {
            workbench.start(receipt.created_at_ms)?;
        }
        workbench.integrity_check()?;
        let head =
            memory.plan_node_head(receipt.plan_id, receipt.plan_revision, receipt.node_id)?;
        if head.attempt_count != receipt.node_attempt_count
            || head.workspace_revision.as_deref() != Some(receipt.workspace_revision.as_str())
        {
            return Err(AgentWorkflowError::PlanNodeMismatch);
        }
        Ok(DesktopWorkflowDispatchView {
            model: model_view(&binding, workbench.model_view()),
            status: workbench.status(),
            receipt,
        })
    }

    /// Retain the selected directory's actual catalog state plus a verified
    /// private working-memory object. No project file is copied or frozen.
    #[allow(clippy::too_many_arguments)]
    pub fn checkpoint_desktop(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        grants: Option<&WorkspaceGrantStore>,
        catalog: &mut ProjectCatalog,
        id: WorkbenchId,
        working_memory_sha256: Sha256Digest,
        reason: &str,
        observed_at_ms: i64,
        catalog_observed_at: &str,
    ) -> Result<DesktopWorkflowCheckpointReceipt, AgentWorkflowError> {
        let (receipt, _, mut workbench) = self.open_desktop(memory, evidence, grants, id)?;
        if reason.trim().is_empty()
            || reason.len() > 4096
            || observed_at_ms < receipt.created_at_ms
            || working_memory_sha256 == zero()
        {
            return Err(AgentWorkflowError::InvalidRequest);
        }
        if catalog.project_root() != receipt.source.root()
            || catalog.project_id() != receipt.source.index_id()
        {
            return Err(AgentWorkflowError::ScopeMismatch);
        }
        // Verify before publishing any workbench checkpoint/evidence event.
        evidence.verify(working_memory_sha256)?;
        catalog
            .integrity_check()
            .map_err(|_| AgentWorkflowError::DispatchMismatch)?;
        catalog
            .refresh(catalog_observed_at)
            .map_err(|_| AgentWorkflowError::DispatchMismatch)?;
        let snapshot = catalog
            .current_snapshot()
            .map_err(|_| AgentWorkflowError::DispatchMismatch)?
            .ok_or(AgentWorkflowError::DispatchMismatch)?;
        let snapshot_evidence = evidence.put_bytes(&serde_json::to_vec(&snapshot)?)?;
        let mut checkpoint = DesktopWorkflowCheckpoint {
            version: VERSION,
            workbench_id: id,
            dispatch_sha256: receipt.integrity_sha256,
            source: receipt.source.clone(),
            root_identity: receipt.root_identity.clone(),
            snapshot_sha256: snapshot.snapshot_sha256,
            snapshot_evidence_sha256: snapshot_evidence.sha256,
            workspace_revision: snapshot.workspace_revision,
            working_memory_sha256,
            reason: reason.into(),
            observed_at_ms,
            integrity_sha256: zero(),
        };
        checkpoint.integrity_sha256 = digest(&checkpoint)?;
        checkpoint.verify()?;
        let retained = evidence.put_bytes(&serde_json::to_vec(&checkpoint)?)?;
        if workbench.status() == WorkbenchStatus::Checkpointed {
            if workbench.last_checkpoint_sha256() != Some(retained.sha256) {
                return Err(AgentWorkflowError::DispatchMismatch);
            }
        } else {
            if workbench.status() != WorkbenchStatus::Working {
                return Err(AgentWorkflowError::PlanNodeNotReady);
            }
            workbench.record_evidence(
                WorkbenchEvidenceClass::Checkpoint,
                "shared desktop checkpoint",
                retained.sha256,
                observed_at_ms,
            )?;
            workbench.checkpoint(retained.sha256, reason, observed_at_ms)?;
        }
        workbench.integrity_check()?;
        Ok(DesktopWorkflowCheckpointReceipt {
            checkpoint,
            evidence_sha256: retained.sha256,
        })
    }

    /// Recover the last verified native checkpoint while keeping the current
    /// shared directory mutable for other team members.
    pub fn retained_desktop_checkpoint(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        grants: Option<&WorkspaceGrantStore>,
        id: WorkbenchId,
    ) -> Result<Option<DesktopWorkflowCheckpointReceipt>, AgentWorkflowError> {
        let (receipt, _, workbench) = self.open_desktop(memory, evidence, grants, id)?;
        let Some(sha) = workbench.last_checkpoint_sha256() else {
            return Ok(None);
        };
        let retained = evidence.verify(sha)?;
        let bytes = evidence.read_verified(sha, retained.bytes, MAX_RECEIPT_BYTES)?;
        let checkpoint: DesktopWorkflowCheckpoint = serde_json::from_slice(&bytes)?;
        checkpoint.verify()?;
        let checkpoint_binding=if checkpoint.dispatch_sha256!=receipt.integrity_sha256 && path_entry_exists(&self.desktop_entry_path(id).join(DEVICE_RELOCATION_RECEIPT))? {
            let relocation:DesktopDeviceRelocation=serde_json::from_slice(&read_bounded(&self.desktop_entry_path(id).join(DEVICE_RELOCATION_RECEIPT),MAX_RECEIPT_BYTES)?)?;
            relocation.original
        }else{receipt.clone()};
        if checkpoint.workbench_id != id
            || checkpoint.dispatch_sha256 != checkpoint_binding.integrity_sha256
            || checkpoint.source != checkpoint_binding.source
            || checkpoint.root_identity != checkpoint_binding.root_identity
            || checkpoint.observed_at_ms < receipt.created_at_ms
        {
            return Err(AgentWorkflowError::DispatchMismatch);
        }
        evidence.verify(checkpoint.working_memory_sha256)?;
        let snapshot_object = evidence.verify(checkpoint.snapshot_evidence_sha256)?;
        let snapshot_bytes = evidence.read_verified(
            checkpoint.snapshot_evidence_sha256,
            snapshot_object.bytes,
            snapshot_object.bytes,
        )?;
        let snapshot: local_ai_project::ProjectSnapshot = serde_json::from_slice(&snapshot_bytes)?;
        if snapshot.project_id != receipt.source.index_id()
            || snapshot.snapshot_sha256 != checkpoint.snapshot_sha256
            || snapshot.workspace_revision != checkpoint.workspace_revision
        {
            return Err(AgentWorkflowError::DispatchMismatch);
        }
        Ok(Some(DesktopWorkflowCheckpointReceipt {
            checkpoint,
            evidence_sha256: sha,
        }))
    }

    /// Explicit continuation after a durable pause. The original creation/replay
    /// API remains unchanged and never invents a later resume timestamp.
    pub fn resume_desktop_at(
        &self,
        memory: &mut MemoryStore,
        evidence: &EvidenceStore,
        grants: Option<&WorkspaceGrantStore>,
        id: WorkbenchId,
        resumed_at_ms: i64,
    ) -> Result<DesktopWorkflowDispatchView, AgentWorkflowError> {
        let view = self.resume_desktop(memory, evidence, grants, id)?;
        if resumed_at_ms < view.receipt.created_at_ms {
            return Err(AgentWorkflowError::InvalidRequest);
        }
        let mut workbench = PersistentWorkbench::open(&view.receipt.workbench_path)?;
        if workbench.status() == WorkbenchStatus::Checkpointed {
            let retained = self
                .retained_desktop_checkpoint(memory, evidence, grants, id)?
                .ok_or(AgentWorkflowError::DispatchMismatch)?;
            if resumed_at_ms < retained.checkpoint.observed_at_ms {
                return Err(AgentWorkflowError::InvalidRequest);
            }
            workbench.resume(retained.evidence_sha256, resumed_at_ms)?;
        }
        workbench.integrity_check()?;
        Ok(DesktopWorkflowDispatchView {
            status: workbench.status(),
            ..view
        })
    }

    /// Common tool binding for native factories. Mutable project state is
    /// settled by the live ProjectCatalog; the initial authority stays stable.
    pub fn recover_desktop_tool_binding(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        grants: Option<&WorkspaceGrantStore>,
        id: WorkbenchId,
        execution_host_id: &str,
    ) -> Result<AgentWorkflowToolBinding, AgentWorkflowError> {
        let (receipt, binding, workbench) = self.open_desktop(memory, evidence, grants, id)?;
        if receipt.execution_host_id != execution_host_id {
            return Err(AgentWorkflowError::ScopeMismatch);
        }
        if !matches!(
            workbench.status(),
            WorkbenchStatus::Working | WorkbenchStatus::Checkpointed
        ) {
            return Err(AgentWorkflowError::PlanNodeNotReady);
        }
        Ok(AgentWorkflowToolBinding {
            workbench_id: id,
            task_id: receipt.task_id,
            source_project_id: Some(receipt.source.index_id()),
            source_root: Some(receipt.source.root().to_path_buf()),
            plan_id: receipt.plan_id,
            plan_revision: receipt.plan_revision,
            plan_integrity_sha256: receipt.plan_integrity_sha256,
            node_id: receipt.node_id,
            node_attempt_count: receipt.node_attempt_count,
            workspace_revision: receipt.workspace_revision,
            workspace_state_sha256: receipt.initial_snapshot_sha256,
            workspace_path: receipt.source.root().to_path_buf(),
            status: workbench.status(),
            editable_scope: binding.node.editable_scope,
            access: tool_access_for_workbench(id, &binding.node.capability_requirements)?,
        })
    }

    fn open_desktop(
        &self,
        memory: &MemoryStore,
        evidence: &EvidenceStore,
        grants: Option<&WorkspaceGrantStore>,
        id: WorkbenchId,
    ) -> Result<
        (
            DesktopWorkflowDispatchReceipt,
            ActiveBinding,
            PersistentWorkbench,
        ),
        AgentWorkflowError,
    > {
        let receipt = self.load_desktop_receipt(id)?;
        if path_entry_exists(&receipt.entry_path.join(RECEIPT_FILE))? {
            return Err(AgentWorkflowError::DispatchMismatch);
        }
        let approval = load_approval(evidence, receipt.approval_evidence_sha256)?;
        let binding = validate_active_binding(
            memory,
            evidence,
            receipt.task_id,
            receipt.node_id,
            &approval,
            receipt.approval_evidence_sha256,
            receipt.created_at_ms,
            true,
            false,
        )?;
        if binding.active.goal.owner_id != receipt.owner_id
            || binding.active.goal.conversation_id != receipt.conversation_id
            || binding.active.goal.goal_id != receipt.goal_id
            || binding.active.goal.integrity_sha256 != receipt.goal_integrity_sha256
            || binding.active.plan.plan_id != receipt.plan_id
            || binding.active.plan.revision != receipt.plan_revision
            || binding.active.plan.integrity_sha256 != receipt.plan_integrity_sha256
            || binding.node_attempt_count != receipt.node_attempt_count
        {
            return Err(AgentWorkflowError::DispatchMismatch);
        }
        validate_json_evidence(evidence, receipt.goal_plan_evidence_sha256, &binding.active)?;
        let raw = evidence.verify(receipt.request_sha256)?;
        let request: DesktopWorkflowRequest = serde_json::from_slice(&evidence.read_verified(
            receipt.request_sha256,
            raw.bytes,
            MAX_RECEIPT_BYTES,
        )?)?;
        if request.workbench_id != id
            || request.task_id != receipt.task_id
            || request.node_id != receipt.node_id
            || request.source != receipt.source
            || request.execution_host_id != receipt.execution_host_id
            || request.expected_snapshot_sha256 != receipt.initial_snapshot_sha256
            || request.approval != approval
            || request.approval_evidence_sha256 != receipt.approval_evidence_sha256
            || request.created_at_ms != receipt.created_at_ms
        {
            return Err(AgentWorkflowError::DispatchMismatch);
        }
        let root = pin_root(&receipt.source)?;
        if root_identity(&root)? != receipt.root_identity {
            return Err(AgentWorkflowError::AuthorizationChanged);
        }
        validate_source(
            grants,
            &receipt.source,
            &binding,
            Some(receipt.grant_definition_sha256),
        )?;
        validate_json_evidence(
            evidence,
            receipt.source_evidence_sha256,
            &DesktopSourceEvidence {
                source: receipt.source.clone(),
                root_identity: receipt.root_identity.clone(),
                grant_definition_sha256: receipt.grant_definition_sha256,
                initial_snapshot_sha256: receipt.initial_snapshot_sha256,
            },
        )?;
        let workbench = PersistentWorkbench::open(&receipt.workbench_path)?;
        let d = workbench.definition();
        if d.integrity_sha256 != receipt.workbench_definition_sha256
            || d.workbench_id != id
            || d.task_id != receipt.task_id
            || d.goal_id != receipt.goal_id
            || d.goal_integrity_sha256 != receipt.goal_integrity_sha256
            || d.plan_id != receipt.plan_id
            || d.plan_revision != receipt.plan_revision
            || d.plan_integrity_sha256 != receipt.plan_integrity_sha256
            || d.node_id != receipt.node_id
            || d.node_attempt_count != receipt.node_attempt_count
            || d.workspace_revision != receipt.workspace_revision
            || d.source_snapshot_sha256 != receipt.initial_snapshot_sha256
            || d.owner_approval_sha256 != receipt.approval_evidence_sha256
            || d.material_scope_sha256 != binding.material_scope_sha256
            || d.architecture_sha256 != binding.architecture_sha256
            || d.dependencies_sha256 != binding.dependencies_sha256
            || d.acceptance_sha256 != binding.acceptance_sha256
            || d.verifier_identity_sha256 != binding.verifier_identity_sha256
            || d.created_at_ms != receipt.created_at_ms
        {
            return Err(AgentWorkflowError::DispatchMismatch);
        }
        workbench.integrity_check()?;
        Ok((receipt, binding, workbench))
    }

    fn load_desktop_receipt(
        &self,
        id: WorkbenchId,
    ) -> Result<DesktopWorkflowDispatchReceipt, AgentWorkflowError> {
        if !id.is_v7() {
            return Err(AgentWorkflowError::InvalidRequest);
        }
        let entry = self.desktop_entry_path(id);
        validate_private_directory(&entry)?;
        let path = entry.join(DESKTOP_WORKFLOW_RECEIPT_FILE);
        validate_private_file(&path)?;
        let receipt: DesktopWorkflowDispatchReceipt =
            serde_json::from_slice(&read_bounded(&path, MAX_RECEIPT_BYTES)?)?;
        receipt.verify()?;
        let receipt=if path_entry_exists(&entry.join(DEVICE_RELOCATION_RECEIPT))? {
            validate_private_file(&entry.join(DEVICE_RELOCATION_RECEIPT))?;
            let relocation:DesktopDeviceRelocation=serde_json::from_slice(&read_bounded(&entry.join(DEVICE_RELOCATION_RECEIPT),MAX_RECEIPT_BYTES)?)?;
            if relocation.version!=1||relocation.original!=receipt||relocation.authorization_sha256==zero(){return Err(AgentWorkflowError::DispatchMismatch)}
            let effective=relocation.effective;effective.verify()?;
            // A relocation changes execution bindings only. All original Core,
            // plan, workspace and independent verification identities survive.
            let mut expected=receipt.clone();expected.source=effective.source.clone();expected.root_identity=effective.root_identity.clone();expected.grant_definition_sha256=effective.grant_definition_sha256;
            expected.execution_host_id=effective.execution_host_id.clone();expected.entry_path=effective.entry_path.clone();expected.workbench_path=effective.workbench_path.clone();expected.profile_sha256=effective.profile_sha256;expected.request_sha256=effective.request_sha256;expected.source_evidence_sha256=effective.source_evidence_sha256;expected.integrity_sha256=effective.integrity_sha256;
            if expected!=effective||receipt.source.index_id()!=effective.source.index_id(){return Err(AgentWorkflowError::DispatchMismatch)}
            effective
        }else{receipt};
        if receipt.workbench_id != id
            || receipt.entry_path != entry
            || receipt.profile_sha256 != self.profile_sha256
        {
            return Err(AgentWorkflowError::DispatchMismatch);
        }
        Ok(receipt)
    }
    fn desktop_entry_path(&self, id: WorkbenchId) -> PathBuf {
        self.entries_root.join(format!("workbench-{id}"))
    }
}

fn validate_source(
    grants: Option<&WorkspaceGrantStore>,
    source: &DesktopWorkflowSource,
    binding: &ActiveBinding,
    expected_grant: Option<Option<Sha256Digest>>,
) -> Result<Option<Sha256Digest>, AgentWorkflowError> {
    let result = match source {
        DesktopWorkflowSource::Project {
            grant_id,
            project_id,
            canonical_root,
        } => {
            let grants = grants.ok_or(AgentWorkflowError::ScopeMismatch)?;
            grants.integrity_check()?;
            let view = grants.get(*grant_id)?;
            if view.status != WorkspaceGrantStatus::Active
                || view.definition.owner_id != binding.active.goal.owner_id
                || Some(view.definition.profile_id) != binding.active.goal.profile_id
                || view.definition.project_id != *project_id
                || binding.active.goal.project_id != Some(*project_id)
                || view.definition.canonical_root != *canonical_root
                || !view
                    .attached_conversations
                    .contains(&binding.active.goal.conversation_id)
            {
                return Err(AgentWorkflowError::AuthorizationChanged);
            }
            Some(view.definition.definition_sha256)
        }
        DesktopWorkflowSource::General { .. } => {
            if binding.active.goal.project_id.is_some() {
                return Err(AgentWorkflowError::ScopeMismatch);
            }
            None
        }
    };
    if expected_grant.is_some_and(|expected| expected != result) {
        return Err(AgentWorkflowError::AuthorizationChanged);
    }
    Ok(result)
}
fn pin_root(source: &DesktopWorkflowSource) -> Result<Root, AgentWorkflowError> {
    let root = Root::open(source.root()).map_err(native_io)?;
    if root.path() != source.root() {
        return Err(AgentWorkflowError::ScopeMismatch);
    }
    Ok(root)
}
fn root_identity(root: &Root) -> Result<DesktopRootIdentity, AgentWorkflowError> {
    let state = root.identity()?;
    Ok(DesktopRootIdentity {
        platform: std::env::consts::OS.into(),
        device: state.device,
        inode: state.inode,
    })
}
fn valid_host(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}
fn native_io(error: impl std::error::Error + Send + Sync + 'static) -> std::io::Error {
    std::io::Error::other(error)
}
fn zero() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}
fn digest<T: Serialize>(value: &T) -> Result<Sha256Digest, AgentWorkflowError> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}
