//! Resolve one retained workbench without confusing a shared desktop directory
//! with a historical isolated candidate. The retained storage kind is authority;
//! a failed native lookup never falls back to a shadow workspace.
use crate::execution_context::{DesktopExecutionContext, DesktopProjectTarget};
use crate::platform::{CumulativePlatformError, CumulativeWorkbenchSource};
use local_ai_core::WorkbenchId;
use local_ai_memory::MemoryStore;
use local_ai_project::WorkspaceGrantStore;
use local_ai_store::EvidenceStore;
use local_ai_tools::{
    AgentWorkflowError, AgentWorkflowManager, AgentWorkflowToolBinding, ShadowWorkspaceManager,
    WorkbenchStorageKind,
};

/// The factory alone may reopen legacy changed candidates or frozen completion
/// audits. Ordinary effects retain the original prepare-versus-recover choice.
/// Native state always uses its own retained host, selected root and task scope.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_workbench_tool_binding(
    workflows: &AgentWorkflowManager,
    memory: &mut MemoryStore,
    evidence: &EvidenceStore,
    grants: &WorkspaceGrantStore,
    shadow: &ShadowWorkspaceManager,
    source: CumulativeWorkbenchSource,
    workbench_id: WorkbenchId,
    require_unchanged_candidate: bool,
    allow_legacy_factory_recovery: bool,
    context: Option<&DesktopExecutionContext>,
) -> Result<AgentWorkflowToolBinding, CumulativePlatformError> {
    match workflows.workbench_storage_kind(workbench_id)? {
        Some(WorkbenchStorageKind::DesktopShared) => {
            if source != CumulativeWorkbenchSource::Directory {
                return Err(CumulativePlatformError::ChangedToolWorkbenchBinding);
            }
            let context = context.ok_or(CumulativePlatformError::ChangedToolWorkbenchBinding)?;
            context
                .verify_roots()
                .map_err(|_| CumulativePlatformError::ChangedToolWorkbenchBinding)?;
            let scope = context.session();
            if scope.workbench_id != workbench_id {
                return Err(CumulativePlatformError::ChangedToolWorkbenchBinding);
            }
            let active = memory.active_goal_plan(scope.task_id)?;
            let project_matches = match context.target() {
                DesktopProjectTarget::Project { project_id, .. } => {
                    active.goal.project_id == Some(*project_id)
                }
                DesktopProjectTarget::General { .. } => active.goal.project_id.is_none(),
            };
            if active.goal.owner_id != scope.owner_id
                || active.goal.conversation_id != context.conversation_id()
                || active.plan.plan_id != scope.plan_id
                || active.plan.revision != scope.plan_revision
                || active.plan.integrity_sha256 != scope.plan_integrity_sha256
                || !active
                    .plan
                    .nodes
                    .iter()
                    .any(|node| node.node_id == scope.node_id)
                || !project_matches
            {
                return Err(CumulativePlatformError::ChangedToolWorkbenchBinding);
            }
            let binding = workflows.recover_desktop_tool_binding(
                memory,
                evidence,
                Some(grants),
                workbench_id,
                context.host_id(),
            )?;
            if binding.workbench_id != scope.workbench_id
                || binding.task_id != scope.task_id
                || binding.plan_id != scope.plan_id
                || binding.plan_revision != scope.plan_revision
                || binding.plan_integrity_sha256 != scope.plan_integrity_sha256
                || binding.node_id != scope.node_id
                || binding.source_root.as_deref() != Some(context.target().root())
                || binding.workspace_path != context.target().root()
                || binding.source_project_id != Some(context.target().index_id())
            {
                return Err(CumulativePlatformError::ChangedToolWorkbenchBinding);
            }
            Ok(binding)
        }
        Some(WorkbenchStorageKind::LegacyShadow) => {
            let result = match (source, require_unchanged_candidate) {
                (CumulativeWorkbenchSource::Directory, true) => workflows
                    .prepare_directory_tool_binding(memory, evidence, shadow, grants, workbench_id),
                (CumulativeWorkbenchSource::Directory, false) => workflows
                    .recover_directory_tool_binding(memory, evidence, shadow, grants, workbench_id),
                (CumulativeWorkbenchSource::Attachment, true) => workflows
                    .prepare_attachment_tool_binding(memory, evidence, shadow, workbench_id),
                (CumulativeWorkbenchSource::Attachment, false) => workflows
                    .recover_attachment_tool_binding(memory, evidence, shadow, workbench_id),
            };
            if !allow_legacy_factory_recovery || source != CumulativeWorkbenchSource::Directory {
                return Ok(result?);
            }
            match result {
                Err(AgentWorkflowError::CandidateChanged) => Ok(workflows
                    .recover_directory_tool_binding(
                        memory,
                        evidence,
                        shadow,
                        grants,
                        workbench_id,
                    )?),
                Err(AgentWorkflowError::PlanNodeNotReady) => Ok(workflows
                    .recover_directory_completion_audit_tool_binding(
                        memory,
                        evidence,
                        shadow,
                        grants,
                        workbench_id,
                    )?),
                result => Ok(result?),
            }
        }
        None => Err(AgentWorkflowError::DispatchMismatch.into()),
    }
}
