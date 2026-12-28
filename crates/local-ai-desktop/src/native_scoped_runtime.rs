//! Native helper authority derived from the actual native worker episode.
//! These retained records are controller evidence, never model instructions.
use crate::{execution_context::DesktopExecutionContext, platform::CumulativePlatform};
use local_ai_core::Sha256Digest;
use local_ai_memory::{WorkerLane, WorkerLeaseHead, WorkerLeaseStatus};
use local_ai_store::EvidenceStore;
use local_ai_tools::process::{
    native_windows::{NativeScopedRuntimeEvidence, NativeScopedWindowsLauncher},
    scoped_windows::{ScopedAuthority, ScopedRuntimeService},
    scoped_windows_execution::ScopedWindowsLauncher,
};
use serde_json::json;
use std::{io, sync::Arc};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct NativeScopedRuntimeBinding {
    pub authority: ScopedAuthority,
    pub service: ScopedRuntimeService,
}

impl NativeScopedRuntimeBinding {
    pub fn retain(
        platform: &CumulativePlatform,
        context: &DesktopExecutionContext,
        runtime_sha256: Sha256Digest,
    ) -> io::Result<Self> {
        let fail =
            || io::Error::other("Native helper requires its actual active native resource lease");
        let session = context.session();
        let lease = platform
            .memory()
            .worker_lease_head(session.task_id, resource_lane(context))
            .map_err(|_| fail())?;
        validate_lease(context, &lease)?;
        let evidence = platform.evidence();
        evidence.verify(runtime_sha256).map_err(io::Error::other)?;
        let desktop = evidence
            .put_bytes(&serde_json::to_vec(&json!({
                "version": 1,
                "execution_host_id": context.host_id(),
                "conversation_id": context.conversation_id(),
                "owner_id": session.owner_id,
                "task_id": session.task_id,
                "workbench_id": session.workbench_id,
                "project_root": context.target().root(),
                "ledger_path": platform.layout().ledger.canonicalize()?,
            }))?)
            .map_err(io::Error::other)?;
        let lease_evidence = evidence
            .put_bytes(&serde_json::to_vec(&lease)?)
            .map_err(io::Error::other)?;
        let mut service = ScopedRuntimeService {
            version: 1,
            execution_host_id: context.host_id().into(),
            conversation_id: context.conversation_id(),
            task_id: session.task_id,
            workbench_id: session.workbench_id,
            worker_lease_id: lease.lease_id,
            worker_id: lease.worker_id,
            lease_generation: lease.generation,
            worker_lease_integrity_sha256: lease.integrity_sha256,
            runtime_profile_evidence_sha256: runtime_sha256,
            service_name: "native.directory.runtime".into(),
            service_profile_sha256: runtime_sha256,
            startup_intent_evidence_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        let mut intent = serde_json::to_value(&service)?;
        let fields = intent.as_object_mut().ok_or_else(fail)?;
        fields.remove("startup_intent_evidence_sha256");
        fields.insert(
            "worker_lease_evidence_sha256".into(),
            json!(lease_evidence.sha256),
        );
        service.startup_intent_evidence_sha256 = evidence
            .put_bytes(&serde_json::to_vec(&intent)?)
            .map_err(io::Error::other)?
            .sha256;
        Ok(Self {
            authority: ScopedAuthority {
                version: 1,
                execution_host_id: context.host_id().into(),
                chat_id: None,
                conversation_id: context.conversation_id(),
                owner_id: Some(session.owner_id),
                task_id: Some(session.task_id),
                workbench_id: Some(session.workbench_id),
                project_root: context.target().root().to_path_buf(),
                desktop_binding_evidence_sha256: desktop.sha256,
                runtime_profile_evidence_sha256: runtime_sha256,
            },
            service,
        })
    }

    /// Constructor verifies retained membership and pins without launching a
    /// process. Each operation still verifies its actual attempt and scopes.
    pub fn launcher(&self, evidence: &EvidenceStore) -> io::Result<Arc<dyn ScopedWindowsLauncher>> {
        let receipt = evidence
            .verify(self.authority.runtime_profile_evidence_sha256)
            .map_err(io::Error::other)?;
        let bytes = evidence
            .read_verified(receipt.sha256, receipt.bytes, 16 * 1024 * 1024)
            .map_err(io::Error::other)?;
        let runtime: NativeScopedRuntimeEvidence = serde_json::from_slice(&bytes)?;
        Ok(Arc::new(NativeScopedWindowsLauncher::new(
            runtime.process_immediate,
            self.authority.clone(),
            self.service.clone(),
            evidence.root().to_path_buf(),
        )?))
    }
}

fn validate_lease(context: &DesktopExecutionContext, lease: &WorkerLeaseHead) -> io::Result<()> {
    let session = context.session();
    if lease.status != WorkerLeaseStatus::Active
        || lease.lane != resource_lane(context)
        || lease.generation == 0
        || !lease.lease_id.is_v7()
        || !lease.worker_id.is_v7()
        || lease.task_id != session.task_id
        || lease.plan_id != session.plan_id
        || lease.plan_revision != session.plan_revision
        || lease.plan_integrity_sha256 != session.plan_integrity_sha256
    {
        return Err(io::Error::other(
            "Native helper resource lease does not match the actual native worker episode",
        ));
    }
    Ok(())
}

fn resource_lane(context: &DesktopExecutionContext) -> WorkerLane {
    // The native foreground UI runs in the existing durable Background worker
    // episode. Do not invent a second Foreground lease for the same chat.
    if context.uses_owned_chat_core() {
        WorkerLane::Background
    } else {
        WorkerLane::Foreground
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cumulative_agent_session::CumulativeAgentSessionScope,
        execution_context::DesktopProjectTarget,
    };
    use local_ai_core::*;

    #[test]
    fn helper_episode_cannot_borrow_another_task_plan_or_released_background_lease() {
        let temp = tempfile::tempdir().unwrap();
        let session = CumulativeAgentSessionScope {
            owner_id: OwnerId::new(),
            workbench_id: WorkbenchId::new(),
            task_id: TaskId::new(),
            plan_id: PlanId::new(),
            plan_revision: 2,
            plan_integrity_sha256: Sha256Digest::hash(b"accepted plan"),
            node_id: PlanNodeId::new(),
        };
        let context = DesktopExecutionContext::new(
            "desktop".into(),
            "D1".into(),
            ConversationId::new(),
            session.clone(),
            DesktopProjectTarget::General {
                index_id: ProjectId::new(),
                working_directory: temp.path().into(),
            },
            temp.path(),
        )
        .unwrap();
        let lease = WorkerLeaseHead {
            task_id: session.task_id,
            lane: WorkerLane::Foreground,
            lease_id: WorkerLeaseId::new(),
            worker_id: WorkerId::new(),
            generation: 1,
            status: WorkerLeaseStatus::Active,
            plan_id: session.plan_id,
            plan_revision: session.plan_revision,
            plan_integrity_sha256: session.plan_integrity_sha256,
            acquired_at_ms: 1,
            last_heartbeat_at_ms: 1,
            expires_at_ms: 100,
            hard_deadline_at_ms: 100,
            transition_count: 1,
            last_event_id: EventId::new(),
            last_checkpoint_id: None,
            last_checkpoint_sha256: None,
            integrity_sha256: Sha256Digest::hash(b"retained current lease"),
        };
        validate_lease(&context, &lease).unwrap();
        let mut wrong = lease.clone();
        wrong.task_id = TaskId::new();
        assert!(validate_lease(&context, &wrong).is_err());
        let mut wrong = lease.clone();
        wrong.plan_revision += 1;
        assert!(validate_lease(&context, &wrong).is_err());
        let mut wrong = lease.clone();
        wrong.plan_integrity_sha256 = Sha256Digest::hash(b"other plan");
        assert!(validate_lease(&context, &wrong).is_err());
        let mut wrong = lease.clone();
        wrong.lane = WorkerLane::Background;
        assert!(validate_lease(&context, &wrong).is_err());
        for status in [WorkerLeaseStatus::Released, WorkerLeaseStatus::Expired] {
            let mut wrong = lease.clone();
            wrong.status = status;
            assert!(validate_lease(&context, &wrong).is_err());
        }
        let mut wrong = lease.clone();
        wrong.generation = 0;
        assert!(validate_lease(&context, &wrong).is_err());
        assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 0);
        let app = temp.path().join("app");
        let cid = ConversationId::new();
        let owned_chat = app.join("tool-runtime/chats").join(cid.to_string());
        for path in [
            &app,
            &app.join("tool-runtime"),
            &app.join("tool-runtime/chats"),
            &owned_chat,
            &owned_chat.join("core"),
            &temp.path().join("working"),
        ] {
            local_ai_host::private_fs::create_directory(path).unwrap();
        }
        let owned = DesktopExecutionContext::for_owned_chat(
            "desktop".into(),
            "D1".into(),
            cid,
            session,
            DesktopProjectTarget::General {
                index_id: ProjectId::new(),
                working_directory: temp.path().join("working"),
            },
            &app,
        )
        .unwrap();
        let mut native_lease = lease;
        native_lease.lane = WorkerLane::Background;
        validate_lease(&owned, &native_lease).unwrap();
        native_lease.lane = WorkerLane::Foreground;
        assert!(validate_lease(&owned, &native_lease).is_err());
    }
}
