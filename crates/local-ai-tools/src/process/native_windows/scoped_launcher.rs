//! Retained native execution binding. Construction is read-only; a runtime
//! service receipt is never a substitute for verifying concrete launch scopes.
mod engine;
mod resources;
pub(super) mod preflight;
use super::{WindowsProcessProfile, validate_profile, verify_executable};
use crate::process::{
    scoped_windows::{ScopedAuthority, ScopedInvocation, ScopedRuntimeService},
    scoped_windows_execution::{ScopedBoundedProcess, ScopedStdioProcess, ScopedWindowsLauncher},
};
use local_ai_core::{ConversationId, Sha256Digest};
use local_ai_store::{EvidenceStore, EvidenceStoreRuntimeReceipt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{io, path::PathBuf};
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeScopedRuntimeEvidence {
    pub version: u16,
    pub execution_host_id: String,
    pub conversation_id: ConversationId,
    pub runtime_manifest_evidence_sha256: Sha256Digest,
    pub process_immediate: WindowsProcessProfile,
    pub process_durable: WindowsProcessProfile,
    pub bound_tools: Value,
    pub bound_research: Value,
    pub evidence_store: EvidenceStoreRuntimeReceipt,
}
pub struct NativeScopedWindowsLauncher {
    pub(super) profile: WindowsProcessProfile,
    pub(super) authority: ScopedAuthority,
    pub(super) service: ScopedRuntimeService,
    pub(super) evidence: EvidenceStore,
    pub(super) runtime: NativeScopedRuntimeEvidence,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LauncherSeed {
    pub profile: WindowsProcessProfile,
    pub authority: ScopedAuthority,
    pub service: ScopedRuntimeService,
    pub evidence_root: PathBuf,
}
impl LauncherSeed {
    pub fn open(&self) -> io::Result<NativeScopedWindowsLauncher> {
        NativeScopedWindowsLauncher::new(
            self.profile.clone(),
            self.authority.clone(),
            self.service.clone(),
            self.evidence_root.clone(),
        )
    }
}
fn error(message: &str) -> io::Error {
    io::Error::other(message)
}
fn read_value(evidence: &EvidenceStore, sha: Sha256Digest) -> io::Result<Value> {
    let receipt = evidence
        .verify(sha)
        .map_err(|_| error("Scoped native evidence could not be verified"))?;
    let bytes = evidence
        .read_verified(sha, receipt.bytes, 16 * 1024 * 1024)
        .map_err(|_| error("Scoped native evidence exceeds its verified bound"))?;
    serde_json::from_slice(&bytes)
        .map_err(|_| error("Scoped native evidence has an invalid typed document"))
}
impl NativeScopedWindowsLauncher {
    pub(super) fn verify_invocation(&self, invocation: &ScopedInvocation) -> io::Result<()> {
        resources::verify(self, invocation)
    }
    pub fn new(
        profile: WindowsProcessProfile,
        authority: ScopedAuthority,
        service: ScopedRuntimeService,
        evidence_root: PathBuf,
    ) -> io::Result<Self> {
        let mut validation = profile.clone();
        if validation.shells.is_empty() {
            validation.shells = super::installed_shells()
                .map_err(|_| error("Installed native shell identities unavailable"))?;
        }
        validate_profile(&validation)
            .map_err(|_| error("Scoped native process profile is unavailable"))?;
        let project = authority
            .project_root
            .canonicalize()
            .map_err(|_| error("Selected scoped project is unavailable"))?;
        if profile.chat_id != authority.conversation_id
            || profile
                .workspace_root
                .as_deref()
                .and_then(|root| root.canonicalize().ok())
                != Some(project)
            || authority.version != 1
            || authority.execution_host_id.is_empty()
            || authority.owner_id.is_none()
            || authority.task_id != Some(service.task_id)
            || authority.workbench_id != Some(service.workbench_id)
            || service.version != 1
            || service.execution_host_id != authority.execution_host_id
            || service.conversation_id != authority.conversation_id
            || service.runtime_profile_evidence_sha256 != authority.runtime_profile_evidence_sha256
            || service.lease_generation == 0
        {
            return Err(error(
                "Scoped native execution identity does not match its actual task and desktop",
            ));
        }
        let evidence = EvidenceStore::open_existing(&evidence_root, 16 * 1024 * 1024)
            .map_err(|_| error("Scoped native evidence custody is unavailable"))?;
        let desktop = read_value(&evidence, authority.desktop_binding_evidence_sha256)?;
        if desktop["version"] != 1 {
            return Err(error("Retained scoped desktop binding version is invalid"));
        }
        for (field, expected) in [
            ("execution_host_id", json!(authority.execution_host_id)),
            ("conversation_id", json!(authority.conversation_id)),
            ("owner_id", json!(authority.owner_id)),
            ("task_id", json!(authority.task_id)),
            ("workbench_id", json!(authority.workbench_id)),
            ("project_root", json!(authority.project_root)),
        ] {
            if desktop[field] != expected {
                return Err(error(
                    "Retained scoped desktop binding does not match the selected task",
                ));
            }
        }
        let runtime: NativeScopedRuntimeEvidence = serde_json::from_value(read_value(
            &evidence,
            authority.runtime_profile_evidence_sha256,
        )?)
        .map_err(|_| error("The full retained native runtime profile is missing"))?;
        runtime
            .evidence_store
            .verify()
            .map_err(|_| error("Retained scoped evidence store identity is invalid"))?;
        if runtime.evidence_store.root != evidence_root.canonicalize()? {
            return Err(error(
                "Retained scoped evidence store belongs to another runtime",
            ));
        }
        let evidence =
            EvidenceStore::open_existing(&evidence_root, runtime.evidence_store.max_object_bytes)
                .map_err(|_| error("Accepted scoped evidence custody is unavailable"))?;
        if evidence
            .runtime_receipt()
            .map_err(|_| error("Accepted scoped evidence custody changed"))?
            != runtime.evidence_store
        {
            return Err(error("Accepted scoped evidence configuration changed"));
        }
        if runtime.version != 1
            || runtime.execution_host_id != authority.execution_host_id
            || runtime.conversation_id != authority.conversation_id
            || (runtime.process_immediate != profile && runtime.process_durable != profile)
            || !runtime.bound_tools.is_object()
            || !runtime.bound_research.is_object()
            || runtime.bound_tools["process_immediate"] != json!(runtime.process_immediate)
            || runtime.bound_tools["process_durable"] != json!(runtime.process_durable)
        {
            return Err(error(
                "Selected scoped resources are not members of the full retained runtime",
            ));
        }
        let manifest = read_value(&evidence, runtime.runtime_manifest_evidence_sha256)?;
        if manifest["execution_host_id"] != authority.execution_host_id
            || manifest["execution_os"] != "windows"
            || !manifest["tools"].is_object()
            || !manifest["research"].is_object()
        {
            return Err(error(
                "The original full native runtime manifest could not be verified",
            ));
        }
        let startup = read_value(&evidence, service.startup_intent_evidence_sha256)?;
        let fields = serde_json::to_value(&service)
            .map_err(|_| error("Scoped runtime service identity is invalid"))?;
        for (field, value) in fields
            .as_object()
            .ok_or_else(|| error("Scoped service fields missing"))?
        {
            if field != "startup_intent_evidence_sha256" && startup[field] != *value {
                return Err(error(
                    "The actual worker/resource startup intent does not match retained evidence",
                ));
            }
        }
        // The admitted whole-runtime seed is independently retained; concrete
        // tool/program resources are checked on each operation, not by this SHA alone.
        evidence
            .verify(service.service_profile_sha256)
            .map_err(|_| error("Accepted runtime service profile is unavailable"))?;
        for pin in [&profile.worker, &profile.supervisor] {
            let _pin = verify_executable(pin)
                .map_err(|_| error("Scoped native adapter identity changed"))?;
        }
        if let Some(access) = &profile.project_access {
            let _pin = verify_executable(&access.adapter)
                .map_err(|_| error("Scoped native grant adapter identity changed"))?;
            if let Some(proxy) = &access.scoped_program {
                let _pin = verify_executable(proxy)
                    .map_err(|_| error("Scoped native program proxy identity changed"))?;
            }
        }
        Ok(Self {
            profile,
            authority,
            service,
            evidence,
            runtime,
        })
    }
}
impl ScopedWindowsLauncher for NativeScopedWindowsLauncher {
    fn authority(&self) -> &ScopedAuthority {
        &self.authority
    }
    fn runtime_service(&self) -> Option<&ScopedRuntimeService> {
        Some(&self.service)
    }
    fn start_bounded(
        &self,
        invocation: &ScopedInvocation,
    ) -> io::Result<Box<dyn ScopedBoundedProcess>> {
        Ok(Box::new(engine::Program::launch(self, invocation, true)?))
    }
    fn start_stdio(
        &self,
        invocation: &ScopedInvocation,
    ) -> io::Result<Box<dyn ScopedStdioProcess>> {
        Ok(Box::new(engine::Program::launch(self, invocation, false)?))
    }
}
