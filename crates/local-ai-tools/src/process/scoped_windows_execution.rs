//! Internal launch contracts. Implementations must verify retained owner/Core
//! authority and resource bindings before returning an actual program handle.
use super::{
    scoped_windows::{ScopedAuthority, ScopedInvocation},
    PinnedExecutable,
};
use local_ai_core::Sha256Digest;
use local_ai_isolation::BoundedCommandReceipt;
use serde::{Deserialize, Serialize};
use std::{fs::File, io};
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedExecutionProof {
    pub version: u16,
    pub invocation_sha256: Sha256Digest,
    pub scope_sha256: Sha256Digest,
    pub container_id: String,
    pub program: PinnedExecutable,
    /// Actual accepted program identity, never the bridge/proxy PID.
    pub process_id: u32,
    pub process_birth: u64,
    pub grant_receipt_sha256: Sha256Digest,
    pub launch_receipt_sha256: Sha256Digest,
}
#[derive(Clone, Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedBoundedReceipt {
    pub process: BoundedCommandReceipt,
    pub scoped_execution: ScopedExecutionProof,
    pub cleanup_receipt_sha256: Sha256Digest,
}
pub trait ScopedBoundedProcess: Send {
    fn process_id(&self) -> u32;
    fn proof(&self) -> &ScopedExecutionProof;
    fn wait_for_readiness(&mut self) -> io::Result<()>;
    fn release(&mut self, bytes: &[u8]) -> io::Result<()>;
    fn wait(
        self: Box<Self>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> io::Result<ScopedBoundedReceipt>;
}
pub trait ScopedStdioProcess: Send {
    fn process_id(&self) -> u32;
    fn proof(&self) -> &ScopedExecutionProof;
    /// Raw program pipes after the bridge's private startup exchange. No
    /// control header or cancellation JSON can enter the MCP data stream.
    fn take_stdin(&mut self) -> io::Result<File>;
    fn take_stdout(&mut self) -> io::Result<File>;
    fn take_stderr(&mut self) -> io::Result<File>;
    fn terminate(&mut self) -> io::Result<()>;
    fn wait(
        self: Box<Self>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> io::Result<ScopedBoundedReceipt>;
}
pub trait ScopedWindowsLauncher: Send + Sync {
    fn authority(&self) -> &ScopedAuthority;
    fn runtime_service(&self)->Option<&super::scoped_windows::ScopedRuntimeService>{None}
    fn start_bounded(
        &self,
        invocation: &ScopedInvocation,
    ) -> io::Result<Box<dyn ScopedBoundedProcess>>;
    fn start_stdio(&self, invocation: &ScopedInvocation)
        -> io::Result<Box<dyn ScopedStdioProcess>>;
}

impl ScopedExecutionProof {
    pub fn verify_for(&self, invocation: &ScopedInvocation) -> io::Result<()> {
        invocation
            .verify_identity()
            .map_err(|e| io::Error::other(e.to_string()))?;
        let zero = Sha256Digest::from_bytes([0; 32]);
        if self.version != 1
            || self.invocation_sha256 != invocation.invocation_sha256()
            || self.scope_sha256 != invocation.scope_sha256()
            || self.container_id != invocation.container_id()
            || self.program != invocation.request.program
            || self.process_id == 0
            || self.process_birth == 0
            || self.grant_receipt_sha256 == zero
            || self.launch_receipt_sha256 == zero
        {
            return Err(io::Error::other(
                "Scoped program launch proof differs from its exact invocation/custody",
            ));
        }
        Ok(())
    }
}
impl ScopedBoundedReceipt {
    pub fn verify_for(&self, invocation: &ScopedInvocation) -> io::Result<()> {
        invocation
            .verify_identity()
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.scoped_execution.verify_for(invocation)?;
        let proof = &self.scoped_execution;
        let zero = Sha256Digest::from_bytes([0; 32]);
        if proof.version != 1
            || proof.invocation_sha256 != invocation.invocation_sha256()
            || proof.scope_sha256 != invocation.scope_sha256()
            || proof.container_id != invocation.container_id()
            || proof.program != invocation.request.program
            || proof.process_id == 0
            || proof.process_id != self.process.process_id
            || proof.process_birth == 0
            || proof.grant_receipt_sha256 == zero
            || proof.launch_receipt_sha256 == zero
            || self.cleanup_receipt_sha256 == zero
        {
            return Err(io::Error::other(
                "Scoped execution receipt differs from its exact invocation/program/custody",
            ));
        }
        Ok(())
    }
}
pub(crate) fn retain_scoped_result(
    evidence: &local_ai_store::EvidenceStore,
    invocation: &ScopedInvocation,
    result: &ScopedBoundedReceipt,
) -> io::Result<Sha256Digest> {
    result.verify_for(invocation)?;
    for sha in [
        result.scoped_execution.grant_receipt_sha256,
        result.scoped_execution.launch_receipt_sha256,
        result.cleanup_receipt_sha256,
    ] {
        evidence
            .verify(sha)
            .map_err(|e| io::Error::other(e.to_string()))?;
    }
    let bytes=serde_json::to_vec(&serde_json::json!({"schema":"local-ai.scoped-native-execution-link.v1","invocation_sha256":invocation.invocation_sha256(),"scoped_execution":result.scoped_execution,"cleanup_receipt_sha256":result.cleanup_receipt_sha256})).map_err(io::Error::other)?;
    Ok(evidence
        .put_bytes(&bytes)
        .map_err(|e| io::Error::other(e.to_string()))?
        .sha256)
}
