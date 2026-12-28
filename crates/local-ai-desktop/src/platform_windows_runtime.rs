//! Native process/MCP construction for the existing cumulative runtime session.
//! This module owns no catalog, tool selection, model or recovery policy.
use local_ai_core::{ConversationId, Sha256Digest};
use local_ai_host::{filesystem::Root, private_fs};
use local_ai_store::EvidenceStore;
use local_ai_tools::process::{
    DurableTerminalError, McpBridgeError, McpStdioProfile, NativeMcpStdioClient,
    WindowsAccessMode, WindowsMcpProcessProfile, WindowsMcpProcessRunner,
    native_windows::{
        WindowsDurableTerminalManager, WindowsProcessError, WindowsProcessManager,
        WindowsProcessProfile, WindowsTerminalSupervisorProfile,
    },
    verify_pinned_executable,
};
use std::{
    io,
    path::{Path, PathBuf},
};

pub(crate) struct WindowsRuntimeAssemblyRequest<'a> {
    pub immediate: WindowsProcessProfile,
    pub durable: WindowsProcessProfile,
    pub terminal: WindowsTerminalSupervisorProfile,
    pub mcp_process: WindowsMcpProcessProfile,
    pub mcp: McpStdioProfile,
    pub execution_root: &'a Path,
    /// Controller-selected private state root for this chat/runtime.
    pub runtime_root: &'a Path,
    pub conversation_id: ConversationId,
    pub scoped_runtime: Option<crate::native_scoped_runtime::NativeScopedRuntimeBinding>,
}

pub(crate) struct WindowsRuntimeManagers {
    pub process_immediate: WindowsProcessManager,
    pub process_durable: WindowsProcessManager,
    pub terminal_durable: WindowsDurableTerminalManager,
    pub mcp_documents: NativeMcpStdioClient,
    // Preserve native path custody for the assembled session lifetime.
    _execution: Root,
    _runtime: Root,
    _evidence: Root,
}

impl WindowsRuntimeManagers {
    /// Both immediate surfaces must bind the same actual native profile/hash.
    pub fn process_immediate_durable(&self) -> &WindowsProcessManager {
        &self.process_immediate
    }
}

#[derive(Debug, thiserror::Error)]
pub enum WindowsRuntimeAssemblyError {
    #[error("Native runtime execution/chat/private-state binding mismatch")]
    Binding,
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Process(#[from] WindowsProcessError),
    #[error(transparent)]
    Terminal(#[from] DurableTerminalError),
    #[error(transparent)]
    Mcp(#[from] McpBridgeError),
}

type Result<T> = std::result::Result<T, WindowsRuntimeAssemblyError>;

/// Bind selected host paths before constructing managers or starting MCP.
/// Incoming profiles retain their actual pinned binaries, access mode, command
/// limits and protocol settings; only controller-owned session paths/IDs change.
pub(crate) fn assemble(
    request: WindowsRuntimeAssemblyRequest<'_>,
    evidence: &EvidenceStore,
) -> Result<WindowsRuntimeManagers> {
    let WindowsRuntimeAssemblyRequest {
        mut immediate,
        mut durable,
        mut terminal,
        mut mcp_process,
        mcp,
        execution_root,
        runtime_root,
        conversation_id,
        scoped_runtime,
    } = request;
    if !conversation_id.is_v7()
        || immediate.mode != durable.mode
        || immediate.mode != terminal.mode
        || immediate.mode != mcp_process.mode
    {
        return Err(WindowsRuntimeAssemblyError::Binding);
    }
    let execution = canonical_root(execution_root)?;
    let runtime = private_root(runtime_root)?;
    let evidence_pin = private_root(evidence.root())?;
    let immediate_root = private_child(&runtime, "durable-immediate-processes")?;
    let durable_root = private_child(&runtime, "durable-processes")?;
    let terminal_root = private_child(&runtime, "durable-terminals")?;
    for profile in [&mut immediate, &mut durable] {
        profile.chat_id = conversation_id;
        profile.workspace_root = Some(execution.path().to_path_buf());
        profile.evidence_root = evidence_pin.path().to_path_buf();
        verify_pinned_executable(&profile.worker)?;
        verify_pinned_executable(&profile.supervisor)?;
        for shell in &profile.shells {
            verify_pinned_executable(shell)?;
        }
    }
    immediate.state_root = immediate_root;
    // This is the supported command maximum, not a monitoring/control deadline.
    // Each command's actual timeout still comes from its typed request/default.
    immediate.maximum_timeout_ms = local_ai_core::process_timeout::MAX_PROCESS_TIMEOUT_MS;
    durable.state_root = durable_root;
    terminal.chat_id = conversation_id;
    terminal.workspace_root = execution.path().to_path_buf();
    terminal.state_root = terminal_root;
    terminal.evidence_root = evidence_pin.path().to_path_buf();
    // Keep terminal.control_timeout_ms as acknowledgment waiting only. It is
    // never copied into a process lifetime or background command timeout.
    mcp_process.workspace_root = execution.path().to_path_buf();
    evidence.put_bytes(&serde_json::to_vec(&serde_json::json!({
        "version":1,"service":"native.documents","chat_process_mode":immediate.mode,
        "helper_process_mode":mcp_process.mode,"route":if mcp_process.mode==WindowsAccessMode::Full {"normal_host"} else {"scoped"},
        "project_root":execution.path(),"process_profile":mcp_process,"server_profile":mcp
    })).map_err(io::Error::other)?).map_err(io::Error::other)?;

    let process_immediate = WindowsProcessManager::new(immediate)?;
    let process_durable = WindowsProcessManager::new(durable)?;
    let terminal_durable = WindowsDurableTerminalManager::new(terminal)?;
    validate_managers(
        &process_immediate,
        &process_durable,
        &terminal_durable,
        execution.path(),
        runtime.path(),
        evidence_pin.path(),
        conversation_id,
    )?;
    // These native hashes are fallible. Never replace an error with dummy
    // identities or hashes synthesized from Linux isolation fields.
    let _: Sha256Digest = process_immediate.configuration_sha256()?;
    let _: Sha256Digest = process_immediate.isolation_sha256()?;
    let _: Sha256Digest = process_durable.configuration_sha256()?;
    let _: Sha256Digest = process_durable.isolation_sha256()?;
    let _: Sha256Digest = terminal_durable.configuration_sha256();
    let _: Sha256Digest = terminal_durable.isolation_profile_sha256()?;
    let runtime_trees = mcp_process.runtime_trees.clone();
    let mcp_runner = if mcp_process.mode == WindowsAccessMode::Full {
        WindowsMcpProcessRunner::deferred(mcp_process)?
    } else { WindowsMcpProcessRunner::new(mcp_process)? };
    let mcp_runner = if let Some(binding) = scoped_runtime.filter(|_|mcp_runner.profile().mode==WindowsAccessMode::Limited) {
        let scratch = private_child(&runtime, "mcp-scratch")?;
        mcp_runner.with_scoped_launcher(binding.launcher(evidence)?, binding.service.clone(),
            runtime_trees, scratch, std::sync::Arc::new(evidence.clone()))
    } else { mcp_runner };
    if mcp_runner.profile().workspace_root != execution.path() {
        return Err(WindowsRuntimeAssemblyError::Binding);
    }
    let mcp_documents = if mcp_runner.profile().mode == WindowsAccessMode::Full {
        NativeMcpStdioClient::deferred_documents(mcp_runner, mcp)?
    } else { NativeMcpStdioClient::start(&mcp_runner, mcp)? };
    if mcp_documents.native_process_profile().workspace_root != execution.path() {
        return Err(WindowsRuntimeAssemblyError::Binding);
    }
    Ok(WindowsRuntimeManagers {
        process_immediate,
        process_durable,
        terminal_durable,
        mcp_documents,
        _execution: execution,
        _runtime: runtime,
        _evidence: evidence_pin,
    })
}

fn validate_managers(
    immediate: &WindowsProcessManager,
    durable: &WindowsProcessManager,
    terminal: &WindowsDurableTerminalManager,
    execution: &Path,
    runtime: &Path,
    evidence: &Path,
    conversation: ConversationId,
) -> Result<()> {
    for (manager, child) in [
        (immediate, "durable-immediate-processes"),
        (durable, "durable-processes"),
    ] {
        let profile = manager.profile();
        if profile.chat_id != conversation
            || profile.workspace_root.as_deref() != Some(execution)
            || profile.state_root != runtime.join(child)
            || profile.evidence_root != evidence
        {
            return Err(WindowsRuntimeAssemblyError::Binding);
        }
    }
    let profile = terminal.profile();
    if profile.chat_id != conversation
        || profile.workspace_root != execution
        || profile.state_root != runtime.join("durable-terminals")
        || profile.evidence_root != evidence
    {
        return Err(WindowsRuntimeAssemblyError::Binding);
    }
    Ok(())
}

fn canonical_root(path: &Path) -> Result<Root> {
    if !local_ai_host::is_canonical_path(path)? {
        return Err(WindowsRuntimeAssemblyError::Binding);
    }
    Ok(Root::open(path)?)
}

fn private_root(path: &Path) -> Result<Root> {
    let root = canonical_root(path)?;
    if !private_fs::is_owner_private(root.path())? {
        return Err(WindowsRuntimeAssemblyError::Binding);
    }
    Ok(root)
}

fn private_child(parent: &Root, name: &str) -> Result<PathBuf> {
    let path = parent.path().join(name);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            private_fs::create_directory(&path)?;
            private_fs::sync_directory(parent.path())?;
        }
        Err(error) => return Err(error.into()),
    }
    let child = parent.open_directory(name).map_err(io::Error::other)?;
    if !private_fs::is_owner_private(child.path())? {
        return Err(WindowsRuntimeAssemblyError::Binding);
    }
    Ok(child.path().to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_runtime_children_are_private_stable_and_do_not_repair_public_state() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("runtime \u{03a9}");
        private_fs::create_directory(&path).unwrap();
        let runtime = private_root(&path).unwrap();
        let first = private_child(&runtime, "durable-processes").unwrap();
        assert_eq!(private_child(&runtime, "durable-processes").unwrap(), first);
        assert!(private_fs::is_owner_private(&first).unwrap());
        let public = temp.path().join("public");
        std::fs::create_dir(&public).unwrap();
        assert!(!private_fs::is_owner_private(&public).unwrap());
        assert!(private_root(&public).is_err());
        assert!(!private_fs::is_owner_private(&public).unwrap());
        let occupied = runtime.path().join("durable-terminals");
        std::fs::write(&occupied, b"owner file").unwrap();
        assert!(private_child(&runtime, "durable-terminals").is_err());
        assert_eq!(std::fs::read(occupied).unwrap(), b"owner file");
    }
}
