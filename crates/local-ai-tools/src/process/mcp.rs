use super::ProcessRunRequest;
#[cfg(target_os = "linux")]
use super::{LinuxProcessRunner, ProcessRunnerError};
use crate::catalog::{
    CatalogError, EffectClass, PinnedToolAttempt, QualificationState, ToolCatalog, ToolDescriptor,
    ToolHealth, ToolName, ToolRegistration, ToolResourceCost, ToolVersion,
};
use local_ai_controller::{
    ActionObservation, ActionProposal, ActionReconciler, ActionStatus, ToolExecutor,
};
use local_ai_core::{ActionId, CapabilityName, EgressPolicy, Locality, Sha256Digest};
use local_ai_store::{EvidenceError, EvidenceStore};
use rmcp::{
    model::{
        CallToolRequestParams, CallToolResponse, JsonObject, ProtocolVersion, RequestMetaObject,
    },
    serve_client_with_lifecycle,
    service::{RxJsonRpcMessage, TxJsonRpcMessage},
    transport::{async_rw::AsyncRwTransport, Transport},
    ClientLifecycleMode,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::{
    collections::BTreeSet,
    pin::Pin,
    process::Stdio,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc as std_mpsc, Arc,
    },
    task::{Context, Poll},
    thread,
    time::Duration,
};
use thiserror::Error;
use tokio::{
    io::{AsyncRead, ReadBuf},
    sync::mpsc,
    time::timeout,
};

const PROFILE_VERSION: u32 = 1;
const MAX_TOOLS: usize = 2_048;
const MAX_RESULT_BYTES: u64 = 64 * 1024 * 1024;
const ACTION_METADATA_KEY: &str = "io.local-ai/action";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum McpLifecycle {
    Legacy2025November,
    Modern2026July,
}

/// Locally admitted authority for one isolated STDIO MCP server.
///
/// Descriptions and annotations returned by the server are metadata only. The
/// effects, locality, egress policy, and capabilities in this profile are the
/// authority used by the controller.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct McpStdioProfile {
    pub version: u32,
    pub server_name: ToolName,
    pub process: ProcessRunRequest,
    pub lifecycle: McpLifecycle,
    pub startup_timeout_ms: u64,
    pub call_timeout_ms: u64,
    pub shutdown_timeout_ms: u64,
    pub maximum_tools: usize,
    pub maximum_result_bytes: u64,
    pub effects: Vec<EffectClass>,
    pub locality: Locality,
    pub egress_policy: EgressPolicy,
    pub required_capabilities: Vec<CapabilityName>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct McpImportedTool {
    pub source_name: String,
    pub catalog_name: ToolName,
    pub title: String,
    pub description: String,
    pub input_schema: Value,
    pub source_output_schema: Option<Value>,
    pub definition_sha256: Sha256Digest,
    /// Untrusted hints retained for inspection; never translated into grants.
    pub server_annotations: Option<Value>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct McpCallReceipt {
    pub server_name: ToolName,
    pub source_tool_name: String,
    pub catalog_tool_name: ToolName,
    pub definition_sha256: Sha256Digest,
    pub action_id: Option<ActionId>,
    pub invocation: McpInvocation,
    pub is_error: bool,
    pub content: Value,
    pub structured_content: Option<Value>,
    pub result_sha256: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum McpInvocation {
    /// Compatibility path for callers outside the durable controller.
    #[default]
    Legacy,
    Execute,
    Reconcile,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct McpActionMetadata {
    version: u32,
    action_id: ActionId,
    arguments_sha256: Sha256Digest,
    mode: McpInvocation,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct McpToolIdentity {
    pub version: ToolVersion,
    pub adapter_revision: String,
    pub adapter_sha256: Sha256Digest,
    pub qualification: QualificationState,
    pub qualification_evidence_sha256: Option<Sha256Digest>,
    pub health: ToolHealth,
}

pub struct NativeMcpStdioClient {
    #[cfg(windows)]
    deferred: Option<DeferredNativeMcp>,
    #[cfg(windows)]
    native_process_profile: super::mcp_windows::WindowsMcpProcessProfile,
    #[cfg(windows)]
    native_scoped_binding: Option<super::mcp_windows::ScopedMcpBinding>,
    profile: McpStdioProfile,
    tools: Vec<McpImportedTool>,
    configuration_sha256: Sha256Digest,
    isolation_profile_sha256: Sha256Digest,
    server_program_sha256: Sha256Digest,
    process_id: u32,
    commands: mpsc::Sender<WorkerCommand>,
    worker: Option<thread::JoinHandle<Result<(), McpBridgeError>>>,
}

#[cfg(windows)]
struct DeferredNativeMcp {
    runner: super::mcp_windows::WindowsMcpProcessRunner,
    adapter_source_sha256: Option<Sha256Digest>,
    live: std::sync::OnceLock<Box<NativeMcpStdioClient>>,
    initializing: std::sync::Mutex<()>,
}

#[cfg(windows)]
fn document_contract_source(_source: Option<&[u8]>) -> (&'static str, Option<Sha256Digest>) {
    // External document adapters are not bundled in the public repository;
    // return the retained schema contract without admitting execution until an
    // explicitly verified source payload is provided.
    (include_str!("document_simple_tool_contract.json"), None)
}

#[cfg(windows)]
fn configured_document_contract(profile: &McpStdioProfile) -> (&'static str, Option<Sha256Digest>) {
    let source=profile.process.arguments.iter().find(|arg|arg.ends_with(".py"))
        .and_then(|arg| {
            use std::io::Read;
            let path=std::path::Path::new(arg);
            if !path.is_absolute(){return None;}
            let root=local_ai_host::filesystem::Root::open(path.parent()?).ok()?;
            let (mut file,before)=root.open_read(path.file_name()?.to_str()?).ok()?;
            if before.links!=1 || before.size<1 || before.size>2*1024*1024{return None;}
            let mut bytes=Vec::new();Read::by_ref(&mut file).take(2*1024*1024+1).read_to_end(&mut bytes).ok()?;
            if bytes.len()>2*1024*1024 || local_ai_host::filesystem::file_state(&file).ok()?!=before {return None;}
            Some(bytes)
        });
    document_contract_source(source.as_deref())
}

enum WorkerCommand {
    Call {
        source_name: String,
        expected_definition_sha256: Sha256Digest,
        arguments: JsonObject,
        action: Option<McpActionMetadata>,
        response: std_mpsc::SyncSender<Result<McpCallReceipt, McpBridgeError>>,
    },
    Shutdown,
}

pub(super) struct PreparedMcpProcess {
    pub command_path: std::path::PathBuf,
    pub arguments: Vec<String>,
    pub working_directory: std::path::PathBuf,
    pub environment: std::collections::BTreeMap<String, String>,
    pub policy_file: Option<tempfile::NamedTempFile>,
    pub _executable_guards: Vec<std::fs::File>,
    pub _workspace: Option<local_ai_host::filesystem::Root>,
    #[cfg(windows)]
    pub scoped: Option<super::mcp_windows::PreparedScopedMcp>,
}

struct WorkerStartup {
    tools: Vec<McpImportedTool>,
    process_id: u32,
}

struct BoundedLineReader<R> {
    inner: R,
    maximum_line_bytes: usize,
    current_line_bytes: usize,
    exceeded: Arc<AtomicBool>,
    maximum_session_bytes: Option<u64>,
    session_bytes: u64,
}

impl<R> BoundedLineReader<R> {
    const fn new(inner: R, maximum_line_bytes: usize, exceeded: Arc<AtomicBool>) -> Self {
        Self {
            inner,
            maximum_line_bytes,
            current_line_bytes: 0,
            exceeded,
            maximum_session_bytes: None,
            session_bytes: 0,
        }
    }
    fn with_session_limit(mut self, maximum: Option<u64>) -> Self {
        self.maximum_session_bytes = maximum;
        self
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for BoundedLineReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buffer.filled().len();
        match Pin::new(&mut this.inner).poll_read(context, buffer) {
            Poll::Ready(Ok(())) => {
                this.session_bytes = this
                    .session_bytes
                    .saturating_add((buffer.filled().len() - before) as u64);
                if this
                    .maximum_session_bytes
                    .is_some_and(|max| this.session_bytes > max)
                {
                    this.exceeded.store(true, Ordering::Release);
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "MCP session exceeded admitted byte limit",
                    )));
                }
                for byte in &buffer.filled()[before..] {
                    if *byte == b'\n' {
                        this.current_line_bytes = 0;
                    } else {
                        this.current_line_bytes = this.current_line_bytes.saturating_add(1);
                        if this.current_line_bytes > this.maximum_line_bytes {
                            this.exceeded.store(true, Ordering::Release);
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "MCP response frame exceeded the admitted byte limit",
                            )));
                        }
                    }
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

struct BoundedChildTransport<R, W>
where
    R: AsyncRead,
    W: tokio::io::AsyncWrite,
{
    protocol: AsyncRwTransport<rmcp::RoleClient, R, W>,
    child: Option<tokio::process::Child>,
    shutdown_timeout: Duration,
    #[cfg(windows)]
    _job: Option<local_ai_host::windows_job::WindowsJob>,
    #[cfg(windows)]
    scoped: Option<(
        Box<dyn super::scoped_windows_execution::ScopedStdioProcess>,
        super::mcp_windows::PreparedScopedMcp,
    )>,
}

impl<R, W> Transport<rmcp::RoleClient> for BoundedChildTransport<R, W>
where
    R: AsyncRead + Send + Unpin,
    W: tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    type Error = std::io::Error;

    fn send(
        &mut self,
        item: TxJsonRpcMessage<rmcp::RoleClient>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        self.protocol.send(item)
    }

    fn receive(
        &mut self,
    ) -> impl Future<Output = Option<RxJsonRpcMessage<rmcp::RoleClient>>> + Send {
        self.protocol.receive()
    }

    async fn close(&mut self) -> Result<(), Self::Error> {
        self.protocol.close().await?;
        if let Some(mut child) = self.child.take() {
            if let Ok(result) = timeout(self.shutdown_timeout, child.wait()).await {
                result?;
            } else {
                child.kill().await?;
                child.wait().await?;
            }
        }
        #[cfg(windows)]
        if let Some((child, prepared)) = self.scoped.take() {
            let grace = self.shutdown_timeout;
            tokio::task::spawn_blocking(move || {
                let start = std::time::Instant::now();
                let result = child.wait(&mut || start.elapsed() >= grace)?;
                super::scoped_windows_execution::retain_scoped_result(
                    &prepared.binding.evidence,
                    &prepared.invocation,
                    &result,
                )?;
                Ok::<_, std::io::Error>(())
            })
            .await
            .map_err(std::io::Error::other)??;
        }
        Ok(())
    }
}

impl NativeMcpStdioClient {
    /// Keep the built-in document inventory available without starting Office
    /// during unrelated file/process work. The actual server must advertise the
    /// exact retained definitions before the first document action can execute.
    #[cfg(windows)]
    pub fn deferred_documents(
        runner: super::mcp_windows::WindowsMcpProcessRunner,
        profile: McpStdioProfile,
    ) -> Result<Self, McpBridgeError> {
        validate_profile(&profile)?;
        if profile.server_name.as_str() != "libreoffice" || runner.profile().mode != super::WindowsAccessMode::Full {
            return Err(McpBridgeError::InvalidProfile);
        }
        let (contract, adapter_source_sha256)=configured_document_contract(&profile);
        let declared: Vec<rmcp::model::Tool> = serde_json::from_str(contract)?;
        let tools = import_tools(&profile, &declared)?;
        let program = runner.profile().programs.get(&profile.process.program).ok_or(McpBridgeError::InvalidProfile)?;
        let server_program_sha256 = program.sha256;
        // These bind declared configuration; neither represents a completed handshake.
        let configuration_sha256 = digest_json(&("deferred-native-documents-v1", runner.profile(), &profile, &tools, adapter_source_sha256))?;
        let isolation_profile_sha256 = digest_json(&("native-documents-execution-policy-v1", runner.profile().mode, &runner.profile().workspace_root, &runner.profile().fixed_environment))?;
        let native_process_profile = runner.profile().clone();
        let (commands, receiver) = mpsc::channel(1);
        drop(receiver);
        Ok(Self { native_process_profile, native_scoped_binding: None, profile, tools,
            configuration_sha256, isolation_profile_sha256, server_program_sha256,
            process_id: 0, commands, worker: None,
            deferred: Some(DeferredNativeMcp { runner, adapter_source_sha256, live: std::sync::OnceLock::new(), initializing: std::sync::Mutex::new(()) }) })
    }
    #[cfg(target_os = "linux")]
    pub fn start(
        runner: &LinuxProcessRunner<'_>,
        profile: McpStdioProfile,
    ) -> Result<Self, McpBridgeError> {
        validate_profile(&profile)?;
        let prepared = runner.prepare_persistent_stdio(&profile.process)?;
        let server_program_sha256 = prepared.program.sha256;
        let configuration_sha256 = digest_json(&(
            runner.configuration_sha256(),
            runner.isolation_profile_sha256(),
            &profile,
        ))?;
        let isolation_profile_sha256 = runner.isolation_profile_sha256();
        let launch = PreparedMcpProcess {
            command_path: runner.profile().bubblewrap.path.clone(),
            arguments: prepared.arguments,
            working_directory: prepared.working_directory,
            environment: Default::default(),
            policy_file: Some(prepared.policy_file),
            _executable_guards: Vec::new(),
            _workspace: None,
        };
        Self::start_prepared(
            profile,
            launch,
            configuration_sha256,
            isolation_profile_sha256,
            server_program_sha256,
        )
    }

    #[cfg(windows)]
    pub fn start(
        runner: &super::mcp_windows::WindowsMcpProcessRunner,
        profile: McpStdioProfile,
    ) -> Result<Self, McpBridgeError> {
        validate_profile(&profile)?;
        let (launch, configuration_sha256, isolation_profile_sha256, server_program_sha256) =
            runner.prepare(&profile)?;
        Self::start_prepared(
            profile,
            launch,
            configuration_sha256,
            isolation_profile_sha256,
            server_program_sha256,
            runner.profile().clone(),
        )
    }

    fn start_prepared(
        profile: McpStdioProfile,
        prepared: PreparedMcpProcess,
        configuration_sha256: Sha256Digest,
        isolation_profile_sha256: Sha256Digest,
        server_program_sha256: Sha256Digest,
        #[cfg(windows)] native_process_profile: super::mcp_windows::WindowsMcpProcessProfile,
    ) -> Result<Self, McpBridgeError> {
        let (commands, command_receiver) = mpsc::channel(32);
        let (startup_sender, startup_receiver) = std_mpsc::sync_channel(1);
        let worker_profile = profile.clone();
        #[cfg(windows)]
        let native_scoped_binding = prepared
            .scoped
            .as_ref()
            .map(|prepared| prepared.binding.clone());
        let worker = thread::Builder::new()
            .name(format!("mcp-{}", profile.server_name))
            .spawn(move || {
                let result = tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .build()
                    .map_err(McpBridgeError::Io)
                    .and_then(|runtime| {
                        runtime.block_on(run_worker(
                            worker_profile,
                            prepared,
                            command_receiver,
                            startup_sender,
                        ))
                    });
                result
            })?;
        let startup = startup_receiver
            .recv()
            .map_err(|_| McpBridgeError::WorkerDisconnected)??;
        Ok(Self {
            #[cfg(windows)]
            deferred: None,
            #[cfg(windows)]
            native_process_profile,
            #[cfg(windows)]
            native_scoped_binding,
            profile,
            tools: startup.tools,
            configuration_sha256,
            isolation_profile_sha256,
            server_program_sha256,
            process_id: startup.process_id,
            commands,
            worker: Some(worker),
        })
    }

    /// Actual native launch profile, retained for an exact restart; never rebuilt
    /// from an unrelated immediate-command manager or model configuration.
    #[cfg(windows)]
    #[must_use]
    pub fn native_process_profile(&self) -> &super::mcp_windows::WindowsMcpProcessProfile {
        &self.native_process_profile
    }
    /// Reopens only this actual admitted resource episode. A future worker must
    /// obtain fresh authority through the normal native runtime assembly.
    #[cfg(windows)]
    pub fn native_process_runner(
        &self,
    ) -> Result<super::mcp_windows::WindowsMcpProcessRunner, McpBridgeError> {
        let runner =
            super::mcp_windows::WindowsMcpProcessRunner::new(self.native_process_profile.clone())?;
        Ok(if let Some(binding) = &self.native_scoped_binding {
            runner.with_scoped_launcher(
                binding.launcher.clone(),
                binding.service.clone(),
                binding.runtime_trees.clone(),
                binding.scratch_root.clone(),
                binding.evidence.clone(),
            )
        } else {
            runner
        })
    }

    #[must_use]
    pub fn profile(&self) -> &McpStdioProfile {
        &self.profile
    }

    #[must_use]
    pub fn tools(&self) -> &[McpImportedTool] {
        &self.tools
    }

    #[must_use]
    pub const fn configuration_sha256(&self) -> Sha256Digest {
        self.configuration_sha256
    }

    #[must_use]
    pub const fn isolation_profile_sha256(&self) -> Sha256Digest {
        self.isolation_profile_sha256
    }

    #[must_use]
    pub const fn server_program_sha256(&self) -> Sha256Digest {
        self.server_program_sha256
    }

    /// Return the admitted MCP server's outer sandbox process identity.
    #[must_use]
    pub fn process_id(&self) -> u32 {
        #[cfg(windows)]
        if let Some(deferred) = &self.deferred {
            return deferred.live.get().map_or(0, |client|client.process_id());
        }
        self.process_id
    }

    pub fn registrations(
        &self,
        identity: &McpToolIdentity,
    ) -> Result<Vec<ToolRegistration>, CatalogError> {
        self.tools
            .iter()
            .map(|tool| {
                Ok(ToolRegistration {
                    descriptor: ToolDescriptor {
                        name: tool.catalog_name.clone(),
                        version: identity.version.clone(),
                        title: tool.title.clone(),
                        summary: tool.description.clone(),
                        keywords: vec![
                            "mcp".into(),
                            self.profile.server_name.to_string(),
                            tool.catalog_name.to_string(),
                        ],
                        effects: self.profile.effects.clone(),
                        locality: self.profile.locality,
                        egress_policy: self.profile.egress_policy,
                        required_capabilities: self.profile.required_capabilities.clone(),
                        resource_cost: ToolResourceCost::default(),
                        adapter_revision: identity.adapter_revision.clone(),
                        adapter_sha256: identity.adapter_sha256,
                        runtime_sha256: Some(self.server_program_sha256),
                        health: {
                            let mut health = identity.health.clone();
                            #[cfg(windows)]
                            if self.deferred.is_some() {
                                health.detail = if self.deferred.as_ref().is_some_and(|deferred|deferred.adapter_source_sha256.is_none()) {
                                    "Accepted document inventory retained; configured helper source is missing or unrecognized. Document calls return a repairable not-executed error until its exact source/contract is restored.".into()
                                } else { "Configured document contract matched its retained adapter source; helper executable and protocol are verified on first document call (not started by registration)".into() };
                            }
                            health
                        },
                        qualification: identity.qualification,
                        qualification_evidence_sha256: identity.qualification_evidence_sha256,
                    },
                    input_schema: tool.input_schema.clone(),
                    output_schema: Some(mcp_output_schema()),
                })
            })
            .collect()
    }

    pub fn call(
        &self,
        catalog_name: &ToolName,
        arguments: &Value,
    ) -> Result<McpCallReceipt, McpBridgeError> {
        self.call_with_action(catalog_name, arguments, None)
    }

    fn call_for_action(
        &self,
        catalog_name: &ToolName,
        arguments: &Value,
        action_id: ActionId,
        mode: McpInvocation,
    ) -> Result<McpCallReceipt, McpBridgeError> {
        debug_assert!(matches!(
            mode,
            McpInvocation::Execute | McpInvocation::Reconcile
        ));
        let action = McpActionMetadata {
            version: 1,
            action_id,
            arguments_sha256: digest_json(arguments)?,
            mode,
        };
        self.call_with_action(catalog_name, arguments, Some(action))
    }

    fn call_with_action(
        &self,
        catalog_name: &ToolName,
        arguments: &Value,
        action: Option<McpActionMetadata>,
    ) -> Result<McpCallReceipt, McpBridgeError> {
        #[cfg(windows)]
        if let Some(deferred) = &self.deferred {
            if deferred.live.get().is_none() {
                let _initializing = deferred.initializing.lock().map_err(|_|McpBridgeError::HelperUnavailable("Document initialization state unavailable".into()))?;
                if deferred.live.get().is_none() {
                let (contract, source)=configured_document_contract(&self.profile);
                let source=source.ok_or_else(||McpBridgeError::HelperUnavailable("Configured document helper source has no retained contract. Restore/register the accepted helper payload; no document action executed.".into()))?;
                if deferred.adapter_source_sha256.is_some_and(|expected|expected!=source) {
                    return Err(McpBridgeError::HelperUnavailable("Configured document adapter source changed after registration; refresh its exact registered contract before retrying.".into()));
                }
                let definitions:Vec<rmcp::model::Tool>=serde_json::from_str(contract)?;
                if import_tools(&self.profile,&definitions)? != self.tools {
                    return Err(McpBridgeError::HelperUnavailable("Configured document schema changed after registration; refresh the exact contract before retrying.".into()));
                }
                // Reconstruct with the ordinary constructor to verify current
                // executable/runtime pins, not just the configured declaration.
                let runner = super::mcp_windows::WindowsMcpProcessRunner::new(deferred.runner.profile().clone())
                    .map_err(|error| McpBridgeError::HelperUnavailable(error.to_string()))?;
                let client = Self::start(&runner, self.profile.clone()).map_err(|error| McpBridgeError::HelperUnavailable(error.to_string()))?;
                if client.tools != self.tools {
                    return Err(McpBridgeError::HelperUnavailable("Document helper definitions changed; no document action executed. Refresh the registered document contract before retrying.".into()));
                }
                // Cache only a validated live server. A failed initialization
                // executed no action and may be retried after local repair.
                let _ = deferred.live.set(Box::new(client));
                }
            }
            return deferred.live.get().expect("initialized under singleflight lock").call_with_action(catalog_name, arguments, action);
        }
        let imported = self
            .tools
            .iter()
            .find(|tool| &tool.catalog_name == catalog_name)
            .ok_or_else(|| McpBridgeError::UnknownTool(catalog_name.clone()))?;
        let arguments = arguments
            .as_object()
            .cloned()
            .ok_or(McpBridgeError::ArgumentsMustBeObject)?;
        let (response, receiver) = std_mpsc::sync_channel(1);
        self.commands
            .blocking_send(WorkerCommand::Call {
                source_name: imported.source_name.clone(),
                expected_definition_sha256: imported.definition_sha256,
                arguments,
                action,
                response,
            })
            .map_err(|_| McpBridgeError::WorkerDisconnected)?;
        receiver
            .recv()
            .map_err(|_| McpBridgeError::WorkerDisconnected)?
    }

    pub fn shutdown(mut self) -> Result<(), McpBridgeError> {
        self.stop_worker()
    }

    fn stop_worker(&mut self) -> Result<(), McpBridgeError> {
        let _ = self.commands.blocking_send(WorkerCommand::Shutdown);
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| McpBridgeError::WorkerPanicked)??;
        }
        Ok(())
    }
}

impl Drop for NativeMcpStdioClient {
    fn drop(&mut self) {
        let _ = self.stop_worker();
    }
}

async fn run_worker(
    profile: McpStdioProfile,
    prepared: PreparedMcpProcess,
    mut commands: mpsc::Receiver<WorkerCommand>,
    startup_sender: std_mpsc::SyncSender<Result<WorkerStartup, McpBridgeError>>,
) -> Result<(), McpBridgeError> {
    let response_too_large = Arc::new(AtomicBool::new(false));
    let initialized = initialize_service(&profile, &prepared, response_too_large.clone()).await;
    let (mut service, imported, process_id) = match initialized {
        Ok(initialized) => initialized,
        Err(error) => {
            let _ = startup_sender.send(Err(error));
            return Ok(());
        }
    };
    if startup_sender
        .send(Ok(WorkerStartup {
            tools: imported,
            process_id,
        }))
        .is_err()
    {
        let _ = service
            .close_with_timeout(Duration::from_millis(profile.shutdown_timeout_ms))
            .await;
        return Ok(());
    }

    while let Some(request) = commands.recv().await {
        match request {
            WorkerCommand::Shutdown => break,
            WorkerCommand::Call {
                source_name,
                expected_definition_sha256,
                arguments,
                action,
                response,
            } => {
                let call = call_checked(
                    &profile,
                    &service,
                    &source_name,
                    expected_definition_sha256,
                    arguments,
                    action,
                    &response_too_large,
                );
                if let Ok(result) =
                    timeout(Duration::from_millis(profile.call_timeout_ms), call).await
                {
                    let poisoned = matches!(result, Err(McpBridgeError::ResponseFrameTooLarge));
                    let _ = response.send(result);
                    if poisoned {
                        break;
                    }
                } else {
                    let _ = response.send(Err(McpBridgeError::CallTimedOut));
                    break;
                }
            }
        }
    }
    let _policy_file = prepared.policy_file;
    let closed = service
        .close_with_timeout(Duration::from_millis(profile.shutdown_timeout_ms))
        .await;
    #[cfg(windows)]
    if prepared.scoped.is_some() {
        closed.map_err(|error| McpBridgeError::Io(std::io::Error::other(error.to_string())))?;
    }
    #[cfg(not(windows))]
    let _ = closed;

    Ok(())
}

async fn initialize_service(
    profile: &McpStdioProfile,
    prepared: &PreparedMcpProcess,
    response_too_large: Arc<AtomicBool>,
) -> Result<
    (
        rmcp::service::RunningService<rmcp::RoleClient, ()>,
        Vec<McpImportedTool>,
        u32,
    ),
    McpBridgeError,
> {
    type Reader = Box<dyn AsyncRead + Send + Unpin>;
    type Writer = Box<dyn tokio::io::AsyncWrite + Send + Unpin>;
    #[cfg(windows)]
    let (stdout, stdin, process_id, child, job, scoped): (Reader, Writer, _, _, _, _) =
        if let Some(scoped) = &prepared.scoped {
            let mut child = scoped.binding.launcher.start_stdio(&scoped.invocation)?;
            let process_id = child.process_id();
            if let Err(error) = child.proof().verify_for(&scoped.invocation) {
                child.terminate()?;
                return Err(error.into());
            }
            if child.proof().process_id != process_id {
                child.terminate()?;
                return Err(std::io::Error::other("MCP actual program PID mismatch").into());
            }
            for sha in [
                child.proof().grant_receipt_sha256,
                child.proof().launch_receipt_sha256,
            ] {
                if let Err(error) = scoped.binding.evidence.verify(sha) {
                    child.terminate()?;
                    return Err(std::io::Error::other(error.to_string()).into());
                }
            }
            let stdout = tokio::fs::File::from_std(child.take_stdout()?);
            let stdin = tokio::fs::File::from_std(child.take_stdin()?);
            let stderr = child.take_stderr()?;
            // Drain without retaining secrets; session custody/limits remain owned
            // by the scoped supervisor. Never merge stderr/control bytes into RPC.
            // Match the original persistent MCP contract: stderr is discarded
            // continuously. Its diagnostic budget is retention, never a total
            // service-output stop or data injected into the RPC stream.
            tokio::task::spawn_blocking(move || {
                let mut reader = stderr;
                let _ = std::io::copy(&mut reader, &mut std::io::sink());
            });
            (
                Box::new(stdout) as Reader,
                Box::new(stdin) as Writer,
                process_id,
                None,
                None,
                Some((
                    child,
                    super::mcp_windows::PreparedScopedMcp {
                        binding: scoped.binding.clone(),
                        invocation: scoped.invocation.clone(),
                        scratch: scoped.scratch.clone(),
                    },
                )),
            )
        } else {
            let mut command = tokio::process::Command::new(&prepared.command_path);
            command
                .args(&prepared.arguments)
                .env_clear()
                .envs(&prepared.environment)
                .current_dir(&prepared.working_directory)
                .kill_on_drop(true);

            command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());

            let (mut child, job) =
                local_ai_host::windows_job::WindowsJob::spawn_async(&mut command)?;
            let process_id = child.id().ok_or_else(|| {
                std::io::Error::other("isolated MCP server has no process identity")
            })?;
            let stdout = child.stdout.take().ok_or_else(|| {
                std::io::Error::other("isolated MCP server stdout was not captured")
            })?;
            let stdin = child.stdin.take().ok_or_else(|| {
                std::io::Error::other("isolated MCP server stdin was not captured")
            })?;
            (
                Box::new(stdout) as Reader,
                Box::new(stdin) as Writer,
                process_id,
                Some(child),
                Some(job),
                None,
            )
        };
    #[cfg(unix)]
    let (stdout, stdin, process_id, child): (Reader, Writer, _, _) =
        {
            let mut command = tokio::process::Command::new(&prepared.command_path);
            command
                .args(&prepared.arguments)
                .env_clear()
                .envs(&prepared.environment)
                .current_dir(&prepared.working_directory)
                .kill_on_drop(true);
            #[cfg(unix)]
            command.process_group(0);
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            #[cfg(unix)]
            let mut child = command.spawn()?;

            let process_id = child.id().ok_or_else(|| {
                std::io::Error::other("isolated MCP server has no process identity")
            })?;
            let stdout = child.stdout.take().ok_or_else(|| {
                std::io::Error::other("isolated MCP server stdout was not captured")
            })?;
            let stdin = child.stdin.take().ok_or_else(|| {
                std::io::Error::other("isolated MCP server stdin was not captured")
            })?;
            (
                Box::new(stdout) as Reader,
                Box::new(stdin) as Writer,
                process_id,
                Some(child),
            )
        };
    let maximum_frame_bytes = usize::try_from(profile.maximum_result_bytes)
        .map_err(|_| McpBridgeError::InvalidProfile)?;
    #[cfg(windows)]
    let session_limit = prepared
        .scoped
        .as_ref()
        .and_then(|s| match s.invocation.request.io {
            super::scoped_windows::ScopedIo::Stdio {
                maximum_session_bytes,
                ..
            } if maximum_session_bytes > 0 => Some(maximum_session_bytes),
            _ => None,
        });
    #[cfg(not(windows))]
    let session_limit = None;
    let transport = BoundedChildTransport {
        protocol: AsyncRwTransport::new(
            BoundedLineReader::new(stdout, maximum_frame_bytes, response_too_large.clone())
                .with_session_limit(session_limit),
            stdin,
        ),
        child,
        #[cfg(windows)]
        _job: job,
        #[cfg(windows)]
        scoped,
        shutdown_timeout: Duration::from_millis(profile.shutdown_timeout_ms),
    };
    let lifecycle = match profile.lifecycle {
        McpLifecycle::Legacy2025November => ClientLifecycleMode::Initialize,
        McpLifecycle::Modern2026July => ClientLifecycleMode::Discover {
            preferred_versions: vec![ProtocolVersion::V_2026_07_28],
        },
    };
    let service = match timeout(
        Duration::from_millis(profile.startup_timeout_ms),
        serve_client_with_lifecycle((), transport, lifecycle),
    )
    .await
    {
        Ok(Ok(service)) => service,
        Ok(Err(error)) => return Err(protocol_error(error, &response_too_large)),
        Err(_) => return Err(McpBridgeError::StartupTimedOut),
    };
    let initial_tools = match timeout(
        Duration::from_millis(profile.startup_timeout_ms),
        service.peer().list_all_tools(),
    )
    .await
    {
        Ok(Ok(tools)) => tools,
        Ok(Err(error)) => return Err(protocol_error(error, &response_too_large)),
        Err(_) => return Err(McpBridgeError::StartupTimedOut),
    };
    let imported = import_tools(profile, &initial_tools)?;
    Ok((service, imported, process_id))
}

async fn call_checked(
    profile: &McpStdioProfile,
    service: &rmcp::service::RunningService<rmcp::RoleClient, ()>,
    source_name: &str,
    expected_definition_sha256: Sha256Digest,
    arguments: JsonObject,
    action: Option<McpActionMetadata>,
    response_too_large: &AtomicBool,
) -> Result<McpCallReceipt, McpBridgeError> {
    if response_too_large.load(Ordering::Acquire) {
        return Err(McpBridgeError::ResponseFrameTooLarge);
    }
    let current = service
        .peer()
        .list_all_tools()
        .await
        .map_err(|error| protocol_error(error, response_too_large))?;
    let tool = current
        .iter()
        .find(|tool| tool.name.as_ref() == source_name)
        .ok_or_else(|| McpBridgeError::SourceToolMissing(source_name.to_owned()))?;
    let actual_definition_sha256 = tool_digest(tool)?;
    if actual_definition_sha256 != expected_definition_sha256 {
        return Err(McpBridgeError::DefinitionChanged {
            source_name: source_name.to_owned(),
            expected: expected_definition_sha256,
            actual: actual_definition_sha256,
        });
    }
    let action_id = action.as_ref().map(|metadata| metadata.action_id);
    let invocation = action
        .as_ref()
        .map_or(McpInvocation::Legacy, |metadata| metadata.mode);
    let mut params = CallToolRequestParams::new(source_name.to_owned());
    params.arguments = Some(arguments);
    if let Some(action) = action {
        let metadata = serde_json::to_value(action)?;
        let mut request_metadata = JsonObject::new();
        request_metadata.insert(ACTION_METADATA_KEY.to_owned(), metadata);
        params.meta = Some(RequestMetaObject::from(request_metadata));
    }
    let result = match service
        .call_tool_once(params)
        .await
        .map_err(|error| protocol_error(error, response_too_large))?
    {
        CallToolResponse::Complete(result) => result,
        CallToolResponse::InputRequired(_) => return Err(McpBridgeError::InputRequired),
        CallToolResponse::Task(_) => return Err(McpBridgeError::RemoteTaskUnsupported),
        _ => return Err(McpBridgeError::UnsupportedResponse),
    };
    if response_too_large.load(Ordering::Acquire) {
        return Err(McpBridgeError::ResponseFrameTooLarge);
    }
    let result_value = serde_json::to_value(&result)?;
    let result_bytes = serde_json::to_vec(&result_value)?;
    let result_len =
        u64::try_from(result_bytes.len()).map_err(|_| McpBridgeError::ResultTooLarge)?;
    if result_len > profile.maximum_result_bytes {
        return Err(McpBridgeError::ResultTooLarge);
    }
    Ok(McpCallReceipt {
        server_name: profile.server_name.clone(),
        source_tool_name: source_name.to_owned(),
        catalog_tool_name: catalog_tool_name(&profile.server_name, source_name)?,
        definition_sha256: actual_definition_sha256,
        action_id,
        invocation,
        is_error: result.is_error.unwrap_or(false),
        content: serde_json::to_value(result.content)?,
        structured_content: result.structured_content,
        result_sha256: digest_bytes(&result_bytes),
    })
}

fn import_tools(
    profile: &McpStdioProfile,
    tools: &[rmcp::model::Tool],
) -> Result<Vec<McpImportedTool>, McpBridgeError> {
    if tools.len() > profile.maximum_tools {
        return Err(McpBridgeError::TooManyTools);
    }
    let mut source_names = BTreeSet::new();
    let mut catalog_names = BTreeSet::new();
    let mut imported = Vec::with_capacity(tools.len());
    for tool in tools {
        let source_name = tool.name.to_string();
        if source_name.is_empty()
            || source_name.len() > 512
            || !source_names.insert(source_name.clone())
        {
            return Err(McpBridgeError::InvalidToolSet);
        }
        let catalog_name = catalog_tool_name(&profile.server_name, &source_name)?;
        if !catalog_names.insert(catalog_name.clone()) {
            return Err(McpBridgeError::InvalidToolSet);
        }
        let input_schema = Value::Object((*tool.input_schema).clone());
        let source_output_schema = tool
            .output_schema
            .as_ref()
            .map(|schema| Value::Object((**schema).clone()));
        let description = tool
            .description
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or("MCP tool (server description unavailable)")
            .chars()
            .take(2_048)
            .collect();
        let title = tool
            .title
            .as_deref()
            .or_else(|| {
                tool.annotations
                    .as_ref()
                    .and_then(|hints| hints.title.as_deref())
            })
            .unwrap_or(&source_name)
            .chars()
            .take(256)
            .collect();
        imported.push(McpImportedTool {
            source_name,
            catalog_name,
            title,
            description,
            input_schema,
            source_output_schema,
            definition_sha256: tool_digest(tool)?,
            server_annotations: tool
                .annotations
                .as_ref()
                .map(serde_json::to_value)
                .transpose()?,
        });
    }
    imported.sort_by(|left, right| left.catalog_name.cmp(&right.catalog_name));
    Ok(imported)
}

fn catalog_tool_name(server: &ToolName, source: &str) -> Result<ToolName, McpBridgeError> {
    let mut encoded = String::new();
    for byte in source.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-') {
            encoded.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            write!(&mut encoded, "_{byte:02x}").expect("writing to String cannot fail");
        }
    }
    let prefix = format!("mcp.{server}.");
    let mut candidate = format!("{prefix}{encoded}");
    if candidate.len() > 128 {
        let digest = digest_bytes(source.as_bytes()).to_hex();
        let available = 128_usize.saturating_sub(prefix.len() + 17);
        encoded.truncate(available);
        candidate = format!("{prefix}{encoded}.{}", &digest[..16]);
    }
    ToolName::parse(candidate).map_err(McpBridgeError::ToolIdentity)
}

fn tool_digest(tool: &rmcp::model::Tool) -> Result<Sha256Digest, McpBridgeError> {
    digest_json(tool)
}

fn validate_profile(profile: &McpStdioProfile) -> Result<(), McpBridgeError> {
    if profile.version != PROFILE_VERSION
        || profile.startup_timeout_ms == 0
        || profile.startup_timeout_ms > 60_000
        || profile.call_timeout_ms == 0
        || profile.call_timeout_ms > 24 * 60 * 60 * 1_000
        || profile.shutdown_timeout_ms == 0
        || profile.shutdown_timeout_ms > 60_000
        || profile.maximum_tools == 0
        || profile.maximum_tools > MAX_TOOLS
        || profile.maximum_result_bytes == 0
        || profile.maximum_result_bytes > MAX_RESULT_BYTES
        || profile.effects.is_empty()
        || profile.required_capabilities.len() > 64
    {
        return Err(McpBridgeError::InvalidProfile);
    }
    let mut capabilities = BTreeSet::new();
    if profile
        .required_capabilities
        .iter()
        .any(|capability| !capabilities.insert(capability.clone()))
    {
        return Err(McpBridgeError::InvalidProfile);
    }
    Ok(())
}

fn digest_json(value: &impl Serialize) -> Result<Sha256Digest, McpBridgeError> {
    Ok(digest_bytes(&serde_json::to_vec(value)?))
}

fn digest_bytes(bytes: &[u8]) -> Sha256Digest {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    Sha256Digest::from_bytes(hasher.finalize().into())
}

fn protocol_error(
    error: impl std::fmt::Display,
    response_too_large: &AtomicBool,
) -> McpBridgeError {
    if response_too_large.load(Ordering::Acquire) {
        McpBridgeError::ResponseFrameTooLarge
    } else {
        McpBridgeError::Protocol(error.to_string())
    }
}

fn mcp_output_schema() -> Value {
    let digest = json!({"type": "string", "pattern": "^[0-9a-f]{64}$"});
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            "server_name": {"type": "string"},
            "source_tool_name": {"type": "string"},
            "catalog_tool_name": {"type": "string"},
            "definition_sha256": digest,
            "action_id": {"type": ["string", "null"]},
            "invocation": {"enum": ["legacy", "execute", "reconcile"]},
            "is_error": {"type": "boolean"},
            "content": {"type": "array"},
            "structured_content": {},
            "result_sha256": digest
        },
        "required": [
            "server_name", "source_tool_name", "catalog_tool_name", "definition_sha256",
            "action_id", "invocation", "is_error", "content", "structured_content",
            "result_sha256"
        ],
        "additionalProperties": false
    })
}

pub struct McpToolExecutor<'a> {
    client: &'a NativeMcpStdioClient,
    evidence: &'a EvidenceStore,
    catalog: &'a ToolCatalog,
    attempt: PinnedToolAttempt,
}

impl<'a> McpToolExecutor<'a> {
    #[must_use]
    pub const fn new(
        client: &'a NativeMcpStdioClient,
        evidence: &'a EvidenceStore,
        catalog: &'a ToolCatalog,
        attempt: PinnedToolAttempt,
    ) -> Self {
        Self {
            client,
            evidence,
            catalog,
            attempt,
        }
    }

    fn observation(
        &self,
        proposal: &ActionProposal,
        status: ActionStatus,
        summary: &str,
        output: Value,
    ) -> Result<ActionObservation, McpToolExecutorError> {
        let evidence = self.evidence.put_bytes(&serde_json::to_vec(&output)?)?;
        Ok(ActionObservation {
            action_id: proposal.action_id,
            status,
            summary: summary.to_owned(),
            output,
            evidence_sha256: Some(evidence.sha256),
        })
    }
}

impl ToolExecutor for McpToolExecutor<'_> {
    type Error = McpToolExecutorError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        self.invoke(proposal, McpInvocation::Execute)
    }
}

impl ActionReconciler for McpToolExecutor<'_> {
    type Error = McpToolExecutorError;

    fn reconcile(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        self.invoke(proposal, McpInvocation::Reconcile)
    }
}

impl McpToolExecutor<'_> {
    fn invoke(
        &self,
        proposal: &ActionProposal,
        invocation: McpInvocation,
    ) -> Result<ActionObservation, McpToolExecutorError> {
        if proposal.action_id != self.attempt.action_id
            || proposal.action_kind != self.attempt.tool.descriptor.name.as_str()
            || !self
                .attempt
                .required_grants
                .contains(&proposal.required_grant)
            || self.attempt.configuration_sha256 != self.client.configuration_sha256()
            || self.attempt.isolation_profile_sha256 != self.client.isolation_profile_sha256()
            || self.attempt.tool.descriptor.runtime_sha256
                != Some(self.client.server_program_sha256())
        {
            return Err(McpToolExecutorError::AttemptMismatch);
        }
        self.catalog
            .validate_pinned_arguments(&self.attempt, &proposal.input)?;
        match self.client.call_for_action(
            &self.attempt.tool.descriptor.name,
            &proposal.input,
            proposal.action_id,
            invocation,
        ) {
            Ok(receipt) => {
                if invocation == McpInvocation::Reconcile && receipt.is_error {
                    let error_code = receipt
                        .structured_content
                        .as_ref()
                        .and_then(|value| value.get("error_code"))
                        .and_then(Value::as_str)
                        .unwrap_or("missing_error_code");
                    if error_code != "effect_not_observed" {
                        return Err(McpToolExecutorError::ReconciliationUnproven(
                            error_code.to_owned(),
                        ));
                    }
                }
                let status = if receipt.is_error {
                    ActionStatus::Failed
                } else {
                    ActionStatus::Passed
                };
                let output = serde_json::to_value(receipt)?;
                self.catalog.validate_output(&self.attempt, &output)?;
                let summary = match invocation {
                    McpInvocation::Execute => "isolated MCP tool completed",
                    McpInvocation::Reconcile => "isolated MCP tool reconciliation completed",
                    McpInvocation::Legacy => return Err(McpToolExecutorError::AttemptMismatch),
                };
                self.observation(proposal, status, summary, output)
            }
            Err(error) => {
                if invocation == McpInvocation::Execute && matches!(&error, McpBridgeError::HelperUnavailable(_)) {
                    self.observation(proposal, ActionStatus::Failed,
                        "Document helper could not start; no document action executed",
                        json!({"error_code":"helper_unavailable","message":error.to_string(),"execution_state":"not_executed","recoverable":true}))
                } else if invocation == McpInvocation::Reconcile
                    || proposal.retry_safety == local_ai_core::RetrySafety::RequiresReconciliation
                {
                    // Once a non-idempotent MCP request may have reached the
                    // server, transport loss cannot prove that no effect was
                    // published. Return an executor error so the controller
                    // retains the running action for read-only reconciliation
                    // instead of falsely settling a failed observation.
                    Err(McpToolExecutorError::Bridge(error))
                } else {
                    self.observation(
                        proposal,
                        ActionStatus::Failed,
                        "isolated MCP tool could not complete",
                        json!({
                            "error_code": mcp_error_code(&error),
                            "message": error.to_string(),
                        }),
                    )
                }
            }
        }
    }
}

fn mcp_error_code(error: &McpBridgeError) -> &'static str {
    match error {
        McpBridgeError::HelperUnavailable(_) => "helper_unavailable",
        McpBridgeError::InvalidProfile => "invalid_profile",
        McpBridgeError::TooManyTools => "too_many_tools",
        McpBridgeError::InvalidToolSet => "invalid_tool_set",
        McpBridgeError::UnknownTool(_) | McpBridgeError::SourceToolMissing(_) => "unknown_tool",
        McpBridgeError::ArgumentsMustBeObject => "arguments_must_be_object",
        McpBridgeError::DefinitionChanged { .. } => "definition_changed",
        McpBridgeError::StartupTimedOut => "startup_timed_out",
        McpBridgeError::CallTimedOut => "call_timed_out",
        McpBridgeError::ResultTooLarge => "result_too_large",
        McpBridgeError::ResponseFrameTooLarge => "response_frame_too_large",
        McpBridgeError::InputRequired => "input_required",
        McpBridgeError::RemoteTaskUnsupported => "remote_task_unsupported",
        McpBridgeError::UnsupportedResponse => "unsupported_response",
        McpBridgeError::WorkerDisconnected | McpBridgeError::WorkerPanicked => "worker_failed",
        #[cfg(target_os = "linux")]
        McpBridgeError::Process(_) => "process_failed",
        McpBridgeError::Protocol(_) => "protocol_failed",
        McpBridgeError::ToolIdentity(_) => "tool_identity_failed",
        McpBridgeError::Json(_) => "json_failed",
        McpBridgeError::Io(_) => "io_failed",
    }
}

#[derive(Debug, Error)]
pub enum McpBridgeError {
    #[error("Document helper is unavailable; no document action executed: {0}")]
    HelperUnavailable(String),
    #[error("invalid isolated MCP server profile")]
    InvalidProfile,
    #[error("MCP server exposed too many tools")]
    TooManyTools,
    #[error("MCP server exposed duplicate or invalid tool identities")]
    InvalidToolSet,
    #[error("unknown imported MCP tool {0}")]
    UnknownTool(ToolName),
    #[error("MCP source tool disappeared: {0}")]
    SourceToolMissing(String),
    #[error("MCP arguments must be a JSON object")]
    ArgumentsMustBeObject,
    #[error("MCP definition changed for {source_name}: expected {expected}, actual {actual}")]
    DefinitionChanged {
        source_name: String,
        expected: Sha256Digest,
        actual: Sha256Digest,
    },
    #[error("MCP server startup timed out")]
    StartupTimedOut,
    #[error("MCP tool call timed out; the server session was poisoned and closed")]
    CallTimedOut,
    #[error("MCP result exceeded the admitted byte limit")]
    ResultTooLarge,
    #[error("MCP response frame exceeded the admitted byte limit; the server session was closed")]
    ResponseFrameTooLarge,
    #[error("MCP server requested an interactive input round")]
    InputRequired,
    #[error("MCP server returned an asynchronous remote task")]
    RemoteTaskUnsupported,
    #[error("MCP server returned an unsupported future response type")]
    UnsupportedResponse,
    #[error("MCP worker disconnected")]
    WorkerDisconnected,
    #[error("MCP worker thread panicked")]
    WorkerPanicked,
    #[error("isolated process setup failed: {0}")]
    #[cfg(target_os = "linux")]
    Process(#[from] ProcessRunnerError),
    #[error("MCP protocol failed: {0}")]
    Protocol(String),
    #[error("tool identity failed: {0}")]
    ToolIdentity(#[from] crate::catalog::ToolIdentityError),
    #[error("MCP JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("MCP process I/O failed: {0}")]
    Io(#[from] std::io::Error),
}

impl From<rmcp::service::ServiceError> for McpBridgeError {
    fn from(error: rmcp::service::ServiceError) -> Self {
        Self::Protocol(error.to_string())
    }
}

#[derive(Debug, Error)]
pub enum McpToolExecutorError {
    #[error("action does not match its exact pinned MCP-tool attempt")]
    AttemptMismatch,
    #[error("tool catalog contract failed: {0}")]
    Catalog(#[from] CatalogError),
    #[error("MCP observation JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("MCP evidence retention failed: {0}")]
    Evidence(#[from] EvidenceError),
    #[error("MCP transport or definition recovery could not prove an interrupted effect: {0}")]
    Bridge(McpBridgeError),
    #[error("MCP adapter recovery could not prove an interrupted effect: {0}")]
    ReconciliationUnproven(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn deferred_document_registry_reports_unverified_sources_without_executing() {
        let (simple, sha) = document_contract_source(None);
        assert!(sha.is_none());
        let tools: Vec<rmcp::model::Tool> = serde_json::from_str(simple).unwrap();
        let document = tools.iter().find(|tool| tool.name == "document.create").unwrap();
        assert!(document.input_schema.contains_key("properties"));
        assert!(document.input_schema["properties"].get("path").is_some());
        assert_eq!(document_contract_source(Some(b"unknown payload")).1, None);
    }

    #[cfg(windows)]
    #[test]
    fn deferred_documents_refuse_unknown_helper_without_spawning() {
        use std::collections::BTreeMap;
        use super::super::{WindowsMcpProcessProfile, WindowsMcpProcessRunner, PinnedExecutable, WindowsAccessMode};
        let root = tempfile::tempdir().unwrap();
        let missing = root.path().canonicalize().unwrap().join("missing-python.exe");
        let runner = WindowsMcpProcessRunner::deferred(WindowsMcpProcessProfile {
            version: 1, mode: WindowsAccessMode::Full, workspace_root: root.path().canonicalize().unwrap(),
            programs: BTreeMap::from([("python".into(), PinnedExecutable { name: "python".into(), path: missing, sha256: Sha256Digest::hash(b"expected missing helper") })]),
            fixed_environment: BTreeMap::new(), runtime_trees: vec![],
        }).unwrap();
        std::fs::write(root.path().join("unknown.py"), b"raise RuntimeError('must not execute unknown helper')").unwrap();
        let unknown_profile = McpStdioProfile {
            version: 1, server_name: ToolName::parse("libreoffice").unwrap(),
            process: ProcessRunRequest { program: "python".into(), arguments: vec![root.path().join("unknown.py").display().to_string()], working_directory: None, environment: BTreeMap::new(), timeout_ms: 1000 },
            lifecycle: McpLifecycle::Legacy2025November, startup_timeout_ms: 1000, call_timeout_ms: 1000, shutdown_timeout_ms: 1000,
            maximum_tools: 8, maximum_result_bytes: 1048576, effects: vec![EffectClass::WorkspaceMutation], locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline, required_capabilities: vec![],
        };
        let unknown = NativeMcpStdioClient::deferred_documents(runner, unknown_profile).unwrap();
        assert_eq!(unknown.tools().len(), 3);
        assert!(unknown.call(&ToolName::parse("mcp.libreoffice.document_2ecreate").unwrap(), &json!({})).unwrap_err().to_string().contains("no retained contract"));
        assert_eq!(unknown.process_id(), 0);
    }

    #[test]
    fn catalog_names_are_bounded_and_stable() {
        let server = ToolName::parse("fixture").expect("valid server");
        let first = catalog_tool_name(&server, "folder/tool name").expect("mapped name");
        let second = catalog_tool_name(&server, "folder/tool name").expect("mapped name");
        assert_eq!(first, second);
        assert_eq!(first.as_str(), "mcp.fixture.folder_2ftool_20name");

        let long = "tool/".repeat(100);
        let name = catalog_tool_name(&server, &long).expect("bounded name");
        assert!(name.as_str().len() <= 128);
    }

    #[test]
    fn invalid_profiles_are_rejected() {
        let profile = McpStdioProfile {
            version: 0,
            server_name: ToolName::parse("fixture").expect("valid name"),
            process: ProcessRunRequest {
                program: "fixture".into(),
                arguments: Vec::new(),
                working_directory: None,
                environment: std::collections::BTreeMap::new(),
                timeout_ms: 1_000,
            },
            lifecycle: McpLifecycle::Legacy2025November,
            startup_timeout_ms: 1_000,
            call_timeout_ms: 1_000,
            shutdown_timeout_ms: 1_000,
            maximum_tools: 1,
            maximum_result_bytes: 1024,
            effects: vec![EffectClass::ReadOnly],
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline,
            required_capabilities: Vec::new(),
        };
        assert!(matches!(
            validate_profile(&profile),
            Err(McpBridgeError::InvalidProfile)
        ));
    }
}
