//! Windows process launch beneath the retained native MCP protocol.
//!
//! Local MCP servers communicate over stdin/stdout without an internet connection.
//! This adapter uses explicitly selected Full access; Limited execution still
//! requires its Windows worker binding. Network isolation is a separate concern.
use super::{
    mcp::{McpBridgeError, McpStdioProfile, PreparedMcpProcess},
    PinnedExecutable, PinnedRuntimeTree, WindowsAccessMode,
};
use local_ai_core::{Locality, Sha256Digest};
use local_ai_host::filesystem::Root;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io,
    path::{Component, Path, PathBuf},
    sync::Arc,
};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsMcpProcessProfile {
    pub version: u32,
    pub mode: WindowsAccessMode,
    pub workspace_root: PathBuf,
    pub programs: BTreeMap<String, PinnedExecutable>,
    pub fixed_environment: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtime_trees: Vec<PinnedRuntimeTree>,
}

pub struct WindowsMcpProcessRunner {
    profile: WindowsMcpProcessProfile,
    scoped: Option<ScopedMcpBinding>,
}

#[derive(Clone)]
pub(super) struct ScopedMcpBinding {
    pub launcher: Arc<dyn super::scoped_windows_execution::ScopedWindowsLauncher>,
    pub service: super::scoped_windows::ScopedRuntimeService,
    pub runtime_trees: Vec<PinnedRuntimeTree>,
    pub evidence: Arc<local_ai_store::EvidenceStore>,
    pub scratch_root: PathBuf,
}
pub(super) struct PreparedScopedMcp {
    pub binding: ScopedMcpBinding,
    pub invocation: super::scoped_windows::ScopedInvocation,
    pub scratch: Arc<tempfile::TempDir>,
}

fn rejected(message: &str) -> McpBridgeError {
    McpBridgeError::Io(io::Error::new(io::ErrorKind::InvalidInput, message))
}
fn digest(value: &impl Serialize) -> Result<Sha256Digest, McpBridgeError> {
    Ok(Sha256Digest::from_bytes(
        Sha256::digest(serde_json::to_vec(value)?).into(),
    ))
}

impl WindowsMcpProcessRunner {
    /// Retain a normal-host helper declaration without opening optional binaries.
    /// `prepare` and the ordinary constructor still verify every pin on first use.
    pub fn deferred(profile: WindowsMcpProcessProfile) -> Result<Self, McpBridgeError> {
        if profile.version != 1 || profile.mode != WindowsAccessMode::Full
            || profile.programs.is_empty() || profile.programs.len() > 64
            || !local_ai_host::is_canonical_path(&profile.workspace_root)?
            || !profile.workspace_root.is_dir() || profile.runtime_trees.len() > 16 {
            return Err(rejected("Invalid deferred native Windows MCP profile"));
        }
        validate_environment(&profile.fixed_environment)?;
        Ok(Self { profile, scoped: None })
    }
    pub fn new(profile: WindowsMcpProcessProfile) -> Result<Self, McpBridgeError> {
        if profile.version != 1
            || profile.programs.is_empty()
            || profile.programs.len() > 64
            || !local_ai_host::is_canonical_path(&profile.workspace_root)?
            || !profile.workspace_root.is_dir()
        {
            return Err(rejected("Invalid native Windows MCP process profile"));
        }
        let _root = Root::open(&profile.workspace_root)?;
        for (name, pin) in &profile.programs {
            if name.is_empty() || name.len() > 128 || name.contains('\0') {
                return Err(rejected("Invalid MCP program alias"));
            }
            let _image = super::native_windows::verify_executable(pin)
                .map_err(|error| McpBridgeError::Io(io::Error::other(error)))?;
        }
        validate_environment(&profile.fixed_environment)?;
        if profile.runtime_trees.len() > 16 {
            return Err(rejected("MCP runtime tree count exceeds admitted bound"));
        }
        for tree in &profile.runtime_trees {
            super::verify_runtime_tree(tree).map_err(|e| rejected(&e.to_string()))?;
        }

        Ok(Self {
            profile,
            scoped: None,
        })
    }

    /// Bound by the accepted desktop runtime; never taken from MCP metadata.
    pub fn with_scoped_launcher(
        mut self,
        launcher: Arc<dyn super::scoped_windows_execution::ScopedWindowsLauncher>,
        service: super::scoped_windows::ScopedRuntimeService,
        runtime_trees: Vec<PinnedRuntimeTree>,
        scratch_root: PathBuf,
        evidence: Arc<local_ai_store::EvidenceStore>,
    ) -> Self {
        self.scoped = Some(ScopedMcpBinding {
            launcher,
            service,
            runtime_trees,
            evidence,
            scratch_root,
        });
        self
    }

    #[must_use]
    pub fn profile(&self) -> &WindowsMcpProcessProfile {
        &self.profile
    }

    pub(super) fn prepare(
        &self,
        profile: &McpStdioProfile,
    ) -> Result<(PreparedMcpProcess, Sha256Digest, Sha256Digest, Sha256Digest), McpBridgeError>
    {
        if profile.locality != Locality::SameMachine {
            return Err(rejected(
                "Native Windows MCP must declare its actual local execution",
            ));
        }
        let process = &profile.process;
        if process.timeout_ms == 0
            || process.timeout_ms > local_ai_core::process_timeout::MAX_PROCESS_TIMEOUT_MS
        {
            return Err(rejected("Invalid MCP process timeout"));
        }
        let program = self
            .profile
            .programs
            .get(&process.program)
            .ok_or_else(|| rejected("Unknown or unavailable pinned MCP program"))?;
        let image = super::native_windows::verify_executable(program)
            .map_err(|error| McpBridgeError::Io(io::Error::other(error)))?;
        let root = Root::open(&self.profile.workspace_root)?;
        let relative = process.working_directory.as_deref().unwrap_or(".");
        let path = Path::new(relative);
        if path
            .components()
            .any(|part| !matches!(part, Component::CurDir | Component::Normal(_)))
        {
            return Err(rejected(
                "MCP working directory escaped its selected desktop project",
            ));
        }
        let working_directory = self.profile.workspace_root.join(path).canonicalize()?;
        if !working_directory.starts_with(self.profile.workspace_root.canonicalize()?)
            || !working_directory.is_dir()
        {
            return Err(rejected("Invalid MCP working directory"));
        }
        let mut environment = self.profile.fixed_environment.clone();
        environment.extend(process.environment.clone());
        validate_environment(&environment)?;
        use std::os::windows::ffi::OsStrExt;
        let units = program.path.as_os_str().encode_wide().count()
            + 2
            + process
                .arguments
                .iter()
                .map(|arg| quoted_units(arg) + 1)
                .sum::<usize>();
        if units > 32766 || process.arguments.iter().any(|arg| arg.contains('\0')) {
            return Err(rejected(
                "MCP argv exceeds the native Windows command-line bound or contains NUL",
            ));
        }
        let configuration_sha256 = digest(&(&self.profile, profile))?;
        // Retained field name: this identifies Full execution policy, and does
        // not claim an operating-system network sandbox.
        let scoped = if self.profile.mode == WindowsAccessMode::Limited {
            use super::scoped_windows::*;
            let binding = self
                .scoped
                .as_ref()
                .ok_or_else(|| {
                    rejected("Limited MCP requires its verified scoped launcher; no Full fallback")
                })?
                .clone();
            if self.profile.runtime_trees.is_empty()
                || binding.runtime_trees != self.profile.runtime_trees
            {
                return Err(rejected(
                    "Limited MCP runtime trees differ from its admitted native profile",
                ));
            }
            for tree in &binding.runtime_trees {
                super::verify_runtime_tree(tree).map_err(|e| rejected(&e.to_string()))?;
            }
            let scratch_root = binding.scratch_root.canonicalize()?;
            let _scratch_root = Root::open(&scratch_root)?;
            if !local_ai_host::private_fs::is_owner_private(&scratch_root)? {
                return Err(rejected("MCP scoped service scratch is not owner-private"));
            }
            let scratch = Arc::new(
                tempfile::Builder::new()
                    .prefix("mcp-service-")
                    .tempdir_in(&scratch_root)?,
            );
            local_ai_host::private_fs::restrict(scratch.path())?;
            let scratch_path = scratch.path().canonicalize()?;
            let scratch_environment = local_ai_host::shell_path(&scratch_path)?
                .to_string_lossy()
                .into_owned();
            // These values are derived from the retained service resource, never
            // from a model argument or a grant to the owner's profile folders.
            let redirected = ["TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA"];
            environment
                .retain(|name, _| !redirected.iter().any(|key| name.eq_ignore_ascii_case(key)));
            for name in redirected {
                environment.insert(name.into(), scratch_environment.clone());
            }
            let authority = binding.launcher.authority().clone();
            let request_bytes =
                serde_json::to_vec(&(&self.profile, profile, &environment, &scratch_path))?;
            let request_sha = binding
                .evidence
                .put_bytes(&request_bytes)
                .map_err(|e| rejected(&e.to_string()))?
                .sha256;
            let writes = profile
                .effects
                .iter()
                .any(|e| matches!(e, crate::catalog::EffectClass::WorkspaceMutation));
            let request = ScopedRequest {
                capability: ScopedCapability::McpStdio,
                request_evidence_sha256: request_sha,
                program: program.clone(),
                runtime_read_execute: binding.runtime_trees.clone(),
                arguments: process.arguments.clone(),
                environment: environment.clone(),
                working_directory: working_directory.clone(),
                directories: vec![
                    ScopedDirectory {
                        root: authority.project_root.clone(),
                        access: if writes {
                            ScopedDirectoryAccess::ReadWrite
                        } else {
                            ScopedDirectoryAccess::ReadOnly
                        },
                        binding: ScopedDirectoryBinding::SelectedProject {
                            desktop_binding_evidence_sha256: authority
                                .desktop_binding_evidence_sha256,
                        },
                    },
                    ScopedDirectory {
                        root: scratch_path,
                        access: ScopedDirectoryAccess::ReadWrite,
                        binding: ScopedDirectoryBinding::ChatScratch {
                            desktop_binding_evidence_sha256: authority
                                .desktop_binding_evidence_sha256,
                            resource_name: "mcp-scratch".into(),
                        },
                    },
                ],
                network: if profile.egress_policy == local_ai_core::EgressPolicy::Offline {
                    ScopedNetwork::Offline
                } else {
                    ScopedNetwork::InternetClient
                },
                egress_policy: profile.egress_policy,
                // Original MCP has bounded startup/RPC/shutdown, but its
                // owned service lives until explicit close, never an RPC cap.
                timeout_ms: 0,
                terminate_grace_ms: profile.shutdown_timeout_ms.min(60000).max(1),
                io: ScopedIo::Stdio {
                    maximum_frame_bytes: profile.maximum_result_bytes,
                    maximum_session_bytes: 0,
                    maximum_stderr_bytes: 1024 * 1024,
                },
            };
            let invocation = if crate::scoped_attempt::current().is_some() {
                ScopedInvocation::for_current_attempt(authority, request)
            } else {
                ScopedInvocation::for_runtime_service(authority, binding.service.clone(), request)
            }
            .map_err(|e| rejected(&e.to_string()))?;
            Some(PreparedScopedMcp {
                binding,
                invocation,
                scratch,
            })
        } else {
            None
        };
        let execution_policy_sha256 = digest(&(
            if self.profile.mode == WindowsAccessMode::Full {
                "windows-owner-full-process-v1"
            } else {
                "windows-limited-scoped-process-v1"
            },
            self.profile.mode,
            &self.profile.workspace_root,
            &environment,
        ))?;
        let launch = PreparedMcpProcess {
            command_path: program.path.clone(),
            arguments: process.arguments.clone(),
            working_directory: local_ai_host::shell_path(&working_directory)?,
            environment,
            policy_file: None,
            _executable_guards: vec![image],
            _workspace: Some(root),
            scoped,
        };
        Ok((
            launch,
            configuration_sha256,
            execution_policy_sha256,
            program.sha256,
        ))
    }
}

fn validate_environment(environment: &BTreeMap<String, String>) -> Result<(), McpBridgeError> {
    if environment.len() > 256
        || environment
            .iter()
            .any(|(key, value)| key.is_empty() || key.contains(['\0', '=']) || value.contains('\0'))
    {
        return Err(rejected("Invalid native MCP environment"));
    }
    Ok(())
}

// Length of the CRT-compatible argv quoting used by Windows Command, including
// escaped quotes/trailing slashes. Do not reject valid long arguments at half
// the actual OS command-line bound.
fn quoted_units(value: &str) -> usize {
    if !value.is_empty() && !value.contains([' ', '\t', '"']) {
        return value.encode_utf16().count();
    }
    let mut units = 2;
    let mut slashes = 0;
    for c in value.chars() {
        if c == '\\' {
            slashes += 1;
            continue;
        }
        if c == '"' {
            units += slashes * 2 + 2;
        } else {
            units += slashes + c.len_utf16();
        }
        slashes = 0;
    }
    units + slashes * 2
}
