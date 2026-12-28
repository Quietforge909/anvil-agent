//! Controller-owned, on-demand activation for the local `SearXNG` service.

use local_ai_core::Sha256Digest;
use local_ai_isolation::{
    BoundedChild, BoundedCommandError, BoundedCommandReceipt, BoundedCommandSpec,
};
use local_ai_research::{
    AdapterFailure, SearchBatch, SearchCandidate, SearchProvider, SearchQuery, SearxngConfig,
    SearxngRuntimeReceipt, SearxngSearchProvider,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, File};
#[cfg(target_os = "linux")]
use std::fs::Metadata;
use std::io::Read as _;
use std::net::{IpAddr, SocketAddr, TcpStream};
#[cfg(target_os = "linux")]
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use ureq::config::Config;
use url::{Host, Url};

use crate::{PinnedExecutable, PinnedRuntimeTree, verify_pinned_executable, verify_runtime_tree};

pub const SEARXNG_SERVICE_PROFILE_VERSION: u16 = 1;
pub const SEARXNG_SERVICE_RUNTIME_RECEIPT_VERSION: u16 = 1;
pub const AUTO_ACTIVATING_SEARXNG_RUNTIME_RECEIPT_VERSION: u16 = 1;
const MAX_SETTINGS_BYTES: u64 = 1024 * 1024;
const MAX_LOG_BYTES: usize = 64 * 1024 * 1024;
const MAX_PROBE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_STARTUP_TIMEOUT: Duration = Duration::from_mins(5);
const MAX_PROCESS_LIFETIME: Duration = Duration::from_hours(24);
const ACTIVATION_POLICY: &str = "controller-owned-singleflight-on-demand-v1";

/// Exact local service admitted for automatic activation by the research tool.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SearxngServiceProfile {
    pub version: u16,
    pub endpoint: String,
    pub launcher: PinnedExecutable,
    pub interpreter: PinnedExecutable,
    pub dependency_runtime_tree: PinnedRuntimeTree,
    pub source_runtime_tree: PinnedRuntimeTree,
    pub settings_path: PathBuf,
    pub settings_sha256: Sha256Digest,
    pub source_commit: String,
    pub source_git_tree: String,
    pub source_commit_signature_verified: bool,
    pub expected_version: String,
    pub expected_instance_name: String,
    pub minimum_engine_count: usize,
    pub required_categories: Vec<String>,
    pub startup_timeout_ms: u64,
    pub probe_timeout_ms: u64,
    pub probe_interval_ms: u64,
    pub maximum_process_lifetime_ms: u64,
    pub terminate_grace_ms: u64,
    pub maximum_stdout_bytes: usize,
    pub maximum_stderr_bytes: usize,
}

/// Self-verifying identity for the server process that can be started lazily.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
pub struct SearxngServiceRuntimeReceipt {
    pub version: u16,
    pub profile: SearxngServiceProfile,
    pub activation_policy: String,
    pub automatic_on_demand_activation: bool,
    pub singleflight_activation: bool,
    pub exact_process_group_owned: bool,
    pub stop_with_runtime: bool,
    pub restart_after_process_loss: bool,
    pub loopback_probe_required: bool,
    pub configuration_sha256: Sha256Digest,
    pub isolation_profile_sha256: Sha256Digest,
    pub integrity_sha256: Sha256Digest,
}

impl SearxngServiceRuntimeReceipt {
    pub fn issue(profile: SearxngServiceProfile) -> Result<Self, SearxngServiceError> {
        validate_service_profile(&profile)?;
        Self::issue_from_validated_profile(profile)
    }

    /// Bind configuration only. Actual artifacts are checked when search starts.
    pub fn configured(profile:SearxngServiceProfile)->Result<Self,SearxngServiceError> {
        validate_service_definition(&profile)?;
        Self::issue_from_validated_profile(profile)
    }

    fn issue_from_validated_profile(
        profile: SearxngServiceProfile,
    ) -> Result<Self, SearxngServiceError> {
        let mut receipt = Self {
            version: SEARXNG_SERVICE_RUNTIME_RECEIPT_VERSION,
            profile,
            activation_policy: ACTIVATION_POLICY.into(),
            automatic_on_demand_activation: true,
            singleflight_activation: true,
            exact_process_group_owned: true,
            stop_with_runtime: true,
            restart_after_process_loss: true,
            loopback_probe_required: true,
            configuration_sha256: zero_digest(),
            isolation_profile_sha256: zero_digest(),
            integrity_sha256: zero_digest(),
        };
        receipt.configuration_sha256 = digest_json(&(
            "searxng-managed-service-configuration-v1",
            &receipt.profile,
            &receipt.activation_policy,
            receipt.automatic_on_demand_activation,
            receipt.singleflight_activation,
            receipt.restart_after_process_loss,
        ))?;
        receipt.isolation_profile_sha256 = digest_json(&(
            "searxng-managed-service-isolation-v1",
            &receipt.profile.endpoint,
            &receipt.profile.launcher,
            &receipt.profile.interpreter,
            &receipt.profile.dependency_runtime_tree,
            &receipt.profile.source_runtime_tree,
            &receipt.profile.settings_path,
            receipt.profile.settings_sha256,
            receipt.exact_process_group_owned,
            receipt.stop_with_runtime,
            receipt.loopback_probe_required,
        ))?;
        receipt.integrity_sha256 = digest_json(&receipt)?;
        Ok(receipt)
    }

    pub fn verify(&self) -> Result<(), SearxngServiceError> {
        validate_service_profile(&self.profile)?;
        self.verify_integrity()
    }

    fn verify_integrity(&self) -> Result<(), SearxngServiceError> {
        if self.version != SEARXNG_SERVICE_RUNTIME_RECEIPT_VERSION
            || self.activation_policy != ACTIVATION_POLICY
            || !self.automatic_on_demand_activation
            || !self.singleflight_activation
            || !self.exact_process_group_owned
            || !self.stop_with_runtime
            || !self.restart_after_process_loss
            || !self.loopback_probe_required
        {
            return Err(SearxngServiceError::InvalidProfile(
                "automatic activation contract",
            ));
        }
        let expected = Self::issue_from_validated_profile(self.profile.clone())?;
        if self.configuration_sha256 != expected.configuration_sha256
            || self.isolation_profile_sha256 != expected.isolation_profile_sha256
        {
            return Err(SearxngServiceError::RuntimeReceiptChanged);
        }
        let mut unsigned = self.clone();
        unsigned.integrity_sha256 = zero_digest();
        if self.integrity_sha256 == zero_digest()
            || self.integrity_sha256 != digest_json(&unsigned)?
        {
            return Err(SearxngServiceError::RuntimeReceiptChanged);
        }
        Ok(())
    }
}

/// Combined client and auto-activated server identity used by the cumulative
/// research runtime.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutoActivatingSearxngRuntimeReceipt {
    pub version: u16,
    pub client: SearxngRuntimeReceipt,
    pub service: SearxngServiceRuntimeReceipt,
    pub configuration_sha256: Sha256Digest,
    pub isolation_profile_sha256: Sha256Digest,
    pub integrity_sha256: Sha256Digest,
}

impl AutoActivatingSearxngRuntimeReceipt {
    /// Check the bound declaration without scanning an unused service's files.
    /// Actual service resources are verified by ensure_running before launch.
    pub fn verify_configuration(&self) -> Result<(), SearxngServiceError> {
        self.verify_integrity()
    }
    pub fn verify(&self) -> Result<(), SearxngServiceError> {
        self.client
            .verify()
            .map_err(|_| SearxngServiceError::RuntimeReceiptChanged)?;
        self.service.verify()?;
        self.verify_integrity()
    }

    fn verify_integrity(&self)->Result<(),SearxngServiceError> {
        self.client.verify().map_err(|_|SearxngServiceError::RuntimeReceiptChanged)?;
        self.service.verify_integrity()?;
        if self.version != AUTO_ACTIVATING_SEARXNG_RUNTIME_RECEIPT_VERSION
            || self.client.endpoint != self.service.profile.endpoint
        {
            return Err(SearxngServiceError::RuntimeReceiptChanged);
        }
        let configuration_sha256 = digest_json(&(
            "auto-activating-searxng-configuration-v1",
            self.client.configuration_sha256,
            self.service.configuration_sha256,
        ))?;
        let isolation_profile_sha256 = digest_json(&(
            "auto-activating-searxng-isolation-v1",
            self.client.isolation_profile_sha256,
            self.service.isolation_profile_sha256,
        ))?;
        let mut unsigned = self.clone();
        unsigned.integrity_sha256 = zero_digest();
        if self.configuration_sha256 != configuration_sha256
            || self.isolation_profile_sha256 != isolation_profile_sha256
            || self.integrity_sha256 == zero_digest()
            || self.integrity_sha256 != digest_json(&unsigned)?
        {
            return Err(SearxngServiceError::RuntimeReceiptChanged);
        }
        Ok(())
    }
}

/// Live proof emitted whenever the controller starts or reuses the exact
/// admitted service.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SearxngActivationReceipt {
    pub version: u16,
    pub service_runtime_integrity_sha256: Sha256Digest,
    pub activation_ordinal: u64,
    pub restart_count: u64,
    pub started_new_process: bool,
    pub process_id: u32,
    pub checked_at_unix_ms: u64,
    pub live_config_sha256: Sha256Digest,
    pub live_version: String,
    pub live_instance_name: String,
    pub live_engine_count: usize,
    pub live_categories: Vec<String>,
    pub integrity_sha256: Sha256Digest,
}

#[derive(Clone)]
pub struct AutoActivatingSearxngSearchProvider {
    client: SearxngSearchProvider,
    manager: Arc<Mutex<SearxngServiceState>>,
    runtime_receipt: AutoActivatingSearxngRuntimeReceipt,
}

impl std::fmt::Debug for AutoActivatingSearxngSearchProvider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AutoActivatingSearxngSearchProvider")
            .field("runtime_receipt", &self.runtime_receipt)
            .finish_non_exhaustive()
    }
}

impl AutoActivatingSearxngSearchProvider {
    pub fn new(
        client_config: SearxngConfig,
        service_profile: SearxngServiceProfile,
    ) -> Result<Self, SearxngServiceError> {
        let provider=Self::configured(client_config,service_profile)?;
        provider.runtime_receipt.service.verify()?;
        Ok(provider)
    }

    /// No process, network probe or runtime-tree scan until the first search.
    pub fn configured(client_config:SearxngConfig,service_profile:SearxngServiceProfile)->Result<Self,SearxngServiceError> {
        let client = SearxngSearchProvider::new(client_config)
            .map_err(|_| SearxngServiceError::InvalidProfile("SearXNG client"))?;
        let client_receipt = client
            .runtime_receipt()
            .map_err(|_| SearxngServiceError::RuntimeReceiptChanged)?;
        let service_receipt = SearxngServiceRuntimeReceipt::configured(service_profile)?;
        if client_receipt.endpoint != service_receipt.profile.endpoint {
            return Err(SearxngServiceError::EndpointMismatch);
        }
        let mut runtime_receipt = AutoActivatingSearxngRuntimeReceipt {
            version: AUTO_ACTIVATING_SEARXNG_RUNTIME_RECEIPT_VERSION,
            configuration_sha256: digest_json(&(
                "auto-activating-searxng-configuration-v1",
                client_receipt.configuration_sha256,
                service_receipt.configuration_sha256,
            ))?,
            isolation_profile_sha256: digest_json(&(
                "auto-activating-searxng-isolation-v1",
                client_receipt.isolation_profile_sha256,
                service_receipt.isolation_profile_sha256,
            ))?,
            client: client_receipt,
            service: service_receipt,
            integrity_sha256: zero_digest(),
        };
        runtime_receipt.integrity_sha256 = digest_json(&runtime_receipt)?;
        runtime_receipt.verify_integrity()?;
        Ok(Self {
            client,
            manager: Arc::new(Mutex::new(SearxngServiceState::default())),
            runtime_receipt,
        })
    }

    #[must_use]
    pub const fn runtime_receipt(&self) -> &AutoActivatingSearxngRuntimeReceipt {
        &self.runtime_receipt
    }

    pub fn ensure_running(&self) -> Result<SearxngActivationReceipt, SearxngServiceError> {
        let mut state = self
            .manager
            .lock()
            .map_err(|_| SearxngServiceError::ActivationStatePoisoned)?;
        state.ensure_running(&self.runtime_receipt.service)
    }

    pub fn last_activation_receipt(
        &self,
    ) -> Result<Option<SearxngActivationReceipt>, SearxngServiceError> {
        self.manager
            .lock()
            .map_err(|_| SearxngServiceError::ActivationStatePoisoned)
            .map(|state| state.last_activation.clone())
    }

    pub fn current_process_id(&self) -> Result<Option<u32>, SearxngServiceError> {
        self.manager
            .lock()
            .map_err(|_| SearxngServiceError::ActivationStatePoisoned)
            .map(|state| state.child.as_ref().map(BoundedChild::process_id))
    }

    pub fn stop(&self) -> Result<Option<BoundedCommandReceipt>, SearxngServiceError> {
        let mut state = self
            .manager
            .lock()
            .map_err(|_| SearxngServiceError::ActivationStatePoisoned)?;
        state.stop().map_err(SearxngServiceError::Process)
    }
}

impl SearchProvider for AutoActivatingSearxngSearchProvider {
    fn search(&self, query: &SearchQuery) -> Result<Vec<SearchCandidate>, AdapterFailure> {
        self.ensure_running()
            .map_err(|error| AdapterFailure::new("searxng_activation", error.to_string()))?;
        self.client.search(query)
    }

    fn search_with_diagnostics(&self, query: &SearchQuery) -> Result<SearchBatch, AdapterFailure> {
        self.ensure_running()
            .map_err(|error| AdapterFailure::new("searxng_activation", error.to_string()))?;
        self.client.search_with_diagnostics(query)
    }
}

#[derive(Default)]
struct SearxngServiceState {
    child: Option<BoundedChild>,
    activation_count: u64,
    restart_count: u64,
    last_activation: Option<SearxngActivationReceipt>,
}

impl SearxngServiceState {
    fn ensure_running(
        &mut self,
        runtime: &SearxngServiceRuntimeReceipt,
    ) -> Result<SearxngActivationReceipt, SearxngServiceError> {
        runtime.verify_integrity()?;
        let mut start_new = self.child.is_none();
        if let Some(child) = self.child.as_mut() {
            if child.is_running()? {
                match probe_live_config(&runtime.profile) {
                    Ok(live) => {
                        let receipt = activation_receipt(
                            runtime,
                            self.activation_count,
                            self.restart_count,
                            false,
                            child.process_id(),
                            live,
                        )?;
                        self.last_activation = Some(receipt.clone());
                        return Ok(receipt);
                    }
                    Err(SearxngServiceError::ProbeUnavailable) => {
                        let child = self
                            .child
                            .take()
                            .ok_or(SearxngServiceError::ActivationStatePoisoned)?;
                        let _ = child.terminate();
                        self.restart_count = self.restart_count.saturating_add(1);
                        start_new = true;
                    }
                    Err(error) => return Err(error),
                }
            } else {
                let child = self
                    .child
                    .take()
                    .ok_or(SearxngServiceError::ActivationStatePoisoned)?;
                let _ = child.wait(&mut || false)?;
                self.restart_count = self.restart_count.saturating_add(1);
                start_new = true;
            }
        }
        if !start_new {
            return Err(SearxngServiceError::ActivationStatePoisoned);
        }

        runtime.verify()?;
        if endpoint_accepts_connections(&runtime.profile)? {
            return Err(SearxngServiceError::EndpointAlreadyOccupied);
        }
        let spec = service_command_spec(&runtime.profile)?;
        let mut child = BoundedChild::spawn(&spec)?;
        let deadline = Instant::now() + Duration::from_millis(runtime.profile.startup_timeout_ms);
        let live = loop {
            if !child.is_running()? {
                let receipt = child.wait(&mut || false)?;
                return Err(SearxngServiceError::ExitedBeforeReady {
                    exit_code: receipt.exit_code,
                    exit_signal: receipt.exit_signal,
                });
            }
            match probe_live_config(&runtime.profile) {
                Ok(live) => break live,
                Err(SearxngServiceError::ProbeUnavailable) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(runtime.profile.probe_interval_ms));
                }
                Err(SearxngServiceError::ProbeUnavailable) => {
                    let _ = child.terminate();
                    return Err(SearxngServiceError::ReadinessTimeout);
                }
                Err(error) => {
                    let _ = child.terminate();
                    return Err(error);
                }
            }
        };
        self.activation_count = self.activation_count.saturating_add(1);
        let receipt = activation_receipt(
            runtime,
            self.activation_count,
            self.restart_count,
            true,
            child.process_id(),
            live,
        )?;
        self.child = Some(child);
        self.last_activation = Some(receipt.clone());
        Ok(receipt)
    }

    fn stop(&mut self) -> Result<Option<BoundedCommandReceipt>, BoundedCommandError> {
        self.child.take().map(BoundedChild::terminate).transpose()
    }
}

impl Drop for SearxngServiceState {
    fn drop(&mut self) {
        if let Some(child) = self.child.take() {
            let _ = child.terminate();
        }
    }
}

struct LiveConfig {
    bytes_sha256: Sha256Digest,
    version: String,
    instance_name: String,
    engine_count: usize,
    categories: Vec<String>,
}

fn activation_receipt(
    runtime: &SearxngServiceRuntimeReceipt,
    activation_ordinal: u64,
    restart_count: u64,
    started_new_process: bool,
    process_id: u32,
    live: LiveConfig,
) -> Result<SearxngActivationReceipt, SearxngServiceError> {
    let mut receipt = SearxngActivationReceipt {
        version: 1,
        service_runtime_integrity_sha256: runtime.integrity_sha256,
        activation_ordinal,
        restart_count,
        started_new_process,
        process_id,
        checked_at_unix_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| SearxngServiceError::ClockBeforeEpoch)?
            .as_millis()
            .try_into()
            .unwrap_or(u64::MAX),
        live_config_sha256: live.bytes_sha256,
        live_version: live.version,
        live_instance_name: live.instance_name,
        live_engine_count: live.engine_count,
        live_categories: live.categories,
        integrity_sha256: zero_digest(),
    };
    receipt.integrity_sha256 = digest_json(&receipt)?;
    Ok(receipt)
}

fn service_command_spec(
    profile: &SearxngServiceProfile,
) -> Result<BoundedCommandSpec, SearxngServiceError> {
    let endpoint = validated_loopback_endpoint(&profile.endpoint)?;
    let bind_address = match endpoint
        .host()
        .ok_or(SearxngServiceError::InvalidProfile("endpoint host"))?
    {
        Host::Ipv4(address) => address.to_string(),
        Host::Ipv6(address) => address.to_string(),
        Host::Domain(_) => {
            return Err(SearxngServiceError::InvalidProfile("endpoint host"));
        }
    };
    let port = endpoint
        .port()
        .ok_or(SearxngServiceError::InvalidProfile("endpoint port"))?;
    let environment = BTreeMap::from([
        (OsString::from("LANG"), OsString::from("C.UTF-8")),
        (OsString::from("LC_ALL"), OsString::from("C.UTF-8")),
        (OsString::from("PATH"), OsString::from("/usr/bin:/bin")),
        (
            OsString::from("PYTHONDONTWRITEBYTECODE"),
            OsString::from("1"),
        ),
        (OsString::from("PYTHONUNBUFFERED"), OsString::from("1")),
        (
            OsString::from("SEARXNG_SETTINGS_PATH"),
            profile.settings_path.as_os_str().to_owned(),
        ),
        (
            OsString::from("SEARXNG_BIND_ADDRESS"),
            OsString::from(bind_address),
        ),
        (
            OsString::from("SEARXNG_PORT"),
            OsString::from(port.to_string()),
        ),
    ]);
    #[cfg(windows)]
    let environment = {
        let mut native = environment;
        native.remove(&OsString::from("PATH"));
        native.insert(OsString::from("PYTHONUTF8"), OsString::from("1"));
        // Chromium and Windows/driver DLLs expand these even when Python has
        // its own per-chat profile/cache. Without SystemDrive, Windows caches
        // can appear under a literal %SystemDrive% directory beside chrome.exe,
        // changing the shared software tree and breaking the next activation.
        for key in ["SystemRoot", "WINDIR", "SystemDrive", "ProgramData", "ALLUSERSPROFILE", "COMSPEC", "PATH"] {
            if let Some(value) = std::env::var_os(key) {
                native.insert(OsString::from(key), value);
            }
        }
        native
    };
    #[cfg(target_os = "linux")]
    let (program, arguments) = (profile.launcher.path.clone(), Vec::new());
    // Windows does not execute Unix shebangs. Invoke the exact pinned Python
    // interpreter with the exact pinned launcher as its first argument.
    #[cfg(windows)]
    let (program, arguments) = (
        profile.interpreter.path.clone(),
        vec![local_ai_host::shell_path(&profile.launcher.path)?.into_os_string()],
    );
    Ok(BoundedCommandSpec {
        program,
        arguments,
        environment,
        current_directory: profile.source_runtime_tree.root.clone(),
        timeout: Duration::from_millis(profile.maximum_process_lifetime_ms),
        terminate_grace: Duration::from_millis(profile.terminate_grace_ms),
        readiness_timeout: Duration::from_millis(profile.startup_timeout_ms),
        readiness_prefix: None,
        max_stdout_bytes: profile.maximum_stdout_bytes,
        max_stderr_bytes: profile.maximum_stderr_bytes,
    })
}

fn validate_service_definition(profile: &SearxngServiceProfile) -> Result<(), SearxngServiceError> {
    let endpoint = validated_loopback_endpoint(&profile.endpoint)?;
    let startup_timeout = Duration::from_millis(profile.startup_timeout_ms);
    let probe_timeout = Duration::from_millis(profile.probe_timeout_ms);
    let probe_interval = Duration::from_millis(profile.probe_interval_ms);
    let maximum_lifetime = Duration::from_millis(profile.maximum_process_lifetime_ms);
    let terminate_grace = Duration::from_millis(profile.terminate_grace_ms);
    if profile.version != SEARXNG_SERVICE_PROFILE_VERSION
        || endpoint.path() != "/"
        || profile.expected_version.trim().is_empty()
        || profile.expected_instance_name.trim().is_empty()
        || profile.minimum_engine_count == 0
        || profile.required_categories.is_empty()
        || !strictly_sorted_unique(&profile.required_categories)
        || !full_git_object_id(&profile.source_commit)
        || !full_git_object_id(&profile.source_git_tree)
        || startup_timeout.is_zero()
        || startup_timeout > MAX_STARTUP_TIMEOUT
        || probe_timeout.is_zero()
        || probe_timeout > Duration::from_secs(30)
        || probe_interval.is_zero()
        || probe_interval > Duration::from_secs(5)
        || maximum_lifetime.is_zero()
        || maximum_lifetime > MAX_PROCESS_LIFETIME
        || terminate_grace.is_zero()
        || terminate_grace > Duration::from_secs(30)
        || profile.maximum_stdout_bytes == 0
        || profile.maximum_stdout_bytes > MAX_LOG_BYTES
        || profile.maximum_stderr_bytes == 0
        || profile.maximum_stderr_bytes > MAX_LOG_BYTES
    {
        return Err(SearxngServiceError::InvalidProfile("fields or limits"));
    }
    Ok(())
}

fn validate_service_profile(profile:&SearxngServiceProfile)->Result<(),SearxngServiceError>{
    validate_service_definition(profile)?;
    verify_pinned_executable(&profile.launcher)?;
    verify_pinned_executable(&profile.interpreter)?;
    verify_runtime_tree(&profile.dependency_runtime_tree)?;
    verify_runtime_tree(&profile.source_runtime_tree)?;
    if profile.dependency_runtime_tree.root == profile.source_runtime_tree.root
        || profile
            .launcher
            .path
            .starts_with(&profile.source_runtime_tree.root)
    {
        return Err(SearxngServiceError::InvalidProfile("runtime boundaries"));
    }
    #[cfg(target_os = "linux")]
    verify_launcher_interpreter(&profile.launcher.path, &profile.interpreter.path)?;
    verify_settings(&profile.settings_path, profile.settings_sha256)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_launcher_interpreter(
    launcher: &Path,
    expected_interpreter: &Path,
) -> Result<(), SearxngServiceError> {
    let bytes = read_regular_file_bounded(launcher, 4 * 1024)?;
    let first_line = bytes
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    let shebang = first_line
        .strip_prefix(b"#!")
        .ok_or(SearxngServiceError::InvalidProfile("launcher shebang"))?;
    let interpreter = std::str::from_utf8(shebang)
        .map_err(|_| SearxngServiceError::InvalidProfile("launcher shebang"))?
        .trim();
    if interpreter.is_empty() || interpreter.split_ascii_whitespace().count() != 1 {
        return Err(SearxngServiceError::InvalidProfile("launcher shebang"));
    }
    let observed = Path::new(interpreter).canonicalize()?;
    if observed != expected_interpreter {
        return Err(SearxngServiceError::InterpreterMismatch);
    }
    Ok(())
}

fn verify_settings(path: &Path, expected: Sha256Digest) -> Result<(), SearxngServiceError> {
    let bytes = read_regular_file_bounded(path, MAX_SETTINGS_BYTES)?;
    if Sha256Digest::hash(&bytes) != expected {
        return Err(SearxngServiceError::SettingsChanged);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn read_regular_file_bounded(path: &Path, maximum: u64) -> Result<Vec<u8>, SearxngServiceError> {
    if !path.is_absolute() || path.canonicalize()? != path {
        return Err(SearxngServiceError::InvalidProfile("file path"));
    }
    let before = fs::symlink_metadata(path)?;
    if before.file_type().is_symlink() || !before.is_file() || before.len() > maximum {
        return Err(SearxngServiceError::InvalidProfile("file shape"));
    }
    let mut file = File::open(path)?;
    let opened = file.metadata()?;
    if !same_file(&before, &opened) {
        return Err(SearxngServiceError::FileChangedDuringRead);
    }
    let mut bytes = Vec::with_capacity(usize::try_from(opened.len()).unwrap_or(0));
    (&mut file)
        .take(maximum.saturating_add(1))
        .read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    if bytes.len() as u64 > maximum || !same_file(&opened, &after) {
        return Err(SearxngServiceError::FileChangedDuringRead);
    }
    Ok(bytes)
}

#[cfg(target_os = "linux")]
fn same_file(left: &Metadata, right: &Metadata) -> bool {
    left.dev() == right.dev()
        && left.ino() == right.ino()
        && left.len() == right.len()
        && left.mtime() == right.mtime()
        && left.mtime_nsec() == right.mtime_nsec()
        && left.ctime() == right.ctime()
        && left.ctime_nsec() == right.ctime_nsec()
}

#[cfg(windows)]
fn read_regular_file_bounded(path: &Path, maximum: u64) -> Result<Vec<u8>, SearxngServiceError> {
    use local_ai_host::filesystem::{Root, file_state};
    if !local_ai_host::is_canonical_path(path)? {
        return Err(SearxngServiceError::InvalidProfile("file path"));
    }
    let parent = path.parent().ok_or(SearxngServiceError::InvalidProfile("file parent"))?;
    let name = path.file_name().and_then(|name| name.to_str())
        .ok_or(SearxngServiceError::InvalidProfile("file name"))?;
    let root = Root::open(parent)?;
    let (mut file, before) = root.open_read(name)
        .map_err(|error| std::io::Error::other(error))?;
    if file.metadata()?.len() > maximum {
        return Err(SearxngServiceError::InvalidProfile("file shape"));
    }
    let mut bytes = Vec::new();
    (&mut file).take(maximum.saturating_add(1)).read_to_end(&mut bytes)?;
    let (_, after) = root.open_read(name).map_err(|error| std::io::Error::other(error))?;
    if bytes.len() as u64 > maximum || before != after || before != file_state(&file)? {
        return Err(SearxngServiceError::FileChangedDuringRead);
    }
    Ok(bytes)
}

fn endpoint_accepts_connections(
    profile: &SearxngServiceProfile,
) -> Result<bool, SearxngServiceError> {
    let endpoint = validated_loopback_endpoint(&profile.endpoint)?;
    let address = endpoint_socket(&endpoint)?;
    match TcpStream::connect_timeout(&address, Duration::from_millis(profile.probe_timeout_ms)) {
        Ok(_) => Ok(true),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::TimedOut
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(SearxngServiceError::Io(error)),
    }
}

fn probe_live_config(profile: &SearxngServiceProfile) -> Result<LiveConfig, SearxngServiceError> {
    let endpoint = validated_loopback_endpoint(&profile.endpoint)?;
    let url = endpoint.join("config")?;
    let http = Config::builder()
        .http_status_as_error(false)
        .proxy(None)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .timeout_global(Some(Duration::from_millis(profile.probe_timeout_ms)))
        .timeout_connect(Some(Duration::from_millis(profile.probe_timeout_ms)))
        .timeout_recv_response(Some(Duration::from_millis(profile.probe_timeout_ms)))
        .timeout_recv_body(Some(Duration::from_millis(profile.probe_timeout_ms)))
        .user_agent("LocalAI-SearXNG-Activator/0.1")
        .accept("application/json")
        .build();
    let Ok(mut response) = Into::<ureq::Agent>::into(http).get(url.as_str()).call() else {
        return Err(SearxngServiceError::ProbeUnavailable);
    };
    if response.status().as_u16() != 200 {
        return Err(SearxngServiceError::UnexpectedProbeResponse);
    }
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim);
    if content_type != Some("application/json") {
        return Err(SearxngServiceError::UnexpectedProbeResponse);
    }
    let bytes = response
        .body_mut()
        .with_config()
        .limit(MAX_PROBE_BYTES.saturating_add(1))
        .read_to_vec()
        .map_err(|_| SearxngServiceError::UnexpectedProbeResponse)?;
    if bytes.len() as u64 > MAX_PROBE_BYTES {
        return Err(SearxngServiceError::UnexpectedProbeResponse);
    }
    let value: Value = serde_json::from_slice(&bytes)?;
    let version = required_text(&value, "version")?;
    let instance_name = required_text(&value, "instance_name")?;
    let engine_count = value
        .get("engines")
        .and_then(Value::as_array)
        .map(Vec::len)
        .ok_or(SearxngServiceError::UnexpectedProbeResponse)?;
    let categories = value
        .get("categories")
        .and_then(Value::as_array)
        .ok_or(SearxngServiceError::UnexpectedProbeResponse)?
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .ok_or(SearxngServiceError::UnexpectedProbeResponse)
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    if version != profile.expected_version
        || instance_name != profile.expected_instance_name
        || engine_count < profile.minimum_engine_count
        || profile
            .required_categories
            .iter()
            .any(|category| !categories.contains(category))
    {
        return Err(SearxngServiceError::UnexpectedServiceIdentity);
    }
    Ok(LiveConfig {
        bytes_sha256: Sha256Digest::hash(&bytes),
        version,
        instance_name,
        engine_count,
        categories: categories.into_iter().collect(),
    })
}

fn required_text(value: &Value, field: &str) -> Result<String, SearxngServiceError> {
    value
        .get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or(SearxngServiceError::UnexpectedProbeResponse)
}

fn validated_loopback_endpoint(endpoint: &str) -> Result<Url, SearxngServiceError> {
    let endpoint = Url::parse(endpoint)?;
    let loopback = match endpoint.host() {
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        _ => false,
    };
    if endpoint.scheme() != "http"
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
        || endpoint.query().is_some()
        || endpoint.fragment().is_some()
        || endpoint.port().is_none()
        || !loopback
    {
        return Err(SearxngServiceError::InvalidProfile("endpoint"));
    }
    Ok(endpoint)
}

fn endpoint_socket(endpoint: &Url) -> Result<SocketAddr, SearxngServiceError> {
    let ip = match endpoint
        .host()
        .ok_or(SearxngServiceError::InvalidProfile("endpoint host"))?
    {
        Host::Ipv4(address) => IpAddr::V4(address),
        Host::Ipv6(address) => IpAddr::V6(address),
        Host::Domain(_) => return Err(SearxngServiceError::InvalidProfile("endpoint host")),
    };
    Ok(SocketAddr::new(
        ip,
        endpoint
            .port()
            .ok_or(SearxngServiceError::InvalidProfile("endpoint port"))?,
    ))
}

fn full_git_object_id(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn strictly_sorted_unique(values: &[String]) -> bool {
    values
        .windows(2)
        .all(|pair| pair[0].as_str() < pair[1].as_str())
}

fn digest_json(value: &impl Serialize) -> Result<Sha256Digest, SearxngServiceError> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}

const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}

#[derive(Debug, Error)]
pub enum SearxngServiceError {
    #[error("invalid managed SearXNG profile: {0}")]
    InvalidProfile(&'static str),
    #[error("managed SearXNG client and service endpoints differ")]
    EndpointMismatch,
    #[error("managed SearXNG launcher interpreter differs from its pin")]
    InterpreterMismatch,
    #[error("managed SearXNG settings changed")]
    SettingsChanged,
    #[error("managed SearXNG file changed while it was read")]
    FileChangedDuringRead,
    #[error("managed SearXNG runtime receipt changed")]
    RuntimeReceiptChanged,
    #[error("managed SearXNG endpoint is already occupied by an unowned process")]
    EndpointAlreadyOccupied,
    #[error("managed SearXNG endpoint is not ready")]
    ProbeUnavailable,
    #[error("managed SearXNG readiness response is malformed or unsafe")]
    UnexpectedProbeResponse,
    #[error("managed SearXNG live identity differs from its admitted profile")]
    UnexpectedServiceIdentity,
    #[error("managed SearXNG did not become ready before its deadline")]
    ReadinessTimeout,
    #[error("managed SearXNG exited before readiness: code={exit_code:?} signal={exit_signal:?}")]
    ExitedBeforeReady {
        exit_code: Option<i32>,
        exit_signal: Option<i32>,
    },
    #[error("managed SearXNG activation state mutex is poisoned")]
    ActivationStatePoisoned,
    #[error("system clock is before the Unix epoch")]
    ClockBeforeEpoch,
    #[error("managed SearXNG process failed: {0}")]
    Process(#[from] BoundedCommandError),
    #[error("managed SearXNG process identity failed: {0}")]
    #[cfg(target_os = "linux")]
    ProcessIdentity(#[from] crate::ProcessRunnerError),
    #[cfg(windows)]
    #[error("managed SearXNG process identity failed: {0}")]
    ProcessIdentity(#[from] crate::process::native_windows::WindowsProcessError),
    #[error("managed SearXNG runtime tree failed: {0}")]
    RuntimeTree(#[from] crate::RuntimeTreeError),
    #[error("managed SearXNG I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("managed SearXNG URL failed: {0}")]
    Url(#[from] url::ParseError),
    #[error("managed SearXNG JSON failed: {0}")]
    Json(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::{
        AutoActivatingSearxngSearchProvider, SEARXNG_SERVICE_PROFILE_VERSION, SearxngServiceError,
        SearxngServiceProfile, service_command_spec,
    };
    use crate::{
        PinnedExecutable, RuntimeTreeLimits, measure_runtime_tree, verify_pinned_executable,
    };
    use local_ai_core::Sha256Digest;
    use local_ai_isolation::BoundedCommandTermination;
    use local_ai_research::{
        SearchCategory, SearchProvider, SearchPurpose, SearchQuery, SearxngConfig,
    };
    #[cfg(target_os = "linux")]
    use rustix::process::{Pid, Signal, kill_process_group};
    use std::ffi::OsString;
    use std::fs;
    use std::net::TcpListener;
    #[cfg(target_os = "linux")]
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::Duration;

    fn pinned(name: &str, path: &Path) -> PinnedExecutable {
        let path = path.canonicalize().unwrap();
        let executable = PinnedExecutable {
            name: name.into(),
            sha256: Sha256Digest::hash(&fs::read(&path).unwrap()),
            path,
        };
        verify_pinned_executable(&executable).unwrap();
        executable
    }

    fn unused_port() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn fixture_profile(root: &Path, port: u16) -> SearxngServiceProfile {
        let runtime = root.join("runtime");
        let source = root.join("source");
        fs::create_dir(&runtime).unwrap();
        fs::create_dir(&source).unwrap();
        fs::write(source.join("source-marker"), b"exact fixture source").unwrap();
        #[cfg(target_os = "linux")]
        let interpreter = Path::new("/usr/bin/python3").canonicalize().unwrap();
        #[cfg(windows)]
        let interpreter = std::path::PathBuf::from(std::env::var_os("LOCAL_AI_TEST_PYTHON").expect("set explicit test Python path")).canonicalize().unwrap();
        let launcher = runtime.join("searxng-run");
        let program = format!(
            r#"#!{interpreter}
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse

CONFIG = {{
    "version": "fixture-2026.9.10",
    "instance_name": "Local AI automatic activation fixture",
    "engines": [{{"name": "fixture"}}, {{"name": "fixture-2"}}],
    "categories": ["general", "science"]
}}
RESULTS = {{
    "results": [{{
        "url": "https://docs.rust-lang.org/book/",
        "title": "The Rust Programming Language",
        "content": "Official Rust book"
    }}]
}}

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/config":
            body = json.dumps(CONFIG).encode()
        elif path == "/search":
            body = json.dumps(RESULTS).encode()
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, format, *args):
        pass

HTTPServer(("127.0.0.1", {port}), Handler).serve_forever()
"#,
            interpreter = interpreter.display(),
        );
        fs::write(&launcher, program).unwrap();
        #[cfg(target_os = "linux")]
        {
        let mut permissions = fs::metadata(&launcher).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&launcher, permissions).unwrap();
        }
        let settings_path = root.join("settings.yml");
        fs::write(&settings_path, b"use_default_settings: true\n").unwrap();
        let runtime = runtime.canonicalize().unwrap();
        let source = source.canonicalize().unwrap();
        let settings_path = settings_path.canonicalize().unwrap();
        SearxngServiceProfile {
            version: SEARXNG_SERVICE_PROFILE_VERSION,
            endpoint: format!("http://127.0.0.1:{port}/"),
            launcher: pinned("fixture-searxng-run", &launcher),
            interpreter: pinned("fixture-python", &interpreter),
            dependency_runtime_tree: measure_runtime_tree(&runtime, RuntimeTreeLimits::default())
                .unwrap(),
            source_runtime_tree: measure_runtime_tree(&source, RuntimeTreeLimits::default())
                .unwrap(),
            settings_sha256: Sha256Digest::hash(&fs::read(&settings_path).unwrap()),
            settings_path,
            source_commit: "1111111111111111111111111111111111111111".into(),
            source_git_tree: "2222222222222222222222222222222222222222".into(),
            source_commit_signature_verified: false,
            expected_version: "fixture-2026.9.10".into(),
            expected_instance_name: "Local AI automatic activation fixture".into(),
            minimum_engine_count: 2,
            required_categories: vec!["general".into(), "science".into()],
            startup_timeout_ms: 5_000,
            probe_timeout_ms: 100,
            probe_interval_ms: 10,
            maximum_process_lifetime_ms: 60_000,
            terminate_grace_ms: 250,
            maximum_stdout_bytes: 64 * 1024,
            maximum_stderr_bytes: 64 * 1024,
        }
    }

    fn query() -> SearchQuery {
        SearchQuery {
            query: "Rust language book".into(),
            preferred_domains: Vec::new(),
            max_results: 5,
            purpose: SearchPurpose::OfficialPrimary,
            category: SearchCategory::General,
            time_range: None,
        }
    }

    #[test]
    fn service_command_binds_the_exact_profile_loopback_endpoint() {
        let root = tempfile::tempdir().unwrap();
        let port = unused_port();
        let profile = fixture_profile(root.path(), port);
        let spec = service_command_spec(&profile).unwrap();
        assert_eq!(
            spec.environment
                .get(&OsString::from("SEARXNG_BIND_ADDRESS")),
            Some(&OsString::from("127.0.0.1"))
        );
        assert_eq!(
            spec.environment.get(&OsString::from("SEARXNG_PORT")),
            Some(&OsString::from(port.to_string()))
        );
    }

    #[test]
    fn configuration_check_defers_unused_files_but_launch_still_checks_them() {
        let root = tempfile::tempdir().unwrap();
        let port = unused_port();
        let profile = fixture_profile(root.path(), port);
        let launcher = profile.launcher.path.clone();
        let provider = AutoActivatingSearxngSearchProvider::configured(
            SearxngConfig::loopback(&format!("http://127.0.0.1:{port}/")).unwrap(), profile,
        ).unwrap();
        fs::write(&launcher, b"changed after configuration").unwrap();
        provider.runtime_receipt().verify_configuration().unwrap();
        assert!(provider.runtime_receipt().verify().is_err());
        assert!(provider.ensure_running().is_err());
        assert_eq!(provider.current_process_id().unwrap(), None);
        let mut changed = provider.runtime_receipt().clone();
        changed.version += 1;
        assert!(changed.verify_configuration().is_err());
    }

    #[test]
    fn independent_search_instances_start_only_on_use_and_stop_separately() {
        let a=tempfile::tempdir().unwrap();let b=tempfile::tempdir().unwrap();
        let one=TcpListener::bind("127.0.0.1:0").unwrap();let two=TcpListener::bind("127.0.0.1:0").unwrap();
        let p1=one.local_addr().unwrap().port();let p2=two.local_addr().unwrap().port();drop((one,two));
        let first=AutoActivatingSearxngSearchProvider::configured(SearxngConfig::loopback(&format!("http://127.0.0.1:{p1}/")).unwrap(),fixture_profile(a.path(),p1)).unwrap();
        let second=AutoActivatingSearxngSearchProvider::configured(SearxngConfig::loopback(&format!("http://127.0.0.1:{p2}/")).unwrap(),fixture_profile(b.path(),p2)).unwrap();
        assert_eq!(first.current_process_id().unwrap(),None);assert_eq!(second.current_process_id().unwrap(),None);
        assert_eq!(first.search(&query()).unwrap().len(),1);assert_eq!(second.current_process_id().unwrap(),None);
        assert_eq!(second.search(&query()).unwrap().len(),1);
        assert_ne!(first.current_process_id().unwrap(),second.current_process_id().unwrap());
        first.stop().unwrap();assert_eq!(first.current_process_id().unwrap(),None);
        assert_eq!(second.search(&query()).unwrap().len(),1);second.stop().unwrap();
    }

    #[test]
    fn search_automatically_starts_reuses_and_restarts_exact_service() {
        let root = tempfile::tempdir().unwrap();
        let port = unused_port();
        let endpoint = format!("http://127.0.0.1:{port}/");
        let provider = AutoActivatingSearxngSearchProvider::new(
            SearxngConfig::loopback(&endpoint).unwrap(),
            fixture_profile(root.path(), port),
        )
        .unwrap();
        assert_eq!(provider.current_process_id().unwrap(), None);

        let first_results = provider.search(&query()).unwrap();
        assert_eq!(first_results.len(), 1);
        let first = provider.last_activation_receipt().unwrap().unwrap();
        assert!(first.started_new_process);
        assert_eq!(first.activation_ordinal, 1);
        assert_eq!(first.restart_count, 0);

        let second_results = provider.search(&query()).unwrap();
        assert_eq!(second_results, first_results);
        let reused = provider.last_activation_receipt().unwrap().unwrap();
        assert!(!reused.started_new_process);
        assert_eq!(reused.process_id, first.process_id);
        assert_eq!(reused.activation_ordinal, 1);

        #[cfg(target_os = "linux")]
        kill_process_group(
            Pid::from_raw(i32::try_from(first.process_id).unwrap()).unwrap(),
            Signal::KILL,
        )
        .unwrap();
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let status=std::process::Command::new("taskkill.exe")
                .args(["/PID", &first.process_id.to_string(), "/T", "/F"])
                .creation_flags(0x08000000).status().unwrap();
            assert!(status.success());
        }
        thread::sleep(Duration::from_millis(50));
        assert_eq!(provider.search(&query()).unwrap(), first_results);
        let restarted = provider.last_activation_receipt().unwrap().unwrap();
        assert!(restarted.started_new_process);
        assert_eq!(restarted.activation_ordinal, 2);
        assert_eq!(restarted.restart_count, 1);

        let stopped = provider.stop().unwrap().unwrap();
        assert_eq!(stopped.termination, BoundedCommandTermination::Cancelled);
        assert_ne!(stopped.process_id, 0);
        assert_eq!(provider.current_process_id().unwrap(), None);
    }

    #[test]
    fn stopped_service_allows_an_exact_sequential_profile_handoff() {
        let root = tempfile::tempdir().unwrap();
        let port = unused_port();
        let endpoint = format!("http://127.0.0.1:{port}/");
        let profile = fixture_profile(root.path(), port);
        let first = AutoActivatingSearxngSearchProvider::new(
            SearxngConfig::loopback(&endpoint).unwrap(),
            profile.clone(),
        )
        .unwrap();
        let second = AutoActivatingSearxngSearchProvider::new(
            SearxngConfig::loopback(&endpoint).unwrap(),
            profile,
        )
        .unwrap();

        assert_eq!(first.search(&query()).unwrap().len(), 1);
        assert!(matches!(
            second.ensure_running(),
            Err(SearxngServiceError::EndpointAlreadyOccupied)
        ));
        let stopped = first.stop().unwrap().unwrap();
        assert_eq!(stopped.termination, BoundedCommandTermination::Cancelled);
        assert!(stopped.process_group_kill_error.is_none());
        assert_eq!(first.current_process_id().unwrap(), None);

        assert_eq!(second.search(&query()).unwrap().len(), 1);
        let successor = second.last_activation_receipt().unwrap().unwrap();
        assert!(successor.started_new_process);
        assert_ne!(successor.process_id, stopped.process_id);
        second.stop().unwrap().unwrap();
    }

    #[test]
    fn changed_settings_fail_before_any_process_starts() {
        let root = tempfile::tempdir().unwrap();
        let port = unused_port();
        let endpoint = format!("http://127.0.0.1:{port}/");
        let profile = fixture_profile(root.path(), port);
        let provider = AutoActivatingSearxngSearchProvider::new(
            SearxngConfig::loopback(&endpoint).unwrap(),
            profile.clone(),
        )
        .unwrap();
        fs::write(&profile.settings_path, b"changed: true\n").unwrap();
        assert!(provider.search(&query()).is_err());
        assert_eq!(provider.current_process_id().unwrap(), None);
    }

    #[test]
    fn concurrent_first_use_is_singleflight_and_reuses_one_process() {
        let root = tempfile::tempdir().unwrap();
        let port = unused_port();
        let endpoint = format!("http://127.0.0.1:{port}/");
        let provider = AutoActivatingSearxngSearchProvider::new(
            SearxngConfig::loopback(&endpoint).unwrap(),
            fixture_profile(root.path(), port),
        )
        .unwrap();
        let barrier = Arc::new(Barrier::new(3));
        let workers = (0..2)
            .map(|_| {
                let provider = provider.clone();
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    provider.search(&query()).unwrap()
                })
            })
            .collect::<Vec<_>>();
        barrier.wait();
        for worker in workers {
            assert_eq!(worker.join().unwrap().len(), 1);
        }
        let activation = provider.last_activation_receipt().unwrap().unwrap();
        assert_eq!(activation.activation_ordinal, 1);
        assert_eq!(activation.restart_count, 0);
        assert!(!activation.started_new_process);
        assert_eq!(
            Some(activation.process_id),
            provider.current_process_id().unwrap()
        );
        provider.stop().unwrap().unwrap();
    }

    #[test]
    fn occupied_endpoint_is_never_adopted() {
        let root = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let endpoint = format!("http://127.0.0.1:{port}/");
        let provider = AutoActivatingSearxngSearchProvider::new(
            SearxngConfig::loopback(&endpoint).unwrap(),
            fixture_profile(root.path(), port),
        )
        .unwrap();
        assert!(matches!(
            provider.ensure_running(),
            Err(SearxngServiceError::EndpointAlreadyOccupied)
        ));
        assert_eq!(provider.current_process_id().unwrap(), None);
    }
    #[test]
    fn activated_search_forwards_partial_engine_diagnostics() {
        let root=tempfile::tempdir().unwrap();let port=unused_port();let mut profile=fixture_profile(root.path(),port);
        let source=fs::read_to_string(&profile.launcher.path).unwrap();
        fs::write(&profile.launcher.path,source.replace("RESULTS = {", "RESULTS = {\"unresponsive_engines\": [[\"google\",\"access denied\"]],")).unwrap();
        profile.launcher=pinned("fixture-searxng-run",&profile.launcher.path);
        profile.dependency_runtime_tree=measure_runtime_tree(&profile.dependency_runtime_tree.root,RuntimeTreeLimits::default()).unwrap();
        let provider=AutoActivatingSearxngSearchProvider::new(SearxngConfig::loopback(&format!("http://127.0.0.1:{port}/")).unwrap(),profile).unwrap();
        let result=provider.search_with_diagnostics(&query()).unwrap();
        assert_eq!(result.candidates.len(),1);assert_eq!(result.diagnostics.len(),1);
        assert_eq!(result.diagnostics[0].message,"google: access denied");
        provider.stop().unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn native_windows_service_uses_pinned_python_and_unicode_project() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("research service Ω");
        fs::create_dir(&root).unwrap();
        let port = unused_port();
        let profile = fixture_profile(&root, port);
        let spec = service_command_spec(&profile).unwrap();
        assert_eq!(spec.program.canonicalize().unwrap(), profile.interpreter.path);
        for key in ["SystemRoot", "WINDIR", "SystemDrive", "ProgramData", "ALLUSERSPROFILE", "COMSPEC", "PATH"] {
            if let Some(value) = std::env::var_os(key) {
                assert_eq!(spec.environment.get(&OsString::from(key)), Some(&value), "Missing Windows environment: {key}");
            }
        }
        assert_eq!(spec.arguments.len(), 1);
        assert_eq!(Path::new(&spec.arguments[0]).canonicalize().unwrap(), profile.launcher.path);
        let provider = AutoActivatingSearxngSearchProvider::new(
            SearxngConfig::loopback(&profile.endpoint).unwrap(), profile,
        ).unwrap();
        let results = provider.search(&query()).unwrap();
        assert_eq!(results.len(), 1);
        let activation = provider.last_activation_receipt().unwrap().unwrap();
        let stopped = provider.stop().unwrap().unwrap();
        assert_eq!(stopped.process_id, activation.process_id);
        assert_eq!(stopped.termination, BoundedCommandTermination::Cancelled);
        assert!(stopped.process_group_kill_error.is_none());
        if let Some(parent) = std::env::var_os("LOCAL_AI_NATIVE_SEARXNG_EVIDENCE_ROOT") {
            let evidence = std::path::PathBuf::from(parent).join(format!("native-searxng-{}",uuid::Uuid::now_v7()));
            local_ai_host::private_fs::create_directory(&evidence).unwrap();
            for (name, value) in [
                ("activation.json", serde_json::to_value(&activation).unwrap()),
                ("stop.json", serde_json::to_value(&stopped).unwrap()),
                ("results.json", serde_json::to_value(&results).unwrap()),
            ] {
                fs::write(evidence.join(name), serde_json::to_vec_pretty(&value).unwrap()).unwrap();
            }
            println!("Native SearxNG local-service fixture evidence: {}", evidence.display());
        }
    }

}
