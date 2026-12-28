use crate::{
    BrowserCommand, BrowserDialog, BrowserEngine, BrowserEngineFailure, BrowserEngineIdentity,
    BrowserSessionRequest, RawBrowserAction, RawBrowserDownload, RawBrowserSession,
    RawBrowserSnapshot,
};
use local_ai_core::Sha256Digest;
use local_ai_vault::SecretValue;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::Duration;
use thiserror::Error;
use zeroize::Zeroizing;

mod platform;
use platform::{ProcessScope, spawn_adapter, stop_scope};

#[cfg(test)]
mod deferred_tests;

const PROTOCOL_VERSION: u32 = 1;
const MAXIMUM_LINE_LIMIT: usize = 64 * 1024 * 1024;
const DROP_GRACE_ITERATIONS: usize = 20;
const DROP_GRACE_INTERVAL_MS: u64 = 10;
const MAXIMUM_SCOPE_CONTROL_TIMEOUT_MS: u64 = 120_000;
const RUNTIME_LOCK_FILE: &str = ".playwright-engine.lock";
#[cfg(unix)]
const REQUIRED_CONTROL_ENVIRONMENT: [&str; 2] = ["DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"];

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlaywrightProcessConfig {
    #[cfg(unix)]
    pub setpriv_executable: PathBuf,
    #[cfg(unix)]
    pub expected_setpriv_sha256: Sha256Digest,
    #[cfg(unix)]
    pub systemd_run_executable: PathBuf,
    #[cfg(unix)]
    pub expected_systemd_run_sha256: Sha256Digest,
    #[cfg(unix)]
    pub systemctl_executable: PathBuf,
    #[cfg(unix)]
    pub expected_systemctl_sha256: Sha256Digest,
    pub control_environment: BTreeMap<String, String>,
    pub python_executable: PathBuf,
    pub expected_python_sha256: Sha256Digest,
    pub adapter_script: PathBuf,
    pub expected_adapter_script_sha256: Sha256Digest,
    pub browser_executable: PathBuf,
    pub runtime_state_root: PathBuf,
    pub download_staging_root: PathBuf,
    pub maximum_line_bytes: usize,
    pub maximum_screenshot_bytes: usize,
    pub startup_timeout_ms: u64,
    pub scope_control_timeout_ms: u64,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct AdapterBundleIdentity {
    protocol_version: u32,
    python_sha256: Sha256Digest,
    adapter_script_sha256: Sha256Digest,
}

#[derive(Serialize)]
struct WireRequest<'a, T: ?Sized> {
    id: u64,
    method: &'a str,
    timeout_ms: u64,
    params: &'a T,
}

#[derive(Serialize)]
struct ExecuteParams<'a> {
    engine_session_handle: &'a str,
    command: &'a BrowserCommand,
    resolved_secret_utf8: Option<&'a str>,
    resolved_uploads: &'a [crate::ResolvedBrowserUpload],
}

#[derive(Serialize)]
struct StartParams<'a> {
    request: &'a BrowserSessionRequest,
    restored_state_utf8: Option<&'a str>,
}

#[must_use]
pub fn playwright_adapter_bundle_sha256(
    python_sha256: Sha256Digest,
    adapter_script_sha256: Sha256Digest,
) -> Sha256Digest {
    let identity = AdapterBundleIdentity {
        protocol_version: PROTOCOL_VERSION,
        python_sha256,
        adapter_script_sha256,
    };
    Sha256Digest::hash(
        &serde_json::to_vec(&identity).expect("fixed adapter identity is JSON serializable"),
    )
}

enum ReaderEvent {
    Line(Zeroizing<Vec<u8>>),
    Eof,
    Failed(String),
    TooLarge,
}

pub struct PlaywrightProcessEngine {
    identity: BrowserEngineIdentity,
    config: PlaywrightProcessConfig,
    child: Option<Child>,
    process_scope: Option<ProcessScope>,
    stdin: Option<BufWriter<ChildStdin>>,
    responses: Receiver<ReaderEvent>,
    next_request_id: u64,
    terminated: bool,
    scope_unit: String,
    _runtime_lock: Option<File>,
    deferred: bool,
}

impl PlaywrightProcessEngine {
    /// Keep the admitted configuration discoverable without starting an unused
    /// browser dependency. First use performs the same validation and handshake
    /// as `spawn`; this value is not a running or healthy process receipt.
    #[must_use]
    pub fn deferred(identity: BrowserEngineIdentity, config: PlaywrightProcessConfig) -> Self {
        let (_, responses) = mpsc::channel();
        let scope_unit = browser_scope_unit(&config.runtime_state_root);
        Self { identity, config, child: None, process_scope: None, stdin: None,
            responses, next_request_id: 1, terminated: false, scope_unit,
            _runtime_lock: None, deferred: true }
    }

    fn ensure_started(&mut self) -> Result<(), BrowserEngineFailure> {
        if self.deferred {
            let engine = Self::spawn(self.identity.clone(), self.config.clone()).map_err(|error| {
                BrowserEngineFailure {code: "adapter_startup".into(),
                    message: format!("Browser helper could not start: {error}"), recoverable: true}
            })?;
            *self = engine;
        }
        Ok(())
    }

    fn stop_owned_scope(&self) -> bool {
        self.process_scope.as_ref().is_none_or(|scope|
            stop_scope(&self.config, &self.scope_unit, scope))
    }
    /// Return the supervised adapter process identity while it is live.
    #[must_use]
    pub fn process_id(&self) -> Option<u32> {
        (!self.terminated)
            .then(|| self.child.as_ref().map(std::process::Child::id))
            .flatten()
    }

    /// Return the deterministic runtime custody identity. Linux uses this as
    /// its transient systemd scope; Windows owns an anonymous kill-on-close
    /// Job Object while the same runtime-root lock excludes a second owner.
    #[must_use]
    pub fn scope_unit(&self) -> &str {
        &self.scope_unit
    }

    /// Spawn the exact admitted Python adapter and complete its protocol
    /// handshake before returning an engine.
    ///
    /// # Errors
    ///
    /// Returns [`PlaywrightProcessEngineError`] when paths, hashes, bounds,
    /// process startup, or the protocol handshake do not match the profile.
    pub fn spawn(
        identity: BrowserEngineIdentity,
        config: PlaywrightProcessConfig,
    ) -> Result<Self, PlaywrightProcessEngineError> {
        validate_config(&identity, &config)?;
        let runtime_lock = lock_runtime(&config.runtime_state_root)?;
        let scope_unit = browser_scope_unit(&config.runtime_state_root);
        let (mut child, process_scope) = spawn_adapter(&config, &scope_unit)?;
        let stdin = child.stdin.take().ok_or_else(|| {
            cleanup_spawn_failure(&mut child, &process_scope, &config, &scope_unit);
            PlaywrightProcessEngineError::MissingPipe
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            cleanup_spawn_failure(&mut child, &process_scope, &config, &scope_unit);
            PlaywrightProcessEngineError::MissingPipe
        })?;
        let stderr = child.stderr.take().ok_or_else(|| {
            cleanup_spawn_failure(&mut child, &process_scope, &config, &scope_unit);
            PlaywrightProcessEngineError::MissingPipe
        })?;
        let (sender, responses) = mpsc::channel();
        let maximum_line_bytes = config.maximum_line_bytes;
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                match read_bounded_line(&mut reader, maximum_line_bytes) {
                    Ok(Some(line)) => {
                        if sender
                            .send(ReaderEvent::Line(Zeroizing::new(line)))
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(None) => {
                        let _ = sender.send(ReaderEvent::Eof);
                        break;
                    }
                    Err(BoundedLineError::TooLarge) => {
                        let _ = sender.send(ReaderEvent::TooLarge);
                        break;
                    }
                    Err(BoundedLineError::Io(error)) => {
                        let _ = sender.send(ReaderEvent::Failed(error.to_string()));
                        break;
                    }
                }
            }
        });
        thread::spawn(move || {
            let _ = io::copy(&mut BufReader::new(stderr), &mut io::sink());
        });
        let mut engine = Self {
            identity,
            config,
            child: Some(child),
            process_scope: Some(process_scope),
            stdin: Some(BufWriter::new(stdin)),
            responses,
            next_request_id: 1,
            terminated: false,
            scope_unit,
            _runtime_lock: Some(runtime_lock),
            deferred: false,
        };
        let health = engine
            .request("health", &json!({}), engine.config.startup_timeout_ms)
            .map_err(PlaywrightProcessEngineError::Handshake)?;
        validate_health(&engine.identity, &engine.config, &health)?;
        Ok(engine)
    }

    fn request<T: Serialize + ?Sized>(
        &mut self,
        method: &str,
        params: &T,
        timeout_ms: u64,
    ) -> Result<Value, BrowserEngineFailure> {
        if self.terminated || timeout_ms == 0 {
            return Err(failure(
                "adapter_unavailable",
                "adapter process is unavailable",
            ));
        }
        self.ensure_started()?;
        let request_id = self.next_request_id;
        self.next_request_id = self
            .next_request_id
            .checked_add(1)
            .ok_or_else(|| failure("request_capacity", "adapter request identity exhausted"))?;
        let mut encoded = Zeroizing::new(Vec::new());
        serde_json::to_writer(
            &mut *encoded,
            &WireRequest {
                id: request_id,
                method,
                timeout_ms,
                params,
            },
        )
        .map_err(|error| failure("request_json", &error.to_string()))?;
        encoded.push(b'\n');
        if encoded.len() > self.config.maximum_line_bytes {
            return Err(failure(
                "request_too_large",
                "adapter request exceeds its bound",
            ));
        }
        let Some(stdin) = self.stdin.as_mut() else {
            return Err(failure("adapter_unavailable", "adapter stdin is closed"));
        };
        if let Err(error) = stdin.write_all(&encoded).and_then(|()| stdin.flush()) {
            let _ = self.terminate_process();
            return Err(failure("adapter_write", &error.to_string()));
        }
        let event = match self
            .responses
            .recv_timeout(Duration::from_millis(timeout_ms.saturating_add(1_000)))
        {
            Ok(event) => event,
            Err(RecvTimeoutError::Timeout) => {
                let _ = self.terminate_process();
                return Err(failure("adapter_timeout", "adapter response timed out"));
            }
            Err(RecvTimeoutError::Disconnected) => {
                let _ = self.terminate_process();
                return Err(failure(
                    "adapter_disconnected",
                    "adapter response pipe closed",
                ));
            }
        };
        let line = match event {
            ReaderEvent::Line(line) => line,
            ReaderEvent::Eof => {
                let _ = self.terminate_process();
                return Err(failure("adapter_eof", "adapter exited before a response"));
            }
            ReaderEvent::Failed(message) => {
                let _ = self.terminate_process();
                return Err(failure("adapter_read", &message));
            }
            ReaderEvent::TooLarge => {
                let _ = self.terminate_process();
                return Err(failure(
                    "response_too_large",
                    "adapter response exceeds its bound",
                ));
            }
        };
        let response: WireResponse = serde_json::from_slice(&line).map_err(|error| {
            let _ = self.terminate_process();
            failure("response_json", &error.to_string())
        })?;
        if response.id != request_id {
            let _ = self.terminate_process();
            return Err(failure(
                "response_identity",
                "adapter response identity did not match the request",
            ));
        }
        if response.ok {
            response
                .result
                .ok_or_else(|| failure("response_shape", "successful response has no result"))
        } else {
            let error = response.error.unwrap_or(WireFailure {
                code: "adapter_failed".into(),
                message: "adapter returned an unspecified failure".into(),
                recoverable: false,
            });
            Err(BrowserEngineFailure {
                code: error.code,
                message: error.message,
                recoverable: error.recoverable,
            })
        }
    }

    fn decode_snapshot(
        &self,
        snapshot: WireSnapshot,
    ) -> Result<RawBrowserSnapshot, BrowserEngineFailure> {
        let screenshot_png = snapshot
            .screenshot_path
            .map(|path| self.read_staged_screenshot(&path))
            .transpose()?;
        Ok(RawBrowserSnapshot {
            page_id: snapshot.page_id,
            url: snapshot.url,
            title: snapshot.title,
            aria_snapshot: snapshot.aria_snapshot,
            screenshot_png,
            page_response: snapshot.page_response,
        })
    }

    fn read_staged_screenshot(&self, path: &Path) -> Result<Vec<u8>, BrowserEngineFailure> {
        let metadata = fs::symlink_metadata(path)
            .map_err(|error| failure("screenshot_metadata", &error.to_string()))?;
        let canonical = path
            .canonicalize()
            .map_err(|error| failure("screenshot_path", &error.to_string()))?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || !local_ai_host::is_canonical_path(path).unwrap_or(false)
            || !canonical.starts_with(
                self.config
                    .download_staging_root
                    .canonicalize()
                    .map_err(|error| failure("screenshot_root", &error.to_string()))?,
            )
            || metadata.len()
                > u64::try_from(self.config.maximum_screenshot_bytes).unwrap_or(u64::MAX)
        {
            return Err(failure(
                "invalid_screenshot",
                "screenshot escaped staging or exceeded its bound",
            ));
        }
        let mut bytes = Vec::with_capacity(
            usize::try_from(metadata.len())
                .map_err(|_| failure("invalid_screenshot", "screenshot size is invalid"))?,
        );
        File::open(path)
            .and_then(|mut file| file.read_to_end(&mut bytes))
            .map_err(|error| failure("screenshot_read", &error.to_string()))?;
        if bytes.len() != usize::try_from(metadata.len()).unwrap_or(usize::MAX) {
            return Err(failure(
                "invalid_screenshot",
                "screenshot changed while it was read",
            ));
        }
        fs::remove_file(path).map_err(|error| failure("screenshot_cleanup", &error.to_string()))?;
        Ok(bytes)
    }

    fn terminate_process(&mut self) -> bool {
        self.terminated = true;
        self.stdin.take();
        let mut scope_cleanup_confirmed = self.stop_owned_scope();
        if let Some(child) = self.child.as_mut() {
            if !scope_cleanup_confirmed {
                let _ = child.kill();
            }
            let _ = child.wait();
        }
        self.child.take();
        if !scope_cleanup_confirmed {
            scope_cleanup_confirmed = self.stop_owned_scope();
        }
        scope_cleanup_confirmed
    }
}

impl BrowserEngine for PlaywrightProcessEngine {
    fn is_deferred(&self) -> bool { self.deferred && !self.terminated }
    fn visible_browsing_configured(&self) -> Option<bool> {
        Some(!cfg!(target_os = "linux") || self.config.control_environment.contains_key("DISPLAY"))
    }

    fn identity(&self) -> &BrowserEngineIdentity {
        &self.identity
    }

    fn start(
        &mut self,
        request: &BrowserSessionRequest,
        restored_state: Option<&SecretValue>,
        timeout_ms: u64,
    ) -> Result<RawBrowserSession, BrowserEngineFailure> {
        let restored_state_utf8 = resolved_utf8(restored_state, "browser storage state")?;
        let value = self.request(
            "start",
            &StartParams {
                request,
                restored_state_utf8,
            },
            timeout_ms,
        )?;
        let session: WireSession = serde_json::from_value(value)
            .map_err(|error| failure("response_shape", &error.to_string()))?;
        Ok(RawBrowserSession {
            engine_session_handle: session.engine_session_handle,
            initial_snapshot: self.decode_snapshot(session.initial_snapshot)?,
        })
    }

    fn execute(
        &mut self,
        engine_session_handle: &str,
        command: &BrowserCommand,
        resolved_secret: Option<&SecretValue>,
        timeout_ms: u64,
    ) -> Result<RawBrowserAction, BrowserEngineFailure> {
        self.execute_with_uploads(
            engine_session_handle,
            command,
            resolved_secret,
            &[],
            timeout_ms,
        )
    }

    fn execute_with_uploads(
        &mut self,
        engine_session_handle: &str,
        command: &BrowserCommand,
        resolved_secret: Option<&SecretValue>,
        resolved_uploads: &[crate::ResolvedBrowserUpload],
        timeout_ms: u64,
    ) -> Result<RawBrowserAction, BrowserEngineFailure> {
        let resolved_secret_utf8 = resolved_secret
            .map(|secret| {
                std::str::from_utf8(secret.expose())
                    .map_err(|_| failure("secret_encoding", "browser form secret is not UTF-8"))
            })
            .transpose()?;
        let value = self.request(
            "execute",
            &ExecuteParams {
                engine_session_handle,
                command,
                resolved_secret_utf8,
                resolved_uploads,
            },
            timeout_ms,
        )?;
        let action: WireAction = serde_json::from_value(value)
            .map_err(|error| failure("response_shape", &error.to_string()))?;
        Ok(RawBrowserAction {
            elapsed_ms: action.elapsed_ms,
            snapshot: self.decode_snapshot(action.snapshot)?,
            redirect_chain: action.redirect_chain,
            blocked_origins: action.blocked_origins,
            downloads: action.downloads,
            dialogs: action.dialogs,
        })
    }

    fn close(
        &mut self,
        engine_session_handle: &str,
        timeout_ms: u64,
    ) -> Result<(), BrowserEngineFailure> {
        self.request(
            "close",
            &json!({"engine_session_handle": engine_session_handle}),
            timeout_ms,
        )?;
        Ok(())
    }

    fn export_state(
        &mut self,
        engine_session_handle: &str,
        timeout_ms: u64,
    ) -> Result<SecretValue, BrowserEngineFailure> {
        let value = self.request(
            "export_state",
            &json!({"engine_session_handle": engine_session_handle}),
            timeout_ms,
        )?;
        let exported: WireExportedState = serde_json::from_value(value)
            .map_err(|error| failure("response_shape", &error.to_string()))?;
        SecretValue::new(exported.storage_state_utf8.into_bytes()).map_err(|_| {
            failure(
                "state_too_large",
                "exported browser state exceeds its bound",
            )
        })
    }

    fn is_live(&mut self) -> bool {
        if self.deferred { return false; }
        if self.terminated {
            return false;
        }
        match self.child.as_mut().map(Child::try_wait) {
            Some(Ok(None)) => true,
            Some(Ok(Some(_))) | None => {
                self.stdin.take();
                self.child.take();
                self.terminated = true;
                false
            }
            Some(Err(_)) => {
                let _ = self.terminate_process();
                false
            }
        }
    }

    fn terminate(&mut self) -> bool {
        self.terminate_process()
    }
}

impl Drop for PlaywrightProcessEngine {
    fn drop(&mut self) {
        if self.child.is_none() && self.process_scope.is_none() { return; }
        if self.terminated {
            let _ = self.stop_owned_scope();
            return;
        }
        self.stdin.take();
        if let Some(child) = self.child.as_mut() {
            for _ in 0..DROP_GRACE_ITERATIONS {
                if child.try_wait().ok().flatten().is_some() {
                    self.child.take();
                    self.terminated = true;
                    let _ = self.stop_owned_scope();
                    return;
                }
                thread::sleep(Duration::from_millis(DROP_GRACE_INTERVAL_MS));
            }
        }
        let _ = self.terminate_process();
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireResponse {
    id: u64,
    ok: bool,
    result: Option<Value>,
    error: Option<WireFailure>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireFailure {
    code: String,
    message: String,
    recoverable: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireHealth {
    protocol_version: u32,
    adapter: String,
    playwright_version: String,
    browser_executable: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSession {
    engine_session_handle: String,
    initial_snapshot: WireSnapshot,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSnapshot {
    page_id: String,
    url: String,
    title: String,
    aria_snapshot: String,
    screenshot_path: Option<PathBuf>,
    #[serde(default)]
    page_response: Option<crate::BrowserPageResponse>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireAction {
    elapsed_ms: u64,
    snapshot: WireSnapshot,
    redirect_chain: Vec<String>,
    blocked_origins: Vec<String>,
    downloads: Vec<RawBrowserDownload>,
    dialogs: Vec<BrowserDialog>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireExportedState {
    storage_state_utf8: String,
}

fn resolved_utf8<'a>(
    secret: Option<&'a SecretValue>,
    label: &str,
) -> Result<Option<&'a str>, BrowserEngineFailure> {
    secret
        .map(|secret| {
            std::str::from_utf8(secret.expose())
                .map_err(|_| failure("secret_encoding", &format!("{label} is not UTF-8")))
        })
        .transpose()
}

fn validate_config(
    identity: &BrowserEngineIdentity,
    config: &PlaywrightProcessConfig,
) -> Result<(), PlaywrightProcessEngineError> {
    if config.maximum_line_bytes == 0
        || config.maximum_line_bytes > MAXIMUM_LINE_LIMIT
        || config.maximum_screenshot_bytes == 0
        || config.startup_timeout_ms == 0
        || config.startup_timeout_ms > 120_000
        || config.scope_control_timeout_ms == 0
        || config.scope_control_timeout_ms > MAXIMUM_SCOPE_CONTROL_TIMEOUT_MS
        || !valid_control_environment(&config.control_environment)
    {
        return Err(PlaywrightProcessEngineError::InvalidConfig);
    }
    #[cfg(unix)]
    {
        validate_regular_file(&config.setpriv_executable, config.expected_setpriv_sha256)?;
        validate_regular_file(
            &config.systemd_run_executable,
            config.expected_systemd_run_sha256,
        )?;
        validate_regular_file(
            &config.systemctl_executable,
            config.expected_systemctl_sha256,
        )?;
    }
    validate_regular_file(&config.python_executable, config.expected_python_sha256)?;
    validate_regular_file(
        &config.adapter_script,
        config.expected_adapter_script_sha256,
    )?;
    validate_regular_file(&config.browser_executable, identity.runtime_sha256)?;
    validate_directory(&config.runtime_state_root)?;
    validate_directory(&config.download_staging_root)?;
    if identity.adapter_sha256
        != playwright_adapter_bundle_sha256(
            config.expected_python_sha256,
            config.expected_adapter_script_sha256,
        )
    {
        return Err(PlaywrightProcessEngineError::AdapterBundleMismatch);
    }
    Ok(())
}

fn validate_regular_file(
    path: &Path,
    expected_sha256: Sha256Digest,
) -> Result<(), PlaywrightProcessEngineError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || !local_ai_host::is_canonical_path(path)?
    {
        return Err(PlaywrightProcessEngineError::InvalidPath);
    }
    let actual = sha256_file(path)?;
    if actual != expected_sha256 {
        return Err(PlaywrightProcessEngineError::FileHashMismatch {
            path: path.to_owned(),
            expected: expected_sha256,
            actual,
        });
    }
    Ok(())
}

fn validate_directory(path: &Path) -> Result<(), PlaywrightProcessEngineError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || !local_ai_host::is_canonical_path(path)?
    {
        return Err(PlaywrightProcessEngineError::InvalidPath);
    }
    Ok(())
}

#[cfg(unix)]
fn valid_control_environment(environment: &BTreeMap<String, String>) -> bool {
    environment.keys().all(|name| {
        matches!(
            name.as_str(),
            "DBUS_SESSION_BUS_ADDRESS" | "XDG_RUNTIME_DIR" | "DISPLAY" | "XAUTHORITY"
        )
    }) && environment
        .values()
        .all(|value| !value.is_empty() && value.len() <= 4_096 && !value.contains('\0'))
        && (!environment.contains_key("XAUTHORITY") || environment.contains_key("DISPLAY"))
        && REQUIRED_CONTROL_ENVIRONMENT.iter().all(|name| {
            environment
                .get(*name)
                .is_some_and(|value| !value.is_empty() && value.len() <= 4_096)
        })
}

#[cfg(windows)]
fn valid_control_environment(environment: &BTreeMap<String, String>) -> bool {
    // No shell/loader/interpreter overrides may enter the isolated adapter.
    environment.is_empty()
}

fn lock_runtime(root: &Path) -> Result<File, PlaywrightProcessEngineError> {
    let parent = local_ai_host::filesystem::Root::open(root)?;
    match parent.create_private_child(RUNTIME_LOCK_FILE, false) {
        Ok(file) => {
            file.sync_all()?;
            parent.sync()?;
        }
        Err(local_ai_host::filesystem::OpenError::Io(error))
            if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(PlaywrightProcessEngineError::InvalidPath),
    }
    let (lock, state) = parent
        .open_read(RUNTIME_LOCK_FILE)
        .map_err(|_| PlaywrightProcessEngineError::InvalidPath)?;
    if state.links != 1 || !local_ai_host::private_fs::is_private(&root.join(RUNTIME_LOCK_FILE))? {
        return Err(PlaywrightProcessEngineError::InvalidPath);
    }
    lock.try_lock()
        .map_err(|_| PlaywrightProcessEngineError::RuntimeLocked)?;
    Ok(lock)
}

fn browser_scope_unit(runtime_root: &Path) -> String {
    let digest = Sha256Digest::hash(runtime_root.as_os_str().as_encoded_bytes()).to_string();
    format!("local-ai-browser-{}.scope", &digest[..32])
}

fn sha256_file(path: &Path) -> Result<Sha256Digest, PlaywrightProcessEngineError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    let bytes: [u8; 32] = hasher.finalize().into();
    Ok(Sha256Digest::from_bytes(bytes))
}

fn validate_health(
    identity: &BrowserEngineIdentity,
    config: &PlaywrightProcessConfig,
    value: &Value,
) -> Result<(), PlaywrightProcessEngineError> {
    let health: WireHealth = serde_json::from_value(value.clone())?;
    if health.protocol_version != PROTOCOL_VERSION
        || health.adapter != "playwright-python"
        || health.playwright_version != identity.adapter_version
        || health.browser_executable != config.browser_executable
    {
        return Err(PlaywrightProcessEngineError::HealthMismatch);
    }
    Ok(())
}

fn read_bounded_line<R: Read>(
    reader: &mut BufReader<R>,
    maximum: usize,
) -> Result<Option<Vec<u8>>, BoundedLineError> {
    let mut output = Vec::new();
    loop {
        let mut byte = [0_u8; 1];
        let count = reader.read(&mut byte)?;
        if count == 0 {
            return if output.is_empty() {
                Ok(None)
            } else {
                Ok(Some(output))
            };
        }
        if byte[0] == b'\n' {
            return Ok(Some(output));
        }
        if output.len() >= maximum {
            return Err(BoundedLineError::TooLarge);
        }
        output.push(byte[0]);
    }
}

enum BoundedLineError {
    Io(io::Error),
    TooLarge,
}

impl From<io::Error> for BoundedLineError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

fn failure(code: &str, message: &str) -> BrowserEngineFailure {
    BrowserEngineFailure {
        code: code.to_owned(),
        message: message.to_owned(),
        recoverable: false,
    }
}

fn cleanup_spawn_failure(
    child: &mut Child,
    process_scope: &ProcessScope,
    config: &PlaywrightProcessConfig,
    scope_unit: &str,
) {
    if !stop_scope(config, scope_unit, process_scope) {
        let _ = child.kill();
    }
    let _ = child.wait();
    let _ = stop_scope(config, scope_unit, process_scope);
}

#[derive(Debug, Error)]
pub enum PlaywrightProcessEngineError {
    #[error("Playwright process configuration is invalid")]
    InvalidConfig,
    #[error("Playwright process path is not an exact regular file or directory")]
    InvalidPath,
    #[error("Playwright runtime root already has a live engine owner")]
    RuntimeLocked,
    #[error("Playwright native process scope control failed: {0}")]
    ScopeControl(String),
    #[error("Playwright adapter bundle digest does not match its engine identity")]
    AdapterBundleMismatch,
    #[error("admitted file hash mismatch at {path}: expected {expected}, observed {actual}")]
    FileHashMismatch {
        path: PathBuf,
        expected: Sha256Digest,
        actual: Sha256Digest,
    },
    #[error("Playwright adapter did not provide all required process pipes")]
    MissingPipe,
    #[error("Playwright adapter health handshake does not match the admitted identity")]
    HealthMismatch,
    #[error("Playwright adapter handshake failed: {0}")]
    Handshake(BrowserEngineFailure),
    #[error("Playwright process I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("Playwright process JSON failed: {0}")]
    Json(#[from] serde_json::Error),
}

#[cfg(all(test, windows))]
mod windows_environment_tests {
    use super::*;
    #[test]
    fn native_environment_rejects_shell_and_loader_overrides() {
        assert!(valid_control_environment(&BTreeMap::new()));
        for name in ["PATH", "PYTHONPATH", "SystemRoot", "LD_PRELOAD", "DISPLAY"] {
            assert!(!valid_control_environment(&BTreeMap::from([(
                name.into(),
                "override".into()
            )])));
        }
    }
}

#[cfg(all(test, unix))]
mod display_environment_tests {
    use super::*;
    #[test]
    fn display_forwarding_is_explicit_and_cannot_admit_arbitrary_environment() {
        let mut env = BTreeMap::from([
            (
                "DBUS_SESSION_BUS_ADDRESS".into(),
                "unix:path=/run/user/1000/bus".into(),
            ),
            ("XDG_RUNTIME_DIR".into(), "/run/user/1000".into()),
        ]);
        assert!(valid_control_environment(&env));
        env.insert("DISPLAY".into(), ":0".into());
        env.insert("XAUTHORITY".into(), "/run/user/1000/gdm/Xauthority".into());
        assert!(valid_control_environment(&env));
        env.insert("LD_PRELOAD".into(), "unexpected.so".into());
        assert!(!valid_control_environment(&env));
        env.remove("LD_PRELOAD");
        env.remove("DISPLAY");
        assert!(!valid_control_environment(&env));
    }
}
