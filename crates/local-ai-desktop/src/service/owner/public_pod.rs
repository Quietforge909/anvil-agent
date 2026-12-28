//! Public GPU Pod mode (Clore.ai · RunPod · Vast.ai · any remote llama-server /
//! OpenAI-compatible server) supporting SSH Tunnel and Direct HTTP/HTTPS URL
//! connections with remote `/props` + `/v1/models` thinking auto-detection.
//!
//! Secret API keys are kept in memory only for the live loopback proxy and are
//! NEVER written to disk or echoed in HTTP responses.

use super::OwnerApi;
use super::gguf_inspect::{ThinkingCapability, detect_thinking_capability};
use super::local_chat_bridge::LocalManagedEndpoint;
use super::local_models::ResolvedThinkingPlan;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const CONFIG_FILE: &str = "public-pod-config.json";
const SSH_STDERR_LOG: &str = "pod-ssh-stderr.log";
const DEFAULT_VAULT_SUBDIR: &str = "pod-keys";
const KEYS_INDEX_FILE: &str = "keys-index.json";
const MAX_KEY_BYTES: usize = 64 * 1024;
const MAX_VAULT_KEYS: usize = 64;
#[cfg(windows)]
const DPAPI_PROTECT_SCRIPT: &str = "$ErrorActionPreference='Stop';[void][Reflection.Assembly]::LoadWithPartialName('System.Security');$b=[IO.File]::ReadAllBytes($env:LOCAL_AI_PRIVATE_INPUT);$c=[Security.Cryptography.ProtectedData]::Protect($b,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser);[Console]::Out.Write([Convert]::ToBase64String($c))";
#[cfg(windows)]
const DPAPI_UNPROTECT_SCRIPT: &str = "$ErrorActionPreference='Stop';[void][Reflection.Assembly]::LoadWithPartialName('System.Security');$b=[Convert]::FromBase64String([IO.File]::ReadAllText($env:LOCAL_AI_PRIVATE_INPUT));$c=[Security.Cryptography.ProtectedData]::Unprotect($b,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser);[Console]::Out.Write([Text.Encoding]::UTF8.GetString($c))";
const MAX_PROXY_REQUEST_BYTES: usize = 16 * 1024 * 1024;
const MAX_PROXY_HEADER_BYTES: usize = 64 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_secs(4);
const SSH_WAIT_TIMEOUT: Duration = Duration::from_secs(12);
const DEFAULT_REMOTE_PORT: u16 = 8080;
const DEFAULT_LOCAL_PORT: u16 = 19_191;
const DEFAULT_CTX_SIZE: u32 = 32_768;
const SETUP_POD_SCRIPT: &str = include_str!("../../../../../setup/linux/setup-pod.sh");
const MAX_SETUP_LOG_LINES: usize = 80;
const PROBE_CMD_TIMEOUT: Duration = Duration::from_secs(25);

#[derive(Clone, Debug, Default, Serialize)]
pub(super) struct PodSetupStatus {
    pub active: bool,
    pub phase: String,
    pub error: Option<String>,
    pub log_tail: Vec<String>,
    pub started_ms: Option<i64>,
    pub finished_ms: Option<i64>,
    pub connected: bool,
}

impl PodSetupStatus {
    fn push_log(&mut self, line: String) {
        let trimmed = line.trim_end().to_owned();
        if trimmed.is_empty() {
            return;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("installing build dependencies") || lower.contains("building llama-server") {
            self.phase = "installing_runtime".to_owned();
        } else if lower.contains("starting llama-server daemon") || lower.contains("waiting for /health") || lower.contains("downloading model") {
            self.phase = "starting_model".to_owned();
        }
        self.log_tail.push(trimmed);
        if self.log_tail.len() > MAX_SETUP_LOG_LINES {
            let drain = self.log_tail.len() - MAX_SETUP_LOG_LINES;
            self.log_tail.drain(0..drain);
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct PersistedPodSettings {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    ssh_command: Option<String>,
    #[serde(default)]
    ssh_user: Option<String>,
    #[serde(default)]
    ssh_host: Option<String>,
    #[serde(default)]
    ssh_port: Option<u16>,
    #[serde(default)]
    ssh_key_path: Option<String>,
    #[serde(default)]
    ssh_key_id: Option<String>,
    #[serde(default)]
    vault_dir: Option<String>,
    #[serde(default)]
    remote_port: Option<u16>,
    #[serde(default)]
    local_port: Option<u16>,
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    model_override: Option<String>,
    #[serde(default)]
    ctx_override: Option<u32>,
    #[serde(default)]
    thinking_medium_pct: Option<u8>,
    #[serde(default)]
    thinking_high_pct: Option<u8>,
    #[serde(default)]
    thinking_max_pct: Option<u8>,
}

#[derive(Clone, Debug, Deserialize)]
struct ConnectRequest {
    mode: String,
    #[serde(default)]
    ssh_command: Option<String>,
    #[serde(default)]
    ssh_user: Option<String>,
    #[serde(default)]
    ssh_host: Option<String>,
    #[serde(default)]
    ssh_port: Option<u16>,
    #[serde(default)]
    ssh_key_path: Option<String>,
    #[serde(default)]
    ssh_key_id: Option<String>,
    #[serde(default)]
    remote_port: Option<u16>,
    #[serde(default)]
    local_port: Option<u16>,
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    api_key: Option<String>,
    #[serde(default)]
    model_override: Option<String>,
    #[serde(default)]
    ctx_override: Option<u32>,
    #[serde(default)]
    thinking_medium_pct: Option<u8>,
    #[serde(default)]
    thinking_high_pct: Option<u8>,
    #[serde(default)]
    thinking_max_pct: Option<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ParsedSsh {
    user: Option<String>,
    host: String,
    port: Option<u16>,
    key_path: Option<String>,
    remote_port: Option<u16>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct PodKeyRecord {
    id: String,
    name: String,
    public_key: String,
    fingerprint: String,
    created_ms: i64,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct PodKeysIndex {
    #[serde(default)]
    keys: Vec<PodKeyRecord>,
}

struct EphemeralKeyFile {
    _dir: tempfile::TempDir,
    path: PathBuf,
}

impl Drop for EphemeralKeyFile {
    fn drop(&mut self) {
        if let Ok(meta) = std::fs::metadata(&self.path) {
            let zeros = vec![0u8; meta.len().min(MAX_KEY_BYTES as u64) as usize];
            let _ = std::fs::write(&self.path, zeros);
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

struct SshTunnelHandle {
    child: Child,
    #[cfg(windows)]
    job: Option<local_ai_host::windows_job::WindowsJob>,
    _ephemeral_key: Option<EphemeralKeyFile>,
    pid: u32,
}

impl Drop for SshTunnelHandle {
    fn drop(&mut self) {
        #[cfg(windows)]
        if let Some(job) = self.job.take() {
            let _ = job.terminate(Duration::from_secs(5));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct LoopbackProxyHandle {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    local_port: u16,
    has_api_key: bool,
}

impl Drop for LoopbackProxyHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        // Nudge listener if blocked; non-blocking loop also wakes every 50ms.
        let _ = TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], self.local_port)),
            Duration::from_millis(50),
        );
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

enum PodTransport {
    Ssh(SshTunnelHandle),
    #[allow(dead_code)]
    Proxy(LoopbackProxyHandle),
}

struct ActivePod {
    mode: String,
    local_port: u16,
    endpoint_label: String,
    model_name: String,
    ctx_size: u32,
    thinking: ThinkingCapability,
    resolved_thinking: ResolvedThinkingPlan,
    has_api_key: bool,
    connected_ms: i64,
    transport: PodTransport,
}

impl ActivePod {
    fn status_json(&self) -> Value {
        let pid = match &self.transport {
            PodTransport::Ssh(h) => Some(h.pid),
            PodTransport::Proxy(_) => None,
        };
        json!({
            "connected": true,
            "mode": self.mode,
            "local_port": self.local_port,
            "endpoint": format!("http://127.0.0.1:{}", self.local_port),
            "target": self.endpoint_label,
            "pid": pid,
            "model_name": self.model_name,
            "ctx_size": self.ctx_size,
            "thinking": self.thinking,
            "resolved_thinking": self.resolved_thinking,
            "has_api_key": self.has_api_key,
            "connected_ms": self.connected_ms,
        })
    }
}

#[derive(Default)]
pub(super) struct PublicPodState {
    settings: PersistedPodSettings,
    loaded_from: Option<PathBuf>,
    active: Option<ActivePod>,
}

fn has_forbidden_ssh_chars(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                ';' | '|' | '&' | '`' | '$' | '(' | ')' | '<' | '>' | '"' | '\''
            )
    })
}

fn validate_ssh_user(user: &str) -> Result<(), String> {
    if user.is_empty()
        || user.len() > 64
        || user.starts_with('-')
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!("Invalid SSH user: {user:?}"));
    }
    Ok(())
}

fn validate_ssh_host(host: &str) -> Result<(), String> {
    if host.is_empty() || host.len() > 253 || host.starts_with('-') || has_forbidden_ssh_chars(host)
    {
        return Err(format!("Invalid SSH host: {host:?}"));
    }
    if host.chars().any(char::is_whitespace) {
        return Err(format!("SSH host must not contain whitespace: {host:?}"));
    }
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if bare.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    if bare
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        && !bare.starts_with('.')
        && !bare.ends_with('.')
    {
        return Ok(());
    }
    Err(format!("Invalid SSH hostname or IP address: {host:?}"))
}

fn validate_port(port: u16, label: &str) -> Result<u16, String> {
    if port == 0 {
        return Err(format!("{label} must be between 1 and 65535"));
    }
    Ok(port)
}

fn validate_ssh_key_path(key: &str) -> Result<String, String> {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return Err("SSH key path must not be empty".to_owned());
    }
    if trimmed.starts_with('-') || trimmed.chars().any(char::is_control) {
        return Err("Invalid SSH key path".to_owned());
    }
    if !Path::new(trimmed).is_file() {
        return Err(format!("SSH key file does not exist: {trimmed}"));
    }
    Ok(trimmed.to_owned())
}

fn parse_ssh_command(raw: &str) -> Result<ParsedSsh, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("SSH command is empty".to_owned());
    }
    if has_forbidden_ssh_chars(trimmed) {
        return Err("SSH command contains forbidden shell or control characters".to_owned());
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    let mut i = 0usize;
    if tokens.first().is_some_and(|t| {
        t.eq_ignore_ascii_case("ssh") || t.eq_ignore_ascii_case("ssh.exe")
    }) {
        i = 1;
    }

    let mut user: Option<String> = None;
    let mut host: Option<String> = None;
    let mut port: Option<u16> = None;
    let mut key_path: Option<String> = None;
    let mut remote_port: Option<u16> = None;

    while i < tokens.len() {
        let tok = tokens[i];
        if tok == "-p" {
            let val = tokens
                .get(i + 1)
                .ok_or_else(|| "Missing port value after -p".to_owned())?;
            let p: u16 = val
                .parse()
                .map_err(|_| format!("Invalid SSH port: {val:?}"))?;
            port = Some(validate_port(p, "SSH port")?);
            i += 2;
        } else if let Some(rest) = tok.strip_prefix("-p")
            && !rest.is_empty()
        {
            let p: u16 = rest
                .parse()
                .map_err(|_| format!("Invalid SSH port: {rest:?}"))?;
            port = Some(validate_port(p, "SSH port")?);
            i += 1;
        } else if tok == "-i" {
            let val = tokens
                .get(i + 1)
                .ok_or_else(|| "Missing key path after -i".to_owned())?;
            key_path = Some((*val).to_owned());
            i += 2;
        } else if let Some(rest) = tok.strip_prefix("-i")
            && !rest.is_empty()
        {
            key_path = Some(rest.to_owned());
            i += 1;
        } else if tok == "-l" {
            let val = tokens
                .get(i + 1)
                .ok_or_else(|| "Missing user value after -l".to_owned())?;
            validate_ssh_user(val)?;
            user = Some((*val).to_owned());
            i += 2;
        } else if tok == "-L" {
            let val = tokens
                .get(i + 1)
                .ok_or_else(|| "Missing forward spec after -L".to_owned())?;
            if let Some(rp) = val.rsplit(':').next().and_then(|s| s.parse::<u16>().ok())
                && rp > 0
            {
                remote_port = Some(rp);
            }
            i += 2;
        } else if tok.starts_with('-') {
            return Err(format!("Unsupported SSH option in command: {tok}"));
        } else if host.is_none() {
            if let Some((u, h)) = tok.split_once('@') {
                validate_ssh_user(u)?;
                validate_ssh_host(h)?;
                user = Some(u.to_owned());
                host = Some(h.to_owned());
            } else {
                validate_ssh_host(tok)?;
                host = Some(tok.to_owned());
            }
            i += 1;
        } else {
            return Err(format!("Unexpected extra SSH token: {tok}"));
        }
    }

    let host = host.ok_or_else(|| "SSH command is missing a host (e.g. ssh root@host -p 22)".to_owned())?;
    Ok(ParsedSsh {
        user,
        host,
        port,
        key_path,
        remote_port,
    })
}

fn validate_base_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Base URL is required for direct_url mode".to_owned());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("Base URL must not contain whitespace or control characters".to_owned());
    }
    let lower = trimmed.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("http://") {
        &trimmed[7..7 + r.len()]
    } else if let Some(r) = lower.strip_prefix("https://") {
        &trimmed[8..8 + r.len()]
    } else {
        return Err("Base URL must start with http:// or https://".to_owned());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("Base URL is missing a host".to_owned());
    }
    if authority.contains('@') {
        return Err("Credentials inside base_url are not allowed; use the api_key field".to_owned());
    }
    Ok(trimmed.trim_end_matches('/').to_owned())
}

fn validate_optional_budgets(
    med: Option<u8>,
    high: Option<u8>,
    max: Option<u8>,
) -> Result<(u8, u8, u8), String> {
    let m = med.unwrap_or(20);
    let h = high.unwrap_or(30);
    let x = max.unwrap_or(50);
    if !(1..=90).contains(&m) || !(1..=90).contains(&h) || !(1..=90).contains(&x) {
        return Err("Thinking budgets must each be between 1 and 90 percent".to_owned());
    }
    if !(m <= h && h <= x) {
        return Err("Thinking budgets must satisfy medium <= high <= max".to_owned());
    }
    Ok((m, h, x))
}

fn build_resolved_thinking(
    cap: &ThinkingCapability,
    budgets: (u8, u8, u8),
) -> ResolvedThinkingPlan {
    let (med, high, max) = budgets;
    let detected_mode = if cap.mode.is_empty() {
        "none".to_owned()
    } else {
        cap.mode.clone()
    };
    if detected_mode == "none" {
        return ResolvedThinkingPlan {
            detected_mode,
            effective_mode: "none".to_owned(),
            reasoning_format: "none".to_owned(),
            default_effort: "off".to_owned(),
            medium_pct: med,
            high_pct: high,
            max_pct: max,
            supports_toggle_off: false,
            supports_enable_thinking: cap.supports_enable_thinking,
            supports_preserve_thinking: cap.supports_preserve_thinking,
            supports_reasoning_effort: cap.supports_reasoning_effort,
        };
    }
    ResolvedThinkingPlan {
        detected_mode,
        effective_mode: "model_auto".to_owned(),
        reasoning_format: cap.recommended_reasoning_format.clone(),
        default_effort: "high".to_owned(),
        medium_pct: med,
        high_pct: high,
        max_pct: max,
        supports_toggle_off: cap.supports_enable_thinking || cap.supports_budget,
        supports_enable_thinking: cap.supports_enable_thinking,
        supports_preserve_thinking: cap.supports_preserve_thinking,
        supports_reasoning_effort: cap.supports_reasoning_effort,
    }
}

fn ssh_executable() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(root) = std::env::var_os("SystemRoot") {
            let p = PathBuf::from(root).join("System32").join("OpenSSH").join("ssh.exe");
            if p.is_file() {
                return p;
            }
        }
        PathBuf::from("ssh.exe")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("ssh")
    }
}

fn pick_ephemeral_port() -> io::Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

fn read_stderr_tail(path: &Path, max_bytes: usize) -> String {
    use std::io::{Seek, SeekFrom};
    let Ok(mut file) = File::open(path) else {
        return String::new();
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(max_bytes as u64);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut bytes = Vec::new();
    let _ = file.take(max_bytes as u64).read_to_end(&mut bytes);
    String::from_utf8_lossy(&bytes).trim().to_owned()
}

fn ssh_keygen_executable() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(root) = std::env::var_os("SystemRoot") {
            let p = PathBuf::from(root)
                .join("System32")
                .join("OpenSSH")
                .join("ssh-keygen.exe");
            if p.is_file() {
                return p;
            }
        }
        PathBuf::from("ssh-keygen.exe")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("ssh-keygen")
    }
}

#[cfg(windows)]
fn powershell_executable() -> PathBuf {
    if let Some(root) = std::env::var_os("SystemRoot") {
        let p = PathBuf::from(root)
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        if p.is_file() {
            return p;
        }
    }
    PathBuf::from("powershell.exe")
}

fn validate_key_id(id: &str) -> Result<String, String> {
    let Some(hex) = id.strip_prefix("key-") else {
        return Err("Invalid ssh_key_id format (expected key-<32 hex chars>)".to_owned());
    };
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
        return Err("Invalid ssh_key_id format (expected key-<32 hex chars>)".to_owned());
    }
    Ok(id.to_owned())
}

fn validate_key_name(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 80 || trimmed.chars().any(char::is_control) {
        return Err("Key name must be 1 to 80 printable characters".to_owned());
    }
    Ok(trimmed.to_owned())
}

fn default_vault_dir(control_root: &Path) -> PathBuf {
    control_root.join(DEFAULT_VAULT_SUBDIR)
}

fn is_reparse_or_symlink(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        return (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    }
    #[cfg(not(windows))]
    false
}

fn validate_vault_dir(raw: &str) -> Result<PathBuf, String> {
    if raw.chars().any(char::is_control) {
        return Err("Vault directory path must not contain control characters".to_owned());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Vault directory path must not be empty".to_owned());
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return Err("Network/UNC vault directory paths are not permitted; choose a local folder".to_owned());
    }
    let path = PathBuf::from(trimmed);
    if !path.is_absolute() {
        return Err("Vault directory must be an absolute local path".to_owned());
    }
    for anc in path.ancestors() {
        if let Ok(meta) = std::fs::symlink_metadata(anc)
            && is_reparse_or_symlink(&meta)
        {
            return Err("Symlinks and reparse points are not permitted in vault_dir".to_owned());
        }
    }
    if path.exists() && !path.is_dir() {
        return Err("Vault path exists and is not a directory".to_owned());
    }
    Ok(path)
}

fn ensure_private_vault_dir(vault_dir: &Path) -> Result<(), String> {
    if !vault_dir.exists() {
        local_ai_host::private_fs::create_directory(vault_dir)
            .map_err(|e| format!("Failed to create owner-private vault folder: {e}"))?;
    } else {
        local_ai_host::private_fs::restrict(vault_dir)
            .map_err(|e| format!("Failed to restrict vault folder permissions: {e}"))?;
    }
    Ok(())
}

fn load_keys_index(vault_dir: &Path) -> PodKeysIndex {
    let path = vault_dir.join(KEYS_INDEX_FILE);
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<PodKeysIndex>(&raw).ok())
        .unwrap_or_default()
}

fn save_keys_index(vault_dir: &Path, index: &PodKeysIndex) -> Result<(), String> {
    ensure_private_vault_dir(vault_dir)?;
    let path = vault_dir.join(KEYS_INDEX_FILE);
    let raw = serde_json::to_vec_pretty(index)
        .map_err(|e| format!("Failed to serialize key index: {e}"))?;
    if path.exists() {
        std::fs::write(&path, &raw)
            .map_err(|e| format!("Failed to update key index: {e}"))?;
        let _ = local_ai_host::private_fs::restrict(&path);
    } else {
        let mut f = local_ai_host::private_fs::create_file(&path, false)
            .map_err(|e| format!("Failed to create key index: {e}"))?;
        f.write_all(&raw)
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("Failed to write key index: {e}"))?;
    }
    Ok(())
}

fn run_hidden_command(cmd: &mut Command) -> io::Result<std::process::Output> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
}

fn protect_private_key(temp_key_path: &Path, vault_dir: &Path, id: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        let mut cmd = Command::new(powershell_executable());
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            DPAPI_PROTECT_SCRIPT,
        ])
        .env("LOCAL_AI_PRIVATE_INPUT", temp_key_path);
        let out = run_hidden_command(&mut cmd)
            .map_err(|e| format!("Failed to invoke DPAPI protection: {e}"))?;
        if !out.status.success() {
            return Err("Windows DPAPI failed to encrypt the SSH private key".to_owned());
        }
        let ciphertext = out.stdout;
        if ciphertext.is_empty() || ciphertext.len() > MAX_KEY_BYTES * 2 {
            return Err("Encrypted key payload has unexpected size".to_owned());
        }
        let dest = vault_dir.join(format!("{id}.dpapi"));
        let mut f = local_ai_host::private_fs::create_file(&dest, false)
            .map_err(|e| format!("Failed to write encrypted key file: {e}"))?;
        f.write_all(&ciphertext)
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("Failed to flush encrypted key file: {e}"))?;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        use chacha20poly1305::{
            XChaCha20Poly1305, XNonce,
            aead::{Aead, KeyInit},
        };
        let master_path = vault_dir.join(".vault.key");
        let master_key: [u8; 32] = if master_path.is_file() {
            let bytes = std::fs::read(&master_path)
                .map_err(|e| format!("Failed to read vault master key: {e}"))?;
            bytes
                .try_into()
                .map_err(|_| "Corrupt vault master key".to_owned())?
        } else {
            let mut key = [0u8; 32];
            getrandom::fill(&mut key)
                .map_err(|e| format!("Failed to generate vault key: {e}"))?;
            let mut f = local_ai_host::private_fs::create_file(&master_path, false)
                .map_err(|e| format!("Failed to save vault master key: {e}"))?;
            f.write_all(&key)
                .and_then(|()| f.sync_all())
                .map_err(|e| format!("Failed to flush vault master key: {e}"))?;
            key
        };
        let plain = std::fs::read(temp_key_path)
            .map_err(|e| format!("Failed to read temp private key: {e}"))?;
        let mut nonce_bytes = [0u8; 24];
        getrandom::fill(&mut nonce_bytes)
            .map_err(|e| format!("Failed to generate nonce: {e}"))?;
        let cipher = XChaCha20Poly1305::new_from_slice(&master_key)
            .map_err(|_| "Invalid vault master key".to_owned())?;
        let ct = cipher
            .encrypt(XNonce::from_slice(&nonce_bytes), plain.as_slice())
            .map_err(|_| "Failed to encrypt SSH private key".to_owned())?;
        let dest = vault_dir.join(format!("{id}.dpapi"));
        let mut f = local_ai_host::private_fs::create_file(&dest, false)
            .map_err(|e| format!("Failed to write encrypted key file: {e}"))?;
        f.write_all(&nonce_bytes)
            .and_then(|()| f.write_all(&ct))
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("Failed to flush encrypted key file: {e}"))?;
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (temp_key_path, vault_dir, id);
        Err("Encrypted SSH key vault is only supported on Windows and Linux".to_owned())
    }
}

fn unprotect_private_key_to_temp(vault_dir: &Path, id: &str) -> Result<EphemeralKeyFile, String> {
    let dpapi_path = vault_dir.join(format!("{id}.dpapi"));
    if !dpapi_path.is_file() {
        return Err(format!("Vault key not found: {id}"));
    }
    if !local_ai_host::private_fs::is_owner_private(&dpapi_path).unwrap_or(false) {
        return Err("Encrypted SSH key custody check failed (permissions too broad)".to_owned());
    }
    let tmp_dir = tempfile::tempdir()
        .map_err(|e| format!("Failed to allocate ephemeral key directory: {e}"))?;
    let _ = local_ai_host::private_fs::restrict(tmp_dir.path());
    let key_path = tmp_dir.path().join("id_pod");

    #[cfg(windows)]
    {
        let mut cmd = Command::new(powershell_executable());
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            DPAPI_UNPROTECT_SCRIPT,
        ])
        .env("LOCAL_AI_PRIVATE_INPUT", &dpapi_path);
        let out = run_hidden_command(&mut cmd)
            .map_err(|e| format!("Failed to unprotect SSH key: {e}"))?;
        if !out.status.success() || out.stdout.is_empty() {
            return Err("Windows DPAPI could not decrypt the stored SSH key".to_owned());
        }
        let mut f = local_ai_host::private_fs::create_file(&key_path, false)
            .map_err(|e| format!("Failed to create ephemeral key file: {e}"))?;
        f.write_all(&out.stdout)
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("Failed to write ephemeral key file: {e}"))?;
    }
    #[cfg(target_os = "linux")]
    {
        use chacha20poly1305::{
            XChaCha20Poly1305, XNonce,
            aead::{Aead, KeyInit},
        };
        let master_key: [u8; 32] = std::fs::read(vault_dir.join(".vault.key"))
            .map_err(|e| format!("Failed to read vault master key: {e}"))?
            .try_into()
            .map_err(|_| "Corrupt vault master key".to_owned())?;
        let raw = std::fs::read(&dpapi_path)
            .map_err(|e| format!("Failed to read encrypted key: {e}"))?;
        if raw.len() < 24 {
            return Err("Corrupt encrypted key file".to_owned());
        }
        let cipher = XChaCha20Poly1305::new_from_slice(&master_key)
            .map_err(|_| "Invalid vault master key".to_owned())?;
        let plain = cipher
            .decrypt(XNonce::from_slice(&raw[..24]), &raw[24..])
            .map_err(|_| "Failed to decrypt SSH key".to_owned())?;
        let mut f = local_ai_host::private_fs::create_file(&key_path, false)
            .map_err(|e| format!("Failed to create ephemeral key file: {e}"))?;
        f.write_all(&plain)
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("Failed to write ephemeral key file: {e}"))?;
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        return Err("Encrypted SSH key vault is only supported on Windows and Linux".to_owned());
    }
    Ok(EphemeralKeyFile {
        _dir: tmp_dir,
        path: key_path,
    })
}

fn extract_fingerprint(pub_key_path: &Path) -> Result<String, String> {
    let mut cmd = Command::new(ssh_keygen_executable());
    cmd.args(["-lf"]).arg(pub_key_path);
    let out = run_hidden_command(&mut cmd)
        .map_err(|e| format!("Failed to run ssh-keygen -lf: {e}"))?;
    if !out.status.success() {
        return Err("ssh-keygen could not compute key fingerprint".to_owned());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.split_whitespace()
        .nth(1)
        .filter(|s| s.starts_with("SHA256:"))
        .map(str::to_owned)
        .ok_or_else(|| "Unexpected ssh-keygen fingerprint output".to_owned())
}

fn create_vault_key(vault_dir: &Path, name: &str) -> Result<PodKeyRecord, String> {
    let name = validate_key_name(name)?;
    ensure_private_vault_dir(vault_dir)?;
    let mut index = load_keys_index(vault_dir);
    if index.keys.len() >= MAX_VAULT_KEYS {
        return Err(format!("Vault reached maximum of {MAX_VAULT_KEYS} keys"));
    }
    let id = format!("key-{}", uuid::Uuid::new_v4().simple());
    let tmp_dir = tempfile::tempdir()
        .map_err(|e| format!("Failed to create temp directory: {e}"))?;
    let _ = local_ai_host::private_fs::restrict(tmp_dir.path());
    let key_path = tmp_dir.path().join("id_ed25519");
    let pub_path = tmp_dir.path().join("id_ed25519.pub");

    let mut cmd = Command::new(ssh_keygen_executable());
    cmd.args(["-q", "-t", "ed25519", "-N", "", "-C", &name, "-f"])
        .arg(&key_path);
    let out = run_hidden_command(&mut cmd)
        .map_err(|e| format!("Failed to invoke ssh-keygen: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "ssh-keygen failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let public_key = std::fs::read_to_string(&pub_path)
        .map_err(|e| format!("Failed to read generated public key: {e}"))?
        .trim()
        .to_owned();
    let fingerprint = extract_fingerprint(&pub_path)?;
    protect_private_key(&key_path, vault_dir, &id)?;
    if let Ok(meta) = std::fs::metadata(&key_path) {
        let _ = std::fs::write(&key_path, vec![0u8; meta.len().min(MAX_KEY_BYTES as u64) as usize]);
    }
    let record = PodKeyRecord {
        id,
        name,
        public_key,
        fingerprint,
        created_ms: jiff::Timestamp::now().as_millisecond(),
    };
    index.keys.push(record.clone());
    save_keys_index(vault_dir, &index)?;
    Ok(record)
}

fn import_vault_key(
    vault_dir: &Path,
    name: &str,
    private_key_pem: Option<&str>,
    private_key_path: Option<&str>,
) -> Result<PodKeyRecord, String> {
    let name = validate_key_name(name)?;
    let raw_bytes: Vec<u8> = match (
        private_key_pem.filter(|s| !s.trim().is_empty()),
        private_key_path.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(pem), None) => {
            let mut s = pem.trim().to_owned();
            s.push('\n');
            s.into_bytes()
        }
        (None, Some(path_str)) => {
            let valid = validate_ssh_key_path(path_str)?;
            let file = File::open(&valid).map_err(|e| format!("Failed to open key file: {e}"))?;
            let mut buf = Vec::new();
            file.take(MAX_KEY_BYTES as u64 + 1)
                .read_to_end(&mut buf)
                .map_err(|e| format!("Failed to read key file: {e}"))?;
            buf
        }
        _ => return Err("Provide either private_key_pem or private_key_path".to_owned()),
    };
    if raw_bytes.is_empty() || raw_bytes.len() > MAX_KEY_BYTES {
        return Err("Private key size is invalid or exceeds 64 KiB".to_owned());
    }
    ensure_private_vault_dir(vault_dir)?;
    let mut index = load_keys_index(vault_dir);
    if index.keys.len() >= MAX_VAULT_KEYS {
        return Err(format!("Vault reached maximum of {MAX_VAULT_KEYS} keys"));
    }

    let tmp_dir = tempfile::tempdir()
        .map_err(|e| format!("Failed to create temp directory: {e}"))?;
    let _ = local_ai_host::private_fs::restrict(tmp_dir.path());
    let key_path = tmp_dir.path().join("id_import");
    let pub_path = tmp_dir.path().join("id_import.pub");
    {
        let mut f = local_ai_host::private_fs::create_file(&key_path, false)
            .map_err(|e| format!("Failed to stage imported key: {e}"))?;
        f.write_all(&raw_bytes)
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("Failed to write staged key: {e}"))?;
    }

    let mut pub_cmd = Command::new(ssh_keygen_executable());
    pub_cmd.args(["-y", "-P", "", "-f"]).arg(&key_path);
    let pub_out = run_hidden_command(&mut pub_cmd)
        .map_err(|e| format!("Failed to invoke ssh-keygen -y: {e}"))?;
    if !pub_out.status.success() {
        let _ = std::fs::write(&key_path, vec![0u8; raw_bytes.len()]);
        return Err("Could not derive public key (ensure it is a valid unencrypted OpenSSH/PEM private key)".to_owned());
    }
    let public_key = String::from_utf8_lossy(&pub_out.stdout).trim().to_owned();
    if public_key.is_empty() {
        let _ = std::fs::write(&key_path, vec![0u8; raw_bytes.len()]);
        return Err("Derived public key is empty".to_owned());
    }
    std::fs::write(&pub_path, format!("{public_key}\n"))
        .map_err(|e| format!("Failed to write derived public key: {e}"))?;
    let fingerprint = extract_fingerprint(&pub_path)?;

    let id = format!("key-{}", uuid::Uuid::new_v4().simple());
    protect_private_key(&key_path, vault_dir, &id)?;
    let _ = std::fs::write(&key_path, vec![0u8; raw_bytes.len()]);

    let record = PodKeyRecord {
        id,
        name,
        public_key,
        fingerprint,
        created_ms: jiff::Timestamp::now().as_millisecond(),
    };
    index.keys.push(record.clone());
    save_keys_index(vault_dir, &index)?;
    Ok(record)
}

fn remove_vault_key(vault_dir: &Path, id: &str) -> Result<bool, String> {
    let id = validate_key_id(id)?;
    let mut index = load_keys_index(vault_dir);
    let before = index.keys.len();
    index.keys.retain(|k| k.id != id);
    let dpapi_path = vault_dir.join(format!("{id}.dpapi"));
    let file_existed = dpapi_path.exists();
    if file_existed {
        std::fs::remove_file(&dpapi_path)
            .map_err(|e| format!("Failed to delete encrypted key file: {e}"))?;
    }
    save_keys_index(vault_dir, &index)?;
    Ok(index.keys.len() < before || file_existed)
}

fn has_forbidden_model_chars(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(
                c,
                ';' | '|' | '&' | '`' | '$' | '(' | ')' | '<' | '>' | '"' | '\'' | '\\'
            )
    })
}

fn validate_setup_kv_type(s: &str) -> Result<String, String> {
    let lower = s.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "f32" | "f16" | "bf16" | "q8_0" | "q4_0" | "q4_1" | "iq4_nl"
    ) {
        Ok(lower)
    } else {
        Err(format!("Unsupported KV cache type: {s}"))
    }
}

fn validate_setup_reasoning_format(s: &str) -> Result<String, String> {
    let lower = s.trim().to_ascii_lowercase();
    if matches!(lower.as_str(), "auto" | "deepseek" | "none") {
        Ok(lower)
    } else {
        Err(format!("Unsupported reasoning_format: {s}"))
    }
}

fn validate_setup_model(source: &str, value: &str) -> Result<(&'static str, String), String> {
    let src = source.trim().to_ascii_lowercase();
    let val = value.trim();
    if val.is_empty() || val.len() > 512 || has_forbidden_model_chars(val) {
        return Err("model_value must be non-empty, <=512 chars, and contain no whitespace or shell characters".to_owned());
    }
    match src.as_str() {
        "hf_repo" => {
            let parts: Vec<&str> = val.split('/').collect();
            if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
                return Err("hf_repo must have the form org/repo or org/repo:quant".to_owned());
            }
            if !val
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
            {
                return Err("hf_repo contains invalid characters".to_owned());
            }
            Ok(("--hf-repo", val.to_owned()))
        }
        "model_url" => {
            if !val.to_ascii_lowercase().starts_with("https://") {
                return Err("model_url must start with https://".to_owned());
            }
            Ok(("--model-url", val.to_owned()))
        }
        "remote_path" => {
            if !val.starts_with('/') || val.contains("..") {
                return Err("remote_path must be an absolute Linux path without '..'".to_owned());
            }
            if !val
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
            {
                return Err("remote_path contains invalid characters".to_owned());
            }
            Ok(("--model", val.to_owned()))
        }
        _ => Err("model_source must be hf_repo, model_url, or remote_path".to_owned()),
    }
}

struct ResolvedSshSpec {
    parsed: ParsedSsh,
    ssh_port: u16,
    key_path: Option<String>,
    key_id: Option<String>,
    remote_port: u16,
    local_port: u16,
}

fn resolve_ssh_spec_from_json(req: &Value) -> Result<ResolvedSshSpec, String> {
    let ssh_cmd = req["ssh_command"].as_str().map(str::trim).filter(|s| !s.is_empty());
    let ssh_user = req["ssh_user"].as_str().map(str::trim).filter(|s| !s.is_empty());
    let ssh_host = req["ssh_host"].as_str().map(str::trim).filter(|s| !s.is_empty());
    let ssh_port_in = req["ssh_port"].as_u64().and_then(|v| u16::try_from(v).ok());
    let remote_port_in = req["remote_port"].as_u64().and_then(|v| u16::try_from(v).ok());
    let local_port_in = req["local_port"].as_u64().and_then(|v| u16::try_from(v).ok());

    let parsed = if let Some(cmd) = ssh_cmd {
        let mut p = parse_ssh_command(cmd)?;
        if let Some(u) = ssh_user {
            validate_ssh_user(u)?;
            p.user = Some(u.to_owned());
        }
        if let Some(h) = ssh_host {
            validate_ssh_host(h)?;
            p.host = h.to_owned();
        }
        p
    } else {
        let host = ssh_host.ok_or_else(|| "Provide ssh_command or ssh_host".to_owned())?;
        validate_ssh_host(host)?;
        if let Some(u) = ssh_user {
            validate_ssh_user(u)?;
        }
        ParsedSsh {
            user: ssh_user.map(str::to_owned),
            host: host.to_owned(),
            port: ssh_port_in,
            key_path: None,
            remote_port: remote_port_in,
        }
    };
    let ssh_port = validate_port(ssh_port_in.or(parsed.port).unwrap_or(22), "SSH port")?;
    let remote_port = validate_port(
        remote_port_in.or(parsed.remote_port).unwrap_or(DEFAULT_REMOTE_PORT),
        "Remote port",
    )?;
    let key_id = match req["ssh_key_id"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_id) => Some(validate_key_id(raw_id)?),
        None => None,
    };
    let key_path = if key_id.is_some() {
        None
    } else {
        let key_raw = req["ssh_key_path"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(parsed.key_path.as_deref());
        match key_raw {
            Some(k) => Some(validate_ssh_key_path(k)?),
            None => None,
        }
    };
    let local_port = local_port_in.unwrap_or(DEFAULT_LOCAL_PORT);
    Ok(ResolvedSshSpec {
        parsed,
        ssh_port,
        key_path,
        key_id,
        remote_port,
        local_port,
    })
}

fn build_base_ssh_command(
    parsed: &ParsedSsh,
    ssh_port: u16,
    key_path: Option<&str>,
    ephemeral_key: Option<&EphemeralKeyFile>,
) -> Command {
    let mut cmd = Command::new(ssh_executable());
    cmd.args([
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=12",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-p",
    ]);
    cmd.arg(ssh_port.to_string());
    let effective_key = ephemeral_key
        .as_ref()
        .map(|ek| ek.path.as_os_str())
        .or_else(|| key_path.map(std::ffi::OsStr::new));
    if let Some(key) = effective_key {
        cmd.arg("-i").arg(key);
        cmd.args(["-o", "IdentitiesOnly=yes"]);
    }
    let dest = match &parsed.user {
        Some(u) => format!("{u}@{}", parsed.host),
        None => parsed.host.clone(),
    };
    cmd.arg(dest);
    cmd
}

fn run_remote_probe(
    spec: &ResolvedSshSpec,
    ephemeral_key: Option<&EphemeralKeyFile>,
) -> Result<Value, String> {
    // Fixed read-only remote script; remote_port is a validated u16 integer.
    let remote_script = format!(
        r#"PORT={port}
echo "===GPU==="
if command -v nvidia-smi >/dev/null 2>&1; then nvidia-smi --query-gpu=name,memory.total,memory.free --format=csv,noheader,nounits 2>/dev/null || true;
elif command -v rocm-smi >/dev/null 2>&1; then rocm-smi --showproductname --showmeminfo vram 2>/dev/null | head -n 40 || true; fi
echo "===RAM==="
grep -E '^(MemTotal|MemAvailable):' /proc/meminfo 2>/dev/null || true
echo "===DISK==="
df -BG / 2>/dev/null | tail -n 1 || true
if [ -d /workspace ]; then df -BG /workspace 2>/dev/null | tail -n 1 || true; fi
echo "===LLAMA==="
command -v llama-server 2>/dev/null || ([ -x /opt/llama.cpp/build/bin/llama-server ] && echo /opt/llama.cpp/build/bin/llama-server) || true
echo "===GGUF==="
find /workspace /root -maxdepth 4 -type f -name '*.gguf' 2>/dev/null | head -n 64 || true
echo "===HEALTH==="
if curl -fsS --max-time 2 "http://127.0.0.1:${{PORT}}/health" >/dev/null 2>&1; then echo "ok"; else echo "down"; fi
"#,
        port = spec.remote_port
    );

    let mut cmd = build_base_ssh_command(&spec.parsed, spec.ssh_port, spec.key_path.as_deref(), ephemeral_key);
    cmd.args(["bash", "-s"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    let (mut child, job) = local_ai_host::windows_job::WindowsJob::spawn(&mut cmd)
        .map(|(c, j)| (c, Some(j)))
        .map_err(|e| format!("Failed to launch ssh probe: {e}"))?;
    #[cfg(not(windows))]
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to launch ssh probe: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(remote_script.as_bytes());
    }
    let out_pipe = child.stdout.take();
    let err_pipe = child.stderr.take();
    let out_thread = std::thread::spawn(move || {
        let Some(mut r) = out_pipe else {
            return String::new();
        };
        let mut buf = Vec::new();
        let mut scratch = [0u8; 4096];
        loop {
            match r.read(&mut scratch) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len() < 256 * 1024 {
                        let keep = n.min(256 * 1024 - buf.len());
                        buf.extend_from_slice(&scratch[..keep]);
                    }
                }
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let err_thread = std::thread::spawn(move || {
        let Some(mut r) = err_pipe else {
            return String::new();
        };
        let mut buf = Vec::new();
        let mut scratch = [0u8; 4096];
        loop {
            match r.read(&mut scratch) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len() < 64 * 1024 {
                        let keep = n.min(64 * 1024 - buf.len());
                        buf.extend_from_slice(&scratch[..keep]);
                    }
                }
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let deadline = Instant::now() + PROBE_CMD_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(100)),
            _ => {
                #[cfg(windows)]
                if let Some(j) = job {
                    let _ = j.terminate(Duration::from_secs(2));
                }
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_thread.join();
                let _ = err_thread.join();
                return Err("Timed out probing remote pod over SSH".to_owned());
            }
        }
    };
    let stdout_str = out_thread.join().unwrap_or_default();
    let stderr_str = err_thread.join().unwrap_or_default();
    if !status.success() {
        return Err(format!(
            "Remote probe failed ({status}): {}",
            stderr_str.trim().chars().take(512).collect::<String>()
        ));
    }

    let mut section = "";
    let mut gpus: Vec<Value> = Vec::new();
    let mut ram_total_mib: Option<u64> = None;
    let mut ram_avail_mib: Option<u64> = None;
    let mut disk_lines: Vec<String> = Vec::new();
    let mut llama_server_path: Option<String> = None;
    let mut gguf_files: Vec<String> = Vec::new();
    let mut health_ok = false;

    for raw_line in stdout_str.lines() {
        let line = raw_line.trim();
        match line {
            "===GPU===" => section = "gpu",
            "===RAM===" => section = "ram",
            "===DISK===" => section = "disk",
            "===LLAMA===" => section = "llama",
            "===GGUF===" => section = "gguf",
            "===HEALTH===" => section = "health",
            "" => {}
            _ => match section {
                "gpu" => {
                    let parts: Vec<&str> = line.split(',').map(str::trim).collect();
                    if parts.len() >= 3 {
                        gpus.push(json!({
                            "name": parts[0],
                            "vram_total_mib": parts[1].parse::<u64>().ok(),
                            "vram_free_mib": parts[2].parse::<u64>().ok(),
                        }));
                    } else {
                        gpus.push(json!({"name": line}));
                    }
                }
                "ram" => {
                    let kib = line.split_whitespace().nth(1).and_then(|v| v.parse::<u64>().ok());
                    if line.starts_with("MemTotal:") {
                        ram_total_mib = kib.map(|v| v / 1024);
                    } else if line.starts_with("MemAvailable:") {
                        ram_avail_mib = kib.map(|v| v / 1024);
                    }
                }
                "disk" => disk_lines.push(line.to_owned()),
                "llama" => {
                    if llama_server_path.is_none() {
                        llama_server_path = Some(line.to_owned());
                    }
                }
                "gguf" => gguf_files.push(line.to_owned()),
                "health" => {
                    if line == "ok" {
                        health_ok = true;
                    }
                }
                _ => {}
            },
        }
    }

    let parse_df_avail_gib = |line: &str| -> Option<u64> {
        line.split_whitespace()
            .nth(3)
            .and_then(|s| s.strip_suffix('G').or(Some(s)))
            .and_then(|s| s.parse::<u64>().ok())
    };
    let disk_root_free_gib = disk_lines.first().and_then(|l| parse_df_avail_gib(l));
    let disk_workspace_free_gib = disk_lines.get(1).and_then(|l| parse_df_avail_gib(l));

    Ok(json!({
        "gpus": gpus,
        "ram_total_mib": ram_total_mib,
        "ram_avail_mib": ram_avail_mib,
        "disk_root_free_gib": disk_root_free_gib,
        "disk_workspace_free_gib": disk_workspace_free_gib,
        "llama_server_path": llama_server_path,
        "gguf_files": gguf_files,
        "health_ok": health_ok,
        "remote_port": spec.remote_port,
    }))
}

fn spawn_ssh_tunnel(
    parsed: &ParsedSsh,
    ssh_port: u16,
    key_path: Option<&str>,
    ephemeral_key: Option<EphemeralKeyFile>,
    local_port: u16,
    remote_port: u16,
    control_root: &Path,
) -> Result<SshTunnelHandle, String> {
    let _ = std::fs::create_dir_all(control_root);
    let stderr_path = control_root.join(SSH_STDERR_LOG);
    let stderr_stdio = File::create(&stderr_path)
        .map(Stdio::from)
        .unwrap_or_else(|_| Stdio::null());

    let mut cmd = Command::new(ssh_executable());
    cmd.args([
        "-N",
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "ExitOnForwardFailure=yes",
        "-o",
        "ConnectTimeout=12",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-L",
    ]);
    cmd.arg(format!("127.0.0.1:{local_port}:127.0.0.1:{remote_port}"));
    cmd.arg("-p").arg(ssh_port.to_string());
    let effective_key = ephemeral_key
        .as_ref()
        .map(|ek| ek.path.as_os_str())
        .or_else(|| key_path.map(std::ffi::OsStr::new));
    if let Some(key) = effective_key {
        cmd.arg("-i").arg(key);
        cmd.args(["-o", "IdentitiesOnly=yes"]);
    }
    let dest = match &parsed.user {
        Some(u) => format!("{u}@{}", parsed.host),
        None => parsed.host.clone(),
    };
    cmd.arg(dest)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr_stdio);

    #[cfg(windows)]
    let (mut child, job) = local_ai_host::windows_job::WindowsJob::spawn(&mut cmd)
        .map(|(c, j)| (c, Some(j)))
        .map_err(|e| format!("Failed to launch ssh.exe: {e}"))?;
    #[cfg(not(windows))]
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to launch ssh: {e}"))?;

    let deadline = Instant::now() + SSH_WAIT_TIMEOUT;
    let addr = SocketAddr::from(([127, 0, 0, 1], local_port));
    let mut bound = false;
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            let tail = read_stderr_tail(&stderr_path, 1024);
            #[cfg(windows)]
            if let Some(j) = job {
                let _ = j.terminate(Duration::from_secs(2));
            }
            return Err(if tail.is_empty() {
                format!("SSH tunnel exited ({status})")
            } else {
                format!("SSH tunnel exited ({status}): {tail}")
            });
        }
        if TcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_ok() {
            bound = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if !bound {
        #[cfg(windows)]
        if let Some(j) = job {
            let _ = j.terminate(Duration::from_secs(2));
        }
        let _ = child.kill();
        let _ = child.wait();
        let tail = read_stderr_tail(&stderr_path, 1024);
        return Err(if tail.is_empty() {
            format!("Timed out waiting for SSH tunnel on 127.0.0.1:{local_port}")
        } else {
            format!("Timed out waiting for SSH tunnel: {tail}")
        });
    }

    let pid = child.id();
    Ok(SshTunnelHandle {
        child,
        #[cfg(windows)]
        job,
        _ephemeral_key: ephemeral_key,
        pid,
    })
}

fn read_http_request(stream: &mut TcpStream) -> io::Result<(String, String, Vec<(String, String)>, Vec<u8>)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() >= MAX_PROXY_HEADER_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Request headers too large"));
        }
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Empty request"));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let mut headers_arr = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers_arr);
    match req.parse(&buf[..header_end]) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "Malformed HTTP request")),
    }
    let method = req.method.unwrap_or("GET").to_owned();
    let path = req.path.unwrap_or("/").to_owned();
    let mut headers = Vec::new();
    let mut content_length: usize = 0;
    for h in req.headers.iter() {
        let name = h.name.to_owned();
        let val = String::from_utf8_lossy(h.value).trim().to_owned();
        if name.eq_ignore_ascii_case("content-length") {
            content_length = val.parse().unwrap_or(0);
        }
        headers.push((name, val));
    }
    if content_length > MAX_PROXY_REQUEST_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Request body too large"));
    }

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let to_read = (content_length - body.len()).min(tmp.len());
        let n = stream.read(&mut tmp[..to_read])?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);
    Ok((method, path, headers, body))
}

fn write_proxy_error(stream: &mut TcpStream, status: u16, msg: &str) {
    let body = json!({"error": msg}).to_string();
    let head = format!(
        "HTTP/1.1 {status} Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

fn handle_proxy_connection(
    mut stream: TcpStream,
    base_url: &str,
    api_key: Option<&str>,
    stop: &AtomicBool,
) {
    let Ok((method, path, req_headers, body)) = read_http_request(&mut stream) else {
        return;
    };
    if !path.starts_with('/') {
        write_proxy_error(&mut stream, 400, "Invalid proxy request path");
        return;
    }
    let url = format!("{base_url}{path}");
    let config = ureq::config::Config::builder()
        .http_status_as_error(false)
        .proxy(None)
        .max_redirects(0)
        .accept_encoding("")
        .timeout_connect(Some(Duration::from_secs(12)))
        .timeout_recv_response(Some(Duration::from_secs(600)))
        .timeout_recv_body(Some(Duration::from_secs(600)))
        .build();
    let agent = ureq::Agent::new_with_config(config);

    let forward_content_type = req_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.as_str());
    let forward_accept = req_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("accept"))
        .map(|(_, v)| v.as_str());

    let result = match method.as_str() {
        "GET" => {
            let mut r = agent.get(&url);
            if let Some(a) = forward_accept {
                r = r.header("accept", a);
            }
            if let Some(key) = api_key {
                r = r.header("authorization", format!("Bearer {key}"));
            }
            r.call()
        }
        "POST" => {
            let mut r = agent.post(&url);
            if let Some(ct) = forward_content_type {
                r = r.header("content-type", ct);
            }
            if let Some(a) = forward_accept {
                r = r.header("accept", a);
            }
            if let Some(key) = api_key {
                r = r.header("authorization", format!("Bearer {key}"));
            }
            r.send(&body[..])
        }
        "DELETE" => {
            let mut r = agent.delete(&url);
            if let Some(key) = api_key {
                r = r.header("authorization", format!("Bearer {key}"));
            }
            r.call()
        }
        _ => {
            write_proxy_error(&mut stream, 405, "Unsupported proxy method");
            return;
        }
    };

    let mut resp = match result {
        Ok(r) => r,
        Err(e) => {
            write_proxy_error(&mut stream, 502, &format!("Upstream pod error: {e}"));
            return;
        }
    };

    let status = resp.status();
    let status_code = status.as_u16();
    let reason = status.canonical_reason().unwrap_or("OK");
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let ct_header = match content_type.as_deref() {
        Some(ct) => format!("Content-Type: {ct}\r\n"),
        None if status_code == 404 && path.starts_with("/slots") => {
            "Content-Type: application/json\r\n".to_owned()
        }
        None => String::new(),
    };
    if matches!(status_code, 204 | 304) {
        let head = format!(
            "HTTP/1.1 {status_code} {reason}\r\n{ct_header}Connection: close\r\n\r\n"
        );
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.flush();
        return;
    }
    let head = format!(
        "HTTP/1.1 {status_code} {reason}\r\n{ct_header}Transfer-Encoding: chunked\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(head.as_bytes()).is_err() {
        return;
    }

    let mut reader = resp.body_mut().as_reader();
    let mut chunk = [0u8; 8192];
    loop {
        if stop.load(Ordering::Acquire) {
            break;
        }
        match reader.read(&mut chunk) {
            Ok(0) => {
                let _ = stream.write_all(b"0\r\n\r\n");
                let _ = stream.flush();
                break;
            }
            Ok(n) => {
                let prefix = format!("{n:x}\r\n");
                if stream.write_all(prefix.as_bytes()).is_err()
                    || stream.write_all(&chunk[..n]).is_err()
                    || stream.write_all(b"\r\n").is_err()
                    || stream.flush().is_err()
                {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

const MAX_PROXY_CONNS: usize = 32;

struct ProxyConnGuard(Arc<std::sync::atomic::AtomicUsize>);
impl Drop for ProxyConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn start_loopback_proxy(base_url: String, api_key: Option<String>) -> io::Result<LoopbackProxyHandle> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let local_port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    let has_api_key = api_key.as_deref().is_some_and(|k| !k.is_empty());
    let stop = Arc::new(AtomicBool::new(false));
    let stop_worker = stop.clone();
    let active_conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let thread = std::thread::Builder::new()
        .name("public-pod-proxy".to_owned())
        .spawn(move || {
            let api_key = api_key.filter(|k| !k.is_empty());
            while !stop_worker.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                        if prev >= MAX_PROXY_CONNS {
                            active_conns.fetch_sub(1, Ordering::AcqRel);
                            write_proxy_error(&mut stream, 503, "Too many concurrent pod proxy connections");
                            continue;
                        }
                        let guard = ProxyConnGuard(active_conns.clone());
                        let url = base_url.clone();
                        let key = api_key.clone();
                        let stop_conn = stop_worker.clone();
                        let spawned = std::thread::Builder::new()
                            .name("public-pod-conn".to_owned())
                            .spawn(move || {
                                let _guard = guard;
                                handle_proxy_connection(stream, &url, key.as_deref(), &stop_conn);
                            });
                        if spawned.is_err() {
                            active_conns.fetch_sub(1, Ordering::AcqRel);
                        }
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Err(_) => break,
                }
            }
        })?;

    Ok(LoopbackProxyHandle {
        stop,
        thread: Some(thread),
        local_port,
        has_api_key,
    })
}

fn fetch_local_json(port: u16, path: &str) -> Option<Value> {
    let config = ureq::config::Config::builder()
        .http_status_as_error(false)
        .proxy(None)
        .timeout_connect(Some(PROBE_TIMEOUT))
        .timeout_recv_response(Some(PROBE_TIMEOUT))
        .timeout_recv_body(Some(PROBE_TIMEOUT))
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut resp = agent
        .get(&format!("http://127.0.0.1:{port}{path}"))
        .call()
        .ok()?;
    if resp.status().as_u16() != 200 {
        return None;
    }
    let bytes = resp
        .body_mut()
        .with_config()
        .limit(4 * 1024 * 1024)
        .read_to_vec()
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn model_basename(raw: &str) -> String {
    raw.rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw)
        .trim()
        .to_owned()
}

struct ProbedRemote {
    model_name: String,
    ctx_size: u32,
    thinking: ThinkingCapability,
    observed_model_alias: Option<String>,
    observed_fingerprint: Option<String>,
}

fn probe_remote_endpoint(
    local_port: u16,
    model_override: Option<&str>,
    ctx_override: Option<u32>,
) -> Result<ProbedRemote, String> {
    let mut props = None;
    let mut models = None;
    for attempt in 0..4 {
        props = fetch_local_json(local_port, "/props");
        models = fetch_local_json(local_port, "/v1/models");
        if props.is_some() || models.is_some() {
            break;
        }
        if attempt < 3 {
            std::thread::sleep(Duration::from_millis(800));
        }
    }
    if props.is_none() && models.is_none() {
        return Err(
            "Connected transport, but neither /props nor /v1/models returned HTTP 200 from the remote server."
                .to_owned(),
        );
    }

    let props_model = props.as_ref().and_then(|p| {
        p["model_alias"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .or_else(|| {
                p["model_path"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .map(model_basename)
            })
    });
    let v1_model = models.as_ref().and_then(|m| {
        m["data"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(|item| item["id"].as_str())
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
    });
    let model_name = model_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(props_model)
        .or(v1_model.clone())
        .unwrap_or_else(|| "remote-model".to_owned());

    let props_ctx = props.as_ref().and_then(|p| {
        p["default_generation_settings"]["n_ctx"]
            .as_u64()
            .or_else(|| p["n_ctx_train"].as_u64())
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&v| v > 0)
    });
    let v1_ctx = models.as_ref().and_then(|m| {
        m["data"].as_array().and_then(|a| a.first()).and_then(|item| {
            item["meta"]["n_ctx_train"]
                .as_u64()
                .or_else(|| item["max_model_len"].as_u64())
                .and_then(|v| u32::try_from(v).ok())
                .filter(|&v| v > 0)
        })
    });
    let ctx_size = ctx_override
        .filter(|&v| v >= 512)
        .or(props_ctx)
        .or(v1_ctx)
        .unwrap_or(DEFAULT_CTX_SIZE)
        .clamp(512, 1_048_576);

    let chat_template = props
        .as_ref()
        .and_then(|p| p["chat_template"].as_str())
        .map(str::to_owned);
    let thinking = detect_thinking_capability(chat_template.as_deref(), "", Some(&model_name));
    let observed_model_alias = props
        .as_ref()
        .and_then(|p| p["model_alias"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(v1_model);
    let observed_fingerprint = props
        .as_ref()
        .and_then(|p| p["build_info"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    Ok(ProbedRemote {
        model_name,
        ctx_size,
        thinking,
        observed_model_alias,
        observed_fingerprint,
    })
}

fn config_file(control_root: &Path) -> PathBuf {
    control_root.join(CONFIG_FILE)
}

fn load_settings_if_needed(state: &mut PublicPodState, control_root: &Path) {
    let path = config_file(control_root);
    if state.loaded_from.as_deref() == Some(path.as_path()) {
        return;
    }
    if let Ok(raw) = std::fs::read_to_string(&path)
        && let Ok(parsed) = serde_json::from_str::<PersistedPodSettings>(&raw)
    {
        state.settings = parsed;
    }
    state.loaded_from = Some(path);
}

fn save_settings(state: &PublicPodState, control_root: &Path) {
    let path = config_file(control_root);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(raw) = serde_json::to_string_pretty(&state.settings) {
        let _ = std::fs::write(path, raw);
    }
}

impl OwnerApi {
    fn pod_vault_dir(&self) -> PathBuf {
        let Ok(mut state) = self.public_pod.lock() else {
            return default_vault_dir(&self.control_root);
        };
        load_settings_if_needed(&mut state, &self.control_root);
        state
            .settings
            .vault_dir
            .as_deref()
            .map(PathBuf::from)
            .unwrap_or_else(|| default_vault_dir(&self.control_root))
    }

    pub(in crate::service) fn reap_and_pod_connector_status(&self) -> (bool, Option<String>, Option<String>) {
        let exited = {
            let Ok(mut state) = self.public_pod.lock() else {
                return (false, None, None);
            };
            let dead = match state.active.as_mut().map(|a| &mut a.transport) {
                Some(PodTransport::Ssh(h)) => matches!(h.child.try_wait(), Ok(Some(_))),
                _ => false,
            };
            if dead {
                state.active.take()
            } else {
                return match state.active.as_ref() {
                    Some(a) => (true, Some(a.mode.clone()), Some(a.model_name.clone())),
                    None => (false, None, None),
                };
            }
        };
        if exited.is_some() {
            if self.local_chat_bridge.endpoint_owned_by_pod() {
                self.local_chat_bridge.set_endpoint(None);
            }
            drop(exited);
        }
        (false, None, None)
    }

    pub(super) fn disconnect_active_pod(&self) {
        let previous = self.public_pod.lock().ok().and_then(|mut s| s.active.take());
        drop(previous);
    }

    pub(in crate::service) fn public_pod_control(
        &self,
        method: &str,
        route: &str,
        body: &[u8],
    ) -> (u16, Value) {
        let path = route.split('?').next().unwrap_or(route);
        match (method, path) {
            ("GET", "/api/pod") => {
                let _ = self.reap_and_pod_connector_status();
                let Ok(mut state) = self.public_pod.lock() else {
                    return (503, json!({"error": "Public pod manager busy"}));
                };
                load_settings_if_needed(&mut state, &self.control_root);
                let active_json = state.active.as_ref().map(ActivePod::status_json);
                let connected = active_json.is_some();
                (
                    200,
                    json!({
                        "connected": connected,
                        "active": active_json,
                        "config": state.settings,
                        "has_api_key": state.active.as_ref().is_some_and(|a| a.has_api_key),
                    }),
                )
            }
            ("GET", "/api/pod/keys") => {
                let vault_dir = self.pod_vault_dir();
                let index = load_keys_index(&vault_dir);
                (
                    200,
                    json!({
                        "vault_dir": vault_dir.to_string_lossy(),
                        "keys": index.keys,
                    }),
                )
            }
            ("POST", "/api/pod/keys") => {
                let Ok(req) = serde_json::from_slice::<Value>(body) else {
                    return (400, json!({"error": "Invalid JSON body"}));
                };
                let action = req["action"].as_str().unwrap_or("").trim();
                match action {
                    "set_vault_dir" => {
                        let raw = req["vault_dir"].as_str().unwrap_or("");
                        let new_dir = match validate_vault_dir(raw) {
                            Ok(p) => p,
                            Err(msg) => return (422, json!({"error": msg})),
                        };
                        if let Err(msg) = ensure_private_vault_dir(&new_dir) {
                            return (422, json!({"error": msg}));
                        }
                        {
                            let Ok(mut state) = self.public_pod.lock() else {
                                return (503, json!({"error": "Public pod manager busy"}));
                            };
                            load_settings_if_needed(&mut state, &self.control_root);
                            state.settings.vault_dir = Some(new_dir.to_string_lossy().into_owned());
                            save_settings(&state, &self.control_root);
                        }
                        let index = load_keys_index(&new_dir);
                        (
                            200,
                            json!({
                                "vault_dir": new_dir.to_string_lossy(),
                                "keys": index.keys,
                            }),
                        )
                    }
                    "create" => {
                        let name = req["name"].as_str().unwrap_or("");
                        let vault_dir = self.pod_vault_dir();
                        match create_vault_key(&vault_dir, name) {
                            Ok(record) => {
                                let index = load_keys_index(&vault_dir);
                                (
                                    200,
                                    json!({
                                        "key": record,
                                        "vault_dir": vault_dir.to_string_lossy(),
                                        "keys": index.keys,
                                    }),
                                )
                            }
                            Err(msg) => (422, json!({"error": msg})),
                        }
                    }
                    "import" => {
                        let name = req["name"].as_str().unwrap_or("");
                        let pem = req["private_key_pem"].as_str();
                        let path = req["private_key_path"].as_str();
                        let vault_dir = self.pod_vault_dir();
                        match import_vault_key(&vault_dir, name, pem, path) {
                            Ok(record) => {
                                let index = load_keys_index(&vault_dir);
                                (
                                    200,
                                    json!({
                                        "key": record,
                                        "vault_dir": vault_dir.to_string_lossy(),
                                        "keys": index.keys,
                                    }),
                                )
                            }
                            Err(msg) => (422, json!({"error": msg})),
                        }
                    }
                    "remove" => {
                        let id = req["id"].as_str().unwrap_or("");
                        let vault_dir = self.pod_vault_dir();
                        match remove_vault_key(&vault_dir, id) {
                            Ok(removed) => {
                                let index = load_keys_index(&vault_dir);
                                (
                                    200,
                                    json!({
                                        "removed": removed,
                                        "vault_dir": vault_dir.to_string_lossy(),
                                        "keys": index.keys,
                                    }),
                                )
                            }
                            Err(msg) => (422, json!({"error": msg})),
                        }
                    }
                    _ => (
                        422,
                        json!({"error": "action must be set_vault_dir, create, import, or remove"}),
                    ),
                }
            }
            ("POST", "/api/pod/probe") => {
                let Ok(req) = serde_json::from_slice::<Value>(body) else {
                    return (400, json!({"error": "Invalid JSON body"}));
                };
                let spec = match resolve_ssh_spec_from_json(&req) {
                    Ok(s) => s,
                    Err(msg) => return (422, json!({"error": msg})),
                };
                let ephemeral_key = if let Some(ref kid) = spec.key_id {
                    let vault_dir = self.pod_vault_dir();
                    match unprotect_private_key_to_temp(&vault_dir, kid) {
                        Ok(ek) => Some(ek),
                        Err(msg) => return (422, json!({"error": msg})),
                    }
                } else {
                    None
                };
                match run_remote_probe(&spec, ephemeral_key.as_ref()) {
                    Ok(info) => (200, info),
                    Err(msg) => (503, json!({"error": msg})),
                }
            }
            ("GET", "/api/pod/setup") => {
                let Ok(status) = self.pod_setup.lock() else {
                    return (503, json!({"error": "Pod setup status unavailable"}));
                };
                (200, serde_json::to_value(&*status).unwrap_or_else(|_| json!({})))
            }
            ("POST", "/api/pod/setup") => {
                let Ok(req) = serde_json::from_slice::<Value>(body) else {
                    return (400, json!({"error": "Invalid JSON body"}));
                };
                let spec = match resolve_ssh_spec_from_json(&req) {
                    Ok(s) => s,
                    Err(msg) => return (422, json!({"error": msg})),
                };
                let model_source = req["model_source"].as_str().unwrap_or("");
                let model_value = req["model_value"].as_str().unwrap_or("");
                let (model_flag, model_arg) = match validate_setup_model(model_source, model_value) {
                    Ok(v) => v,
                    Err(msg) => return (422, json!({"error": msg})),
                };
                let ctx_size = req["ctx_size"]
                    .as_u64()
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(DEFAULT_CTX_SIZE);
                if !(512..=1_048_576).contains(&ctx_size) {
                    return (422, json!({"error": "ctx_size must be between 512 and 1048576"}));
                }
                let kv_k = match validate_setup_kv_type(req["kv_k"].as_str().unwrap_or("q8_0")) {
                    Ok(v) => v,
                    Err(msg) => return (422, json!({"error": msg})),
                };
                let kv_v = match validate_setup_kv_type(req["kv_v"].as_str().unwrap_or("q8_0")) {
                    Ok(v) => v,
                    Err(msg) => return (422, json!({"error": msg})),
                };
                let reasoning_format = match validate_setup_reasoning_format(
                    req["reasoning_format"].as_str().unwrap_or("auto"),
                ) {
                    Ok(v) => v,
                    Err(msg) => return (422, json!({"error": msg})),
                };
                let auto_connect = req["auto_connect"].as_bool().unwrap_or(true);

                // Prevent concurrent setups.
                {
                    let Ok(mut status) = self.pod_setup.lock() else {
                        return (503, json!({"error": "Pod setup status unavailable"}));
                    };
                    if status.active {
                        return (409, json!({"error": "A pod setup job is already running"}));
                    }
                    *status = PodSetupStatus {
                        active: true,
                        phase: "uploading_script".to_owned(),
                        error: None,
                        log_tail: vec!["Uploading setup-pod.sh over SSH...".to_owned()],
                        started_ms: Some(jiff::Timestamp::now().as_millisecond()),
                        finished_ms: None,
                        connected: false,
                    };
                }

                let setup_status = self.pod_setup.clone();
                let public_pod = self.public_pod.clone();
                let public_pod_op = self.public_pod_op.clone();
                let bridge = self.local_chat_bridge.clone();
                let thinking_cache = self.local_models_thinking.clone();
                let control_root = self.control_root.clone();
                let platform_root = self.platform_root.clone();
                let host_id = self.host_id.clone();
                let vault_dir = self.pod_vault_dir();

                let spawn_res = std::thread::Builder::new()
                    .name("public-pod-setup".to_owned())
                    .spawn(move || {
                        let fail = |msg: String| {
                            if let Ok(mut st) = setup_status.lock() {
                                st.active = false;
                                st.phase = "failed".to_owned();
                                st.error = Some(msg.clone());
                                st.push_log(format!("ERROR: {msg}"));
                                st.finished_ms = Some(jiff::Timestamp::now().as_millisecond());
                            }
                        };

                        let eph_key = if let Some(ref kid) = spec.key_id {
                            match unprotect_private_key_to_temp(&vault_dir, kid) {
                                Ok(ek) => Some(ek),
                                Err(e) => {
                                    fail(e);
                                    return;
                                }
                            }
                        } else {
                            None
                        };

                        let mut cmd = build_base_ssh_command(
                            &spec.parsed,
                            spec.ssh_port,
                            spec.key_path.as_deref(),
                            eph_key.as_ref(),
                        );
                        cmd.args([
                            "bash",
                            "-s",
                            "--",
                            model_flag,
                            &model_arg,
                            "--port",
                            &spec.remote_port.to_string(),
                            "--ctx-size",
                            &ctx_size.to_string(),
                            "--kv-k",
                            &kv_k,
                            "--kv-v",
                            &kv_v,
                            "--reasoning-format",
                            &reasoning_format,
                            "--daemon",
                        ])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped());

                        #[cfg(windows)]
                        let (mut child, _job) = match local_ai_host::windows_job::WindowsJob::spawn(&mut cmd) {
                            Ok((c, j)) => (c, Some(j)),
                            Err(e) => {
                                fail(format!("Failed to launch ssh setup: {e}"));
                                return;
                            }
                        };
                        #[cfg(not(windows))]
                        let mut child = match cmd.spawn() {
                            Ok(c) => c,
                            Err(e) => {
                                fail(format!("Failed to launch ssh setup: {e}"));
                                return;
                            }
                        };

                        if let Some(mut stdin) = child.stdin.take() {
                            let normalized = SETUP_POD_SCRIPT.replace("\r\n", "\n");
                            let _ = stdin.write_all(normalized.as_bytes());
                        }

                        // Stream stdout & stderr into live log tail concurrently.
                        let st_out = setup_status.clone();
                        let out_thread = child.stdout.take().map(|out| {
                            std::thread::spawn(move || {
                                use std::io::BufRead;
                                let reader = std::io::BufReader::new(out);
                                for line in reader.lines().map_while(Result::ok) {
                                    if let Ok(mut st) = st_out.lock() {
                                        st.push_log(line);
                                    }
                                }
                            })
                        });
                        let st_err = setup_status.clone();
                        let err_thread = child.stderr.take().map(|err| {
                            std::thread::spawn(move || {
                                use std::io::BufRead;
                                let reader = std::io::BufReader::new(err);
                                for line in reader.lines().map_while(Result::ok) {
                                    if let Ok(mut st) = st_err.lock() {
                                        st.push_log(line);
                                    }
                                }
                            })
                        });

                        let exit = child.wait();
                        if let Some(t) = out_thread {
                            let _ = t.join();
                        }
                        if let Some(t) = err_thread {
                            let _ = t.join();
                        }
                        match exit {
                            Ok(s) if s.success() => {}
                            Ok(s) => {
                                fail(format!("Remote setup script exited with status {s}"));
                                return;
                            }
                            Err(e) => {
                                fail(format!("Failed waiting for remote setup: {e}"));
                                return;
                            }
                        }

                        if !auto_connect {
                            if let Ok(mut st) = setup_status.lock() {
                                st.active = false;
                                st.phase = "ready".to_owned();
                                st.push_log("Remote llama-server is ready.".to_owned());
                                st.finished_ms = Some(jiff::Timestamp::now().as_millisecond());
                            }
                            return;
                        }

                        if let Ok(mut st) = setup_status.lock() {
                            st.phase = "connecting".to_owned();
                            st.push_log("Connecting SSH tunnel and auto-detecting model...".to_owned());
                        }
                        let local_port = if spec.local_port == 0 {
                            match pick_ephemeral_port() {
                                Ok(p) => p,
                                Err(e) => {
                                    fail(format!("No free local port: {e}"));
                                    return;
                                }
                            }
                        } else {
                            spec.local_port
                        };
                        let tunnel_key = if let Some(ref kid) = spec.key_id {
                            match unprotect_private_key_to_temp(&vault_dir, kid) {
                                Ok(ek) => Some(ek),
                                Err(e) => {
                                    fail(e);
                                    return;
                                }
                            }
                        } else {
                            None
                        };
                        let Ok(_op) = public_pod_op.lock() else {
                            fail("Pod manager busy".to_owned());
                            return;
                        };
                        let prev = public_pod.lock().ok().and_then(|mut s| s.active.take());
                        if prev.is_some() && bridge.endpoint_owned_by_pod() {
                            bridge.set_endpoint(None);
                        }
                        drop(prev);

                        let handle = match spawn_ssh_tunnel(
                            &spec.parsed,
                            spec.ssh_port,
                            spec.key_path.as_deref(),
                            tunnel_key,
                            local_port,
                            spec.remote_port,
                            &control_root,
                        ) {
                            Ok(h) => h,
                            Err(e) => {
                                fail(e);
                                return;
                            }
                        };
                        let probed = match probe_remote_endpoint(local_port, None, Some(ctx_size)) {
                            Ok(p) => p,
                            Err(e) => {
                                drop(handle);
                                fail(e);
                                return;
                            }
                        };
                        let resolved_thinking = build_resolved_thinking(&probed.thinking, (20, 30, 50));
                        let label = match &spec.parsed.user {
                            Some(u) => format!("{u}@{}:{} -> :{}", spec.parsed.host, spec.ssh_port, spec.remote_port),
                            None => format!("{}:{} -> :{}", spec.parsed.host, spec.ssh_port, spec.remote_port),
                        };
                        let active = ActivePod {
                            mode: "ssh_tunnel".to_owned(),
                            local_port,
                            endpoint_label: label,
                            model_name: probed.model_name.clone(),
                            ctx_size: probed.ctx_size,
                            thinking: probed.thinking.clone(),
                            resolved_thinking: resolved_thinking.clone(),
                            has_api_key: false,
                            connected_ms: jiff::Timestamp::now().as_millisecond(),
                            transport: PodTransport::Ssh(handle),
                        };
                        if let Ok(mut state) = public_pod.lock() {
                            load_settings_if_needed(&mut state, &control_root);
                            state.active = Some(active);
                        }
                        bridge.set_endpoint(Some(LocalManagedEndpoint {
                            port: local_port,
                            model_path: format!("pod-ssh:{}", probed.model_name),
                            model_name: probed.model_name.clone(),
                            quantization: "remote".to_owned(),
                            architecture: "remote".to_owned(),
                            backend: "pod-ssh".to_owned(),
                            ctx_size: probed.ctx_size,
                            thinking: probed.thinking,
                            resolved_thinking: resolved_thinking.clone(),
                            observed_model_alias: None,
                            observed_fingerprint: None,
                        }));
                        if let Ok(mut cache) = thinking_cache.lock() {
                            cache.set_override(Some(resolved_thinking.clone()), &control_root);
                        }
                        let shares = local_ai_core::tool_interface::ThinkingShares {
                            medium: resolved_thinking.medium_pct,
                            high: resolved_thinking.high_pct,
                            max: resolved_thinking.max_pct,
                        };
                        if shares.valid() {
                            let _ = crate::native_thinking_policy::save_host_budget(
                                &platform_root,
                                &host_id,
                                shares,
                            );
                        }
                        if let Ok(mut st) = setup_status.lock() {
                            st.active = false;
                            st.phase = "ready".to_owned();
                            st.connected = true;
                            st.push_log(format!("Connected: {} (ctx={})", probed.model_name, probed.ctx_size));
                            st.finished_ms = Some(jiff::Timestamp::now().as_millisecond());
                        }
                    });
                if let Err(e) = spawn_res {
                    if let Ok(mut st) = self.pod_setup.lock() {
                        st.active = false;
                        st.phase = "failed".to_owned();
                        st.error = Some(format!("Failed to start setup thread: {e}"));
                    }
                    return (503, json!({"error": format!("Failed to start setup thread: {e}")}));
                }
                let snap = self
                    .pod_setup
                    .lock()
                    .ok()
                    .and_then(|s| serde_json::to_value(&*s).ok())
                    .unwrap_or_else(|| json!({"active": true, "phase": "uploading_script"}));
                (202, snap)
            }
            ("POST", "/api/pod/connect") => {
                let Ok(req) = serde_json::from_slice::<ConnectRequest>(body) else {
                    return (400, json!({"error": "Invalid JSON body"}));
                };
                let mode = req.mode.trim().to_ascii_lowercase();
                if !matches!(mode.as_str(), "ssh_tunnel" | "direct_url") {
                    return (
                        422,
                        json!({"error": "mode must be \"ssh_tunnel\" or \"direct_url\""}),
                    );
                }
                let budgets = match validate_optional_budgets(
                    req.thinking_medium_pct,
                    req.thinking_high_pct,
                    req.thinking_max_pct,
                ) {
                    Ok(b) => b,
                    Err(msg) => return (422, json!({"error": msg})),
                };

                // Validate all inputs BEFORE dropping any active pod or mutating settings.
                enum PreparedConnect {
                    Ssh {
                        parsed: ParsedSsh,
                        ssh_port: u16,
                        key_path: Option<String>,
                        key_id: Option<String>,
                        remote_port: u16,
                        local_port: u16,
                        label: String,
                    },
                    DirectUrl {
                        base_url: String,
                        api_key: Option<String>,
                        label: String,
                    },
                }

                let prepared = if mode == "ssh_tunnel" {
                    let parsed = if let Some(cmd) = req
                        .ssh_command
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        match parse_ssh_command(cmd) {
                            Ok(mut p) => {
                                if let Some(u) = req.ssh_user.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                                    if let Err(e) = validate_ssh_user(u) {
                                        return (422, json!({"error": e}));
                                    }
                                    p.user = Some(u.to_owned());
                                }
                                if let Some(h) = req.ssh_host.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                                    if let Err(e) = validate_ssh_host(h) {
                                        return (422, json!({"error": e}));
                                    }
                                    p.host = h.to_owned();
                                }
                                p
                            }
                            Err(msg) => return (422, json!({"error": msg})),
                        }
                    } else {
                        let Some(host) = req.ssh_host.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                            return (422, json!({"error": "Provide ssh_command or ssh_host"}));
                        };
                        if let Err(msg) = validate_ssh_host(host) {
                            return (422, json!({"error": msg}));
                        }
                        let user = req.ssh_user.as_deref().map(str::trim).filter(|s| !s.is_empty());
                        if let Some(u) = user
                            && let Err(msg) = validate_ssh_user(u)
                        {
                            return (422, json!({"error": msg}));
                        }
                        ParsedSsh {
                            user: user.map(str::to_owned),
                            host: host.to_owned(),
                            port: req.ssh_port,
                            key_path: None,
                            remote_port: req.remote_port,
                        }
                    };

                    let ssh_port = match validate_port(req.ssh_port.or(parsed.port).unwrap_or(22), "SSH port") {
                        Ok(p) => p,
                        Err(msg) => return (422, json!({"error": msg})),
                    };
                    let remote_port = match validate_port(
                        req.remote_port.or(parsed.remote_port).unwrap_or(DEFAULT_REMOTE_PORT),
                        "Remote port",
                    ) {
                        Ok(p) => p,
                        Err(msg) => return (422, json!({"error": msg})),
                    };
                    let key_id = match req
                        .ssh_key_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        Some(raw_id) => match validate_key_id(raw_id) {
                            Ok(v) => Some(v),
                            Err(msg) => return (422, json!({"error": msg})),
                        },
                        None => None,
                    };
                    let key_path = if key_id.is_some() {
                        None
                    } else {
                        let key_raw = req
                            .ssh_key_path
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .or(parsed.key_path.as_deref());
                        match key_raw {
                            Some(k) => match validate_ssh_key_path(k) {
                                Ok(v) => Some(v),
                                Err(msg) => return (422, json!({"error": msg})),
                            },
                            None => None,
                        }
                    };
                    let requested_local = req.local_port.unwrap_or(DEFAULT_LOCAL_PORT);
                    let local_port = if requested_local == 0 {
                        match pick_ephemeral_port() {
                            Ok(p) => p,
                            Err(e) => return (503, json!({"error": format!("No free local port: {e}")})),
                        }
                    } else {
                        requested_local
                    };
                    let label = match &parsed.user {
                        Some(u) => format!("{u}@{}:{ssh_port} -> :{remote_port}", parsed.host),
                        None => format!("{}:{ssh_port} -> :{remote_port}", parsed.host),
                    };
                    PreparedConnect::Ssh {
                        parsed,
                        ssh_port,
                        key_path,
                        key_id,
                        remote_port,
                        local_port,
                        label,
                    }
                } else {
                    let Some(raw_url) = req.base_url.as_deref() else {
                        return (422, json!({"error": "base_url is required for direct_url mode"}));
                    };
                    let base_url = match validate_base_url(raw_url) {
                        Ok(u) => u,
                        Err(msg) => return (422, json!({"error": msg})),
                    };
                    let api_key = req
                        .api_key
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    let label = base_url.clone();
                    PreparedConnect::DirectUrl {
                        base_url,
                        api_key,
                        label,
                    }
                };

                // Serialize connect/disconnect outside read locks.
                let Ok(_op) = self.public_pod_op.lock() else {
                    return (503, json!({"error": "Public pod manager busy"}));
                };
                let previous = self.public_pod.lock().ok().and_then(|mut s| s.active.take());
                if previous.is_some() && self.local_chat_bridge.endpoint_owned_by_pod() {
                    self.local_chat_bridge.set_endpoint(None);
                }
                drop(previous);

                // Establish transport OUTSIDE all state locks.
                let (transport, local_port, endpoint_label, has_api_key, backend_label) = match prepared {
                    PreparedConnect::Ssh {
                        parsed,
                        ssh_port,
                        key_path,
                        key_id,
                        remote_port,
                        local_port,
                        label,
                    } => {
                        let ephemeral_key = if let Some(ref kid) = key_id {
                            let vault_dir = self.pod_vault_dir();
                            match unprotect_private_key_to_temp(&vault_dir, kid) {
                                Ok(ek) => Some(ek),
                                Err(msg) => return (422, json!({"error": msg})),
                            }
                        } else {
                            None
                        };
                        match spawn_ssh_tunnel(
                            &parsed,
                            ssh_port,
                            key_path.as_deref(),
                            ephemeral_key,
                            local_port,
                            remote_port,
                            &self.control_root,
                        ) {
                            Ok(h) => (PodTransport::Ssh(h), local_port, label, false, "pod-ssh"),
                            Err(msg) => return (503, json!({"error": msg})),
                        }
                    }
                    PreparedConnect::DirectUrl {
                        base_url,
                        api_key,
                        label,
                    } => match start_loopback_proxy(base_url, api_key) {
                        Ok(h) => {
                            let port = h.local_port;
                            let has_key = h.has_api_key;
                            (PodTransport::Proxy(h), port, label, has_key, "pod-url")
                        }
                        Err(e) => {
                            return (
                                503,
                                json!({"error": format!("Failed to start loopback pod proxy: {e}")}),
                            );
                        }
                    },
                };

                // Remote auto-detection OUTSIDE all locks.
                let probed = match probe_remote_endpoint(
                    local_port,
                    req.model_override.as_deref(),
                    req.ctx_override,
                ) {
                    Ok(p) => p,
                    Err(msg) => {
                        drop(transport);
                        return (503, json!({"error": msg}));
                    }
                };
                let resolved_thinking = build_resolved_thinking(&probed.thinking, budgets);
                let connected_ms = jiff::Timestamp::now().as_millisecond();

                let active = ActivePod {
                    mode: mode.clone(),
                    local_port,
                    endpoint_label,
                    model_name: probed.model_name.clone(),
                    ctx_size: probed.ctx_size,
                    thinking: probed.thinking.clone(),
                    resolved_thinking: resolved_thinking.clone(),
                    has_api_key,
                    connected_ms,
                    transport,
                };
                let status_json = active.status_json();

                // Save ONLY non-secret settings (NEVER persist api_key!).
                {
                    let Ok(mut state) = self.public_pod.lock() else {
                        drop(active);
                        return (503, json!({"error": "Public pod manager busy"}));
                    };
                    load_settings_if_needed(&mut state, &self.control_root);
                    let existing_vault_dir = state.settings.vault_dir.clone();
                    state.settings = PersistedPodSettings {
                        mode: Some(mode.clone()),
                        ssh_command: req.ssh_command.clone().filter(|s| !s.trim().is_empty()),
                        ssh_user: req.ssh_user.clone().filter(|s| !s.trim().is_empty()),
                        ssh_host: req.ssh_host.clone().filter(|s| !s.trim().is_empty()),
                        ssh_port: req.ssh_port,
                        ssh_key_path: req.ssh_key_path.clone().filter(|s| !s.trim().is_empty()),
                        ssh_key_id: req.ssh_key_id.clone().filter(|s| !s.trim().is_empty()),
                        vault_dir: existing_vault_dir,
                        remote_port: req.remote_port,
                        local_port: req.local_port,
                        base_url: req.base_url.clone().filter(|s| !s.trim().is_empty()),
                        model_override: req.model_override.clone().filter(|s| !s.trim().is_empty()),
                        ctx_override: req.ctx_override,
                        thinking_medium_pct: Some(budgets.0),
                        thinking_high_pct: Some(budgets.1),
                        thinking_max_pct: Some(budgets.2),
                    };
                    save_settings(&state, &self.control_root);
                    state.active = Some(active);
                }

                // Wire live Chat Bridge + host thinking budget.
                self.local_chat_bridge.set_endpoint(Some(LocalManagedEndpoint {
                    port: local_port,
                    model_path: format!("{backend_label}:{}", probed.model_name),
                    model_name: probed.model_name.clone(),
                    quantization: "remote".to_owned(),
                    architecture: "remote".to_owned(),
                    backend: backend_label.to_owned(),
                    ctx_size: probed.ctx_size,
                    thinking: probed.thinking.clone(),
                    resolved_thinking: resolved_thinking.clone(),
                    observed_model_alias: probed.observed_model_alias.clone(),
                    observed_fingerprint: probed.observed_fingerprint.clone(),
                }));
                if let Ok(mut cache) = self.local_models_thinking.lock() {
                    // Keep active_model_thinking in sync with the connected pod.
                    cache.set_override(Some(resolved_thinking.clone()), &self.control_root);
                }
                let shares = local_ai_core::tool_interface::ThinkingShares {
                    medium: resolved_thinking.medium_pct,
                    high: resolved_thinking.high_pct,
                    max: resolved_thinking.max_pct,
                };
                if shares.valid() {
                    let _ = crate::native_thinking_policy::save_host_budget(
                        &self.platform_root,
                        &self.host_id,
                        shares,
                    );
                }

                (200, status_json)
            }
            ("POST", "/api/pod/disconnect") => {
                let Ok(_op) = self.public_pod_op.lock() else {
                    return (503, json!({"error": "Public pod manager busy"}));
                };
                let previous = self.public_pod.lock().ok().and_then(|mut s| s.active.take());
                let disconnected = previous.is_some();
                if self.local_chat_bridge.endpoint_owned_by_pod() {
                    self.local_chat_bridge.set_endpoint(None);
                }
                drop(previous);
                (200, json!({"connected": false, "disconnected": disconnected}))
            }
            _ => (404, json!({"error": "Unknown pod route"})),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};

    #[test]
    fn parses_ssh_commands_and_rejects_injection() {
        let p = parse_ssh_command("ssh root@185.12.34.56 -p 41234").unwrap();
        assert_eq!(p.user.as_deref(), Some("root"));
        assert_eq!(p.host, "185.12.34.56");
        assert_eq!(p.port, Some(41234));

        let p2 = parse_ssh_command("ubuntu@pod.example.com -p2222 -L 19191:127.0.0.1:8081").unwrap();
        assert_eq!(p2.user.as_deref(), Some("ubuntu"));
        assert_eq!(p2.host, "pod.example.com");
        assert_eq!(p2.port, Some(2222));
        assert_eq!(p2.remote_port, Some(8081));

        for bad in [
            "ssh root@1.2.3.4; id",
            "ssh root@1.2.3.4 && whoami",
            "ssh root@1.2.3.4 | cat",
            "ssh $(evil)@1.2.3.4",
            "ssh `evil`@1.2.3.4",
            "ssh -o ProxyCommand=evil root@1.2.3.4",
            "ssh -badhost",
            "ssh root@host -p 0",
            "ssh root@host -p 99999",
            "ssh root@host\nfoo",
            "",
        ] {
            assert!(parse_ssh_command(bad).is_err(), "expected rejection for {bad:?}");
        }
    }

    #[test]
    fn validates_base_url_schemes_and_credentials() {
        assert_eq!(validate_base_url("http://185.1.2.3:8080/").unwrap(), "http://185.1.2.3:8080");
        assert_eq!(validate_base_url("https://pod.runpod.net/v1/").unwrap(), "https://pod.runpod.net/v1");
        for bad in [
            "",
            "file:///etc/passwd",
            "ftp://example.com",
            "javascript:alert(1)",
            "http://user:pass@example.com:8080",
            "http://",
            "http://host with space",
            "http://host\nheader",
        ] {
            assert!(validate_base_url(bad).is_err(), "expected rejection for {bad:?}");
        }
    }

    #[test]
    fn validates_optional_pod_thinking_budgets() {
        assert_eq!(validate_optional_budgets(None, None, None).unwrap(), (20, 30, 50));
        assert_eq!(validate_optional_budgets(Some(15), Some(35), Some(55)).unwrap(), (15, 35, 55));
        assert!(validate_optional_budgets(Some(0), Some(30), Some(50)).is_err());
        assert!(validate_optional_budgets(Some(20), Some(10), Some(50)).is_err());
        assert!(validate_optional_budgets(Some(20), Some(30), Some(91)).is_err());
    }

    fn spawn_mock_pod_server(expected_auth: Option<&'static str>) -> (u16, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming().take(6) {
                let Ok(mut s) = stream else { break };
                let mut reader = BufReader::new(s.try_clone().unwrap());
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).is_err() {
                    continue;
                }
                let mut auth_header: Option<String> = None;
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    let lower = line.to_ascii_lowercase();
                    if let Some(rest) = lower.strip_prefix("authorization:") {
                        auth_header = Some(line[14..].trim().to_owned());
                        let _ = rest;
                    } else if let Some(rest) = lower.strip_prefix("content-length:") {
                        content_len = rest.trim().parse().unwrap_or(0);
                    }
                }
                if content_len > 0 {
                    let mut body = vec![0u8; content_len];
                    let _ = reader.read_exact(&mut body);
                }
                if req_line.starts_with("GET /props ") {
                    let body = json!({
                        "model_alias": "Pod-Qwen3-32B",
                        "default_generation_settings": { "n_ctx": 65536 },
                        "chat_template": "{% if enable_thinking %}<think>{% endif %}{% if preserve_thinking %}p{% endif %}"
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                } else if req_line.starts_with("GET /v1/models ") {
                    let body = json!({"data": [{"id": "Pod-Qwen3-32B"}]}).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                } else if req_line.starts_with("POST /v1/chat/completions ") {
                    if let Some(exp) = expected_auth
                        && auth_header.as_deref() != Some(exp)
                    {
                        let _ = s.write_all(
                            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                        continue;
                    }
                    let ev1 = r#"data: {"id":"pod-1","model":"Pod-Qwen3-32B","system_fingerprint":"fp-pod","choices":[{"index":0,"delta":{"role":"assistant","content":"Hello from pod!"},"finish_reason":null}]}"#;
                    let ev2 = r#"data: {"id":"pod-1","model":"Pod-Qwen3-32B","system_fingerprint":"fp-pod","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":4,"completion_tokens":3,"total_tokens":7}}"#;
                    let body = format!("{ev1}\n\n{ev2}\n\ndata: [DONE]\n\n");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                } else if req_line.starts_with("GET /slots") {
                    let body = json!([{"id": 0, "is_processing": false}]).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                } else {
                    let _ = s.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
            }
        });
        (port, handle)
    }

    #[test]
    fn direct_url_connect_detects_thinking_streams_chat_and_never_persists_api_key() {
        let dir = tempfile::tempdir().unwrap();
        let control = dir.path().join("control");
        let platform = dir.path().join("platform");
        let meta = dir.path().join("meta");
        for d in [&control, &platform, &meta] {
            local_ai_host::private_fs::create_directory(d).unwrap();
        }
        let registry = crate::owner_ui_registry::OwnerUiRegistry::open(
            &meta.canonicalize().unwrap(),
            &platform.canonicalize().unwrap(),
            "H1",
        )
        .unwrap();
        let api = OwnerApi::new(
            registry,
            "H1".to_owned(),
            platform.canonicalize().unwrap(),
            control.canonicalize().unwrap(),
        );

        let (mock_port, _srv) = spawn_mock_pod_server(Some("Bearer sk-secret-pod-token"));
        let connect_req = json!({
            "mode": "direct_url",
            "base_url": format!("http://127.0.0.1:{mock_port}"),
            "api_key": "sk-secret-pod-token",
            "thinking_medium_pct": 15,
            "thinking_high_pct": 35,
            "thinking_max_pct": 55
        });

        let (code, resp) = api.public_pod_control(
            "POST",
            "/api/pod/connect",
            &serde_json::to_vec(&connect_req).unwrap(),
        );
        assert_eq!(code, 200, "resp={resp}");
        assert_eq!(resp["connected"], true);
        assert_eq!(resp["mode"], "direct_url");
        assert_eq!(resp["model_name"], "Pod-Qwen3-32B");
        assert_eq!(resp["ctx_size"], 65536);
        assert_eq!(resp["has_api_key"], true);
        assert_eq!(resp["thinking"]["mode"], "toggleable_think");
        assert_eq!(resp["resolved_thinking"]["reasoning_format"], "deepseek");
        assert_eq!(resp["resolved_thinking"]["medium_pct"], 15);
        assert!(!resp.to_string().contains("sk-secret-pod-token"));

        // Verify api_key is never saved to disk or returned by GET /api/pod.
        let saved = std::fs::read_to_string(api.control_root.join(CONFIG_FILE)).unwrap();
        assert!(!saved.contains("sk-secret-pod-token"));
        let (get_code, get_resp) = api.public_pod_control("GET", "/api/pod", b"");
        assert_eq!(get_code, 200);
        assert!(!get_resp.to_string().contains("sk-secret-pod-token"));

        // Verify /api/connector exposes pod readiness & denies Desktop Use.
        let (conn_code, conn) = api.connector_snapshot("GET");
        assert_eq!(conn_code, 200);
        assert_eq!(conn["pod_connected"], true);
        assert_eq!(conn["pod_mode"], "direct_url");
        assert_eq!(conn["active_model_name"], "Pod-Qwen3-32B");
        assert_eq!(conn["native_chat_ready"], true);
        assert_eq!(conn["runner_ready"], true);
        assert_eq!(conn["desktop_use"], false);

        // Verify direct chat bridge streams a real reply through the proxy with Bearer token.
        let msg_req = json!({
            "chat_id": "pod-chat-1",
            "id": "m1",
            "text": "hi"
        });
        let (mcode, _) = api.local_chat_bridge_control(
            "POST",
            "/api/messages",
            &serde_json::to_vec(&msg_req).unwrap(),
        );
        assert_eq!(mcode, 200);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut final_snap = Value::Null;
        while Instant::now() < deadline {
            let (_, snap) = api.local_chat_bridge_read("GET", "/api/chat/pod-chat-1").unwrap();
            if snap["active"] == false {
                final_snap = snap;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(final_snap["phase"], "idle", "snap={final_snap}");
        assert_eq!(final_snap["messages"][1]["text"], "Hello from pod!");

        // Disconnect clears bridge endpoint cleanly.
        let (dcode, dresp) = api.public_pod_control("POST", "/api/pod/disconnect", b"");
        assert_eq!(dcode, 200);
        assert_eq!(dresp["connected"], false);
        assert!(api.local_chat_bridge.endpoint().is_none());
    }

    #[test]
    fn bad_pod_requests_return_422_without_secret_or_mutation() {
        let dir = tempfile::tempdir().unwrap();
        let control = dir.path().join("control");
        let platform = dir.path().join("platform");
        let meta = dir.path().join("meta");
        for d in [&control, &platform, &meta] {
            local_ai_host::private_fs::create_directory(d).unwrap();
        }
        let registry = crate::owner_ui_registry::OwnerUiRegistry::open(
            &meta.canonicalize().unwrap(),
            &platform.canonicalize().unwrap(),
            "H1",
        )
        .unwrap();
        let api = OwnerApi::new(
            registry,
            "H1".to_owned(),
            platform.canonicalize().unwrap(),
            control.canonicalize().unwrap(),
        );
        let (c1, _) = api.public_pod_control(
            "POST",
            "/api/pod/connect",
            br#"{"mode":"ssh_tunnel","ssh_command":"ssh root@1.2.3.4; rm -rf /"}"#,
        );
        assert_eq!(c1, 422);
        let (c2, _) = api.public_pod_control(
            "POST",
            "/api/pod/connect",
            br#"{"mode":"direct_url","base_url":"file:///etc/passwd"}"#,
        );
        assert_eq!(c2, 422);
        assert!(!api.control_root.join(CONFIG_FILE).exists());
    }

    #[test]
    fn vault_dir_rejects_relative_and_unc_paths() {
        for bad in ["", "relative/path", r"\\server\share\keys", "//server/share/keys", "bad\npath"] {
            assert!(validate_vault_dir(bad).is_err(), "expected rejection for {bad:?}");
        }
        let sample_id = format!("{}-{}{}", "key", "0123456789abcdef", "0123456789abcdef");
        assert!(validate_key_id(&sample_id).is_ok());
        assert!(validate_key_id("../escape").is_err());
        assert!(validate_key_id("key-SHORT").is_err());
        assert!(validate_vault_dir("C:\\temp\\keys\n").is_err());
        assert!(validate_vault_dir("C:\\temp\\keys\r").is_err());
        assert!(validate_vault_dir("C:\\temp\\keys\t").is_err());
    }

    #[test]
    fn validates_setup_model_args_and_rejects_injection() {
        assert_eq!(
            validate_setup_model("hf_repo", "unsloth/Qwen3-8B-GGUF:Q4_K_M").unwrap(),
            ("--hf-repo", "unsloth/Qwen3-8B-GGUF:Q4_K_M".to_owned())
        );
        assert_eq!(
            validate_setup_model("model_url", "https://example.com/model.gguf").unwrap(),
            ("--model-url", "https://example.com/model.gguf".to_owned())
        );
        assert_eq!(
            validate_setup_model("remote_path", "/workspace/models/m.gguf").unwrap(),
            ("--model", "/workspace/models/m.gguf".to_owned())
        );

        for (src, val) in [
            ("hf_repo", "org/repo;id"),
            ("hf_repo", "org/repo$(whoami)"),
            ("hf_repo", "single"),
            ("model_url", "http://insecure.example.com/m.gguf"),
            ("model_url", "https://example.com/m.gguf|sh"),
            ("remote_path", "/workspace/../etc/passwd"),
            ("remote_path", "relative/model.gguf"),
            ("remote_path", "/workspace/a b.gguf"),
            ("other", "/workspace/m.gguf"),
        ] {
            assert!(
                validate_setup_model(src, val).is_err(),
                "expected rejection for ({src:?}, {val:?})"
            );
        }
        assert!(validate_setup_kv_type("q8_0").is_ok());
        assert!(validate_setup_kv_type("bad").is_err());
        assert!(validate_setup_reasoning_format("auto").is_ok());
        assert!(validate_setup_reasoning_format("invalid").is_err());
    }

    #[test]
    fn encrypted_ssh_key_vault_create_list_and_remove() {
        let dir = tempfile::tempdir().unwrap();
        let control = dir.path().join("control");
        let platform = dir.path().join("platform");
        let meta = dir.path().join("meta");
        let custom_vault = dir.path().join("my-pod-keys");
        for d in [&control, &platform, &meta] {
            local_ai_host::private_fs::create_directory(d).unwrap();
        }
        let registry = crate::owner_ui_registry::OwnerUiRegistry::open(
            &meta.canonicalize().unwrap(),
            &platform.canonicalize().unwrap(),
            "H1",
        )
        .unwrap();
        let api = OwnerApi::new(
            registry,
            "H1".to_owned(),
            platform.canonicalize().unwrap(),
            control.canonicalize().unwrap(),
        );

        let (c_rel, _) = api.public_pod_control(
            "POST",
            "/api/pod/keys",
            br#"{"action":"set_vault_dir","vault_dir":"relative/keys"}"#,
        );
        assert_eq!(c_rel, 422);
        let (c_unc, _) = api.public_pod_control(
            "POST",
            "/api/pod/keys",
            br#"{"action":"set_vault_dir","vault_dir":"\\\\server\\share\\keys"}"#,
        );
        assert_eq!(c_unc, 422);

        let set_req = json!({
            "action": "set_vault_dir",
            "vault_dir": custom_vault.to_string_lossy(),
        });
        let (c_set, r_set) = api.public_pod_control(
            "POST",
            "/api/pod/keys",
            &serde_json::to_vec(&set_req).unwrap(),
        );
        assert_eq!(c_set, 200, "r_set={r_set}");

        let (c_create, r_create) = api.public_pod_control(
            "POST",
            "/api/pod/keys",
            br#"{"action":"create","name":"Clore-H100"}"#,
        );
        assert_eq!(c_create, 200, "r_create={r_create}");
        let key_id = r_create["key"]["id"].as_str().unwrap().to_owned();
        let pub_key = r_create["key"]["public_key"].as_str().unwrap();
        assert!(pub_key.starts_with("ssh-ed25519 "));
        assert!(r_create["key"]["fingerprint"].as_str().unwrap().starts_with("SHA256:"));
        assert!(!r_create.to_string().contains("PRIVATE KEY"));

        let dpapi_path = custom_vault.join(format!("{key_id}.dpapi"));
        assert!(dpapi_path.is_file());
        let raw_dpapi = std::fs::read(&dpapi_path).unwrap();
        let as_lossy = String::from_utf8_lossy(&raw_dpapi);
        assert!(!as_lossy.contains("BEGIN OPENSSH PRIVATE KEY"));
        assert!(!as_lossy.contains("PRIVATE KEY"));

        let (c_list, r_list) = api.public_pod_control("GET", "/api/pod/keys", b"");
        assert_eq!(c_list, 200);
        assert_eq!(r_list["keys"].as_array().unwrap().len(), 1);
        assert!(!r_list.to_string().contains("PRIVATE KEY"));

        let (c_bad_id, _) = api.public_pod_control(
            "POST",
            "/api/pod/connect",
            br#"{"mode":"ssh_tunnel","ssh_host":"127.0.0.1","ssh_key_id":"../bad"}"#,
        );
        assert_eq!(c_bad_id, 422);

        let rm_req = json!({ "action": "remove", "id": key_id });
        let (c_rm, r_rm) = api.public_pod_control(
            "POST",
            "/api/pod/keys",
            &serde_json::to_vec(&rm_req).unwrap(),
        );
        assert_eq!(c_rm, 200);
        assert_eq!(r_rm["removed"], true);
        assert!(!dpapi_path.exists());
        assert_eq!(r_rm["keys"].as_array().unwrap().len(), 0);
    }
}
