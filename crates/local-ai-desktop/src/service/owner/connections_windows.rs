//! Bounded Windows adapters for the retained OpenSSH/CurrentUser-DPAPI flow.
//! Secrets never appear in arguments, returned errors, receipts, or registry rows.
use super::{Reply, reject, run_connections, unavailable};
use local_ai_core::Sha256Digest;
use local_ai_host::{filesystem::Root, private_fs};
use local_ai_isolation::{BoundedChild, BoundedCommandSpec};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

const PROTECT: &str = "$ErrorActionPreference='Stop';[void][Reflection.Assembly]::LoadWithPartialName('System.Security');$b=[IO.File]::ReadAllBytes($env:LOCAL_AI_PRIVATE_INPUT);$c=[Security.Cryptography.ProtectedData]::Protect($b,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser);[Console]::Out.Write([Convert]::ToBase64String($c))";
const UNPROTECT: &str = "$ErrorActionPreference='Stop';[void][Reflection.Assembly]::LoadWithPartialName('System.Security');$b=[Convert]::FromBase64String([IO.File]::ReadAllText($env:LOCAL_AI_PRIVATE_INPUT));$c=[Security.Cryptography.ProtectedData]::Unprotect($b,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser);[Console]::Out.Write([Text.Encoding]::UTF8.GetString($c))";
// Retained observational probe: no installation, service start, or inference.
const SSH_PROBE: &str = r#"from pathlib import Path
import json,subprocess,shutil,platform
p=subprocess.run(['nvidia-smi','--query-gpu=index,name,uuid,memory.total,memory.free,driver_version','--format=csv,noheader,nounits'],capture_output=True,text=True,timeout=10) if shutil.which('nvidia-smi') else None
mem={l.split(':')[0]:int(l.split()[1])//1024 for l in Path('/proc/meminfo').read_text().splitlines() if l.startswith(('MemTotal:','MemAvailable:'))}
disk=shutil.disk_usage('/');llama=Path('/opt/local-ai-kv-retention');identity=llama/'services/default/identity.json'
print(json.dumps({'gpus':p.stdout.strip() if p else '', 'gpu_probe_error':p.stderr.strip() if p else 'NVIDIA tools are not installed','ram_mib':mem,'disk_free_gib':disk.free//(1024**3),'python':platform.python_version(),'existing_runtime':json.loads(identity.read_text()) if identity.is_file() else None,'llama_installed':(llama/'build-receipt.json').is_file(),'inference_started':False}))
"#;

fn private_directory(path: &Path) -> Result<PathBuf, (u16, Value)> {
    if !path.exists() {
        private_fs::create_directory(path)
            .map_err(|_| unavailable("Could not create private connector credential storage"))?;
    }
    let root =
        Root::open(path).map_err(|_| unavailable("Connector credential directory is unsafe"))?;
    if !private_fs::is_owner_private(root.path()).unwrap_or(false) {
        return Err(unavailable(
            "Connector credentials require owner-private storage",
        ));
    }
    Ok(root.path().to_owned())
}
fn program(relative: &str) -> Result<(PathBuf, Sha256Digest), (u16, Value)> {
    let windows = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| unavailable("The Windows system directory is unavailable"))?;
    let root =
        Root::open(&windows).map_err(|_| unavailable("The Windows system directory is unsafe"))?;
    let (mut file, state) = root.open_read(relative).map_err(|_| {
        unavailable("Install the native Windows OpenSSH client to manage SSH connections")
    })?;
    if state.size > 256 * 1024 * 1024 {
        return Err(unavailable(
            "The Windows adapter executable exceeds its bound",
        ));
    }
    let mut bytes = vec![];
    file.read_to_end(&mut bytes)
        .map_err(|_| unavailable("Could not observe the Windows adapter identity"))?;
    let path = local_ai_host::shell_path(&windows.join(relative))
        .map_err(|_| unavailable("Could not resolve the Windows adapter"))?;
    Ok((path, Sha256Digest::hash(&bytes)))
}
fn command(
    program: &Path,
    expected: Sha256Digest,
    args: Vec<OsString>,
    cwd: &Path,
    extra: BTreeMap<OsString, OsString>,
) -> Result<Vec<u8>, (u16, Value)> {
    command_input(program, expected, args, cwd, extra, None)
}
fn command_input(
    program: &Path,
    expected: Sha256Digest,
    args: Vec<OsString>,
    cwd: &Path,
    extra: BTreeMap<OsString, OsString>,
    input: Option<&[u8]>,
) -> Result<Vec<u8>, (u16, Value)> {
    command_input_deadline(
        program,
        expected,
        args,
        cwd,
        extra,
        input,
        Duration::from_secs(20),
    )
}
// Retry only OpenSSH's explicit pre-connection failures. A dropped session
// after execution may have effects and must be reconciled instead of replayed.
fn retry_ssh_connect(program: &Path, exit: Option<i32>, stderr: &[u8], attempt: usize) -> bool {
    attempt < 5
        && program.file_name().is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("ssh.exe"))
        && exit == Some(255)
        && String::from_utf8_lossy(stderr).lines().any(|line| {
            let line = line.trim().to_ascii_lowercase();
            line.starts_with("ssh: connect to host ")
                && ["connection timed out", "connection refused", "no route to host", "network is unreachable"]
                    .iter().any(|reason| line.ends_with(reason))
        })
}

fn ssh_host_key_changed(program: &Path, exit: Option<i32>, stderr: &[u8]) -> bool {
    program.file_name().is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case("ssh.exe"))
        && exit == Some(255)
        && String::from_utf8_lossy(stderr).contains("REMOTE HOST IDENTIFICATION HAS CHANGED!")
}

fn command_input_deadline(
    program: &Path,
    expected: Sha256Digest,
    args: Vec<OsString>,
    cwd: &Path,
    extra: BTreeMap<OsString, OsString>,
    input: Option<&[u8]>,
    timeout: Duration,
) -> Result<Vec<u8>, (u16, Value)> {
    if input.is_some_and(|bytes| bytes.is_empty() || bytes.len() > 8 * 1024 * 1024) {
        return Err(reject("Windows adapter input must contain 1 byte to 8 MiB"));
    }
    let bytes = std::fs::read(program)
        .map_err(|_| unavailable("Windows adapter identity is unavailable"))?;
    if Sha256Digest::hash(&bytes) != expected {
        return Err(unavailable(
            "Windows adapter identity changed before launch",
        ));
    }
    let mut environment = BTreeMap::new();
    // Native Windows OpenSSH exits 255 before diagnostics when ProgramData is
    // absent. Keep its required OS location without inheriting the full shell.
    for name in [
        "SystemRoot",
        "WINDIR",
        "ProgramData",
        "USERPROFILE",
        "TEMP",
        "TMP",
    ] {
        if let Some(value) = std::env::var_os(name) {
            environment.insert(OsString::from(name), value);
        }
    }
    environment.extend(extra);
    // BoundedCommandSpec pins canonical kernel paths. OpenSSH's own file
    // arguments keep Win32 spelling, but stripping the verbatim prefix from
    // these two custody paths would violate the existing shared contract.
    let spec = BoundedCommandSpec {
        program: program
            .canonicalize()
            .map_err(|_| unavailable("Could not pin the Windows adapter executable"))?,
        arguments: args,
        environment,
        current_directory: cwd
            .canonicalize()
            .map_err(|_| unavailable("Could not pin the Windows adapter working directory"))?,
        timeout,
        terminate_grace: Duration::from_secs(2),
        readiness_timeout: Duration::from_secs(1),
        readiness_prefix: None,
        max_stdout_bytes: 128 * 1024,
        max_stderr_bytes: 16 * 1024,
    };
    // Setup scripts exceed the 4 KiB release signal contract. Feed a private,
    // unnamed file instead: the child reads it under the ordinary command
    // deadline, including when SSH stalls or never consumes stdin.
    let mut attempt = 0;
    let receipt = loop {
    let child = if let Some(input) = input {
        let mut file = tempfile::tempfile()
            .map_err(|_| unavailable("Could not create private Windows adapter input"))?;
        file.write_all(input)
            .map_err(|_| unavailable("Could not prepare bounded Windows adapter input"))?;
        BoundedChild::spawn_with_stdin_file(&spec, file)
    } else {
        BoundedChild::spawn(&spec)
    }.map_err(|_| unavailable("The Windows connection adapter could not start"))?;
    let receipt = child
        .wait(&mut || false)
        .map_err(|_| unavailable("The Windows connection adapter did not settle"))?;
    if !receipt.stdout.truncated && receipt.stdout.retained_bytes().is_empty()
        && retry_ssh_connect(program, receipt.exit_code, &receipt.stderr.retained_bytes(), attempt) {
        attempt += 1;
        std::thread::sleep(Duration::from_secs(2));
        continue;
    }
    break receipt;
    };
    if !receipt.passed() || receipt.stdout.truncated {
        let host_key_changed = ssh_host_key_changed(program, receipt.exit_code, &receipt.stderr.retained_bytes());
        // Preserve transport diagnostics privately, without key material,
        // arguments, input payloads or potentially secret stdout in UI errors.
        let diagnostic = cwd.parent().unwrap_or(cwd).join(format!(
            "connection-adapter-failure-{}.json", uuid::Uuid::new_v4()));
        let retained = private_fs::create_file(&diagnostic, false).and_then(|mut file| {
            serde_json::to_writer(&mut file, &json!({
                "version":1,"attempts":attempt+1,"termination":receipt.termination,"exit_code":receipt.exit_code,
                "stderr":receipt.stderr,"stdout_truncated":receipt.stdout.truncated
            })).map_err(std::io::Error::other)?;
            file.sync_all()
        }).is_ok();
        if host_key_changed {
            return Err(reject("The pod's SSH host key changed. If this is a replacement pod, add a new connection using its SSH address."));
        }
        return Err(reject(&format!(
            "The Windows connection operation failed ({:?}, exit {:?}){}",
            receipt.termination, receipt.exit_code,
            if retained {format!("; private diagnostic: {}",diagnostic.display())} else {String::new()}
        )));
    }
    Ok(receipt.stdout.retained_bytes())
}

/// Fixed controller-owned observational code, with the existing exact OS
/// identity/process custody. No shell environment or persistent watcher.
pub(super) fn observe(code: &'static str, cwd: &Path) -> Reply {
    let (powershell, pin) = program("System32/WindowsPowerShell/v1.0/powershell.exe")?;
    let disk_root = local_ai_host::shell_path(cwd)
        .map_err(|_| unavailable("Could not resolve the selected hardware observation root"))?;
    let output = command_input_deadline(
        &powershell,
        pin,
        vec![
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            code.into(),
        ],
        cwd,
        BTreeMap::from([(
            OsString::from("LOCAL_AI_HARDWARE_DISK_ROOT"),
            disk_root.into_os_string(),
        )]),
        None,
        Duration::from_secs(5),
    )?;
    let mut value: Value = serde_json::from_slice(&output)
        .map_err(|_| unavailable("The native Windows observation returned invalid JSON"))?;
    if !value.is_object() {
        return Err(unavailable(
            "The native Windows observation returned an invalid object",
        ));
    }
    value["observer_sha256"] = json!(pin);
    Ok(value)
}

pub(super) fn key_create(root: &Path, name: &str, import: Option<&str>) -> Reply {
    if name.trim().is_empty() || name.len() > 100 {
        return Err(reject("Give this SSH key a name of at most 100 bytes"));
    }
    if import.is_some_and(|value| value.len() > 32000 || !value.contains("PRIVATE KEY")) {
        return Err(reject(
            "Choose an unencrypted Ed25519 key smaller than 32 KB",
        ));
    }
    private_directory(root)?;
    let credentials = private_directory(&root.join("credentials"))?;
    let temp = tempfile::Builder::new()
        .prefix("key-")
        .tempdir_in(&credentials)
        .map_err(|_| unavailable("Could not prepare private SSH key storage"))?;
    private_fs::restrict(temp.path())
        .map_err(|_| unavailable("Could not protect temporary SSH key storage"))?;
    let cwd = local_ai_host::shell_path(temp.path())
        .map_err(|_| unavailable("Could not resolve private SSH key storage"))?;
    let identity = cwd.join("identity");
    let id = format!("key-{}", uuid::Uuid::new_v4().simple());
    let (keygen, keygen_hash) = program("System32/OpenSSH/ssh-keygen.exe")?;
    if let Some(value) = import {
        let mut file = private_fs::create_file(&identity, false)
            .map_err(|_| unavailable("Could not stage the private SSH key"))?;
        file.write_all(format!("{}\n", value.trim_end()).as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|_| unavailable("Could not retain the staged SSH key"))?;
    } else {
        command(
            &keygen,
            keygen_hash,
            vec![
                "-q".into(),
                "-t".into(),
                "ed25519".into(),
                "-N".into(),
                "".into(),
                "-C".into(),
                format!("local-ai-{id}").into(),
                "-f".into(),
                identity.clone().into_os_string(),
            ],
            &cwd,
            BTreeMap::new(),
        )?;
    }
    private_fs::restrict(&identity)
        .map_err(|_| unavailable("Could not protect the SSH private key"))?;
    let public = command(
        &keygen,
        keygen_hash,
        vec![
            "-y".into(),
            "-P".into(),
            "".into(),
            "-f".into(),
            identity.clone().into_os_string(),
        ],
        &cwd,
        BTreeMap::new(),
    )?;
    let public =
        String::from_utf8(public).map_err(|_| reject("Invalid SSH public key encoding"))?;
    let public = public.trim();
    if !public.starts_with("ssh-ed25519 ") || public.len() > 4096 {
        return Err(reject("Only unencrypted Ed25519 keys are supported"));
    }
    let public_path = cwd.join("verified-public");
    let mut public_file = private_fs::create_file(&public_path, false)
        .map_err(|_| unavailable("Could not retain the public SSH identity"))?;
    public_file
        .write_all(public.as_bytes())
        .and_then(|()| public_file.sync_all())
        .map_err(|_| unavailable("Could not retain the public SSH identity"))?;
    drop(public_file);
    let fingerprint = command(
        &keygen,
        keygen_hash,
        vec!["-l".into(), "-f".into(), public_path.into_os_string()],
        &cwd,
        BTreeMap::new(),
    )?;
    let fingerprint =
        String::from_utf8(fingerprint).map_err(|_| reject("Invalid SSH fingerprint encoding"))?;
    let fingerprint = fingerprint
        .split_whitespace()
        .nth(1)
        .filter(|value| value.starts_with("SHA256:"))
        .ok_or_else(|| reject("The SSH fingerprint is unavailable"))?;
    let (powershell, powershell_hash) = program("System32/WindowsPowerShell/v1.0/powershell.exe")?;
    let ciphertext = command(
        &powershell,
        powershell_hash,
        vec![
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            PROTECT.into(),
        ],
        &cwd,
        BTreeMap::from([(
            OsString::from("LOCAL_AI_PRIVATE_INPUT"),
            identity.into_os_string(),
        )]),
    )?;
    use base64::Engine;
    let encrypted = base64::engine::general_purpose::STANDARD
        .decode(&ciphertext)
        .map_err(|_| unavailable("Windows returned invalid encrypted key material"))?;
    if encrypted.is_empty() || encrypted.len() > 64 * 1024 {
        return Err(unavailable(
            "Windows encrypted key material exceeds its bound",
        ));
    }
    let directory =
        Root::open(&credentials).map_err(|_| unavailable("Credential storage changed"))?;
    let mut protected = directory
        .create_private_child(&format!("{id}.dpapi"), false)
        .map_err(|_| unavailable("Could not retain the encrypted SSH key"))?;
    protected
        .write_all(&ciphertext)
        .and_then(|()| protected.sync_all())
        .map_err(|_| unavailable("Could not flush the encrypted SSH key"))?;
    drop(protected);
    let receipt = json!({"version":1,"id":id,"credential_id":id,"public_key":public,"fingerprint":fingerprint,
        "protection":"windows_current_user_dpapi","ciphertext_sha256":Sha256Digest::hash(&ciphertext),
        "ssh_keygen_sha256":keygen_hash,"powershell_sha256":powershell_hash,
        "created_at_ms":jiff::Timestamp::now().as_millisecond()});
    let mut record = directory
        .create_private_child(&format!("{id}.json"), false)
        .map_err(|_| unavailable("Could not retain the SSH key receipt"))?;
    record
        .write_all(
            &serde_json::to_vec(&receipt)
                .map_err(|_| unavailable("Could not encode the SSH key receipt"))?,
        )
        .and_then(|()| record.sync_all())
        .map_err(|_| unavailable("Could not flush the SSH key receipt"))?;
    drop(record);
    private_fs::sync_directory(&credentials)
        .map_err(|_| unavailable("Could not flush SSH credential storage"))?;
    run_connections(
        root,
        json!({"action":"key_save","id":id,"name":name.trim(),"public_key":public,"fingerprint":fingerprint,"credential_id":id}),
    )
}

pub(super) fn ssh_probe(root: &Path, connection_id: &str, configuration: &Value) -> Reply {
    let (output,ssh_hash)=ssh_script(root,connection_id,configuration,SSH_PROBE.as_bytes())?;
    let mut probe: Value = serde_json::from_slice(&output)
        .map_err(|_| reject("SSH inspection did not return valid bounded JSON"))?;
    if !probe.is_object()
        || !probe["gpus"].is_string()
        || !probe["ram_mib"]["MemTotal"].is_u64()
        || !probe["disk_free_gib"].is_u64()
    {
        return Err(reject("SSH inspection returned an invalid hardware inventory"));
    }
    probe["inference_started"] = json!(false);
    Ok(json!({"probe":probe,"checked_ms":jiff::Timestamp::now().as_millisecond(),"ssh_sha256":ssh_hash,"inference_started":false}))
}

/// Trusted fixed adapters only. Owner HTTP supplies no remote script, shell
/// command or secret; a job pins the actual adapter and payload before calling.
pub(super) fn ssh_script(root:&Path,connection_id:&str,configuration:&Value,script:&[u8])->Result<(Vec<u8>,Sha256Digest),(u16,Value)> {
    if script.is_empty()||script.len()>8*1024*1024{return Err(reject("Pinned SSH adapter payload exceeds its bound"));}
    let prepared=prepare_ssh(root,connection_id,configuration)?;
    let mut args=prepared.arguments.clone();args.extend(["python3".into(),"-".into()]);
    let output=command_input(&prepared.program,prepared.sha256,args,&prepared.cwd,BTreeMap::new(),Some(script))?;
    Ok((output,prepared.sha256))
}
struct PreparedSsh {program:PathBuf,sha256:Sha256Digest,arguments:Vec<OsString>,cwd:PathBuf,_key:tempfile::TempDir}
fn prepare_ssh(root:&Path,connection_id:&str,configuration:&Value)->Result<PreparedSsh,(u16,Value)> {
    if connection_id.is_empty()
        || !connection_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    {
        return Err(reject("Invalid connection identity"));
    }
    let list = run_connections(root, json!({"action":"list"}))?;
    let key = list["keys"]
        .as_array()
        .and_then(|keys| keys.iter().find(|key| key["id"] == configuration["key_id"]))
        .ok_or_else(|| reject("Select an available SSH key"))?;
    let id = key["credential_id"]
        .as_str()
        .filter(|id| {
            !id.is_empty()
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        })
        .ok_or_else(|| reject("Invalid saved SSH credential identity"))?;
    let credentials = private_directory(&root.join("credentials"))?;
    let directory =
        Root::open(&credentials).map_err(|_| unavailable("Unsafe SSH credential storage"))?;
    let (source_file, state) = directory
        .open_read(&format!("{id}.dpapi"))
        .map_err(|_| unavailable("The saved encrypted SSH key is unavailable"))?;
    if state.links != 1 || !(1..=128 * 1024).contains(&state.size) {
        return Err(unavailable("The saved encrypted SSH key is unsafe"));
    }
    let temp = tempfile::Builder::new()
        .prefix("ssh-")
        .tempdir_in(&credentials)
        .map_err(|_| unavailable("Could not create private SSH transport storage"))?;
    private_fs::restrict(temp.path())
        .map_err(|_| unavailable("Could not protect SSH transport storage"))?;
    let cwd = local_ai_host::shell_path(temp.path())
        .map_err(|_| unavailable("Could not resolve SSH transport storage"))?;
    let mut ciphertext = Vec::new();
    source_file
        .take(128 * 1024 + 1)
        .read_to_end(&mut ciphertext)
        .map_err(|_| unavailable("Could not read the selected encrypted SSH key"))?;
    if ciphertext.len() as i64 != state.size {
        return Err(unavailable(
            "The selected encrypted SSH key changed during observation",
        ));
    }
    let source = cwd.join("encrypted-input");
    let mut copied = private_fs::create_file(&source, false)
        .map_err(|_| unavailable("Could not stage the selected encrypted SSH key"))?;
    copied
        .write_all(&ciphertext)
        .and_then(|()| copied.sync_all())
        .map_err(|_| unavailable("Could not retain the selected encrypted SSH key"))?;
    drop(copied);
    let (powershell, powershell_hash) = program("System32/WindowsPowerShell/v1.0/powershell.exe")?;
    let private = command(
        &powershell,
        powershell_hash,
        vec![
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            UNPROTECT.into(),
        ],
        &cwd,
        BTreeMap::from([(
            OsString::from("LOCAL_AI_PRIVATE_INPUT"),
            source.into_os_string(),
        )]),
    )?;
    if private.len() > 32000 || !private.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----") {
        return Err(reject("Use an imported unencrypted Ed25519 SSH key"));
    }
    let identity = cwd.join("identity");
    let mut file = private_fs::create_file(&identity, false)
        .map_err(|_| unavailable("Could not prepare the private SSH transport key"))?;
    file.write_all(&private)
        .and_then(|()| file.sync_all())
        .map_err(|_| unavailable("Could not retain the private SSH transport key"))?;
    drop(file);
    let user = configuration["user"]
        .as_str()
        .ok_or_else(|| reject("Select an SSH user"))?;
    let host = configuration["host"]
        .as_str()
        .ok_or_else(|| reject("Select an SSH host"))?;
    let port = configuration["port"]
        .as_u64()
        .filter(|p| (1..=65535).contains(p))
        .ok_or_else(|| reject("Select an SSH port"))?;
    // Validate through the retained parser; no user string enters remote code.
    run_connections(
        root,
        json!({"action":"parse_ssh","command":format!("ssh {user}@{host} -p {port}")}),
    )?;
    let known = root.join(format!("{connection_id}-known-hosts"));
    if known.exists() {
        Root::open(root)
            .map_err(|_| unavailable("Unsafe connector storage"))?
            .open_read(
                known
                    .file_name()
                    .and_then(|s| s.to_str())
                    .ok_or_else(|| reject("Invalid host identity file"))?,
            )
            .map_err(|_| unavailable("Unsafe saved SSH host identity"))?;
    } else {
        private_fs::create_file(&known, false)
            .map_err(|_| unavailable("Could not retain the SSH host identity"))?;
    }
    let known = local_ai_host::shell_path(&known)
        .map_err(|_| unavailable("Could not resolve SSH host identity storage"))?;
    let known_option = known
        .to_str()
        .ok_or_else(|| unavailable("The SSH host identity path is not Unicode"))?
        .replace('\\', "/");
    let (ssh, ssh_hash) = program("System32/OpenSSH/ssh.exe")?;
    let args = vec![
        "-F".into(),
        "NUL".into(),
        "-T".into(),
        "-i".into(),
        identity.into_os_string(),
        "-p".into(),
        port.to_string().into(),
        "-o".into(),
        "BatchMode=yes".into(),
        "-o".into(),
        "IdentitiesOnly=yes".into(),
        "-o".into(),
        "ConnectTimeout=15".into(),
        "-o".into(),
        "StrictHostKeyChecking=accept-new".into(),
        "-o".into(),
        format!("UserKnownHostsFile=\"{known_option}\"").into(),
        format!("{user}@{host}").into(),
    ];
    Ok(PreparedSsh{program:ssh,sha256:ssh_hash,arguments:args,cwd,_key:temp})
}

#[derive(Clone,serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NativeSshTunnelReceipt {pub version:u16,pub process_id:u32,pub process_birth:u64,pub ssh_sha256:Sha256Digest,pub local_address:std::net::SocketAddr,pub remote_port:u16}
pub(super) struct NativeSshTunnel {prepared:PreparedSsh,child:Option<BoundedChild>,pub receipt:NativeSshTunnelReceipt}
impl NativeSshTunnel {
    pub(super) fn open(root:&Path,connection:&str,configuration:&Value,local:std::net::SocketAddr,remote_port:u16)->Result<Self,(u16,Value)>{
        if !local.ip().is_loopback()||local.port()==0||remote_port==0{return Err(reject("Model tunnels require explicit loopback endpoints"));}
        let prepared=prepare_ssh(root,connection,configuration)?;
        if Sha256Digest::hash(&std::fs::read(&prepared.program).map_err(|_|unavailable("SSH binary is unavailable"))?)!=prepared.sha256{return Err(unavailable("SSH binary changed before tunnel start"));}
        let mut arguments=prepared.arguments.clone();let destination=arguments.pop().ok_or_else(||reject("Missing tunnel destination"))?;
        arguments.extend(["-N".into(),"-o".into(),"ExitOnForwardFailure=yes".into(),"-o".into(),"ServerAliveInterval=15".into(),"-o".into(),"ServerAliveCountMax=3".into(),"-L".into(),format!("{local}:127.0.0.1:{remote_port}").into(),destination]);
        let mut environment=BTreeMap::new();
        for name in ["SystemRoot","WINDIR","TEMP","TMP","USERPROFILE","ProgramData"] {if let Some(value)=std::env::var_os(name){environment.insert(name.into(),value);}}
        let spec=BoundedCommandSpec{program:prepared.program.canonicalize().map_err(|_|unavailable("SSH identity unavailable"))?,arguments,environment,current_directory:prepared.cwd.canonicalize().map_err(|_|unavailable("Tunnel custody unavailable"))?,
            timeout:Duration::from_secs(30),terminate_grace:Duration::from_secs(2),readiness_timeout:Duration::from_secs(15),readiness_prefix:None,max_stdout_bytes:16*1024,max_stderr_bytes:16*1024};
        // Only establishment/explicit cleanup uses bounded waiting. The host
        // retains this exact Job Object; an active task has no tunnel deadline.
        let child=BoundedChild::spawn(&spec).map_err(|_|unavailable("Owned model tunnel could not start"))?;
        let receipt=NativeSshTunnelReceipt{version:1,process_id:child.process_id(),process_birth:child.process_birth().map_err(|_|unavailable("Tunnel birth identity unavailable"))?,ssh_sha256:prepared.sha256,local_address:local,remote_port};
        Ok(Self{prepared,child:Some(child),receipt})
    }
    pub(super) fn running(&mut self)->Result<bool,(u16,Value)>{
        let _custody=&self.prepared;
        self.child.as_mut().ok_or_else(||reject("Model tunnel is closed"))?.is_running().map_err(|_|unavailable("Model tunnel state is unavailable"))
    }
    pub(super) fn stop(mut self)->Result<(),(u16,Value)>{
        if let Some(child)=self.child.take(){child.terminate().map_err(|_|unavailable("Exact model tunnel cleanup did not settle"))?;}
        Ok(())
    }
}

pub(super) fn key_remove(root: &Path, id: &str) -> Reply {
    // The canonical transaction rejects any connector still referencing this key.
    // Encrypted payloads/receipts are retained for saved-chat recovery; removing
    // a Settings reference never destroys an original imported file or evidence.
    let mut result = run_connections(root, json!({"action":"key_remove","id":id}))?;
    result["credential_payload_retained_for_recovery"] = json!(true);
    result["message"] =
        json!("Saved key reference removed; encrypted recovery evidence is preserved");
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_retries_five_more_times_only_before_connection() {
        let ssh = Path::new("ssh.exe");
        let timeout = b"ssh: connect to host example port 1969: Connection timed out\r\n";
        for attempt in 0..5 { assert!(retry_ssh_connect(ssh, Some(255), timeout, attempt)); }
        assert!(!retry_ssh_connect(ssh, Some(255), timeout, 5));
        for failure in ["Permission denied (publickey)", "Host key verification failed.",
            "Connection closed by remote host", "client_loop: send disconnect: Connection reset"] {
            assert!(!retry_ssh_connect(ssh, Some(255), failure.as_bytes(), 0));
        }
        assert!(!retry_ssh_connect(ssh, Some(1), timeout, 0));
        assert!(!retry_ssh_connect(Path::new("powershell.exe"), Some(255), timeout, 0));
    }

    #[test]
    fn ssh_host_key_change_is_distinct_from_other_connection_failures() {
        let ssh = Path::new("ssh.exe");
        let changed = b"WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!";
        assert!(ssh_host_key_changed(ssh, Some(255), changed));
        assert!(!ssh_host_key_changed(ssh, Some(255), b"Permission denied (publickey)"));
        assert!(!ssh_host_key_changed(Path::new("powershell.exe"), Some(255), changed));
    }

    #[test]
    fn adapter_file_stdin_preserves_large_payload_and_rejects_oversize() {
        let root = tempfile::tempdir().unwrap();
        let (program, pin) = program("System32/WindowsPowerShell/v1.0/powershell.exe").unwrap();
        let script = "$s=[Console]::OpenStandardInput();$h=[Security.Cryptography.SHA256]::Create();[Console]::Write(([BitConverter]::ToString($h.ComputeHash($s))).Replace('-','').ToLowerInvariant())";
        for size in [4097, 512 * 1024, 8 * 1024 * 1024] {
            let payload = (0..size).map(|i| (i % 251) as u8).collect::<Vec<_>>();
            let output = command_input(&program, pin,
                vec!["-NoProfile".into(), "-NonInteractive".into(), "-Command".into(), script.into()],
                root.path(), BTreeMap::new(), Some(&payload)).unwrap();
            assert_eq!(String::from_utf8(output).unwrap(), Sha256Digest::hash(&payload).to_string());
        }
        let oversized = vec![0; 8 * 1024 * 1024 + 1];
        let error = command_input(&root.path().join("must-not-launch.exe"), pin, vec![],
            root.path(), BTreeMap::new(), Some(&oversized)).unwrap_err();
        assert_eq!(error.0, 422);
    }

    #[test]
    fn adapter_large_input_does_not_block_deadline_when_child_never_reads() {
        let root = tempfile::tempdir().unwrap();
        let (program, pin) = program("System32/WindowsPowerShell/v1.0/powershell.exe").unwrap();
        let started = std::time::Instant::now();
        let result = command_input_deadline(&program, pin,
            vec!["-NoProfile".into(), "-NonInteractive".into(), "-Command".into(), "Start-Sleep -Seconds 30".into()],
            root.path(), BTreeMap::new(), Some(&vec![0; 8 * 1024 * 1024]), Duration::from_millis(300));
        assert!(result.is_err());
        assert!(started.elapsed() < Duration::from_secs(8));
    }

    #[test]
    fn invalid_key_material_creates_no_credential_storage() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("connectors");
        assert_eq!(
            key_create(&root, "Imported", Some("invalid-secret-do-not-echo"))
                .unwrap_err()
                .0,
            422
        );
        assert!(!root.exists());
    }

    #[test]
    fn changed_executable_identity_rejects_before_process_creation() {
        let temp = tempfile::tempdir().unwrap();
        let executable = temp.path().join("never-execute.exe");
        std::fs::write(&executable, b"fixture drift").unwrap();
        let error = command(
            &executable,
            Sha256Digest::hash(b"expected"),
            vec![],
            temp.path(),
            BTreeMap::new(),
        )
        .unwrap_err();
        assert_eq!(error.0, 503);
        assert_eq!(
            error.1["error"],
            "Windows adapter identity changed before launch"
        );
    }

    #[test]
    fn windows_local_ed25519_generate_import_and_dpapi_roundtrip() {
        let temp = tempfile::tempdir().unwrap();
        private_fs::restrict(temp.path()).unwrap();
        let root = temp.path().join("connectors");
        let generated = key_create(&root, "Generated fixture", None).unwrap();
        let key = &generated["key"];
        let id = key["id"].as_str().unwrap();
        assert!(
            key["public_key"]
                .as_str()
                .unwrap()
                .starts_with("ssh-ed25519 ")
        );
        let credentials = root.join("credentials");
        let payload = std::fs::read(credentials.join(format!("{id}.dpapi"))).unwrap();
        assert!(
            !payload
                .windows(b"PRIVATE KEY".len())
                .any(|part| part == b"PRIVATE KEY")
        );
        let (powershell, pin) = program("System32/WindowsPowerShell/v1.0/powershell.exe").unwrap();
        let input = local_ai_host::shell_path(&credentials.join(format!("{id}.dpapi"))).unwrap();
        let cwd = local_ai_host::shell_path(&credentials).unwrap();
        let plain = command(
            &powershell,
            pin,
            vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                UNPROTECT.into(),
            ],
            &cwd,
            BTreeMap::from([(
                OsString::from("LOCAL_AI_PRIVATE_INPUT"),
                input.into_os_string(),
            )]),
        )
        .unwrap();
        let private = String::from_utf8(plain).unwrap();
        let imported = key_create(&root, "Imported fixture", Some(&private)).unwrap();
        assert_eq!(imported["key"]["public_key"], key["public_key"]);
        assert_eq!(imported["key"]["fingerprint"], key["fingerprint"]);
        let listed = run_connections(&root, json!({"action":"list"})).unwrap();
        assert!(!listed.to_string().contains("PRIVATE KEY"));
        assert_eq!(listed["keys"].as_array().unwrap().len(), 2);
        assert!(private_fs::is_owner_private(&credentials.join(format!("{id}.dpapi"))).unwrap());
        let removed = key_remove(&root, id).unwrap();
        assert_eq!(removed["removed"], true);
        assert_eq!(removed["credential_payload_retained_for_recovery"], true);
        assert!(credentials.join(format!("{id}.dpapi")).exists());
    }
}
