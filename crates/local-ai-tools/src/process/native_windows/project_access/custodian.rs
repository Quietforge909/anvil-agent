//! A support process retaining DELETE-share identities, not a task controller.
//! The retained Rust grant journal remains authority for every ACL operation.
use super::*;
use local_ai_host::windows_security_handle as native;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
};
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Start {
    version: u16,
    scope: PathBuf,
    chat: String,
    #[serde(default)]
    container_id: Option<String>,
    project: PathBuf,
    adapter: PinnedExecutable,
    supervisor: PinnedExecutable,
    source: LeaseRecord,
    nonce: String,
    generation: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    version: u16,
    start_sha256: Sha256Digest,
    pid: u32,
    birth: u64,
    endpoint: String,
    #[serde(default)]
    execution_directory: Option<PathBuf>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Message {
    nonce: String,
    start_sha256: Sha256Digest,
    action: String,
    prepared: Option<Value>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Response {
    start_sha256: Sha256Digest,
    request_sha256: Sha256Digest,
    value: Option<Value>,
    error: Option<String>,
}
const START: &str = "custodian-start.json";
const READY: &str = "custodian-ready.json";
const LAUNCH: &str = "custodian-launch.json";
fn packet<T: serde::de::DeserializeOwned>(stream: &mut TcpStream) -> Result<T> {
    let mut length = [0u8; 4];
    stream.read_exact(&mut length)?;
    let length = u32::from_le_bytes(length) as usize;
    if length == 0 || length > MAX_GRANT_CONTROL_BYTES {
        return Err(invalid("Invalid bounded grant custodian packet"));
    }
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}
fn send(stream: &mut TcpStream, value: &impl Serialize) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > MAX_GRANT_CONTROL_BYTES {
        return Err(invalid("Grant custodian packet exceeds bound"));
    }
    stream.write_all(&(bytes.len() as u32).to_le_bytes())?;
    stream.write_all(&bytes)?;
    stream.flush()?;
    Ok(())
}
fn start_source(scope: &Root) -> Result<(LeaseRecord, PinnedExecutable)> {
    let (journal, _) = read_grant::<Journal>(scope, "grant.json")?;
    let source = journal
        .leases
        .values()
        .next()
        .ok_or_else(|| invalid("No retained process authority can start a grant custodian"))?
        .clone();
    if journal.grant_role.is_some() {
        let (_, supervisor) = scoped_source::source_for_launch(&source)?;
        return Ok((source, supervisor));
    }
    let parent = Root::open(
        source
            .request_path
            .parent()
            .ok_or(WindowsProcessError::IdentityMismatch)?,
    )?;
    let (record, pin) = super::super::read::<RequestRecord>(&parent, super::super::REQUEST)?;
    if pin != source.request_sha256 {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    Ok((source, record.profile.supervisor))
}
fn ensure(view: &ProjectAccessLease) -> Result<(Start, Sha256Digest, Receipt)> {
    if let Some((ready, _)) = read_optional::<Receipt>(&view.scope, READY)? {
        let (start, pin) = super::super::read::<Start>(&view.scope, START)?;
        if pin != ready.start_sha256
            || start.chat != view.chat
            || start.container_id.as_deref().unwrap_or(&start.chat) != view.container_id
            || start.project != view.project
            || start.adapter != view.adapter
            || start.scope != view.scope.path()
        {
            return Err(WindowsProcessError::IdentityMismatch);
        }
        let _supervisor = verify_executable(&start.supervisor)?;
        if native::matches_process(ready.pid, ready.birth, &start.supervisor.path)? {
            if read_optional::<Value>(&view.scope, "custodian-closed.json")?
                .is_none_or(|(value, _)| value["start_sha256"] != json!(pin))
            {
                return Ok((start, pin, ready));
            }
            let begin = Instant::now();
            while native::matches_process(ready.pid, ready.birth, &start.supervisor.path)? {
                if begin.elapsed() > Duration::from_secs(5) {
                    return Err(invalid(
                        "Retained grant custodian has not confirmed clean exit",
                    ));
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
        let (journal, _) = read_grant::<Journal>(&view.scope, "grant.json")?;
        if journal.dirty {
            return Err(invalid(
                "Retained grant custodian identity custody was lost; ambiguous ACL deltas remain journaled",
            ));
        }
    } else if view.scope.path().join(START).exists()
        && read_optional::<Value>(&view.scope, "custodian-aborted.json")?.is_none_or(
            |(value, _)| {
                !super::super::read::<Start>(&view.scope, START)
                    .is_ok_and(|(_, pin)| value["start_sha256"] == json!(pin))
            },
        )
    {
        // A crash between creation and its exact launch/ready receipt is not
        // permission to start another untracked custodian.
        return Err(invalid(
            "Grant custodian startup has incomplete retained process evidence",
        ));
    }
    // A successor generation must not read a prior READY while its new START
    // is still being created. Preserve the complete old receipts before any
    // namespace replacement; only a proven clean/aborted generation is moved.
    if let Some((previous, old_pin)) = read_optional::<Start>(&view.scope, START)? {
        let closed = read_optional::<Value>(&view.scope, "custodian-closed.json")?
            .is_some_and(|(v, _)| v["start_sha256"] == json!(old_pin));
        let aborted = read_optional::<Value>(&view.scope, "custodian-aborted.json")?
            .is_some_and(|(v, _)| v["start_sha256"] == json!(old_pin));
        if !closed && !aborted {
            return Err(invalid(
                "Previous custodian generation has not completed exact recovery",
            ));
        }
        if previous.chat != view.chat
            || previous.project != view.project
            || previous.adapter != view.adapter
        {
            return Err(WindowsProcessError::IdentityMismatch);
        }
        let folder = view
            .scope
            .path()
            .join(format!("custodian-history-{old_pin}"));
        if !folder.exists() {
            private_fs::create_directory(&folder)?;
        }
        for name in [
            READY,
            LAUNCH,
            START,
            "custodian-closed.json",
            "custodian-aborted.json",
            "project-alias.json",
        ] {
            let old = view.scope.path().join(name);
            if old.exists() {
                let archive = folder.join(name);
                if archive.exists() {
                    if fs::read(&archive)? != fs::read(&old)? {
                        return Err(WindowsProcessError::IdentityMismatch);
                    }
                    fs::remove_file(old)?;
                } else {
                    fs::rename(old, archive)?;
                }
            }
        }
        private_fs::sync_directory(view.scope.path())?;
    }
    let (source, supervisor) = start_source(&view.scope)?;
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).map_err(|_| invalid("Private grant nonce unavailable"))?;
    let start = Start {
        version: 1,
        scope: view.scope.path().to_path_buf(),
        chat: view.chat.clone(),
        container_id: Some(view.container_id.clone()),
        project: view.project.clone(),
        adapter: view.adapter.clone(),
        supervisor: supervisor.clone(),
        source,
        nonce: Sha256Digest::from_bytes(secret).to_string(),
        generation: uuid::Uuid::now_v7().simple().to_string(),
    };
    let pin = digest(&start)?;
    write(
        &view.scope,
        START,
        &start,
        view.scope.path().join(START).exists(),
    )?;
    let _image = verify_executable(&supervisor)?;
    let mut cmd = Command::new(&supervisor.path);
    cmd.arg("--grant-custodian")
        .arg(view.scope.path().join(START))
        .arg("--sha256")
        .arg(pin.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = local_ai_host::windows_job::spawn_hidden(&mut cmd)?;
    let birth = native::child_birth(&child)?;
    write(
        &view.scope,
        LAUNCH,
        &json!({"start_sha256":pin,"pid":child.id(),"birth":birth}),
        view.scope.path().join(LAUNCH).exists(),
    )?;
    let begin = Instant::now();
    loop {
        if let Some((receipt, _)) = read_optional::<Receipt>(&view.scope, READY)? {
            if receipt.start_sha256 == pin && receipt.pid == child.id() && receipt.birth == birth {
                return Ok((start, pin, receipt));
            }
        }
        if begin.elapsed() > Duration::from_secs(10)
            || !native::matches_process(child.id(), birth, &supervisor.path)?
        {
            return Err(invalid(
                "Grant custodian did not publish exact startup readiness; retained startup was not replayed",
            ));
        }
        thread::sleep(Duration::from_millis(10));
    }
}
pub(super) fn call(
    view: &ProjectAccessLease,
    action: &str,
    prepared: Option<&Value>,
) -> Result<Value> {
    let (start, pin, receipt) = ensure(view)?;
    let endpoint: std::net::SocketAddr = receipt
        .endpoint
        .parse()
        .map_err(|_| WindowsProcessError::IdentityMismatch)?;
    if !endpoint.ip().is_loopback() || endpoint.port() == 0 {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    let mut stream = TcpStream::connect_timeout(&endpoint, Duration::from_secs(3))?;
    stream.set_read_timeout(Some(Duration::from_secs(45)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let message = Message {
        nonce: start.nonce,
        start_sha256: pin,
        action: action.into(),
        prepared: prepared.cloned(),
    };
    let request_sha = digest(&message)?;
    send(&mut stream, &message)?;
    let response: Response = packet(&mut stream)?;
    if response.start_sha256 != pin || response.request_sha256 != request_sha {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    response.value.ok_or_else(|| {
        invalid(
            response
                .error
                .as_deref()
                .unwrap_or("Grant custodian could not confirm bounded operation"),
        )
    })
}
pub(super) fn execution_directory(view: &ProjectAccessLease) -> Result<PathBuf> {
    let (_, _, receipt) = ensure(view)?;
    let path = receipt
        .execution_directory
        .ok_or_else(|| invalid("Retained grant custodian has no verified execution alias"))?;
    let actual = Root::open(&path)?.identity()?;
    let expected = Root::open(&view.project)?.identity()?;
    if actual.device != expected.device || actual.inode != expected.inode {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    Ok(path)
}
pub(super) fn release_if_live(view: &ProjectAccessLease) -> Result<()> {
    let Some((receipt, _)) = read_optional::<Receipt>(&view.scope, READY)? else {
        let Some((start, pin)) = read_optional::<Start>(&view.scope, START)? else {
            return Ok(());
        };
        if start.chat != view.chat || start.project != view.project || start.adapter != view.adapter
        {
            return Err(WindowsProcessError::IdentityMismatch);
        }
        let (journal, _) = read_grant::<Journal>(&view.scope, "grant.json")?;
        if journal.dirty || !journal.leases.is_empty() {
            return Err(invalid(
                "Incomplete custodian startup retains unresolved grants",
            ));
        }
        let (launch, _) = super::super::read::<Value>(&view.scope, LAUNCH)?;
        if launch["start_sha256"] != json!(pin) {
            return Err(WindowsProcessError::IdentityMismatch);
        }
        let pid = launch["pid"]
            .as_u64()
            .and_then(|pid| u32::try_from(pid).ok())
            .ok_or(WindowsProcessError::IdentityMismatch)?;
        let birth = launch["birth"]
            .as_u64()
            .ok_or(WindowsProcessError::IdentityMismatch)?;
        if native::matches_process(pid, birth, &start.supervisor.path)? {
            return Err(invalid("Exact prelaunch custodian has not exited"));
        }
        if let Some((alias, _)) = read_optional::<Value>(&view.scope, "project-alias.json")? {
            if alias["start_sha256"] != json!(pin) {
                return Err(WindowsProcessError::IdentityMismatch);
            }
            let name = alias["name"]
                .as_str()
                .ok_or(WindowsProcessError::IdentityMismatch)?;
            let target = alias["target"]
                .as_str()
                .ok_or(WindowsProcessError::IdentityMismatch)?;
            if name
                != format!(
                    "LocalAI.Project.{}",
                    view.scope
                        .path()
                        .file_name()
                        .and_then(|name| name.to_str())
                        .ok_or(WindowsProcessError::IdentityMismatch)?
                )
            {
                return Err(WindowsProcessError::IdentityMismatch);
            }
            native::ProjectDosAlias::remove_retained(name, target)?;
            write(
                &view.scope,
                "project-alias.json",
                &json!({"phase":"removed","start_sha256":pin,"name":name,"target":target,"recovery":"confirmed-prelaunch-process-exit"}),
                true,
            )?;
        }
        write(
            &view.scope,
            "custodian-aborted.json",
            &json!({"start_sha256":pin,"pid":pid,"birth":birth,"phase":"reconciled-no-grants"}),
            view.scope.path().join("custodian-aborted.json").exists(),
        )?;
        return Ok(());
    };
    let (start, pin) = super::super::read::<Start>(&view.scope, START)?;
    if pin != receipt.start_sha256
        || start.chat != view.chat
        || start.project != view.project
        || start.adapter != view.adapter
    {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    if native::matches_process(receipt.pid, receipt.birth, &start.supervisor.path)? {
        call(view, "release", None)?;
    }
    Ok(())
}
pub fn run(path: &Path, expected: Sha256Digest) -> Result<()> {
    if path.file_name().is_none_or(|name| name != START) {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    let scope = Root::open(path.parent().ok_or(WindowsProcessError::IdentityMismatch)?)?;
    let (start, pin) = super::super::read::<Start>(&scope, START)?;
    if pin != expected
        || start.version != 1
        || start.scope != scope.path()
        || std::env::current_exe()?.canonicalize()? != start.supervisor.path.canonicalize()?
    {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    let _exe = verify_executable(&start.supervisor)?;
    let _server_lock = lock(&scope, "custodian.lock")?;
    let name = format!(
        "LocalAI.Project.{}",
        scope
            .path()
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(WindowsProcessError::IdentityMismatch)?
    );
    let alias_parent = start
        .project
        .parent()
        .ok_or(WindowsProcessError::IdentityMismatch)?;
    let target = native::ProjectDosAlias::target_for(alias_parent)?;
    let state = Root::open(&start.project)?.identity()?;
    let previous = read_optional::<Value>(&scope, "project-alias.json")?;
    let adopt = previous.as_ref().is_some_and(|(value, _)| {
        value["name"] == name
            && value["target"] == target
            && value["device"] == state.device
            && value["inode"] == state.inode
    });
    write(
        &scope,
        "project-alias.json",
        &json!({"phase":"intent","start_sha256":pin,"name":name,"target":target,"device":state.device,"inode":state.inode}),
        previous.is_some(),
    )?;
    let alias = native::ProjectDosAlias::create(&name, alias_parent, adopt)?;
    let execution_alias = alias.path().join(
        start
            .project
            .file_name()
            .ok_or(WindowsProcessError::IdentityMismatch)?,
    );
    write(
        &scope,
        "project-alias.json",
        &json!({"phase":"active","start_sha256":pin,"name":alias.name(),"target":alias.target(),"device":state.device,"inode":state.inode,"execution_directory":alias.path()}),
        true,
    )?;
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let receipt = Receipt {
        version: 1,
        start_sha256: pin,
        pid: std::process::id(),
        birth: native::current_birth()?,
        endpoint: listener.local_addr()?.to_string(),
        execution_directory: Some(execution_alias.clone()),
    };
    let begin = Instant::now();
    loop {
        if let Some((launch, _)) = read_optional::<Value>(&scope, LAUNCH)? {
            if launch["start_sha256"] == json!(pin)
                && launch["pid"] == receipt.pid
                && launch["birth"] == receipt.birth
            {
                break;
            }
        }
        if begin.elapsed() > Duration::from_secs(10) {
            return Err(invalid("Grant custodian birth receipt missing"));
        }
        thread::sleep(Duration::from_millis(10));
    }
    let (journal, _) = read_grant::<Journal>(&scope, "grant.json")?;
    if journal.chat != start.chat
        || journal.project != start.project
        || journal.adapter != start.adapter
    {
        return Err(WindowsProcessError::IdentityMismatch);
    }
    let view = ProjectAccessLease {
        scope,
        adapter: start.adapter.clone(),
        chat: start.chat.clone(),
        container_id: start
            .container_id
            .clone()
            .unwrap_or_else(|| start.chat.clone()),
        project: start.project.clone(),
        key: String::new(),
        job_name: String::new(),
        _lease: _server_lock.try_clone()?,
        grant_role: journal.grant_role,
    };
    view.reap_readonly(&journal)?;
    write(
        &view.scope,
        READY,
        &receipt,
        view.scope.path().join(READY).exists(),
    )?;
    let mut handles: BTreeMap<String, File> = BTreeMap::new();
    let mut retired = std::collections::BTreeSet::<String>::new();
    for incoming in listener.incoming() {
        let mut stream = incoming?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let message: Message = match packet(&mut stream) {
            Ok(value) => value,
            Err(_) => continue,
        };
        if message.nonce != start.nonce || message.start_sha256 != pin {
            continue;
        }
        let request_sha = digest(&message)?;
        let result = (|| -> Result<Value> {
            let (current, _) = read_grant::<Journal>(&view.scope, "grant.json")?;
            if current.chat != start.chat
                || current.project != start.project
                || current.adapter != start.adapter
            {
                return Err(WindowsProcessError::IdentityMismatch);
            }
            view.reap_readonly(&current)?;
            if message.action == "release" {
                if current.dirty || !current.leases.is_empty() {
                    return Err(invalid(
                        "Grant custodian cannot close while grants or process leases remain",
                    ));
                }
                return Ok(json!({"released":true,"retained_objects":handles.len()}));
            }
            if message.action != "prepare"
                && (message.action != "apply" && message.action != "revoke"
                    || message.prepared.as_ref() != Some(&current.prepared))
            {
                return Err(WindowsProcessError::IdentityMismatch);
            }
            // A still-running command may delete a large granted object. Revoke
            // via our retained exact handle and release only that support
            // reference at this operation boundary, never a model-owned handle.
            let pending = handles
                .iter()
                .filter_map(|(id, file)| match native::delete_pending(file) {
                    Ok(true) => Some(Ok(id.clone())),
                    Ok(false) => None,
                    Err(error) => Some(Err(error)),
                })
                .collect::<std::io::Result<Vec<_>>>()?;
            for id in pending {
                if let Some(record) = current.prepared["records"]
                    .as_array()
                    .and_then(|records| records.iter().find(|record| record["identity"] == id))
                {
                    let name = format!("retired-{}.json", id.replace(':', "-"));
                    write(
                        &view.scope,
                        &name,
                        &json!({"start_sha256":pin,"identity":id,"delete_pending":true,"delta":record,"phase":"intent"}),
                        view.scope.path().join(&name).exists(),
                    )?;
                    let result = view.adapter_call_raw(
                        "revoke",
                        Some(&json!({"records":[record]})),
                        Some(&handles),
                        Some(&execution_alias),
                    )?;
                    write(
                        &view.scope,
                        &name,
                        &json!({"start_sha256":pin,"identity":id,"delete_pending":true,"delta":record,"phase":"reconciled","adapter_response":result,"adapter_response_sha256":digest(&result)?}),
                        true,
                    )?;
                    handles.remove(&id);
                    retired.insert(id);
                }
            }
            let mut prepared = message.prepared.clone();
            if let Some(records) = prepared
                .as_mut()
                .and_then(|value| value["records"].as_array_mut())
            {
                records.retain(|record| {
                    !record["identity"]
                        .as_str()
                        .is_some_and(|id| retired.contains(id))
                });
            }
            let root_identity = format!("{:08x}:{:016x}", state.device, state.inode);
            if retired.contains(&root_identity) && message.action == "prepare" {
                if !current.leases.is_empty() {
                    return Err(invalid(
                        "Deleted-root reconciliation cannot admit an active project lease",
                    ));
                }
                // Every retired object has an exact held-handle revoke response
                // retained above. No live traversal of a deleted root follows.
                let mut value = current.prepared.clone();
                value["directory"] = json!(view.project);
                value["records"]
                    .as_array_mut()
                    .ok_or(WindowsProcessError::IdentityMismatch)?
                    .retain(|record| {
                        !record["identity"]
                            .as_str()
                            .is_some_and(|id| retired.contains(id))
                    });
                value["retired_identities"] = json!(retired);
                value["deleted_root_identity"] = json!(root_identity);
                value["custodian_retained_objects"] = json!(handles.len());
                return Ok(value);
            }
            if message.action == "revoke"
                && prepared
                    .as_ref()
                    .and_then(|p| p["records"].as_array())
                    .is_some_and(|records| records.is_empty())
            {
                let original = current.prepared["records"]
                    .as_array()
                    .ok_or(WindowsProcessError::IdentityMismatch)?;
                if !retired.contains(&root_identity)
                    || original.iter().any(|record| {
                        !record["identity"]
                            .as_str()
                            .is_some_and(|id| retired.contains(id))
                    })
                {
                    return Err(invalid("Empty cleanup has no exact retired-object proof"));
                }
                for id in &retired {
                    let (proof, _) = super::super::read::<Value>(
                        &view.scope,
                        &format!("retired-{}.json", id.replace(':', "-")),
                    )?;
                    let response = &proof["adapter_response"];
                    if proof["start_sha256"] != json!(pin)
                        || proof["identity"] != *id
                        || proof["phase"] != "reconciled"
                        || proof["delete_pending"] != true
                        || proof["delta"]["identity"] != *id
                        || proof["delta"]["added"] != true
                        || proof["adapter_response_sha256"] != json!(digest(response)?)
                        || response["version"] != 1
                        || response["chat"] != view.container_id
                        || response["action"] != "revoke"
                        || response["directory"] != json!(execution_alias)
                    {
                        return Err(invalid(
                            "Retired cleanup proof does not match the exact custodian generation",
                        ));
                    }
                }
                return Ok(
                    json!({"version":1,"chat":view.container_id,"directory":view.project,"action":"revoke","changed":0,"retired_identities":retired,"custodian_retained_objects":handles.len()}),
                );
            }
            let mut value = view.adapter_call_raw(
                &message.action,
                prepared.as_ref(),
                Some(&handles),
                Some(&execution_alias),
            )?;
            if message.action == "prepare" {
                let records = value["records"]
                    .as_array()
                    .ok_or(WindowsProcessError::IdentityMismatch)?;
                for record in records {
                    let id = record["identity"]
                        .as_str()
                        .ok_or(WindowsProcessError::IdentityMismatch)?;
                    if !handles.contains_key(id) {
                        let path = Path::new(
                            record["path"]
                                .as_str()
                                .ok_or(WindowsProcessError::IdentityMismatch)?,
                        );
                        let canonical = path.canonicalize()?;
                        let parent_metadata = record["parent_metadata"] == true
                            && Some(canonical.as_path()) == view.project.parent();
                        if !canonical.starts_with(&view.project) && !parent_metadata {
                            return Err(WindowsProcessError::IdentityMismatch);
                        }
                        let file = native::open_shared(&canonical)?;
                        let state = local_ai_host::filesystem::file_state(&file)?;
                        if format!("{:08x}:{:016x}", state.device, state.inode) != id {
                            return Err(WindowsProcessError::IdentityMismatch);
                        }
                        handles.insert(id.into(), file);
                    }
                }
            }
            value["retired_identities"] = json!(retired);
            value["custodian_retained_objects"] = json!(handles.len());
            value["custodian_retained_file_bytes"] = json!(
                handles
                    .values()
                    .filter_map(|file| file.metadata().ok())
                    .map(|meta| meta.len())
                    .sum::<u64>()
            );
            Ok(value)
        })();
        let closing = result.as_ref().is_ok_and(|value| value["released"] == true);
        let response = match result {
            Ok(value) => Response {
                start_sha256: pin,
                request_sha256: request_sha,
                value: Some(value),
                error: None,
            },
            Err(error) => Response {
                start_sha256: pin,
                request_sha256: request_sha,
                value: None,
                error: Some(error.to_string()),
            },
        };
        if closing {
            handles.clear();
            alias.remove()?;
            write(
                &view.scope,
                "project-alias.json",
                &json!({"phase":"removed","start_sha256":pin,"name":alias.name(),"target":alias.target(),"device":state.device,"inode":state.inode}),
                true,
            )?;
            write(
                &view.scope,
                "custodian-closed.json",
                &json!({"start_sha256":pin,"pid":receipt.pid,"birth":receipt.birth,"retained_objects":0}),
                view.scope.path().join("custodian-closed.json").exists(),
            )?;
            send(&mut stream, &response)?;
            return Ok(());
        }
        send(&mut stream, &response)?;
    }
    Err(invalid(
        "Grant custodian listener stopped without settled cleanup",
    ))
}
