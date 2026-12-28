//! Rust custody for selected-project AppContainer grants. The adapter performs
//! bounded ACL deltas only; it never selects a project, executes shell text or
//! decides whether a process tree is gone.
mod custodian;
mod scoped_source;
#[cfg(test)]
mod bounds_tests;
#[cfg(test)]
mod merge_tests;
use super::{
    PinnedExecutable, RequestRecord, Result, WindowsAccessMode, WindowsProcessError, digest,
    read_optional, verify_executable, write,
};
pub use custodian::run as run_project_grant_custodian;
use local_ai_core::Sha256Digest;
use local_ai_host::{filesystem::Root, private_fs, windows_job::WindowsJob};
pub(super) use scoped_source::{GrantRole, ScopedGrantSource};
pub(super) use scoped_source::verify_private_custody as verify_scoped_private_custody;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const MAX_GRANT_CONTROL_BYTES: usize = 64 * 1024 * 1024;
const MAX_PROJECT_GRANT_OBJECTS: usize = 16_384;
const MAX_RUNTIME_GRANT_OBJECTS: usize = 65_536;
fn grant_object_limit(role: Option<GrantRole>) -> usize {
    if role == Some(GrantRole::ReadExecute) { MAX_RUNTIME_GRANT_OBJECTS } else { MAX_PROJECT_GRANT_OBJECTS }
}
fn validate_runtime_grant_bound(tree: &crate::process::PinnedRuntimeTree) -> Result<()> {
    let count=tree.file_count.checked_add(tree.directory_count)
        .and_then(|count|count.checked_add(tree.symlink_count)).and_then(|count|count.checked_add(2));
    if count.is_none_or(|count|count>MAX_RUNTIME_GRANT_OBJECTS as u64) {
        return Err(invalid("Accepted runtime exceeds the bounded native grant object count"));
    }
    Ok(())
}
fn read_grant<T: serde::de::DeserializeOwned>(root:&Root,name:&str)->Result<(T,Sha256Digest)> {
    let (mut file,before)=root.open_read(name)?;
    if before.links!=1 || before.size<0 || before.size as u64>MAX_GRANT_CONTROL_BYTES as u64 {
        return Err(invalid("Native grant journal exceeds its private control bound"));
    }
    let mut bytes=Vec::new();Read::by_ref(&mut file).take(MAX_GRANT_CONTROL_BYTES as u64+1).read_to_end(&mut bytes)?;
    if bytes.len()>MAX_GRANT_CONTROL_BYTES || local_ai_host::filesystem::file_state(&file)?!=before {
        return Err(invalid("Native grant journal changed or exceeded its private control bound"));
    }
    Ok((serde_json::from_slice(&bytes)?,Sha256Digest::hash(&bytes)))
}
fn read_grant_optional<T:serde::de::DeserializeOwned>(root:&Root,name:&str)->Result<Option<(T,Sha256Digest)>> {
    match read_grant(root,name) {
        Ok(value)=>Ok(Some(value)),
        Err(WindowsProcessError::Path(local_ai_host::filesystem::OpenError::Io(error))) if error.kind()==std::io::ErrorKind::NotFound=>Ok(None),
        Err(error)=>Err(error),
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsProjectAccessProfile {
    pub adapter: PinnedExecutable,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scoped_program: Option<PinnedExecutable>,
    /// Rebound by the desktop to one private per-chat root, shared by process.run
    /// and process.job. Never derived from model command arguments.
    pub state_root: PathBuf,
}
/// Explicit stop/test cleanup only, never invoked by read-only status or profile
/// assembly. Reconciles exact retained leases; it never replays a command.
pub fn reconcile_idle_project_access(profile: &super::WindowsProcessProfile) -> Result<bool> {
    let (Some(access), Some(project)) = (&profile.project_access, &profile.workspace_root) else {
        return Ok(true);
    };
    if !access.state_root.exists() {
        return Ok(true);
    }
    let project = project.canonicalize()?;
    let chat = profile.chat_id.to_string().replace('-', "");
    let name = digest(&json!({"chat":chat,"project":project}))?.to_string();
    let path = access.state_root.join(name);
    if !path.exists() {
        return Ok(true);
    }
    let scope = Root::open(&path)?;
    let _global = global_gate(&scope)?;
    let gate = lock(&scope, "authority.lock")?;
    let (retained, _) = read_grant::<Journal>(&scope, "grant.json")?;
    let container_id = retained
        .container_id
        .clone()
        .unwrap_or_else(|| chat.clone());
    let view = ProjectAccessLease {
        scope,
        adapter: access.adapter.clone(),
        chat,
        project,
        key: String::new(),
        job_name: String::new(),
        _lease: gate.try_clone()?,
        container_id,
        grant_role: retained.grant_role,
    };
    let mut journal = view.load()?;
    view.reap(&mut journal)?;
    view.save(&journal)?;
    if !journal.leases.is_empty() {
        return Ok(false);
    }
    if journal.dirty {
        view.refresh_plan(&mut journal, None, false)?;
        view.revoke(&mut journal)?;
    } else {
        custodian::release_if_live(&view)?;
    }
    Ok(true)
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LeaseRecord {
    job_name: String,
    request_sha256: Sha256Digest,
    request_path: PathBuf,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    version: u16,
    chat: String,
    project: PathBuf,
    adapter: PinnedExecutable,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    container_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    grant_role: Option<GrantRole>,
    /// Complete original per-object before/own-delta material; existing deltas
    /// survive a refresh instead of being replaced by already-granted snapshots.
    prepared: Value,
    dirty: bool,
    leases: BTreeMap<String, LeaseRecord>,
}
pub(super) struct ProjectAccessLease {
    scope: Root,
    adapter: PinnedExecutable,
    chat: String,
    project: PathBuf,
    key: String,
    job_name: String,
    _lease: File,
    container_id: String,
    grant_role: Option<GrantRole>,
}
fn scope_name(
    chat: &str,
    project: &Path,
    container: &str,
    role: Option<GrantRole>,
) -> Result<String> {
    Ok(if let Some(role) = role {
        digest(&json!({"chat":chat,"project":project,"container":container,"role":role}))?
    } else {
        digest(&json!({"chat":chat,"project":project}))?
    }
    .to_string())
}
fn derived_container(chat: &str, project: &Path) -> Result<String> {
    let state = Root::open(project)?.identity()?;
    let hash=digest(&json!({"domain":"native-limited-project-container-v1","conversation":chat,"project":project,"device":state.device,"inode":state.inode}))?.to_string();
    Ok(hash[..32].to_owned())
}
fn global_gate(scope: &Root) -> Result<File> {
    let base = Root::open(
        scope
            .path()
            .parent()
            .ok_or(WindowsProcessError::IdentityMismatch)?,
    )?;
    lock(&base, "acl-authority.lock")
}
fn invalid(message: &str) -> WindowsProcessError {
    WindowsProcessError::Invalid(message.into())
}
fn same_path(value: &Value, path: &Path) -> bool {
    value
        .as_str()
        .and_then(|value| Path::new(value).canonicalize().ok())
        .is_some_and(|value| value == path)
}
/// Preserve the retained plan's order and original ACL deltas. Index only
/// equality lookups; never derive new permissions from a path or identity.
fn merge_grant_records(entries: &mut Vec<Value>, fresh: &[Value], publication: Option<(&Path,&Path,Option<&Path>)>) {
    let mut identities=HashMap::with_capacity(entries.len()+fresh.len());
    let mut own_aces=HashSet::new();
    for (index,entry) in entries.iter().enumerate() {
        // The previous scan selected the first retained identity, including
        // malformed/duplicate values. Keep that exact behavior.
        identities.entry(entry["identity"].clone()).or_insert(index);
        if entry["added"]==true {own_aces.insert(entry["ace"].clone());}
    }
    for entry in fresh {
        let mut entry=entry.clone();
        if let Some((staged,target,backup))=publication {
            let copied=same_path(&entry["path"],staged) || backup.is_some_and(|backup|same_path(&entry["path"],backup));
            let own_source=entries.iter().any(|old|same_path(&old["path"],target) && old["added"]==true && old["ace"]==entry["ace"]);
            if copied && own_source {entry["added"]=json!(true);}
        }
        if let Some(&index)=identities.get(&entry["identity"]) {
            entries[index]["path"]=entry["path"].clone();
        } else {
            if own_aces.contains(&entry["ace"]) {entry["added"]=json!(true);}
            if entry["added"]==true {own_aces.insert(entry["ace"].clone());}
            identities.insert(entry["identity"].clone(),entries.len());
            entries.push(entry);
        }
    }
}
fn lock(scope: &Root, name: &str) -> Result<File> {
    let path = scope.path().join(name);
    match scope.create_private_child(name, false) {
        Ok(_) => {}
        Err(local_ai_host::filesystem::OpenError::Io(e))
            if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let started = Instant::now();
    loop {
        match OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&path)
        {
            Ok(file) => return Ok(file),
            Err(e)
                if e.raw_os_error() == Some(32) && started.elapsed() < Duration::from_secs(10) =>
            {
                thread::sleep(Duration::from_millis(10))
            }
            Err(e) => return Err(e.into()),
        }
    }
}
fn lease_alive(scope: &Root, key: &str) -> Result<bool> {
    match OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(scope.path().join(format!("lease-{key}.lock")))
    {
        Ok(_) => Ok(false),
        Err(e) if e.raw_os_error() == Some(32) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}
impl ProjectAccessLease {
    pub(super) fn acquire_scoped(
        source: &ScopedGrantSource,
        path: &Path,
        job_name: &str,
    ) -> Result<Self> {
        let launcher = source.verify()?;
        if launcher.profile.mode != WindowsAccessMode::Limited {
            return Err(WindowsProcessError::IdentityMismatch);
        }
        let access = launcher
            .profile
            .project_access
            .as_ref()
            .ok_or_else(|| invalid("Scoped native access adapter is unavailable"))?;
        let project = source.directory.canonicalize()?;
        if source.role==GrantRole::ReadExecute {
            let tree=source.invocation.request.runtime_read_execute.iter().find(|tree|tree.root==project)
                .ok_or(WindowsProcessError::IdentityMismatch)?;
            validate_runtime_grant_bound(tree)?;
        }
        if project.parent().is_none() {
            return Err(invalid("Scoped grants cannot modify a drive root"));
        }
        let chat = source
            .invocation
            .authority
            .conversation_id
            .to_string()
            .replace('-', "");
        let container_id = source.invocation.container_id().replace('-', "");
        let key = source.invocation.invocation_sha256().to_string()[..32].to_owned();
        fs::create_dir_all(&access.state_root)?;
        private_fs::restrict(&access.state_root)?;
        let base = Root::open(&access.state_root)?;
        if base.path().starts_with(&project)
            || launcher.evidence.root().starts_with(&project)
            || launcher
                .profile
                .state_root
                .canonicalize()?
                .starts_with(&project)
        {
            return Err(invalid("Scoped grants cannot include controller custody"));
        }
        let scope_path = base.path().join(scope_name(
            &chat,
            &project,
            &container_id,
            Some(source.role),
        )?);
        if !scope_path.exists() {
            match private_fs::create_directory(&scope_path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        let scope = Root::open(&scope_path)?;
        let _global = global_gate(&scope)?;
        let _gate = lock(&scope, "authority.lock")?;
        let lease = lock(&scope, &format!("lease-{key}.lock"))?;
        let selected = Self {
            scope,
            adapter: access.adapter.clone(),
            chat,
            project,
            key,
            job_name: job_name.into(),
            _lease: lease,
            container_id,
            grant_role: Some(source.role),
        };
        let mut journal = selected.load()?;
        selected.reap(&mut journal)?;
        if journal.leases.is_empty() && journal.dirty {
            selected.refresh_plan(&mut journal, None, false)?;
            selected.revoke(&mut journal)?;
        }
        journal.leases.insert(
            selected.key.clone(),
            LeaseRecord {
                job_name: job_name.into(),
                request_sha256: digest(source)?,
                request_path: path.canonicalize()?,
            },
        );
        selected.save(&journal)?;
        if let Err(error) = selected.refresh_locked(&mut journal) {
            journal.leases.remove(&selected.key);
            selected.save(&journal)?;
            if journal.leases.is_empty() {
                if journal.dirty {
                    let _ = selected.revoke(&mut journal);
                } else {
                    let _ = custodian::release_if_live(&selected);
                }
            }
            return Err(error);
        }
        Ok(selected)
    }
    pub(super) fn grant_receipt(&self) -> Result<Value> {
        let (journal, sha) = read_grant::<Journal>(&self.scope, "grant.json")?;
        Ok(
            json!({"scope":self.scope.path(),"journal_sha256":sha,"container_id":self.container_id,"role":journal.grant_role,"project":self.project,"lease":self.key,"job_name":self.job_name}),
        )
    }
    pub(super) fn acquire(
        record: &RequestRecord,
        project: Option<&Path>,
        request: Sha256Digest,
    ) -> Result<Option<Self>> {
        if record.profile.mode != WindowsAccessMode::Limited || project.is_none() {
            return Ok(None);
        }
        let project = project.expect("checked").canonicalize()?;
        if project.parent().is_none() {
            return Err(invalid(
                "Limited project access requires a selected directory below a filesystem root",
            ));
        }
        let profile=record.profile.project_access.as_ref().ok_or_else(||invalid("Limited selected-project access requires its verified project-grant adapter; no command was executed"))?;
        let _adapter = verify_executable(&profile.adapter)?;
        if !profile.state_root.is_absolute() {
            return Err(invalid(
                "Project grant authority requires an absolute private desktop state root",
            ));
        }
        fs::create_dir_all(&profile.state_root)?;
        private_fs::restrict(&profile.state_root)?;
        fs::create_dir_all(&record.profile.evidence_root)?;
        private_fs::restrict(&record.profile.evidence_root)?;
        if profile.state_root.canonicalize()?.starts_with(&project)
            || record
                .profile
                .state_root
                .canonicalize()?
                .starts_with(&project)
            || record
                .profile
                .evidence_root
                .canonicalize()?
                .starts_with(&project)
        {
            return Err(invalid(
                "Selected project grants cannot include private grant, process or evidence custody",
            ));
        }
        let chat = record.profile.chat_id.to_string().replace('-', "");
        let key = record.attempt.to_string().replace('-', "");
        let scope_name = digest(&json!({"chat":chat,"project":project}))?.to_string();
        let base = Root::open(&profile.state_root)?;
        let scope_path = base.path().join(&scope_name);
        if !scope_path.exists() {
            match private_fs::create_directory(&scope_path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        let scope = Root::open(&scope_path)?;
        let _global = global_gate(&scope)?;
        let gate = lock(&scope, "authority.lock")?;
        let container_id = if let Some((old, _)) = read_grant_optional::<Journal>(&scope, "grant.json")? {
            old.container_id.unwrap_or_else(|| chat.clone())
        } else {
            derived_container(&chat, &project)?
        };
        let lease = lock(&scope, &format!("lease-{key}.lock"))?;
        let job_name = format!("Local\\LocalAI.Project.{}", uuid::Uuid::now_v7().simple());
        let selected = Self {
            scope,
            adapter: profile.adapter.clone(),
            chat,
            project,
            key,
            job_name,
            _lease: lease,
            container_id,
            grant_role: None,
        };
        let mut journal = selected.load()?;
        selected.reap(&mut journal)?;
        // If no process owns old deltas, finish recovery before adopting a new
        // lease. A failed cleanup stays dirty and cannot silently disappear.
        if journal.leases.is_empty() && journal.dirty {
            selected.refresh_plan(&mut journal, None, false)?;
            selected.revoke(&mut journal)?;
        }
        journal.leases.insert(
            selected.key.clone(),
            LeaseRecord {
                job_name: selected.job_name.clone(),
                request_sha256: request,
                request_path: record
                    .profile
                    .state_root
                    .join(record.profile.chat_id.to_string())
                    .join(record.attempt.to_string())
                    .join(super::REQUEST),
            },
        );
        selected.save(&journal)?;
        if let Err(error) = selected.refresh_locked(&mut journal) {
            // No shell process has started. Keep partial intent, but remove this
            // failed prelaunch lease and settle exact OS support where possible.
            journal.leases.remove(&selected.key);
            selected.reap(&mut journal)?;
            selected.save(&journal)?;
            if journal.leases.is_empty() {
                if journal.dirty {
                    let _ = selected.revoke(&mut journal);
                } else {
                    let _ = selected.adapter_call("release", None);
                }
            }
            return Err(error);
        }
        drop(gate);
        Ok(Some(selected))
    }
    pub(super) fn job_name(&self) -> &str {
        &self.job_name
    }
    pub(super) fn execution_directory(&self) -> Result<PathBuf> {
        custodian::execution_directory(self)
    }
    pub(super) fn container_id(&self) -> &str {
        &self.container_id
    }
    fn load(&self) -> Result<Journal> {
        if let Some((journal, _)) = read_grant_optional::<Journal>(&self.scope, "grant.json")? {
            if journal.version != 1
                || journal.chat != self.chat
                || journal.project != self.project
                || journal.adapter != self.adapter
                || journal.container_id.as_deref().unwrap_or(&journal.chat) != self.container_id
                || journal.grant_role != self.grant_role
            {
                return Err(WindowsProcessError::IdentityMismatch);
            }
            Ok(journal)
        } else {
            Ok(Journal {
                version: 1,
                chat: self.chat.clone(),
                project: self.project.clone(),
                adapter: self.adapter.clone(),
                container_id: Some(self.container_id.clone()),
                grant_role: self.grant_role,
                prepared: Value::Null,
                dirty: false,
                leases: BTreeMap::new(),
            })
        }
    }
    fn save(&self, journal: &Journal) -> Result<()> {
        write(
            &self.scope,
            "grant.json",
            journal,
            self.scope.path().join("grant.json").exists(),
        )
    }
    fn reap(&self, journal: &mut Journal) -> Result<()> {
        let mut dead = Vec::new();
        for (key, lease) in &journal.leases {
            if journal.grant_role.is_some() {
                let (source, _) = scoped_source::source(lease)?;
                if source.directory != journal.project
                    || source
                        .invocation
                        .authority
                        .conversation_id
                        .to_string()
                        .replace('-', "")
                        != journal.chat
                    || source.invocation.container_id().replace('-', "") != self.container_id
                    || Some(source.role) != journal.grant_role
                    || source.invocation.invocation_sha256().to_string()[..32] != *key
                    || source
                        .launcher
                        .profile
                        .project_access
                        .as_ref()
                        .is_none_or(|access| {
                            access.adapter != journal.adapter
                                || access.state_root.canonicalize().ok().as_deref()
                                    != self.scope.path().parent()
                        })
                {
                    return Err(WindowsProcessError::IdentityMismatch);
                }
            } else {
                let request_root = Root::open(
                    lease
                        .request_path
                        .parent()
                        .ok_or(WindowsProcessError::IdentityMismatch)?,
                )?;
                let (record, pin) = super::read::<RequestRecord>(&request_root, super::REQUEST)?;
                let execution = super::validate_execution_overlay(&record)?;
                let selected = execution
                    .as_ref()
                    .map(Root::path)
                    .or(record.profile.workspace_root.as_deref());
                if pin != lease.request_sha256
                    || record.profile.chat_id.to_string().replace('-', "") != journal.chat
                    || selected != Some(journal.project.as_path())
                    || record.profile.mode != WindowsAccessMode::Limited
                    || record
                        .profile
                        .project_access
                        .as_ref()
                        .is_none_or(|profile| {
                            profile.adapter != journal.adapter
                                || profile.state_root.canonicalize().ok().as_deref()
                                    != self.scope.path().parent()
                        })
                    || record.attempt.to_string().replace('-', "") != *key
                {
                    return Err(WindowsProcessError::IdentityMismatch);
                }
            }
            if !lease_alive(&self.scope, key)? {
                // A dead Rust supervisor released its kill-on-close job. Confirm
                // the named exact tree is absent/idle before removing custody.
                if !WindowsJob::named_idle(&lease.job_name)? {
                    return Err(invalid(
                        "A retained project process tree has not confirmed exit; its grant remains retained",
                    ));
                }
                dead.push(key.clone());
            }
        }
        for key in dead {
            journal.leases.remove(&key);
        }
        Ok(())
    }
    fn reap_readonly(&self, journal: &Journal) -> Result<()> {
        let mut copy = journal.clone();
        self.reap(&mut copy)
    }
    pub(super) fn refresh(&mut self) -> Result<()> {
        let _global = global_gate(&self.scope)?;
        let _gate = lock(&self.scope, "authority.lock")?;
        let mut journal = self.load()?;
        self.reap(&mut journal)?;
        if !journal.leases.contains_key(&self.key) {
            return Err(WindowsProcessError::IdentityMismatch);
        }
        self.refresh_locked(&mut journal)
    }
    fn refresh_locked(&self, journal: &mut Journal) -> Result<()> {
        self.refresh_locked_for(journal, None)
    }
    fn refresh_locked_for(
        &self,
        journal: &mut Journal,
        publication: Option<(&Path, &Path, Option<&Path>)>,
    ) -> Result<()> {
        self.refresh_plan(journal, publication, true)
    }
    fn refresh_plan(
        &self,
        journal: &mut Journal,
        publication: Option<(&Path, &Path, Option<&Path>)>,
        apply: bool,
    ) -> Result<()> {
        let next = self.adapter_call("prepare", None)?;
        let mut entries = journal.prepared["records"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        if let Some(retired) = next["retired_identities"].as_array() {
            let retired=retired.iter().collect::<HashSet<_>>();
            entries.retain(|entry| !retired.contains(&entry["identity"]));
        }
        let fresh = next["records"]
            .as_array()
            .ok_or_else(|| invalid("Project grant adapter omitted its bounded object plan"))?;
        let deleted_cleanup = !apply && journal.leases.is_empty()
            && next["directory"].as_str().map(Path::new)==Some(self.project.as_path())
            && next["deleted_root_identity"].as_str().is_some_and(|id|
                journal.prepared["records"].as_array().is_some_and(|records|records.iter().any(|record|
                    record["identity"]==id && record["parent_metadata"]!=true)));
        if next["chat"] != self.container_id
            || (!same_path(&next["directory"], &self.project) && !deleted_cleanup)
            || next["version"] != 1
        {
            return Err(WindowsProcessError::IdentityMismatch);
        }
        merge_grant_records(&mut entries,fresh,publication);
        if entries.len() > grant_object_limit(self.grant_role) {
            return Err(invalid(
                "Selected project grant exceeds the bounded object count",
            ));
        }
        journal.prepared = next;
        journal.prepared["records"] = json!(entries);
        journal.dirty = true;
        self.save(journal)?; // Intent and complete delta exist BEFORE OS mutation.
        if apply {
            self.adapter_call("apply", Some(&journal.prepared))?;
        }
        Ok(())
    }
    fn revoke(&self, journal: &mut Journal) -> Result<()> {
        self.save(journal)?;
        self.adapter_call("revoke", Some(&journal.prepared))?;
        journal.dirty = false;
        journal.prepared = Value::Null;
        self.save(journal)?;
        self.adapter_call("release", None)?;
        Ok(())
    }
    pub(super) fn finish(self) -> Result<()> {
        if !WindowsJob::named_idle(&self.job_name)? {
            return Err(invalid("The exact project process tree has not exited"));
        }
        let _global = global_gate(&self.scope)?;
        let _gate = lock(&self.scope, "authority.lock")?;
        let mut journal = self.load()?;
        journal.leases.remove(&self.key);
        self.reap(&mut journal)?;
        self.save(&journal)?;
        if journal.leases.is_empty() && journal.dirty {
            self.refresh_plan(&mut journal, None, false)?;
            self.revoke(&mut journal)?
        }
        Ok(())
    }
    fn adapter_call(&self, action: &str, prepared: Option<&Value>) -> Result<Value> {
        custodian::call(self, action, prepared)
    }
    fn adapter_call_raw(
        &self,
        action: &str,
        prepared: Option<&Value>,
        retained: Option<&BTreeMap<String, File>>,
        alias: Option<&Path>,
    ) -> Result<Value> {
        let _pin = verify_executable(&self.adapter)?;
        let mut payload = json!({"action":action,"chat":self.container_id,"directory":alias.map(Path::to_path_buf).unwrap_or(local_ai_host::shell_path(&self.project)?)});
        if let Some(role) = self.grant_role {
            payload["grant_role"] = json!(role.as_str());
        }
        if let Some(prepared) = prepared {
            payload["records"] = prepared["records"].clone();
        }
        let mut cmd = Command::new(&self.adapter.path);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let (mut child, job) = WindowsJob::spawn(&mut cmd)?;
        if let (Some(retained), Some(records)) = (retained, payload["records"].as_array_mut()) {
            for record in records {
                if let Some(file) = record["identity"].as_str().and_then(|id| retained.get(id)) {
                    record["retained_handle"] = json!(
                        local_ai_host::windows_security_handle::duplicate_to_child(file, &child)?
                    );
                }
            }
        }
        let mut input = child
            .stdin
            .take()
            .ok_or_else(|| invalid("Project adapter stdin unavailable"))?;
        let mut output = child
            .stdout
            .take()
            .ok_or_else(|| invalid("Project adapter stdout unavailable"))?;
        let bytes = serde_json::to_vec(&payload)?;
        if bytes.len() > MAX_GRANT_CONTROL_BYTES {
            job.terminate(Duration::from_secs(5))?;
            return Err(invalid("Project adapter request exceeds bound"));
        }
        let writer = thread::spawn(move || -> std::io::Result<()> {
            input.write_all(&bytes)?;
            input.write_all(b"\n")?;
            input.flush()
        });
        let reader = thread::spawn(move || -> std::io::Result<Vec<u8>> {
            let mut bytes = Vec::new();
            Read::by_ref(&mut output)
                .take(MAX_GRANT_CONTROL_BYTES as u64 + 1)
                .read_to_end(&mut bytes)?;
            Ok(bytes)
        });
        let started = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if started.elapsed() > Duration::from_secs(30) {
                job.terminate(Duration::from_secs(5))?;
                let _ = child.wait();
                return Err(invalid(
                    "Bounded project adapter timed out; retained grant intent requires reconciliation",
                ));
            }
            thread::sleep(Duration::from_millis(10));
        };
        job.terminate(Duration::from_secs(5))?;
        writer
            .join()
            .map_err(|_| invalid("Project adapter writer failed"))??;
        let bytes = reader
            .join()
            .map_err(|_| invalid("Project adapter reader failed"))??;
        if bytes.len() > MAX_GRANT_CONTROL_BYTES {
            return Err(invalid("Project adapter response exceeds bound"));
        }
        let value: Value = serde_json::from_slice(&bytes)?;
        write(
            &self.scope,
            &format!("adapter-{action}-last.json"),
            &json!({"adapter_sha256":self.adapter.sha256,"request_sha256":Sha256Digest::hash(&serde_json::to_vec(&payload)?),"success":status.success(),"response":value}),
            self.scope
                .path()
                .join(format!("adapter-{action}-last.json"))
                .exists(),
        )?;
        if !status.success() || value.get("error").is_some() {
            return Err(invalid(
                "The project grant adapter did not confirm its bounded ACL operation; retained intent requires reconciliation",
            ));
        }
        Ok(value)
    }
}
/// Bound to the actual desktop execution filesystem at assembly. No process,
/// model, global environment or model-supplied directory configures this hook.
pub struct ProjectAccessPublication {
    profile: WindowsProjectAccessProfile,
    project: PathBuf,
}
impl ProjectAccessPublication {
    pub fn new(profile: WindowsProjectAccessProfile, project: &Path) -> std::io::Result<Self> {
        Ok(Self {
            profile,
            project: project.canonicalize()?,
        })
    }
}
struct PublicationLocks {
    _locks: Vec<File>,
}
impl crate::filesystem::NativePublicationGuard for PublicationLocks {}
impl crate::filesystem::NativePublicationAccess for ProjectAccessPublication {
    fn before_publish(
        &self,
        staged: &Path,
        target: &Path,
        recovery: Option<&Path>,
    ) -> std::io::Result<Box<dyn crate::filesystem::NativePublicationGuard>> {
        let apply = || -> Result<PublicationLocks> {
            if !staged.starts_with(&self.project)
                || !target.starts_with(&self.project)
                || recovery.is_some_and(|path| !path.starts_with(&self.project))
            {
                return Err(WindowsProcessError::IdentityMismatch);
            }
            if !self.profile.state_root.exists() {
                return Ok(PublicationLocks { _locks: Vec::new() });
            }
            let base = Root::open(&self.profile.state_root)?;
            let mut paths = fs::read_dir(base.path())?
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<std::io::Result<Vec<_>>>()?;
            paths.sort();
            let mut locks = vec![lock(&base, "acl-authority.lock")?];
            for path in paths {
                let Some(name) = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .filter(|name| name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit()))
                else {
                    continue;
                };
                let scope = Root::open(&path)?;
                let gate = lock(&scope, "authority.lock")?;
                let Some((mut journal, _)) = read_grant_optional::<Journal>(&scope, "grant.json")? else {
                    continue;
                };
                if journal.project != self.project {
                    continue;
                }
                if journal.version != 1
                    || journal.adapter != self.profile.adapter
                    || journal.chat.len() != 32
                    || !journal.chat.bytes().all(|b| b.is_ascii_hexdigit())
                    || scope_name(
                        &journal.chat,
                        &journal.project,
                        journal.container_id.as_deref().unwrap_or(&journal.chat),
                        journal.grant_role,
                    )? != name
                {
                    return Err(WindowsProcessError::IdentityMismatch);
                }
                let container_id = journal
                    .container_id
                    .clone()
                    .unwrap_or_else(|| journal.chat.clone());
                let view = ProjectAccessLease {
                    scope,
                    adapter: journal.adapter.clone(),
                    chat: journal.chat.clone(),
                    project: journal.project.clone(),
                    key: String::new(),
                    job_name: String::new(),
                    _lease: gate.try_clone()?,
                    container_id,
                    grant_role: journal.grant_role,
                };
                view.reap(&mut journal)?;
                if journal.leases.is_empty() {
                    if journal.dirty {
                        view.refresh_plan(&mut journal, None, false)?;
                        view.revoke(&mut journal)?;
                    }
                    continue;
                }
                view.refresh_locked_for(&mut journal, Some((staged, target, recovery)))?;
                locks.push(gate); // held through the caller's atomic rename
            }
            Ok(PublicationLocks { _locks: locks })
        };
        apply().map(|guard|Box::new(guard) as Box<dyn crate::filesystem::NativePublicationGuard>)
            .map_err(|_|std::io::Error::other("Selected project access grants could not settle before file publication; the previous file remains unchanged and grant recovery evidence is retained"))
    }
}
