//! Full native foreground comparison adapter. Only mutable custody paths change;
//! selected model/cache/generation settings, tools and host authority are kept.
use super::super::OwnerApi;
use super::{
    NativeSkillComparisonExecutor, NativeSkillComparisonObservation, NativeSkillComparisonPins,
    NativeSkillComparisonPreparation, NativeSkillComparisonRun, NativeSkillComparisonRunState,
};
use crate::{
    native_chat_startup::{
        self, NativeChatStartupAgent, NativeChatStartupManifest, NativeStartupCommunication,
        NativeStartupMemory, NativeStartupSkills,
    },
    native_chat_worker::{NativeWorkerPhase, read_retained_status},
    native_runtime_profile::{NativeRuntimeManifest, NativeSupportingEvidence},
    owner_ui_registry::{
        ChatRecord, ChatTarget, NewChat, NewProject, OwnerUiRegistry, RecordState, SelectTarget,
    },
};
use local_ai_core::{ModelResponse, ModelTurnId, Sha256Digest};
use local_ai_host::{
    filesystem::{Root, file_state},
    private_fs,
};
use local_ai_memory::{MessageRole, MessageWindowAnchor, ReadOnlyMemoryView};
use local_ai_store::EvidenceStore;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

pub struct NativeForegroundSkillComparisonExecutor {
    source: Weak<OwnerApi>,
    manifest: NativeChatStartupManifest,
    runs: Mutex<BTreeMap<String, Arc<OwnerApi>>>,
}
impl Drop for NativeForegroundSkillComparisonExecutor {
    fn drop(&mut self) {
        if let Ok(runs) = self.runs.get_mut() {
            for owner in runs.values() {
                if let Some(ingress) = owner.chat_ingress() {
                    ingress.coordinator.shutdown();
                }
            }
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    source_chat: ChatRecord,
    startup: NativeChatStartupManifest,
    resources: BTreeMap<String, Sha256Digest>,
    original_runtime_sha256: Sha256Digest,
    original_recipe_sha256: Sha256Digest,
    profile_sha256: Sha256Digest,
    candidate_sha256: Sha256Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    effective_recipe: Option<NativeSupportingEvidence>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SourcePause {
    chat: ChatRecord,
    owns_pause: bool,
    phase: String,
    before: Option<crate::native_chat_coordinator::NativeChatControlToken>,
    after: Option<crate::native_chat_coordinator::NativeChatControlToken>,
    resume: Option<crate::native_chat_coordinator::NativeChatControlToken>,
    checkpoint_sha256: Option<Sha256Digest>,
    lease: Option<Value>,
    reason: Option<String>,
}
fn error(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}
fn invalid(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, s)
}

/// Submitted entries are retained delivery evidence, not undelivered owner
/// work. The bootstrap selector intentionally includes them and is unsuitable
/// for a safe-idle handoff predicate.
fn has_undelivered_owner_work(chat_root: &Path, chat_id: &str) -> io::Result<bool> {
    let path = chat_root.join("owner-prompts.sqlite");
    if !path.try_exists()? {
        return Ok(false);
    }
    let root = Root::open(chat_root).map_err(error)?;
    let (_, metadata) = root.open_read("owner-prompts.sqlite").map_err(error)?;
    if metadata.links != 1 || !private_fs::is_owner_private(&path)? {
        return Err(invalid("Source owner FIFO custody changed"));
    }
    let db = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(error)?;
    db.busy_timeout(Duration::from_secs(5)).map_err(error)?;
    db.query_row("SELECT EXISTS(SELECT 1 FROM prompts WHERE chat_id=? AND state IN ('queued','dispatching'))",[chat_id],|row|row.get(0)).map_err(error)
}
fn shared_budget_bytes(platform: &Path, host: &str) -> io::Result<Option<Vec<u8>>> {
    let path = platform.join("owner/thinking-budget.json");
    let validated = crate::native_thinking_policy::load_host_budget(platform, host)?;
    match validated {
        Some(budget) => {
            let bytes = read(&path, 4096)?;
            let reread: crate::native_thinking_policy::NativeHostThinkingBudget =
                serde_json::from_slice(&bytes)?;
            if reread != budget {
                return Err(invalid(
                    "The thinking budget changed while its comparison snapshot was read",
                ));
            }
            Ok(Some(bytes))
        }
        None => {
            if path.try_exists()? {
                return Err(invalid(
                    "The thinking budget appeared while its comparison snapshot was read",
                ));
            }
            Ok(None)
        }
    }
}
fn run_directory(run: &NativeSkillComparisonRun) -> io::Result<PathBuf> {
    let alias = run.isolation_alias.as_bytes();
    if alias.len() != 3
        || alias[0] != b'r'
        || !(b'0'..=b'3').contains(&alias[1])
        || !matches!(alias[2], b'r' | b'c')
    {
        return Err(invalid("Comparison run custody alias is not canonical"));
    }
    let legacy = run.root.join("runs").join(&run.chat_id);
    let compact = run.root.join("runs").join(&run.isolation_alias);
    if legacy.try_exists()? {
        if compact.try_exists()? {
            return Err(invalid("The comparison has two retained run custody roots"));
        }
        return Ok(legacy);
    }
    Ok(compact)
}
fn directory(path: &Path) -> io::Result<()> {
    if !path.exists() {
        private_fs::create_directory(path)?;
    }
    Root::open(path).map_err(error)?;
    if !local_ai_host::is_canonical_path(path)? || !private_fs::is_owner_private(path)? {
        return Err(invalid("Comparison state custody changed"));
    }
    Ok(())
}
fn json_new(path: &Path, value: &impl Serialize) -> io::Result<Sha256Digest> {
    let bytes = serde_json::to_vec_pretty(value)?;
    let mut file = private_fs::create_file(path, false)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    Ok(Sha256Digest::hash(&bytes))
}
fn json_replace(path: &Path, value: &impl Serialize) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    let parent = path
        .parent()
        .ok_or_else(|| invalid("Missing comparison journal parent"))?;
    #[cfg(windows)]
    {
        crate::private_state::atomic_pointer(
            &Root::open(parent).map_err(error)?,
            path.file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| invalid("Invalid comparison journal name"))?,
            &bytes,
        )?;
    }
    #[cfg(unix)]
    {
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        file.write_all(&bytes)?;
        file.as_file().sync_all()?;
        file.persist(path).map_err(|e| e.error)?;
        private_fs::sync_directory(parent)?;
    }
    Ok(())
}
fn read(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let root = Root::open(
        path.parent()
            .ok_or_else(|| invalid("Missing comparison parent"))?,
    )
    .map_err(error)?;
    let (mut file, state) = root
        .open_read(
            path.file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| invalid("Invalid comparison filename"))?,
        )
        .map_err(error)?;
    if state.size < 0 || state.size as u64 > limit || state.links != 1 {
        return Err(invalid("Comparison file bound/identity changed"));
    }
    let mut bytes = vec![];
    Read::by_ref(&mut file)
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(invalid("Comparison file exceeds its bound"));
    }
    Ok(bytes)
}
fn pinned(pin: &NativeSupportingEvidence) -> io::Result<Vec<u8>> {
    let bytes = read(&pin.path, 16 * 1024 * 1024)?;
    if Sha256Digest::hash(&bytes) != pin.sha256 {
        return Err(invalid("Accepted comparison profile artifact changed"));
    }
    Ok(bytes)
}
fn sqlite_file(path: &Path) -> io::Result<bool> {
    let parent = Root::open(
        path.parent()
            .ok_or_else(|| invalid("Missing SQLite parent"))?,
    )
    .map_err(error)?;
    let (mut file, _) = parent
        .open_read(
            path.file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| invalid("Invalid SQLite filename"))?,
        )
        .map_err(error)?;
    let mut magic = [0u8; 16];
    Ok(file.read(&mut magic)? == 16 && &magic == b"SQLite format 3\0")
}
fn digest_file(path: &Path) -> io::Result<Sha256Digest> {
    let root = Root::open(
        path.parent()
            .ok_or_else(|| invalid("Missing snapshot parent"))?,
    )
    .map_err(error)?;
    let (mut file, before) = root
        .open_read(
            path.file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| invalid("Invalid snapshot name"))?,
        )
        .map_err(error)?;
    let mut digest = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        digest.update(&buffer[..n]);
    }
    let after = file_state(&file)?;
    if before != after {
        return Err(invalid("Snapshot source changed during read"));
    }
    Ok(Sha256Digest::from_bytes(digest.finalize().into()))
}
pub(in crate::service::owner) fn tree_digest(path: &Path) -> io::Result<Sha256Digest> {
    let mut files = BTreeMap::new();
    fn visit(
        base: &Path,
        path: &Path,
        files: &mut BTreeMap<String, Sha256Digest>,
    ) -> io::Result<()> {
        Root::open(path).map_err(error)?;
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            let p = entry.path();
            let metadata = std::fs::symlink_metadata(&p)?;
            if metadata.is_symlink() {
                return Err(invalid(
                    "Snapshot links require explicit custody adaptation",
                ));
            }
            if metadata.is_dir() {
                visit(base, &p, files)?;
            } else if metadata.is_file() {
                files.insert(
                    p.strip_prefix(base)
                        .map_err(error)?
                        .to_string_lossy()
                        .replace('\\', "/"),
                    digest_file(&p)?,
                );
            } else {
                return Err(invalid("Snapshot contains unsupported filesystem objects"));
            }
        }
        Ok(())
    }
    visit(path, path, &mut files)?;
    Ok(Sha256Digest::hash(&serde_json::to_vec(&files)?))
}

/// SQLite backup reads a consistent transaction including WAL; sidecars are
/// never copied as ordinary files. All other files are identity-checked copies.
pub(in crate::service::owner) fn copy_tree(source: &Path, destination: &Path) -> io::Result<()> {
    copy_tree_mode(source, destination, true)
}
fn clone_frozen_tree(source: &Path, destination: &Path) -> io::Result<()> {
    copy_tree_mode(source, destination, false)
}
fn copy_tree_mode(source: &Path, destination: &Path, sqlite_backup: bool) -> io::Result<()> {
    Root::open(source).map_err(error)?;
    if destination.starts_with(source) {
        return Err(invalid(
            "Comparison snapshots must be outside the source project/resource tree",
        ));
    }
    directory(destination)?;
    for entry in std::fs::read_dir(source)? {
        let entry = entry?;
        let src = entry.path();
        let name = entry.file_name();
        let dst = destination.join(&name);
        let metadata = std::fs::symlink_metadata(&src)?;
        if metadata.is_symlink() {
            return Err(invalid("Snapshot source contains a filesystem link"));
        }
        if metadata.is_dir() {
            copy_tree_mode(&src, &dst, sqlite_backup)?;
            continue;
        }
        if !metadata.is_file() {
            return Err(invalid("Snapshot source is not a regular file"));
        }
        let name = name
            .to_str()
            .ok_or_else(|| invalid("Snapshot name is not Unicode"))?;
        let mut sidecar = false;
        for suffix in ["-wal", "-shm", "-journal"] {
            if let Some(base) = name.strip_suffix(suffix) {
                let database = source.join(base);
                if database.is_file() && sqlite_file(&database)? {
                    sidecar = true;
                    break;
                }
            }
        }
        if sidecar && sqlite_backup {
            continue;
        }
        let root = Root::open(source).map_err(error)?;
        let (mut input, before) = root.open_read(name).map_err(error)?;
        let mut header = [0u8; 16];
        let count = input.read(&mut header)?;
        drop(input);
        if sqlite_backup && count == 16 && &header == b"SQLite format 3\0" {
            let source_db = Connection::open_with_flags(
                &src,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(error)?;
            source_db
                .busy_timeout(Duration::from_secs(5))
                .map_err(error)?;
            let target = private_fs::create_file(&dst, false)?;
            drop(target);
            let mut target_db = Connection::open(&dst).map_err(error)?;
            let backup =
                rusqlite::backup::Backup::new(&source_db, &mut target_db).map_err(error)?;
            backup
                .run_to_completion(128, Duration::from_millis(10), None)
                .map_err(error)?;
            drop(backup);
            drop(target_db);
        } else {
            let (mut input, current) = root.open_read(name).map_err(error)?;
            if before != current {
                return Err(invalid("Snapshot source changed before copy"));
            }
            let mut output = private_fs::create_file(&dst, false)?;
            io::copy(&mut input, &mut output)?;
            output.sync_all()?;
            if file_state(&input)? != before {
                return Err(invalid("Snapshot source changed during copy"));
            }
        }
    }
    private_fs::sync_directory(destination)
}

impl NativeForegroundSkillComparisonExecutor {
    fn source_recipe(
        &self,
        agent: &NativeChatStartupAgent,
    ) -> io::Result<Option<NativeSupportingEvidence>> {
        self.source
            .upgrade()
            .ok_or_else(|| invalid("Owner platform closed"))?
            .chat_ingress()
            .ok_or_else(|| invalid("Source native startup unavailable"))?
            .coordinator
            .effective_runtime_recipe(&agent.agent_id, agent.inference_recipe.sha256)
    }
    pub(in crate::service) fn new(
        source: &Arc<OwnerApi>,
        manifest: NativeChatStartupManifest,
    ) -> io::Result<Arc<Self>> {
        if manifest.execution_host_id != source.host_id
            || manifest.platform_config.state.directory != source.platform_root
        {
            return Err(invalid(
                "Comparison startup belongs to another native owner platform",
            ));
        }
        let roster = source
            .runtime_roster()
            .ok_or_else(|| invalid("Verified native startup roster unavailable"))?;
        if manifest.agents.iter().any(|agent| {
            roster
                .agents
                .get(&agent.agent_id)
                .is_none_or(|a| serde_json::to_value(a).ok() != serde_json::to_value(agent).ok())
        }) {
            return Err(invalid(
                "Comparison startup differs from the accepted native roster",
            ));
        }
        Ok(Arc::new(Self {
            source: Arc::downgrade(source),
            manifest,
            runs: Mutex::new(BTreeMap::new()),
        }))
    }
    fn source_chat(&self, id: &str) -> io::Result<ChatRecord> {
        let source = self
            .source
            .upgrade()
            .ok_or_else(|| invalid("Owner platform closed"))?;
        let registry = source
            .registry
            .lock()
            .map_err(|_| invalid("Owner registry unavailable"))?;
        let chat = registry.chat(id).map_err(error)?;
        if chat.state == RecordState::Deleted || chat.host_id != self.manifest.execution_host_id {
            return Err(invalid(
                "Source comparison chat is retired or belongs to another host",
            ));
        }
        Ok(chat)
    }
    fn snapshot(&self, root: &Path) -> io::Result<Snapshot> {
        Ok(serde_json::from_slice(&read(
            &root.join("snapshot.json"),
            8 * 1024 * 1024,
        )?)?)
    }
    fn source_boundary(&self, chat: &ChatRecord) -> io::Result<Value> {
        let source = self
            .source
            .upgrade()
            .ok_or_else(|| invalid("Owner platform closed"))?;
        let ingress = source
            .chat_ingress()
            .ok_or_else(|| invalid("Source foreground unavailable"))?;
        let state = ingress.coordinator.snapshot(chat)?;
        let root = source
            .registry
            .lock()
            .map_err(|_| invalid("Source registry unavailable"))?
            .chat_resource_root(&chat.id)
            .map_err(error)?;
        let core = root.join("core");
        let retained = if core.exists() {
            let evidence = EvidenceStore::open_existing(core.join("evidence"), 64 * 1024 * 1024)
                .map_err(error)?;
            read_retained_status(&root, &evidence, chat).map_err(error)?
        } else {
            None
        };
        let worker = state
            .as_ref()
            .and_then(|s| s.worker.as_ref())
            .or(retained.as_ref());
        if worker.is_some_and(|worker| {
            worker.error.is_some()
                || !matches!(
                    worker.phase,
                    NativeWorkerPhase::WaitingOwner
                        | NativeWorkerPhase::Stopped
                        | NativeWorkerPhase::GoalTerminal
                        | NativeWorkerPhase::ReconfigureReady
                )
                || worker
                    .checkpoint
                    .as_ref()
                    .is_none_or(|cp| !cp.checkpoint.open_external_handles.is_empty())
        }) || (core.exists() || chat.core_binding.is_some()) && worker.is_none()
        {
            return Err(invalid(
                "Reconcile the source's retained inference/tool effects before freezing comparison resources",
            ));
        }
        if has_undelivered_owner_work(&root, &chat.id)? {
            return Err(invalid(
                "Source owner work is pending; no comparison snapshot or pause was accepted",
            ));
        }
        if let Some(state) = &state {
            let live = state.thread.as_ref().is_some_and(|t| {
                matches!(
                    t.thread_state,
                    crate::native_chat_dispatch::ThreadState::Starting
                        | crate::native_chat_dispatch::ThreadState::Running
                )
            });
            if state.preparing
                || state.retired
                || live
                    && state.worker.as_ref().is_none_or(|w| {
                        w.phase != NativeWorkerPhase::WaitingOwner
                            || w.error.is_some()
                            || w.checkpoint
                                .as_ref()
                                .is_none_or(|cp| !cp.checkpoint.open_external_handles.is_empty())
                    })
            {
                return Err(invalid(
                    "Source work is active or ambiguous; no comparison snapshot or pause was accepted",
                ));
            }
        }
        Ok(
            json!({"chat_revision":self.source_chat(&chat.id)?.revision,"control":ingress.coordinator.control_token(chat)?,"checkpoint":state.as_ref().and_then(|s|s.worker.as_ref()).and_then(|w|w.checkpoint.as_ref()).map(|cp|cp.checkpoint.integrity_sha256),"shared_thinking_budget_sha256":shared_budget_bytes(&source.platform_root,&source.host_id)?.as_deref().map(Sha256Digest::hash),"effective_recipe":self.source_recipe(self.manifest.agents.iter().find(|a|a.agent_id==chat.agent_id).ok_or_else(||invalid("Source runtime agent unavailable"))?)?}),
        )
    }

    fn ensure_source_paused(&self, root: &Path) -> io::Result<bool> {
        let snapshot = self.snapshot(root)?;
        let source = self
            .source
            .upgrade()
            .ok_or_else(|| invalid("Owner platform closed"))?;
        let _gate = source
            .ingress_gate
            .lock()
            .map_err(|_| invalid("Source chat lifecycle unavailable"))?;
        source.refresh_worker_projection(&snapshot.source_chat.id)?;
        let chat = self.source_chat(&snapshot.source_chat.id)?;
        let ingress = source
            .chat_ingress()
            .ok_or_else(|| invalid("Source full native foreground is unavailable"))?;
        let path = root.join("source-pause.json");
        if path.exists() {
            let pause: SourcePause = serde_json::from_slice(&read(&path, 1024 * 1024)?)?;
            if !pause.owns_pause {
                if chat != pause.chat || ingress.coordinator.control_token(&chat)? != pause.after {
                    return Err(invalid(
                        "Owner controls changed the initially stopped source; no comparison-owned pause was applied",
                    ));
                }
                return Ok(true);
            }
            if pause.phase != "stop_requested" {
                return Err(invalid(
                    "Reconcile the retained source pause/resume intent before continuing the comparison",
                ));
            }
            if chat.revision != pause.chat.revision
                || chat != pause.chat
                || ingress.coordinator.control_token(&chat)? != pause.after
            {
                return Err(invalid(
                    "Owner controls changed after the comparison-owned source pause",
                ));
            }
            let Some(state) = ingress.coordinator.snapshot(&chat)? else {
                return Err(invalid(
                    "Source pause belongs to a previous native backend; manual reconciliation is required",
                ));
            };
            let live = state.thread.as_ref().is_some_and(|t| {
                matches!(
                    t.thread_state,
                    crate::native_chat_dispatch::ThreadState::Starting
                        | crate::native_chat_dispatch::ThreadState::Running
                )
            });
            if live || state.preparing {
                return Ok(false);
            }
            if state.worker.as_ref().is_none_or(|s| {
                s.phase != NativeWorkerPhase::Stopped
                    || s.error.is_some()
                    || s.checkpoint
                        .as_ref()
                        .is_none_or(|cp| !cp.checkpoint.open_external_handles.is_empty())
            }) {
                return Err(invalid(
                    "Source pause has not safely settled its exact worker lease/checkpoint",
                ));
            }
            return Ok(true);
        }
        if chat.state != RecordState::Active {
            return Err(invalid(
                "Restore the source chat before comparing its skill",
            ));
        }
        // A previously unopened or stopped source is safe only when its retained
        // Core and owner FIFO are independently settled too.
        self.source_boundary(&chat)?;
        let state = ingress.coordinator.snapshot(&chat)?;
        let live = state
            .as_ref()
            .and_then(|s| s.thread.as_ref())
            .is_some_and(|t| {
                matches!(
                    t.thread_state,
                    crate::native_chat_dispatch::ThreadState::Starting
                        | crate::native_chat_dispatch::ThreadState::Running
                )
            });
        if !live && state.as_ref().is_none_or(|s| !s.preparing) {
            let token = ingress.coordinator.control_token(&chat)?;
            json_new(&path,&SourcePause {chat,owns_pause:false,phase:"not_owned".into(),before:token.clone(),after:token,resume:None,checkpoint_sha256:None,lease:None,reason:Some("The source worker was already stopped or unopened; the comparison will not resume it".into())})?;
            return Ok(true);
        }
        let state = state.ok_or_else(|| invalid("Source worker state is ambiguous"))?;
        let worker = state
            .worker
            .as_ref()
            .ok_or_else(|| invalid("Source worker is still preparing; no pause was requested"))?;
        if state.preparing
            || state.stop_requested
            || state.retired
            || worker.phase != NativeWorkerPhase::WaitingOwner
            || worker.error.is_some()
            || worker
                .checkpoint
                .as_ref()
                .is_none_or(|cp| !cp.checkpoint.open_external_handles.is_empty())
        {
            return Err(invalid(
                "The source worker is active or needs reconciliation; no pause was requested",
            ));
        }
        let chat_root = source
            .registry
            .lock()
            .map_err(|_| invalid("Source registry unavailable"))?
            .chat_resource_root(&chat.id)
            .map_err(error)?;
        if has_undelivered_owner_work(&chat_root, &chat.id)? {
            return Err(invalid(
                "The source chat has pending owner work; no pause was requested",
            ));
        }
        let before = ingress
            .coordinator
            .control_token(&chat)?
            .ok_or_else(|| invalid("Source worker control identity missing"))?;
        let mut pause = SourcePause {
            chat: chat.clone(),
            owns_pause: true,
            phase: "pause_intent".into(),
            before: Some(before),
            after: None,
            resume: None,
            checkpoint_sha256: worker
                .checkpoint
                .as_ref()
                .map(|cp| cp.checkpoint.integrity_sha256),
            lease: worker
                .agent_lease
                .as_ref()
                .map(serde_json::to_value)
                .transpose()?,
            reason: None,
        };
        json_new(&path, &pause)?; // durable authority precedes the reversible stop
        ingress.coordinator.stop(&chat)?;
        pause.after = ingress.coordinator.control_token(&chat)?;
        pause.phase = "stop_requested".into();
        json_replace(&path, &pause)?;
        Ok(false)
    }

    fn settle_source_pause(&self, root: &Path) -> io::Result<Value> {
        let path = root.join("source-pause.json");
        if !path.exists() {
            return Ok(json!({"resumed":false,"reason":"The comparison did not pause its source"}));
        }
        let mut pause: SourcePause = serde_json::from_slice(&read(&path, 1024 * 1024)?)?;
        if !pause.owns_pause {
            return Ok(json!({"resumed":false,"reason":pause.reason}));
        }
        if pause.phase == "resumed" {
            return Ok(json!({"resumed":true,"source_chat_id":pause.chat.id}));
        }
        let source = self
            .source
            .upgrade()
            .ok_or_else(|| invalid("Owner platform closed"))?;
        let launch = {
            let _gate = source
                .ingress_gate
                .lock()
                .map_err(|_| invalid("Source lifecycle unavailable"))?;
            let registry = source
                .registry
                .lock()
                .map_err(|_| invalid("Source registry unavailable"))?;
            let current = registry.chat(&pause.chat.id).map_err(error)?;
            let chat_root = registry.chat_resource_root(&current.id).map_err(error)?;
            drop(registry);
            let ingress = source
                .chat_ingress()
                .ok_or_else(|| invalid("Source native foreground unavailable"))?;
            if current.state != RecordState::Active || current != pause.chat {
                pause.phase = "superseded".into();
                pause.reason =
                    Some("The owner changed or retired the source chat; it was not resumed".into());
                json_replace(&path, &pause)?;
                return Ok(json!({"resumed":false,"reason":pause.reason}));
            }
            let token = ingress.coordinator.control_token(&current)?;
            if pause.phase == "resume_requested" {
                let live = ingress
                    .coordinator
                    .snapshot(&current)?
                    .and_then(|s| s.thread)
                    .is_some_and(|t| {
                        matches!(
                            t.thread_state,
                            crate::native_chat_dispatch::ThreadState::Starting
                                | crate::native_chat_dispatch::ThreadState::Running
                        )
                    });
                if token == pause.resume && live {
                    pause.phase = "resumed".into();
                    json_replace(&path, &pause)?;
                    return Ok(json!({"resumed":true,"source_chat_id":current.id}));
                }
                pause.phase = "superseded".into();
                pause.reason=Some("The previous source resume is ambiguous or was superseded; it was not replayed".into());
                json_replace(&path, &pause)?;
                return Ok(json!({"resumed":false,"reason":pause.reason}));
            }
            if pause.phase != "stop_requested" || token != pause.after {
                pause.phase = "superseded".into();
                pause.reason=Some("Later owner controls or a restarted backend superseded the comparison pause; the source remains under owner control".into());
                json_replace(&path, &pause)?;
                return Ok(json!({"resumed":false,"reason":pause.reason}));
            }
            if has_undelivered_owner_work(&chat_root, &current.id)? {
                pause.phase = "superseded".into();
                pause.reason=Some("The owner added work while comparisons ran; the source was not resumed automatically".into());
                json_replace(&path, &pause)?;
                return Ok(json!({"resumed":false,"reason":pause.reason}));
            }
            let state = ingress
                .coordinator
                .snapshot(&current)?
                .ok_or_else(|| invalid("Source backend changed after pause"))?;
            if state.preparing
                || state.thread.as_ref().is_some_and(|t| {
                    matches!(
                        t.thread_state,
                        crate::native_chat_dispatch::ThreadState::Starting
                            | crate::native_chat_dispatch::ThreadState::Running
                    )
                })
                || state.worker.as_ref().is_none_or(|w| {
                    w.phase != NativeWorkerPhase::Stopped
                        || w.error.is_some()
                        || w.checkpoint
                            .as_ref()
                            .is_none_or(|cp| !cp.checkpoint.open_external_handles.is_empty())
                })
            {
                return Err(invalid(
                    "Source worker no longer has the exact safely stopped checkpoint",
                ));
            }
            let ticket = ingress.coordinator.reserve_start_if_unchanged(
                &current,
                pause
                    .after
                    .as_ref()
                    .ok_or_else(|| invalid("Source pause token missing"))?,
            )?;
            pause.phase = "resume_requested".into();
            pause.resume = ingress.coordinator.control_token(&current)?;
            json_replace(&path, &pause)?;
            (ingress, current, chat_root, ticket)
        };
        let (ingress, chat, chat_root, ticket) = launch;
        let queue = chat_root.join("owner-prompts.sqlite");
        let request = crate::native_chat_coordinator::NativeChatWorkerStartRequest {
            chat: chat.clone(),
            first_message: None,
            initial_request_id: None,
            queue_database: queue.clone(),
        };
        ingress
            .coordinator
            .prepare_owner_start(&ticket, &request, false)?;
        ingress
            .coordinator
            .start_reserved(ticket, &chat, None, None, queue)?;
        pause.phase = "resumed".into();
        json_replace(&path, &pause)?;
        Ok(json!({"resumed":true,"source_chat_id":chat.id}))
    }

    fn run_owner(&self, run: &NativeSkillComparisonRun) -> io::Result<Arc<OwnerApi>> {
        let snapshot = self.snapshot(&run.root)?;
        let run_root = run_directory(run)?;
        if let Some(owner) = self
            .runs
            .lock()
            .map_err(|_| invalid("Comparison workers unavailable"))?
            .get(&run.chat_id)
            .cloned()
        {
            let bytes = read(&run_root.join("startup.json"), 8 * 1024 * 1024)?;
            let manifest: NativeChatStartupManifest = serde_json::from_slice(&bytes)?;
            self.verify_run_startup(&manifest, &snapshot, run, &run_root)?;
            let selected = owner
                .chat_ingress()
                .ok_or_else(|| invalid("Comparison foreground unavailable"))?
                .coordinator
                .effective_runtime_recipe(&run.agent.agent_id, run.agent.inference_recipe.sha256)?;
            if serde_json::to_value(selected)? != serde_json::to_value(&snapshot.effective_recipe)?
            {
                return Err(invalid(
                    "The isolated comparison runtime generation changed",
                ));
            }
            return Ok(owner);
        }
        if run_root.exists() && !run_root.join("startup.json").exists() {
            preserve_unstarted_preparation(&run_root, snapshot.source_chat.conversation_id)?;
        }
        if !run_root.exists() {
            self.materialize(&snapshot, run, &run_root)?;
        }
        let startup_bytes = read(&run_root.join("startup.json"), 8 * 1024 * 1024)?;
        let manifest: NativeChatStartupManifest = serde_json::from_slice(&startup_bytes)?;
        self.verify_run_startup(&manifest, &snapshot, run, &run_root)?;
        let platform = run_root.join("platform");
        let control = run_root.join("control");
        let registry = OwnerUiRegistry::open(
            &control.join("owner-ui"),
            &platform,
            &manifest.execution_host_id,
        )
        .map_err(error)?;
        let owner = Arc::new(OwnerApi::new(
            registry,
            manifest.execution_host_id.clone(),
            platform.clone(),
            control,
        ));
        let ingress = native_chat_startup::load_native_chat_startup(
            &NativeSupportingEvidence {
                path: run_root.join("startup.json"),
                sha256: Sha256Digest::hash(&startup_bytes),
            },
            &platform,
            &manifest.execution_host_id,
        )?;
        if let Some(recipe) = &snapshot.effective_recipe {
            ingress.coordinator.install_runtime_recipe(
                &run.agent.agent_id,
                run.agent.inference_recipe.sha256,
                recipe,
            )?;
        }
        owner.attach_chat_ingress(ingress)?;
        let mut runs = self
            .runs
            .lock()
            .map_err(|_| invalid("Comparison workers unavailable"))?;
        Ok(runs
            .entry(run.chat_id.clone())
            .or_insert_with(|| owner.clone())
            .clone())
    }

    fn materialize(
        &self,
        snapshot: &Snapshot,
        run: &NativeSkillComparisonRun,
        root: &Path,
    ) -> io::Result<()> {
        let parent = root
            .parent()
            .ok_or_else(|| invalid("Missing comparison run parent"))?;
        directory(parent)?;
        directory(root)?;
        let resources = root.join("resources");
        clone_frozen_tree(&run.root.join("resources"), &resources)?;
        let project = resources.join("project");
        let platform = root.join("platform");
        let control = root.join("control");
        directory(&platform)?;
        clone_frozen_tree(&resources.join("owner-settings"), &platform.join("owner"))?;
        directory(&control)?;
        directory(&control.join("owner-ui"))?;
        let mut manifest = snapshot.startup.clone();
        manifest.platform_config.state.directory = platform.clone();
        manifest.defaults.general_working_directory = project.clone();
        manifest.defaults.initial_agent_id = run.agent.agent_id.clone();
        manifest.defaults.initial_model = run.agent.model.clone();
        manifest.defaults.connection_id = run
            .agent
            .connection_id
            .clone()
            .unwrap_or_else(|| manifest.defaults.connection_id.clone());
        if let Some(preferences) = &snapshot.source_chat.preferences {
            if let Some(access) = preferences.access {
                manifest.defaults.access = access;
            }
            if let Some(thinking) = preferences.thinking_effort {
                manifest.defaults.thinking = thinking;
            }
        }
        let mut agent = run.agent.clone();
        if let NativeStartupMemory::Selected { root, .. } = &mut agent.resources.memory {
            *root = resources.join("memory");
        }
        if let NativeStartupSkills::Selected {
            library,
            published,
            alias_root,
            ..
        } = &mut agent.resources.skills
        {
            *library = resources.join("library");
            *published = resources.join("published");
            *alias_root = resources.join("aliases");
        }
        if !matches!(
            agent.resources.communication,
            NativeStartupCommunication::Disabled
        ) {
            let scopes = match &agent.resources.communication {
                NativeStartupCommunication::Registered { scopes, .. }
                | NativeStartupCommunication::OwnerRouted { scopes } => scopes.clone(),
                _ => unreachable!(),
            };
            agent.resources.communication = NativeStartupCommunication::Registered {
                database: resources.join("communication/mail.sqlite"),
                scopes,
            };
        }
        let mut runtime: NativeRuntimeManifest =
            serde_json::from_slice(&pinned(&agent.runtime_manifest)?)?;
        let staging = root.join("tool-staging");
        directory(&staging)?;
        for name in ["download", "import", "browser-state", "browser-download"] {
            directory(&staging.join(name))?;
        }
        runtime.tools.download.quarantine_root = staging.join("download");
        runtime.tools.artifact_import.quarantine_root = staging.join("import");
        runtime.tools.browser_process.runtime_state_root = staging.join("browser-state");
        runtime.tools.browser_process.download_staging_root = staging.join("browser-download");
        runtime.tools.browser.download_staging_root = staging.join("browser-download");
        let runtime_path = root.join("runtime.json");
        let runtime_sha = json_new(&runtime_path, &runtime)?;
        agent.runtime_manifest = NativeSupportingEvidence {
            path: runtime_path,
            sha256: runtime_sha,
        };
        manifest.agents = vec![agent];
        let mut registry = OwnerUiRegistry::open(
            &control.join("owner-ui"),
            &platform,
            &manifest.execution_host_id,
        )
        .map_err(error)?;
        let target = match &snapshot.source_chat.target {
            ChatTarget::Project {
                project_id,
                source_project_id,
                ..
            } => {
                registry
                    .create_project(NewProject {
                        id: project_id.clone(),
                        name: "Skill comparison fixture".into(),
                        host_id: manifest.execution_host_id.clone(),
                        root: project,
                        source_project_id: Some(*source_project_id),
                    })
                    .map_err(error)?;
                SelectTarget::Project(project_id.clone())
            }
            ChatTarget::General { index_id, .. } => SelectTarget::ExistingGeneral {
                working_directory: project,
                index_id: *index_id,
            },
        };
        let chat = registry
            .create_chat(NewChat {
                id: run.chat_id.clone(),
                name: format!("{} · evaluation", run.name),
                host_id: manifest.execution_host_id.clone(),
                agent_id: run.agent.agent_id.clone(),
                target,
                conversation_id: Some(snapshot.source_chat.conversation_id),
                model: Some(run.agent.model.clone()),
                created_ms: jiff::Timestamp::now().as_millisecond(),
            })
            .map_err(error)?;
        if let Some(preferences) = &snapshot.source_chat.preferences {
            registry
                .set_chat_preferences(&chat.id, chat.revision, Some(preferences.clone()))
                .map_err(error)?;
        }
        crate::service::owner::chat_control::prepare_chat_root(
            &platform,
            &registry.chat_resource_root(&chat.id).map_err(error)?,
        )?;
        clone_frozen_tree(
            &run.root.join("skill-drafts"),
            &registry
                .chat_resource_root(&chat.id)
                .map_err(error)?
                .join("skill-drafts"),
        )?;
        // Retain both accepted source and derived custody manifests. The model,
        // quantization, tokenizer, budgets, cache, sampling and recipe are intact.
        json_new(
            &root.join("custody-adaptation.json"),
            &json!({"source_runtime_sha256":snapshot.original_runtime_sha256,"derived_runtime_sha256":runtime_sha,"source_recipe_sha256":snapshot.original_recipe_sha256,"source_conversation_id":snapshot.source_chat.conversation_id,"resource_snapshot_sha256":run.pins.snapshot_sha256,"changed_fields":["private state/project/resource roots","browser/download/import staging roots","owner-routed mail custody resolved to its copied registered database"]}),
        )?;
        // Last preparation marker. No native factory/foreground is opened until
        // this full manifest and the adaptation receipt have been retained.
        json_new(&root.join("startup.json"), &manifest)?;
        Ok(())
    }

    fn verify_run_startup(
        &self,
        manifest: &NativeChatStartupManifest,
        snapshot: &Snapshot,
        run: &NativeSkillComparisonRun,
        root: &Path,
    ) -> io::Result<()> {
        let frozen_budget = run
            .root
            .join("resources/owner-settings/thinking-budget.json");
        let expected_budget = if frozen_budget.try_exists()? {
            Some(read(&frozen_budget, 64 * 1024)?)
        } else {
            None
        };
        if shared_budget_bytes(&root.join("platform"), &manifest.execution_host_id)?
            != expected_budget
        {
            return Err(invalid(
                "The comparison's effective shared thinking budget changed",
            ));
        }
        if manifest.agents.len() != 1
            || manifest.execution_host_id != snapshot.startup.execution_host_id
            || manifest.platform_config.state.directory != root.join("platform")
            || manifest.defaults.general_working_directory != root.join("resources/project")
        {
            return Err(invalid("Isolated comparison startup custody changed"));
        }
        let mut agent = manifest.agents[0].clone();
        let derived = agent.runtime_manifest.clone();
        agent.runtime_manifest = run.agent.runtime_manifest.clone();
        match (&mut agent.resources.memory, &run.agent.resources.memory) {
            (NativeStartupMemory::Disabled, NativeStartupMemory::Disabled) => (),
            (
                NativeStartupMemory::Selected { root, .. },
                NativeStartupMemory::Selected { root: original, .. },
            ) => *root = original.clone(),
            _ => return Err(invalid("Comparison memory capability selection changed")),
        }
        match (&mut agent.resources.skills, &run.agent.resources.skills) {
            (NativeStartupSkills::Disabled, NativeStartupSkills::Disabled) => (),
            (
                NativeStartupSkills::Selected {
                    library,
                    published,
                    alias_root,
                    ..
                },
                NativeStartupSkills::Selected {
                    library: original,
                    published: original_published,
                    alias_root: original_alias,
                    ..
                },
            ) => {
                *library = original.clone();
                *published = original_published.clone();
                *alias_root = original_alias.clone();
            }
            _ => return Err(invalid("Comparison skill capability selection changed")),
        }
        match (
            &agent.resources.communication,
            &run.agent.resources.communication,
        ) {
            (NativeStartupCommunication::Disabled, NativeStartupCommunication::Disabled) => (),
            (
                NativeStartupCommunication::Registered { scopes, .. },
                NativeStartupCommunication::Registered {
                    scopes: original, ..
                }
                | NativeStartupCommunication::OwnerRouted { scopes: original },
            ) if serde_json::to_value(scopes)? == serde_json::to_value(original)? => (),
            _ => return Err(invalid("Comparison communication capability/scope changed")),
        }
        agent.resources.communication = run.agent.resources.communication.clone();
        if serde_json::to_value(&agent)? != serde_json::to_value(&run.agent)? {
            return Err(invalid(
                "Isolated comparison altered accepted model, tools or support services",
            ));
        }
        let actual = &manifest.agents[0].resources;
        if let NativeStartupMemory::Selected { root: memory, .. } = &actual.memory {
            if memory != &root.join("resources/memory") {
                return Err(invalid("Comparison memory is not isolated"));
            }
        }
        if let NativeStartupSkills::Selected {
            library,
            published,
            alias_root,
            ..
        } = &actual.skills
        {
            if library != &root.join("resources/library")
                || published != &root.join("resources/published")
                || alias_root != &root.join("resources/aliases")
            {
                return Err(invalid("Comparison catalogs are not isolated"));
            }
        }
        if let NativeStartupCommunication::Registered { database, .. } = &actual.communication {
            if database != &root.join("resources/communication/mail.sqlite") {
                return Err(invalid("Comparison mail is not isolated"));
            }
        }
        let original: NativeRuntimeManifest =
            serde_json::from_slice(&pinned(&run.agent.runtime_manifest)?)?;
        let mut runtime: NativeRuntimeManifest = serde_json::from_slice(&pinned(&derived)?)?;
        if runtime.tools.download.quarantine_root != root.join("tool-staging/download")
            || runtime.tools.artifact_import.quarantine_root != root.join("tool-staging/import")
            || runtime.tools.browser_process.runtime_state_root
                != root.join("tool-staging/browser-state")
            || runtime.tools.browser_process.download_staging_root
                != root.join("tool-staging/browser-download")
            || runtime.tools.browser.download_staging_root
                != root.join("tool-staging/browser-download")
        {
            return Err(invalid("Comparison tool staging is not isolated"));
        }
        runtime.tools.download.quarantine_root = original.tools.download.quarantine_root.clone();
        runtime.tools.artifact_import.quarantine_root =
            original.tools.artifact_import.quarantine_root.clone();
        runtime.tools.browser_process.runtime_state_root =
            original.tools.browser_process.runtime_state_root.clone();
        runtime.tools.browser_process.download_staging_root =
            original.tools.browser_process.download_staging_root.clone();
        runtime.tools.browser.download_staging_root =
            original.tools.browser.download_staging_root.clone();
        if serde_json::to_value(runtime)? != serde_json::to_value(original)? {
            return Err(invalid(
                "Derived comparison runtime changed fields beyond retained custody adaptation",
            ));
        }
        let mut config = manifest.platform_config.clone();
        config.state.directory = snapshot.startup.platform_config.state.directory.clone();
        if serde_json::to_value(config)? != serde_json::to_value(&snapshot.startup.platform_config)?
        {
            return Err(invalid("Comparison Core settings changed"));
        }
        let mut defaults = snapshot.startup.defaults.clone();
        defaults.general_working_directory = root.join("resources/project");
        defaults.initial_agent_id = run.agent.agent_id.clone();
        defaults.initial_model = run.agent.model.clone();
        defaults.connection_id = run
            .agent
            .connection_id
            .clone()
            .unwrap_or_else(|| defaults.connection_id.clone());
        if let Some(preferences) = &snapshot.source_chat.preferences {
            if let Some(access) = preferences.access {
                defaults.access = access;
            }
            if let Some(thinking) = preferences.thinking_effort {
                defaults.thinking = thinking;
            }
        }
        if serde_json::to_value(&manifest.defaults)? != serde_json::to_value(defaults)?
            || serde_json::to_value(manifest.scope)?
                != serde_json::to_value(snapshot.startup.scope)?
        {
            return Err(invalid(
                "Comparison owner settings or production scope changed",
            ));
        }
        Ok(())
    }
}

fn preserve_unstarted_preparation(
    root: &Path,
    conversation: local_ai_core::ConversationId,
) -> io::Result<()> {
    let chats = root
        .join("platform/tool-runtime/chats")
        .join(conversation.to_string());
    if chats.join("core").exists() || chats.join("owner-prompts.sqlite").exists() {
        return Err(invalid(
            "Incomplete preparation contains accepted task state; reconcile its retained effects",
        ));
    }
    let parent = root
        .parent()
        .ok_or_else(|| invalid("Missing comparison runs root"))?;
    Root::open(parent).map_err(error)?;
    Root::open(root).map_err(error)?;
    if !local_ai_host::is_canonical_path(root)? || !root.is_absolute() {
        return Err(invalid("Partial preparation custody changed"));
    }
    let target = parent.join(format!("partial-{}", uuid::Uuid::now_v7()));
    if target.parent() != Some(parent) || !target.starts_with(parent) {
        return Err(invalid(
            "Partial preparation retention escaped comparison custody",
        ));
    }
    std::fs::rename(root, &target)?;
    private_fs::sync_directory(parent)
}

impl NativeSkillComparisonExecutor for NativeForegroundSkillComparisonExecutor {
    fn prepare(
        &self,
        request: &NativeSkillComparisonPreparation,
    ) -> io::Result<NativeSkillComparisonPins> {
        let chat = self.source_chat(&request.source_chat_id)?;
        if chat.agent_id != request.agent.agent_id
            || chat.model.as_ref() != Some(&request.agent.model)
        {
            return Err(invalid("Comparison source agent/model changed"));
        }
        let boundary = self.source_boundary(&chat)?;
        let resources = request.root.join("resources");
        directory(&resources)?;
        let owner_settings = resources.join("owner-settings");
        directory(&owner_settings)?;
        let shared_budget = shared_budget_bytes(
            &self.manifest.platform_config.state.directory,
            &self.manifest.execution_host_id,
        )?;
        if let Some(bytes) = &shared_budget {
            let mut file =
                private_fs::create_file(&owner_settings.join("thinking-budget.json"), false)?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        copy_tree(chat.target.root(), &resources.join("project"))?;
        copy_tree(&request.base, &resources.join("library"))?;
        copy_tree(&request.published, &resources.join("published"))?;
        if let NativeStartupMemory::Selected { root, .. } = &request.agent.resources.memory {
            copy_tree(root, &resources.join("memory"))?;
        }
        if let NativeStartupSkills::Selected { alias_root, .. } = &request.agent.resources.skills {
            copy_tree(alias_root, &resources.join("aliases"))?;
        }
        let communication = match &request.agent.resources.communication {
            NativeStartupCommunication::Disabled => None,
            NativeStartupCommunication::Registered { database, .. } => Some(database.clone()),
            NativeStartupCommunication::OwnerRouted { .. } => {
                let source = self
                    .source
                    .upgrade()
                    .ok_or_else(|| invalid("Owner platform closed"))?;
                Some(
                    crate::native_communication_enrollment::retained_native_communication_route(
                        &source.platform_root,
                        &chat,
                    )?
                    .ok_or_else(|| invalid("Source chat mail enrollment is unavailable"))?
                    .scope
                    .database,
                )
            }
        };
        if let Some(database) = communication {
            let target = resources.join("communication");
            directory(&target)?;
            let source = Connection::open_with_flags(
                database,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(error)?;
            let path = target.join("mail.sqlite");
            drop(private_fs::create_file(&path, false)?);
            let mut dest = Connection::open(path).map_err(error)?;
            rusqlite::backup::Backup::new(&source, &mut dest)
                .map_err(error)?
                .run_to_completion(128, Duration::from_millis(10), None)
                .map_err(error)?;
        }
        let runtime = pinned(&request.agent.runtime_manifest)?;
        let effective_recipe = self.source_recipe(&request.agent)?;
        let recipe = pinned(
            effective_recipe
                .as_ref()
                .unwrap_or(&request.agent.inference_recipe),
        )?;
        let profile_sha256 = Sha256Digest::hash(&serde_json::to_vec(
            &json!({"agent":request.agent,"runtime":Sha256Digest::hash(&runtime),"recipe":Sha256Digest::hash(&recipe),"preferences":chat.preferences,"platform_config":self.manifest.platform_config,"shared_thinking_budget_sha256":shared_budget.as_deref().map(Sha256Digest::hash)}),
        )?);
        let mut hashes = BTreeMap::new();
        for entry in std::fs::read_dir(&resources)? {
            let entry = entry?;
            hashes.insert(
                entry.file_name().to_string_lossy().to_string(),
                tree_digest(&entry.path())?,
            );
        }
        let memory_sha256 = hashes
            .get("memory")
            .copied()
            .unwrap_or_else(|| Sha256Digest::hash(b"explicitly-disabled-memory"));
        let snapshot = Snapshot {
            source_chat: chat,
            startup: self.manifest.clone(),
            resources: hashes,
            original_runtime_sha256: request.agent.runtime_manifest.sha256,
            original_recipe_sha256: request.agent.inference_recipe.sha256,
            profile_sha256,
            candidate_sha256: tree_digest(
                request
                    .candidate
                    .parent()
                    .ok_or_else(|| invalid("Missing frozen candidate parent"))?,
            )?,
            effective_recipe,
        };
        if self.source_boundary(&snapshot.source_chat)? != boundary {
            return Err(invalid(
                "Source work changed while freezing comparison resources; the partial snapshot was retained and no source pause occurred",
            ));
        }
        let snapshot_sha256 = json_new(&request.root.join("snapshot.json"), &snapshot)?;
        let evaluator_sha256 = digest_file(&std::env::current_exe()?)?;
        Ok(NativeSkillComparisonPins {
            platform_sha256: Sha256Digest::hash(&serde_json::to_vec(
                &json!({"snapshot":snapshot_sha256,"candidate":tree_digest(request.candidate.parent().ok_or_else(||invalid("Missing frozen candidate parent"))?)?,"evaluator":evaluator_sha256}),
            )?),
            model_profile_sha256: profile_sha256,
            memory_snapshot_sha256: memory_sha256,
            evaluator_sha256,
            snapshot_sha256,
        })
    }
    fn verify(&self, root: &Path, pins: &NativeSkillComparisonPins) -> io::Result<()> {
        let bytes = read(&root.join("snapshot.json"), 8 * 1024 * 1024)?;
        if Sha256Digest::hash(&bytes) != pins.snapshot_sha256 {
            return Err(invalid("Frozen comparison manifest changed"));
        }
        let snapshot: Snapshot = serde_json::from_slice(&bytes)?;
        if serde_json::to_value(&snapshot.startup)? != serde_json::to_value(&self.manifest)? {
            return Err(invalid(
                "The accepted full startup selection changed; the frozen comparison was not hot-applied to its successor",
            ));
        }
        let current = self.source_chat(&snapshot.source_chat.id)?;
        let source_agent = self
            .manifest
            .agents
            .iter()
            .find(|a| a.agent_id == snapshot.source_chat.agent_id)
            .ok_or_else(|| invalid("The source comparison agent is unavailable"))?;
        if serde_json::to_value(self.source_recipe(source_agent)?)?
            != serde_json::to_value(&snapshot.effective_recipe)?
        {
            return Err(invalid(
                "The source runtime generation changed after the comparison was frozen",
            ));
        }
        if current.conversation_id != snapshot.source_chat.conversation_id
            || current.agent_id != snapshot.source_chat.agent_id
            || current.model != snapshot.source_chat.model
            || current.target != snapshot.source_chat.target
        {
            return Err(invalid("Source comparison custody/model changed"));
        }
        for (name, sha) in snapshot.resources {
            if tree_digest(&root.join("resources").join(name))? != sha {
                return Err(invalid("Frozen full-platform starting resources changed"));
            }
        }
        if snapshot.profile_sha256 != pins.model_profile_sha256
            || digest_file(&std::env::current_exe()?)? != pins.evaluator_sha256
        {
            return Err(invalid("Comparison profile/evaluator changed"));
        }
        if tree_digest(&root.join("skill-drafts"))? != snapshot.candidate_sha256 {
            return Err(invalid("Frozen comparison candidate changed"));
        }
        Ok(())
    }
    fn submit(&self, run: &NativeSkillComparisonRun) -> io::Result<()> {
        self.verify(&run.root, &run.pins)?;
        if !self.ensure_source_paused(&run.root)? {
            return Err(invalid(
                "The comparison-owned source pause is still settling; no run was submitted",
            ));
        }
        let owner = self.run_owner(run)?;
        let snapshot = self.snapshot(&run.root)?;
        let run_root = run_directory(run)?;
        for (name, sha) in &snapshot.resources {
            if tree_digest(&run_root.join("resources").join(name))? != *sha {
                return Err(invalid(
                    "The independent comparison run no longer matches the frozen starting resources",
                ));
            }
        }
        let (status,result)=owner.chat_control("POST","/api/messages",&serde_json::to_vec(&json!({"chat_id":run.chat_id,"id":run.request_id,"text":run.prompt,"create_goal":false,"agent_id":run.agent.agent_id}))?);
        if status >= 300 || result["accepted"] != true || !result["worker_start_error"].is_null() {
            return Err(error(result["error"].as_str().unwrap_or("The comparison prompt remains retained but its native foreground worker needs attention")));
        }
        Ok(())
    }
    fn resume(&self, run: &NativeSkillComparisonRun) -> io::Result<()> {
        self.verify(&run.root, &run.pins)?;
        if !self.ensure_source_paused(&run.root)? {
            return Err(invalid(
                "The comparison-owned source pause is still settling; no worker was resumed",
            ));
        }
        let owner = self.run_owner(run)?;
        let (status, result) = owner.chat_control(
            "POST",
            "/api/resume",
            &serde_json::to_vec(&json!({"chat_id":run.chat_id}))?,
        );
        if status >= 300 || !result["error"].is_null() {
            return Err(error(result["error"].as_str().unwrap_or(
                "The retained native comparison worker needs reconciliation",
            )));
        }
        Ok(())
    }
    fn observe(&self, run: &NativeSkillComparisonRun) -> io::Result<NativeSkillComparisonRunState> {
        self.verify(&run.root, &run.pins)?;
        if !self.ensure_source_paused(&run.root)? {
            return Ok(NativeSkillComparisonRunState::Running);
        }
        let run_root = run_directory(run)?;
        if !run_root.exists() {
            return Ok(NativeSkillComparisonRunState::Missing);
        }
        let owner = self.run_owner(run)?;
        owner.refresh_worker_projection(&run.chat_id)?;
        let (chat, chat_root) = {
            let registry = owner
                .registry
                .lock()
                .map_err(|_| invalid("Comparison owner registry unavailable"))?;
            (
                registry.chat(&run.chat_id).map_err(error)?,
                registry.chat_resource_root(&run.chat_id).map_err(error)?,
            )
        };
        let accepted =
            crate::native_prompt_inbox::accepted_owner_prompt(&chat_root, &chat, &run.request_id)
                .map_err(error)?;
        if accepted.is_none() {
            return Ok(NativeSkillComparisonRunState::Missing);
        }
        let ingress = owner
            .chat_ingress()
            .ok_or_else(|| invalid("Isolated full native foreground is not attached"))?;
        let live = ingress.coordinator.snapshot(&chat)?;
        let handle = ingress.coordinator.handle(&chat)?;
        let core = chat_root.join("core");
        if !core.join("evidence").exists() {
            return Ok(NativeSkillComparisonRunState::NeedsAttention(
                "The accepted comparison prompt has no retained Core yet; resume its exact request"
                    .into(),
            ));
        }
        let evidence =
            EvidenceStore::open_existing(core.join("evidence"), 64 * 1024 * 1024).map_err(error)?;
        let status = handle
            .as_ref()
            .map(|h| h.snapshot())
            .or(read_retained_status(&chat_root, &evidence, &chat).map_err(error)?);
        let Some(status) = status else {
            return Ok(NativeSkillComparisonRunState::NeedsAttention(
                "The accepted comparison prompt needs retained worker reconciliation".into(),
            ));
        };
        if status.last_model_turn.is_some() {
            let observed = status.thinking_budget.as_ref().ok_or_else(|| {
                invalid("The actual comparison turn has no retained thinking-budget selection")
            })?;
            match crate::native_thinking_policy::load_host_budget(
                &run_root.join("platform"),
                &chat.host_id,
            )? {
                Some(budget) => {
                    if observed.source != "desktop_owner"
                        || observed.identity != budget.identity()
                        || observed.revision != Some(budget.revision)
                        || observed.percentages != budget.percentages
                    {
                        return Err(invalid(
                            "The actual comparison thinking budget differs from its frozen desktop selection",
                        ));
                    }
                }
                None => {
                    if observed.source != "profile_default"
                        || observed.revision.is_some()
                        || observed.percentages != run.agent.resources.thinking_shares
                    {
                        return Err(invalid(
                            "The actual comparison thinking shares differ from the retained profile",
                        ));
                    }
                }
            }
        }
        if chat.core_binding.is_none() {
            if let Some(binding) = status.core_binding.clone() {
                // Retained status has already been evidence-verified above;
                // verify its Core history before restoring only the projection.
                crate::native_chat_history::NativeChatHistory::open(&core, &binding, &evidence)
                    .map_err(error)?;
                let mut registry = owner
                    .registry
                    .lock()
                    .map_err(|_| invalid("Comparison registry unavailable"))?;
                let current = registry.chat(&chat.id).map_err(error)?;
                if current.core_binding.as_ref() != Some(&binding) {
                    registry
                        .bind_existing_core(&current.id, current.revision, binding)
                        .map_err(error)?;
                }
            }
        }
        if let Some(selection) = live.as_ref().and_then(|s| s.selection.as_ref()) {
            let expected: NativeChatStartupManifest =
                serde_json::from_slice(&read(&run_root.join("startup.json"), 8 * 1024 * 1024)?)?;
            if !selection.selected_profile.same_identity(&run.agent.selected_profile)
                || !selection.behavior_profile.same_identity(&run.agent.behavior_profile)
                || selection.inference_recipe_sha256
                    != self
                        .snapshot(&run.root)?
                        .effective_recipe
                        .as_ref()
                        .map_or(run.agent.inference_recipe.sha256, |pin| pin.sha256)
                || selection.runtime_manifest_sha256 != expected.agents[0].runtime_manifest.sha256
            {
                return Err(invalid(
                    "Actual native comparison runtime selection differs",
                ));
            }
        }
        let settled = matches!(
            status.phase,
            NativeWorkerPhase::WaitingOwner
                | NativeWorkerPhase::Stopped
                | NativeWorkerPhase::GoalTerminal
        );
        if status.error.is_some()
            || matches!(
                status.phase,
                NativeWorkerPhase::NeedsReconciliation
                    | NativeWorkerPhase::RecoverableFailure
                    | NativeWorkerPhase::ReconfigureReady
            )
        {
            return Ok(NativeSkillComparisonRunState::NeedsAttention(
                status
                    .error
                    .unwrap_or_else(|| "The exact comparison worker needs reconciliation".into()),
            ));
        }
        if !settled {
            return Ok(NativeSkillComparisonRunState::Running);
        }
        let observation = observe_core(&owner, &chat, &chat_root, run, &evidence)?;
        let thread_live = live
            .as_ref()
            .and_then(|s| s.thread.as_ref())
            .is_some_and(|t| {
                matches!(
                    t.thread_state,
                    crate::native_chat_dispatch::ThreadState::Starting
                        | crate::native_chat_dispatch::ThreadState::Running
                )
            });
        if thread_live {
            ingress.coordinator.stop(&chat)?;
            return Ok(NativeSkillComparisonRunState::Running);
        }
        if status
            .checkpoint
            .as_ref()
            .is_none_or(|cp| !cp.checkpoint.open_external_handles.is_empty())
        {
            return Ok(NativeSkillComparisonRunState::NeedsAttention(
                "The settled comparison retains open external handles".into(),
            ));
        }
        Ok(NativeSkillComparisonRunState::Completed(observation))
    }
    fn settled(&self, root: &Path, pins: &NativeSkillComparisonPins) -> io::Result<Option<Value>> {
        self.verify(root, pins)?;
        self.settle_source_pause(root).map(Some)
    }
    fn resume_job(&self, root: &Path, pins: &NativeSkillComparisonPins) -> io::Result<()> {
        self.verify(root, pins)?;
        let path = root.join("source-pause.json");
        if !path.exists() {
            return Ok(());
        }
        let mut pause: SourcePause = serde_json::from_slice(&read(&path, 1024 * 1024)?)?;
        if pause.phase == "resumed" || pause.phase == "resume_requested" {
            return Ok(());
        }
        let source = self
            .source
            .upgrade()
            .ok_or_else(|| invalid("Owner platform closed"))?;
        let _gate = source
            .ingress_gate
            .lock()
            .map_err(|_| invalid("Source lifecycle unavailable"))?;
        source.refresh_worker_projection(&pause.chat.id)?;
        let chat = self.source_chat(&pause.chat.id)?;
        let ingress = source
            .chat_ingress()
            .ok_or_else(|| invalid("Source foreground unavailable"))?;
        let token = ingress.coordinator.control_token(&chat)?;
        if pause.phase == "stop_requested" && chat == pause.chat && token == pause.after {
            return Ok(());
        }
        let state = ingress.coordinator.snapshot(&chat)?;
        if state.as_ref().is_some_and(|s| {
            s.preparing
                || s.thread.as_ref().is_some_and(|t| {
                    matches!(
                        t.thread_state,
                        crate::native_chat_dispatch::ThreadState::Starting
                            | crate::native_chat_dispatch::ThreadState::Running
                    )
                })
        }) {
            return Err(invalid(
                "The source worker is active; its old comparison pause was not reclaimed",
            ));
        }
        let chat_root = source
            .registry
            .lock()
            .map_err(|_| invalid("Source registry unavailable"))?
            .chat_resource_root(&chat.id)
            .map_err(error)?;
        let core = chat_root.join("core");
        let retained = if core.exists() {
            let evidence = EvidenceStore::open_existing(core.join("evidence"), 64 * 1024 * 1024)
                .map_err(error)?;
            read_retained_status(&chat_root, &evidence, &chat).map_err(error)?
        } else {
            None
        };
        let worker = state
            .as_ref()
            .and_then(|s| s.worker.as_ref())
            .or(retained.as_ref());
        if worker.is_some_and(|s| {
            s.phase != NativeWorkerPhase::Stopped
                || s.error.is_some()
                || s.checkpoint
                    .as_ref()
                    .is_none_or(|cp| !cp.checkpoint.open_external_handles.is_empty())
        }) || core.exists() && worker.is_none()
        {
            return Err(invalid(
                "Reconcile the source's retained inference/tool effects before continuing its comparison",
            ));
        }
        json_new(
            &root.join(format!(
                "source-pause-history-{}.json",
                uuid::Uuid::now_v7()
            )),
            &pause,
        )?;
        pause.chat = chat;
        pause.owns_pause = false;
        pause.phase = "not_owned".into();
        pause.before = token.clone();
        pause.after = token;
        pause.resume = None;
        pause.reason=Some("Explicit comparison resume verified the same stopped source after an interrupted or superseded pause. It remains stopped under owner control and will not be resumed automatically".into());
        json_replace(&path, &pause)
    }
}

fn observe_core(
    owner: &OwnerApi,
    chat: &ChatRecord,
    chat_root: &Path,
    run: &NativeSkillComparisonRun,
    evidence: &EvidenceStore,
) -> io::Result<NativeSkillComparisonObservation> {
    owner.refresh_worker_projection(&chat.id)?;
    let chat = owner
        .registry
        .lock()
        .map_err(|_| invalid("Comparison registry unavailable"))?
        .chat(&chat.id)
        .map_err(error)?;
    let binding = chat
        .core_binding
        .as_ref()
        .ok_or_else(|| invalid("Settled comparison has no verified Core binding"))?;
    let core = chat_root.join("core");
    let history = crate::native_chat_history::NativeChatHistory::open(&core, binding, evidence)
        .map_err(error)?;
    let branch = history.preferred_branch_id().map_err(error)?;
    let view =
        ReadOnlyMemoryView::open(&core.join("memory.db"), Duration::from_secs(5)).map_err(error)?;
    let mut anchor = MessageWindowAnchor::Latest;
    let mut input_tokens = 0u64;
    let mut answer = None;
    let mut started = i64::MAX;
    let mut ended = 0i64;
    let mut seen = BTreeSet::new();
    loop {
        let page = history.page(branch, anchor.clone(), 500).map_err(error)?;
        if answer.is_none() {
            answer = page
                .messages
                .iter()
                .rev()
                .find(|m| m.role == "assistant")
                .map(|m| m.text.clone());
        }
        let raw = view
            .window(chat.conversation_id, branch, anchor, 500)
            .map_err(error)?;
        for row in &raw.messages {
            started = started.min(row.occurred_at_ms);
            ended = ended.max(row.occurred_at_ms);
            if row.role != MessageRole::Assistant {
                continue;
            }
            let envelope: Value = serde_json::from_str(&row.content)?;
            if envelope["kind"] != "settled_model_response" {
                return Err(invalid(
                    "Comparison assistant row is not settled model evidence",
                ));
            }
            let turn: ModelTurnId = serde_json::from_value(envelope["model_turn_id"].clone())?;
            if !seen.insert(turn) {
                continue;
            }
            let bound = view
                .bound_model_turn_by_id(turn, evidence)
                .map_err(error)?
                .ok_or_else(|| invalid("Comparison model turn binding missing"))?;
            let sha: Sha256Digest =
                serde_json::from_value(envelope["model_response_sha256"].clone())?;
            if bound.head.result_sha256 != Some(sha)
                || bound.head.outcome != Some(local_ai_memory::ModelTurnOutcome::Completed)
            {
                return Err(invalid("Comparison response is not independently settled"));
            }
            let object = evidence.verify(sha).map_err(error)?;
            let response: ModelResponse = serde_json::from_slice(
                &evidence
                    .read_verified(sha, object.bytes, 64 * 1024 * 1024)
                    .map_err(error)?,
            )?;
            if response.request_id != bound.binding.request_id {
                return Err(invalid("Comparison response/request identity changed"));
            }
            input_tokens = input_tokens
                .checked_add(response.usage.input_tokens)
                .ok_or_else(|| invalid("Comparison token counter overflow"))?;
        }
        if !raw.has_older {
            break;
        }
        anchor = MessageWindowAnchor::Before(
            raw.messages
                .first()
                .ok_or_else(|| invalid("Invalid comparison history cursor"))?
                .message_id,
        );
    }
    let answer =
        answer.ok_or_else(|| invalid("The settled comparison has no verified final answer"))?;
    let mut packages = BTreeSet::new();
    let mut tool_argument_errors = 0u32;
    {
        let session = binding
            .session
            .as_ref()
            .ok_or_else(|| invalid("Comparison activity session binding missing"))?;
        let activity = crate::native_activity::NativeActivityStore::open_existing(
            chat_root,
            crate::native_activity::ActivityScope {
                host_id: chat.host_id.clone(),
                agent_id: chat.agent_id.clone(),
                conversation_id: chat.conversation_id,
                session_id: local_ai_core::SessionId::from_uuid(chat.conversation_id.as_uuid()),
                task_id: session.task_id,
                workbench_id: session.workbench_id,
            },
            evidence,
        )
        .map_err(error)?;
        let mut after = 0;
        loop {
            let page = activity.changes(after, 100).map_err(error)?;
            for row in &page.events {
                if let Some(sha) = row.source_sha256 {
                    let object = evidence.verify(sha).map_err(error)?;
                    let value: Value = serde_json::from_slice(
                        &evidence
                            .read_verified(sha, object.bytes, 32 * 1024 * 1024)
                            .map_err(error)?,
                    )?;
                    if value.pointer("/output/error_code").and_then(Value::as_str)
                        == Some("invalid_tool_arguments")
                        || value
                            .pointer("/disposition/result/error_code")
                            .and_then(Value::as_str)
                            == Some("invalid_tool_arguments")
                    {
                        tool_argument_errors = tool_argument_errors.saturating_add(1);
                    }
                    if row.tool == "skill" || row.tool.starts_with("skill.") {
                        collect_package(&value, &run.name, &mut packages);
                    }
                }
            }
            if !page.has_more {
                break;
            }
            if page.after <= after {
                return Err(invalid("Comparison activity cursor did not advance"));
            }
            after = page.after;
        }
    }
    let retained = read_retained_status(chat_root, evidence, &chat)
        .map_err(error)?
        .ok_or_else(|| invalid("Comparison checkpoint status missing"))?;
    let cp = retained
        .checkpoint
        .ok_or_else(|| invalid("Settled comparison checkpoint missing"))?;
    let proof = evidence
        .put_bytes(&serde_json::to_vec(&cp)?)
        .map_err(error)?;
    Ok(NativeSkillComparisonObservation {
        answer,
        selected_package_sha256: if packages.len() == 1 {
            packages.into_iter().next()
        } else {
            None
        },
        checkpoint_sha256: proof.sha256,
        tool_argument_errors,
        input_tokens,
        elapsed_ms: u64::try_from(ended.saturating_sub(started)).map_err(error)?,
        model_profile_sha256: run.pins.model_profile_sha256,
    })
}
fn collect_package(value: &Value, name: &str, packages: &mut BTreeSet<Sha256Digest>) {
    match value {
        Value::Object(object) => {
            if value["name"] == name && value["status"] == "settled" {
                if let Ok(sha) = serde_json::from_value(value["package_sha256"].clone()) {
                    packages.insert(sha);
                }
            }
            for nested in object.values() {
                collect_package(nested, name, packages);
            }
        }
        Value::Array(values) => {
            for nested in values {
                collect_package(nested, name, packages);
            }
        }
        _ => (),
    }
}

#[cfg(test)]
#[path = "native_skill_comparison_executor_tests.rs"]
mod tests;
