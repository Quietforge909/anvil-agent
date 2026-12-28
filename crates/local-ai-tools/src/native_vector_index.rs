//! Desktop-owned derived vector state; inference remains an explicitly pinned CPU provider.
//! This service never opens source paths or supplies authority to execute tools.
use crate::{
    source_discovery::{EMBEDDING_SHA256, PAGE_CHUNKING, page_windows},
    vector_connector::VectorOperation,
};
use local_ai_core::Sha256Digest;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T, String>;
const DIM: usize = 1024;
const SOURCE_INSTRUCTION: &str = "Instruct: Given a software research question, retrieve code or primary-source passages that help answer it.\nQuery: ";
const MEMORY_INSTRUCTION: &str = "Given the current owner request, retrieve applicable personal facts, project rules and reusable findings. Match meaning and constraints, preserving project scope and uncertainty.";
const TOOLS_INSTRUCTION: &str = "Given an immediate tool operation and its target, retrieve the tool that performs that operation. Prioritize the requested action and resource type over topic names.";
const SKILLS_INSTRUCTION: &str = "Given a request for a reusable workflow, retrieve the agent skill whose procedure addresses the requested task and domain.";
fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
fn sha(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest::hash(bytes)
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvidencePin {
    pub path: PathBuf,
    pub sha256: Sha256Digest,
}
impl EvidencePin {
    fn bytes(&self, limit: u64) -> Result<Vec<u8>> {
        if !self.path.is_absolute()
            || !local_ai_host::private_fs::is_owner_private(&self.path).map_err(err)?
        {
            return Err("Provider receipt requires private absolute custody".into());
        }
        let root =
            local_ai_host::filesystem::Root::open(self.path.parent().ok_or("Missing pin parent")?)
                .map_err(err)?;
        let name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("Invalid pin name")?;
        let (mut f, before) = root.open_read(name).map_err(err)?;
        if before.links != 1 || before.size <= 0 || before.size as u64 > limit {
            return Err("Provider receipt custody/size".into());
        }
        let mut bytes = vec![];
        Read::by_ref(&mut f)
            .take(limit + 1)
            .read_to_end(&mut bytes)
            .map_err(err)?;
        if local_ai_host::filesystem::file_state(&f).map_err(err)? != before
            || sha(&bytes) != self.sha256
        {
            return Err("Provider receipt changed".into());
        }
        Ok(bytes)
    }
}
/// Retained by the trusted model adapter after verifying loaded artifact/runtime and process birth.
/// Constructing this JSON is not qualification: desktop startup must supply its genuine adapter pin.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CpuEmbeddingLoadReceipt {
    pub version: u16,
    pub locality: String,
    pub artifact_sha256: Sha256Digest,
    pub runtime_sha256: Sha256Digest,
    pub endpoint: SocketAddr,
    pub dimensions: usize,
    pub pooling: String,
    pub gpu_layers: u32,
    pub process_id: u32,
    pub process_start_identity: String,
    pub model_alias: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderSelection {
    pub version: u16,
    pub artifact_registration: EvidencePin,
    pub runtime_registration: EvidencePin,
    pub load_receipt: EvidencePin,
    pub expected: CpuEmbeddingLoadReceipt,
}
impl ProviderSelection {
    /// Stable derived-cache namespace. Exact generation validation is separate in verify().
    pub fn cache_identity(&self) -> Result<Sha256Digest> {
        Ok(sha(&serde_json::to_vec(&(
            "native-vector-cache-v1",
            self.expected.artifact_sha256,
            self.expected.runtime_sha256,
            DIM,
            self.expected.pooling.as_str(),
            "f32le-l2-v1",
            PAGE_CHUNKING,
            MEMORY_INSTRUCTION,
            TOOLS_INSTRUCTION,
            SKILLS_INSTRUCTION,
            SOURCE_INSTRUCTION,
        ))
        .map_err(err)?))
    }
    pub fn verify(&self) -> Result<Sha256Digest> {
        let e = &self.expected;
        if self.version != 1
            || e.version != 1
            || e.locality != "local_cpu"
            || e.artifact_sha256.to_string() != EMBEDDING_SHA256
            || e.dimensions != DIM
            || e.pooling != "last"
            || e.gpu_layers != 0
            || !e.endpoint.ip().is_loopback()
            || e.endpoint.port() == 0
            || e.process_id == 0
            || e.process_start_identity.is_empty()
            || e.model_alias.is_empty()
        {
            return Err("Explicit accepted CPU embedding selection required".into());
        }
        let a: Value =
            serde_json::from_slice(&self.artifact_registration.bytes(1024 * 1024)?).map_err(err)?;
        let r: Value =
            serde_json::from_slice(&self.runtime_registration.bytes(1024 * 1024)?).map_err(err)?;
        if a["artifact_sha256"] != json!(e.artifact_sha256)
            || r["program_sha256"] != json!(e.runtime_sha256)
        {
            return Err("Embedding artifact/runtime registration mismatch".into());
        }
        let actual: CpuEmbeddingLoadReceipt =
            serde_json::from_slice(&self.load_receipt.bytes(1024 * 1024)?).map_err(err)?;
        if &actual != e {
            return Err("Embedding load receipt differs from selected provider".into());
        }
        Ok(sha(&serde_json::to_vec(self).map_err(err)?))
    }
}
#[derive(Clone, Debug)]
pub struct IndexLimits {
    pub pending_bytes: u64,
    pub catalog_jobs: usize,
    pub source_jobs: usize,
}
impl Default for IndexLimits {
    fn default() -> Self {
        Self {
            pending_bytes: 64 * 1024 * 1024,
            catalog_jobs: 4096,
            source_jobs: 16,
        }
    }
}
/// Production startup supplies an exact owned-generation observer; no permissive default exists.
/// It must not start or replace a model while checking this retained selection.
pub trait ProviderGenerationAuthority: Send + Sync {
    fn verify_current(&self, expected: &CpuEmbeddingLoadReceipt) -> Result<()>;
}
/// Explicit inference-only transport. Production uses the pinned model adapter, not an ambient host port.
pub trait CpuEmbeddingTransport: Send + Sync {
    fn exchange(
        &self,
        expected: &CpuEmbeddingLoadReceipt,
        request: &[u8],
    ) -> Result<EmbeddingTransportReply>;
}
pub struct EmbeddingTransportReply {
    pub request_sha256: Sha256Digest,
    pub generation: CpuEmbeddingLoadReceipt,
    pub status: u16,
    pub body: Vec<u8>,
}
pub struct ServiceConfig {
    pub root: PathBuf,
    pub address: SocketAddr,
    pub credential: Zeroizing<String>,
    pub provider: ProviderSelection,
    pub authority: Arc<dyn ProviderGenerationAuthority>,
    pub transport: Arc<dyn CpuEmbeddingTransport>,
    pub limits: IndexLimits,
}
#[derive(Default)]
struct Turn {
    active: bool,
    foreground: usize,
}
struct Inner {
    db: Mutex<Connection>,
    pump: Mutex<()>,
    _store_lock: std::fs::File,
    provider: ProviderSelection,
    authority: Arc<dyn ProviderGenerationAuthority>,
    transport: Arc<dyn CpuEmbeddingTransport>,
    limits: IndexLimits,
    turn: Mutex<Turn>,
    wake: Condvar,
    stop: AtomicBool,
}
#[derive(Clone)]
pub struct NativeVectorIndex {
    inner: Arc<Inner>,
}
impl NativeVectorIndex {
    pub fn open(
        root: &Path,
        provider: ProviderSelection,
        authority: Arc<dyn ProviderGenerationAuthority>,
        transport: Arc<dyn CpuEmbeddingTransport>,
        limits: IndexLimits,
    ) -> Result<Self> {
        let identity = provider.verify()?;
        let cache_identity = provider.cache_identity()?.to_string();
        if limits.pending_bytes == 0
            || limits.pending_bytes > 512 * 1024 * 1024
            || limits.catalog_jobs > 4096
            || limits.source_jobs > 16
        {
            return Err("Invalid bounded index queue limits".into());
        }
        if !root.is_absolute() {
            return Err("Index root must be absolute".into());
        }
        if !root.exists() {
            local_ai_host::private_fs::create_directory(root).map_err(err)?;
        }
        if !local_ai_host::private_fs::is_owner_private(root).map_err(err)? {
            return Err("Index root custody".into());
        }
        let directory = local_ai_host::filesystem::Root::open(root).map_err(err)?;
        let lockpath = directory.path().join("index.lock");
        match local_ai_host::private_fs::create_file(&lockpath, false) {
            Ok(file) => {
                file.sync_all().map_err(err)?;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(err(e)),
        }
        let (_, lockstate) = directory.open_read("index.lock").map_err(err)?;
        if lockstate.links != 1
            || !local_ai_host::private_fs::is_owner_private(&lockpath).map_err(err)?
        {
            return Err("Native vector lock custody".into());
        }
        let store_lock = directory.open_write_child("index.lock").map_err(err)?;
        store_lock.try_lock().map_err(err)?;
        let dbpath = directory.path().join("vectors.sqlite");
        if dbpath.exists() {
            let (_, s) = directory.open_read("vectors.sqlite").map_err(err)?;
            if s.links != 1 {
                return Err("Index links changed".into());
            }
        }
        if !dbpath.exists() {
            drop(local_ai_host::private_fs::create_file(&dbpath, false).map_err(err)?);
        }
        let db = Connection::open(&dbpath).map_err(err)?;
        db.busy_timeout(Duration::from_secs(2)).map_err(err)?;

        let application: i64 = db
            .pragma_query_value(None, "application_id", |r| r.get(0))
            .map_err(err)?;
        let version: i64 = db
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .map_err(err)?;
        if application != 0 && application != 0x4c565831 || version != 0 && version != 1 {
            return Err("Unsupported native vector database identity/version".into());
        }
        if application == 0 {
            let tables: i64 = db
                .query_row(
                    "SELECT count(*) FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'",
                    [],
                    |r| r.get(0),
                )
                .map_err(err)?;
            if tables != 0 {
                return Err(
                    "Unidentified existing SQLite database is not a native vector store".into(),
                );
            }
        }
        if application != 0 {
            let old: String = db
                .query_row("SELECT value FROM metadata WHERE key='provider'", [], |r| {
                    r.get(0)
                })
                .map_err(err)?;
            if old != cache_identity {
                return Err(
                    "Derived vector cache identity changed; select a separate native index root"
                        .into(),
                );
            }
        }
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF; CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL); CREATE TABLE IF NOT EXISTS vectors(sha TEXT PRIMARY KEY, vector BLOB NOT NULL); CREATE TABLE IF NOT EXISTS sources(sha TEXT PRIMARY KEY, complete INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS passages(source_sha TEXT,ordinal INTEGER,start_line INTEGER,end_line INTEGER,text_sha TEXT,vector BLOB,PRIMARY KEY(source_sha,ordinal)); CREATE TABLE IF NOT EXISTS jobs(kind TEXT,sha TEXT,text TEXT NOT NULL,progress INTEGER NOT NULL DEFAULT 0,error TEXT,PRIMARY KEY(kind,sha));").map_err(err)?;
        db.pragma_update(None, "application_id", 0x4c565831i64)
            .map_err(err)?;
        db.pragma_update(None, "user_version", 1i64).map_err(err)?;
        for name in ["vectors.sqlite", "vectors.sqlite-wal", "vectors.sqlite-shm"] {
            let path = directory.path().join(name);
            if path.exists() {
                let (checked, before) = directory.open_read(name).map_err(err)?;
                if before.links != 1 {
                    return Err("Native vector SQLite links changed".into());
                }
                #[cfg(windows)]
                {
                    use std::os::windows::fs::OpenOptionsExt;
                    let pinned = std::fs::OpenOptions::new()
                        .read(true)
                        .share_mode(0x3)
                        .open(&path)
                        .map_err(err)?;
                    let after = local_ai_host::filesystem::file_state(&pinned).map_err(err)?;
                    if (before.device, before.inode, before.links)
                        != (after.device, after.inode, after.links)
                    {
                        return Err("Native vector SQLite identity changed".into());
                    }
                    local_ai_host::private_fs::restrict(&path).map_err(err)?;
                }
                if !local_ai_host::private_fs::is_owner_private(&path).map_err(err)? {
                    return Err("Native vector SQLite custody changed".into());
                }
                drop(checked);
            }
        }
        db.execute(
            "INSERT OR IGNORE INTO metadata VALUES('provider',?1)",
            [cache_identity],
        )
        .map_err(err)?;
        db.execute(
            "INSERT OR REPLACE INTO metadata VALUES('selected_receipt',?1)",
            [identity.to_string()],
        )
        .map_err(err)?;
        Ok(Self {
            inner: Arc::new(Inner {
                db: Mutex::new(db),
                pump: Mutex::new(()),
                _store_lock: store_lock,
                provider,
                authority,
                transport,
                limits,
                turn: Mutex::new(Turn::default()),
                wake: Condvar::new(),
                stop: AtomicBool::new(false),
            }),
        })
    }
    fn queue(&self, kind: &str, digest: &str, text: &str) -> Result<bool> {
        let db = self.inner.db.lock().map_err(err)?;
        let complete = if kind == "catalog" {
            db.query_row("SELECT 1 FROM vectors WHERE sha=?1", [digest], |r| {
                r.get::<_, i64>(0)
            })
            .optional()
            .map_err(err)?
            .is_some()
        } else {
            db.query_row("SELECT complete FROM sources WHERE sha=?1", [digest], |r| {
                r.get::<_, i64>(0)
            })
            .optional()
            .map_err(err)?
                == Some(1)
        };
        if complete {
            return Ok(true);
        }
        if db
            .query_row(
                "SELECT 1 FROM jobs WHERE kind=?1 AND sha=?2",
                params![kind, digest],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(err)?
            .is_some()
        {
            // Explicit repeated verified intake retries a retained failure; reopening alone never invents retries.
            db.execute(
                "UPDATE jobs SET error=NULL WHERE kind=?1 AND sha=?2",
                params![kind, digest],
            )
            .map_err(err)?;
            self.inner.wake.notify_all();
            return Ok(true);
        }
        let(count,bytes):(i64,i64)=db.query_row("SELECT count(*),coalesce(sum(length(CAST(text AS BLOB))),0) FROM jobs WHERE kind=?1",[kind],|r|Ok((r.get(0)?,r.get(1)?))).map_err(err)?;
        let all: i64 = db
            .query_row(
                "SELECT coalesce(sum(length(CAST(text AS BLOB))),0) FROM jobs",
                [],
                |r| r.get(0),
            )
            .map_err(err)?;
        let max = if kind == "catalog" {
            self.inner.limits.catalog_jobs
        } else {
            self.inner.limits.source_jobs
        };
        if count as usize >= max || all as u64 + text.len() as u64 > self.inner.limits.pending_bytes
        {
            return Ok(false);
        }
        let _ = bytes;
        db.execute(
            "INSERT INTO jobs(kind,sha,text) VALUES(?1,?2,?3)",
            params![kind, digest, text],
        )
        .map_err(err)?;
        self.inner.wake.notify_all();
        Ok(true)
    }
    fn cached(&self, text: &str) -> Result<Option<Vec<f32>>> {
        let db = self.inner.db.lock().map_err(err)?;
        let raw: Option<Vec<u8>> = db
            .query_row(
                "SELECT vector FROM vectors WHERE sha=?1",
                [sha(text.as_bytes()).to_string()],
                |r| r.get(0),
            )
            .optional()
            .map_err(err)?;
        raw.map(|v| decode(&v)).transpose()
    }
    fn embed(&self, texts: &[String], foreground: bool) -> Result<(Vec<Vec<f32>>, Value)> {
        let started = Instant::now();
        let mut values = Vec::new();
        let mut missing = Vec::new();
        for t in texts {
            let v = self.cached(t)?;
            if v.is_none() && !missing.contains(t) {
                missing.push(t.clone());
            }
            values.push(v);
        }
        let hits = values.iter().filter(|v| v.is_some()).count();
        let mut requests = 0;
        let mut wait = 0u64;
        let mut inference = 0u64;
        for batch in missing.chunks(16) {
            let at = Instant::now();
            let mut turn = self.inner.turn.lock().map_err(err)?;
            if foreground {
                turn.foreground += 1;
            }
            while turn.active || (!foreground && turn.foreground > 0) {
                turn = self.inner.wake.wait(turn).map_err(err)?;
            }
            if foreground {
                turn.foreground -= 1;
            }
            turn.active = true;
            drop(turn);
            wait += at.elapsed().as_millis() as u64;
            let at = Instant::now();
            let result = self.transport_embeddings(batch);
            inference += at.elapsed().as_millis() as u64;
            {
                let mut turn = self.inner.turn.lock().map_err(err)?;
                turn.active = false;
                self.inner.wake.notify_all();
            }
            let rows = result?;
            requests += 1;
            let mut db = self.inner.db.lock().map_err(err)?;
            let tx = db.transaction().map_err(err)?;
            for (text, v) in batch.iter().zip(rows) {
                tx.execute(
                    "INSERT OR IGNORE INTO vectors VALUES(?1,?2)",
                    params![sha(text.as_bytes()).to_string(), encode(&v)],
                )
                .map_err(err)?;
            }
            tx.commit().map_err(err)?;
        }
        for (i, t) in texts.iter().enumerate() {
            if values[i].is_none() {
                values[i] = self.cached(t)?;
            }
        }
        let out = values
            .into_iter()
            .map(|v| v.ok_or_else(|| "Missing embedded vector".to_string()))
            .collect::<Result<Vec<_>>>()?;
        Ok((
            out,
            json!({"input_texts":texts.len(),"cache_hit_texts":hits,"new_texts":missing.len(),"http_requests":requests,"queue_wait_ms":wait,"inference_ms":inference,"embedding_elapsed_ms":started.elapsed().as_millis() as u64}),
        ))
    }
    fn transport_embeddings(&self, texts: &[String]) -> Result<Vec<Vec<f32>>> {
        self.inner
            .authority
            .verify_current(&self.inner.provider.expected)?;
        let body = serde_json::to_vec(&json!({"input":texts})).map_err(err)?;
        let response = self
            .inner
            .transport
            .exchange(&self.inner.provider.expected, &body)?;
        if response.request_sha256 != sha(&body)
            || response.generation != self.inner.provider.expected
            || response.status != 200
        {
            return Err("Embedding transport request/generation/status mismatch".into());
        }
        let bytes = response.body;
        if bytes.len() > 2 * 1024 * 1024 {
            return Err("Embedding response bound".into());
        }
        let v: Value = serde_json::from_slice(&bytes).map_err(err)?;
        let rows = v["data"].as_array().ok_or("Embedding data absent")?;
        if rows.len() != texts.len() {
            return Err("Embedding row count".into());
        }
        let mut result = vec![None; texts.len()];
        for row in rows {
            let i = row["index"].as_u64().ok_or("Embedding index absent")? as usize;
            if i >= result.len() || result[i].is_some() {
                return Err("Embedding row identity".into());
            }
            let a = row["embedding"]
                .as_array()
                .ok_or("Embedding vector absent")?;
            if a.len() != DIM {
                return Err("Embedding dimension".into());
            }
            let mut vector = a
                .iter()
                .map(|x| {
                    x.as_f64()
                        .map(|n| n as f32)
                        .filter(|n| n.is_finite())
                        .ok_or_else(|| "Nonfinite embedding".to_string())
                })
                .collect::<Result<Vec<_>>>()?;
            let norm = vector.iter().map(|n| n * n).sum::<f32>().sqrt();
            if !norm.is_finite() || norm <= 0.0 {
                return Err("Embedding norm".into());
            }
            for n in &mut vector {
                *n /= norm;
            }
            result[i] = Some(vector);
        }
        let result = result
            .into_iter()
            .map(|r| r.ok_or_else(|| "Embedding row missing".into()))
            .collect::<Result<Vec<_>>>()?;
        // A replacement during inference cannot contribute cached vectors.
        self.inner
            .authority
            .verify_current(&self.inner.provider.expected)?;
        Ok(result)
    }
    /// Process one bounded durable work unit. Service worker repeatedly invokes this; tests can settle explicitly.
    pub fn pump_once(&self) -> Result<bool> {
        let _pump = self.inner.pump.lock().map_err(err)?;
        let key: Option<(String, String)> = {
            let db = self.inner.db.lock().map_err(err)?;
            db.query_row(
                "SELECT kind,sha FROM jobs WHERE error IS NULL ORDER BY rowid LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(err)?
        };
        let result = self.pump_job_once();
        if let (Err(message), Some((kind, digest))) = (&result, key) {
            self.inner
                .db
                .lock()
                .map_err(err)?
                .execute(
                    "UPDATE jobs SET error=?3 WHERE kind=?1 AND sha=?2",
                    params![kind, digest, message.chars().take(240).collect::<String>()],
                )
                .map_err(err)?;
        }
        result
    }
    /// Counts expose actual warming/failure state without returning source text or private credentials.
    pub fn status(&self) -> Result<Value> {
        let db = self.inner.db.lock().map_err(err)?;
        let (queued,bytes,failed):(i64,i64,i64)=db.query_row("SELECT count(*),coalesce(sum(length(CAST(text AS BLOB))),0),coalesce(sum(error IS NOT NULL),0) FROM jobs",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(err)?;
        Ok(json!({"queued_documents":queued,"queued_bytes":bytes,"failed_documents":failed}))
    }
    fn pump_job_once(&self) -> Result<bool> {
        let job: Option<(String, String, String, i64)> = {
            let db = self.inner.db.lock().map_err(err)?;
            db.query_row(
                "SELECT kind,sha,text,progress FROM jobs WHERE error IS NULL ORDER BY rowid LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(err)?
        };
        let Some((kind, digest, text, progress)) = job else {
            return Ok(false);
        };
        if sha(text.as_bytes()).to_string() != digest {
            return Err("Durable intake digest changed".into());
        }
        if kind == "catalog" {
            self.embed(std::slice::from_ref(&text), false)?;
            self.inner
                .db
                .lock()
                .map_err(err)?
                .execute(
                    "DELETE FROM jobs WHERE kind=?1 AND sha=?2",
                    params![kind, digest],
                )
                .map_err(err)?;
            return Ok(true);
        }
        let windows = page_windows(&text);
        let i = usize::try_from(progress).map_err(err)?;
        if let Some(w) = windows.get(i) {
            let part = &text[w.byte_start..w.byte_end];
            let (v, _) = self.embed(&[part.to_owned()], false)?;
            let start = text[..w.byte_start].bytes().filter(|b| *b == b'\n').count() + 1;
            let end = text.as_bytes()[..w.byte_end.saturating_sub(1)]
                .iter()
                .filter(|b| **b == b'\n')
                .count()
                + 1;
            let mut db = self.inner.db.lock().map_err(err)?;
            let tx = db.transaction().map_err(err)?;
            tx.execute("INSERT OR IGNORE INTO sources VALUES(?1,0)", [&digest])
                .map_err(err)?;
            tx.execute(
                "INSERT OR REPLACE INTO passages VALUES(?1,?2,?3,?4,?5,?6)",
                params![
                    digest,
                    i as i64,
                    start as i64,
                    end as i64,
                    w.sha256.to_string(),
                    encode(&v[0])
                ],
            )
            .map_err(err)?;
            tx.execute(
                "UPDATE jobs SET progress=progress+1,rowid=(SELECT coalesce(max(rowid),0)+1 FROM jobs) WHERE kind=?1 AND sha=?2",
                params![kind, digest],
            )
            .map_err(err)?;
            tx.commit().map_err(err)?;
        } else {
            let mut db = self.inner.db.lock().map_err(err)?;
            let tx = db.transaction().map_err(err)?;
            tx.execute("INSERT OR REPLACE INTO sources VALUES(?1,1)", [&digest])
                .map_err(err)?;
            tx.execute(
                "DELETE FROM jobs WHERE kind=?1 AND sha=?2",
                params![kind, digest],
            )
            .map_err(err)?;
            tx.commit().map_err(err)?;
        }
        Ok(true)
    }
    pub fn dispatch(&self, operation: VectorOperation, body: &[u8]) -> Result<Vec<u8>> {
        if body.len() > operation.limits().request_bytes {
            return Err("Vector request bound".into());
        }
        let v: Value = serde_json::from_slice(body).map_err(err)?;
        if v["embedding_sha256"] != EMBEDDING_SHA256 {
            return Err("Embedding identity mismatch".into());
        }
        let answer = match operation {
            VectorOperation::CatalogRank | VectorOperation::MemoryRank => {
                self.catalog(&v, sha(body), operation)?
            }
            VectorOperation::SourceIngest => {
                if v["operation"] != "ingest" {
                    return Err("Source operation mismatch".into());
                }
                let text = v["text"].as_str().ok_or("Source text absent")?;
                if text.len() > 32 * 1024 * 1024 || v["sha256"] != sha(text.as_bytes()).to_string()
                {
                    return Err("Source digest/bound".into());
                }
                json!({"queued":self.queue("source",v["sha256"].as_str().unwrap(),text)?})
            }
            VectorOperation::SourceQuery => self.source(&v, false)?,
            VectorOperation::SourceSemanticPage => self.source(&v, true)?,
            VectorOperation::SourceRankDiscovery => self.discovery(&v)?,
        };
        let bytes = serde_json::to_vec(&answer).map_err(err)?;
        if bytes.len() > operation.limits().reply_bytes {
            return Err("Vector response bound".into());
        }
        Ok(bytes)
    }
    fn catalog(&self, v: &Value, request: Sha256Digest, op: VectorOperation) -> Result<Value> {
        let domain = v["domain"].as_str().ok_or("Catalog domain")?;
        let instruction = match domain {
            "memory" if op == VectorOperation::MemoryRank => MEMORY_INSTRUCTION,
            "tools" | "skills" if op == VectorOperation::CatalogRank => {
                if domain == "tools" {
                    TOOLS_INSTRUCTION
                } else {
                    SKILLS_INSTRUCTION
                }
            }
            _ => return Err("Catalog domain/route mismatch".into()),
        };
        let query = query(v, 2048)?;
        let docs = v["documents"].as_array().ok_or("Catalog documents")?;
        if docs.len() > 4096 || v["limit"] != 5 {
            return Err("Catalog bounds".into());
        }
        let mut seen = BTreeSet::new();
        let mut retained = vec![];
        for d in docs {
            let reference = d["reference"].as_str().ok_or("Catalog reference")?;
            let text = d["text"].as_str().ok_or("Catalog text")?;
            if reference.is_empty()
                || reference.chars().count() > 192
                || !seen.insert(reference)
                || text.len() > 65536
                || d["sha256"] != sha(text.as_bytes()).to_string()
            {
                return Err("Catalog document identity".into());
            }
            let vector = self.cached(text)?;
            if vector.is_none() {
                self.queue("catalog", d["sha256"].as_str().unwrap(), text)?;
            } else {
                retained.push((d, vector.unwrap()));
            }
        }
        let indexed_documents = retained.len();
        let ready = indexed_documents == docs.len();
        let mut candidates = vec![];
        if ready && !docs.is_empty() {
            let (q, _) = self.embed(&[format!("Instruct: {instruction}\nQuery: {query}")], true)?;
            let mut scored = retained
                .into_iter()
                .map(|(d, r)| (dot(&r, &q[0]), d))
                .collect::<Vec<_>>();
            scored.sort_by(|a, b| {
                b.0.total_cmp(&a.0)
                    .then(a.1["reference"].as_str().cmp(&b.1["reference"].as_str()))
            });
            for (score, d) in scored.into_iter().take(5) {
                candidates
                    .push(json!({"reference":d["reference"],"sha256":d["sha256"],"cosine":score}));
            }
        }
        Ok(
            json!({"version":1,"request_sha256":request,"embedding_sha256":EMBEDDING_SHA256,"ready":ready,"indexed_documents":indexed_documents,"candidates":candidates}),
        )
    }
    fn source(&self, v: &Value, page: bool) -> Result<Value> {
        if page && (v["operation"] != "semantic_page" || v["chunking"] != PAGE_CHUNKING) {
            return Err("Semantic page identity".into());
        }
        let query = query(v, if page { 2048 } else { usize::MAX })?;
        if !page && query.chars().count() > 4096 {
            return Err("Source query character bound".into());
        }
        let limit = v["limit"].as_u64().ok_or("Source limit")? as usize;
        if limit == 0 || limit > if page { 8 } else { 64 } {
            return Err("Source limit".into());
        }
        let offset = if page {
            v["offset"]
                .as_u64()
                .filter(|n| *n <= 65536)
                .ok_or("Page offset")? as usize
        } else {
            0
        };
        let mut allowed: BTreeMap<String, Vec<(String, u64)>> = BTreeMap::new();
        if page {
            let digest = v["source_sha256"].as_str().ok_or("Page source")?;
            valid_digest(digest)?;
            allowed.insert(digest.into(), vec![]);
        } else {
            let sources = v["sources"].as_array().ok_or("Sources absent")?;
            if sources.len() > 16384 {
                return Err("Source count".into());
            }
            let mut refs = BTreeSet::new();
            for s in sources {
                let reference = s["reference"].as_str().ok_or("Source reference")?;
                if !refs.insert(reference) {
                    return Err("Duplicate source reference".into());
                }
                let digest = s["sha256"].as_str().ok_or("Source SHA")?;
                valid_digest(digest)?;
                allowed.entry(digest.into()).or_default().push((
                    reference.into(),
                    s["line_count"].as_u64().ok_or("Source lines")?.max(1),
                ));
            }
        }
        let (q, stats) = self.embed(&[format!("{SOURCE_INSTRUCTION}{query}")], true)?;
        let mut rows = vec![];
        let mut indexed = 0;
        let mut complete = false;
        let mut index_error: Option<String> = None;
        {
            let db = self.inner.db.lock().map_err(err)?;
            for (digest, refs) in &allowed {
                let done = db
                    .query_row("SELECT complete FROM sources WHERE sha=?1", [digest], |r| {
                        r.get::<_, i64>(0)
                    })
                    .optional()
                    .map_err(err)?
                    == Some(1);
                if done {
                    indexed += refs.len();
                }
                if page {
                    complete = done;
                    index_error = db
                        .query_row(
                            "SELECT error FROM jobs WHERE kind='source' AND sha=?1",
                            [digest],
                            |r| r.get::<_, Option<String>>(0),
                        )
                        .optional()
                        .map_err(err)?
                        .flatten();
                }
                if !page && !done {
                    continue;
                }
                let mut stmt=db.prepare("SELECT ordinal,start_line,end_line,text_sha,vector FROM passages WHERE source_sha=?1 ORDER BY ordinal").map_err(err)?;
                let mapped = stmt
                    .query_map([digest], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, Vec<u8>>(4)?,
                        ))
                    })
                    .map_err(err)?;
                for row in mapped {
                    let (o, start, end, hash, raw) = row.map_err(err)?;
                    rows.push((
                        dot(&decode(&raw)?, &q[0]),
                        digest.clone(),
                        o,
                        start,
                        end,
                        hash,
                    ));
                }
            }
        }
        rows.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
        let mut candidates = vec![];
        let mut seen = BTreeSet::new();
        if page {
            for r in rows.iter().skip(offset).take(limit) {
                candidates.push(json!({"ordinal":r.2,"passage_sha256":r.5,"cosine":r.0}));
            }
            Ok(
                json!({"version":1,"query_sha256":sha(query.as_bytes()),"embedding_sha256":EMBEDDING_SHA256,"source_sha256":v["source_sha256"],"chunking":PAGE_CHUNKING,"offset":offset,"complete":complete,"indexed_passages":rows.len(),"candidates":candidates,"index_error":index_error,"embedding":stats}),
            )
        } else {
            for r in rows {
                let mut refs = allowed[&r.1].clone();
                refs.sort();
                for (reference, lines) in refs {
                    if r.4 as u64 > lines {
                        return Err("Indexed passage exceeds supplied snapshot".into());
                    }
                    if seen.insert(reference.clone()) {
                        candidates.push(json!({"reference":reference,"source_sha256":r.1,"start_line":r.3,"end_line":r.4,"cosine":r.0}));
                    }
                    if candidates.len() == limit {
                        break;
                    }
                }
                if candidates.len() == limit {
                    break;
                }
            }
            Ok(
                json!({"version":1,"query_sha256":sha(query.as_bytes()),"embedding_sha256":EMBEDDING_SHA256,"indexed_sources":indexed,"candidates":candidates}),
            )
        }
    }
    fn discovery(&self, v: &Value) -> Result<Value> {
        if v["operation"] != "rank_discovery" {
            return Err("Discovery operation".into());
        }
        let query = query(v, 4096)?;
        let docs = v["documents"].as_array().ok_or("Discovery documents")?;
        if docs.is_empty() || docs.len() > 50 || v["limit"].as_u64() != Some(docs.len() as u64) {
            return Err("Discovery bounds".into());
        }
        let mut texts = vec![];
        let mut refs = BTreeSet::new();
        for d in docs {
            let t = d["text"].as_str().ok_or("Discovery text")?;
            if t.len() > 4096
                || d["sha256"] != sha(t.as_bytes()).to_string()
                || !refs.insert(d["reference"].as_str().ok_or("Discovery reference")?)
                || d["line_count"].as_u64() != Some(t.lines().count().max(1) as u64)
            {
                return Err("Discovery identity".into());
            }
            texts.push(t.to_owned());
        }
        texts.push(format!("{SOURCE_INSTRUCTION}{query}"));
        let (vectors, stats) = self.embed(&texts, true)?;
        let q = vectors.last().unwrap();
        let candidates=docs.iter().zip(&vectors).map(|(d,r)|json!({"reference":d["reference"],"source_sha256":d["sha256"],"start_line":1,"end_line":d["line_count"],"cosine":dot(r,q)})).collect::<Vec<_>>();
        Ok(
            json!({"version":1,"query_sha256":sha(query.as_bytes()),"embedding_sha256":EMBEDDING_SHA256,"indexed_sources":docs.len(),"candidates":candidates,"embedding":stats}),
        )
    }
}
fn query(v: &Value, max: usize) -> Result<&str> {
    let q = v["query"].as_str().ok_or("Query absent")?;
    if v["version"] != 1 || q.trim().is_empty() || q.len() > max {
        return Err("Query version/bounds".into());
    }
    Ok(q)
}
fn valid_digest(s: &str) -> Result<()> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("Invalid source digest".into());
    }
    Ok(())
}
fn encode(v: &[f32]) -> Vec<u8> {
    v.iter().flat_map(|n| n.to_le_bytes()).collect()
}
fn decode(raw: &[u8]) -> Result<Vec<f32>> {
    if raw.len() != DIM * 4 {
        return Err("Retained vector length".into());
    }
    let v = raw
        .chunks_exact(4)
        .map(|b| f32::from_le_bytes(b.try_into().unwrap()))
        .collect::<Vec<_>>();
    if v.iter().any(|n| !n.is_finite()) || v.iter().all(|n| *n == 0.0) {
        return Err("Retained vector invalid".into());
    }
    Ok(v)
}
fn dot(a: &[f32], b: &[f32]) -> f32 {
    a.iter()
        .zip(b)
        .map(|(a, b)| a * b)
        .sum::<f32>()
        .clamp(-1.0, 1.0)
}

pub struct NativeVectorService {
    address: SocketAddr,
    index: NativeVectorIndex,
    threads: Vec<JoinHandle<()>>,
}
impl NativeVectorService {
    pub fn start(config: ServiceConfig) -> Result<Self> {
        if !config.address.ip().is_loopback()
            || config.credential.is_empty()
            || config.credential.len() > 4096
            || !config.credential.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err("Explicit loopback/private credential required".into());
        }
        let index = NativeVectorIndex::open(
            &config.root,
            config.provider,
            config.authority,
            config.transport,
            config.limits,
        )?;
        let listener = TcpListener::bind(config.address).map_err(err)?;
        let address = listener.local_addr().map_err(err)?;
        listener.set_nonblocking(true).map_err(err)?;
        let token = Arc::new(config.credential);
        let service = index.clone();
        let clients = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server = thread::spawn(move || {
            let mut handlers = Vec::new();
            while !service.inner.stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, peer)) => {
                        if !peer.ip().is_loopback() {
                            continue;
                        }
                        if clients.fetch_add(1, Ordering::AcqRel) >= 16 {
                            clients.fetch_sub(1, Ordering::AcqRel);
                            continue;
                        }
                        let index = service.clone();
                        let token = token.clone();
                        let clients = clients.clone();
                        handlers.push(thread::spawn(move || {
                            let _ = serve_request(stream, &index, &token);
                            clients.fetch_sub(1, Ordering::AcqRel);
                        }));
                        // Reap completed requests rather than accumulating handles across a long run.
                        let mut pending = Vec::new();
                        for handle in handlers.drain(..) {
                            if handle.is_finished() {
                                let _ = handle.join();
                            } else {
                                pending.push(handle);
                            }
                        }
                        handlers = pending;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Err(_) => break,
                }
            }
            for handle in handlers {
                let _ = handle.join();
            }
        });
        let worker = index.clone();
        let intake = thread::spawn(move || {
            while !worker.inner.stop.load(Ordering::Acquire) {
                match worker.pump_once() {
                    Ok(true) => {}
                    _ => thread::sleep(Duration::from_millis(100)),
                }
            }
        });
        Ok(Self {
            address,
            index,
            threads: vec![server, intake],
        })
    }
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}
impl Drop for NativeVectorService {
    fn drop(&mut self) {
        self.index.inner.stop.store(true, Ordering::Release);
        self.index.inner.wake.notify_all();
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}
fn serve_request(mut stream: TcpStream, index: &NativeVectorIndex, token: &str) -> Result<()> {
    stream.set_nonblocking(false).map_err(err)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(err)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .map_err(err)?;
    let mut head = vec![];
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= 16384 {
            return Err("HTTP header bound".into());
        }
        stream.read_exact(&mut byte).map_err(err)?;
        head.push(byte[0]);
    }
    let head = std::str::from_utf8(&head).map_err(err)?;
    let mut lines = head.split("\r\n");
    let first = lines.next().ok_or("HTTP request")?;
    let words = first.split_whitespace().collect::<Vec<_>>();
    if words.len() != 3 || words[0] != "POST" || words[2] != "HTTP/1.1" {
        return Err("HTTP method/version".into());
    }
    let mut headers = BTreeMap::new();
    for line in lines.filter(|l| !l.is_empty()) {
        let (k, v) = line.split_once(':').ok_or("HTTP header")?;
        if headers.insert(k.to_ascii_lowercase(), v.trim()).is_some() {
            return Err("Duplicate HTTP header".into());
        }
    }
    if headers.contains_key("transfer-encoding")
        || headers.get("authorization").copied() != Some(format!("Bearer {token}").as_str())
    {
        stream
            .write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .map_err(err)?;
        return Ok(());
    }
    let operations = [
        VectorOperation::CatalogRank,
        VectorOperation::MemoryRank,
        VectorOperation::SourceQuery,
        VectorOperation::SourceIngest,
        VectorOperation::SourceRankDiscovery,
        VectorOperation::SourceSemanticPage,
    ];
    let op = *operations
        .iter()
        .find(|o| o.route() == words[1])
        .ok_or("Unknown vector route")?;
    let length = headers
        .get("content-length")
        .ok_or("Content length required")?
        .parse::<usize>()
        .map_err(err)?;
    if length > op.limits().request_bytes {
        return Err("HTTP body bound".into());
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).map_err(err)?;
    let (status, response) = match index.dispatch(op, &body) {
        Ok(v) => ("200 OK", v),
        Err(e) => (
            "400 Bad Request",
            serde_json::to_vec(&json!({"error":e.chars().take(240).collect::<String>()}))
                .map_err(err)?,
        ),
    };
    write!(stream,"HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",response.len()).map_err(err)?;
    stream.write_all(&response).map_err(err)?;
    Ok(())
}
#[cfg(test)]
mod tests;
