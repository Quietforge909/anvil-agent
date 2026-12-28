//! Revisioned owner/project memory. Model-independent storage, bounded views.
use local_ai_core::{Sha256Digest, assess_secret_risk};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
pub const CORE_BYTES: usize = 4096;
pub const TEXT_BYTES: usize = 6000;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Personal,
    Knowledge,
    Core,
    Project,
}
impl Kind {
    #[must_use]
    pub fn key(&self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Knowledge => "knowledge",
            Self::Core => "core",
            Self::Project => "project",
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub revision: i64,
    pub kind: Kind,
    pub project: String,
    pub text: String,
    pub status: String,
    pub source: Value,
    pub sources: Vec<String>,
    pub updated_ms: i64,
}
#[derive(Clone, Debug)]
pub struct Scope {
    pub project: String,
    pub chat: String,
    pub source: Value,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Add,
    Expand,
    Replace,
    Retire,
}

pub struct Store {
    connection: Connection,
    root: PathBuf,
    references: Option<local_ai_store::short_references::References>,
}
fn normalized(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}
fn visible(entry: &Entry, project: &str) -> bool {
    entry.kind == Kind::Personal || entry.project == project
}

impl Store {
    /// The already selected local library. Native callers never infer another
    /// agent's library from process-global environment variables.
    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    pub fn open(root: &Path) -> Result<Self> {
        Self::open_with_short_references(root, local_ai_store::short_references::enabled("memory"))
    }

    /// Native session policy is explicit even when this store is opened before
    /// the model/rendering scope. The legacy opener keeps its original switch.
    pub fn open_with_short_references(root: &Path, short_references: bool) -> Result<Self> {
        if !root.is_absolute() {
            return Err("Persistent memory requires an absolute private root".into());
        }
        fs::create_dir_all(root)?;
        if !local_ai_host::is_canonical_path(root)? {
            return Err("Persistent memory root cannot traverse a symlink".into());
        }
        local_ai_host::private_fs::restrict(root)?;
        let path = root.join("library.db");
        if path.exists() && fs::symlink_metadata(&path)?.file_type().is_symlink() {
            return Err("Invalid memory database path".into());
        }
        let connection = Connection::open(&path)?;
        local_ai_host::private_fs::restrict(&path)?;
        connection.busy_timeout(Duration::from_secs(3))?;
        connection.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS entries(id TEXT NOT NULL,revision INTEGER NOT NULL,kind TEXT NOT NULL,project TEXT NOT NULL,status TEXT NOT NULL,record TEXT NOT NULL,sha TEXT NOT NULL,PRIMARY KEY(id,revision));
            CREATE TABLE IF NOT EXISTS heads(id TEXT PRIMARY KEY,revision INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS receipts(request TEXT PRIMARY KEY,fingerprint TEXT NOT NULL,response TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS reads(chat TEXT NOT NULL,id TEXT NOT NULL,revision INTEGER NOT NULL,PRIMARY KEY(chat,id));
            CREATE TABLE IF NOT EXISTS frames(chat TEXT NOT NULL,epoch TEXT NOT NULL,records TEXT NOT NULL,PRIMARY KEY(chat,epoch));
            CREATE TABLE IF NOT EXISTS retrieval_cache(key TEXT PRIMARY KEY,records TEXT NOT NULL);")?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);",
        )?;
        Ok(Self {
            connection,
            root: root.into(),
            references: if short_references {
                Some(local_ai_store::short_references::References::open(root)?)
            } else { None },
        })
    }

    pub fn public_id(&self, entry: &Entry) -> Result<String> {
        match &self.references {
            Some(r) => r.issue("memory",match entry.kind {Kind::Personal=>"P",Kind::Knowledge=>"K",Kind::Core=>"C",Kind::Project=>"R"},&entry.id),
            None => Ok(entry.id.clone()),
        }
    }
    pub fn canonical_id(&self, id: &str) -> Result<String> {
        Ok(match &self.references {Some(r)=>r.resolve("memory",id)?.unwrap_or_else(||id.into()),None=>id.into()})
    }
    pub fn kind_for_id(&self, scope: &Scope, id: &str) -> Result<Option<Kind>> {
        let id=self.canonical_id(id)?;
        Ok(self.list(&scope.project,None,false)?.into_iter().find(|e|e.id==id).map(|e|e.kind))
    }
    pub fn present_response(&self, scope: &Scope, mut response: Value) -> Result<Value> {
        if let Some(id)=response["id"].as_str()
            && let Some(entry)=self.list(&scope.project,None,true)?.iter().find(|e|e.id==id) {
                response["id"]=json!(self.public_id(entry)?);
            }
        Ok(response)
    }

    pub fn list(
        &self,
        project: &str,
        kind: Option<&Kind>,
        include_retired: bool,
    ) -> Result<Vec<Entry>> {
        let mut statement=self.connection.prepare("SELECT e.record,e.sha FROM heads h JOIN entries e ON e.id=h.id AND e.revision=h.revision WHERE (e.project=?1 OR e.kind='personal') ORDER BY e.id")?;
        let rows = statement.query_map([project], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut result = Vec::new();
        for row in rows {
            let (text, sha) = row?;
            if Sha256Digest::hash(text.as_bytes()).to_string() != sha {
                return Err("Memory integrity mismatch".into());
            }
            let entry: Entry = serde_json::from_str(&text)?;
            if visible(&entry, project)
                && kind.is_none_or(|k| *k == entry.kind)
                && (include_retired || entry.status == "active")
            {
                result.push(entry);
            }
        }
        Ok(result)
    }

    pub fn revision(&self, project: &str) -> Result<String> {
        let records = self.list(project, None, true)?;
        Ok(Sha256Digest::hash(&serde_json::to_vec(&records)?).to_string())
    }

    pub fn read(&self, scope: &Scope, id: &str) -> Result<Option<Entry>> {
        let id=self.canonical_id(id)?;
        let entry = self
            .list(&scope.project, None, false)?
            .into_iter()
            .find(|e| e.id == id);
        if let Some(entry) = &entry {
            self.observe(scope, entry)?;
        }
        Ok(entry)
    }
    pub fn observe(&self, scope: &Scope, entry: &Entry) -> Result<()> {
        if !visible(entry, &scope.project) {
            return Err("Memory outside project scope".into());
        }
        self.connection.execute("INSERT INTO reads VALUES(?1,?2,?3) ON CONFLICT(chat,id) DO UPDATE SET revision=excluded.revision",params![scope.chat,entry.id,entry.revision])?;
        Ok(())
    }

    // Preserve the existing value-taking store API and transactional write boundary.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines, clippy::needless_pass_by_value)]
    pub fn write(
        &mut self,
        scope: &Scope,
        request: &str,
        kind: Kind,
        mode: Mode,
        id: Option<&str>,
        text: &str,
        sources: &[String],
        now: i64,
    ) -> Result<Value> {
        self.write_selected(scope, request, kind, mode, id, text, sources, now)
    }

    /// Shared selected-store access keeps the same SQLite immediate transaction,
    /// replay fingerprint and view publication as the legacy mutable API.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines, clippy::needless_pass_by_value)]
    pub(crate) fn write_selected(
        &self,
        scope: &Scope,
        request: &str,
        kind: Kind,
        mode: Mode,
        id: Option<&str>,
        text: &str,
        sources: &[String],
        now: i64,
    ) -> Result<Value> {
        let canonical_id=id.map(|id|self.canonical_id(id)).transpose()?;
        let id=canonical_id.as_deref();
        let text = text.trim();
        if scope.project.is_empty() || scope.project.len() > 192 || scope.chat.is_empty() {
            return Err("Missing project/chat binding".into());
        }
        if !matches!(mode, Mode::Retire)
            && (text.is_empty() || text.len() > TEXT_BYTES || !assess_secret_risk(text).is_clean())
        {
            return Err("Memory text must be bounded, nonempty and contain no credentials".into());
        }
        if sources.len() > 8 || sources.iter().any(|s| s.is_empty() || s.len() > 1000) {
            return Err("Use up to eight bounded source references".into());
        }
        // Serialize replay, deduplication and revision checks across all writers.
        // A deferred transaction would permit two simultaneous adds to miss one another.
        let transaction = rusqlite::Transaction::new_unchecked(
            &self.connection,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        let fingerprint = Sha256Digest::hash(&serde_json::to_vec(&json!([
            scope.project,
            scope.chat,
            kind,
            mode,
            id,
            text,
            sources,
            scope.source
        ]))?)
        .to_string();
        let old: Option<(String, String)> = self
            .connection
            .query_row(
                "SELECT fingerprint,response FROM receipts WHERE request=?1",
                [request],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((expected, response)) = old {
            if expected != fingerprint {
                return Err("Memory request identity changed".into());
            }
            transaction.commit()?;
            let mut response: Value = serde_json::from_str(&response)?;
            self.refresh_views(&kind, &scope.project, &mut response);
            return Ok(response);
        }
        let entries = self.list(&scope.project, None, true)?;
        let previous =
            id.and_then(|id| entries.iter().find(|e| e.id == id && e.status == "active"));
        if !matches!(mode, Mode::Add) && previous.is_none() {
            return Err("Read an active memory/rule ID in this scope before updating it".into());
        }
        if previous.is_some_and(|e| e.kind != kind) {
            return Err("The record belongs to a different memory category".into());
        }
        let observed = if let Some(e) = previous {
            self.connection
                .query_row(
                    "SELECT revision FROM reads WHERE chat=?1 AND id=?2",
                    params![scope.chat, e.id],
                    |r| r.get::<_, i64>(0),
                )
                .optional()?
        } else {
            None
        };
        if previous.is_some_and(|e| Some(e.revision) != observed) {
            return Err(
                "The record changed or was not read in this chat; read it before retrying".into(),
            );
        }
        if matches!(mode, Mode::Add) && id.is_some() {
            return Err("Add omits id; expand/replace/retire use an existing id".into());
        }
        if matches!(mode, Mode::Add)
            && let Some(e) = entries.iter().find(|e| {
                e.status == "active" && e.kind == kind && normalized(&e.text) == normalized(text)
            }) {
                self.observe(scope, e)?;
                let response = json!({"status":"already_exists","id":e.id,"revision":e.revision,"text":e.text});
                transaction.execute(
                    "INSERT INTO receipts VALUES(?1,?2,?3)",
                    params![request, fingerprint, response.to_string()],
                )?;
                transaction.commit()?;
                return Ok(response);
            }
        let body = if matches!(mode, Mode::Expand) {
            format!("{}\n{}", previous.expect("checked").text, text)
        } else if matches!(mode, Mode::Retire) {
            previous.expect("checked").text.clone()
        } else {
            text.into()
        };
        if body.len() > TEXT_BYTES {
            return Err("Expanded memory exceeds its text limit".into());
        }
        let status = if matches!(mode, Mode::Retire) {
            "retired"
        } else {
            "active"
        };
        let entry = Entry {
            id: previous.map_or_else(
                || {
                    format!(
                        "{}-{}",
                        if kind == Kind::Personal {
                            "M"
                        } else if kind == Kind::Knowledge {
                            "K"
                        } else {
                            "R"
                        },
                        &Sha256Digest::hash(uuid::Uuid::now_v7().as_bytes()).to_string()[..16]
                    )
                },
                |e| e.id.clone(),
            ),
            revision: previous.map_or(1, |e| e.revision + 1),
            kind: kind.clone(),
            project: if kind == Kind::Personal {
                "*".into()
            } else {
                scope.project.clone()
            },
            text: body,
            status: status.into(),
            source: scope.source.clone(),
            sources: sources.to_vec(),
            updated_ms: now,
        };
        if kind == Kind::Core && status == "active" {
            let render = |e: &Entry| json!({"id":e.id,"revision":e.revision,"status":e.status,"text":e.text});
            let mut rows = entries
                .iter()
                .filter(|e| e.kind == Kind::Core && e.status == "active" && e.id != entry.id)
                .map(render)
                .collect::<Vec<_>>();
            rows.push(render(&entry));
            if serde_json::to_vec(&rows)?.len() > CORE_BYTES {
                return Err("Always-present core exceeds 4096 serialized bytes; keep detailed rules in PROJECT.md".into());
            }
        }
        let record = serde_json::to_string(&entry)?;
        let mut response = json!({"status":if status=="retired"{"retired"}else if previous.is_some(){"updated"}else{"saved"},"id":entry.id,"revision":entry.revision,"text":entry.text});
        if let Some(e) = previous {
            let revision: i64 =
                transaction.query_row("SELECT revision FROM heads WHERE id=?1", [&e.id], |r| {
                    r.get(0)
                })?;
            if revision != e.revision {
                return Err("Concurrent memory update; read the current version".into());
            }
        }
        transaction.execute(
            "INSERT INTO entries VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![
                entry.id,
                entry.revision,
                kind.key(),
                entry.project,
                entry.status,
                record,
                Sha256Digest::hash(record.as_bytes()).to_string()
            ],
        )?;
        transaction.execute("INSERT INTO heads VALUES(?1,?2) ON CONFLICT(id) DO UPDATE SET revision=excluded.revision",params![entry.id,entry.revision])?;
        transaction.execute(
            "INSERT INTO receipts VALUES(?1,?2,?3)",
            params![request, fingerprint, response.to_string()],
        )?;
        transaction.execute("INSERT INTO reads VALUES(?1,?2,?3) ON CONFLICT(chat,id) DO UPDATE SET revision=excluded.revision",params![scope.chat,entry.id,entry.revision])?;
        transaction.commit()?;
        self.refresh_views(&kind, &scope.project, &mut response);
        Ok(response)
    }

    fn refresh_views(&self, kind: &Kind, project: &str, response: &mut Value) {
        if matches!(kind, Kind::Core | Kind::Project)
            && let Err(error) = self.materialize(project) {
                // The durable record and receipt are committed. Never invite a
                // second write merely because a regenerable Markdown view failed.
                response["view_warning"] = json!(error.to_string());
            }
    }

    pub fn materialize(&self, project: &str) -> Result<()> {
        let projects = self.root.join("projects");
        if projects.exists() && fs::symlink_metadata(&projects)?.file_type().is_symlink() {
            return Err("Invalid project view directory".into());
        }
        fs::create_dir_all(&projects)?;
        local_ai_host::private_fs::restrict(&projects)?;
        let folder = projects.join(Sha256Digest::hash(project.as_bytes()).to_string());
        if folder.exists() && fs::symlink_metadata(&folder)?.file_type().is_symlink() {
            return Err("Invalid project view directory".into());
        }
        fs::create_dir_all(&folder)?;
        local_ai_host::private_fs::restrict(&folder)?;
        for (kind, name) in [(Kind::Core, "AGENTS.md"), (Kind::Project, "PROJECT.md")] {
            let text = self
                .list(project, Some(&kind), false)?
                .iter()
                .map(|e| Ok(format!("## {} · revision {}\n{}\n", self.public_id(e)?, e.revision, e.text)))
                .collect::<Result<Vec<_>>>()?
                .join("\n");
            let mut temporary = tempfile::NamedTempFile::new_in(&folder)?;
            local_ai_host::private_fs::restrict(temporary.path())?;
            temporary.write_all(text.as_bytes())?;
            temporary.as_file().sync_all()?;
            temporary.persist(folder.join(name)).map_err(|e| e.error)?;
        }
        Ok(())
    }

    /// Freeze the initial core for an epoch. Changes are an explicit tail delta
    /// until the next compaction epoch, never silent edits of cached prefix text.
    pub fn core_frame(&self, scope: &Scope, epoch: &str) -> Result<(Value, Value)> {
        let frame_chat = format!(
            "{}:{}",
            Sha256Digest::hash(scope.project.as_bytes()),
            scope.chat
        );
        let current = self.list(&scope.project, Some(&Kind::Core), true)?;
        let public =
            |e: &Entry| -> Result<Value> {Ok(json!({"id":self.public_id(e)?,"revision":e.revision,"status":e.status,"text":e.text}))};
        let active = current
            .iter()
            .filter(|e| e.status == "active")
            .map(public)
            .collect::<Result<Vec<_>>>()?;
        let serialized = serde_json::to_string(&active)?;
        let old: Option<String> = self
            .connection
            .query_row(
                "SELECT records FROM frames WHERE chat=?1 AND epoch=?2",
                params![frame_chat, epoch],
                |r| r.get(0),
            )
            .optional()?;
        let base = if let Some(old) = old {
            serde_json::from_str::<Vec<Value>>(&old)?
        } else {
            self.connection.execute(
                "INSERT OR IGNORE INTO frames VALUES(?1,?2,?3)",
                params![frame_chat, epoch, serialized],
            )?;
            let text: String = self.connection.query_row(
                "SELECT records FROM frames WHERE chat=?1 AND epoch=?2",
                params![frame_chat, epoch],
                |r| r.get(0),
            )?;
            serde_json::from_str(&text)?
        };
        let known = base.iter().map(|v|Ok((self.canonical_id(v["id"].as_str().unwrap_or_default())?,
            v["revision"].as_i64().unwrap_or_default()))).collect::<Result<BTreeMap<_, _>>>()?;
        let base_ids=base.iter().map(|v|Ok((self.canonical_id(v["id"].as_str().unwrap_or_default())?,
            v["id"].clone()))).collect::<Result<BTreeMap<_,_>>>()?;
        let delta = current
            .iter()
            .filter(|e| {
                known.get(e.id.as_str()).copied() != Some(e.revision)
                    && (e.status == "active" || known.contains_key(e.id.as_str()))
            })
            .map(|e| {let mut view=public(e)?;if let Some(id)=base_ids.get(&e.id) {view["id"]=id.clone();} Ok(view)})
            .collect::<Result<Vec<_>>>()?;
        Ok((json!(base), json!(delta)))
    }

    pub fn search(
        &self,
        scope: &Scope,
        kind: Option<&Kind>,
        query: &str,
        limit: usize,
    ) -> Result<Vec<Entry>> {
        let terms = normalized(query)
            .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
            .filter(|s| {
                s.len() > 2
                    && !matches!(
                        *s,
                        "the"
                            | "and"
                            | "for"
                            | "that"
                            | "this"
                            | "with"
                            | "what"
                            | "have"
                            | "from"
                            | "are"
                            | "you"
                            | "can"
                            | "will"
                            | "please"
                            | "about"
                            | "our"
                            | "its"
                            | "does"
                            | "how"
                            | "was"
                            | "not"
                    )
            })
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let mut entries = self
            .list(&scope.project, kind, false)?
            .into_iter()
            .map(|e| {
                let body = normalized(&e.text);
                let matched_terms = terms
                    .iter()
                    .filter(|term| body.contains(term.as_str()))
                    .count();
                (matched_terms, e)
            })
            .filter(|(score, _)| terms.is_empty() || *score > 0)
            .collect::<Vec<_>>();
        entries.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then(b.1.updated_ms.cmp(&a.1.updated_ms))
                .then(a.1.id.cmp(&b.1.id))
        });
        Ok(entries
            .into_iter()
            .take(limit.min(16))
            .map(|(_, e)| e)
            .collect())
    }

    pub fn cached_retrieval(&self, key: &str) -> Result<Option<Vec<String>>> {
        self.connection
            .query_row(
                "SELECT records FROM retrieval_cache WHERE key=?1",
                [key],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .map(|v| serde_json::from_str(&v).map_err(Into::into))
            .transpose()
    }
    pub fn cache_retrieval(&self, key: &str, ids: &[String]) -> Result<()> {
        self.connection.execute(
            "INSERT OR REPLACE INTO retrieval_cache VALUES(?1,?2)",
            params![key, serde_json::to_string(ids)?],
        )?;
        self.connection.execute("DELETE FROM retrieval_cache WHERE rowid NOT IN (SELECT rowid FROM retrieval_cache ORDER BY rowid DESC LIMIT 128)",[])?;
        Ok(())
    }
    pub fn has_marker(&self, key: &str) -> Result<bool> {
        Ok(self
            .connection
            .query_row("SELECT value FROM metadata WHERE key=?1", [key], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .is_some())
    }
    pub fn set_marker(&self, key: &str) -> Result<()> {
        self.connection
            .execute("INSERT OR IGNORE INTO metadata VALUES(?1,'1')", [key])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_paths_keep_private_memory_and_materialized_views_after_reopen() -> Result<()> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("owner library");
        fs::create_dir(&root)?;
        let a = scope("Project native", "first");
        let saved = {
            let mut store = Store::open(&root)?;
            store.write(&a, "native-rule", Kind::Core, Mode::Add, None,
                "Keep measured evidence with each result.", &[], 1)?
        };
        assert!(local_ai_host::private_fs::is_private(&root)?);
        assert!(local_ai_host::private_fs::is_private(&root.join("library.db"))?);
        let view = root.join("projects")
            .join(Sha256Digest::hash(a.project.as_bytes()).to_string()).join("AGENTS.md");
        assert!(local_ai_host::private_fs::is_private(&view)?);
        assert!(fs::read_to_string(&view)?.contains("Keep measured evidence"));
        let verbatim = root.canonicalize()?;
        let store = Store::open(&verbatim)?;
        assert_eq!(store.read(&a, saved["id"].as_str().unwrap())?.unwrap().text,
            "Keep measured evidence with each result.");
        assert!(Store::open(&root.join("projects/..")).is_err());
        Ok(())
    }

    #[test]
    fn short_ids_preserve_scope_full_ids_revisions_and_retirement() -> Result<()> {
        let temp=tempfile::tempdir()?;let mut store=Store::open(temp.path())?;
        store.references=Some(local_ai_store::short_references::References::open(temp.path())?);
        let a=scope("Project A","first");let b=scope("Project B","second");
        let mut saved=Vec::new();
        for (n,kind,prefix) in [(0,Kind::Personal,"P"),(1,Kind::Knowledge,"K"),(2,Kind::Core,"C"),(3,Kind::Project,"R")] {
            let response=store.write(&a,&format!("add{n}"),kind.clone(),Mode::Add,None,&format!("Synthetic fact {n}"),&[],n)?;
            let full=response["id"].as_str().unwrap().to_owned();
            let view=store.present_response(&a,response)?;let alias=view["id"].as_str().unwrap().to_owned();
            assert_eq!(alias,format!("{prefix}1"));assert_ne!(alias,full);
            assert_eq!(store.read(&a,&alias)?.unwrap().id,full);
            assert_eq!(store.read(&a,&full)?.unwrap().id,full);
            assert_eq!(store.read(&b,&alias)?.is_some(),kind==Kind::Personal);
            saved.push((kind,alias,full));
        }
        assert!(store.read(&a,"R999")?.is_none());
        assert!(store.kind_for_id(&b,"C1")?.is_none());
        let other=scope("Project A","third");store.read(&other,"R1")?;
        store.write(&other,"newer",Kind::Project,Mode::Replace,Some("R1"),"New version",&[],10)?;
        assert!(store.write(&a,"stale",Kind::Project,Mode::Replace,Some("R1"),"Stale overwrite",&[],11).is_err());
        store.read(&a,"R1")?;
        store.write(&a,"retire",Kind::Project,Mode::Retire,Some("R1"),"",&[],12)?;
        assert!(store.read(&a,"R1")?.is_none());
        drop(store);let mut store=Store::open(temp.path())?;
        store.references=Some(local_ai_store::short_references::References::open(temp.path())?);
        let response=store.write(&a,"fresh",Kind::Project,Mode::Add,None,"A different rule",&[],13)?;
        assert_eq!(store.present_response(&a,response)?["id"],"R2");
        assert_eq!(store.canonical_id("R1")?,saved[3].2);
        Ok(())
    }
    #[test]
    fn short_core_ids_keep_frozen_prefix_and_tail_revisions() -> Result<()> {
        let temp=tempfile::tempdir()?;let mut store=Store::open(temp.path())?;
        store.references=Some(local_ai_store::short_references::References::open(temp.path())?);
        let a=scope("Project A","first");
        store.write(&a,"add",Kind::Core,Mode::Add,None,"Original core",&[],1)?;
        let (base,delta)=store.core_frame(&a,"epoch")?;assert_eq!(base[0]["id"],"C1");assert_eq!(delta,json!([]));
        store.read(&a,"C1")?;store.write(&a,"edit",Kind::Core,Mode::Replace,Some("C1"),"Revised core",&[],2)?;
        let (same,delta)=store.core_frame(&a,"epoch")?;
        assert_eq!(base,same);assert_eq!(delta[0]["id"],"C1");assert_eq!(delta[0]["revision"],2);
        let (fresh,delta)=store.core_frame(&a,"next")?;assert_eq!(fresh[0]["text"],"Revised core");assert_eq!(delta,json!([]));
        Ok(())
    }
    #[test]
    fn enabling_aliases_does_not_rename_rules_inside_an_existing_epoch() -> Result<()> {
        let temp=tempfile::tempdir()?;let mut store=Store::open(temp.path())?;
        let a=scope("Project A","first");
        let saved=store.write(&a,"add",Kind::Core,Mode::Add,None,"Original core",&[],1)?;
        let (base,_)=store.core_frame(&a,"epoch")?;
        store.references=Some(local_ai_store::short_references::References::open(temp.path())?);
        let entry=store.read(&a,saved["id"].as_str().unwrap())?.unwrap();
        assert_eq!(store.public_id(&entry)?,"C1");
        store.write(&a,"edit",Kind::Core,Mode::Replace,Some("C1"),"Revised core",&[],2)?;
        let (same,delta)=store.core_frame(&a,"epoch")?;
        assert_eq!(base,same);assert_eq!(delta[0]["id"],saved["id"]);
        assert_eq!(store.core_frame(&a,"next")?.0[0]["id"],"C1");
        Ok(())
    }
    #[test]
    #[ignore = "Explicit isolated capacity corpus; these are owner fixtures, not model-created saves"]
    fn seed_capacity_library() -> Result<()> {
        let root = std::env::var_os("LOCAL_AI_MEMORY_FIXTURE_ROOT").expect("isolated fixture root");
        let mut store = Store::open(Path::new(&root))?;
        assert!(
            store.list("Memory Lab A", None, true)?.is_empty(),
            "Do not reseed an existing library"
        );
        let mut manifest = Vec::new();
        for (kind, count) in [
            (Kind::Personal, 100),
            (Kind::Knowledge, 600),
            (Kind::Project, 300),
        ] {
            for i in 0..count {
                let project = if i % 2 == 0 {
                    "Memory Lab A"
                } else {
                    "Memory Lab B"
                };
                let text = match kind {
                    Kind::Personal => format!(
                        "In synthetic workshop case {i}, the owner's reference device is station-{:03} and preferred report label is ember-{:03}.",
                        i,
                        i * 17 + 29
                    ),
                    Kind::Knowledge => format!(
                        "Synthetic calibration record {i}: oscillator cell-{:03} has reference drift {} ppm at {} C. This fixture is a laboratory observation, not a general hardware claim.",
                        i,
                        i * 7 + 31,
                        20 + i % 40
                    ),
                    _ => format!(
                        "For synthetic component module-{:03}, use verification procedure check-{:04} and retain its evidence under results/module-{:03}.",
                        i,
                        i * 11 + 73,
                        i
                    ),
                };
                let source = Scope {
                    source: json!({"authority":"synthetic-capacity-fixture","ordinal":i}),
                    ..scope(project, "capacity-seed")
                };
                let sources = if kind == Kind::Knowledge {
                    vec![format!("fixture://calibration/{i}")]
                } else {
                    vec![]
                };
                let saved = store.write(
                    &source,
                    &format!("seed:{}:{i}", kind.key()),
                    kind.clone(),
                    Mode::Add,
                    None,
                    &text,
                    &sources,
                    i64::from(i),
                )?;
                manifest.push(json!({"id":saved["id"],"kind":kind,"project":if kind==Kind::Personal{"*"}else{project},"text":text}));
            }
        }
        for project in ["Memory Lab A", "Memory Lab B"] {
            store.write(&scope(project,"capacity-seed"),&format!("seed-core:{project}"),Kind::Core,Mode::Add,None,"For this synthetic memory test, report uncertainty and verify written results. Do not modify another project.",&[],1001)?;
        }
        fs::write(
            Path::new(&root).join("fixture-manifest.json"),
            serde_json::to_vec_pretty(&manifest)?,
        )?;
        assert_eq!(store.list("Memory Lab A", None, false)?.len(), 551);
        assert_eq!(store.list("Memory Lab B", None, false)?.len(), 551);
        Ok(())
    }
    fn scope(project: &str, chat: &str) -> Scope {
        Scope {
            project: project.into(),
            chat: chat.into(),
            source: json!({"message":"owner-fixture"}),
        }
    }
    #[test]
    fn revisions_scope_replay_and_core_tail_are_preserved() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut store = Store::open(temp.path())?;
        let a = scope("a", "one");
        let b = scope("b", "two");
        let original = store.write(
            &a,
            "call-1",
            Kind::Core,
            Mode::Add,
            None,
            "Verify changes before reporting completion.",
            &[],
            1,
        )?;
        assert_eq!(
            original,
            store.write(
                &a,
                "call-1",
                Kind::Core,
                Mode::Add,
                None,
                "Verify changes before reporting completion.",
                &[],
                1
            )?
        );
        let id = original["id"].as_str().unwrap();
        assert!(store.read(&b, id)?.is_none());
        let (base, delta) = store.core_frame(&a, "before-compaction")?;
        assert_eq!(delta, json!([]));
        store.write(
            &a,
            "call-2",
            Kind::Core,
            Mode::Replace,
            Some(id),
            "Verify changed behavior and retain evidence.",
            &[],
            2,
        )?;
        let (same, delta) = store.core_frame(&a, "before-compaction")?;
        assert_eq!(same, base);
        assert_eq!(delta[0]["revision"], 2);
        let (fresh, delta) = store.core_frame(&a, "after-compaction")?;
        assert_eq!(fresh[0]["revision"], 2);
        assert_eq!(delta, json!([]));
        store.write(&a, "call-3", Kind::Core, Mode::Retire, Some(id), "", &[], 3)?;
        assert!(store.read(&a, id)?.is_none());
        assert_eq!(store.list("a", Some(&Kind::Core), true)?.len(), 1);
        store.write(
            &a,
            "call-4",
            Kind::Personal,
            Mode::Add,
            None,
            "Prefers concise English answers.",
            &[],
            4,
        )?;
        assert_eq!(
            store.search(&b, Some(&Kind::Personal), "concise", 5)?.len(),
            1
        );
        Ok(())
    }
    #[test]
    fn stale_read_cannot_overwrite_another_chat() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut store = Store::open(temp.path())?;
        let a = scope("a", "one");
        let b = scope("a", "two");
        let saved = store.write(
            &a,
            "a",
            Kind::Project,
            Mode::Add,
            None,
            "Run checks.",
            &[],
            1,
        )?;
        let id = saved["id"].as_str().unwrap();
        store.read(&b, id)?;
        store.write(
            &a,
            "b",
            Kind::Project,
            Mode::Expand,
            Some(id),
            "Retain results.",
            &[],
            2,
        )?;
        assert!(
            store
                .write(
                    &b,
                    "c",
                    Kind::Project,
                    Mode::Replace,
                    Some(id),
                    "Discard checks.",
                    &[],
                    3
                )
                .is_err()
        );
        assert!(
            store
                .write(
                    &a,
                    "a",
                    Kind::Project,
                    Mode::Add,
                    None,
                    "Different contents.",
                    &[],
                    4
                )
                .is_err()
        );
        Ok(())
    }
    #[test]
    fn simultaneous_models_share_owner_but_not_project_and_deduplicate() -> Result<()> {
        let temp = tempfile::tempdir()?;
        Store::open(temp.path())?;
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
        let mut handles = Vec::new();
        for i in 0..4 {
            let root = temp.path().to_owned();
            let barrier = barrier.clone();
            handles.push(std::thread::spawn(
                move || -> std::result::Result<Value, String> {
                    let mut store = Store::open(&root).map_err(|e| e.to_string())?;
                    barrier.wait();
                    store
                        .write(
                            &scope("A", &format!("model-{i}")),
                            &format!("parallel-{i}"),
                            Kind::Personal,
                            Mode::Add,
                            None,
                            "Owner prefers concise English answers.",
                            &[],
                            1,
                        )
                        .map_err(|e| e.to_string())
                },
            ));
        }
        let ids = handles
            .into_iter()
            .map(|h| {
                h.join().unwrap().unwrap()["id"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(ids.len(), 1);
        let mut store = Store::open(temp.path())?;
        assert_eq!(store.list("B", Some(&Kind::Personal), false)?.len(), 1);
        store.write(
            &scope("A", "one"),
            "project-only",
            Kind::Project,
            Mode::Add,
            None,
            "Use the amber fixture for Project A.",
            &[],
            1,
        )?;
        assert!(store.list("B", Some(&Kind::Project), false)?.is_empty());
        Ok(())
    }
    #[test]
    fn replay_never_resurrects_retired_record_and_cache_changes_with_revision() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut store = Store::open(temp.path())?;
        let a = scope("A", "model-one");
        let saved = store.write(
            &a,
            "first",
            Kind::Personal,
            Mode::Add,
            None,
            "Prefers English.",
            &[],
            1,
        )?;
        let initial = store.revision("A")?;
        let id = saved["id"].as_str().unwrap();
        store.write(
            &a,
            "retire",
            Kind::Personal,
            Mode::Retire,
            Some(id),
            "",
            &[],
            2,
        )?;
        assert_ne!(store.revision("A")?, initial);
        assert_eq!(
            saved,
            store.write(
                &a,
                "first",
                Kind::Personal,
                Mode::Add,
                None,
                "Prefers English.",
                &[],
                1
            )?
        );
        assert!(store.list("B", Some(&Kind::Personal), false)?.is_empty());
        Ok(())
    }
    #[test]
    fn core_cannot_silently_overflow_and_model_identity_does_not_change_frame() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut store = Store::open(temp.path())?;
        let a = scope("A", "model-one");
        let b = scope("A", "model-two");
        store.write(
            &a,
            "core-a",
            Kind::Core,
            Mode::Add,
            None,
            &"a".repeat(3800),
            &[],
            1,
        )?;
        assert!(
            store
                .write(
                    &b,
                    "core-b",
                    Kind::Core,
                    Mode::Add,
                    None,
                    &"b".repeat(500),
                    &[],
                    1
                )
                .is_err()
        );
        assert_eq!(
            store.core_frame(&a, "initial")?.0,
            store.core_frame(&b, "initial")?.0
        );
        Ok(())
    }
}

#[path = "persistent_memory_sync.rs"]
pub mod synchronization;
