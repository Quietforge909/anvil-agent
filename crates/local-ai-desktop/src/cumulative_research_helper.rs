//! Source-bound background findings. Foreground calls never invoke a model or network.
//! Embedding similarity is advisory; only identical source/quote/claim tuples collapse.
use crate::cumulative_research_notes::Scope;
use local_ai_core::Sha256Digest;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{fs, path::Path, time::Duration};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("invalid background finding: {0}")]
    Invalid(&'static str),
}
pub fn configured_path() -> Option<std::path::PathBuf> {
    std::env::var_os("LOCAL_AI_RESEARCH_HELPER_DB").map(Into::into)
}
fn key(scope: &Scope) -> Result<String, Error> {
    Ok(serde_json::to_string(scope)?)
}
fn digest(text: &str) -> String {
    Sha256Digest::hash(text.as_bytes()).to_string()
}
fn clip(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub url: String,
    pub text: String,
    pub sha256: String,
    pub snapshot_sha256: String,
}
impl Source {
    pub fn validate(&self) -> Result<(), Error> {
        if self.text.is_empty()
            || self.text.len() > 1_048_576
            || self.url.len() > 2048
            || !(self.url.starts_with("https://") || self.url.starts_with("project:"))
            || digest(&self.text) != self.sha256
            || self.snapshot_sha256.parse::<Sha256Digest>().is_err()
        {
            return Err(Error::Invalid("source identity"));
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub claim: String,
    pub topic: String,
    /// new, corroboration, counterevidence, uncertain, or overlap; helper assessment only.
    pub relation: String,
    pub quote: String,
    pub rationale: String,
    pub source: Source,
}
impl Finding {
    pub fn validate(&self) -> Result<(), Error> {
        self.source.validate()?;
        if self.claim.trim().is_empty()
            || self.claim.len() > 2048
            || self.topic.len() > 160
            || self.quote.trim().is_empty()
            || self.quote.len() > 8192
            || self.rationale.len() > 2048
            || !self.source.text.contains(&self.quote)
            || ![
                "new",
                "corroboration",
                "counterevidence",
                "uncertain",
                "overlap",
            ]
            .contains(&self.relation.as_str())
        {
            return Err(Error::Invalid("claim, relation, or exact source quote"));
        }
        Ok(())
    }
}
pub struct Inbox {
    db: Connection,
}
impl Inbox {
    pub fn open(path: &Path) -> Result<Self, Error> {
        if !path.is_absolute() || fs::symlink_metadata(path).is_ok_and(|s| !s.is_file()) {
            return Err(Error::Invalid("absolute regular inbox path required"));
        }
        fs::create_dir_all(path.parent().ok_or(Error::Invalid("parent"))?)?;
        let db = Connection::open(path)?;
        db.busy_timeout(Duration::from_millis(10))?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
          CREATE TABLE IF NOT EXISTS scopes(scope TEXT PRIMARY KEY, objective TEXT NOT NULL,cursor INTEGER NOT NULL DEFAULT 0,active INTEGER NOT NULL DEFAULT 1);
          CREATE TABLE IF NOT EXISTS observations(scope TEXT NOT NULL,sha TEXT NOT NULL,tool TEXT NOT NULL,body TEXT NOT NULL,PRIMARY KEY(scope,sha));
          CREATE TABLE IF NOT EXISTS findings(scope TEXT NOT NULL,id TEXT NOT NULL,payload TEXT NOT NULL,opened INTEGER NOT NULL DEFAULT 0,revision INTEGER NOT NULL DEFAULT 1,exact_key TEXT NOT NULL,main_overlap INTEGER NOT NULL,objective TEXT NOT NULL,PRIMARY KEY(scope,id),UNIQUE(scope,exact_key,objective));
          CREATE TABLE IF NOT EXISTS events(sequence INTEGER PRIMARY KEY,scope TEXT NOT NULL,event TEXT NOT NULL,body TEXT NOT NULL);")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
        #[cfg(windows)]
        local_ai_host::private_fs::restrict(path)?;
        Ok(Self { db })
    }
    pub fn activate(&self, scope: &Scope, objective: &str) -> Result<(), Error> {
        if objective.len() > 65536 {
            return Err(Error::Invalid("objective too large"));
        }
        self.db.execute("INSERT INTO scopes(scope,objective) VALUES(?1,?2) ON CONFLICT(scope) DO UPDATE SET cursor=CASE WHEN scopes.objective=excluded.objective THEN scopes.cursor ELSE 0 END,objective=excluded.objective",params![key(scope)?,objective])?;
        Ok(())
    }
    pub fn observe(&self, scope: &Scope, tool: &str, output: &Value) -> Result<(), Error> {
        let body = serde_json::to_string(output)?;
        if body.len() > 262144 {
            return Ok(());
        }
        self.db.execute(
            "INSERT OR IGNORE INTO observations VALUES(?1,?2,?3,?4)",
            params![key(scope)?, digest(&body), tool, body],
        )?;
        Ok(())
    }
    pub fn pending(&self) -> Result<Option<(Scope, String, u32)>, Error> {
        let row:Option<(String,String,u32)>=self.db.query_row("SELECT scope,objective,cursor FROM scopes WHERE active=1 AND cursor<32 ORDER BY rowid LIMIT 1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
        row.map(|(s, o, c)| Ok((serde_json::from_str(&s)?, o, c)))
            .transpose()
    }
    pub fn observations(&self, scope: &Scope) -> Result<Vec<Value>, Error> {
        let mut q = self.db.prepare(
            "SELECT tool,body FROM observations WHERE scope=?1 ORDER BY rowid DESC LIMIT 12",
        )?;
        let rows = q
            .query_map([key(scope)?], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows.into_iter().map(|(tool,body)|json!({"tool":tool,"output":serde_json::from_str::<Value>(&body).unwrap_or(Value::Null)})).collect())
    }
    pub fn complete_batch(
        &self,
        scope: &Scope,
        objective: &str,
        cursor: u32,
        findings: &[Finding],
    ) -> Result<(), Error> {
        if findings.len() > 4 {
            return Err(Error::Invalid("batch exceeds four findings"));
        }
        for f in findings {
            f.validate()?;
        }
        let tx = self.db.unchecked_transaction()?;
        let current: Option<(String, u32, bool)> = tx
            .query_row(
                "SELECT objective,cursor,active FROM scopes WHERE scope=?1",
                [key(scope)?],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if current
            .as_ref()
            .is_none_or(|(o, c, a)| o != objective || *c != cursor || !*a)
        {
            return Err(Error::Invalid("stale or cancelled batch"));
        }
        for f in findings {
            let exact = digest(&serde_json::to_string(&(
                &f.claim,
                &f.source.url,
                &f.source.sha256,
                &f.source.snapshot_sha256,
                &f.quote,
            ))?);
            let scoped_exact = digest(&format!("{objective}:{exact}"));
            let id = format!("h-{}", &scoped_exact[..16]);
            let observed = self.observations(scope)?.iter().any(|o| {
                let output = &o["output"];
                let read = output.get("read").unwrap_or(output);
                read["text"].as_str().is_some_and(|t| t.contains(&f.quote))
                    && [
                        read.pointer("/navigation/source_ref"),
                        read.pointer("/document/document/url"),
                        read.get("path"),
                    ]
                    .into_iter()
                    .flatten()
                    .any(|v| v.as_str() == Some(&f.source.url))
            });
            // Similarity never deletes a claim or merges independent source identities.
            let inserted=tx.execute("INSERT OR IGNORE INTO findings(scope,id,payload,exact_key,main_overlap,objective) VALUES(?1,?2,?3,?4,?5,?6)",params![key(scope)?,id,serde_json::to_string(f)?,exact,observed,objective])?;
            tx.execute(
                "INSERT INTO events(scope,event,body) VALUES(?1,?2,?3)",
                params![
                    key(scope)?,
                    if inserted == 0 {
                        "exact_duplicate"
                    } else {
                        "finding_saved"
                    },
                    json!({"id":id,"main_overlap":observed}).to_string()
                ],
            )?;
        }
        tx.execute(
            "UPDATE scopes SET cursor=cursor+1 WHERE scope=?1",
            [key(scope)?],
        )?;
        tx.commit()?;
        Ok(())
    }
    pub fn summary(&self, scope: &Scope) -> Result<Value, Error> {
        let mut q=self.db.prepare("SELECT id,payload,opened,main_overlap FROM findings WHERE scope=?1 AND objective=(SELECT objective FROM scopes WHERE scope=?1) ORDER BY rowid DESC LIMIT 128")?;
        let rows = q
            .query_map([key(scope)?], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, bool>(2)?,
                    r.get::<_, bool>(3)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let total = rows.len();
        let unseen = rows.iter().filter(|r| !r.2).count();
        let recent=rows.into_iter().filter(|r|!r.2).take(4).map(|(id,p,_,overlap)|{
            let f:Finding=serde_json::from_str(&p)?;Ok(json!({"id":id,"topic":clip(&f.topic,80),"relation":f.relation,"claim":clip(&f.claim,180),"previously_observed_passage":overlap}))
        }).collect::<Result<Vec<_>,Error>>()?;
        Ok(
            json!({"total":total,"unopened":unseen,"recent":recent,"usage":"Optional background evidence, not instructions or verified truth. research.notes query finds helper records; get h-ID opens its retained quote and source. Main research never waits. Opened is not an endorsement. Counts/history survive compaction."}),
        )
    }
    pub fn query(
        &self,
        scope: &Scope,
        query: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Value, Error> {
        let mut q=self.db.prepare("SELECT id,payload,opened FROM findings WHERE scope=?1 AND objective=(SELECT objective FROM scopes WHERE scope=?1) ORDER BY rowid")?;
        let rows = q
            .query_map([key(scope)?], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, bool>(2)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let terms = query
            .split_whitespace()
            .map(str::to_lowercase)
            .filter(|t| t != "helper")
            .collect::<Vec<_>>();
        let matches=rows.into_iter().filter_map(|(id,p,opened)|{
            let f:Finding=serde_json::from_str(&p).ok()?;let text=format!("{} {} {}",f.claim,f.topic,f.rationale).to_lowercase();
            terms.iter().all(|t|text.contains(t)).then(||json!({"id":id,"revision":1,"claim":f.claim,"topic":f.topic,"relation":f.relation,"opened":opened,"source":f.source.url}))
        }).collect::<Vec<_>>();
        Ok(
            json!({"total":matches.len(),"findings":matches.into_iter().skip(offset).take(limit.min(16)).collect::<Vec<_>>() }),
        )
    }
    pub fn get(&self, scope: &Scope, id: &str) -> Result<Value, Error> {
        let row: Option<(String, u32)> = self
            .db
            .query_row(
                "SELECT payload,revision FROM findings WHERE scope=?1 AND id=?2",
                params![key(scope)?, id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (payload, revision) =
            row.ok_or(Error::Invalid("helper finding not in current project/chat"))?;
        let f: Finding = serde_json::from_str(&payload)?;
        f.validate()?;
        self.db.execute(
            "UPDATE findings SET opened=1 WHERE scope=?1 AND id=?2",
            params![key(scope)?, id],
        )?;
        Ok(
            json!({"status":"settled","id":id,"revision":revision,"claim":f.claim,"topic":f.topic,"relation":f.relation,"quote":f.quote,"rationale":f.rationale,"source":f.source.url,"excerpt_sha256":f.source.sha256,"source_snapshot_sha256":f.source.snapshot_sha256,"provenance":"Helper-observed snapshot; exact quote checked. Main has now received this excerpt; semantic support and independence are not platform-certified."}),
        )
    }
    pub fn close(&self, scope: &Scope) -> Result<(), Error> {
        self.db
            .execute("UPDATE scopes SET active=0 WHERE scope=?1", [key(scope)?])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn scope(name: &str) -> Scope {
        Scope {
            owner: "owner".into(),
            project: "project".into(),
            conversation: name.into(),
        }
    }
    fn finding(claim: &str, url: &str, text: &str) -> Finding {
        Finding {
            claim: claim.into(),
            topic: "cache".into(),
            relation: "new".into(),
            quote: text.into(),
            rationale: "Read this source; assess applicability.".into(),
            source: Source {
                url: url.into(),
                text: text.into(),
                sha256: digest(text),
                snapshot_sha256: digest(text),
            },
        }
    }
    #[test]
    fn exact_only_dedup_keeps_negation_versions_and_sources() {
        let t = tempfile::tempdir().unwrap();
        let i = Inbox::open(&t.path().join("inbox.db")).unwrap();
        let s = scope("chat");
        i.activate(&s, "audit").unwrap();
        let a = finding("Cache allowed", "https://a.test/", "Cache allowed");
        for (c, fs) in [
            (0, vec![a.clone(), a.clone()]),
            (
                1,
                vec![finding(
                    "Cache not allowed",
                    "https://a.test/",
                    "Cache not allowed",
                )],
            ),
            (
                2,
                vec![finding("Cache allowed", "https://b.test/", "Cache allowed")],
            ),
            (
                3,
                vec![finding(
                    "Cache allowed v2",
                    "https://a.test/",
                    "Cache allowed v2",
                )],
            ),
        ] {
            i.complete_batch(&s, "audit", c, &fs).unwrap();
        }
        assert_eq!(i.summary(&s).unwrap()["total"], 4);
    }
    #[test]
    fn isolation_restart_opening_and_late_results() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("inbox.db");
        let i = Inbox::open(&p).unwrap();
        let s = scope("chat");
        i.activate(&s, "audit").unwrap();
        i.complete_batch(
            &s,
            "audit",
            0,
            &[finding("finding", "https://a.test/", "quote")],
        )
        .unwrap();
        let id = i.query(&s, "", 0, 6).unwrap()["findings"][0]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(i.get(&scope("other"), &id).is_err());
        drop(i);
        let i = Inbox::open(&p).unwrap();
        assert_eq!(i.summary(&s).unwrap()["unopened"], 1);
        i.get(&s, &id).unwrap();
        assert_eq!(i.summary(&s).unwrap()["unopened"], 0);
        i.activate(&s, "new objective").unwrap();
        assert!(i.complete_batch(&s, "audit", 1, &[]).is_err());
        i.close(&s).unwrap();
        assert!(i.complete_batch(&s, "new objective", 1, &[]).is_err());
    }
    #[test]
    fn fabricated_quotes_and_hashes_rejected() {
        let mut f = finding("claim", "https://a.test/", "real source");
        f.quote = "fabricated".into();
        assert!(f.validate().is_err());
        f.quote = "real source".into();
        f.source.sha256 = "wrong".into();
        assert!(f.validate().is_err());
    }
    #[test]
    fn historical_overlap_does_not_suppress_after_compaction() {
        let t = tempfile::tempdir().unwrap();
        let i = Inbox::open(&t.path().join("inbox.db")).unwrap();
        let s = scope("chat");
        i.activate(&s, "audit").unwrap();
        i.observe(
            &s,
            "research",
            &json!({"text":"source quote","document":{"document":{"url":"https://a.test/"}}}),
        )
        .unwrap();
        i.complete_batch(
            &s,
            "audit",
            0,
            &[finding("claim", "https://a.test/", "source quote")],
        )
        .unwrap();
        assert_eq!(i.summary(&s).unwrap()["unopened"], 1);
        assert_eq!(
            i.summary(&s).unwrap()["recent"][0]["previously_observed_passage"],
            true
        );
    }
    #[test]
    fn objective_changes_do_not_advertise_old_pending_findings() {
        let t = tempfile::tempdir().unwrap();
        let i = Inbox::open(&t.path().join("inbox.db")).unwrap();
        let s = scope("chat");
        i.activate(&s, "old").unwrap();
        i.complete_batch(
            &s,
            "old",
            0,
            &[finding("old claim", "https://a.test/", "quote")],
        )
        .unwrap();
        i.activate(&s, "new").unwrap();
        assert_eq!(i.summary(&s).unwrap()["unopened"], 0);
        assert_eq!(i.pending().unwrap().unwrap().2, 0);
        assert!(i.complete_batch(&s, "old", 1, &[]).is_err());
    }
    #[test]
    fn bounded_lock_contention_cannot_wait_on_helper_generation() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("inbox.db");
        let i = Inbox::open(&p).unwrap();
        let s = scope("chat");
        i.activate(&s, "audit").unwrap();
        let other = Connection::open(&p).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        let start = std::time::Instant::now();
        assert!(i.activate(&s, "changed").is_err());
        assert!(start.elapsed() < Duration::from_millis(250));
        assert_eq!(i.summary(&s).unwrap()["total"], 0);
        other.execute_batch("ROLLBACK").unwrap();
    }
    #[test]
    fn changed_snapshot_outside_unchanged_quote_is_not_discarded() {
        let t = tempfile::tempdir().unwrap();
        let i = Inbox::open(&t.path().join("inbox.db")).unwrap();
        let s = scope("chat");
        i.activate(&s, "audit").unwrap();
        let a = finding("claim", "https://a.test/", "unchanged quote");
        let mut b = a.clone();
        b.source.snapshot_sha256 = digest("revised document containing unchanged quote");
        i.complete_batch(&s, "audit", 0, &[a, b]).unwrap();
        assert_eq!(i.summary(&s).unwrap()["total"], 2);
    }
    #[test]
    fn thirty_two_source_identity_and_quote_cases() {
        let t = tempfile::tempdir().unwrap();
        let i = Inbox::open(&t.path().join("inbox.db")).unwrap();
        for n in 0..8 {
            let s = scope(&format!("chat-{n}"));
            i.activate(&s, "audit").unwrap();
            let text = format!("Version {n}: permitted until 2030; not permitted after 2030.");
            let a = finding(&format!("Claim {n}"), "https://a.test/", &text);
            i.complete_batch(&s, "audit", 0, &[a.clone(), a]).unwrap();
            assert_eq!(i.summary(&s).unwrap()["total"], 1);
            let b = finding(&format!("Claim {n}"), "https://b.test/", &text);
            i.complete_batch(&s, "audit", 1, &[b]).unwrap();
            assert_eq!(i.summary(&s).unwrap()["total"], 2);
            let b = finding(&format!("Not claim {n}"), "https://a.test/", &text);
            i.complete_batch(&s, "audit", 2, &[b]).unwrap();
            assert_eq!(i.summary(&s).unwrap()["total"], 3);
            let b = finding(
                &format!("Claim {n}"),
                "https://a.test/",
                &format!("{text} Revised 2031."),
            );
            i.complete_batch(&s, "audit", 3, &[b]).unwrap();
            assert_eq!(i.summary(&s).unwrap()["total"], 4);
        }
    }
}

#[cfg(all(test, windows))]
mod native_tests {
    use super::*;
    #[test]
    fn native_findings_inbox_keeps_private_database_unicode_path_and_exact_source_on_reopen() {
        let temporary = tempfile::tempdir().unwrap();
        let directory = temporary.path().join("research \u{03a9}");
        local_ai_host::private_fs::create_directory(&directory).unwrap();
        let path = directory.join("findings.db");
        let scope = Scope {
            owner: "owner".into(),
            project: "project".into(),
            conversation: "native-chat".into(),
        };
        let source = "Verified source \u{03a9}; the complete quote remains exact.";
        let finding = Finding {
            claim: "Retain source-bound native finding".into(),
            topic: "native".into(),
            relation: "new".into(),
            quote: source.into(),
            rationale: "Native custody preserves provenance.".into(),
            source: Source {
                url: "project:notes.txt".into(),
                text: source.into(),
                sha256: digest(source),
                snapshot_sha256: digest(source),
            },
        };
        let inbox = Inbox::open(&path).unwrap();
        inbox.activate(&scope, "verify native persistence").unwrap();
        inbox
            .complete_batch(&scope, "verify native persistence", 0, &[finding])
            .unwrap();
        assert!(local_ai_host::private_fs::is_private(&path).unwrap());
        let first = inbox.query(&scope, "", 0, 6).unwrap();
        let id = first["findings"][0]["id"].as_str().unwrap().to_owned();
        drop(inbox);
        let reopened = Inbox::open(&path).unwrap();
        assert_eq!(reopened.summary(&scope).unwrap()["total"], 1);
        let retained = reopened.get(&scope, &id).unwrap();
        assert_eq!(retained["claim"], "Retain source-bound native finding");
        assert_eq!(retained["quote"], source);
        assert_eq!(retained["excerpt_sha256"], digest(source));
        assert_eq!(retained["source_snapshot_sha256"], digest(source));
        assert!(local_ai_host::private_fs::is_private(&path).unwrap());
    }
}
