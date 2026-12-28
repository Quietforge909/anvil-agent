//! Durable aliases for presentation only. Native identity and authorization stay unchanged.
use rusqlite::{params, Connection, OptionalExtension};
use std::{path::Path, time::{Duration, Instant}};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub fn enabled(section: &str) -> bool {
    local_ai_core::tool_presentation::var("LOCAL_AI_SHORT_REFERENCES")
        .unwrap_or_default()
        .split(',')
        .any(|s| s.trim() == section)
}

pub struct References(Connection);
impl References {
    pub fn open(root: &Path) -> Result<Self> {
        if !local_ai_host::is_canonical_path(root)? {
            return Err(
                "Short reference root must be an existing canonical absolute directory".into(),
            );
        }
        let path = root.join("short-references.sqlite");
        if path.exists() && std::fs::symlink_metadata(&path)?.file_type().is_symlink() {
            return Err("Short reference database cannot be a symlink".into());
        }
        let db = Connection::open(&path)?;
        initialize(&db)?;
        db.busy_timeout(Duration::from_secs(10))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(Self(db))
    }
    pub fn issue(&self, namespace: &str, prefix: &str, identity: &str) -> Result<String> {
        if namespace.is_empty()
            || namespace.len() > 512
            || prefix.len() != 1
            || !prefix.bytes().all(|b| b.is_ascii_alphabetic())
            || identity.is_empty()
            || identity.len() > 8192
        {
            return Err("Invalid short reference identity".into());
        }
        if let Some(n)=self.0.query_row("SELECT ordinal FROM short_refs WHERE namespace=? AND prefix=? AND identity=?",
            params![namespace,prefix,identity],|r|r.get::<_,i64>(0)).optional()? {
            return Ok(format!("{prefix}{}",base36(n as u64)));
        }
        // One SQLite write statement allocates atomically across connections.
        // Rows are never recycled, including after the represented object is retired.
        self.0.execute("INSERT INTO short_refs(namespace,prefix,ordinal,identity)
            SELECT ?1,?2,COALESCE(MAX(ordinal),0)+1,?3 FROM short_refs WHERE namespace=?1 AND prefix=?2
            ON CONFLICT(namespace,prefix,identity) DO NOTHING",params![namespace,prefix,identity])?;
        let n: i64 = self.0.query_row(
            "SELECT ordinal FROM short_refs WHERE namespace=? AND prefix=? AND identity=?",
            params![namespace, prefix, identity],
            |r| r.get(0),
        )?;
        Ok(format!("{prefix}{}", base36(n as u64)))
    }
    pub fn resolve(&self, namespace: &str, reference: &str) -> Result<Option<String>> {
        let Some((prefix, digits)) = reference.split_at_checked(1) else {
            return Ok(None);
        };
        if !prefix.is_ascii()
            || digits.is_empty()
            || !digits
                .bytes()
                .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
        {
            return Ok(None);
        }
        let Ok(n) = i64::from_str_radix(digits, 36) else {
            return Ok(None);
        };
        if n <= 0 || format!("{prefix}{}", base36(n as u64)) != reference {
            return Ok(None);
        }
        Ok(self
            .0
            .query_row(
                "SELECT identity FROM short_refs WHERE namespace=? AND prefix=? AND ordinal=?",
                params![namespace, prefix, n],
                |r| r.get(0),
            )
            .optional()?)
    }
}
fn initialize(db: &Connection) -> rusqlite::Result<()> {
    // Concurrent first opens can contend while changing journal mode. SQLite
    // may skip its busy handler for lock promotion, even with busy_timeout.
    // Retry only this idempotent initialization, within the existing ten-second
    // database wait budget. Tool effects and alias issuance are never replayed.
    let started = Instant::now();
    db.busy_timeout(Duration::ZERO)?;
    loop {
        match db.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
          CREATE TABLE IF NOT EXISTS short_refs(namespace TEXT NOT NULL,prefix TEXT NOT NULL,
          ordinal INTEGER NOT NULL,identity TEXT NOT NULL,
          PRIMARY KEY(namespace,prefix,ordinal),UNIQUE(namespace,prefix,identity));",
        ) {
            Ok(()) => return Ok(()),
            Err(error) if matches!(&error, rusqlite::Error::SqliteFailure(code, _)
                if code.code == rusqlite::ErrorCode::DatabaseBusy)
                && started.elapsed() < Duration::from_secs(10) => {
                    std::thread::sleep(Duration::from_millis(5));
                }
            Err(error) => return Err(error),
        }
    }
}
fn base36(mut n: u64) -> String {
    let mut out = Vec::new();
    loop {
        out.push(b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"[(n % 36) as usize] as char);
        n /= 36;
        if n == 0 {
            break;
        }
    }
    out.iter().rev().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn simultaneous_first_opens_keep_shared_and_distinct_aliases_stable() {
        for _ in 0..4 {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().canonicalize().unwrap();
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
            let threads: Vec<_> = (0..8).map(|index| {
                let root = root.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    let refs = References::open(&root).unwrap();
                    let shared = refs.issue("first-open", "R", "shared").unwrap();
                    let own = format!("worker-{index}");
                    let unique = refs.issue("first-open", "R", &own).unwrap();
                    assert_ne!(shared, unique);
                    assert_eq!(refs.resolve("first-open", &unique).unwrap().as_deref(), Some(own.as_str()));
                    shared
                })
            }).collect();
            let aliases: Vec<_> = threads.into_iter().map(|thread|thread.join().unwrap()).collect();
            assert!(aliases.iter().all(|alias| alias == &aliases[0]));
            let reopened = References::open(&root).unwrap();
            assert_eq!(reopened.issue("first-open", "R", "shared").unwrap(), aliases[0]);
            assert_eq!(reopened.0.query_row("SELECT COUNT(*) FROM short_refs", [], |row|row.get::<_,i64>(0)).unwrap(), 9);
        }
    }
    #[test]
    fn restart_growth_and_namespaces_never_retarget() {
        let t = tempfile::tempdir().unwrap();
        let r = References::open(t.path()).unwrap();
        assert_eq!(r.issue("owner", "P", "long-first").unwrap(), "P1");
        for i in 2..=1500 {
            let a = r.issue("owner", "P", &format!("long-{i}")).unwrap();
            assert_eq!(
                r.resolve("owner", &a).unwrap().as_deref(),
                Some(format!("long-{i}").as_str())
            );
        }
        drop(r);
        let r = References::open(t.path()).unwrap();
        assert_eq!(r.issue("owner", "P", "long-first").unwrap(), "P1");
        assert_eq!(r.resolve("foreign", "P1").unwrap(), None);
        for bad in [
            "P01",
            "P0",
            "p1",
            "P-1",
            "P99999999999999999999999999",
            "🦀1",
        ] {
            assert!(r.resolve("owner", bad).unwrap().is_none(), "{bad}");
        }
    }
    #[test]
    fn concurrent_allocation_is_unique_and_idempotent() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().to_owned();
        References::open(&root).unwrap();
        let threads = (0..6)
            .map(|thread| {
                let root = root.clone();
                std::thread::spawn(move || {
                    let r = References::open(&root).unwrap();
                    for n in 0..50 {
                        r.issue("chat", "F", &format!("{thread}-{n}")).unwrap();
                        assert_eq!(
                            r.issue("chat", "F", "same").unwrap(),
                            r.issue("chat", "F", "same").unwrap()
                        );
                    }
                })
            })
            .collect::<Vec<_>>();
        for t in threads {
            t.join().unwrap()
        }
        let r = References::open(&root).unwrap();
        let count: i64 =
            r.0.query_row("SELECT COUNT(*) FROM short_refs", [], |r| r.get(0))
                .unwrap();
        assert_eq!(count, 301);
    }
}
