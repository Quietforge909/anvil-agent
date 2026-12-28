//! One exact selected import, resumed without replacing foreign files.
use super::*;
use local_ai_core::Sha256Digest;
use local_ai_host::filesystem::{FileState, Root};
use rusqlite::{Connection, OptionalExtension, params};
use std::io::Read;

pub(super) struct ImportProgress {
    db: Connection,
    _lock: fs::File,
}
fn state(value: FileState) -> Value {
    json!([
        value.device,
        value.inode,
        value.size,
        value.mode,
        value.links,
        value.unix_owner,
        value.modified_seconds,
        value.modified_nanoseconds,
        value.changed_seconds,
        value.changed_nanoseconds
    ])
}
impl ImportProgress {
    pub fn path(control: &Path, id: &str) -> Result<PathBuf> {
        if !uuid::Uuid::parse_str(id).is_ok_and(|v| v.to_string() == id) {
            return Err("Invalid import identity".into());
        }
        Ok(control.join("device-imports").join(format!("{id}.sqlite")))
    }
    pub fn open(control: &Path, id: &str, binding: &Value, key: &Path) -> Result<Self> {
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::Sha256;
        let path = Self::path(control, id)?;
        ensure_directory(path.parent().ok_or("Import progress parent missing")?)?;
        let lock_path = path.with_extension("lock");
        let held = match private_fs::create_file(&lock_path, false) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                if fs::symlink_metadata(&lock_path)?.file_type().is_symlink()
                    || !private_fs::is_owner_private(&lock_path)?
                {
                    return Err("Import lock custody changed".into());
                }
                fs::File::open(&lock_path)?
            }
            Err(e) => return Err(e.into()),
        };
        held.lock()?;
        if !path.try_exists()? {
            private_fs::create_file(&path, false)?.sync_all()?;
        }
        if fs::symlink_metadata(&path)?.file_type().is_symlink()
            || !private_fs::is_owner_private(&path)?
        {
            return Err("Import progress custody changed".into());
        }
        let db = Connection::open(path)?;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        db.execute_batch("PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;CREATE TABLE IF NOT EXISTS identity(id INTEGER PRIMARY KEY CHECK(id=1),body TEXT NOT NULL,authentication TEXT NOT NULL);CREATE TABLE IF NOT EXISTS files(path TEXT PRIMARY KEY,blob TEXT NOT NULL,state TEXT NOT NULL,fingerprint TEXT);CREATE TABLE IF NOT EXISTS result(id INTEGER PRIMARY KEY CHECK(id=1),body TEXT NOT NULL)")?;
        let body = serde_json::to_string(binding)?;
        let mut mac = Hmac::<Sha256>::new_from_slice(&fs::read(key)?).map_err(io::Error::other)?;
        mac.update(b"local-ai.exact-device-import-progress.v1\0");
        mac.update(body.as_bytes());
        let signature = Sha256Digest::from_bytes(mac.finalize().into_bytes().into()).to_string();
        let old: Option<(String, String)> = db
            .query_row(
                "SELECT body,authentication FROM identity WHERE id=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((old, proof)) = old {
            if old != body || proof != signature {
                return Err(
                    "Resume this transfer with its exact original selection and destination".into(),
                );
            }
        } else {
            db.execute(
                "INSERT INTO identity VALUES(1,?,?)",
                params![body, signature],
            )?;
        }
        Ok(Self { db, _lock: held })
    }
    pub fn result(&self) -> Result<Option<Value>> {
        let raw: Option<String> = self
            .db
            .query_row("SELECT body FROM result WHERE id=1", [], |r| r.get(0))
            .optional()?;
        raw.map(|s| serde_json::from_str(&s).map_err(|e| Box::<dyn std::error::Error>::from(e)))
            .transpose()
    }
    pub fn finish(&self, value: &Value) -> Result<()> {
        self.db.execute(
            "INSERT OR IGNORE INTO result VALUES(1,?)",
            [serde_json::to_string(value)?],
        )?;
        Ok(())
    }
    pub fn copy(
        &self,
        file: &super::super::devices::bundle::PortableFile,
        source: &Path,
        target: &Path,
    ) -> Result<()> {
        let parent = target.parent().ok_or("Selected file parent missing")?;
        ensure_directory(parent)?;
        let root = Root::open(parent)?;
        if root.path() != parent {
            return Err("Selected import directory changed".into());
        }
        let name = target
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("Invalid selected file name")?;
        let temporary = format!(".device-import-{}.pending", file.blob_id);
        let old: Option<(String, String, Option<String>)> = self
            .db
            .query_row(
                "SELECT blob,state,fingerprint FROM files WHERE path=?",
                [&file.path],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((blob, status, fingerprint)) = &old {
            if blob != &file.blob_id {
                return Err("Import file mapping changed".into());
            }
            if status == "copied" {
                let (_, actual) = root.open_read(name)?;
                if actual.links != 1
                    || fingerprint.as_deref()
                        != Some(serde_json::to_string(&state(actual))?.as_str())
                {
                    return Err(
                        "A copied destination file changed; owner changes were preserved".into(),
                    );
                }
                return Ok(());
            }
            if status != "prepared" {
                return Err("Invalid import file progress".into());
            }
        } else {
            if target.try_exists()? || parent.join(&temporary).try_exists()? {
                return Err(
                    "A foreign destination file already exists; it was not overwritten".into(),
                );
            }
            self.db.execute(
                "INSERT INTO files(path,blob,state)VALUES(?,?,'prepared')",
                params![file.path, file.blob_id],
            )?;
        }
        if target.try_exists()? {
            // Only the uncertain last publication is re-read on interrupted recovery.
            // Completed files are checked by cheap native metadata, never bulk rescanned.
            use sha2::{Digest, Sha256};
            let (mut existing, stamp) = root.open_read(name)?;
            if stamp.links != 1 || stamp.size < 0 || stamp.size as u64 != file.bytes {
                return Err("Uncertain destination publication differs; file preserved".into());
            }
            let mut hash = Sha256::new();
            let mut buffer = [0; 65536];
            loop {
                let n = existing.read(&mut buffer)?;
                if n == 0 {
                    break;
                }
                hash.update(&buffer[..n]);
            }
            if Sha256Digest::from_bytes(hash.finalize().into()) != file.sha256 {
                return Err("Uncertain destination publication differs; file preserved".into());
            }
        } else {
            if parent.join(&temporary).try_exists()? {
                let (_, stamp) = root.open_read(&temporary)?;
                if stamp.links != 1 || !private_fs::is_owner_private(&parent.join(&temporary))? {
                    return Err("Import temporary file custody changed".into());
                }
                root.remove_child(&temporary)?;
            }
            let mut input = fs::File::open(source)?;
            let mut output = root.create_private_child(&temporary, false)?;
            if io::copy(&mut input, &mut output)? != file.bytes {
                return Err("Selected import payload changed".into());
            }
            output.sync_all()?;
            drop(output);
            root.rename_child_no_replace(&temporary, name)?;
            root.sync()?;
        }
        let (_, stamp) = root.open_read(name)?;
        if stamp.links != 1 {
            return Err("Selected file custody changed".into());
        }
        self.db.execute(
            "UPDATE files SET state='copied',fingerprint=? WHERE path=?",
            params![serde_json::to_string(&state(stamp))?, file.path],
        )?;
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_import_resumes_owned_publication_and_preserves_foreign_or_changed_files() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let control = root.join("control");
        let target_root = root.join("target");
        private_fs::create_directory(&control).unwrap();
        private_fs::create_directory(&target_root).unwrap();
        let key = control.join("key");
        let mut f = private_fs::create_file(&key, false).unwrap();
        f.write_all(&[9; 32]).unwrap();
        drop(f);
        let id = uuid::Uuid::now_v7().to_string();
        let binding = json!({"id":id,"destination":target_root});
        let progress = ImportProgress::open(&control, &id, &binding, &key).unwrap();
        let source = root.join("payload");
        fs::write(&source, b"exact owned bytes").unwrap();
        let file = super::super::super::devices::bundle::PortableFile {
            blob_id: uuid::Uuid::now_v7().to_string(),
            path: "project/scene.cs".into(),
            bytes: 17,
            sha256: Sha256Digest::hash(b"exact owned bytes"),
        };
        let target = target_root.join("scene.cs");
        progress
            .db
            .execute(
                "INSERT INTO files(path,blob,state)VALUES(?,?,'prepared')",
                params![file.path, file.blob_id],
            )
            .unwrap();
        fs::write(&target, b"exact owned bytes").unwrap();
        progress.copy(&file, &source, &target).unwrap();
        drop(progress);
        let progress = ImportProgress::open(&control, &id, &binding, &key).unwrap();
        progress.copy(&file, &source, &target).unwrap();
        drop(progress);
        assert!(
            ImportProgress::open(
                &control,
                &id,
                &json!({"id":id,"destination":"another"}),
                &key
            )
            .is_err()
        );
        let progress = ImportProgress::open(&control, &id, &binding, &key).unwrap();
        fs::write(&target, b"owner changed it").unwrap();
        assert!(progress.copy(&file, &source, &target).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"owner changed it");
        let other = super::super::super::devices::bundle::PortableFile {
            path: "project/foreign.cs".into(),
            ..file.clone()
        };
        let foreign = target_root.join("foreign.cs");
        fs::write(&foreign, b"foreign owner file").unwrap();
        assert!(progress.copy(&other, &source, &foreign).is_err());
        assert_eq!(fs::read(foreign).unwrap(), b"foreign owner file");
    }
}
