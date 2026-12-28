//! Advisory, restart-rebuilt observations. These never start/cancel processes,
//! claim task verification, or consume a model turn.
use super::*;
use std::sync::{Mutex, OnceLock};
static WATCHED: OnceLock<Mutex<BTreeSet<PathBuf>>> = OnceLock::new();
impl LinuxDurableProcessManager {
    pub(super) fn restore_progress_observers(&self) {
        if let Ok(entries) = fs::read_dir(&self.profile.state_root) {
            for entry in entries.flatten() {
                if let Some(id) = entry
                    .file_name()
                    .to_str()
                    .and_then(|s| serde_json::from_value::<JobId>(serde_json::json!(s)).ok())
                {
                    if entry.path().join(REQUEST_FILE).is_file()
                        && needs_observation(&entry.path(), self.configuration_sha256)
                    {
                        self.watch_progress(id);
                    }
                }
            }
        }
    }
    pub(super) fn watch_progress(&self, id: JobId) {
        let path = self.job_directory(id).join("progress.json");
        let Ok(mut watched) = WATCHED.get_or_init(|| Mutex::new(BTreeSet::new())).lock() else {
            return;
        };
        if !watched.insert(path.clone()) {
            return;
        }
        drop(watched);
        let manager = self.clone();
        let spawn_path = path.clone();
        let spawn = std::thread::Builder::new()
            .name(format!("job-observe-{id}"))
            .spawn(move || {
                let _registration = ProgressRegistration(spawn_path.clone());
                loop {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
                    .unwrap_or(0);
                let receipt = match manager.reconcile(id, now) {
                    Ok(receipt) => receipt,
                    Err(error) => {
                        let _ = write_snapshot(&spawn_path, &serde_json::json!({
                            "job_id": id, "observed_at_ms": now, "outcome": "unknown",
                            "observation_error": error.to_string(), "requirements_verified": false
                        }));
                        if !manager.job_directory(id).join(REQUEST_FILE).exists() {
                            break;
                        }
                        std::thread::sleep(Duration::from_secs(5));
                        continue;
                    }
                };
                let completed = receipt.result.is_some();
                let directory = manager.job_directory(id);
                // Successful supervisor publication removes transient live logs.
                // Its retained, hash-bound result is authoritative after that point.
                let (stdout, stderr) = match receipt.result.as_ref().map(|r| &r.outcome) {
                    Some(DurableSupervisorOutcome::Process(output)) => (
                        completed_tail(&output.stdout), completed_tail(&output.stderr)
                    ),
                    _ => (tail(&directory.join(LIVE_STDOUT_FILE)), tail(&directory.join(LIVE_STDERR_FILE)))
                };
                let value = serde_json::json!({
                    "job_id": id, "observed_at_ms": now,
                    "outcome": if completed { "completion_observed" } else { "pending" },
                    "state": receipt.state, "receipt": receipt, "requirements_verified": false,
                    "stdout_tail": stdout, "stderr_tail": stderr
                });
                let _ = write_snapshot(&spawn_path, &value);
                if completed { break; }
                std::thread::sleep(Duration::from_secs(5));
                }
            });
        // A transient thread-creation failure must allow a later reopen to retry.
        if spawn.is_err()
            && let Ok(mut watched) = WATCHED.get().expect("initialized").lock()
        {
            watched.remove(&path);
        }
    }
}
fn tail(path: &Path) -> String {
    use std::io::{Seek, SeekFrom};
    let Ok(mut f) = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
    else {
        return String::new();
    };
    let Ok(meta) = f.metadata() else {
        return String::new();
    };
    if !meta.is_file() {
        return String::new();
    }
    let _ = f.seek(SeekFrom::Start(meta.len().saturating_sub(8192)));
    let mut b = Vec::new();
    let _ = f.take(8192).read_to_end(&mut b);
    String::from_utf8_lossy(&b).into_owned()
}
fn write_snapshot(path: &Path, value: &serde_json::Value) -> std::io::Result<()> {
    let mut file = NamedTempFile::new_in(
        path.parent()
            .ok_or_else(|| std::io::Error::other("missing progress parent"))?,
    )?;
    file.as_file_mut()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    serde_json::to_writer(&mut file, value)?;
    file.flush()?;
    file.persist(path).map_err(|e| e.error)?;
    Ok(())
}

fn completed_tail(stream: &super::super::ProcessStreamOutput) -> String {
    let text = if stream.tail_text.is_empty() {
        &stream.head_text
    } else {
        &stream.tail_text
    };
    let mut start = text.len().saturating_sub(8192);
    while !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].to_owned()
}

// Completed snapshots survive reopen without rescanning old processes. A stale
// pending snapshot must be refreshed if its supervisor finished while we were down.
fn needs_observation(directory: &Path, configuration: Sha256Digest) -> bool {
    if !directory.join(RESULT_FILE).is_file() {
        return true;
    }
    let path = directory.join("progress.json");
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return true;
    };
    if !meta.is_file() || meta.len() > 8 * 1024 * 1024 {
        return true;
    }
    let Ok(bytes) = fs::read(path) else {
        return true;
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return true;
    };
    value["outcome"] != "completion_observed"
        || value["receipt"]["result"].is_null()
        || value["receipt"]["configuration_sha256"] != serde_json::json!(configuration)
}
struct ProgressRegistration(PathBuf);
impl Drop for ProgressRegistration {
    fn drop(&mut self) {
        if let Some(watched) = WATCHED.get()
            && let Ok(mut watched) = watched.lock()
        {
            watched.remove(&self.0);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reopen_refreshes_stale_pending_even_after_supervisor_completion() {
        let dir = tempfile::tempdir().unwrap();
        let configuration = Sha256Digest::hash(b"selected configuration");
        fs::write(dir.path().join(RESULT_FILE), b"retained result").unwrap();
        let path = dir.path().join("progress.json");
        fs::write(&path, br#"{"outcome":"pending"}"#).unwrap();
        assert!(needs_observation(dir.path(), configuration));
        let complete = serde_json::json!({"outcome":"completion_observed",
            "receipt":{"result":{"observed":true},"configuration_sha256":configuration}});
        fs::write(&path, serde_json::to_vec(&complete).unwrap()).unwrap();
        assert!(!needs_observation(dir.path(), configuration));
        assert!(needs_observation(
            dir.path(),
            Sha256Digest::hash(b"other configuration")
        ));
    }
}
