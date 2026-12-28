use local_ai_core::{ActionId, Sha256Digest};
use rustix::fs::{FlockOperation, flock};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest as _, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use super::Result;
use super::types::{Artifact, Plan, Progress, State};

pub fn now_ms() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

pub fn hash(path: &Path) -> Result<Sha256Digest> {
    let mut file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(format!("not a regular file: {}", path.display()).into());
    }
    let mut digest = Sha256::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        digest.update(&buffer[..n]);
    }
    Ok(Sha256Digest::from_bytes(digest.finalize().into()))
}

pub fn verify(artifact: &Artifact) -> Result<()> {
    if hash(&artifact.path)? != artifact.sha256 {
        return Err(format!("artifact changed: {}", artifact.path.display()).into());
    }
    Ok(())
}

pub fn read<T: DeserializeOwned>(path: &Path) -> Result<T> {
    const LIMIT: u64 = 32 * 1024 * 1024;
    let mut bytes = Vec::new();
    File::open(path)?.take(LIMIT + 1).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len())? > LIMIT {
        return Err("comparison state / manifest exceeds 32 MiB".into());
    }
    Ok(serde_json::from_slice(&bytes)?)
}

pub fn write<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let parent = path.parent().ok_or("output needs a parent")?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer_pretty(temporary.as_file_mut(), value)?;
    temporary.write_all(b"\n")?;
    temporary.as_file().sync_all()?;
    temporary.persist(path)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub fn directory(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    Ok(())
}

pub fn log(path: &Path) -> Result<()> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.sync_all()?;
    Ok(())
}

pub fn lock(root: &Path) -> Result<File> {
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(root.join("runner.lock"))?;
    flock(&lock, FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| "this comparison queue already has a runner")?;
    Ok(lock)
}

pub fn open(root: &Path, plan: &Plan, executable: &Path) -> Result<State> {
    let plan_sha256 = Sha256Digest::hash(&serde_json::to_vec(plan)?);
    let runner_sha256 = hash(executable)?;
    let path = root.join("state.json");
    if path.exists() {
        let state: State = read(&path)?;
        if state.schema != "local-ai.comparison-execution-state.v1"
            || state.plan_sha256 != plan_sha256
            || state.runner_sha256 != runner_sha256
            || state.rows.len() != plan.cells.len()
        {
            return Err("resume requires the unchanged plan and runner executable".into());
        }
        let frozen: Plan = read(&root.join("plan.json"))?;
        if Sha256Digest::hash(&serde_json::to_vec(&frozen)?) != plan_sha256 {
            return Err("frozen comparison plan changed".into());
        }
        for row in &state.rows {
            if let Progress::Finished(receipt) = row {
                for log in &receipt.logs {
                    verify(log)?;
                }
            }
        }
        return Ok(state);
    }
    if root.join("cells").exists() {
        return Err("comparison state is missing from a used run directory".into());
    }
    let state = State {
        schema: "local-ai.comparison-execution-state.v1".into(),
        plan_sha256,
        runner_sha256,
        run_id: ActionId::new().to_string(),
        rows: plan.cells.iter().map(|_| Progress::Pending).collect(),
    };
    write(&root.join("plan.json"), plan)?;
    write(&path, &state)?;
    Ok(state)
}

pub fn summary(root: &Path, plan: &Plan, state: &State) -> Result<bool> {
    let mut all_commands_succeeded = true;
    let mut finished = 0;
    let rows: Vec<_> = plan
        .cells
        .iter()
        .zip(&state.rows)
        .map(|(cell, row)| {
            if let Progress::Finished(receipt) = row {
                finished += 1;
                all_commands_succeeded &= receipt.outcome == super::types::Outcome::Completed
                    && receipt.cleanup_error.is_none();
            } else {
                all_commands_succeeded = false;
            }
            serde_json::json!({"id":cell.id,"platform":cell.platform,"progress":row})
        })
        .collect();
    write(
        &root.join("summary.json"),
        &serde_json::json!({
            "schema":"local-ai.comparison-execution-summary.v1",
            "plan_sha256":state.plan_sha256,
            "complete":finished == plan.cells.len(),
            "finished":finished,
            "total":plan.cells.len(),
            "all_commands_succeeded":all_commands_succeeded,
            "benchmark_verdict":"not_evaluated_by_runner",
            "rows":rows
        }),
    )?;
    Ok(all_commands_succeeded)
}
