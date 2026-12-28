//! Bounded opportunistic intake of desktop-verified project text. This is a
//! queue receipt cache, never an index/readiness assertion or source authority.
use super::*;
use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

const PROJECTS: usize = 64;
const RECEIPTS: usize = 1024;
const VISITS: usize = 64;
const DOCUMENTS: usize = 4;
const TEXT_BYTES: u64 = 1024 * 1024;
const RETRY_AFTER: Duration = Duration::from_secs(30);
type Key = (PathBuf, Sha256Digest);
type Cache = VecDeque<(Key, Arc<Mutex<State>>)>;
static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();

struct State {
    revision: Sha256Digest,
    cursor: usize,
    accepted: BTreeMap<Sha256Digest, Instant>,
    indexed: usize,
}
pub(super) struct Intake {
    state: Option<Arc<Mutex<State>>>,
    revision: Sha256Digest,
    queued: usize,
    remaining: usize,
    oversized: usize,
    failed: usize,
    elapsed_ms: u64,
}
impl Intake {
    pub(super) fn elapsed_ms(&self) -> u64 {
        self.elapsed_ms
    }
    pub(super) fn detail(&self) -> String {
        format!(
            " Local source intake: {} queued, {} snapshot entries pending, {} oversized, {} failed; queue acceptance is not indexed readiness.",
            self.queued, self.remaining, self.oversized, self.failed
        )
    }
    pub(super) fn observe_coverage(&self, indexed: usize) {
        if let Some(state) = &self.state {
            let mut state = state.lock().unwrap_or_else(|error| error.into_inner());
            if state.revision != self.revision {
                return;
            }
            // A previously warm backend losing coverage must not remain cold
            // behind remembered queue acknowledgements. Next search retries.
            if indexed < state.indexed {
                state.accepted.clear();
                state.cursor = 0;
            }
            state.indexed = indexed;
        }
    }
}

pub(super) fn queue_current(
    project: &ProjectCatalog,
    snapshot: &ProjectSnapshot,
    binding: &crate::source_discovery::SourceDiscoveryBinding,
) -> Result<Intake, ProjectCatalogError> {
    let started = Instant::now();
    let mut report = Intake {
        state: None,
        revision: snapshot.workspace_revision,
        queued: 0,
        remaining: 0,
        oversized: 0,
        failed: 0,
        elapsed_ms: 0,
    };
    let Some(identity) = binding.configuration_identity() else {
        return Ok(report);
    };
    let key = (project.state_path().to_path_buf(), identity);
    let state = {
        let mut cache = CACHE
            .get_or_init(|| Mutex::new(VecDeque::new()))
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(index) = cache.iter().position(|(candidate, _)| *candidate == key) {
            let entry = cache.remove(index).expect("position exists");
            let state = Arc::clone(&entry.1);
            cache.push_back(entry);
            state
        } else {
            while cache.len() >= PROJECTS {
                cache.pop_front();
            }
            let state = Arc::new(Mutex::new(State {
                revision: snapshot.workspace_revision,
                cursor: 0,
                accepted: BTreeMap::new(),
                indexed: 0,
            }));
            cache.push_back((key, Arc::clone(&state)));
            state
        }
    };
    // Only this project's intake is serialized; unrelated projects and clients
    // never hold the global cache lock across filesystem/network work.
    let mut progress = state.lock().unwrap_or_else(|error| error.into_inner());
    if progress.revision != snapshot.workspace_revision {
        progress.revision = snapshot.workspace_revision;
        progress.cursor = 0;
        progress.indexed = 0;
    }
    if progress.cursor >= snapshot.files.len() {
        progress.cursor = 0;
    }
    let mut visits = 0;
    let mut documents: Vec<(Sha256Digest, String)> = Vec::new();
    while progress.cursor < snapshot.files.len() && visits < VISITS && documents.len() < DOCUMENTS {
        let file = &snapshot.files[progress.cursor];
        progress.cursor += 1;
        visits += 1;
        if file.readability != FileReadability::Text {
            continue;
        }
        if file.size_bytes > TEXT_BYTES {
            report.oversized += 1;
            continue;
        }
        if progress
            .accepted
            .get(&file.content_sha256)
            .is_some_and(|at| at.elapsed() < RETRY_AFTER)
        {
            continue;
        }
        if documents.iter().any(|(sha, _)| *sha == file.content_sha256) {
            continue;
        }
        // The snapshot remains authority. Locally reread its exact bytes; never
        // ask the service to open a project path or accept stale source text.
        let text = project.read_verified_text(&file.path, file.content_sha256)?;
        documents.push((file.content_sha256, text));
    }
    // Revalidate once for the bounded batch, not a full-project scan for every
    // document. Each read independently checked its exact expected content hash.
    if !documents.is_empty() {
        project.require_snapshot(snapshot.workspace_revision)?;
    }
    let had_documents = !documents.is_empty();
    for (sha, text) in documents {
        let queued = binding.queue_document(&text);
        if queued.is_ok() {
            while progress.accepted.len() >= RECEIPTS {
                if let Some(oldest) = progress
                    .accepted
                    .iter()
                    .min_by_key(|(_, at)| **at)
                    .map(|(sha, _)| *sha)
                {
                    progress.accepted.remove(&oldest);
                }
            }
            progress.accepted.insert(sha, Instant::now());
            report.queued += 1;
        } else {
            report.failed += 1;
        }
    }
    if had_documents {
        project.require_snapshot(snapshot.workspace_revision)?;
    }
    report.remaining = snapshot.files.len().saturating_sub(progress.cursor);
    drop(progress);
    report.state = Some(state);
    report.elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(report)
}
