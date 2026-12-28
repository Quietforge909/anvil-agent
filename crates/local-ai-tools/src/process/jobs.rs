use super::{LinuxProcessRunner, ProcessRunOutput, ProcessRunRequest, ProcessRunnerError};
use local_ai_core::{JobId, Sha256Digest};
use local_ai_store::EvidenceStore;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread::{self, JoinHandle};
use thiserror::Error;

const RECEIPT_VERSION: u32 = 1;
const MAXIMUM_JOBS: usize = 1_024;

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessJobStartRequest {
    pub job_id: JobId,
    pub process: ProcessRunRequest,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessJobStatusRequest {
    pub job_id: JobId,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessJobCancelRequest {
    pub job_id: JobId,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessJobState {
    Running,
    CancellationRequested,
    Finished,
    Failed,
}

#[derive(Clone, Debug, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessJobFailure {
    pub code: String,
    pub message: String,
}

#[derive(Clone, Debug, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessJobStartReceipt {
    pub version: u32,
    pub job_id: JobId,
    pub request_sha256: Sha256Digest,
    pub state: ProcessJobState,
    pub started_at_ms: i64,
}

#[derive(Clone, Debug, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessJobStatusReceipt {
    pub version: u32,
    pub job_id: JobId,
    pub request_sha256: Sha256Digest,
    pub state: ProcessJobState,
    pub cancel_requested: bool,
    pub started_at_ms: i64,
    pub observed_at_ms: i64,
    pub result: Option<ProcessRunOutput>,
    pub failure: Option<ProcessJobFailure>,
}

enum WorkerResult {
    Finished(Box<ProcessRunOutput>),
    Failed(ProcessJobFailure),
}

struct JobRecord {
    request_sha256: Sha256Digest,
    started_at_ms: i64,
    cancel: Arc<AtomicBool>,
    receiver: Receiver<WorkerResult>,
    worker: Option<JoinHandle<()>>,
    settled: Option<WorkerResult>,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct JobManagerIdentity {
    version: u32,
    process_configuration_sha256: Sha256Digest,
    process_isolation_profile_sha256: Sha256Digest,
    maximum_jobs: usize,
}

pub struct LinuxBackgroundJobManager {
    profile: super::ProcessSandboxProfile,
    evidence_root: PathBuf,
    configuration_sha256: Sha256Digest,
    process_isolation_profile_sha256: Sha256Digest,
    maximum_jobs: usize,
    jobs: BTreeMap<JobId, JobRecord>,
}

impl LinuxBackgroundJobManager {
    /// Create an in-process background-job manager from an already qualified
    /// process runner.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessJobManagerError`] for invalid capacity or identity
    /// serialization.
    pub fn new(
        runner: &LinuxProcessRunner<'_>,
        maximum_jobs: usize,
    ) -> Result<Self, ProcessJobManagerError> {
        if maximum_jobs == 0 || maximum_jobs > MAXIMUM_JOBS {
            return Err(ProcessJobManagerError::InvalidCapacity);
        }
        let process_isolation_profile_sha256 = runner.isolation_profile_sha256();
        let manager_identity = JobManagerIdentity {
            version: RECEIPT_VERSION,
            process_configuration_sha256: runner.configuration_sha256(),
            process_isolation_profile_sha256,
            maximum_jobs,
        };
        let configuration_sha256 = Sha256Digest::hash(&serde_json::to_vec(&manager_identity)?);
        Ok(Self {
            profile: runner.profile().clone(),
            evidence_root: runner.evidence_root().to_owned(),
            configuration_sha256,
            process_isolation_profile_sha256,
            maximum_jobs,
            jobs: BTreeMap::new(),
        })
    }

    #[must_use]
    pub const fn configuration_sha256(&self) -> Sha256Digest {
        self.configuration_sha256
    }

    #[must_use]
    pub const fn isolation_profile_sha256(&self) -> Sha256Digest {
        self.process_isolation_profile_sha256
    }

    #[must_use]
    pub fn profile(&self) -> &super::ProcessSandboxProfile {
        &self.profile
    }

    #[must_use]
    pub fn active_jobs(&self) -> usize {
        self.jobs
            .values()
            .filter(|job| job.settled.is_none())
            .count()
    }

    /// Start one process in a worker so the controller can continue handling
    /// chat and other actions.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessJobManagerError`] for invalid time/identity, duplicate
    /// identity, exhausted capacity, or worker creation failure.
    pub fn start(
        &mut self,
        request: &ProcessJobStartRequest,
        started_at_ms: i64,
    ) -> Result<ProcessJobStartReceipt, ProcessJobManagerError> {
        if !request.job_id.is_v7() || started_at_ms <= 0 {
            return Err(ProcessJobManagerError::InvalidRequest);
        }
        if self.jobs.contains_key(&request.job_id) {
            return Err(ProcessJobManagerError::JobExists(request.job_id));
        }
        if self.active_jobs() >= self.maximum_jobs {
            return Err(ProcessJobManagerError::Capacity);
        }
        let request_sha256 = Sha256Digest::hash(&serde_json::to_vec(request)?);
        let process = request.process.clone();
        let profile = self.profile.clone();
        let evidence_root = self.evidence_root.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let (sender, receiver) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name(format!("local-ai-job-{}", request.job_id))
            .spawn(move || {
                let result = run_worker(profile, evidence_root, &process, &worker_cancel);
                let _ = sender.send(result);
            })?;
        self.jobs.insert(
            request.job_id,
            JobRecord {
                request_sha256,
                started_at_ms,
                cancel,
                receiver,
                worker: Some(worker),
                settled: None,
            },
        );
        Ok(ProcessJobStartReceipt {
            version: RECEIPT_VERSION,
            job_id: request.job_id,
            request_sha256,
            state: ProcessJobState::Running,
            started_at_ms,
        })
    }

    /// Observe one job without blocking the controller on the process.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessJobManagerError`] for an invalid timestamp, unknown
    /// job, disconnected worker, or failed join.
    pub fn status(
        &mut self,
        request: ProcessJobStatusRequest,
        observed_at_ms: i64,
    ) -> Result<ProcessJobStatusReceipt, ProcessJobManagerError> {
        if observed_at_ms <= 0 {
            return Err(ProcessJobManagerError::InvalidRequest);
        }
        let record = self
            .jobs
            .get_mut(&request.job_id)
            .ok_or(ProcessJobManagerError::UnknownJob(request.job_id))?;
        settle_if_ready(record)?;
        Ok(status_receipt(request.job_id, record, observed_at_ms))
    }

    /// Request cancellation. The subsequent status receipt proves when the
    /// isolated process group actually stopped.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessJobManagerError`] for an invalid timestamp, unknown
    /// job, disconnected worker, or failed join.
    pub fn cancel(
        &mut self,
        request: ProcessJobCancelRequest,
        observed_at_ms: i64,
    ) -> Result<ProcessJobStatusReceipt, ProcessJobManagerError> {
        if observed_at_ms <= 0 {
            return Err(ProcessJobManagerError::InvalidRequest);
        }
        let record = self
            .jobs
            .get_mut(&request.job_id)
            .ok_or(ProcessJobManagerError::UnknownJob(request.job_id))?;
        settle_if_ready(record)?;
        if record.settled.is_none() {
            record.cancel.store(true, Ordering::Release);
        }
        Ok(status_receipt(request.job_id, record, observed_at_ms))
    }
}

impl Drop for LinuxBackgroundJobManager {
    fn drop(&mut self) {
        for record in self.jobs.values_mut() {
            if record.settled.is_none() {
                record.cancel.store(true, Ordering::Release);
            }
        }
        for record in self.jobs.values_mut() {
            if let Some(worker) = record.worker.take() {
                let _ = worker.join();
            }
        }
    }
}

fn run_worker(
    profile: super::ProcessSandboxProfile,
    evidence_root: PathBuf,
    process: &ProcessRunRequest,
    cancel: &AtomicBool,
) -> WorkerResult {
    let result = (|| {
        let evidence = EvidenceStore::open(evidence_root)?;
        let runner = LinuxProcessRunner::new(profile, &evidence)?;
        runner.run(process, &mut || cancel.load(Ordering::Acquire))
    })();
    match result {
        Ok(output) => WorkerResult::Finished(Box::new(output)),
        Err(error) => WorkerResult::Failed(process_failure(&error)),
    }
}

fn settle_if_ready(record: &mut JobRecord) -> Result<(), ProcessJobManagerError> {
    if record.settled.is_some() {
        return Ok(());
    }
    match record.receiver.try_recv() {
        Ok(result) => {
            if let Some(worker) = record.worker.take() {
                worker
                    .join()
                    .map_err(|_| ProcessJobManagerError::WorkerPanicked)?;
            }
            record.settled = Some(result);
        }
        Err(TryRecvError::Empty) => {}
        Err(TryRecvError::Disconnected) => {
            if let Some(worker) = record.worker.take() {
                let _ = worker.join();
            }
            return Err(ProcessJobManagerError::WorkerDisconnected);
        }
    }
    Ok(())
}

fn status_receipt(
    job_id: JobId,
    record: &JobRecord,
    observed_at_ms: i64,
) -> ProcessJobStatusReceipt {
    let cancel_requested = record.cancel.load(Ordering::Acquire);
    let (state, result, failure) = match &record.settled {
        Some(WorkerResult::Finished(output)) => (
            ProcessJobState::Finished,
            Some(output.as_ref().clone()),
            None,
        ),
        Some(WorkerResult::Failed(failure)) => {
            (ProcessJobState::Failed, None, Some(failure.clone()))
        }
        None if cancel_requested => (ProcessJobState::CancellationRequested, None, None),
        None => (ProcessJobState::Running, None, None),
    };
    ProcessJobStatusReceipt {
        version: RECEIPT_VERSION,
        job_id,
        request_sha256: record.request_sha256,
        state,
        cancel_requested,
        started_at_ms: record.started_at_ms,
        observed_at_ms,
        result,
        failure,
    }
}

fn process_failure(error: &ProcessRunnerError) -> ProcessJobFailure {
    let code = match error {
        ProcessRunnerError::InvalidProfile(_) => "invalid_profile",
        ProcessRunnerError::UnknownProgram(_) => "unknown_program",
        ProcessRunnerError::ExecutableIdentityChanged(_) => "executable_identity_changed",
        ProcessRunnerError::RuntimeTree(_) => "runtime_tree_identity_changed",
        ProcessRunnerError::InvalidWorkingDirectory => "invalid_working_directory",
        ProcessRunnerError::InvalidEnvironment => "invalid_environment",
        ProcessRunnerError::LimitExceeded => "limit_exceeded",
        ProcessRunnerError::Isolation(_) => "isolation_failed",
        ProcessRunnerError::TerminalIsolation(_) => "terminal_isolation_failed",
        ProcessRunnerError::Evidence(_) => "evidence_failed",
        ProcessRunnerError::Json(_) => "policy_json_failed",
        ProcessRunnerError::Io(_) => "io_failed",
    };
    ProcessJobFailure {
        code: code.into(),
        message: error.to_string(),
    }
}

#[derive(Debug, Error)]
pub enum ProcessJobManagerError {
    #[error("background job manager capacity is invalid")]
    InvalidCapacity,
    #[error("background job request or timestamp is invalid")]
    InvalidRequest,
    #[error("background job capacity is exhausted")]
    Capacity,
    #[error("background job {0} already exists")]
    JobExists(JobId),
    #[error("background job {0} is unknown")]
    UnknownJob(JobId),
    #[error("background job worker disconnected without a result")]
    WorkerDisconnected,
    #[error("background job worker panicked")]
    WorkerPanicked,
    #[error("background job worker could not start: {0}")]
    WorkerStart(#[from] std::io::Error),
    #[error("background job JSON failed: {0}")]
    Json(#[from] serde_json::Error),
}
