use crate::{
    CodingQualificationBoundary, CodingQualificationBoundaryKind, CodingQualificationObserver,
    CodingQualificationReport,
};
use local_ai_core::Sha256Digest;
use local_ai_host::private_fs;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
#[cfg(test)]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};

const JOURNAL_VERSION: u16 = 1;
const JOURNAL_FILE: &str = "settled-boundaries.jsonl";
const MAX_COMPLETE_RECORD_BYTES: usize = 8 * 1024 * 1024;
const MAX_RECORDS: usize = 1_024;

/// Create-private, append-only settled-boundary evidence for one coding run.
///
/// Each acknowledged boundary is hash chained and `fsync`ed. Exact environment
/// snapshots are immutable files referenced by digest from the chain. A crash
/// may leave an orphan snapshot or a torn final journal suffix; neither is part
/// of the verified prefix.
pub struct CrashSafeCodingEvidence {
    root: PathBuf,
    journal: File,
    cursor: EvidenceCursor,
    previous_record_sha256: Option<Sha256Digest>,
}

impl CrashSafeCodingEvidence {
    /// Create a new owner-private evidence directory.
    ///
    /// # Errors
    ///
    /// Fails when the target already exists or private durable files cannot be
    /// created and synchronized.
    pub fn create(root: impl AsRef<Path>) -> Result<Self, CodingEvidenceError> {
        let root = root.as_ref();
        private_fs::create_directory(root)?;
        sync_directory(root.parent().unwrap_or_else(|| Path::new(".")))?;
        let journal_path = root.join(JOURNAL_FILE);
        let journal = private_fs::create_file(&journal_path, true)?;
        journal.sync_all()?;
        sync_directory(root)?;
        Ok(Self {
            root: root.to_path_buf(),
            journal,
            cursor: EvidenceCursor::default(),
            previous_record_sha256: None,
        })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }
}

impl CodingQualificationObserver for CrashSafeCodingEvidence {
    fn observe(&mut self, boundary: CodingQualificationBoundary<'_>) -> Result<(), String> {
        self.retain(boundary).map_err(|error| error.to_string())
    }
}

impl CrashSafeCodingEvidence {
    fn retain(
        &mut self,
        boundary: CodingQualificationBoundary<'_>,
    ) -> Result<(), CodingEvidenceError> {
        if boundary.sequence != self.cursor.records {
            return Err(CodingEvidenceError::SequenceMismatch);
        }
        let next_cursor = EvidenceCursor::from_report(boundary.report, boundary.sequence + 1)?;
        self.cursor.validate_prefix_of(&next_cursor)?;
        let snapshot = boundary
            .environment_snapshot
            .map(|snapshot| self.retain_snapshot(boundary.sequence, snapshot))
            .transpose()?;
        let delta = report_delta(boundary.report, self.cursor);
        let state = report_state(boundary.report);
        let report_state_sha256 = Sha256Digest::hash(&serde_json::to_vec(&state)?);
        let mut record = EvidenceRecord {
            version: JOURNAL_VERSION,
            sequence: boundary.sequence,
            kind: boundary.kind,
            previous_record_sha256: self.previous_record_sha256,
            report_state_sha256,
            cursor_before: self.cursor,
            cursor_after: next_cursor,
            state,
            delta,
            environment_snapshot: snapshot,
            record_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        let unsigned = serde_json::to_vec(&record)?;
        record.record_sha256 = Sha256Digest::hash(&unsigned);
        let mut bytes = serde_json::to_vec(&record)?;
        if bytes.len() > MAX_COMPLETE_RECORD_BYTES {
            return Err(CodingEvidenceError::RecordTooLarge);
        }
        bytes.push(b'\n');
        self.journal.write_all(&bytes)?;
        self.journal.sync_all()?;
        self.cursor = next_cursor;
        self.previous_record_sha256 = Some(record.record_sha256);
        Ok(())
    }

    fn retain_snapshot(
        &self,
        sequence: u64,
        snapshot: &Value,
    ) -> Result<EvidenceSnapshotReference, CodingEvidenceError> {
        let bytes = serde_json::to_vec(snapshot)?;
        let sha256 = Sha256Digest::hash(&bytes);
        let file = format!("snapshot-{sequence:020}-{sha256}.json");
        let path = self.root.join(&file);
        match private_fs::create_file(&path, false) {
            Ok(mut output) => {
                output.write_all(&bytes)?;
                output.sync_all()?;
                sync_directory(&self.root)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                validate_private_regular_file(&path)?;
                if fs::read(&path)? != bytes {
                    return Err(CodingEvidenceError::SnapshotCollision);
                }
            }
            Err(error) => return Err(error.into()),
        }
        Ok(EvidenceSnapshotReference {
            file,
            bytes: u64::try_from(bytes.len()).map_err(|_| CodingEvidenceError::RecordTooLarge)?,
            sha256,
        })
    }
}

/// Result of independently checking the complete durable prefix of a coding
/// evidence journal.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingEvidenceVerification {
    pub version: u16,
    pub valid_records: u64,
    pub valid_prefix_sha256: Option<Sha256Digest>,
    pub torn_suffix_bytes: u64,
    pub terminal_boundary_retained: bool,
    pub terminal_passed: bool,
    pub retained_pre_completion_audit_requests: usize,
    pub retained_sliced_pre_completion_audits: usize,
    pub retained_pre_completion_audits: usize,
    pub retained_pre_completion_audit_replays: usize,
    pub retained_completion_verifications: usize,
    /// Digest of the exact report reconstructed from the latest valid record.
    pub terminal_report_sha256: Option<Sha256Digest>,
    /// Self-digest of the terminal normalized trajectory embedded in the
    /// verified journal, when the producer emitted one.
    pub terminal_trajectory_sha256: Option<Sha256Digest>,
    pub latest_environment_snapshot: Option<CodingEvidenceSnapshot>,
}

/// Exact latest environment snapshot selected by the verified journal prefix.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingEvidenceSnapshot {
    pub file: String,
    pub bytes: u64,
    pub sha256: Sha256Digest,
    pub value: Value,
}

/// Verify a crash-safe journal without trusting directory enumeration or an
/// unreferenced snapshot.
///
/// A non-newline-terminated suffix is reported and ignored. Any malformed,
/// oversized, or hash-invalid complete line fails verification. A pass is
/// reported only from a valid terminal record whose state is passed and has no
/// failure.
///
/// # Errors
///
/// Returns an error for insecure files, broken chains, cursor discontinuity,
/// invalid snapshots, or corrupt complete records.
#[allow(clippy::too_many_lines)] // One-pass chain verification keeps cursor and digest state adjacent.
pub fn verify_coding_evidence(
    root: impl AsRef<Path>,
) -> Result<CodingEvidenceVerification, CodingEvidenceError> {
    let root = root.as_ref();
    validate_private_directory(root)?;
    let journal_path = root.join(JOURNAL_FILE);
    validate_private_regular_file(&journal_path)?;
    let journal = File::open(journal_path)?;
    let mut reader = BufReader::new(journal);
    let mut expected_cursor = EvidenceCursor::default();
    let mut previous_record_sha256 = None;
    let mut last_record = None;
    let mut arrays = EvidenceArrays::default();
    let mut report_identity = None;
    let mut torn_suffix_bytes = 0_u64;

    loop {
        let mut line = Vec::new();
        let read = reader.read_until(b'\n', &mut line)?;
        if read == 0 {
            break;
        }
        if line.last() != Some(&b'\n') {
            torn_suffix_bytes =
                u64::try_from(line.len()).map_err(|_| CodingEvidenceError::RecordTooLarge)?;
            break;
        }
        if line.len() > MAX_COMPLETE_RECORD_BYTES + 1 {
            return Err(CodingEvidenceError::RecordTooLarge);
        }
        line.pop();
        let record: EvidenceRecord = serde_json::from_slice(&line)?;
        if record.version != JOURNAL_VERSION
            || record.sequence != expected_cursor.records
            || record.previous_record_sha256 != previous_record_sha256
            || record.cursor_before != expected_cursor
        {
            return Err(CodingEvidenceError::BrokenChain);
        }
        let mut unsigned = record.clone();
        unsigned.record_sha256 = Sha256Digest::from_bytes([0; 32]);
        if Sha256Digest::hash(&serde_json::to_vec(&unsigned)?) != record.record_sha256 {
            return Err(CodingEvidenceError::DigestMismatch);
        }
        if Sha256Digest::hash(&serde_json::to_vec(&record.state)?) != record.report_state_sha256 {
            return Err(CodingEvidenceError::DigestMismatch);
        }
        validate_record_delta(&record)?;
        arrays.append(&record.delta)?;
        let identity = evidence_report_identity(&record.state)?;
        if report_identity
            .as_ref()
            .is_some_and(|expected| expected != &identity)
        {
            return Err(CodingEvidenceError::ReportIdentityChanged);
        }
        report_identity = Some(identity);
        if let Some(snapshot) = &record.environment_snapshot {
            validate_snapshot_reference(root, snapshot)?;
        }
        expected_cursor = record.cursor_after;
        previous_record_sha256 = Some(record.record_sha256);
        last_record = Some(record);
        if expected_cursor.records > u64::try_from(MAX_RECORDS).expect("constant fits u64") {
            return Err(CodingEvidenceError::TooManyRecords);
        }
    }

    let reconstructed_report = last_record
        .as_ref()
        .map(|record| arrays.reconstruct_report(&record.state, expected_cursor))
        .transpose()?;
    let terminal_boundary_retained = last_record
        .as_ref()
        .is_some_and(|record| record.kind == CodingQualificationBoundaryKind::Terminal);
    let terminal_passed = terminal_boundary_retained
        && reconstructed_report
            .as_ref()
            .is_some_and(|report| report.passed() && report.failure.is_none());
    let terminal_trajectory_sha256 = reconstructed_report
        .as_ref()
        .and_then(|report| report.trajectory.as_ref())
        .map(|trajectory| {
            trajectory
                .verify_integrity()
                .map_err(|_| CodingEvidenceError::InvalidReportState)?;
            Ok::<_, CodingEvidenceError>(trajectory.integrity_sha256)
        })
        .transpose()?;
    let terminal_report_sha256 = reconstructed_report
        .as_ref()
        .map(|report| serde_json::to_vec(report).map(|bytes| Sha256Digest::hash(&bytes)))
        .transpose()?;
    let latest_environment_snapshot = last_record
        .as_ref()
        .and_then(|record| record.environment_snapshot.as_ref())
        .map(|snapshot| load_snapshot(root, snapshot))
        .transpose()?;
    Ok(CodingEvidenceVerification {
        version: JOURNAL_VERSION,
        valid_records: expected_cursor.records,
        valid_prefix_sha256: previous_record_sha256,
        torn_suffix_bytes,
        terminal_boundary_retained,
        terminal_passed,
        retained_pre_completion_audit_requests: expected_cursor.pre_completion_audit_requests,
        retained_sliced_pre_completion_audits: expected_cursor.sliced_pre_completion_audits,
        retained_pre_completion_audits: expected_cursor.pre_completion_audits,
        retained_pre_completion_audit_replays: expected_cursor.pre_completion_audit_replays,
        retained_completion_verifications: expected_cursor.completion_verifications,
        terminal_report_sha256,
        terminal_trajectory_sha256,
        latest_environment_snapshot,
    })
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct EvidenceCursor {
    records: u64,
    transcript: usize,
    responses: usize,
    progress_updates: usize,
    context_checkpoints: usize,
    request_preflights: usize,
    tool_call_constraints: usize,
    non_progress_signatures: usize,
    repair_problems: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pre_completion_audit_requests: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    sliced_pre_completion_audits: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pre_completion_audits: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pre_completion_audit_replays: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    completion_verifications: usize,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde skip callbacks receive a field reference.
const fn is_zero_usize(value: &usize) -> bool {
    *value == 0
}

impl EvidenceCursor {
    fn from_report(
        report: &CodingQualificationReport,
        records: u64,
    ) -> Result<Self, CodingEvidenceError> {
        if records > u64::try_from(MAX_RECORDS).expect("constant fits u64") {
            return Err(CodingEvidenceError::TooManyRecords);
        }
        Ok(Self {
            records,
            transcript: report.transcript.len(),
            responses: report.responses.len(),
            progress_updates: report.progress_updates.len(),
            context_checkpoints: report.context_checkpoints.len(),
            request_preflights: report.request_preflights.len(),
            tool_call_constraints: report.tool_call_constraints.len(),
            non_progress_signatures: report.non_progress_signatures.len(),
            repair_problems: report.repair_problems.len(),
            pre_completion_audit_requests: report.pre_completion_audit_requests.len(),
            sliced_pre_completion_audits: report.sliced_pre_completion_audits.len(),
            pre_completion_audits: report.pre_completion_audits.len(),
            pre_completion_audit_replays: report.pre_completion_audit_replays.len(),
            completion_verifications: report.completion_verifications.len(),
        })
    }

    fn validate_prefix_of(self, next: &Self) -> Result<(), CodingEvidenceError> {
        if self.records + 1 != next.records
            || self.transcript > next.transcript
            || self.responses > next.responses
            || self.progress_updates > next.progress_updates
            || self.context_checkpoints > next.context_checkpoints
            || self.request_preflights > next.request_preflights
            || self.tool_call_constraints > next.tool_call_constraints
            || self.non_progress_signatures > next.non_progress_signatures
            || self.repair_problems > next.repair_problems
            || self.pre_completion_audit_requests > next.pre_completion_audit_requests
            || self.sliced_pre_completion_audits > next.sliced_pre_completion_audits
            || self.pre_completion_audits > next.pre_completion_audits
            || self.pre_completion_audit_replays > next.pre_completion_audit_replays
            || self.completion_verifications > next.completion_verifications
        {
            return Err(CodingEvidenceError::CursorRegression);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct EvidenceRecord {
    version: u16,
    sequence: u64,
    kind: CodingQualificationBoundaryKind,
    previous_record_sha256: Option<Sha256Digest>,
    report_state_sha256: Sha256Digest,
    cursor_before: EvidenceCursor,
    cursor_after: EvidenceCursor,
    state: Value,
    delta: Value,
    environment_snapshot: Option<EvidenceSnapshotReference>,
    record_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct EvidenceSnapshotReference {
    file: String,
    bytes: u64,
    sha256: Sha256Digest,
}

fn report_state(report: &CodingQualificationReport) -> Value {
    json!({
        "scenario_name": report.scenario_name,
        "session_id": report.session_id,
        "model": report.model,
        "verdict": report.verdict,
        "failure": report.failure,
        "model_turns": report.model_turns,
        "tool_calls": report.tool_calls,
        "output_limit_recoveries": report.output_limit_recoveries,
        "repeated_failure_recoveries": report.repeated_failure_recoveries,
        "verifier_status": report.verifier_status,
        "sliced_pre_completion_audits": report.sliced_pre_completion_audits,
        "trajectory": report.trajectory,
    })
}

#[derive(Default)]
struct EvidenceArrays {
    transcript: Vec<Value>,
    responses: Vec<Value>,
    progress_updates: Vec<Value>,
    context_checkpoints: Vec<Value>,
    request_preflights: Vec<Value>,
    tool_call_constraints: Vec<Value>,
    non_progress_signatures: Vec<Value>,
    repair_problems: Vec<Value>,
    pre_completion_audit_requests: Vec<Value>,
    pre_completion_audits: Vec<Value>,
    pre_completion_audit_replays: Vec<Value>,
    completion_verifications: Vec<Value>,
}

impl EvidenceArrays {
    fn append(&mut self, delta: &Value) -> Result<(), CodingEvidenceError> {
        for (name, target) in [
            ("transcript", &mut self.transcript),
            ("responses", &mut self.responses),
            ("progress_updates", &mut self.progress_updates),
            ("context_checkpoints", &mut self.context_checkpoints),
            ("request_preflights", &mut self.request_preflights),
            ("tool_call_constraints", &mut self.tool_call_constraints),
            ("non_progress_signatures", &mut self.non_progress_signatures),
            ("repair_problems", &mut self.repair_problems),
            (
                "pre_completion_audit_requests",
                &mut self.pre_completion_audit_requests,
            ),
            ("pre_completion_audits", &mut self.pre_completion_audits),
            (
                "pre_completion_audit_replays",
                &mut self.pre_completion_audit_replays,
            ),
            (
                "completion_verifications",
                &mut self.completion_verifications,
            ),
        ] {
            if let Some(values) = delta.get(name) {
                target.extend(
                    values
                        .as_array()
                        .ok_or(CodingEvidenceError::InvalidDelta)?
                        .iter()
                        .cloned(),
                );
            }
        }
        Ok(())
    }

    fn reconstruct_report(
        &self,
        state: &Value,
        cursor: EvidenceCursor,
    ) -> Result<CodingQualificationReport, CodingEvidenceError> {
        if self.transcript.len() != cursor.transcript
            || self.responses.len() != cursor.responses
            || self.progress_updates.len() != cursor.progress_updates
            || self.context_checkpoints.len() != cursor.context_checkpoints
            || self.request_preflights.len() != cursor.request_preflights
            || self.tool_call_constraints.len() != cursor.tool_call_constraints
            || self.non_progress_signatures.len() != cursor.non_progress_signatures
            || self.repair_problems.len() != cursor.repair_problems
            || self.pre_completion_audit_requests.len() != cursor.pre_completion_audit_requests
            || self.pre_completion_audits.len() != cursor.pre_completion_audits
            || self.pre_completion_audit_replays.len() != cursor.pre_completion_audit_replays
            || self.completion_verifications.len() != cursor.completion_verifications
        {
            return Err(CodingEvidenceError::InvalidDelta);
        }
        if state
            .get("sliced_pre_completion_audits")
            .and_then(Value::as_array)
            .map_or(0, Vec::len)
            != cursor.sliced_pre_completion_audits
        {
            return Err(CodingEvidenceError::InvalidReportState);
        }
        let mut report = state
            .as_object()
            .cloned()
            .ok_or(CodingEvidenceError::InvalidReportState)?;
        for (name, values) in [
            ("transcript", &self.transcript),
            ("responses", &self.responses),
            ("progress_updates", &self.progress_updates),
            ("context_checkpoints", &self.context_checkpoints),
            ("request_preflights", &self.request_preflights),
            ("tool_call_constraints", &self.tool_call_constraints),
            ("non_progress_signatures", &self.non_progress_signatures),
            ("repair_problems", &self.repair_problems),
            (
                "pre_completion_audit_requests",
                &self.pre_completion_audit_requests,
            ),
            ("pre_completion_audits", &self.pre_completion_audits),
            (
                "pre_completion_audit_replays",
                &self.pre_completion_audit_replays,
            ),
            ("completion_verifications", &self.completion_verifications),
        ] {
            report.insert(name.to_owned(), Value::Array(values.clone()));
        }
        serde_json::from_value(Value::Object(report)).map_err(Into::into)
    }
}

fn evidence_report_identity(state: &Value) -> Result<Value, CodingEvidenceError> {
    let state = state
        .as_object()
        .ok_or(CodingEvidenceError::InvalidReportState)?;
    Ok(json!({
        "scenario_name": state.get("scenario_name").ok_or(CodingEvidenceError::InvalidReportState)?,
        "session_id": state.get("session_id").ok_or(CodingEvidenceError::InvalidReportState)?,
        "model": state.get("model").ok_or(CodingEvidenceError::InvalidReportState)?,
    }))
}

fn report_delta(report: &CodingQualificationReport, cursor: EvidenceCursor) -> Value {
    json!({
        "transcript": &report.transcript[cursor.transcript..],
        "responses": &report.responses[cursor.responses..],
        "progress_updates": &report.progress_updates[cursor.progress_updates..],
        "context_checkpoints": &report.context_checkpoints[cursor.context_checkpoints..],
        "request_preflights": &report.request_preflights[cursor.request_preflights..],
        "tool_call_constraints": &report.tool_call_constraints[cursor.tool_call_constraints..],
        "non_progress_signatures": &report.non_progress_signatures[cursor.non_progress_signatures..],
        "repair_problems": &report.repair_problems[cursor.repair_problems..],
        "pre_completion_audit_requests": &report.pre_completion_audit_requests[cursor.pre_completion_audit_requests..],
        "pre_completion_audits": &report.pre_completion_audits[cursor.pre_completion_audits..],
        "pre_completion_audit_replays": &report.pre_completion_audit_replays[cursor.pre_completion_audit_replays..],
        "completion_verifications": &report.completion_verifications[cursor.completion_verifications..],
    })
}

fn validate_record_delta(record: &EvidenceRecord) -> Result<(), CodingEvidenceError> {
    record
        .cursor_before
        .validate_prefix_of(&record.cursor_after)?;
    for (name, before, after) in [
        (
            "transcript",
            record.cursor_before.transcript,
            record.cursor_after.transcript,
        ),
        (
            "responses",
            record.cursor_before.responses,
            record.cursor_after.responses,
        ),
        (
            "progress_updates",
            record.cursor_before.progress_updates,
            record.cursor_after.progress_updates,
        ),
        (
            "context_checkpoints",
            record.cursor_before.context_checkpoints,
            record.cursor_after.context_checkpoints,
        ),
        (
            "request_preflights",
            record.cursor_before.request_preflights,
            record.cursor_after.request_preflights,
        ),
        (
            "tool_call_constraints",
            record.cursor_before.tool_call_constraints,
            record.cursor_after.tool_call_constraints,
        ),
        (
            "non_progress_signatures",
            record.cursor_before.non_progress_signatures,
            record.cursor_after.non_progress_signatures,
        ),
        (
            "repair_problems",
            record.cursor_before.repair_problems,
            record.cursor_after.repair_problems,
        ),
        (
            "pre_completion_audit_requests",
            record.cursor_before.pre_completion_audit_requests,
            record.cursor_after.pre_completion_audit_requests,
        ),
        (
            "pre_completion_audits",
            record.cursor_before.pre_completion_audits,
            record.cursor_after.pre_completion_audits,
        ),
        (
            "pre_completion_audit_replays",
            record.cursor_before.pre_completion_audit_replays,
            record.cursor_after.pre_completion_audit_replays,
        ),
        (
            "completion_verifications",
            record.cursor_before.completion_verifications,
            record.cursor_after.completion_verifications,
        ),
    ] {
        let retained = record
            .delta
            .get(name)
            .map(|value| {
                value
                    .as_array()
                    .map(Vec::len)
                    .ok_or(CodingEvidenceError::InvalidDelta)
            })
            .transpose()?
            .unwrap_or(0);
        if retained != after - before {
            return Err(CodingEvidenceError::InvalidDelta);
        }
    }
    Ok(())
}

fn validate_snapshot_reference(
    root: &Path,
    snapshot: &EvidenceSnapshotReference,
) -> Result<(), CodingEvidenceError> {
    if snapshot.file.contains('/')
        || snapshot.file.contains('\\')
        || snapshot.file.strip_suffix(".json").is_none()
    {
        return Err(CodingEvidenceError::InvalidSnapshotReference);
    }
    let path = root.join(&snapshot.file);
    validate_private_regular_file(&path)?;
    let bytes = fs::read(path)?;
    if u64::try_from(bytes.len()).map_err(|_| CodingEvidenceError::RecordTooLarge)?
        != snapshot.bytes
        || Sha256Digest::hash(&bytes) != snapshot.sha256
    {
        return Err(CodingEvidenceError::DigestMismatch);
    }
    let _: Value = serde_json::from_slice(&bytes)?;
    Ok(())
}

fn load_snapshot(
    root: &Path,
    snapshot: &EvidenceSnapshotReference,
) -> Result<CodingEvidenceSnapshot, CodingEvidenceError> {
    validate_snapshot_reference(root, snapshot)?;
    let value = serde_json::from_slice(&fs::read(root.join(&snapshot.file))?)?;
    Ok(CodingEvidenceSnapshot {
        file: snapshot.file.clone(),
        bytes: snapshot.bytes,
        sha256: snapshot.sha256,
        value,
    })
}

fn validate_private_directory(path: &Path) -> Result<(), CodingEvidenceError> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_dir() || !private_fs::is_private(path)? {
        return Err(CodingEvidenceError::InsecureEvidencePath);
    }
    Ok(())
}

fn validate_private_regular_file(path: &Path) -> Result<(), CodingEvidenceError> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() || !private_fs::is_private(path)? {
        return Err(CodingEvidenceError::InsecureEvidencePath);
    }
    Ok(())
}

fn sync_directory(path: &Path) -> Result<(), CodingEvidenceError> {
    private_fs::sync_directory(path)?;
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum CodingEvidenceError {
    #[error("coding evidence I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("coding evidence JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("coding evidence sequence differs from the controller boundary")]
    SequenceMismatch,
    #[error("coding evidence cursor regressed")]
    CursorRegression,
    #[error("coding evidence journal chain is discontinuous")]
    BrokenChain,
    #[error("coding evidence digest differs")]
    DigestMismatch,
    #[error("coding evidence complete record exceeds the hard limit")]
    RecordTooLarge,
    #[error("coding evidence journal exceeds the hard record count")]
    TooManyRecords,
    #[error("coding evidence delta does not match its cursor interval")]
    InvalidDelta,
    #[error("coding evidence path is not an owner-private regular object")]
    InsecureEvidencePath,
    #[error("coding evidence snapshot reference is invalid")]
    InvalidSnapshotReference,
    #[error("coding evidence snapshot filename collided with different bytes")]
    SnapshotCollision,
    #[error("coding evidence report identity changed within one journal")]
    ReportIdentityChanged,
    #[error("coding evidence report state is invalid")]
    InvalidReportState,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CodingAuditSourceFile, CodingQualificationFailure, CodingQualificationVerdict,
        CodingSlicedAuditConfig, CodingSlicedAuditSession, CodingSlicedAuditSource,
        CodingSlicedPreCompletionAuditEvidence, CodingVerifierStatus, build_sliced_audit_manifest,
    };
    use local_ai_core::{
        EgressPolicy, InferenceMode, Locality, MessageId, ModelIdentity, SessionId,
    };
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    use tempfile::TempDir;

    fn report(verdict: CodingQualificationVerdict) -> CodingQualificationReport {
        CodingQualificationReport {
            scenario_name: "crash-evidence-fixture".to_owned(),
            session_id: SessionId::new(),
            model: ModelIdentity {
                model: "fixture/model".to_owned(),
                model_revision: "1".to_owned(),
                artifact_sha256: Sha256Digest::hash(b"fixture"),
                quantization: "none".to_owned(),
                runtime: "fixture".to_owned(),
                runtime_revision: "1".to_owned(),
                hardware_profile: "test".to_owned(),
                inference_mode: InferenceMode::Resident,
                locality: Locality::SameProcess,
                egress_policy: EgressPolicy::Offline,
                multimodal_enabled: false,
            },
            verdict,
            failure: None,
            model_turns: 0,
            tool_calls: 0,
            output_limit_recoveries: 0,
            repeated_failure_recoveries: 0,
            verifier_status: CodingVerifierStatus::Passed,
            transcript: Vec::new(),
            responses: Vec::new(),
            progress_updates: Vec::new(),
            context_checkpoints: Vec::new(),
            request_preflights: Vec::new(),
            tool_call_constraints: Vec::new(),
            non_progress_signatures: Vec::new(),
            repair_problems: Vec::new(),
            pre_completion_audit_requests: Vec::new(),
            sliced_pre_completion_audits: Vec::new(),
            pre_completion_audits: Vec::new(),
            pre_completion_audit_replays: Vec::new(),
            completion_verifications: Vec::new(),
            trajectory: None,
        }
    }

    #[test]
    fn durable_chain_ignores_torn_suffix_and_never_promotes_it() {
        let temporary = TempDir::new().expect("temporary directory");
        let root = temporary.path().join("evidence");
        let mut evidence = CrashSafeCodingEvidence::create(&root).expect("create evidence");
        let mut current = report(CodingQualificationVerdict::Failed);
        evidence
            .retain(CodingQualificationBoundary {
                sequence: 0,
                kind: CodingQualificationBoundaryKind::InitialState,
                report: &current,
                environment_snapshot: Some(&json!({"candidate": "initial"})),
            })
            .expect("retain initial boundary");
        current.verdict = CodingQualificationVerdict::Passed;
        evidence
            .retain(CodingQualificationBoundary {
                sequence: 1,
                kind: CodingQualificationBoundaryKind::Terminal,
                report: &current,
                environment_snapshot: Some(&json!({"candidate": "passed"})),
            })
            .expect("retain terminal boundary");
        drop(evidence);

        let verified = verify_coding_evidence(&root).expect("verify complete journal");
        assert_eq!(verified.valid_records, 2);
        assert!(verified.terminal_boundary_retained);
        assert!(verified.terminal_passed);
        assert_eq!(
            verified
                .latest_environment_snapshot
                .as_ref()
                .expect("latest snapshot")
                .value["candidate"],
            "passed"
        );

        let mut journal = OpenOptions::new()
            .append(true)
            .open(root.join(JOURNAL_FILE))
            .expect("open journal");
        journal
            .write_all(br#"{"version":1,"sequence":2"#)
            .expect("write torn suffix");
        journal.sync_all().expect("sync torn suffix");
        let verified = verify_coding_evidence(&root).expect("verify durable prefix");
        assert_eq!(verified.valid_records, 2);
        assert!(verified.torn_suffix_bytes > 0);
        assert!(verified.terminal_passed);
    }

    #[test]
    fn durable_chain_reconstructs_mutated_sliced_session_state_exactly() {
        let temporary = TempDir::new().expect("temporary directory");
        let root = temporary.path().join("sliced-evidence");
        let mut evidence = CrashSafeCodingEvidence::create(&root).expect("create evidence");
        let mut current = report(CodingQualificationVerdict::Failed);
        let before = "fn value() -> u8 { 0 }\n";
        let after = "fn value() -> u8 { 7 }\n";
        let candidate_revision_sha256 = Sha256Digest::hash(b"sliced-evidence-candidate");
        let source = CodingSlicedAuditSource::new(
            candidate_revision_sha256,
            Sha256Digest::hash(b"sliced-evidence-base"),
            true,
            vec![CodingAuditSourceFile {
                path: "src/lib.rs".to_owned(),
                prior_path: None,
                before_content: Some(before.to_owned()),
                after_content: Some(after.to_owned()),
                before_sha256: Some(Sha256Digest::hash(before.as_bytes())),
                after_sha256: Some(Sha256Digest::hash(after.as_bytes())),
                before_bytes: Some(before.len() as u64),
                after_bytes: Some(after.len() as u64),
                before_mode: Some(0o644),
                after_mode: Some(0o644),
                binary: false,
                generated: false,
            }],
        );
        let manifest = build_sliced_audit_manifest(
            &source,
            &json!({"requirement":"value returns seven"}),
            &json!({"compile":true}),
            &json!([]),
            CodingSlicedAuditConfig::default(),
        )
        .expect("manifest");
        let audit_id = MessageId::new();
        let packet_sha256 = Sha256Digest::hash(b"sliced-evidence-packet");
        let session = CodingSlicedAuditSession::new(audit_id, packet_sha256, manifest)
            .expect("sliced session");
        current
            .sliced_pre_completion_audits
            .push(CodingSlicedPreCompletionAuditEvidence {
                audit_id,
                packet_sha256,
                source_sha256: session.manifest.source_sha256,
                manifest_sha256: session.manifest.manifest_sha256,
                session_sha256: Sha256Digest::hash(&serde_json::to_vec(&session).expect("session")),
                session,
                requests: Vec::new(),
                turns: Vec::new(),
                rejected_responses: Vec::new(),
            });
        evidence
            .retain(CodingQualificationBoundary {
                sequence: 0,
                kind: CodingQualificationBoundaryKind::PreCompletionAuditRequested,
                report: &current,
                environment_snapshot: None,
            })
            .expect("retain sliced request");
        current.sliced_pre_completion_audits[0].session_sha256 =
            Sha256Digest::hash(b"later-sliced-session-checkpoint");
        current.verdict = CodingQualificationVerdict::Passed;
        evidence
            .retain(CodingQualificationBoundary {
                sequence: 1,
                kind: CodingQualificationBoundaryKind::Terminal,
                report: &current,
                environment_snapshot: None,
            })
            .expect("retain sliced terminal");
        drop(evidence);

        let verified = verify_coding_evidence(&root).expect("verify sliced journal");
        assert_eq!(verified.retained_sliced_pre_completion_audits, 1);
        assert_eq!(
            verified.terminal_report_sha256,
            Some(Sha256Digest::hash(
                &serde_json::to_vec(&current).expect("terminal report")
            ))
        );
    }

    #[test]
    fn corrupt_complete_record_and_snapshot_tampering_fail_verification() {
        let temporary = TempDir::new().expect("temporary directory");
        let corrupt_root = temporary.path().join("corrupt");
        let mut corrupt = CrashSafeCodingEvidence::create(&corrupt_root).expect("create evidence");
        let current = report(CodingQualificationVerdict::Failed);
        corrupt
            .retain(CodingQualificationBoundary {
                sequence: 0,
                kind: CodingQualificationBoundaryKind::InitialState,
                report: &current,
                environment_snapshot: None,
            })
            .expect("retain boundary");
        drop(corrupt);
        let mut journal = OpenOptions::new()
            .append(true)
            .open(corrupt_root.join(JOURNAL_FILE))
            .expect("open journal");
        journal
            .write_all(b"{}\n")
            .expect("write corrupt complete line");
        journal.sync_all().expect("sync corrupt line");
        assert!(verify_coding_evidence(&corrupt_root).is_err());

        let snapshot_root = temporary.path().join("snapshot");
        let mut retained =
            CrashSafeCodingEvidence::create(&snapshot_root).expect("create evidence");
        retained
            .retain(CodingQualificationBoundary {
                sequence: 0,
                kind: CodingQualificationBoundaryKind::InitialState,
                report: &current,
                environment_snapshot: Some(&json!({"candidate": "exact"})),
            })
            .expect("retain snapshot");
        drop(retained);
        let verified = verify_coding_evidence(&snapshot_root).expect("verify snapshot");
        let snapshot = verified
            .latest_environment_snapshot
            .expect("snapshot reference");
        fs::write(snapshot_root.join(snapshot.file), b"{}").expect("tamper snapshot");
        assert!(verify_coding_evidence(&snapshot_root).is_err());
    }

    #[test]
    fn failure_state_cannot_be_reported_as_terminal_pass() {
        let temporary = TempDir::new().expect("temporary directory");
        let root = temporary.path().join("evidence");
        let mut evidence = CrashSafeCodingEvidence::create(&root).expect("create evidence");
        let mut current = report(CodingQualificationVerdict::Passed);
        current.failure = Some(CodingQualificationFailure::Cancelled);
        evidence
            .retain(CodingQualificationBoundary {
                sequence: 0,
                kind: CodingQualificationBoundaryKind::Terminal,
                report: &current,
                environment_snapshot: None,
            })
            .expect("retain terminal boundary");
        drop(evidence);
        let verified = verify_coding_evidence(root).expect("verify evidence");
        assert!(verified.terminal_boundary_retained);
        assert!(!verified.terminal_passed);
    }

    #[test]
    fn forced_process_kill_preserves_only_the_last_fsynced_settled_prefix() {
        const CHILD_ROOT: &str = "LOCAL_AI_CODING_EVIDENCE_KILL_CHILD_ROOT";
        if let Some(root) = std::env::var_os(CHILD_ROOT) {
            let root = PathBuf::from(root);
            let mut evidence =
                CrashSafeCodingEvidence::create(&root).expect("create child evidence");
            let current = report(CodingQualificationVerdict::Failed);
            evidence
                .retain(CodingQualificationBoundary {
                    sequence: 0,
                    kind: CodingQualificationBoundaryKind::ToolResultSettled,
                    report: &current,
                    environment_snapshot: Some(&json!({
                        "kind": "forced_kill_candidate_v1",
                        "candidate": "settled before SIGKILL",
                    })),
                })
                .expect("retain child boundary");
            let mut ready = private_fs::create_file(&root.with_extension("ready"), false)
                .expect("create ready marker");
            ready.write_all(b"ready\n").expect("write ready marker");
            ready.sync_all().expect("sync ready marker");
            loop {
                std::thread::park();
            }
        }

        let temporary = TempDir::new().expect("temporary directory");
        let root = temporary.path().join("forced-kill-evidence");
        let ready = root.with_extension("ready");
        let mut child = Command::new(std::env::current_exe().expect("current test executable"))
            .args([
                "--exact",
                "coding_evidence::tests::forced_process_kill_preserves_only_the_last_fsynced_settled_prefix",
            ])
            .env(CHILD_ROOT, &root)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn evidence child");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !ready.is_file() && Instant::now() < deadline {
            assert!(
                child.try_wait().expect("inspect child").is_none(),
                "evidence child exited before the settled boundary marker"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        if !ready.is_file() {
            child.kill().expect("kill timed-out evidence child");
            let _ = child.wait();
            panic!("evidence child did not settle within the test deadline");
        }
        child.kill().expect("force-kill evidence child");
        assert!(!child.wait().expect("reap evidence child").success());

        let verified = verify_coding_evidence(&root).expect("verify killed-child evidence");
        assert_eq!(verified.valid_records, 1);
        assert_eq!(verified.torn_suffix_bytes, 0);
        assert!(!verified.terminal_boundary_retained);
        assert!(!verified.terminal_passed);
        assert_eq!(
            verified
                .latest_environment_snapshot
                .expect("settled candidate snapshot")
                .value["candidate"],
            "settled before SIGKILL"
        );
    }
}
