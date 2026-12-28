use crate::{
    CodingQualificationReport, CodingQualificationVerdict, CodingTrajectoryMetrics,
    CodingVerifierStatus, verify_coding_evidence,
};
use local_ai_core::{CodingCampaignId, SessionId, Sha256Digest};
use local_ai_host::private_fs;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

const CAMPAIGN_VERSION: u16 = 1;
const DEFINITION_FILE: &str = "campaign.json";
const RUNS_FILE: &str = "runs.jsonl";
const MAX_RUNS: u32 = 10_000;
const MAX_RECORD_BYTES: usize = 1024 * 1024;
const MAX_JOURNAL_BYTES: u64 = 64 * 1024 * 1024;

type LoadedCampaign = (
    CodingCampaignDefinition,
    BTreeMap<SessionId, CodingCampaignRunRecord>,
    Option<Sha256Digest>,
);

/// Frozen identity of one repeated qualification campaign.
///
/// The candidate, requirements, artifact/diff, checks, exact scenario, and
/// exact model identity are immutable before the first run is admitted.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingCampaignDefinitionDraft {
    pub campaign_id: CodingCampaignId,
    pub scenario_name: String,
    pub scenario_sha256: Sha256Digest,
    pub candidate_revision_sha256: Sha256Digest,
    pub requirements_sha256: Sha256Digest,
    pub artifact_diff_sha256: Sha256Digest,
    pub deterministic_checks_sha256: Sha256Digest,
    pub model_identity_sha256: Sha256Digest,
    pub expected_runs: u32,
    pub created_at_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingCampaignDefinition {
    pub version: u16,
    pub campaign_id: CodingCampaignId,
    pub scenario_name: String,
    pub scenario_sha256: Sha256Digest,
    pub candidate_revision_sha256: Sha256Digest,
    pub requirements_sha256: Sha256Digest,
    pub artifact_diff_sha256: Sha256Digest,
    pub deterministic_checks_sha256: Sha256Digest,
    pub model_identity_sha256: Sha256Digest,
    pub expected_runs: u32,
    pub created_at_ms: i64,
    pub integrity_sha256: Sha256Digest,
}

/// One terminal run admitted from an independently verified crash-safe coding
/// evidence journal.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingCampaignRunRecord {
    pub version: u16,
    pub campaign_id: CodingCampaignId,
    pub sequence: u32,
    pub session_id: SessionId,
    pub completed_at_ms: i64,
    pub passed: bool,
    pub failure_kind: Option<String>,
    pub evidence_records: u64,
    pub evidence_prefix_sha256: Sha256Digest,
    pub trajectory: CodingTrajectoryMetrics,
    pub previous_record_sha256: Option<Sha256Digest>,
    pub record_sha256: Sha256Digest,
}

/// Independently reconstructed aggregate. `all_passed` is true only after the
/// exact frozen run count is reached with no failed run.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodingCampaignVerification {
    pub version: u16,
    pub definition: CodingCampaignDefinition,
    pub runs: u32,
    pub passed_runs: u32,
    pub failed_runs: u32,
    pub complete: bool,
    pub all_passed: bool,
    pub failure_kinds: BTreeMap<String, u64>,
    pub model_turns: u64,
    pub controller_tool_calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub pre_completion_audits: u64,
    pub completion_verifier_reruns: u64,
    pub last_record_sha256: Option<Sha256Digest>,
    pub integrity_sha256: Sha256Digest,
}

/// Owner-private append-only campaign ledger.
pub struct CodingCampaignLedger {
    root: PathBuf,
    definition: CodingCampaignDefinition,
    journal: File,
    records: BTreeMap<SessionId, CodingCampaignRunRecord>,
    previous_record_sha256: Option<Sha256Digest>,
}

impl CodingCampaignLedger {
    /// Atomically create the frozen campaign identity before any run exists.
    pub fn create(
        root: impl AsRef<Path>,
        draft: CodingCampaignDefinitionDraft,
    ) -> Result<Self, CodingCampaignError> {
        validate_definition_draft(&draft)?;
        let definition = definition_from_draft(draft)?;
        let root = root.as_ref();
        private_fs::create_directory(root)?;
        sync_directory(root.parent().unwrap_or_else(|| Path::new(".")))?;

        let definition_path = root.join(DEFINITION_FILE);
        let mut definition_file = private_fs::create_file(&definition_path, false)?;
        let mut definition_bytes = serde_json::to_vec(&definition)?;
        definition_bytes.push(b'\n');
        definition_file.write_all(&definition_bytes)?;
        definition_file.sync_all()?;
        let journal = private_fs::create_file(&root.join(RUNS_FILE), true)?;
        journal.sync_all()?;
        sync_directory(root)?;
        Ok(Self {
            root: root.to_path_buf(),
            definition,
            journal,
            records: BTreeMap::new(),
            previous_record_sha256: None,
        })
    }

    /// Reopen and independently reconstruct the complete retained prefix.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, CodingCampaignError> {
        let root = root.as_ref();
        let (definition, records, previous_record_sha256) = load_campaign(root)?;
        let journal = OpenOptions::new().append(true).open(root.join(RUNS_FILE))?;
        Ok(Self {
            root: root.to_path_buf(),
            definition,
            journal,
            records,
            previous_record_sha256,
        })
    }

    #[must_use]
    pub const fn definition(&self) -> &CodingCampaignDefinition {
        &self.definition
    }

    /// Admit one terminal report only through its unchanged independently
    /// verified evidence journal. Exact replay is idempotent; changed replay,
    /// overrun, cross-model/scenario input, torn evidence, or a trajectory
    /// mismatch fails closed.
    pub fn append_verified_run(
        &mut self,
        report: &CodingQualificationReport,
        evidence_root: impl AsRef<Path>,
        completed_at_ms: i64,
    ) -> Result<CodingCampaignRunRecord, CodingCampaignError> {
        if completed_at_ms < self.definition.created_at_ms {
            return Err(CodingCampaignError::InvalidRun);
        }
        let trajectory = report
            .trajectory
            .as_ref()
            .ok_or(CodingCampaignError::MissingTrajectory)?;
        trajectory
            .verify_integrity()
            .map_err(|_| CodingCampaignError::TrajectoryIntegrity)?;
        if report.scenario_name != self.definition.scenario_name
            || trajectory.scenario_name != self.definition.scenario_name
            || Sha256Digest::hash(&serde_json::to_vec(&report.model)?)
                != self.definition.model_identity_sha256
            || trajectory.model_identity_sha256 != self.definition.model_identity_sha256
        {
            return Err(CodingCampaignError::FrozenIdentityMismatch);
        }
        let evidence = verify_coding_evidence(evidence_root)?;
        if !evidence.terminal_boundary_retained
            || evidence.torn_suffix_bytes != 0
            || evidence.terminal_trajectory_sha256 != Some(trajectory.integrity_sha256)
            || evidence.terminal_passed
                != (report.passed()
                    && report.failure.is_none()
                    && trajectory.verifier_status == CodingVerifierStatus::Passed)
        {
            return Err(CodingCampaignError::EvidenceMismatch);
        }
        let evidence_prefix_sha256 = evidence
            .valid_prefix_sha256
            .ok_or(CodingCampaignError::EvidenceMismatch)?;
        let existing = self.records.get(&report.session_id);
        let sequence = existing.map_or_else(
            || u32::try_from(self.records.len()).map_err(|_| CodingCampaignError::RunLimitExceeded),
            |record| Ok(record.sequence),
        )?;
        let previous_record_sha256 = existing.map_or(self.previous_record_sha256, |record| {
            record.previous_record_sha256
        });
        let passed = report.passed()
            && report.failure.is_none()
            && trajectory.verifier_status == CodingVerifierStatus::Passed;
        let mut record = CodingCampaignRunRecord {
            version: CAMPAIGN_VERSION,
            campaign_id: self.definition.campaign_id,
            sequence,
            session_id: report.session_id,
            completed_at_ms,
            passed,
            failure_kind: trajectory.failure_kind.clone(),
            evidence_records: evidence.valid_records,
            evidence_prefix_sha256,
            trajectory: trajectory.clone(),
            previous_record_sha256,
            record_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        record.record_sha256 = digest_run(&record)?;
        if let Some(existing) = existing {
            if existing == &record {
                return Ok(existing.clone());
            }
            return Err(CodingCampaignError::ChangedReplay);
        }
        if sequence >= self.definition.expected_runs {
            return Err(CodingCampaignError::RunLimitExceeded);
        }
        let mut bytes = serde_json::to_vec(&record)?;
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(CodingCampaignError::RecordTooLarge);
        }
        bytes.push(b'\n');
        self.journal.write_all(&bytes)?;
        self.journal.sync_all()?;
        self.previous_record_sha256 = Some(record.record_sha256);
        self.records.insert(record.session_id, record.clone());
        Ok(record)
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }
}

/// Independently re-read and aggregate a campaign without trusting a live
/// controller or a previously computed summary.
pub fn verify_coding_campaign(
    root: impl AsRef<Path>,
) -> Result<CodingCampaignVerification, CodingCampaignError> {
    let (definition, records, previous_record_sha256) = load_campaign(root.as_ref())?;
    let mut verification = CodingCampaignVerification {
        version: CAMPAIGN_VERSION,
        definition,
        runs: u32::try_from(records.len()).map_err(|_| CodingCampaignError::RunLimitExceeded)?,
        passed_runs: 0,
        failed_runs: 0,
        complete: false,
        all_passed: false,
        failure_kinds: BTreeMap::new(),
        model_turns: 0,
        controller_tool_calls: 0,
        input_tokens: 0,
        output_tokens: 0,
        pre_completion_audits: 0,
        completion_verifier_reruns: 0,
        last_record_sha256: previous_record_sha256,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    for record in records.values() {
        if record.passed {
            verification.passed_runs = verification.passed_runs.saturating_add(1);
        } else {
            verification.failed_runs = verification.failed_runs.saturating_add(1);
            let kind = record
                .failure_kind
                .as_deref()
                .unwrap_or("unclassified_failure");
            *verification
                .failure_kinds
                .entry(kind.to_owned())
                .or_default() += 1;
        }
        verification.model_turns = verification
            .model_turns
            .saturating_add(u64::from(record.trajectory.model_turns));
        verification.controller_tool_calls = verification
            .controller_tool_calls
            .saturating_add(u64::from(record.trajectory.controller_tool_calls));
        verification.input_tokens = verification
            .input_tokens
            .saturating_add(record.trajectory.input_tokens);
        verification.output_tokens = verification
            .output_tokens
            .saturating_add(record.trajectory.output_tokens);
        verification.pre_completion_audits = verification
            .pre_completion_audits
            .saturating_add(record.trajectory.pre_completion_audits);
        verification.completion_verifier_reruns = verification
            .completion_verifier_reruns
            .saturating_add(record.trajectory.completion_verifier_reruns);
    }
    verification.complete = verification.runs == verification.definition.expected_runs;
    verification.all_passed = verification.complete && verification.failed_runs == 0;
    verification.integrity_sha256 = digest_verification(&verification)?;
    Ok(verification)
}

fn load_campaign(root: &Path) -> Result<LoadedCampaign, CodingCampaignError> {
    validate_private_directory(root)?;
    let definition_path = root.join(DEFINITION_FILE);
    let runs_path = root.join(RUNS_FILE);
    validate_private_regular_file(&definition_path)?;
    validate_private_regular_file(&runs_path)?;
    let definition: CodingCampaignDefinition = serde_json::from_slice(&fs::read(definition_path)?)?;
    verify_definition(&definition)?;
    let mut records = BTreeMap::new();
    let mut seen_sequences = BTreeSet::new();
    let mut previous_record_sha256 = None;
    let journal_metadata = fs::metadata(&runs_path)?;
    if journal_metadata.len() > MAX_JOURNAL_BYTES {
        return Err(CodingCampaignError::JournalTooLarge);
    }
    let journal_bytes = fs::read(runs_path)?;
    if !journal_bytes.is_empty() && journal_bytes.last() != Some(&b'\n') {
        return Err(CodingCampaignError::TornSuffix);
    }
    let complete_bytes = journal_bytes.strip_suffix(b"\n").unwrap_or(&journal_bytes);
    for (index, line) in complete_bytes.split(|byte| *byte == b'\n').enumerate() {
        if line.is_empty() {
            if complete_bytes.is_empty() {
                break;
            }
            return Err(CodingCampaignError::BrokenChain);
        }
        if line.len() > MAX_RECORD_BYTES {
            return Err(CodingCampaignError::RecordTooLarge);
        }
        let record: CodingCampaignRunRecord = serde_json::from_slice(line)?;
        let expected_sequence =
            u32::try_from(index).map_err(|_| CodingCampaignError::RunLimitExceeded)?;
        if record.version != CAMPAIGN_VERSION
            || record.campaign_id != definition.campaign_id
            || record.sequence != expected_sequence
            || record.sequence >= definition.expected_runs
            || record.previous_record_sha256 != previous_record_sha256
            || record.record_sha256 != digest_run(&record)?
            || !seen_sequences.insert(record.sequence)
            || records.contains_key(&record.session_id)
            || record.completed_at_ms < definition.created_at_ms
            || record.trajectory.scenario_name != definition.scenario_name
            || record.trajectory.model_identity_sha256 != definition.model_identity_sha256
            || record.trajectory.verify_integrity().is_err()
            || record.passed
                != (record.trajectory.verdict == CodingQualificationVerdict::Passed
                    && record.trajectory.failure_kind.is_none()
                    && record.trajectory.verifier_status == CodingVerifierStatus::Passed)
        {
            return Err(CodingCampaignError::BrokenChain);
        }
        previous_record_sha256 = Some(record.record_sha256);
        records.insert(record.session_id, record);
    }
    Ok((definition, records, previous_record_sha256))
}

fn validate_definition_draft(
    draft: &CodingCampaignDefinitionDraft,
) -> Result<(), CodingCampaignError> {
    if !draft.campaign_id.is_v7()
        || draft.scenario_name.trim() != draft.scenario_name
        || draft.scenario_name.is_empty()
        || draft.scenario_name.len() > 1024
        || !(1..=MAX_RUNS).contains(&draft.expected_runs)
        || draft.created_at_ms < 0
    {
        return Err(CodingCampaignError::InvalidDefinition);
    }
    Ok(())
}

fn definition_from_draft(
    draft: CodingCampaignDefinitionDraft,
) -> Result<CodingCampaignDefinition, CodingCampaignError> {
    let mut definition = CodingCampaignDefinition {
        version: CAMPAIGN_VERSION,
        campaign_id: draft.campaign_id,
        scenario_name: draft.scenario_name,
        scenario_sha256: draft.scenario_sha256,
        candidate_revision_sha256: draft.candidate_revision_sha256,
        requirements_sha256: draft.requirements_sha256,
        artifact_diff_sha256: draft.artifact_diff_sha256,
        deterministic_checks_sha256: draft.deterministic_checks_sha256,
        model_identity_sha256: draft.model_identity_sha256,
        expected_runs: draft.expected_runs,
        created_at_ms: draft.created_at_ms,
        integrity_sha256: Sha256Digest::from_bytes([0; 32]),
    };
    definition.integrity_sha256 = digest_definition(&definition)?;
    Ok(definition)
}

fn verify_definition(definition: &CodingCampaignDefinition) -> Result<(), CodingCampaignError> {
    validate_definition_draft(&CodingCampaignDefinitionDraft {
        campaign_id: definition.campaign_id,
        scenario_name: definition.scenario_name.clone(),
        scenario_sha256: definition.scenario_sha256,
        candidate_revision_sha256: definition.candidate_revision_sha256,
        requirements_sha256: definition.requirements_sha256,
        artifact_diff_sha256: definition.artifact_diff_sha256,
        deterministic_checks_sha256: definition.deterministic_checks_sha256,
        model_identity_sha256: definition.model_identity_sha256,
        expected_runs: definition.expected_runs,
        created_at_ms: definition.created_at_ms,
    })?;
    if definition.version != CAMPAIGN_VERSION
        || definition.integrity_sha256 != digest_definition(definition)?
    {
        return Err(CodingCampaignError::DefinitionIntegrity);
    }
    Ok(())
}

fn digest_definition(
    definition: &CodingCampaignDefinition,
) -> Result<Sha256Digest, serde_json::Error> {
    let mut unsigned = definition.clone();
    unsigned.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
    Ok(Sha256Digest::hash(&serde_json::to_vec(&unsigned)?))
}

fn digest_run(record: &CodingCampaignRunRecord) -> Result<Sha256Digest, serde_json::Error> {
    let mut unsigned = record.clone();
    unsigned.record_sha256 = Sha256Digest::from_bytes([0; 32]);
    Ok(Sha256Digest::hash(&serde_json::to_vec(&unsigned)?))
}

fn digest_verification(
    verification: &CodingCampaignVerification,
) -> Result<Sha256Digest, serde_json::Error> {
    let mut unsigned = verification.clone();
    unsigned.integrity_sha256 = Sha256Digest::from_bytes([0; 32]);
    Ok(Sha256Digest::hash(&serde_json::to_vec(&unsigned)?))
}

fn validate_private_directory(path: &Path) -> Result<(), CodingCampaignError> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_dir() || !private_fs::is_private(path)? {
        return Err(CodingCampaignError::InsecurePath);
    }
    Ok(())
}

fn validate_private_regular_file(path: &Path) -> Result<(), CodingCampaignError> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() || !private_fs::is_private(path)? {
        return Err(CodingCampaignError::InsecurePath);
    }
    Ok(())
}

fn sync_directory(path: &Path) -> Result<(), CodingCampaignError> {
    private_fs::sync_directory(path)?;
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum CodingCampaignError {
    #[error("coding campaign I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("coding campaign JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("coding campaign evidence failed: {0}")]
    Evidence(#[from] crate::CodingEvidenceError),
    #[error("coding campaign definition is invalid")]
    InvalidDefinition,
    #[error("coding campaign definition integrity differs")]
    DefinitionIntegrity,
    #[error("coding campaign retained chain is invalid")]
    BrokenChain,
    #[error("coding campaign path is not owner-private")]
    InsecurePath,
    #[error("coding campaign run is invalid")]
    InvalidRun,
    #[error("coding campaign report has no normalized trajectory")]
    MissingTrajectory,
    #[error("coding campaign trajectory integrity differs")]
    TrajectoryIntegrity,
    #[error("coding campaign frozen identity differs")]
    FrozenIdentityMismatch,
    #[error("coding campaign evidence and report differ")]
    EvidenceMismatch,
    #[error("coding campaign exact replay changed")]
    ChangedReplay,
    #[error("coding campaign run limit was exceeded")]
    RunLimitExceeded,
    #[error("coding campaign record exceeds the hard limit")]
    RecordTooLarge,
    #[error("coding campaign journal exceeds the hard limit")]
    JournalTooLarge,
    #[error("coding campaign journal has a torn suffix")]
    TornSuffix,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CodingActionMetrics, CodingQualificationBoundary, CodingQualificationBoundaryKind,
        CodingQualificationFailure, CodingQualificationObserver, CrashSafeCodingEvidence,
    };
    use local_ai_core::{EgressPolicy, InferenceMode, Locality, ModelIdentity};
    use tempfile::TempDir;

    fn model() -> ModelIdentity {
        ModelIdentity {
            model: "fixture/campaign-model".into(),
            model_revision: "revision-1".into(),
            artifact_sha256: Sha256Digest::hash(b"campaign model artifact"),
            quantization: "fixture".into(),
            runtime: "fixture-runtime".into(),
            runtime_revision: "runtime-1".into(),
            hardware_profile: "test".into(),
            inference_mode: InferenceMode::Resident,
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::Offline,
            multimodal_enabled: false,
        }
    }

    fn report(passed: bool) -> CodingQualificationReport {
        let model = model();
        let model_identity_sha256 =
            Sha256Digest::hash(&serde_json::to_vec(&model).expect("model JSON"));
        let mut trajectory = CodingTrajectoryMetrics {
            schema_version: 4,
            scenario_name: "campaign-fixture".into(),
            model_identity_sha256,
            source_transcript_sha256: Sha256Digest::hash(b"[]"),
            responses_sha256: Sha256Digest::hash(b"[]"),
            verdict: if passed {
                CodingQualificationVerdict::Passed
            } else {
                CodingQualificationVerdict::Failed
            },
            failure_kind: (!passed).then(|| "cancelled".into()),
            verifier_status: if passed {
                CodingVerifierStatus::Passed
            } else {
                CodingVerifierStatus::NotRun
            },
            model_turns: 2,
            controller_tool_calls: 1,
            input_tokens: 100,
            output_tokens: 20,
            actions: CodingActionMetrics::default(),
            output_limit_recoveries: 0,
            repeated_failure_recoveries: 0,
            progress_updates: 0,
            context_checkpoints: 0,
            exact_request_preflights: 1,
            non_progress_signature_observations: 0,
            repeated_non_progress_routes: 0,
            repair_problem_observations: 0,
            failed_repair_attempts: 0,
            exhausted_repair_lineages: 0,
            pre_completion_audits: u64::from(passed),
            pre_completion_audit_replays: 0,
            completion_verifier_reruns: u64::from(passed),
            integrity_sha256: Sha256Digest::from_bytes([0; 32]),
        };
        trajectory.integrity_sha256 =
            Sha256Digest::hash(&serde_json::to_vec(&trajectory).expect("trajectory JSON"));
        CodingQualificationReport {
            scenario_name: "campaign-fixture".into(),
            session_id: SessionId::new(),
            model,
            verdict: trajectory.verdict,
            failure: (!passed).then_some(CodingQualificationFailure::Cancelled),
            model_turns: trajectory.model_turns,
            tool_calls: trajectory.controller_tool_calls,
            output_limit_recoveries: 0,
            repeated_failure_recoveries: 0,
            verifier_status: trajectory.verifier_status,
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
            trajectory: Some(trajectory),
        }
    }

    fn retain_terminal(root: &Path, report: &CodingQualificationReport) {
        let mut evidence = CrashSafeCodingEvidence::create(root).expect("create coding evidence");
        evidence
            .observe(CodingQualificationBoundary {
                sequence: 0,
                kind: CodingQualificationBoundaryKind::Terminal,
                report,
                environment_snapshot: None,
            })
            .expect("retain terminal boundary");
    }

    #[test]
    fn campaign_freezes_identity_replays_exactly_and_aggregates_after_restart() {
        let temporary = TempDir::new().expect("temporary campaign root");
        let campaign_root = temporary.path().join("campaign");
        let first_evidence = temporary.path().join("first-evidence");
        let first = report(true);
        retain_terminal(&first_evidence, &first);
        let model_identity_sha256 =
            Sha256Digest::hash(&serde_json::to_vec(&first.model).expect("model JSON"));
        let mut ledger = CodingCampaignLedger::create(
            &campaign_root,
            CodingCampaignDefinitionDraft {
                campaign_id: CodingCampaignId::new(),
                scenario_name: "campaign-fixture".into(),
                scenario_sha256: Sha256Digest::hash(b"scenario"),
                candidate_revision_sha256: Sha256Digest::hash(b"candidate"),
                requirements_sha256: Sha256Digest::hash(b"requirements"),
                artifact_diff_sha256: Sha256Digest::hash(b"artifact diff"),
                deterministic_checks_sha256: Sha256Digest::hash(b"checks"),
                model_identity_sha256,
                expected_runs: 2,
                created_at_ms: 10,
            },
        )
        .expect("create campaign");
        let retained = ledger
            .append_verified_run(&first, &first_evidence, 20)
            .expect("append first run");
        assert_eq!(
            ledger
                .append_verified_run(&first, &first_evidence, 20)
                .expect("exact replay"),
            retained
        );
        drop(ledger);

        let second_evidence = temporary.path().join("second-evidence");
        let second = report(false);
        retain_terminal(&second_evidence, &second);
        let mut reopened = CodingCampaignLedger::open(&campaign_root).expect("reopen campaign");
        reopened
            .append_verified_run(&second, &second_evidence, 30)
            .expect("append failed run honestly");
        drop(reopened);

        let verified = verify_coding_campaign(&campaign_root).expect("verify campaign");
        assert!(verified.complete);
        assert!(!verified.all_passed);
        assert_eq!(verified.runs, 2);
        assert_eq!(verified.passed_runs, 1);
        assert_eq!(verified.failed_runs, 1);
        assert_eq!(verified.failure_kinds["cancelled"], 1);
        assert_eq!(verified.model_turns, 4);
        assert_eq!(verified.pre_completion_audits, 1);
        assert_ne!(verified.integrity_sha256, Sha256Digest::from_bytes([0; 32]));
    }

    #[test]
    fn campaign_rejects_torn_journal_and_cross_model_run() {
        let temporary = TempDir::new().expect("temporary campaign root");
        let campaign_root = temporary.path().join("campaign");
        let evidence_root = temporary.path().join("evidence");
        let first = report(true);
        retain_terminal(&evidence_root, &first);
        let mut ledger = CodingCampaignLedger::create(
            &campaign_root,
            CodingCampaignDefinitionDraft {
                campaign_id: CodingCampaignId::new(),
                scenario_name: "campaign-fixture".into(),
                scenario_sha256: Sha256Digest::hash(b"scenario"),
                candidate_revision_sha256: Sha256Digest::hash(b"candidate"),
                requirements_sha256: Sha256Digest::hash(b"requirements"),
                artifact_diff_sha256: Sha256Digest::hash(b"artifact diff"),
                deterministic_checks_sha256: Sha256Digest::hash(b"checks"),
                model_identity_sha256: Sha256Digest::hash(
                    &serde_json::to_vec(&first.model).expect("model JSON"),
                ),
                expected_runs: 2,
                created_at_ms: 10,
            },
        )
        .expect("create campaign");
        let mut other_model = report(true);
        other_model.model.model = "fixture/other-model".into();
        assert!(matches!(
            ledger.append_verified_run(&other_model, &evidence_root, 15),
            Err(CodingCampaignError::FrozenIdentityMismatch)
        ));
        ledger
            .append_verified_run(&first, &evidence_root, 20)
            .expect("append first run");
        drop(ledger);

        let mut journal = OpenOptions::new()
            .append(true)
            .open(campaign_root.join(RUNS_FILE))
            .expect("open journal");
        journal.write_all(b"{").expect("write torn suffix");
        journal.sync_all().expect("sync torn suffix");
        assert!(matches!(
            verify_coding_campaign(campaign_root),
            Err(CodingCampaignError::TornSuffix)
        ));
    }
}
