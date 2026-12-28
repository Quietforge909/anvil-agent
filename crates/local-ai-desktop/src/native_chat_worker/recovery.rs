//! Typed recovery at a positively observed settled boundary. Never authorizes replay.
use super::{NativeWorkerPhase, NativeWorkerStatus};
use crate::platform::CumulativePlatformError;
use local_ai_core::{ModelTurnId, Sha256Digest};
use serde::{Deserialize, Serialize};

pub(crate) const MAX_READ_ONLY_RECOVERY_ATTEMPTS: u8 = 2;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettledBoundary {
    pub session_sha256: Option<Sha256Digest>,
    pub last_model_turn: Option<ModelTurnId>,
    pub checkpoint_sha256: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    TokenCount,
    ModelPreflight,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetryProvenance {
    /// Token-count transport already owns original+2 retries and its loading window.
    RequestLayerHandled,
    /// A transient refusal happened before that request could be dispatched.
    ReadOnlyBoundary,
    /// Configuration/contract errors need correction, not an automatic loop.
    CorrectionRequired,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeWorkerFailure {
    pub version: u16,
    pub kind: FailureKind,
    pub execution_boundary: SettledBoundary,
    pub retry_provenance: RetryProvenance,
    pub recovery_attempts: u8,
}

pub(crate) fn classify(
    error: &CumulativePlatformError,
    before: &SettledBoundary,
    after: &SettledBoundary,
    pending: bool,
    attempts: u8,
) -> Option<NativeWorkerFailure> {
    if pending || before != after {
        return None;
    }
    let (kind, detail) = match error {
        CumulativePlatformError::Context(local_ai_memory::ContextCompileError::TokenCounter(
            detail,
        )) => (FailureKind::TokenCount, detail),
        CumulativePlatformError::ModelPreflight(detail) => (FailureKind::ModelPreflight, detail),
        _ => return None,
    };
    let detail = detail.to_ascii_lowercase();
    // These read-only request errors have already consumed the existing bounded
    // HTTP retry policy. Do not multiply three request attempts into nine.
    let request_retry = [
        "timed out",
        "timeout",
        "early eof",
        "unexpected eof",
        "connection reset",
        "503",
    ]
    .iter()
    .any(|text| detail.contains(text));
    let transient_refusal = [
        "connection refused",
        "actively refused",
        "temporarily unavailable",
        "database is locked",
        "locking protocol",
        "would block",
    ]
    .iter()
    .any(|text| detail.contains(text));
    Some(NativeWorkerFailure {
        version: 1,
        kind,
        execution_boundary: after.clone(),
        retry_provenance: if request_retry {
            RetryProvenance::RequestLayerHandled
        } else if transient_refusal {
            RetryProvenance::ReadOnlyBoundary
        } else {
            RetryProvenance::CorrectionRequired
        },
        recovery_attempts: attempts,
    })
}

impl NativeWorkerFailure {
    pub(crate) fn matches(
        &self,
        session: Option<Sha256Digest>,
        turn: Option<ModelTurnId>,
        checkpoint: Sha256Digest,
    ) -> bool {
        self.version == 1
            && self.execution_boundary
                == SettledBoundary {
                    session_sha256: session,
                    last_model_turn: turn,
                    checkpoint_sha256: checkpoint,
                }
    }
    pub(crate) fn retry_available(&self) -> bool {
        self.version == 1
            && self.retry_provenance == RetryProvenance::ReadOnlyBoundary
            && self.recovery_attempts < MAX_READ_ONLY_RECOVERY_ATTEMPTS
    }
}

/// Callers must additionally preserve coordinator Stop/retirement, disabled
/// slots, team consent and schedule authority. This is only a saved-boundary test.
pub(crate) fn safe_authorized_resume(
    status: &NativeWorkerStatus,
    owner_stopped: bool,
    enabled: bool,
) -> bool {
    !owner_stopped
        && enabled
        && status.phase == NativeWorkerPhase::RecoverableFailure
        && !status.task_success_verdict
        && status.error.is_some()
        && status.failure.as_ref().is_some_and(|failure| {
            failure.version == 1
                && failure.retry_provenance != RetryProvenance::CorrectionRequired
                && status.checkpoint.as_ref().is_some_and(|checkpoint| {
                    failure.matches(
                        status.session_evidence_sha256,
                        status.last_model_turn,
                        checkpoint.checkpoint.integrity_sha256,
                    )
                })
        })
}

/// A new, owner-authorized peer dispatch is fresh input, not another attempt
/// of a previously starting mail job. Its persisted transition to `starting`
/// consumes this opportunity even if the next read-only request fails again.
pub(crate) fn safe_new_peer_resume(
    status: &NativeWorkerStatus,
    job_status: &str,
    owner_stopped: bool,
    enabled: bool,
) -> bool {
    matches!(job_status, "pending" | "activating")
        && safe_authorized_resume(status, owner_stopped, enabled)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn boundary() -> SettledBoundary {
        SettledBoundary {
            session_sha256: Some(Sha256Digest::hash(b"settled")),
            last_model_turn: Some(ModelTurnId::new()),
            checkpoint_sha256: Sha256Digest::hash(b"checkpoint"),
        }
    }
    #[test]
    fn known_read_only_error_requires_exact_unchanged_no_pending_boundary() {
        let before = boundary();
        let e = CumulativePlatformError::ModelPreflight("connection refused".into());
        let failure = classify(&e, &before, &before, false, 0).unwrap();
        assert!(failure.retry_available());
        assert!(classify(&e, &before, &before, true, 0).is_none());
        let mut changed = before.clone();
        changed.session_sha256 = Some(Sha256Digest::hash(b"new"));
        assert!(classify(&e, &before, &changed, false, 0).is_none());
        assert!(
            classify(
                &CumulativePlatformError::InvalidToolRuntimeProfile,
                &before,
                &before,
                false,
                0
            )
            .is_none()
        );
    }
    #[test]
    fn transport_exhaustion_is_not_multiplied_and_persistent_contract_error_does_not_loop() {
        let b = boundary();
        for text in ["request timed out", "connection reset", "503 model loading"] {
            let f = classify(
                &CumulativePlatformError::Context(
                    local_ai_memory::ContextCompileError::TokenCounter(text.into()),
                ),
                &b,
                &b,
                false,
                0,
            )
            .unwrap();
            assert_eq!(f.retry_provenance, RetryProvenance::RequestLayerHandled);
            assert!(!f.retry_available());
        }
        let f = classify(
            &CumulativePlatformError::ModelPreflight("invalid routing metadata".into()),
            &b,
            &b,
            false,
            0,
        )
        .unwrap();
        assert_eq!(f.retry_provenance, RetryProvenance::CorrectionRequired);
        assert!(!f.retry_available());
        let f = classify(
            &CumulativePlatformError::ModelPreflight("connection refused".into()),
            &b,
            &b,
            false,
            MAX_READ_ONLY_RECOVERY_ATTEMPTS,
        )
        .unwrap();
        assert!(!f.retry_available());
    }

    #[test]
    fn sqlite_protocol_contention_retries_only_at_an_unchanged_undispatched_boundary() {
        let b = boundary();
        let error = CumulativePlatformError::ModelPreflight("locking protocol".into());
        let failure = classify(&error, &b, &b, false, 0).unwrap();
        assert_eq!(failure.retry_provenance, RetryProvenance::ReadOnlyBoundary);
        assert!(failure.retry_available());
        assert!(classify(&error, &b, &b, true, 0).is_none());
        let mut changed = b.clone();
        changed.session_sha256 = Some(Sha256Digest::hash(b"published-compaction"));
        assert!(classify(&error, &b, &changed, false, 0).is_none());
        assert!(!classify(&error, &b, &b, false, MAX_READ_ONLY_RECOVERY_ATTEMPTS)
            .unwrap().retry_available());
    }
}
