//! Offline skill comparisons. These records never control an active task.
use super::cumulative_skills::SkillError;
use local_ai_core::Sha256Digest;
use local_ai_store::EvidenceStore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Split {
    Validation,
    Holdout,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Outcome {
    pub task_sha256: Sha256Digest,
    pub split: Split,
    pub score: u16,
    pub tool_argument_errors: u32,
    pub wiring_errors: u32,
    pub unsupported_claims: u32,
    pub input_tokens: u64,
    pub elapsed_ms: u64,
    pub run_receipt_sha256: Sha256Digest,
    pub scorer_receipt_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Arm {
    pub package_sha256: Sha256Digest,
    pub platform_sha256: Sha256Digest,
    pub model_profile_sha256: Sha256Digest,
    pub memory_snapshot_sha256: Sha256Digest,
    pub suite_sha256: Sha256Digest,
    pub evaluator_sha256: Sha256Digest,
    pub cases: BTreeMap<String, Outcome>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Comparison {
    pub reference: Arm,
    pub candidate: Arm,
}

#[derive(Debug, Serialize)]
pub struct Recommendation {
    pub comparison_sha256: Sha256Digest,
    pub reference_package_sha256: Sha256Digest,
    pub candidate_package_sha256: Sha256Digest,
    pub recommend_candidate: bool,
    pub reasons: Vec<String>,
    pub compared_cases: usize,
    pub score_delta: i64,
    pub input_token_delta: i128,
    pub elapsed_ms_delta: i128,
    pub applied_to_live_tasks: bool,
}

/// Retained observer facts, bound to the exact arm and task. The caller retains
/// this from the real run, before an independent scorer produces its receipt.
pub fn run_receipt(arm: &Arm, case: &str, result: &Outcome) -> Value {
    json!({"schema":"local-ai.skill-run-receipt.v1","case":case,
        "task_sha256":result.task_sha256,"split":result.split,
        "package_sha256":arm.package_sha256,"platform_sha256":arm.platform_sha256,
        "model_profile_sha256":arm.model_profile_sha256,"memory_snapshot_sha256":arm.memory_snapshot_sha256,
        "suite_sha256":arm.suite_sha256,"input_tokens":result.input_tokens,"elapsed_ms":result.elapsed_ms})
}

/// The independent evaluator retains this separately from the model's answer.
pub fn score_receipt(arm: &Arm, case: &str, result: &Outcome) -> Value {
    json!({"schema":"local-ai.skill-score-receipt.v1","case":case,
        "run_receipt_sha256":result.run_receipt_sha256,"evaluator_sha256":arm.evaluator_sha256,
        "task_sha256":result.task_sha256,"split":result.split,"score":result.score,
        "tool_argument_errors":result.tool_argument_errors,"wiring_errors":result.wiring_errors,
        "unsupported_claims":result.unsupported_claims})
}

fn check_receipt(
    evidence: &EvidenceStore,
    sha: Sha256Digest,
    expected: Value,
) -> Result<(), SkillError> {
    let object = evidence.verify(sha)?;
    let value: Value =
        serde_json::from_slice(&evidence.read_verified(sha, object.bytes, 64 * 1024)?)?;
    if value != expected {
        return Err(SkillError::Invalid(
            "Claimed outcome differs from the retained run or independent score receipt".into(),
        ));
    }
    Ok(())
}

/// Caller supplies independently produced, retained run and scorer receipts.
/// Exact equal conditions, unseen cases, and per-case regressions are checked
/// here; a claimed improvement alone cannot change an admitted package.
pub fn compare(
    evidence: &EvidenceStore,
    report: &Comparison,
) -> Result<Recommendation, SkillError> {
    let a = &report.reference;
    let b = &report.candidate;
    if a.platform_sha256 != b.platform_sha256
        || a.model_profile_sha256 != b.model_profile_sha256
        || a.memory_snapshot_sha256 != b.memory_snapshot_sha256
        || a.suite_sha256 != b.suite_sha256
        || a.evaluator_sha256 != b.evaluator_sha256
        || a.package_sha256 == b.package_sha256
        || a.cases.len() > 4096
        || a.cases.is_empty()
        || a.cases.keys().ne(b.cases.keys())
    {
        return Err(SkillError::Invalid(
            "Comparison conditions or case identities differ".into(),
        ));
    }
    let mut reasons = Vec::new();
    let mut holdouts = 0;
    let mut validation = 0;
    let mut score_delta = 0;
    let mut token_delta = 0;
    let mut time_delta = 0;
    let mut tasks = std::collections::BTreeSet::new();
    for (id, left) in &a.cases {
        let right = &b.cases[id];
        if id.is_empty()
            || id.len() > 128
            || left.task_sha256 != right.task_sha256
            || left.split != right.split
            || left.score > 1000
            || right.score > 1000
            || !tasks.insert(left.task_sha256)
        {
            return Err(SkillError::Invalid(
                "Duplicate, mismatched, or invalid case".into(),
            ));
        }
        for (arm, result) in [(a, left), (b, right)] {
            check_receipt(
                evidence,
                result.run_receipt_sha256,
                run_receipt(arm, id, result),
            )?;
            check_receipt(
                evidence,
                result.scorer_receipt_sha256,
                score_receipt(arm, id, result),
            )?;
        }
        match left.split {
            Split::Holdout => holdouts += 1,
            Split::Validation => validation += 1,
        }
        if right.score < left.score
            || right.unsupported_claims > left.unsupported_claims
            || right.tool_argument_errors > left.tool_argument_errors
            || right.wiring_errors > left.wiring_errors
        {
            reasons.push(format!("Observed regression on {id}"));
        }
        if left.wiring_errors > 0 || right.wiring_errors > 0 {
            reasons.push(format!("Repair wiring and repeat the affected pair {id}"));
        }
        score_delta += i64::from(right.score) - i64::from(left.score);
        token_delta += i128::from(right.input_tokens) - i128::from(left.input_tokens);
        time_delta += i128::from(right.elapsed_ms) - i128::from(left.elapsed_ms);
    }
    if validation < 2 || holdouts < 2 {
        reasons.push("Need at least two validation and two distinct unseen holdout tasks".into());
    }
    if score_delta <= 0 {
        reasons.push("No measured task-quality improvement".into());
    }
    Ok(Recommendation {
        comparison_sha256: Sha256Digest::hash(&serde_json::to_vec(report)?),
        reference_package_sha256: a.package_sha256,
        candidate_package_sha256: b.package_sha256,
        recommend_candidate: reasons.is_empty(),
        reasons,
        compared_cases: a.cases.len(),
        score_delta,
        input_token_delta: token_delta,
        elapsed_ms_delta: time_delta,
        applied_to_live_tasks: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn retain(e: &EvidenceStore, c: &mut Comparison) {
        for arm in [&mut c.reference, &mut c.candidate] {
            for id in arm.cases.keys().cloned().collect::<Vec<_>>() {
                let r = e
                    .put_bytes(
                        &serde_json::to_vec(&run_receipt(arm, &id, &arm.cases[&id])).unwrap(),
                    )
                    .unwrap();
                arm.cases.get_mut(&id).unwrap().run_receipt_sha256 = r.sha256;
                let s = e
                    .put_bytes(
                        &serde_json::to_vec(&score_receipt(arm, &id, &arm.cases[&id])).unwrap(),
                    )
                    .unwrap();
                arm.cases.get_mut(&id).unwrap().scorer_receipt_sha256 = s.sha256;
            }
        }
    }
    fn fixture() -> (tempfile::TempDir, EvidenceStore, Comparison) {
        let root = tempfile::tempdir().unwrap();
        let e = EvidenceStore::open(root.path().join("evidence")).unwrap();
        let receipt = e
            .put_bytes(b"independent qualification receipt")
            .unwrap()
            .sha256;
        let mut cases = BTreeMap::new();
        for n in 0..4 {
            cases.insert(
                format!("case-{n}"),
                Outcome {
                    task_sha256: Sha256Digest::hash(format!("task-{n}").as_bytes()),
                    split: if n < 2 {
                        Split::Validation
                    } else {
                        Split::Holdout
                    },
                    score: 500,
                    tool_argument_errors: 0,
                    wiring_errors: 0,
                    unsupported_claims: 0,
                    input_tokens: 1000,
                    elapsed_ms: 1000,
                    run_receipt_sha256: receipt,
                    scorer_receipt_sha256: receipt,
                },
            );
        }
        let a = Arm {
            package_sha256: Sha256Digest::hash(b"v1"),
            platform_sha256: receipt,
            model_profile_sha256: receipt,
            memory_snapshot_sha256: receipt,
            suite_sha256: receipt,
            evaluator_sha256: receipt,
            cases,
        };
        let mut b = a.clone();
        b.package_sha256 = Sha256Digest::hash(b"v2");
        for c in b.cases.values_mut() {
            c.score = 600;
        }
        let mut report = Comparison {
            reference: a,
            candidate: b,
        };
        retain(&e, &mut report);
        (root, e, report)
    }
    #[test]
    fn matched_improvement_is_a_recommendation_without_live_mutation() {
        let (_r, e, c) = fixture();
        let result = compare(&e, &c).unwrap();
        assert!(result.recommend_candidate);
        assert_eq!(result.score_delta, 400);
        assert!(!result.applied_to_live_tasks);
    }
    #[test]
    fn one_regression_cannot_hide_behind_a_better_total() {
        let (_r, e, mut c) = fixture();
        c.candidate.cases.get_mut("case-3").unwrap().score = 499;
        retain(&e, &mut c);
        let result = compare(&e, &c).unwrap();
        assert!(result.score_delta > 0);
        assert!(!result.recommend_candidate);
    }
    #[test]
    fn mismatched_settings_and_relabelled_holdouts_are_rejected() {
        let (_r, e, mut c) = fixture();
        c.candidate.model_profile_sha256 = Sha256Digest::hash(b"changed model");
        assert!(compare(&e, &c).is_err());
        c.candidate.model_profile_sha256 = c.reference.model_profile_sha256;
        c.candidate.cases.get_mut("case-2").unwrap().split = Split::Validation;
        assert!(compare(&e, &c).is_err());
    }
    #[test]
    fn missing_evidence_or_repeated_tasks_cannot_qualify() {
        let (_r, e, mut c) = fixture();
        c.candidate
            .cases
            .get_mut("case-0")
            .unwrap()
            .run_receipt_sha256 = Sha256Digest::hash(b"missing");
        assert!(compare(&e, &c).is_err());
        c.candidate.cases = c.reference.cases.clone();
        for a in [&mut c.reference, &mut c.candidate] {
            let task = a.cases["case-0"].task_sha256;
            a.cases.get_mut("case-1").unwrap().task_sha256 = task;
        }
        assert!(compare(&e, &c).is_err());
    }
    #[test]
    fn faults_and_insufficient_holdouts_keep_the_reference() {
        let (_r, e, mut c) = fixture();
        for a in [&mut c.reference, &mut c.candidate] {
            a.cases.get_mut("case-2").unwrap().split = Split::Validation;
        }
        c.candidate.cases.get_mut("case-0").unwrap().wiring_errors = 1;
        retain(&e, &mut c);
        let result = compare(&e, &c).unwrap();
        assert!(!result.recommend_candidate);
        assert!(result.reasons.len() >= 2);
    }
    #[test]
    fn invented_scores_and_swapped_receipts_are_rejected() {
        let (_r, e, mut c) = fixture();
        c.candidate.cases.get_mut("case-0").unwrap().score = 999;
        assert!(compare(&e, &c).is_err());
        c.candidate.cases.get_mut("case-0").unwrap().score = 600;
        c.candidate
            .cases
            .get_mut("case-0")
            .unwrap()
            .scorer_receipt_sha256 = c.reference.cases["case-0"].scorer_receipt_sha256;
        assert!(compare(&e, &c).is_err());
    }
}
