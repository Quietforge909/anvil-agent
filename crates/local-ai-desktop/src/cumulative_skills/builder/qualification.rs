//! Grade retained Desktop runs without exposing the answer key to the worker.
use super::*;
use crate::cumulative_skill_evaluation::{self as evaluation, Arm, Comparison, Outcome, Split};
use local_ai_store::EvidenceStore;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RunReport {
    platform_sha256: Sha256Digest,
    model_profile_sha256: Sha256Digest,
    memory_snapshot_sha256: Sha256Digest,
    evaluator_sha256: Sha256Digest,
    cases: Vec<PairedCase>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PairedCase {
    id: String,
    split: Split,
    prompt: String,
    expected: String,
    reference: Observation,
    candidate: Observation,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    answer: String,
    selected_package_sha256: Option<Sha256Digest>,
    checkpoint_sha256: Sha256Digest,
    tool_argument_errors: u32,
    input_tokens: u64,
    elapsed_ms: u64,
}

impl DraftStore<'_> {
    pub(super) fn freeze_comparison(
        &self,
        name: &str,
        revision: Sha256Digest,
        catalog: &Path,
        installed: &SkillCatalog,
    ) -> Result<Value, SkillError> {
        let _lock = self.lock()?;
        let draft = self.load(name)?;
        draft.check_revision(revision)?;
        let baseline = draft
            .baseline
            .as_ref()
            .ok_or_else(|| invalid("Fork an installed skill first."))?;
        if draft.review != Some(revision) || draft.published.is_some() {
            return Err(invalid(
                "Submit the current draft for review before comparing.",
            ));
        }
        if installed.find(name, None)?.digest()? != baseline.sha256 {
            return Err(invalid(
                "The installed default changed. Fork its current version in a new chat.",
            ));
        }
        let package = write_catalog(catalog, &draft.validate()?)?;
        Ok(json!({"baseline": baseline, "candidate_sha256": package.digest()?}))
    }

    pub(super) fn finish_comparison(
        &self,
        name: &str,
        revision: Sha256Digest,
        catalog: &Path,
        evidence: &Path,
        report: RunReport,
    ) -> Result<Value, SkillError> {
        let _lock = self.lock()?;
        let mut draft = self.load(name)?;
        let baseline = draft.baseline.as_ref().ok_or(SkillError::Integrity)?;
        let frozen = SkillCatalog::open(catalog)?;
        let candidate = frozen
            .find(name, Some(&baseline.candidate_version))?
            .digest()?;
        let evidence = EvidenceStore::open(evidence)?;
        let comparison = report.grade(&evidence, baseline.sha256, candidate)?;
        let recommendation = evaluation::compare(&evidence, &comparison)?;
        let observations = evidence.put_bytes(&serde_json::to_vec(&report)?)?;
        let receipt = json!({"draft_revision": revision, "observations_sha256": observations.sha256,
                             "comparison": comparison, "recommendation": recommendation});
        let receipt_sha256 = evidence.put_bytes(&serde_json::to_vec(&receipt)?)?.sha256;
        let current = draft.review == Some(revision)
            && draft.revision() == revision
            && draft.published.is_none()
            && draft.validate()?.validated_package()?.0.digest()? == candidate;
        if current {
            draft.qualified = recommendation.recommend_candidate.then_some(Qualification {
                revision,
                comparison_sha256: receipt_sha256,
            });
            write_record(&self.path(name)?, &draft)?;
        }
        Ok(
            json!({"current": current, "evidence_sha256": receipt_sha256,
                  "recommendation": recommendation, "comparison": comparison}),
        )
    }
}

impl RunReport {
    fn grade(
        &self,
        evidence: &EvidenceStore,
        reference: Sha256Digest,
        candidate: Sha256Digest,
    ) -> Result<Comparison, SkillError> {
        if self.cases.len() != 4 {
            return Err(invalid("Use two validation and two holdout cases."));
        }
        let suite = self
            .cases
            .iter()
            .map(|case| (&case.id, case.split, &case.prompt, &case.expected))
            .collect::<Vec<_>>();
        let suite_sha256 = Sha256Digest::hash(&serde_json::to_vec(&suite)?);
        let arm = |package_sha256| Arm {
            package_sha256,
            platform_sha256: self.platform_sha256,
            model_profile_sha256: self.model_profile_sha256,
            memory_snapshot_sha256: self.memory_snapshot_sha256,
            suite_sha256,
            evaluator_sha256: self.evaluator_sha256,
            cases: BTreeMap::new(),
        };
        let mut comparison = Comparison {
            reference: arm(reference),
            candidate: arm(candidate),
        };
        let mut ids = BTreeSet::new();
        for case in &self.cases {
            if !ids.insert(&case.id)
                || case.prompt.trim().is_empty()
                || case.expected.trim().is_empty()
            {
                return Err(invalid(
                    "Each case needs a distinct ID, task and expected answer.",
                ));
            }
            for (arm, observation) in [
                (&mut comparison.reference, &case.reference),
                (&mut comparison.candidate, &case.candidate),
            ] {
                let wrong_package = observation.selected_package_sha256 != Some(arm.package_sha256);
                let observation_sha256 = Sha256Digest::hash(&serde_json::to_vec(observation)?);
                let mut outcome = Outcome {
                    task_sha256: Sha256Digest::hash(case.prompt.as_bytes()),
                    split: case.split,
                    score: if !wrong_package && observation.answer.trim() == case.expected.trim() {
                        1000
                    } else {
                        0
                    },
                    tool_argument_errors: observation.tool_argument_errors,
                    wiring_errors: u32::from(wrong_package),
                    unsupported_claims: 0,
                    input_tokens: observation.input_tokens,
                    elapsed_ms: observation.elapsed_ms,
                    run_receipt_sha256: observation_sha256,
                    scorer_receipt_sha256: observation_sha256,
                };
                outcome.run_receipt_sha256 = evidence
                    .put_bytes(&serde_json::to_vec(&evaluation::run_receipt(
                        arm, &case.id, &outcome,
                    ))?)?
                    .sha256;
                outcome.scorer_receipt_sha256 = evidence
                    .put_bytes(&serde_json::to_vec(&evaluation::score_receipt(
                        arm, &case.id, &outcome,
                    ))?)?
                    .sha256;
                arm.cases.insert(case.id.clone(), outcome);
            }
        }
        Ok(comparison)
    }
}

#[cfg(test)]
mod tests {
    use super::super::starter;
    use super::*;

    #[test]
    fn a_passing_pair_preserves_the_reference_and_qualifies_only_the_reviewed_revision() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let base = root.join("base");
        let published = root.join("published");
        let frozen = root.join("frozen");
        let drafts = root.join("drafts");
        let draft = SkillDraft {
            name: "qualification-test".into(),
            version: "1".into(),
            purpose: "A test skill.".into(),
            workflow: starter("Test a skill.", "Check the fixture.".into()),
        };
        let original = write_catalog(&base, &draft).unwrap();
        let catalog = SkillCatalog::open(&base).unwrap();
        let store = DraftStore::new(&drafts);
        store.fork(&catalog, &draft.name, "1").unwrap();
        let change = |instruction: &str| {
            let current = store.load(&draft.name).unwrap();
            let line = current
                .text
                .lines()
                .position(|line| line.contains("\"instructions\""))
                .unwrap()
                + 1;
            store
                .update(
                    &draft.name,
                    current.revision(),
                    line,
                    line,
                    &format!("\"instructions\": \"{instruction}\","),
                )
                .unwrap();
            store.load(&draft.name).unwrap().revision()
        };
        let revision = change("First revision.");
        store.request_review(&draft.name, revision).unwrap();
        assert!(
            store
                .publish(&published, &base, &draft.name, revision)
                .is_err()
        );
        store
            .freeze_comparison(&draft.name, revision, &frozen, &catalog)
            .unwrap();
        let candidate = SkillCatalog::open(&frozen)
            .unwrap()
            .find(&draft.name, Some("2"))
            .unwrap()
            .digest()
            .unwrap();
        let reference = original.digest().unwrap();
        let observation = |answer: &str, package_sha256| Observation {
            answer: answer.into(),
            selected_package_sha256: Some(package_sha256),
            checkpoint_sha256: Sha256Digest::hash(answer.as_bytes()),
            tool_argument_errors: 0,
            input_tokens: 5,
            elapsed_ms: 42,
        };
        let report = || RunReport {
            platform_sha256: reference,
            model_profile_sha256: reference,
            memory_snapshot_sha256: reference,
            evaluator_sha256: reference,
            cases: (0..4)
                .map(|index| PairedCase {
                    id: format!("case-{index}"),
                    split: if index < 2 {
                        Split::Validation
                    } else {
                        Split::Holdout
                    },
                    prompt: format!("Case {index}"),
                    expected: "PASS".into(),
                    reference: observation(if index == 0 { "MISS" } else { "PASS" }, reference),
                    candidate: observation("PASS", candidate),
                })
                .collect(),
        };
        let evidence = root.join("evidence");
        let mut wrong_version = report();
        wrong_version.cases[0].candidate.selected_package_sha256 = Some(reference);
        let rejected = store
            .finish_comparison(&draft.name, revision, &frozen, &evidence, wrong_version)
            .unwrap();
        assert_eq!(rejected["recommendation"]["recommend_candidate"], false);
        assert!(
            store
                .publish(&published, &base, &draft.name, revision)
                .is_err()
        );

        let result = store
            .finish_comparison(&draft.name, revision, &frozen, &evidence, report())
            .unwrap();
        assert_eq!(result["recommendation"]["recommend_candidate"], true);
        assert_eq!(catalog.find(&draft.name, None).unwrap().version, "1");
        store
            .publish(&published, &base, &draft.name, revision)
            .unwrap();
        let mut installed = SkillCatalog::open(&base).unwrap();
        installed.extend_from(&published).unwrap();
        assert_eq!(
            installed.find(&draft.name, None).unwrap().digest().unwrap(),
            candidate
        );
        assert_eq!(installed.find(&draft.name, Some("1")).unwrap(), &original);

        let other = root.join("other-chat");
        let stale = DraftStore::new(&other);
        stale.fork(&catalog, &draft.name, "1").unwrap();
        let current = stale.load(&draft.name).unwrap();
        let line = current
            .text
            .lines()
            .position(|line| line.contains("\"instructions\""))
            .unwrap()
            + 1;
        stale
            .update(
                &draft.name,
                current.revision(),
                line,
                line,
                "\"instructions\": \"Another revision.\",",
            )
            .unwrap();
        let current = stale.load(&draft.name).unwrap();
        stale
            .request_review(&draft.name, current.revision())
            .unwrap();
        let result = stale
            .finish_comparison(&draft.name, revision, &frozen, &evidence, report())
            .unwrap();
        assert_eq!(result["current"], false);
        assert!(
            stale
                .publish(&published, &base, &draft.name, current.revision())
                .is_err()
        );
    }
}
