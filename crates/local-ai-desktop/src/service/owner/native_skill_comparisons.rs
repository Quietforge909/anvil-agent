//! Component-only adapter effects: these are not retained model qualification.
use super::super::tests::package;
use super::*;
use crate::{
    native_chat_startup::*,
    native_runtime_profile::{NativeSelectedProfile, NativeSupportingEvidence},
    native_session_policy::NativeSessionPolicy,
    native_worker_vault::NativeVaultSelection,
    owner_ui_registry::ModelProfileReference,
};

fn agent(root: &Path) -> NativeChatStartupAgent {
    let selected = NativeSelectedProfile {
        id: "component-explicit".into(),
        manifest_path: root.join("profile.json"),
        manifest_sha256: Sha256Digest::hash(b"profile"),
    };
    let pin = NativeSupportingEvidence {
        path: root.join("retained-profile.json"),
        sha256: Sha256Digest::hash(b"retained"),
    };
    NativeChatStartupAgent {
        agent_id: "D1".into(),
        connection_id: None,
        launch_authority: None,
        logical_profile_id: local_ai_core::ProfileId::new(),
        model: ModelProfileReference {
            profile_id: selected.id.clone(),
            context_tokens: 110592,
            manifest_sha256: Some(selected.manifest_sha256),
        },
        selected_profile: selected.clone(),
        behavior_profile: selected,
        runtime_manifest: pin.clone(),
        inference_recipe: pin,
        approved_capabilities: vec![],
        remaining_attempts: u64::MAX,
        idle_poll_interval_ms: 100,
        resources: NativeStartupResources {
            memory: NativeStartupMemory::Disabled,
            skills: NativeStartupSkills::Disabled,
            vector: None,
            catalog_ranking: NativeStartupRanking::Disabled,
            source_discovery: NativeStartupSources::Disabled,
            communication: NativeStartupCommunication::Disabled,
            session_policy: NativeSessionPolicy::accepted(),
            thinking_preference: None,
            thinking_shares: local_ai_core::tool_interface::ThinkingShares {
                medium: 20,
                high: 30,
                max: 50,
            },
            desktop: NativeStartupDesktop::PendingProvider,
        },
        vault: NativeVaultSelection::OwnerPrivateFile {
            platform_identity_sha256: Sha256Digest::hash(b"component-only"),
            path: root.join("unopened-key"),
        },
    }
}

#[derive(Default)]
struct Adapter {
    accepted: Mutex<BTreeSet<String>>,
    submissions: Mutex<Vec<(String, String)>>,
    ambiguous: Mutex<bool>,
    mismatch: Mutex<bool>,
    changed: Mutex<bool>,
    complete: Mutex<bool>,
}
impl NativeSkillComparisonExecutor for Adapter {
    fn prepare(
        &self,
        _: &NativeSkillComparisonPreparation,
    ) -> io::Result<NativeSkillComparisonPins> {
        Ok(NativeSkillComparisonPins {
            platform_sha256: Sha256Digest::hash(b"platform"),
            model_profile_sha256: Sha256Digest::hash(b"model"),
            memory_snapshot_sha256: Sha256Digest::hash(b"memory"),
            evaluator_sha256: Sha256Digest::hash(b"evaluator"),
            snapshot_sha256: Sha256Digest::hash(b"snapshot"),
        })
    }
    fn verify(&self, _: &Path, _: &NativeSkillComparisonPins) -> io::Result<()> {
        if *self.changed.lock().unwrap() {
            Err(invalid("Snapshot changed"))
        } else {
            Ok(())
        }
    }
    fn observe(&self, run: &NativeSkillComparisonRun) -> io::Result<NativeSkillComparisonRunState> {
        if !self.accepted.lock().unwrap().contains(&run.request_id) {
            return Ok(NativeSkillComparisonRunState::Missing);
        }
        if *self.mismatch.lock().unwrap() || *self.complete.lock().unwrap() {
            return Ok(NativeSkillComparisonRunState::Completed(
                NativeSkillComparisonObservation {
                    answer: "fixture".into(),
                    selected_package_sha256: None,
                    checkpoint_sha256: Sha256Digest::hash(b"retained-fixture"),
                    tool_argument_errors: 0,
                    input_tokens: 1,
                    elapsed_ms: 1,
                    model_profile_sha256: if *self.mismatch.lock().unwrap() {
                        Sha256Digest::hash(b"wrong-profile")
                    } else {
                        run.pins.model_profile_sha256
                    },
                },
            ));
        }
        Ok(NativeSkillComparisonRunState::Running)
    }
    fn submit(&self, run: &NativeSkillComparisonRun) -> io::Result<()> {
        self.accepted.lock().unwrap().insert(run.request_id.clone());
        self.submissions
            .lock()
            .unwrap()
            .push((run.request_id.clone(), run.prompt.clone()));
        if *self.ambiguous.lock().unwrap() {
            Err(io::Error::other("Response lost after acceptance"))
        } else {
            Ok(())
        }
    }
    fn resume(&self, _: &NativeSkillComparisonRun) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn eight_runs_are_counterbalanced_and_failed_wiring_never_qualifies() {
    let (_temp, service, adapter, _queued) = fixture();
    *adapter.complete.lock().unwrap() = true;
    for _ in 0..17 {
        service.tick().unwrap();
    }
    let records = service.records().unwrap();
    let job = &records[0].1;
    assert!(
        job.cases
            .iter()
            .flat_map(|c| [&c.reference, &c.candidate])
            .all(|a| uuid::Uuid::parse_str(&a.chat_id).unwrap().get_version_num() == 4)
    );
    assert_eq!(job.phase, "complete");
    let submissions = adapter.submissions.lock().unwrap();
    assert_eq!(submissions.len(), 8);
    assert_eq!(
        submissions
            .iter()
            .map(|(id, _)| id)
            .collect::<BTreeSet<_>>()
            .len(),
        8
    );
    let reference = job.baseline["version"].as_str().unwrap();
    let candidate = job.baseline["candidate_version"].as_str().unwrap();
    for ((_, prompt), version) in submissions.iter().zip([
        reference, candidate, candidate, reference, reference, candidate, candidate, reference,
    ]) {
        assert!(prompt.contains(&format!("exact version \"{version}\"")));
        assert!(!prompt.contains("Private expected"));
    }
    assert_eq!(
        job.result.as_ref().unwrap()["recommendation"]["recommend_candidate"],
        false
    );
    let inspected = builder::owner_request(
        &job.draft_root,
        &job.published,
        &job.base,
        OwnerRequest::Inspect {
            name: job.name.clone(),
        },
    )
    .unwrap();
    assert!(inspected["qualified"].is_null());
}

fn fixture() -> (
    tempfile::TempDir,
    Arc<NativeSkillComparisonService>,
    Arc<Adapter>,
    Value,
) {
    let temp = tempfile::tempdir().unwrap();
    private_fs::restrict(temp.path()).unwrap();
    let base = temp.path().join("base");
    let published = temp.path().join("published");
    let drafts = temp.path().join("drafts");
    builder::write_catalog(&base, &package("verify-work", "1")).unwrap();
    private_directory(&published).unwrap();
    let fork = builder::owner_request(
        &drafts,
        &published,
        &base,
        OwnerRequest::Fork {
            name: "verify-work".into(),
            version: "1".into(),
        },
    )
    .unwrap();
    let revision = serde_json::from_value(fork["revision"].clone()).unwrap();
    builder::DraftStore::new(&drafts)
        .request_review("verify-work", revision)
        .unwrap();
    let adapter = Arc::new(Adapter::default());
    let service =
        NativeSkillComparisonService::new(temp.path().join("comparisons"), adapter.clone())
            .unwrap();
    let cases = (0..4)
        .map(|index| NativeSkillComparisonCase {
            prompt: format!("Task {index}"),
            expected: format!("Private expected {index}"),
        })
        .collect();
    let queued = service
        .queue(
            "draft-chat".into(),
            drafts,
            base,
            published,
            agent(temp.path()),
            "verify-work".into(),
            revision,
            cases,
        )
        .unwrap();
    (temp, service, adapter, queued)
}

#[test]
fn ambiguous_submit_reconciles_same_request_and_never_replays_accepted_effect() {
    let (_temp, service, adapter, queued) = fixture();
    *adapter.ambiguous.lock().unwrap() = true;
    service.tick().unwrap();
    let id = queued["id"].as_str().unwrap();
    let records = service.records().unwrap();
    assert_eq!(records[0].1.phase, "needs_attention");
    assert!(records[0].1.cases[0].reference.submitted);
    service.resume(id).unwrap();
    service.tick().unwrap();
    service.tick().unwrap();
    assert_eq!(adapter.submissions.lock().unwrap().len(), 1);
    let submission = &adapter.submissions.lock().unwrap()[0];
    assert!(submission.1.contains("Task 0"));
    assert!(!submission.1.contains("Private expected"));
    assert_eq!(service.records().unwrap()[0].1.phase, "running");
}

#[test]
fn changed_snapshot_and_actual_profile_mismatch_cannot_finish_or_qualify() {
    let (temp, service, adapter, _queued) = fixture();
    *adapter.changed.lock().unwrap() = true;
    service.tick().unwrap();
    assert_eq!(adapter.submissions.lock().unwrap().len(), 0);
    let id = service.records().unwrap()[0].1.id.clone();
    assert!(service.resume(&id).is_err());
    *adapter.changed.lock().unwrap() = false;
    service.resume(&id).unwrap();
    service.tick().unwrap();
    *adapter.mismatch.lock().unwrap() = true;
    service.tick().unwrap();
    let records = service.records().unwrap();
    assert_eq!(records[0].1.phase, "needs_attention");
    assert!(records[0].1.result.is_none());
    assert!(!temp.path().join("published/catalog.json").exists());
    let draft = builder::owner_request(
        &records[0].1.draft_root,
        &records[0].1.published,
        &records[0].1.base,
        OwnerRequest::Inspect {
            name: "verify-work".into(),
        },
    )
    .unwrap();
    assert!(draft["qualified"].is_null());
}

#[test]
fn reopening_keeps_stable_ids_and_no_second_active_queue() {
    let (_temp, service, adapter, queued) = fixture();
    let root = service.root.clone();
    let initial = service.records().unwrap();
    let job = &initial[0].1;
    let cases = (0..4)
        .map(|i| NativeSkillComparisonCase {
            prompt: format!("Other {i}"),
            expected: "Answer".into(),
        })
        .collect();
    assert!(
        service
            .queue(
                job.draft_chat.clone(),
                job.draft_root.clone(),
                job.base.clone(),
                job.published.clone(),
                job.agent.clone(),
                job.name.clone(),
                job.revision,
                cases
            )
            .is_err()
    );
    drop(service);
    let reopened = NativeSkillComparisonService::new(root, adapter).unwrap();
    let retained = reopened.records().unwrap();
    assert_eq!(retained[0].1.id, queued["id"]);
    assert_eq!(
        retained[0].1.cases[0].reference.request_id,
        job.cases[0].reference.request_id
    );
    assert_eq!(retained[0].1.phase, "queued");
}
