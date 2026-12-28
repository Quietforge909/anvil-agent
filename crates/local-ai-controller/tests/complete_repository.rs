use local_ai_controller::{
    CandidateVerification, CandidateVerifier, CodingQualificationEnvironment, CodingVerifierStatus,
    RepositoryArtifact, RepositorySnapshot, RepositorySnapshotLimits, SealedRepositoryCallError,
    SealedRepositoryEnvironment, SealedRepositoryFile, SealedRepositoryLimits,
    SealedRepositoryTransactionProposal, SnapshotVerificationError,
};
use local_ai_core::{MessageId, Sha256Digest, ToolCallProposal};
use local_ai_store::EvidenceStore;
use serde_json::{Value, json};
use std::{collections::BTreeMap, convert::Infallible};

const LIMITS: RepositorySnapshotLimits = RepositorySnapshotLimits {
    max_files: 100,
    max_entries: 200,
    max_file_bytes: 8 * 1024 * 1024,
    max_total_bytes: 16 * 1024 * 1024,
};

#[derive(Default)]
struct CompleteVerifier {
    calls: usize,
}
impl CandidateVerifier for CompleteVerifier {
    type Error = Infallible;
    fn verify(
        &mut self,
        _: &[SealedRepositoryFile],
        _: &mut dyn FnMut() -> bool,
    ) -> Result<CandidateVerification, Self::Error> {
        panic!("complete candidate must never dispatch a text-only verifier")
    }
    fn verify_snapshot(
        &mut self,
        snapshot: &RepositorySnapshot,
        evidence: &EvidenceStore,
        _: &mut dyn FnMut() -> bool,
    ) -> Result<CandidateVerification, SnapshotVerificationError<Self::Error>> {
        for file in snapshot.files() {
            assert_eq!(
                evidence.verify(file.content_sha256).unwrap().bytes,
                file.bytes
            );
        }
        self.calls += 1;
        Ok(CandidateVerification {
            passed: true,
            summary: "all exact artifacts inspected".into(),
            evidence: json!({"complete":snapshot,"sequence":self.calls}),
        })
    }
}

fn artifact(
    evidence: &EvidenceStore,
    path: &str,
    content: &[u8],
    writable: bool,
) -> RepositoryArtifact {
    let receipt = evidence.put_bytes(content).unwrap();
    RepositoryArtifact {
        path: path.into(),
        bytes: receipt.bytes,
        content_sha256: receipt.sha256,
        mode: 0o100_644,
        writable,
    }
}

fn fixture(
    root: &std::path::Path,
) -> (SealedRepositoryEnvironment<CompleteVerifier>, EvidenceStore) {
    let evidence_root = root.join("objects");
    let evidence = EvidenceStore::open(&evidence_root).unwrap();
    let snapshot = RepositorySnapshot::new(
        vec![
            artifact(&evidence, "locked/TASK.md", b"owner task", false),
            artifact(&evidence, "source.py", b"VALUE = 7\n", true),
            artifact(&evidence, "data.bin", &[0, 255, 128], true),
        ],
        BTreeMap::from([("locked".into(), 0o755), ("empty".into(), 0o750)]),
        LIMITS,
    )
    .unwrap();
    let mut environment = SealedRepositoryEnvironment::new_with_writable_roots(
        vec![
            SealedRepositoryFile {
                path: "locked/TASK.md".into(),
                content: "owner task".into(),
                writable: false,
            },
            SealedRepositoryFile {
                path: "source.py".into(),
                content: "VALUE = 7\n".into(),
                writable: true,
            },
        ],
        vec![".".into()],
        SealedRepositoryLimits {
            max_file_bytes: 1024,
            max_total_bytes: 4096,
        },
        CompleteVerifier::default(),
    )
    .unwrap();
    environment
        .enable_complete_storage(
            snapshot,
            EvidenceStore::open(evidence_root).unwrap(),
            LIMITS,
        )
        .unwrap();
    (environment, evidence)
}

fn call(
    environment: &mut SealedRepositoryEnvironment<CompleteVerifier>,
    name: &str,
    arguments: Value,
) -> Value {
    environment
        .execute(
            &ToolCallProposal {
                call_id: MessageId::new(),
                name: name.into(),
                arguments,
            },
            &mut || false,
        )
        .unwrap()
}

#[test]
fn complete_candidate_dispatch_preserves_artifacts_through_text_edits_and_transactions() {
    let root = tempfile::tempdir().unwrap();
    let (mut environment, evidence) = fixture(root.path());
    assert!(matches!(
        environment.files(),
        Err(SealedRepositoryCallError::CompleteSnapshotRequired)
    ));
    let initial = environment.complete_snapshot().unwrap();
    call(&mut environment, "repository_test", json!({}));
    assert_eq!(environment.verifier_status(), CodingVerifierStatus::Passed);
    let edited = call(
        &mut environment,
        "repository_edit",
        json!({"path":"source.py","old":"7","new":"9"}),
    );
    assert_eq!(edited["path"], "source.py");
    assert_eq!(environment.verifier_status(), CodingVerifierStatus::NotRun);
    let operations = json!({"operations":[
        {"kind":"rename","from_path":"data.bin","to_path":"nested/renamed.bin"},
        {"kind":"add","path":"nested/new.py","content":"NEW = 1\n","mode":0o100_644}
    ]});
    call(&mut environment, "repository_transaction", operations);
    let renamed = environment.complete_snapshot().unwrap();
    let binary = renamed
        .files()
        .iter()
        .find(|f| f.path == "nested/renamed.bin")
        .unwrap();
    assert_eq!(binary.content_sha256, Sha256Digest::hash(&[0, 255, 128]));
    assert_eq!(renamed.directories()["empty"], 0o750);
    assert_eq!(renamed.directories()["nested"], 0o755);
    assert_ne!(renamed.sha256(), initial.sha256());
    call(
        &mut environment,
        "repository_transaction",
        json!({"operations":[{"kind":"mode_change","path":"nested/renamed.bin","new_mode":0o100_660}]}),
    );
    call(&mut environment, "repository_test", json!({}));
    let candidate = environment.pre_completion_candidate().unwrap();
    assert!(
        candidate
            .artifact_manifest
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["kind"] == "directory" && f["path"] == "empty")
    );
    assert!(
        candidate
            .artifact_manifest
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["path"] == "nested/renamed.bin" && f["mode"] == 0o100_660)
    );
    assert_eq!(
        environment
            .independently_verify_completion(&mut || false)
            .unwrap()
            .unwrap()
            .candidate_revision_sha256,
        environment.complete_snapshot().unwrap().sha256()
    );
    call(
        &mut environment,
        "repository_transaction",
        json!({"operations":[{"kind":"delete","path":"nested/renamed.bin"}]}),
    );
    assert!(
        environment
            .complete_snapshot()
            .unwrap()
            .files()
            .iter()
            .all(|f| f.path != "nested/renamed.bin")
    );
    assert_eq!(
        evidence
            .verify(Sha256Digest::hash(&[0, 255, 128]))
            .unwrap()
            .bytes,
        3
    );
}

#[test]
fn complete_settlement_is_atomic_revision_bound_and_invalidates_directory_only_changes() {
    let root = tempfile::tempdir().unwrap();
    let (mut environment, evidence) = fixture(root.path());
    call(&mut environment, "repository_test", json!({}));
    let before = environment.complete_snapshot().unwrap();
    let digest = before.sha256();
    let mut directories = before.directories().clone();
    directories.insert("empty".into(), 0o700);
    let changed = RepositorySnapshot::new(before.files().to_vec(), directories, LIMITS).unwrap();
    assert_eq!(
        environment.settle_complete_snapshot(Sha256Digest::hash(b"stale"), changed.clone()),
        Err(SealedRepositoryCallError::StaleCandidate)
    );
    assert_eq!(environment.verifier_status(), CodingVerifierStatus::Passed);
    assert!(
        environment
            .settle_complete_snapshot(digest, changed.clone())
            .unwrap()
    );
    assert_eq!(environment.verifier_status(), CodingVerifierStatus::NotRun);
    call(&mut environment, "repository_test", json!({}));
    assert!(
        !environment
            .settle_complete_snapshot(changed.sha256(), changed.clone())
            .unwrap()
    );
    assert_eq!(environment.verifier_status(), CodingVerifierStatus::Passed);
    let mut files = changed.files().to_vec();
    files.push(artifact(&evidence, "generated.bin", &[128, 255], true));
    files
        .iter_mut()
        .find(|f| f.path == "locked/TASK.md")
        .unwrap()
        .mode = 0o100_600;
    let invalid = RepositorySnapshot::new(files, changed.directories().clone(), LIMITS).unwrap();
    assert_eq!(
        environment.settle_complete_snapshot(changed.sha256(), invalid),
        Err(SealedRepositoryCallError::ReadOnlyPath)
    );
    let mut directories = changed.directories().clone();
    directories.insert("locked".into(), 0o700);
    assert_eq!(
        environment.settle_complete_snapshot(
            changed.sha256(),
            RepositorySnapshot::new(changed.files().to_vec(), directories, LIMITS).unwrap()
        ),
        Err(SealedRepositoryCallError::ReadOnlyPath)
    );
    assert_eq!(environment.complete_snapshot().unwrap(), changed);
    assert_eq!(environment.verifier_status(), CodingVerifierStatus::Passed);
    let proposal: SealedRepositoryTransactionProposal =
        serde_json::from_value(json!({"operations":[
            {"kind":"rename","from_path":"data.bin","to_path":"renamed.bin"},
            {"kind":"modify","path":"source.py","edits":[{"old":"missing","new":"bad"}]}
        ]}))
        .unwrap();
    let transaction = environment.bind_transaction_proposal(proposal).unwrap();
    assert!(environment.apply_transaction(&transaction).is_err());
    assert_eq!(environment.complete_snapshot().unwrap(), changed);
    assert_eq!(environment.verifier_status(), CodingVerifierStatus::Passed);
}
