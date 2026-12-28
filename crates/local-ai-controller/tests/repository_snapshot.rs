use local_ai_controller::{
    CandidateVerification, CandidateVerifier, RepositoryArtifact, RepositorySnapshot,
    RepositorySnapshotError, RepositorySnapshotLimits, SealedRepositoryFile,
    SnapshotVerificationError,
};
use std::{collections::BTreeMap, convert::Infallible};

const LIMITS: RepositorySnapshotLimits = RepositorySnapshotLimits {
    max_files: 16,
    max_entries: 32,
    max_file_bytes: 1024,
    max_total_bytes: 4096,
};

fn artifact(path: &str, bytes: &[u8]) -> RepositoryArtifact {
    RepositoryArtifact {
        path: path.into(),
        content_sha256: local_ai_core::Sha256Digest::hash(bytes),
        bytes: bytes.len() as u64,
        mode: 0o100_644,
        writable: true,
    }
}

fn example() -> (Vec<RepositoryArtifact>, BTreeMap<String, u32>) {
    (
        vec![
            artifact("src/main.py", b"VALUE = 7\n"),
            artifact("state.sqlite3", b"SQLite format 3\0\xff\x80"),
        ],
        BTreeMap::from([("src".into(), 0o755), ("empty".into(), 0o750)]),
    )
}

#[test]
fn complete_identity_binds_binary_text_authority_and_directory_state() {
    let (files, directories) = example();
    let original = RepositorySnapshot::new(files.clone(), directories.clone(), LIMITS).unwrap();
    let expected = original.sha256();
    let mut reordered = files.clone();
    reordered.reverse();
    assert_eq!(
        RepositorySnapshot::new(reordered, directories.clone(), LIMITS)
            .unwrap()
            .sha256(),
        expected
    );
    let mut mutations = Vec::new();
    let mut binary = files.clone();
    binary[1].content_sha256 = local_ai_core::Sha256Digest::hash(b"changed binary");
    mutations.push((binary, directories.clone()));
    let mut text = files.clone();
    text[0].bytes += 1;
    mutations.push((text, directories.clone()));
    let mut mode = files.clone();
    mode[1].mode = 0o100_660;
    mutations.push((mode, directories.clone()));
    let mut authority = files.clone();
    authority[1].writable = false;
    mutations.push((authority, directories.clone()));
    let mut renamed = files.clone();
    renamed[1].path = "renamed.db".into();
    mutations.push((renamed, directories.clone()));
    let mut removed_empty = directories.clone();
    removed_empty.remove("empty");
    mutations.push((files.clone(), removed_empty));
    let mut changed_directory = directories.clone();
    changed_directory.insert("empty".into(), 0o700);
    mutations.push((files.clone(), changed_directory));
    mutations.push((vec![files[0].clone()], directories));
    for (files, directories) in mutations {
        assert_ne!(
            RepositorySnapshot::new(files, directories, LIMITS)
                .unwrap()
                .sha256(),
            expected
        );
    }
    assert_eq!(
        original.files()[1].content_sha256,
        local_ai_core::Sha256Digest::hash(b"SQLite format 3\0\xff\x80")
    );
    assert_eq!(original.files()[1].bytes, 18);
}

#[test]
fn ambiguous_or_incomplete_trees_are_rejected_without_normalizing_them() {
    let (files, directories) = example();
    let mut duplicate = files.clone();
    duplicate.push(files[0].clone());
    assert!(matches!(
        RepositorySnapshot::new(duplicate, directories.clone(), LIMITS),
        Err(RepositorySnapshotError::PathConflict(_))
    ));
    let mut missing = directories.clone();
    missing.remove("src");
    assert!(matches!(
        RepositorySnapshot::new(files.clone(), missing, LIMITS),
        Err(RepositorySnapshotError::MissingParent(_))
    ));
    let mut collision = directories.clone();
    collision.insert("state.sqlite3".into(), 0o755);
    assert!(matches!(
        RepositorySnapshot::new(files, collision, LIMITS),
        Err(RepositorySnapshotError::PathConflict(_))
    ));
    for path in [
        "",
        "/absolute",
        "../parent",
        "dot/./child",
        "double//slash",
        "back\\slash",
        "nul\0name",
        "trailing/",
    ] {
        assert!(matches!(
            RepositorySnapshot::new(vec![artifact(path, b"x")], BTreeMap::new(), LIMITS),
            Err(RepositorySnapshotError::InvalidPath(_))
        ));
    }
    // A directory beneath a file cannot be smuggled in as an explicit parent.
    assert!(
        RepositorySnapshot::new(
            vec![artifact("file", b"x"), artifact("file/child", b"y")],
            BTreeMap::from([("file".into(), 0o755)]),
            LIMITS
        )
        .is_err()
    );
}

#[test]
fn modes_and_limits_apply_equally_to_binary_and_text() {
    for mode in [0o120_777, 0o104_644, 0o100_644 | 0o2000, 0o644] {
        let mut file = artifact("binary", &[255]);
        file.mode = mode;
        assert!(matches!(
            RepositorySnapshot::new(vec![file], BTreeMap::new(), LIMITS),
            Err(RepositorySnapshotError::InvalidMode(_))
        ));
    }
    for mode in [0o1755, 0o40000, 0o4755] {
        assert!(matches!(
            RepositorySnapshot::new(vec![], BTreeMap::from([("dir".into(), mode)]), LIMITS),
            Err(RepositorySnapshotError::InvalidMode(_))
        ));
    }
    assert!(matches!(
        RepositorySnapshot::new(
            vec![artifact("big", &vec![255; 1025])],
            BTreeMap::new(),
            LIMITS
        ),
        Err(RepositorySnapshotError::FileLimit(_))
    ));
    let files = (0..5)
        .map(|n| artifact(&format!("{n}.bin"), &vec![255; 1024]))
        .collect();
    assert_eq!(
        RepositorySnapshot::new(files, BTreeMap::new(), LIMITS).unwrap_err(),
        RepositorySnapshotError::ByteLimit
    );
    assert_eq!(
        RepositorySnapshot::new(
            vec![],
            BTreeMap::new(),
            RepositorySnapshotLimits {
                max_files: 16,
                max_entries: 32,
                max_file_bytes: 0,
                max_total_bytes: 1
            }
        )
        .unwrap_err(),
        RepositorySnapshotError::InvalidLimits
    );
    assert!(RepositorySnapshot::new(vec![], BTreeMap::new(), LIMITS).is_ok());
}

#[derive(Default)]
struct LegacyVerifier {
    calls: usize,
}

impl CandidateVerifier for LegacyVerifier {
    type Error = Infallible;

    fn verify(
        &mut self,
        files: &[SealedRepositoryFile],
        _: &mut dyn FnMut() -> bool,
    ) -> Result<CandidateVerification, Self::Error> {
        self.calls += 1;
        Ok(CandidateVerification {
            passed: true,
            summary: "fixture".into(),
            evidence: serde_json::json!({"files": files}),
        })
    }
}

#[test]
fn legacy_verifier_cannot_pass_an_incomplete_projection() {
    let mut verifier = LegacyVerifier::default();
    let root = tempfile::tempdir().unwrap();
    let evidence = local_ai_store::EvidenceStore::open(root.path().join("evidence")).unwrap();
    evidence.put_bytes(&[255]).unwrap();
    evidence.put_bytes(b"pass").unwrap();
    let binary =
        RepositorySnapshot::new(vec![artifact("binary", &[255])], BTreeMap::new(), LIMITS).unwrap();
    assert!(matches!(
        verifier.verify_snapshot(&binary, &evidence, &mut || false),
        Err(SnapshotVerificationError::UnsupportedContent(_))
    ));
    let directory = RepositorySnapshot::new(
        vec![artifact("main.py", b"pass")],
        BTreeMap::from([("empty".into(), 0o755)]),
        LIMITS,
    )
    .unwrap();
    assert!(matches!(
        verifier.verify_snapshot(&directory, &evidence, &mut || false),
        Err(SnapshotVerificationError::UnsupportedDirectories)
    ));
    let mut file = artifact("main.py", b"pass");
    file.mode = 0o100_755;
    let executable = RepositorySnapshot::new(vec![file], BTreeMap::new(), LIMITS).unwrap();
    assert!(matches!(
        verifier.verify_snapshot(&executable, &evidence, &mut || false),
        Err(SnapshotVerificationError::UnsupportedMode(_))
    ));
    assert_eq!(verifier.calls, 0);
    let ordinary =
        RepositorySnapshot::new(vec![artifact("main.py", b"pass")], BTreeMap::new(), LIMITS)
            .unwrap();
    assert!(
        verifier
            .verify_snapshot(&ordinary, &evidence, &mut || false)
            .unwrap()
            .passed
    );
    assert_eq!(verifier.calls, 1);
}
