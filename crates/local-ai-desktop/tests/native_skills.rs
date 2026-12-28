//! Native skill effects with synthetic procedures; no model or UI admission.
use local_ai_core::{MessageId, Sha256Digest, TaskId, WorkbenchId};
use local_ai_desktop::cumulative_skills::{
    self, SkillCatalog, SkillScope, SkillStore,
    builder::{DraftStore, OwnerRequest, owner_request, write_catalog},
    workflow::{SkillDraft, WorkflowStage, WorkflowStep, WorkflowTemplate},
};
use local_ai_store::EvidenceStore;
use serde_json::json;
use std::{
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Barrier},
};

fn draft(name: &str) -> SkillDraft {
    SkillDraft {
        name: name.into(),
        version: "1".into(),
        purpose: "Verify synthetic native skill effects 🧪".into(),
        workflow: WorkflowTemplate {
            use_when: "Native qualification fixture only".into(),
            expected_result: "Retained exact files".into(),
            stages: vec![WorkflowStage {
                name: "Inspect".into(),
                steps: vec![WorkflowStep {
                    name: "Read and verify".into(),
                    instructions: "Read the fixture and verify exact bytes.".into(),
                    checklist: vec!["Verify fixture bytes".into()],
                    tools: vec!["file.read".into()],
                    resources: vec![],
                }],
            }],
        },
    }
}

fn private_write(path: &Path, bytes: &[u8]) {
    let mut file = local_ai_host::private_fs::create_file(path, false).unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

#[test]
fn concurrent_catalog_initialization_preserves_all_immutable_packages() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("catalog");
    let barrier = Arc::new(Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|index| {
            let root = root.clone();
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                let draft = draft(&format!("fixture-{index}"));
                let package = write_catalog(&root, &draft).unwrap();
                assert_eq!(package, write_catalog(&root, &draft).unwrap());
                package
            })
        })
        .collect();
    let packages: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let catalog = SkillCatalog::open(&root).unwrap();
    assert_eq!(catalog.library.packages.len(), packages.len());
    for package in packages {
        assert_eq!(catalog.find(&package.name, Some("1")).unwrap(), &package);
        let bytes = std::fs::read(root.join(&package.directory).join("SKILL.md")).unwrap();
        assert_eq!(Sha256Digest::hash(&bytes), package.instructions_sha256);
    }
    assert!(std::fs::read_dir(&root).unwrap().all(|p| {
        !p.unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".pending")
    }));
}

#[test]
#[allow(clippy::too_many_lines)]
fn draft_compare_exchange_publication_and_retained_activation_survive_reopen() {
    let temp = tempfile::tempdir().unwrap();
    let parent = std::env::var_os("LOCAL_AI_NATIVE_SKILLS_EVIDENCE_ROOT")
        .map_or_else(|| temp.path().to_path_buf(), PathBuf::from);
    let root = parent.join(format!("native-skills-{}", uuid::Uuid::now_v7()));
    local_ai_host::private_fs::create_directory(&root).unwrap();
    let base = root.join("base");
    let shared = root.join("published");
    let chat = root.join("chat-one");
    write_catalog(&base, &draft("native-template")).unwrap();
    let store = DraftStore::new(&chat);
    let created = store
        .create(
            &SkillCatalog::open(&base).unwrap(),
            "native-check".into(),
            "Review exact native evidence 🧪".into(),
            Some("native-template"),
        )
        .unwrap();
    let revision: Sha256Digest = serde_json::from_value(created["revision"].clone()).unwrap();
    let lines = store.read_lines("native-check", None, None).unwrap();
    let line = usize::try_from(
        lines["lines"]
            .as_array()
            .unwrap()
            .iter()
            .find(|line| line["text"].as_str().unwrap().contains("expected_result"))
            .unwrap()["line"]
            .as_u64()
            .unwrap(),
    )
    .unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = (0..2)
        .map(|index| {
            let chat = chat.clone();
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                DraftStore::new(&chat).update(
                    "native-check",
                    revision,
                    line,
                    line,
                    &format!("  \"expected_result\": \"Verified result {index}\","),
                )
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(
        results
            .iter()
            .find_map(|r| r.as_ref().err())
            .unwrap()
            .to_string()
            .contains("draft changed")
    );
    let updated = store.read_lines("native-check", None, None).unwrap();
    let revision: Sha256Digest = serde_json::from_value(updated["revision"].clone()).unwrap();
    let publish = || {
        owner_request(
            &chat,
            &shared,
            &base,
            OwnerRequest::Publish {
                name: "native-check".into(),
                revision,
            },
        )
    };
    assert!(publish().is_err());
    let tested = store.test("native-check", revision).unwrap();
    assert!(!shared.exists());
    let review = store.request_review("native-check", revision).unwrap();
    assert_eq!(review["state"], "review");
    let published = publish().unwrap();
    assert_eq!(publish().unwrap(), published);
    assert_eq!(published["state"], "published");
    let installed = SkillCatalog::open(&shared).unwrap();
    let package = installed.find("native-check", Some("1")).unwrap().clone();
    let markdown = std::fs::read(shared.join(&package.directory).join("SKILL.md")).unwrap();
    assert_eq!(Sha256Digest::hash(&markdown), package.instructions_sha256);
    let evidence = EvidenceStore::open(root.join("evidence")).unwrap();
    let state_root = root.join("active");
    let state = SkillStore::open(&state_root).unwrap();
    let scope = SkillScope {
        task_id: TaskId::new(),
        workbench_id: WorkbenchId::new(),
    };
    let call_id = MessageId::new();
    let (active, digest) = state
        .activate(&evidence, scope, &installed, &package, call_id, 1)
        .unwrap();
    let (replay, repeated_digest) = state
        .activate(&evidence, scope, &installed, &package, call_id, 1)
        .unwrap();
    assert_eq!(digest, repeated_digest);
    assert_eq!(active.revision, replay.revision);
    drop(state);
    // Lose the regenerable library entry, then read the already retained package.
    std::fs::remove_file(shared.join(&package.directory).join("SKILL.md")).unwrap();
    let state = SkillStore::open(&state_root).unwrap();
    let (reopened, reopened_digest) = state.load(&evidence, scope).unwrap().unwrap();
    assert_eq!(digest, reopened_digest);
    assert_eq!(
        cumulative_skills::instructions(&evidence, &reopened.active[0])
            .unwrap()
            .as_bytes(),
        markdown
    );
    assert!(
        state
            .activate(&evidence, scope, &installed, &package, MessageId::new(), 2)
            .is_ok()
    );
    assert!(
        state
            .load(
                &evidence,
                SkillScope {
                    task_id: TaskId::new(),
                    ..scope
                }
            )
            .unwrap()
            .is_none()
    );
    let record = evidence.verify(digest).unwrap();
    let record_bytes = evidence
        .read_verified(digest, record.bytes, 2 * 1024 * 1024)
        .unwrap();
    let inspect = owner_request(
        &chat,
        &shared,
        &base,
        OwnerRequest::Inspect {
            name: "native-check".into(),
        },
    )
    .unwrap();
    private_write(
        &root.join("definitions.json"),
        &serde_json::to_vec_pretty(&json!({
            "legacy": cumulative_skills::definition_for_staged(false),
            "staged": cumulative_skills::definition_for_staged(true),
        }))
        .unwrap(),
    );
    private_write(&root.join("active-record.json"), &record_bytes);
    private_write(
        &root.join("package.json"),
        &serde_json::to_vec_pretty(&package).unwrap(),
    );
    private_write(&root.join("instructions.md"), &markdown);
    private_write(
        &root.join("draft-inspect.json"),
        &serde_json::to_vec_pretty(&inspect).unwrap(),
    );
    private_write(&root.join("readback.json"), &serde_json::to_vec_pretty(&json!({
        "scope":"native skill component effects with synthetic procedure; no model or actual UI qualification",
        "execution_os":std::env::consts::OS, "active_record_sha256":digest,
        "package_sha256":package.digest().unwrap(), "instruction_sha256":package.instructions_sha256,
        "draft_revision_sha256":revision, "draft_test":tested, "published":published,
        "concurrent_update_successes":1, "stale_update_rejected":true,
        "publication_requires_exact_review":true, "repeated_publication_idempotent":true,
        "activation_reopened":true, "retained_instructions_after_library_loss":true,
        "other_chat_not_active":true, "model_started":false, "installed_runtime_replaced":false
    })).unwrap());
    if std::env::var_os("LOCAL_AI_NATIVE_SKILLS_EVIDENCE_ROOT").is_some() {
        println!("Native skill evidence: {}", root.display());
    }
}

#[cfg(windows)]
#[test]
fn junction_in_authored_package_parent_cannot_redirect_publication() {
    use std::os::windows::process::CommandExt;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("catalog");
    write_catalog(&root, &draft("retained")).unwrap();
    let outside = temp.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    let junction = root.join("packages").join("redirect");
    let output = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(&junction)
        .arg(&outside)
        .creation_flags(0x0800_0000)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let before = std::fs::read(root.join("catalog.json")).unwrap();
    assert!(write_catalog(&root, &draft("redirect")).is_err());
    assert_eq!(before, std::fs::read(root.join("catalog.json")).unwrap());
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
    // Remove only the generated junction entry, never its target tree.
    std::fs::remove_dir(junction).unwrap();
}
