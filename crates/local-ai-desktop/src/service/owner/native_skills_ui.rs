use super::*;
use crate::cumulative_skills::{
    builder::{DraftStore, write_catalog},
    workflow::{SkillDraft, WorkflowStage, WorkflowStep, WorkflowTemplate},
};

pub(super) fn package(name: &str, version: &str) -> SkillDraft {
    SkillDraft {
        name: name.into(),
        version: version.into(),
        purpose: "Verify the requested deliverable".into(),
        workflow: WorkflowTemplate {
            use_when: "Verify a deliverable".into(),
            expected_result: "Verified deliverable".into(),
            stages: vec![WorkflowStage {
                name: "Verify".into(),
                steps: vec![WorkflowStep {
                    name: "Inspect".into(),
                    instructions: "Read the output and verify the requested result.".into(),
                    checklist: vec!["Result verified".into()],
                    tools: vec![],
                    resources: vec![],
                }],
            }],
        },
    }
}

#[test]
fn selected_catalog_and_chat_overlay_preserve_order_and_custody() {
    let temp = tempfile::tempdir().unwrap();
    local_ai_host::private_fs::restrict(temp.path()).unwrap();
    let base = temp.path().join("base");
    let published = temp.path().join("published");
    let drafts = temp.path().join("drafts");
    local_ai_host::private_fs::create_directory(&drafts).unwrap();
    write_catalog(&base, &package("verify-work", "1")).unwrap();
    write_catalog(&published, &package("verify-work", "2")).unwrap();
    write_catalog(
        &drafts.join("chat-skills"),
        &package("local-work", "draft-1"),
    )
    .unwrap();
    let selected =
        SkillRuntimeResources::select(&base, None, Some(&published), true, true).unwrap();
    let global = skill_inventory(&selected, None, "retained-runtime").unwrap();
    let local = skill_inventory(&selected, Some(&drafts), "retained-runtime").unwrap();
    assert_eq!(global["skills"].as_array().unwrap().len(), 1);
    assert_eq!(global["skills"][0]["versions"], json!(["1", "2"]));
    assert_eq!(global["skills"][0]["default_version"], "2");
    assert_eq!(local["skills"].as_array().unwrap().len(), 2);
    assert_eq!(local["skills"][0]["name"], "local-work");
    assert_eq!(local["skills"][0]["revisable"], false);
    assert!(!drafts.join("verify-work.json").exists());
}

#[test]
fn owner_publication_cannot_bypass_review_or_revision() {
    let temp = tempfile::tempdir().unwrap();
    local_ai_host::private_fs::restrict(temp.path()).unwrap();
    let base = temp.path().join("base");
    let published = temp.path().join("published");
    let drafts = temp.path().join("drafts");
    write_catalog(&base, &package("verify-work", "1")).unwrap();
    local_ai_host::private_fs::create_directory(&published).unwrap();
    let store = DraftStore::new(&drafts);
    let created = store
        .create(
            &SkillCatalog::open(&base).unwrap(),
            "new-work".into(),
            "Verify work".into(),
            Some("verify-work"),
        )
        .unwrap();
    let revision: Sha256Digest = serde_json::from_value(created["revision"].clone()).unwrap();
    assert!(
        builder::owner_request(
            &drafts,
            &published,
            &base,
            OwnerRequest::Publish {
                name: "new-work".into(),
                revision
            }
        )
        .is_err()
    );
    assert!(!published.join("catalog.json").exists());
    store.request_review("new-work", revision).unwrap();
    assert!(
        builder::owner_request(
            &drafts,
            &published,
            &base,
            OwnerRequest::Publish {
                name: "new-work".into(),
                revision: Sha256Digest::hash(b"stale")
            }
        )
        .is_err()
    );
    let result = builder::owner_request(
        &drafts,
        &published,
        &base,
        OwnerRequest::Publish {
            name: "new-work".into(),
            revision,
        },
    )
    .unwrap();
    assert_eq!(result["state"], "published");
    assert_eq!(
        SkillCatalog::open(&published)
            .unwrap()
            .find("new-work", None)
            .unwrap()
            .version,
        "1"
    );
    let forked = builder::owner_request(
        &drafts,
        &published,
        &base,
        OwnerRequest::Fork {
            name: "verify-work".into(),
            version: "1".into(),
        },
    )
    .unwrap();
    let fork_revision = serde_json::from_value(forked["revision"].clone()).unwrap();
    store.request_review("verify-work", fork_revision).unwrap();
    assert!(
        builder::owner_request(
            &drafts,
            &published,
            &base,
            OwnerRequest::Publish {
                name: "verify-work".into(),
                revision: fork_revision
            }
        )
        .is_err()
    );
    assert!(
        SkillCatalog::open(&published)
            .unwrap()
            .find("verify-work", None)
            .is_err()
    );
    assert_eq!(
        SkillCatalog::open(&base)
            .unwrap()
            .find("verify-work", None)
            .unwrap()
            .version,
        "1"
    );
}

#[test]
fn draft_queries_reject_extra_fields_paths_and_invalid_encoding() {
    assert_eq!(draft_query("").unwrap(), None);
    assert_eq!(
        draft_query("name=verify%2Dwork").unwrap(),
        Some("verify-work".into())
    );
    for query in [
        "name=../escape",
        "name=a&name=b",
        "root=x",
        "name=%ff",
        "name=%",
        "name=",
        "name=a--b",
    ] {
        assert!(draft_query(query).is_err(), "accepted {query}");
    }
    assert!(
        serde_json::from_value::<Fork>(
            json!({"chat_id":"chat","name":"verify-work","version":"1","library":"C:/arbitrary"})
        )
        .is_err()
    );
    assert!(serde_json::from_value::<Publish>(json!({"chat_id":"chat","name":"verify-work","revision":Sha256Digest::hash(b"revision"),"qualified":true})).is_err());
}

#[test]
fn draft_inspection_diff_preserves_lines_and_installed_label() {
    assert!(draft_diff("same\n", "same\n", false).is_empty());
    let diff = draft_diff("old\nline\n", "new\nline\n", true);
    assert!(diff.starts_with("--- Installed version\n+++ Draft\n@@ -1,2 +1,2 @@"));
    assert!(diff.contains("\n-old\n+new\n line"));
}
