use super::*;

#[test]
fn submitted_initial_delivery_does_not_block_safe_idle_but_new_queued_work_does() {
    let temp = tempfile::tempdir().unwrap();
    private_fs::restrict(temp.path()).unwrap();
    let root = temp.path().canonicalize().unwrap();
    let chat = uuid::Uuid::new_v4().to_string();
    let first = uuid::Uuid::new_v4().to_string();
    let second = uuid::Uuid::new_v4().to_string();
    let db = root.join("owner-prompts.sqlite");
    let call = |request: Value| {
        crate::chat_queue::execute(&db, &serde_json::to_vec(&request).unwrap()).unwrap()
    };
    assert!(!has_undelivered_owner_work(&root, &chat).unwrap());
    call(
        json!({"action":"add","chat_id":chat,"id":first,"prompt":{"text":"Initial request","thinking_effort":"high","attachments":[]}}),
    );
    assert!(has_undelivered_owner_work(&root, &chat).unwrap());
    call(json!({"action":"claim","chat_id":chat}));
    assert!(has_undelivered_owner_work(&root, &chat).unwrap());
    call(json!({"action":"submitted","chat_id":chat,"id":first,"revision":1}));
    assert!(!has_undelivered_owner_work(&root, &chat).unwrap());
    call(
        json!({"action":"add","chat_id":chat,"id":second,"prompt":{"text":"Later request","thinking_effort":"high","attachments":[]}}),
    );
    assert!(has_undelivered_owner_work(&root, &chat).unwrap());
    call(json!({"action":"remove","chat_id":chat,"id":second,"revision":1}));
    assert!(!has_undelivered_owner_work(&root, &chat).unwrap());
}

#[test]
fn sqlite_wal_is_backed_up_consistently_and_frozen_arms_are_byte_identical() {
    let temp = tempfile::tempdir().unwrap();
    private_fs::restrict(temp.path()).unwrap();
    let source = temp.path().join("source");
    let frozen = temp.path().join("frozen");
    directory(&source).unwrap();
    directory(&source.join("owner")).unwrap();
    let budget = crate::native_thinking_policy::NativeHostThinkingBudget {
        version: 1,
        execution_host_id: "H1".into(),
        revision: 7,
        percentages: local_ai_core::tool_interface::ThinkingShares {
            medium: 20,
            high: 30,
            max: 50,
        },
    };
    json_new(&source.join("owner/thinking-budget.json"), &budget).unwrap();
    let db_path = source.join("memory.db");
    drop(private_fs::create_file(&db_path, false).unwrap());
    let db = Connection::open(&db_path).unwrap();
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE retained(value TEXT); INSERT INTO retained VALUES('committed in WAL');").unwrap();
    assert!(source.join("memory.db-wal").exists());
    let mut text = private_fs::create_file(&source.join("report"), false).unwrap();
    text.write_all(b"ordinary").unwrap();
    drop(text);
    let mut text = private_fs::create_file(&source.join("report-wal"), false).unwrap();
    text.write_all(b"owner file, not SQLite sidecar").unwrap();
    drop(text);
    copy_tree(&source, &frozen).unwrap();
    assert!(!frozen.join("memory.db-wal").exists());
    assert_eq!(
        read(&frozen.join("report-wal"), 100).unwrap(),
        b"owner file, not SQLite sidecar"
    );
    let first = temp.path().join("reference");
    let second = temp.path().join("candidate");
    clone_frozen_tree(&frozen, &first).unwrap();
    clone_frozen_tree(&frozen, &second).unwrap();
    assert_eq!(tree_digest(&frozen).unwrap(), tree_digest(&first).unwrap());
    assert_eq!(tree_digest(&first).unwrap(), tree_digest(&second).unwrap());
    assert_eq!(
        shared_budget_bytes(&source, "H1").unwrap(),
        shared_budget_bytes(&first, "H1").unwrap()
    );
    assert_eq!(
        shared_budget_bytes(&first, "H1").unwrap(),
        shared_budget_bytes(&second, "H1").unwrap()
    );
    assert!(
        shared_budget_bytes(&first, "H2").is_err(),
        "A budget from another desktop must not silently use profile defaults"
    );
    let observed =
        Connection::open_with_flags(first.join("memory.db"), OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    assert_eq!(
        observed
            .query_row("SELECT value FROM retained", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "committed in WAL"
    );
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM retained", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn incomplete_preparation_is_retained_and_accepted_core_is_never_replaced() {
    let temp = tempfile::tempdir().unwrap();
    private_fs::restrict(temp.path()).unwrap();
    let runs = temp.path().join("runs");
    directory(&runs).unwrap();
    let incomplete = runs.join("unstarted");
    directory(&incomplete).unwrap();
    let mut file = private_fs::create_file(&incomplete.join("retained-bytes"), false).unwrap();
    file.write_all(b"partial preparation evidence").unwrap();
    drop(file);
    let conversation = local_ai_core::ConversationId::new();
    preserve_unstarted_preparation(&incomplete, conversation).unwrap();
    assert!(!incomplete.exists());
    let retained = std::fs::read_dir(&runs)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert_eq!(
        read(&retained.join("retained-bytes"), 100).unwrap(),
        b"partial preparation evidence"
    );
    directory(&incomplete).unwrap();
    let mut current = incomplete.clone();
    for part in ["platform", "tool-runtime", "chats"] {
        current = current.join(part);
        directory(&current).unwrap();
    }
    current = current.join(conversation.to_string());
    directory(&current).unwrap();
    directory(&current.join("core")).unwrap();
    assert!(preserve_unstarted_preparation(&incomplete, conversation).is_err());
    assert!(current.join("core").exists());
}

#[test]
fn source_tree_recursion_is_rejected_and_package_observation_is_exact() {
    let temp = tempfile::tempdir().unwrap();
    private_fs::restrict(temp.path()).unwrap();
    let source = temp.path().join("source");
    directory(&source).unwrap();
    assert!(copy_tree(&source, &source.join("recursive-copy")).is_err());
    assert!(!source.join("recursive-copy").exists());
    let digest = Sha256Digest::hash(b"actual-package");
    let mut found = BTreeSet::new();
    collect_package(
        &json!({"output":{"status":"settled","name":"verify-work","package_sha256":digest}}),
        "verify-work",
        &mut found,
    );
    collect_package(
        &json!({"status":"failed","name":"verify-work","package_sha256":Sha256Digest::hash(b"wrong")}),
        "verify-work",
        &mut found,
    );
    collect_package(
        &json!({"status":"settled","name":"other-work","package_sha256":Sha256Digest::hash(b"other")}),
        "verify-work",
        &mut found,
    );
    assert_eq!(found, BTreeSet::from([digest]));
}
