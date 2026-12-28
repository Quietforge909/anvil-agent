
use local_ai_core::{ActionId, DraftId, FinishReason, IncompleteToolCall, Sha256Digest, TaskId};
use local_ai_store::{DraftStatus, DraftStore, EvidenceStore};
use local_ai_tools::{
    DraftLimits, DraftManager, DraftManagerError, NativeProjectFilesystem, ProjectPath,
    WorkspaceRevisionProvider,
};
use std::cell::Cell;
use std::fmt::Write as _;
use std::fs;
use tempfile::tempdir;

struct FixtureRevision(Cell<Sha256Digest>);

impl FixtureRevision {
    fn new(value: Sha256Digest) -> Self {
        Self(Cell::new(value))
    }

    fn set(&self, value: Sha256Digest) {
        self.0.set(value);
    }
}

impl WorkspaceRevisionProvider for FixtureRevision {
    fn current_workspace_revision(&self) -> Result<Sha256Digest, DraftManagerError> {
        Ok(self.0.get())
    }
}

fn request(name: &str) -> Sha256Digest {
    Sha256Digest::hash(name.as_bytes())
}

#[test]
#[allow(clippy::too_many_lines)]
fn chunks_survive_restart_without_source_mutation_and_commit_once() {
    let directory = tempdir().expect("temporary directory");
    let project = directory.path().join("project");
    let control = directory.path().join("control");
    fs::create_dir(&project).expect("project");
    fs::create_dir(&control).expect("control");
    fs::create_dir(project.join("src")).expect("source directory");
    let database = control.join("drafts.db");
    let evidence_root = control.join("evidence");
    let task_id = TaskId::new();
    let revision = FixtureRevision::new(request("workspace-one"));
    let filesystem =
        NativeProjectFilesystem::open(&project, 8 * 1024 * 1024, 128).expect("filesystem");
    let evidence = EvidenceStore::open(&evidence_root).expect("evidence");
    let (draft, expected) = {
        let mut store = DraftStore::open(&database, 1).expect("draft store");
        let mut manager = DraftManager::new(
            task_id,
            &mut store,
            &evidence,
            &filesystem,
            &revision,
            DraftLimits::default(),
        )
        .expect("manager");
        let begin_action = ActionId::new();
        let begun = manager
            .begin(
                begin_action,
                request("begin-two"),
                &ProjectPath::parse("src/generated.rs").expect("path"),
                110,
            )
            .expect("begin");
        let draft = begun.draft;
        assert!(!project.join("src/generated.rs").exists());

        let first = "pub fn greeting() -> &'static str {\n    \"héllo\"\n}\n";
        let appended = manager
            .append(
                ActionId::new(),
                request("append-one"),
                draft.draft_id,
                draft.version,
                0,
                draft.base_workspace_revision,
                first,
                200,
            )
            .expect("first append");
        assert_eq!(
            appended.appended_bytes,
            u64::try_from(first.len()).expect("first length")
        );
        assert!(!project.join("src/generated.rs").exists());
        let suffix = "\npub const VALUE: u8 = 37;\n";
        let replay_plus_suffix = format!("{first}{suffix}");
        let appended = manager
            .append(
                ActionId::new(),
                request("append-two"),
                draft.draft_id,
                appended.draft.version,
                appended.draft.accepted_bytes,
                appended.draft.base_workspace_revision,
                &replay_plus_suffix,
                300,
            )
            .expect("exact replay repair");
        assert_eq!(
            appended.replayed_prefix_bytes_removed,
            u64::try_from(first.len()).expect("replay length")
        );
        assert_eq!(
            appended.appended_bytes,
            u64::try_from(suffix.len()).expect("suffix length")
        );
        let inspection = manager
            .inspect(draft.draft_id, 0, 16 * 1024)
            .expect("inspect");
        assert_eq!(inspection.content, replay_plus_suffix);
        assert!(!inspection.has_more);
        (draft, inspection.content)
    };

    let mut reopened = DraftStore::open(&database, 1).expect("reopen store");
    let mut resumed = DraftManager::new(
        task_id,
        &mut reopened,
        &evidence,
        &filesystem,
        &revision,
        DraftLimits::default(),
    )
    .expect("resumed manager");
    assert_eq!(
        resumed
            .inspect(draft.draft_id, 0, 16 * 1024)
            .expect("resumed inspect")
            .content,
        expected
    );
    let head = resumed
        .open_drafts()
        .expect("open drafts")
        .into_iter()
        .next()
        .expect("draft head");
    let commit_action = ActionId::new();
    let committed = resumed
        .commit(
            commit_action,
            request("commit"),
            head.draft_id,
            head.version,
            head.base_workspace_revision,
            400,
        )
        .expect("commit");
    assert_eq!(committed.draft.status, DraftStatus::Committed);
    assert!(committed.workspace_mutated);
    assert_eq!(
        fs::read_to_string(project.join("src/generated.rs")).expect("published file"),
        expected
    );
    let replay = resumed
        .commit(
            commit_action,
            request("commit"),
            head.draft_id,
            head.version,
            head.base_workspace_revision,
            400,
        )
        .expect("commit replay");
    assert!(replay.replayed);
    assert!(!replay.workspace_mutated);
}

#[test]
#[allow(clippy::too_many_lines)]
fn stale_revision_rebases_only_with_exact_preimage_and_divergent_replay_fails() {
    let directory = tempdir().expect("temporary directory");
    let project = directory.path().join("project");
    let control = directory.path().join("control");
    fs::create_dir(&project).expect("project");
    fs::create_dir(&control).expect("control");
    fs::write(project.join("target.txt"), "original\n").expect("target");
    let filesystem =
        NativeProjectFilesystem::open(&project, 8 * 1024 * 1024, 128).expect("filesystem");
    let evidence = EvidenceStore::open(control.join("evidence")).expect("evidence");
    let mut store = DraftStore::open(control.join("drafts.db"), 1).expect("draft store");
    let revision = FixtureRevision::new(request("revision-one"));
    let mut manager = DraftManager::new(
        TaskId::new(),
        &mut store,
        &evidence,
        &filesystem,
        &revision,
        DraftLimits::default(),
    )
    .expect("manager");
    let begun = manager
        .begin(
            ActionId::new(),
            request("begin"),
            &ProjectPath::parse("target.txt").expect("path"),
            100,
        )
        .expect("begin")
        .draft;
    let staged = manager
        .append(
            ActionId::new(),
            request("append"),
            begun.draft_id,
            begun.version,
            0,
            begun.base_workspace_revision,
            &"A".repeat(1_024),
            200,
        )
        .expect("append")
        .draft;
    let divergent = format!("{}replacement", "A".repeat(512));
    assert!(matches!(
        manager.append(
            ActionId::new(),
            request("divergent"),
            staged.draft_id,
            staged.version,
            staged.accepted_bytes,
            staged.base_workspace_revision,
            &divergent,
            300,
        ),
        Err(DraftManagerError::DivergentReplay {
            matching_prefix_bytes: 512
        })
    ));
    let revision_two = request("revision-two");
    revision.set(revision_two);
    assert!(matches!(
        manager.append(
            ActionId::new(),
            request("stale append"),
            staged.draft_id,
            staged.version,
            staged.accepted_bytes,
            staged.base_workspace_revision,
            "continuation",
            310,
        ),
        Err(DraftManagerError::CurrentWorkspaceRevisionChanged { .. })
    ));
    let rebased = manager
        .rebase(
            ActionId::new(),
            request("rebase"),
            staged.draft_id,
            staged.version,
            staged.base_workspace_revision,
            320,
        )
        .expect("rebase")
        .draft;
    assert_eq!(rebased.base_workspace_revision, revision_two);
    fs::write(project.join("target.txt"), "changed outside\n").expect("change target");
    revision.set(request("revision-three"));
    assert!(matches!(
        manager.rebase(
            ActionId::new(),
            request("unsafe rebase"),
            rebased.draft_id,
            rebased.version,
            rebased.base_workspace_revision,
            400,
        ),
        Err(DraftManagerError::TargetPreimageChanged { .. })
    ));
    assert_eq!(
        manager
            .inspect(rebased.draft_id, 0, 2_048)
            .expect("draft remains")
            .content,
        "A".repeat(1_024)
    );
}

#[test]
fn exact_published_bytes_reconcile_commit_after_interruption() {
    let directory = tempdir().expect("temporary directory");
    let project = directory.path().join("project");
    let control = directory.path().join("control");
    fs::create_dir(&project).expect("project");
    fs::create_dir(&control).expect("control");
    let filesystem =
        NativeProjectFilesystem::open(&project, 8 * 1024 * 1024, 128).expect("filesystem");
    let evidence = EvidenceStore::open(control.join("evidence")).expect("evidence");
    let mut store = DraftStore::open(control.join("drafts.db"), 1).expect("draft store");
    let revision = FixtureRevision::new(request("revision-one"));
    let mut manager = DraftManager::new(
        TaskId::new(),
        &mut store,
        &evidence,
        &filesystem,
        &revision,
        DraftLimits::default(),
    )
    .expect("manager");
    let begun = manager
        .begin(
            ActionId::new(),
            request("begin"),
            &ProjectPath::parse("recovered.txt").expect("path"),
            100,
        )
        .expect("begin")
        .draft;
    let staged = manager
        .append(
            ActionId::new(),
            request("append"),
            begun.draft_id,
            begun.version,
            0,
            begun.base_workspace_revision,
            "published before final state\n",
            200,
        )
        .expect("append")
        .draft;
    let commit_action = ActionId::new();
    let commit_request = request("reconcile commit");
    assert!(
        manager
            .reconcile_commit(
                commit_action,
                commit_request,
                staged.draft_id,
                staged.version,
                staged.base_workspace_revision,
                250,
            )
            .is_err(),
        "reconciliation must not publish an absent effect"
    );
    assert!(!project.join("recovered.txt").exists());
    fs::write(
        project.join("recovered.txt"),
        "published before final state\n",
    )
    .expect("simulate atomic publication before process death");
    revision.set(request("revision-after-publication"));
    let reconciled = manager
        .reconcile_commit(
            commit_action,
            commit_request,
            staged.draft_id,
            staged.version,
            staged.base_workspace_revision,
            300,
        )
        .expect("reconcile exact destination");
    assert!(reconciled.reconciled_after_publication);
    assert!(!reconciled.workspace_mutated);
    assert!(reconciled.file_receipt.is_none());
    assert_eq!(reconciled.draft.status, DraftStatus::Committed);
}

fn fragment(name: &str, arguments: String) -> IncompleteToolCall {
    IncompleteToolCall {
        call_id: local_ai_core::MessageId::new(),
        name: name.to_owned(),
        arguments_sha256: request(&arguments),
        arguments_bytes: u64::try_from(arguments.len()).expect("argument length"),
        arguments,
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn output_limit_recovery_is_bounded_replay_safe_restart_safe_and_never_mutates_source() {
    let directory = tempdir().expect("temporary directory");
    let project = directory.path().join("project");
    let control = directory.path().join("control");
    fs::create_dir(&project).expect("project");
    fs::create_dir(&control).expect("control");
    let database = control.join("drafts.db");
    let filesystem =
        NativeProjectFilesystem::open(&project, 8 * 1024 * 1024, 128).expect("filesystem");
    let evidence = EvidenceStore::open(control.join("evidence")).expect("evidence");
    let revision = FixtureRevision::new(request("recovery-revision"));
    let task_id = TaskId::new();
    let draft_id = {
        let mut store = DraftStore::open(&database, 1).expect("draft store");
        let mut manager = DraftManager::new(
            task_id,
            &mut store,
            &evidence,
            &filesystem,
            &revision,
            DraftLimits::default(),
        )
        .expect("manager");
        let begun = manager
            .begin(
                ActionId::new(),
                request("begin recovery"),
                &ProjectPath::parse("generated.rs").expect("path"),
                100,
            )
            .expect("begin")
            .draft;
        let first_raw = format!("{{\"text\":\"{}", "A".repeat(50_000));
        let first = fragment("draft.append", first_raw.clone());
        let first_action = ActionId::new();
        let prepared = manager
            .prepare_output_limited_append(FinishReason::OutputLimit, std::slice::from_ref(&first))
            .expect("prepare first prefix");
        assert_eq!(prepared.tool_call().arguments["text"], "A".repeat(50_000));
        assert_eq!(
            manager
                .inspect(begun.draft_id, 0, 16)
                .expect("prepare has no effect")
                .total_bytes,
            0
        );
        let recovered = manager
            .apply_prepared_output_limited_append(first_action, &prepared, 200)
            .expect("apply first prefix");
        assert_eq!(recovered.appended_bytes, 50_000);
        let recovery = recovered.recovery.expect("recovery evidence");
        assert_eq!(recovery.binding_source, "controller_unambiguous_open_draft");
        assert_eq!(recovery.complete_prefix_bytes, 50_000);
        assert_eq!(recovery.staged_bytes, 50_000);
        assert_eq!(recovery.discarded_complete_prefix_bytes, 0);
        assert_eq!(recovery.source_arguments_sha256, request(&first_raw));
        assert!(!project.join("generated.rs").exists());

        let head = manager.open_drafts().expect("open").remove(0);
        let replay_plus_suffix = format!("{}{}", "A".repeat(50_000), "B".repeat(8_000));
        let second_raw = format!(
            concat!(
                "{{\"draft_id\":\"{}\",\"expected_version\":{},",
                "\"expected_offset\":{},\"expected_workspace_revision\":\"{}\",",
                "\"text\":\"{}"
            ),
            head.draft_id,
            head.version,
            head.accepted_bytes,
            head.base_workspace_revision,
            replay_plus_suffix
        );
        let second = fragment("draft.append", second_raw);
        let recovered = manager
            .recover_output_limited_append(
                ActionId::new(),
                FinishReason::OutputLimit,
                &[second],
                300,
            )
            .expect("recover exact replay plus continuation");
        let recovery = recovered.recovery.expect("overlap evidence");
        assert_eq!(recovery.binding_source, "matching_model_arguments");
        assert_eq!(recovery.skipped_replayed_prefix_bytes, 50_000);
        assert_eq!(recovery.staged_bytes, 8_000);
        assert_eq!(recovered.draft.accepted_bytes, 58_000);
        assert_eq!(
            manager
                .inspect(begun.draft_id, 49_984, 32)
                .expect("inspect boundary")
                .content,
            format!("{}{}", "A".repeat(16), "B".repeat(16))
        );
        begun.draft_id
    };

    let mut reopened = DraftStore::open(&database, 1).expect("reopen draft store");
    let manager = DraftManager::new(
        task_id,
        &mut reopened,
        &evidence,
        &filesystem,
        &revision,
        DraftLimits::default(),
    )
    .expect("restart manager");
    assert_eq!(
        manager
            .inspect(draft_id, 57_984, 16)
            .expect("restart inspect")
            .content,
        "B".repeat(16)
    );
    assert!(!project.join("generated.rs").exists());
}

#[test]
#[allow(clippy::too_many_lines)]
fn recovery_rejects_ambiguity_wrong_identity_narration_spoofing_and_incomplete_escape() {
    let directory = tempdir().expect("temporary directory");
    let project = directory.path().join("project");
    let control = directory.path().join("control");
    fs::create_dir(&project).expect("project");
    fs::create_dir(&control).expect("control");
    let filesystem =
        NativeProjectFilesystem::open(&project, 8 * 1024 * 1024, 128).expect("filesystem");
    let evidence = EvidenceStore::open(control.join("evidence")).expect("evidence");
    let mut store = DraftStore::open(control.join("drafts.db"), 1).expect("draft store");
    let revision = FixtureRevision::new(request("recovery-revision"));
    let mut manager = DraftManager::new(
        TaskId::new(),
        &mut store,
        &evidence,
        &filesystem,
        &revision,
        DraftLimits::default(),
    )
    .expect("manager");
    let content_only = fragment("draft.append", "{\"text\":\"abc".to_owned());
    assert!(matches!(
        manager.recover_output_limited_append(
            ActionId::new(),
            FinishReason::OutputLimit,
            std::slice::from_ref(&content_only),
            100
        ),
        Err(DraftManagerError::AmbiguousRecoveryDraft)
    ));
    let first = manager
        .begin(
            ActionId::new(),
            request("first"),
            &ProjectPath::parse("one.rs").expect("path"),
            110,
        )
        .expect("first")
        .draft;
    manager
        .begin(
            ActionId::new(),
            request("second"),
            &ProjectPath::parse("two.rs").expect("path"),
            120,
        )
        .expect("second");
    assert!(matches!(
        manager.recover_output_limited_append(
            ActionId::new(),
            FinishReason::OutputLimit,
            std::slice::from_ref(&content_only),
            130
        ),
        Err(DraftManagerError::AmbiguousRecoveryDraft)
    ));

    let wrong_cases = [
        format!(
            "{{\"draft_id\":\"{}\",\"expected_version\":{},\"expected_offset\":0,\"expected_workspace_revision\":\"{}\",\"text\":\"abc",
            DraftId::new(),
            first.version,
            first.base_workspace_revision
        ),
        format!(
            "{{\"draft_id\":\"{}\",\"expected_version\":{},\"expected_offset\":1,\"expected_workspace_revision\":\"{}\",\"text\":\"abc",
            first.draft_id, first.version, first.base_workspace_revision
        ),
        format!(
            "{{\"draft_id\":\"{}\",\"expected_version\":{},\"expected_offset\":0,\"expected_workspace_revision\":\"{}\",\"text\":\"abc",
            first.draft_id,
            first.version.saturating_add(1),
            first.base_workspace_revision
        ),
        format!(
            "{{\"draft_id\":\"{}\",\"expected_version\":{},\"expected_offset\":0,\"expected_workspace_revision\":\"{}\",\"text\":\"abc",
            first.draft_id,
            first.version,
            request("wrong revision")
        ),
    ];
    for arguments in wrong_cases {
        assert!(matches!(
            manager.recover_output_limited_append(
                ActionId::new(),
                FinishReason::OutputLimit,
                &[fragment("draft.append", arguments)],
                200
            ),
            Err(DraftManagerError::UnknownDraft(_)
                | DraftManagerError::StaleVersion { .. }
                | DraftManagerError::StaleOffset { .. }
                | DraftManagerError::StaleWorkspaceRevision { .. })
        ));
    }

    let unrecoverable = [
        "I will call {\"text\":\"abc".to_owned(),
        "```json\n{\"text\":\"abc".to_owned(),
        "{\"metadata\":{\"text\":\"abc".to_owned(),
        "{\"_local_ai_recovery\":true,\"text\":\"abc".to_owned(),
        "{\"text\":\"abc\" trailing".to_owned(),
        "{\"text\":\"\\u12".to_owned(),
        "{\"text\":\"line\nnext".to_owned(),
    ];
    for arguments in unrecoverable {
        assert!(matches!(
            manager.recover_output_limited_append(
                ActionId::new(),
                FinishReason::OutputLimit,
                &[fragment("draft.append", arguments)],
                210
            ),
            Err(DraftManagerError::UnrecoverableArguments)
        ));
    }
    assert!(matches!(
        manager.recover_output_limited_append(
            ActionId::new(),
            FinishReason::Stop,
            std::slice::from_ref(&content_only),
            220
        ),
        Err(DraftManagerError::RecoveryRequiresOutputLimit)
    ));
    assert!(matches!(
        manager.recover_output_limited_append(
            ActionId::new(),
            FinishReason::OutputLimit,
            &[content_only.clone(), content_only.clone()],
            230
        ),
        Err(DraftManagerError::RecoveryRequiresOneToolCall)
    ));
    assert!(matches!(
        manager.recover_output_limited_append(
            ActionId::new(),
            FinishReason::OutputLimit,
            &[fragment("file.replace", "{\"text\":\"abc".to_owned())],
            240
        ),
        Err(DraftManagerError::RecoveryWrongTool)
    ));
    assert_eq!(
        manager
            .inspect(first.draft_id, 0, 16)
            .expect("no advance")
            .total_bytes,
        0
    );
    assert!(!project.join("one.rs").exists());
    assert!(!project.join("two.rs").exists());
}

#[test]
fn recovered_prefix_ends_before_a_multibyte_character_and_incomplete_escape_is_discarded() {
    let directory = tempdir().expect("temporary directory");
    let project = directory.path().join("project");
    let control = directory.path().join("control");
    fs::create_dir(&project).expect("project");
    fs::create_dir(&control).expect("control");
    let filesystem =
        NativeProjectFilesystem::open(&project, 8 * 1024 * 1024, 128).expect("filesystem");
    let evidence = EvidenceStore::open(control.join("evidence")).expect("evidence");
    let mut store = DraftStore::open(control.join("drafts.db"), 1).expect("draft store");
    let revision = FixtureRevision::new(request("unicode-revision"));
    let mut manager = DraftManager::new(
        TaskId::new(),
        &mut store,
        &evidence,
        &filesystem,
        &revision,
        DraftLimits::default(),
    )
    .expect("manager");
    let begun = manager
        .begin(
            ActionId::new(),
            request("unicode begin"),
            &ProjectPath::parse("unicode.txt").expect("path"),
            100,
        )
        .expect("begin")
        .draft;
    let raw = format!("{{\"text\":\"{}🦀tail\\u12", "A".repeat(65_535));
    let receipt = manager
        .recover_output_limited_append(
            ActionId::new(),
            FinishReason::OutputLimit,
            &[fragment("draft.append", raw)],
            200,
        )
        .expect("unicode recovery");
    assert_eq!(receipt.appended_bytes, 65_535);
    assert_eq!(receipt.recovery.expect("recovery").staged_bytes, 65_535);
    assert_eq!(
        manager
            .inspect(begun.draft_id, 65_519, 16)
            .expect("tail")
            .content,
        "A".repeat(16)
    );
}

#[test]
#[allow(clippy::too_many_lines)] // Keep every configured bound and unchanged-head assertion in one case.
fn configured_bounds_and_utf8_inspection_fail_without_advancing_state() {
    let directory = tempdir().expect("temporary directory");
    let project = directory.path().join("project");
    let control = directory.path().join("control");
    fs::create_dir(&project).expect("project");
    fs::create_dir(&control).expect("control");
    let filesystem = NativeProjectFilesystem::open(&project, 64, 16).expect("filesystem");
    let evidence = EvidenceStore::open(control.join("evidence")).expect("evidence");
    let mut store = DraftStore::open(control.join("drafts.db"), 1).expect("draft store");
    let revision = FixtureRevision::new(request("bounds revision"));
    let limits = DraftLimits {
        max_chunk_bytes: 4,
        max_recovered_chunk_bytes: 3,
        max_draft_bytes: 6,
        max_inspect_bytes: 2,
        replay_conflict_prefix_bytes: 2,
    };
    let mut manager = DraftManager::new(
        TaskId::new(),
        &mut store,
        &evidence,
        &filesystem,
        &revision,
        limits,
    )
    .expect("manager");
    let begun = manager
        .begin(
            ActionId::new(),
            request("bounds begin"),
            &ProjectPath::parse("bounded.txt").expect("path"),
            100,
        )
        .expect("begin")
        .draft;
    assert!(matches!(
        manager.append(
            ActionId::new(),
            request("empty"),
            begun.draft_id,
            begun.version,
            0,
            begun.base_workspace_revision,
            "",
            200
        ),
        Err(DraftManagerError::EmptyAppend)
    ));
    assert!(matches!(
        manager.append(
            ActionId::new(),
            request("chunk too large"),
            begun.draft_id,
            begun.version,
            0,
            begun.base_workspace_revision,
            "12345",
            210
        ),
        Err(DraftManagerError::AppendTooLarge { .. })
    ));
    let appended = manager
        .append(
            ActionId::new(),
            request("unicode append"),
            begun.draft_id,
            begun.version,
            0,
            begun.base_workspace_revision,
            "éxy",
            220,
        )
        .expect("four-byte append")
        .draft;
    assert!(matches!(
        manager.append(
            ActionId::new(),
            request("draft too large"),
            appended.draft_id,
            appended.version,
            appended.accepted_bytes,
            appended.base_workspace_revision,
            "789",
            230
        ),
        Err(DraftManagerError::DraftTooLarge { .. })
    ));
    assert!(matches!(
        manager.inspect(appended.draft_id, 0, 3),
        Err(DraftManagerError::InspectLimit { .. })
    ));
    assert!(matches!(
        manager.inspect(appended.draft_id, 1, 2),
        Err(DraftManagerError::InvalidInspectRange)
    ));
    assert_eq!(
        manager
            .inspect(appended.draft_id, 2, 2)
            .expect("valid UTF-8 boundary")
            .content,
        "xy"
    );
}

#[test]
fn missing_truncated_and_wrong_digest_chunk_objects_fail_closed() {
    let directory = tempdir().expect("temporary directory");
    let project = directory.path().join("project");
    let control = directory.path().join("control");
    fs::create_dir(&project).expect("project");
    fs::create_dir(&control).expect("control");
    let filesystem =
        NativeProjectFilesystem::open(&project, 8 * 1024 * 1024, 128).expect("filesystem");
    let evidence = EvidenceStore::open(control.join("evidence")).expect("evidence");
    let mut store = DraftStore::open(control.join("drafts.db"), 1).expect("draft store");
    let revision = FixtureRevision::new(request("corruption revision"));
    let mut manager = DraftManager::new(
        TaskId::new(),
        &mut store,
        &evidence,
        &filesystem,
        &revision,
        DraftLimits::default(),
    )
    .expect("manager");
    let mut drafts = Vec::new();
    for (index, content) in ["safe", "truncate", "missing"].into_iter().enumerate() {
        let begun = manager
            .begin(
                ActionId::new(),
                request(&format!("corrupt begin {index}")),
                &ProjectPath::parse(format!("corrupt-{index}.txt")).expect("path"),
                100 + i64::try_from(index).expect("index"),
            )
            .expect("begin")
            .draft;
        let appended = manager
            .append(
                ActionId::new(),
                request(&format!("corrupt append {index}")),
                begun.draft_id,
                begun.version,
                0,
                begun.base_workspace_revision,
                content,
                200 + i64::try_from(index).expect("index"),
            )
            .expect("append")
            .draft;
        drafts.push((appended.draft_id, Sha256Digest::hash(content.as_bytes())));
    }
    fs::write(evidence.object_path(drafts[0].1), b"evil").expect("wrong digest");
    fs::write(evidence.object_path(drafts[1].1), b"x").expect("truncated object");
    fs::remove_file(evidence.object_path(drafts[2].1)).expect("missing object");
    for (draft_id, _) in drafts {
        assert!(matches!(
            manager.inspect(draft_id, 0, 16),
            Err(DraftManagerError::Evidence(_))
        ));
    }
    assert!(
        fs::read_dir(&project)
            .expect("project listing")
            .next()
            .is_none()
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn ten_thousand_line_draft_retains_linear_chunks_instead_of_full_snapshots() {
    let directory = tempdir().expect("temporary directory");
    let project = directory.path().join("project");
    let control = directory.path().join("control");
    fs::create_dir(&project).expect("project");
    fs::create_dir(&control).expect("control");
    let database = control.join("drafts.db");
    let filesystem =
        NativeProjectFilesystem::open(&project, 8 * 1024 * 1024, 128).expect("filesystem");
    let evidence = EvidenceStore::open(control.join("evidence")).expect("evidence");
    let revision = FixtureRevision::new(request("large revision"));
    let mut content = String::new();
    for line in 0..10_000 {
        writeln!(
            content,
            "pub const VALUE_{line:05}: usize = {line}; // unique retained line"
        )
        .expect("format line");
    }
    assert_eq!(content.lines().count(), 10_000);
    let content_bytes = u64::try_from(content.len()).expect("content length");
    let (draft_id, theoretical_full_snapshots) = {
        let mut store = DraftStore::open(&database, 1).expect("draft store");
        let mut manager = DraftManager::new(
            TaskId::new(),
            &mut store,
            &evidence,
            &filesystem,
            &revision,
            DraftLimits::default(),
        )
        .expect("manager");
        let mut head = manager
            .begin(
                ActionId::new(),
                request("large begin"),
                &ProjectPath::parse("ten-thousand.rs").expect("path"),
                100,
            )
            .expect("begin")
            .draft;
        let mut theoretical_full_snapshots = 0_u64;
        for (index, chunk) in content.as_bytes().chunks(60 * 1024).enumerate() {
            let chunk = std::str::from_utf8(chunk).expect("chunk UTF-8");
            head = manager
                .append(
                    ActionId::new(),
                    request(&format!("large append {index}")),
                    head.draft_id,
                    head.version,
                    head.accepted_bytes,
                    head.base_workspace_revision,
                    chunk,
                    200 + i64::try_from(index).expect("index"),
                )
                .expect("append chunk")
                .draft;
            theoretical_full_snapshots = theoretical_full_snapshots
                .checked_add(head.accepted_bytes)
                .expect("snapshot accounting");
        }
        assert_eq!(head.accepted_bytes, content_bytes);
        assert!(!project.join("ten-thousand.rs").exists());
        (head.draft_id, theoretical_full_snapshots)
    };
    let store = DraftStore::open(&database, 1).expect("reopen store");
    let chunks = store.chunks(draft_id).expect("chunks");
    let retained_chunk_bytes = chunks
        .iter()
        .try_fold(0_u64, |total, chunk| total.checked_add(chunk.byte_count));
    assert_eq!(retained_chunk_bytes, Some(content_bytes));
    assert!(theoretical_full_snapshots > content_bytes.saturating_mul(2));
    assert!(chunks.len() > 3);
}

#[test]
fn synchronized_unreferenced_chunk_does_not_advance_after_restart() {
    let directory = tempdir().expect("temporary directory");
    let project = directory.path().join("project");
    let control = directory.path().join("control");
    fs::create_dir(&project).expect("project");
    fs::create_dir(&control).expect("control");
    let database = control.join("drafts.db");
    let filesystem = NativeProjectFilesystem::open(&project, 4_096, 16).expect("filesystem");
    let evidence = EvidenceStore::open(control.join("evidence")).expect("evidence");
    let revision = FixtureRevision::new(request("orphan revision"));
    let draft_id = {
        let mut store = DraftStore::open(&database, 1).expect("draft store");
        let mut manager = DraftManager::new(
            TaskId::new(),
            &mut store,
            &evidence,
            &filesystem,
            &revision,
            DraftLimits::default(),
        )
        .expect("manager");
        manager
            .begin(
                ActionId::new(),
                request("orphan begin"),
                &ProjectPath::parse("orphan.txt").expect("path"),
                100,
            )
            .expect("begin")
            .draft
            .draft_id
    };
    let orphan = evidence
        .put_bytes(b"object synced before simulated process death")
        .expect("synchronized orphan");
    let mut reopened = DraftStore::open(&database, 1).expect("reopen store");
    let manager = DraftManager::new(
        TaskId::from_uuid(
            reopened
                .get(draft_id)
                .expect("head")
                .expect("draft")
                .task_id
                .as_uuid(),
        ),
        &mut reopened,
        &evidence,
        &filesystem,
        &revision,
        DraftLimits::default(),
    )
    .expect("restarted manager");
    assert_eq!(
        manager
            .inspect(draft_id, 0, 16)
            .expect("unchanged head")
            .total_bytes,
        0
    );
    evidence.verify(orphan.sha256).expect("orphan retained");
}

#[test]
#[allow(clippy::too_many_lines)]
fn invalid_and_foreign_identities_action_conflicts_and_abandonment_fail_closed() {
    let directory = tempdir().expect("temporary directory");
    let project = directory.path().join("project");
    let control = directory.path().join("control");
    fs::create_dir(&project).expect("project");
    fs::create_dir(&control).expect("control");
    let database = control.join("drafts.db");
    let filesystem = NativeProjectFilesystem::open(&project, 4_096, 16).expect("filesystem");
    let evidence = EvidenceStore::open(control.join("evidence")).expect("evidence");
    let revision = FixtureRevision::new(request("identity revision"));
    let task_id = TaskId::new();
    let foreign_task_id = TaskId::new();
    let begin_action = ActionId::new();
    let (staged, abandon_action) = {
        let mut store = DraftStore::open(&database, 1).expect("draft store");
        let mut manager = DraftManager::new(
            task_id,
            &mut store,
            &evidence,
            &filesystem,
            &revision,
            DraftLimits::default(),
        )
        .expect("manager");
        let begun = manager
            .begin(
                begin_action,
                request("identity begin"),
                &ProjectPath::parse("abandoned.txt").expect("path"),
                100,
            )
            .expect("begin")
            .draft;
        assert!(matches!(
            manager.begin(
                begin_action,
                request("conflicting request"),
                &ProjectPath::parse("different.txt").expect("path"),
                101,
            ),
            Err(DraftManagerError::ActionConflict(action)) if action == begin_action
        ));
        let staged = manager
            .append(
                ActionId::new(),
                request("identity append"),
                begun.draft_id,
                begun.version,
                0,
                begun.base_workspace_revision,
                "retained after abandonment\n",
                200,
            )
            .expect("append")
            .draft;
        (staged, ActionId::new())
    };

    {
        let mut store = DraftStore::open(&database, 1).expect("foreign reopen");
        let foreign = DraftManager::new(
            foreign_task_id,
            &mut store,
            &evidence,
            &filesystem,
            &revision,
            DraftLimits::default(),
        )
        .expect("foreign manager");
        assert!(matches!(
            foreign.inspect(staged.draft_id, 0, 16),
            Err(DraftManagerError::ForeignTaskDraft(draft_id)) if draft_id == staged.draft_id
        ));
    }

    let invalid_task: TaskId =
        serde_json::from_str("\"00000000-0000-0000-0000-000000000000\"").expect("non-v7 task");
    let mut store = DraftStore::open(&database, 1).expect("owner reopen");
    assert!(matches!(
        DraftManager::new(
            invalid_task,
            &mut store,
            &evidence,
            &filesystem,
            &revision,
            DraftLimits::default(),
        ),
        Err(DraftManagerError::InvalidTask)
    ));
    let mut manager = DraftManager::new(
        task_id,
        &mut store,
        &evidence,
        &filesystem,
        &revision,
        DraftLimits::default(),
    )
    .expect("owner manager");
    let invalid_draft: DraftId =
        serde_json::from_str("\"00000000-0000-0000-0000-000000000000\"").expect("non-v7 draft");
    assert!(matches!(
        manager.inspect(invalid_draft, 0, 16),
        Err(DraftManagerError::Store(_))
    ));

    let abandoned = manager
        .abandon(
            abandon_action,
            request("abandon"),
            staged.draft_id,
            staged.version,
            staged.base_workspace_revision,
            300,
        )
        .expect("abandon");
    assert_eq!(abandoned.draft.status, DraftStatus::Abandoned);
    assert!(!abandoned.workspace_mutated);
    assert!(!project.join("abandoned.txt").exists());
    assert_eq!(
        manager
            .inspect(staged.draft_id, 0, 4_096)
            .expect("auditable abandoned bytes")
            .content,
        "retained after abandonment\n"
    );
    assert!(manager.open_drafts().expect("open drafts").is_empty());
    let replay = manager
        .abandon(
            abandon_action,
            request("abandon"),
            staged.draft_id,
            staged.version,
            staged.base_workspace_revision,
            300,
        )
        .expect("abandon replay");
    assert!(replay.replayed);
    assert!(matches!(
        manager.commit(
            ActionId::new(),
            request("commit abandoned"),
            staged.draft_id,
            abandoned.draft.version,
            staged.base_workspace_revision,
            400,
        ),
        Err(DraftManagerError::DraftClosed(draft_id)) if draft_id == staged.draft_id
    ));
    assert_eq!(
        store
            .event_by_action(abandon_action)
            .expect("abandon event")
            .expect("event")
            .kind,
        local_ai_store::DraftEventKind::Abandoned
    );
    assert_eq!(store.chunks(staged.draft_id).expect("chunks").len(), 1);
}

#[test]
fn missing_and_existing_target_preimage_confusion_blocks_publication() {
    let directory = tempdir().expect("temporary directory");
    let project = directory.path().join("project");
    let control = directory.path().join("control");
    fs::create_dir(&project).expect("project");
    fs::create_dir(&control).expect("control");
    fs::write(project.join("existing.txt"), "original\n").expect("existing target");
    let filesystem = NativeProjectFilesystem::open(&project, 4_096, 16).expect("filesystem");
    let evidence = EvidenceStore::open(control.join("evidence")).expect("evidence");
    let mut store = DraftStore::open(control.join("drafts.db"), 1).expect("draft store");
    let revision = FixtureRevision::new(request("preimage revision"));
    let mut manager = DraftManager::new(
        TaskId::new(),
        &mut store,
        &evidence,
        &filesystem,
        &revision,
        DraftLimits::default(),
    )
    .expect("manager");

    let missing = manager
        .begin(
            ActionId::new(),
            request("missing begin"),
            &ProjectPath::parse("missing.txt").expect("path"),
            100,
        )
        .expect("missing begin")
        .draft;
    let missing = manager
        .append(
            ActionId::new(),
            request("missing append"),
            missing.draft_id,
            missing.version,
            0,
            missing.base_workspace_revision,
            "draft bytes\n",
            110,
        )
        .expect("missing append")
        .draft;
    fs::write(project.join("missing.txt"), "foreign bytes\n").expect("foreign create");
    assert!(matches!(
        manager.commit(
            ActionId::new(),
            request("missing commit"),
            missing.draft_id,
            missing.version,
            missing.base_workspace_revision,
            120,
        ),
        Err(DraftManagerError::TargetPreimageChanged { .. })
    ));
    assert_eq!(
        fs::read_to_string(project.join("missing.txt")).expect("unchanged foreign file"),
        "foreign bytes\n"
    );

    let existing = manager
        .begin(
            ActionId::new(),
            request("existing begin"),
            &ProjectPath::parse("existing.txt").expect("path"),
            200,
        )
        .expect("existing begin")
        .draft;
    let existing = manager
        .append(
            ActionId::new(),
            request("existing append"),
            existing.draft_id,
            existing.version,
            0,
            existing.base_workspace_revision,
            "replacement\n",
            210,
        )
        .expect("existing append")
        .draft;
    fs::remove_file(project.join("existing.txt")).expect("remove existing target");
    assert!(matches!(
        manager.commit(
            ActionId::new(),
            request("existing commit"),
            existing.draft_id,
            existing.version,
            existing.base_workspace_revision,
            220,
        ),
        Err(DraftManagerError::TargetPreimageChanged { .. })
    ));
    assert!(!project.join("existing.txt").exists());
}
