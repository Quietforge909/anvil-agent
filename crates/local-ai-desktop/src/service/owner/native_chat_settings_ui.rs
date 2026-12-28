use super::*;
use crate::{
    native_chat_coordinator::{NativeChatCoordinator, NativeChatWorkerStartRequest},
    native_chat_session::{
        NativeChatOpenRequest, NativeChatSession, NativeFirstOwnerMessage, NativeHostObservation,
    },
    native_runtime_profile::NativeSelectedProfile,
    owner_intent::DesktopOwnerIntent,
    owner_ui_registry::*,
    service::NativeChatIngressBinding,
};
use local_ai_core::*;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

struct CoreFixture {
    _temp: tempfile::TempDir,
    owner: OwnerApi,
    platform: PathBuf,
    source: PathBuf,
    chat: ChatRecord,
    core: PathBuf,
    root: PathBuf,
    calls: Arc<AtomicUsize>,
}
fn actual_core() -> CoreFixture {
    actual_core_with_factory_block(None)
}
fn actual_core_with_factory_block(
    block: Option<Arc<(std::sync::Barrier, std::sync::Barrier)>>,
) -> CoreFixture {
    let temp = tempfile::tempdir().unwrap();
    let directory = |name: &str| {
        let p = temp.path().join(name);
        private_fs::create_directory(&p).unwrap();
        p.canonicalize().unwrap()
    };
    let platform = directory("platform");
    let control = directory("control");
    let metadata = directory("metadata");
    let source = directory("project");
    let profiles = directory("profiles");
    std::fs::write(source.join("owner.txt"), b"Keep owner project bytes\n").unwrap();
    let selected = |name: &str| {
        let path = profiles.join(name);
        let bytes = b"Explicit synthetic profile metadata; no inference adapter invoked";
        std::fs::write(&path, bytes).unwrap();
        NativeSelectedProfile {
            id: name.into(),
            manifest_sha256: Sha256Digest::hash(bytes),
            manifest_path: path,
        }
    };
    let model = selected("model.json");
    let behavior = selected("behavior.json");
    let model_reference = ModelProfileReference {
        profile_id: model.id.clone(),
        context_tokens: 65536,
        manifest_sha256: Some(model.manifest_sha256),
    };
    let mut registry = OwnerUiRegistry::open(&metadata, &platform, "settings-host").unwrap();
    let chat = registry
        .create_chat(NewChat {
            id: uuid::Uuid::new_v4().to_string(),
            name: "Actual native Core settings fixture".into(),
            host_id: "settings-host".into(),
            agent_id: "D1".into(),
            target: SelectTarget::General(source.clone()),
            conversation_id: None,
            model: Some(model_reference.clone()),
            created_ms: 1_800_000_000_000,
        })
        .unwrap();
    let first = NativeFirstOwnerMessage {
        request_id: uuid::Uuid::new_v4().to_string(),
        text: "Ordinary request; keep these exact bytes Ω\n".into(),
        received_at_ms: 1_800_000_000_000,
        owner_iana_zone: "America/Phoenix".into(),
        durable_authorized: false,
    };
    let config = PlatformConfig {
        format_version: 1,
        operation: OperationConfig {
            offline_by_default: true,
            automatic_cloud_fallback: false,
        },
        state: StateConfig {
            directory: platform.clone(),
        },
        controller: ControllerConfig {
            sqlite_busy_timeout_ms: 5000,
            max_event_json_bytes: 1024 * 1024,
            max_evidence_bytes: 1024 * 1024 * 1024,
        },
    };
    let capabilities = local_ai_tools::AgentWorkflowManager::supported_workbench_capabilities()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let boot = local_ai_host::boot_identity::current_boot_identity()
        .unwrap()
        .evidence_bytes();
    let session = NativeChatSession::open(NativeChatOpenRequest {
        desktop_state_root: &platform,
        chat: &chat,
        config_template: &config,
        logical_profile_id: ProfileId::new(),
        selected_profile: &model,
        behavior_profile: &behavior,
        owner_access: OwnerAccessMode::Full,
        owner_intent: DesktopOwnerIntent::Ordinary,
        first_message: Some(&first),
        host: NativeHostObservation {
            execution_host_id: "settings-host",
            boot_observation: &boot,
        },
        now_ms: 1_800_000_000_000,
        observed_at: "2027-01-15T08:00:00Z",
        remaining_attempts: u64::MAX,
        approved_capabilities: &capabilities,
    })
    .unwrap();
    let scope = session.context.session().clone();
    drop(session); // The API never opens a second Core controller.
    let chat = registry
        .bind_existing_core(
            &chat.id,
            chat.revision,
            CoreBinding {
                conversation_id: chat.conversation_id,
                source_project_id: None,
                session: Some(scope),
            },
        )
        .unwrap();
    let root = registry.chat_resource_root(&chat.id).unwrap();
    let core = registry.chat_core_root(&chat.id).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let coordinator = Arc::new(
        NativeChatCoordinator::new(
            "settings-host".into(),
            platform.clone(),
            Arc::new(move |_: &NativeChatWorkerStartRequest| {
                count.fetch_add(1, Ordering::SeqCst);
                if let Some(block) = &block {
                    block.0.wait();
                    block.1.wait();
                }
                Err(io::Error::other(
                    "This component fixture never starts inference",
                ))
            }),
        )
        .unwrap(),
    );
    let owner = OwnerApi::new(registry, "settings-host".into(), platform.clone(), control);
    owner
        .attach_chat_ingress(NativeChatIngressBinding {
            coordinator,
            initial_agent_id: "D1".into(),
            initial_model: model_reference,
            general_working_directory: source.clone(),
            owner_iana_zone: "America/Phoenix".into(),
            initial_access: OwnerAccessMode::Full,
            initial_thinking: OwnerThinkingEffort::High,
            connection_id: "no-inference".into(),
            owner_library: None,
            runtime_roster: None,
        })
        .unwrap();
    CoreFixture {
        _temp: temp,
        owner,
        platform,
        source,
        chat,
        core,
        root,
        calls,
    }
}
fn edit(f: &CoreFixture, action: &str, objective: &str) -> Reply {
    f.owner.chat_goal_control("POST",&serde_json::to_vec(&json!({"chat_id":f.chat.id,"action":action,"objective":objective,"completion_criteria":["Independently checked"]})).unwrap())
}

#[test]
fn explicit_owner_goal_create_update_replay_keep_actual_native_core_and_first_intake() {
    let f = actual_core();
    let bootstrap = std::fs::read(f.root.join("native-chat-bootstrap.json")).unwrap();
    let memory = std::fs::read(f.core.join("memory.db")).unwrap();
    assert_eq!(
        f.owner.goal_projection(&f.chat, &f.core).unwrap()["durable_goal"],
        Value::Null
    );
    assert!(!crate::owner_intent::retained_goal_authorization(&f.core, &f.chat).unwrap());
    let (code, created) = edit(&f, "create", "Owner explicitly authorizes a durable goal");
    assert_eq!(code, 200, "{created}");
    assert_eq!(created["goal_saved"], true);
    assert!(
        created["goal_timing"]["active_ms"].is_null(),
        "No fabricated native worker timing for this bootstrap-only fixture"
    );
    let id = created["durable_goal"]["goal_id"].clone();
    let revision = created["durable_goal"]["revision"].clone();
    assert_eq!(
        edit(&f, "create", "Owner explicitly authorizes a durable goal").1["durable_goal"]["revision"],
        revision
    );
    let (code, updated) = edit(&f, "update", "Owner refines the same durable goal");
    assert_eq!(code, 200, "{updated}");
    assert_eq!(updated["durable_goal"]["goal_id"], id);
    assert_eq!(
        updated["durable_goal"]["binding"]["conversation_id"],
        serde_json::to_value(f.chat.conversation_id).unwrap()
    );
    assert!(crate::owner_intent::retained_goal_authorization(&f.core, &f.chat).unwrap());
    assert_eq!(
        std::fs::read(f.root.join("native-chat-bootstrap.json")).unwrap(),
        bootstrap,
        "Editing an optional goal never rewrites immutable original intake"
    );
    assert_eq!(
        std::fs::read(f.core.join("memory.db")).unwrap(),
        memory,
        "Owner goal control uses its scoped store, not another Core memory writer"
    );
    assert!(
        std::fs::read_to_string(f.root.join("owner/TASK.md"))
            .unwrap()
            .contains("Owner refines the same durable goal")
    );
    assert!(!f.source.join("TASK.md").exists());
    assert_eq!(
        std::fs::read(f.source.join("owner.txt")).unwrap(),
        b"Keep owner project bytes\n"
    );
    assert_eq!(f.calls.load(Ordering::SeqCst), 0);
    let goal_before = std::fs::read(f.core.join("workflow/goal-control.db")).unwrap();
    let projected = f.owner.goal_projection(&f.chat, &f.core).unwrap();
    assert_eq!(projected["durable_goal"]["goal_id"], id);
    assert_eq!(
        std::fs::read(f.core.join("workflow/goal-control.db")).unwrap(),
        goal_before,
        "Goal projection is read-only"
    );
}

#[test]
fn submitted_initial_fifo_is_history_but_queued_input_blocks_goal_mutation() {
    let f = actual_core();
    let queue = f.root.join("owner-prompts.sqlite");
    let id = uuid::Uuid::new_v4().to_string();
    crate::chat_queue::execute(&queue,&serde_json::to_vec(&json!({"action":"add","chat_id":f.chat.id,"id":id,"prompt":{"text":"Owner queued later work","attachments":[]}})).unwrap()).unwrap();
    assert_eq!(edit(&f, "create", "Must wait for queued input").0, 409);
    assert_eq!(
        f.owner.goal_projection(&f.chat, &f.core).unwrap()["durable_goal"],
        Value::Null
    );
    crate::chat_queue::execute(
        &queue,
        &serde_json::to_vec(&json!({"action":"claim","chat_id":f.chat.id})).unwrap(),
    )
    .unwrap();
    crate::chat_queue::execute(
        &queue,
        &serde_json::to_vec(
            &json!({"action":"submitted","chat_id":f.chat.id,"id":id,"revision":1}),
        )
        .unwrap(),
    )
    .unwrap();
    let (code, value) = edit(
        &f,
        "create",
        "Submitted history does not block owner settings",
    );
    assert_eq!(code, 200, "{value}");
    assert_eq!(f.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn goal_edit_fences_comparison_resume_without_cancelling_prior_owner_launch() {
    let f = actual_core();
    let ingress = f.owner.chat_ingress().unwrap();
    let ordinary = ingress.coordinator.reserve_start(&f.chat).unwrap();
    let before = ingress.coordinator.control_token(&f.chat).unwrap().unwrap();
    let (code, value) = edit(
        &f,
        "create",
        "A later explicit owner goal updates this same Core",
    );
    assert_eq!(code, 200, "{value}");
    let after = ingress.coordinator.control_token(&f.chat).unwrap().unwrap();
    assert_ne!(before, after);
    assert!(
        !ingress
            .coordinator
            .snapshot(&f.chat)
            .unwrap()
            .unwrap()
            .stop_requested
    );
    assert_eq!(
        f.calls.load(Ordering::SeqCst),
        0,
        "Saving a goal never starts the model"
    );
    assert!(
        ingress
            .coordinator
            .reserve_start_if_unchanged(&f.chat, &before)
            .is_err(),
        "Old comparison-owned auto-resume must yield to later owner edits"
    );
    assert!(
        ingress
            .coordinator
            .start_reserved(
                ordinary,
                &f.chat,
                None,
                None,
                f.root.join("owner-prompts.sqlite")
            )
            .is_err()
    );
    assert_eq!(
        f.calls.load(Ordering::SeqCst),
        1,
        "A previously accepted ordinary owner launch reaches only the explicit no-inference factory; the goal edit did not cancel it"
    );
}
#[test]
fn preparing_worker_and_unknown_goal_store_never_accept_goal_edits() {
    let block = Arc::new((std::sync::Barrier::new(2), std::sync::Barrier::new(2)));
    let f = actual_core_with_factory_block(Some(block.clone()));
    let ingress = f.owner.chat_ingress().unwrap();
    let coordinator = ingress.coordinator.clone();
    let chat = f.chat.clone();
    let queue = f.root.join("owner-prompts.sqlite");
    let preparing = std::thread::spawn(move || coordinator.start(&chat, None, None, queue));
    block.0.wait();
    let rejected = edit(&f, "create", "Must not replace in-flight work");
    block.1.wait();
    assert!(preparing.join().unwrap().is_err());
    assert_eq!(rejected.0, 409, "{}", rejected.1);
    assert_eq!(
        f.owner.goal_projection(&f.chat, &f.core).unwrap()["durable_goal"],
        Value::Null
    );
    assert_eq!(
        f.calls.load(Ordering::SeqCst),
        1,
        "Only the intentionally blocked configuration callback ran; no additional worker was started by goal editing"
    );
    let other = actual_core();
    let workflow = Root::open(&other.core.join("workflow")).unwrap();
    let file = if workflow.path().join("goal-control.db").exists() {
        let file = workflow.open_write_child("goal-control.db").unwrap();
        file.set_len(0).unwrap();
        file
    } else {
        workflow
            .create_private_child("goal-control.db", false)
            .unwrap()
    };
    file.sync_all().unwrap();
    drop(file);
    let path = other.core.join("workflow/goal-control.db");
    let bytes = std::fs::read(&path).unwrap();
    assert!(
        other
            .owner
            .goal_projection(&other.chat, &other.core)
            .is_err()
    );
    assert_eq!(
        edit(&other, "create", "Must not overwrite unknown goal state").0,
        409
    );
    assert_eq!(
        std::fs::read(&path).unwrap(),
        bytes,
        "Unknown retained goal state is preserved, not silently initialized"
    );
    assert_eq!(other.calls.load(Ordering::SeqCst), 0);
}
#[test]
fn host_thinking_settings_are_typed_shared_and_consumed_only_at_fresh_turns() {
    let f = actual_core();
    assert_eq!(
        f.owner.thinking_budget_control("GET", b"").1["source"],
        "profile_default"
    );
    assert!(
        !f.platform.join("owner").exists(),
        "Reading absent owner settings must not create them"
    );
    for body in [
        json!({"medium":"15","high":30,"max":50}),
        json!({"medium":40,"high":30,"max":50}),
        json!({"medium":15,"high":30,"max":91}),
        json!({"medium":15,"high":30,"max":50,"extra":1}),
    ] {
        assert_eq!(
            f.owner
                .thinking_budget_control("POST", &serde_json::to_vec(&body).unwrap())
                .0,
            422
        );
    }
    let (code, saved) = f
        .owner
        .thinking_budget_control("POST", br#"{"medium":15,"high":25,"max":45}"#);
    assert_eq!(code, 200, "{saved}");
    let base = crate::native_thinking_policy::NativeThinkingPolicy::new(
        Some(OwnerThinkingEffort::High),
        ThinkingShares::default(),
    )
    .unwrap();
    let (fresh, receipt) = crate::native_thinking_policy::policy_at_boundary(
        base,
        &f.platform,
        "settings-host",
        false,
    )
    .unwrap();
    assert_eq!(
        fresh.shares(),
        ThinkingShares {
            medium: 15,
            high: 25,
            max: 45
        }
    );
    assert_eq!(receipt.unwrap().identity().to_string(), saved["identity"]);
    let (pending, receipt) =
        crate::native_thinking_policy::policy_at_boundary(base, &f.platform, "settings-host", true)
            .unwrap();
    assert_eq!(pending, base);
    assert!(receipt.is_none());
    assert_eq!(
        f.owner
            .thinking_budget_control("POST", br#"{"medium":15,"high":25,"max":45}"#)
            .1["revision"],
        saved["revision"]
    );
    assert!(crate::native_thinking_policy::load_host_budget(&f.platform, "wrong-host").is_err());
    std::fs::write(
        f.platform.join("owner/thinking-budget.json"),
        b"Invalid new preferences must not rewrite a pending request",
    )
    .unwrap();
    assert!(
        crate::native_thinking_policy::policy_at_boundary(base, &f.platform, "settings-host", true)
            .is_ok()
    );
    assert!(
        crate::native_thinking_policy::policy_at_boundary(
            base,
            &f.platform,
            "settings-host",
            false
        )
        .is_err()
    );
    assert_eq!(f.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn owner_goal_fields_reject_implicit_actions_and_invalid_scope_before_effects() {
    let chat = uuid::Uuid::new_v4().to_string();
    assert!(goal_request(&serde_json::to_vec(&json!({"chat_id":chat,"action":"create","objective":"Owner goal","completion_criteria":["Verified"]})).unwrap()).is_ok());
    for action in ["finish", "resume", "delete", ""] {
        assert!(goal_request(&serde_json::to_vec(&json!({"chat_id":chat,"action":action,"objective":"Owner goal","completion_criteria":["Verified"]})).unwrap()).is_err());
    }
    assert!(goal_request(&serde_json::to_vec(&json!({"chat_id":chat,"action":"create","objective":" ","completion_criteria":["Verified"]})).unwrap()).is_err());
    assert!(goal_request(&serde_json::to_vec(&json!({"chat_id":chat,"action":"create","objective":"Owner goal","completion_criteria":["Verified"],"model":true})).unwrap()).is_err());
}

#[test]
fn saved_owner_goal_journal_materializes_latest_once_and_rejects_fifo_inversion() {
    let f = actual_core();
    crate::owner_intent::publish_pending_goal_edit(&f.core, &f.root, &f.chat).unwrap();
    assert!(
        !f.root.join("owner-prompts.sqlite").exists(),
        "No Save-owned receipt means no synthesized owner message"
    );
    assert_eq!(edit(&f, "create", "First stopped owner edit").0, 200);
    assert_eq!(edit(&f, "update", "LATEST_OWNER_GOAL_EDIT").0, 200);
    assert!(
        !f.root.join("owner-prompts.sqlite").exists(),
        "Save does not admit work or start inference"
    );
    crate::owner_intent::publish_pending_goal_edit(&f.core, &f.root, &f.chat).unwrap();
    crate::owner_intent::publish_pending_goal_edit(&f.core, &f.root, &f.chat).unwrap();
    let queue = f.root.join("owner-prompts.sqlite");
    let list = crate::chat_queue::execute(
        &queue,
        &serde_json::to_vec(&json!({"action":"list","chat_id":f.chat.id})).unwrap(),
    )
    .unwrap();
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert!(list.to_string().contains("LATEST_OWNER_GOAL_EDIT"));
    assert!(!list.to_string().contains("First stopped owner edit"));
    assert_eq!(f.calls.load(Ordering::SeqCst), 0);
    let g = actual_core();
    assert_eq!(
        edit(&g, "create", "Goal predates newer queued input").0,
        200
    );
    crate::native_prompt_inbox::enqueue_received(
        &g.root.join("owner-prompts.sqlite"),
        &g.root,
        &g.chat,
        &uuid::Uuid::new_v4().to_string(),
        json!({"text":"Newer queued ordinary input"}),
        1_800_000_000_050,
    )
    .unwrap();
    assert!(
        crate::owner_intent::publish_pending_goal_edit(&g.core, &g.root, &g.chat).is_err(),
        "Never silently append an older goal directive behind newer owner work"
    );
}

#[test]
fn stopped_goal_save_precedes_new_owner_send_and_both_retries_keep_fifo_order() {
    let f = actual_core();
    assert_eq!(edit(&f, "create", "EARLIER_SAVED_GOAL_DIRECTIVE").0, 200);
    let request = json!({"chat_id":f.chat.id,"id":uuid::Uuid::new_v4().to_string(),"text":"LATER_ORDINARY_OWNER_PROMPT","agent_id":"D1"});
    let raw = serde_json::to_vec(&request).unwrap();
    let accepted = f.owner.chat_control("POST", "/api/messages", &raw);
    assert_eq!(accepted.0, 200, "{accepted:?}");
    assert_eq!(accepted.1["accepted"], true);
    let repeated = f.owner.chat_control("POST", "/api/messages", &raw);
    assert_eq!(repeated.0, 200, "{repeated:?}");
    let list = crate::chat_queue::execute(
        &f.root.join("owner-prompts.sqlite"),
        &serde_json::to_vec(&json!({"action":"list","chat_id":f.chat.id})).unwrap(),
    )
    .unwrap();
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{list}");
    assert!(
        items[0]
            .to_string()
            .contains("EARLIER_SAVED_GOAL_DIRECTIVE"),
        "{list}"
    );
    assert!(
        items[1].to_string().contains("LATER_ORDINARY_OWNER_PROMPT"),
        "{list}"
    );
    assert_eq!(
        f.calls.load(Ordering::SeqCst),
        0,
        "Neither Save nor a plain send implicitly resumes a stopped chat"
    );
}

#[test]
fn accepted_owner_goal_intent_recovers_all_commit_and_publication_interruptions_on_resume() {
    use crate::owner_intent::{GoalJournalFault, with_goal_journal_fault};
    for fault in [
        GoalJournalFault::BeforeApply,
        GoalJournalFault::AfterApply,
        GoalJournalFault::BeforePublication,
        GoalJournalFault::AfterPublication,
    ] {
        let f = actual_core();
        let bootstrap = std::fs::read(f.root.join("native-chat-bootstrap.json")).unwrap();
        let interrupted = with_goal_journal_fault(fault, || {
            edit(&f, "create", "RECOVER_EXACT_ACCEPTED_OWNER_GOAL")
        });
        assert_eq!(interrupted.0, 409, "{fault:?}: {interrupted:?}");
        let pending: Value = serde_json::from_slice(
            &std::fs::read(f.root.join("owner/goal-edit-pending.json")).unwrap(),
        )
        .unwrap();
        let call = pending["call"]["call_id"].clone();
        assert_eq!(f.calls.load(Ordering::SeqCst), 0);
        let resumed = f.owner.chat_control(
            "POST",
            "/api/resume",
            &serde_json::to_vec(&json!({"chat_id":f.chat.id})).unwrap(),
        );
        assert!(
            matches!(resumed.0, 200 | 409),
            "The explicit metadata fixture refuses inference after goal recovery: {resumed:?}"
        );
        let projected = f.owner.goal_projection(&f.chat, &f.core).unwrap();
        assert_eq!(
            projected["durable_goal"]["objective"],
            "RECOVER_EXACT_ACCEPTED_OWNER_GOAL"
        );
        assert_eq!(projected["durable_goal"]["revision"], 1);
        let final_journal: Value =
            serde_json::from_slice(&std::fs::read(f.root.join("owner/goal-edit.json")).unwrap())
                .unwrap();
        assert_eq!(final_journal["receipt"]["call"]["call_id"], call);
        assert!(
            std::fs::read_to_string(f.root.join("owner/TASK.md"))
                .unwrap()
                .contains("RECOVER_EXACT_ACCEPTED_OWNER_GOAL")
        );
        assert!(!f.source.join("TASK.md").exists());
        crate::owner_intent::publish_pending_goal_edit(&f.core, &f.root, &f.chat).unwrap();
        let queue = crate::chat_queue::execute(
            &f.root.join("owner-prompts.sqlite"),
            &serde_json::to_vec(&json!({"action":"list","chat_id":f.chat.id})).unwrap(),
        )
        .unwrap();
        assert_eq!(
            queue["items"].as_array().unwrap().len(),
            1,
            "{fault:?}: {queue}"
        );
        assert_eq!(
            std::fs::read(f.root.join("native-chat-bootstrap.json")).unwrap(),
            bootstrap
        );
        assert_eq!(
            final_journal["goal"]["binding"]["task_id"],
            serde_json::to_value(
                f.chat
                    .core_binding
                    .as_ref()
                    .unwrap()
                    .session
                    .as_ref()
                    .unwrap()
                    .task_id
            )
            .unwrap()
        );
        assert_eq!(
            std::fs::read(f.source.join("owner.txt")).unwrap(),
            b"Keep owner project bytes\n"
        );
    }
}

#[test]
fn committed_goal_rejection_never_poisons_later_explicit_owner_update() {
    let f = actual_core();
    assert_eq!(edit(&f, "create", "Existing accepted owner goal").0, 200);
    assert_eq!(edit(&f, "create", "Rejected second goal creation").0, 409);
    assert_eq!(edit(&f, "update", "Corrected explicit owner update").0, 200);
    crate::owner_intent::publish_pending_goal_edit(&f.core, &f.root, &f.chat).unwrap();
    let list = crate::chat_queue::execute(
        &f.root.join("owner-prompts.sqlite"),
        &serde_json::to_vec(&json!({"action":"list","chat_id":f.chat.id})).unwrap(),
    )
    .unwrap();
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert!(!list.to_string().contains("Rejected second goal creation"));
    assert!(list.to_string().contains("Corrected explicit owner update"));
}
