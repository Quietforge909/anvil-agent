#![cfg(any(target_os = "linux", windows))]

use local_ai_controller::{
    ActionObservation, ActionProposal, ActionStatus, Controller, ToolExecutor,
};
use local_ai_core::{
    ActionId, CapabilityGrant, CapabilityName, CapabilitySet, CorrelationId, EgressPolicy,
    GrantBudget, IdempotencyKey, Locality, ProducerIdentity, ResourceId, ResourceScope,
    RetrySafety, SessionId, Sha256Digest, ToolSchemaLimits,
};
#[cfg(target_os = "linux")]
use local_ai_isolation::{LandlockAbi, SeccompProfile};
use local_ai_store::EvidenceStore;
use local_ai_tools::{
    CandidateVerificationManager, GitCandidateReceipt, GitWorkspaceError, GitWorkspaceManager,
    GitWorkspaceProfile, PinnedExecutable, QualificationState, ToolCatalog, ToolHealth,
    ToolHealthState, ToolName, ToolVersion, VerificationActionExpectation,
    WORKSPACE_CANDIDATE_ATTEST_TOOL, WORKSPACE_CANDIDATE_CREATE_TOOL,
    WORKSPACE_CANDIDATE_PROMOTE_TOOL, WORKSPACE_CANDIDATE_SEAL_TOOL, WorkspaceAttestToolExecutor,
    WorkspacePromoteToolExecutor, WorkspaceSealToolExecutor, WorkspaceToolExecutor,
    WorkspaceToolIdentity, workspace_attest_tool_registration, workspace_promote_tool_registration,
    workspace_seal_tool_registration, workspace_tool_registration,
};
use std::collections::BTreeMap;
use std::fs;
#[cfg(target_os = "linux")]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(target_os = "linux")]
fn command(program: &str, arguments: &[&str], directory: &Path) -> String {
    let output = Command::new(program)
        .args(arguments)
        .current_dir(directory)
        .env_clear()
        .env("HOME", "/tmp")
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin")
        .output()
        .expect("fixture command");
    assert!(
        output.status.success(),
        "command failed: {program} {arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8 fixture output")
}

#[cfg(windows)]
fn command(_program: &str, arguments: &[&str], directory: &Path) -> String {
    use std::os::windows::process::CommandExt;
    let git = std::env::var_os("LOCAL_AI_TEST_GIT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\Git\cmd\git.exe"));
    let arguments = arguments
        .iter()
        .map(|arg| arg.strip_prefix(r"\\?\").unwrap_or(arg))
        .collect::<Vec<_>>();
    let output = Command::new(git)
        .args(arguments)
        .current_dir(directory)
        .env_clear()
        .env("SystemRoot", std::env::var_os("SystemRoot").unwrap())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "NUL")
        .env("GIT_TERMINAL_PROMPT", "0")
        .creation_flags(0x08000000)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn executable(name: &str, path: &Path) -> PinnedExecutable {
    let path = path.canonicalize().expect("canonical executable");
    PinnedExecutable {
        name: name.to_owned(),
        sha256: Sha256Digest::hash(&fs::read(&path).expect("read executable")),
        path,
    }
}

#[cfg(target_os = "linux")]
fn root_symlinks() -> BTreeMap<PathBuf, PathBuf> {
    ["/bin", "/sbin", "/lib", "/lib64"]
        .into_iter()
        .filter_map(|path| {
            let destination = PathBuf::from(path);
            fs::read_link(&destination)
                .ok()
                .map(|target| (destination, target))
        })
        .collect()
}

fn grant() -> CapabilityGrant {
    CapabilityGrant {
        name: CapabilityName::parse("workspace.candidate.create").expect("capability"),
        scope: ResourceScope::Exact(ResourceId::parse("workspace:git-fixture").expect("resource")),
        budget: GrantBudget {
            max_calls: Some(1),
            max_bytes: Some(1024 * 1024),
            expires_at_ms: Some(10_000),
        },
    }
}

fn seal_grant() -> CapabilityGrant {
    CapabilityGrant {
        name: CapabilityName::parse("workspace.candidate.seal").expect("capability"),
        scope: ResourceScope::Exact(ResourceId::parse("workspace:git-fixture").expect("resource")),
        budget: GrantBudget {
            max_calls: Some(1),
            max_bytes: Some(16 * 1024 * 1024),
            expires_at_ms: Some(10_000),
        },
    }
}

fn attest_grant() -> CapabilityGrant {
    CapabilityGrant {
        name: CapabilityName::parse("workspace.candidate.attest").expect("capability"),
        scope: ResourceScope::Exact(ResourceId::parse("workspace:git-fixture").expect("resource")),
        budget: GrantBudget {
            max_calls: Some(2),
            max_bytes: Some(16 * 1024 * 1024),
            expires_at_ms: Some(10_000),
        },
    }
}

fn verification_grant() -> CapabilityGrant {
    CapabilityGrant {
        name: CapabilityName::parse("test.fixture").expect("capability"),
        scope: ResourceScope::Exact(ResourceId::parse("workspace:git-fixture").expect("resource")),
        budget: GrantBudget {
            max_calls: Some(1),
            max_bytes: Some(1024),
            expires_at_ms: Some(10_000),
        },
    }
}

fn promotion_grant() -> CapabilityGrant {
    CapabilityGrant {
        name: CapabilityName::parse("workspace.candidate.promote").expect("capability"),
        scope: ResourceScope::Exact(ResourceId::parse("workspace:git-fixture").expect("resource")),
        budget: GrantBudget {
            max_calls: Some(1),
            max_bytes: Some(32 * 1024 * 1024),
            expires_at_ms: Some(10_000),
        },
    }
}

struct PassingVerificationExecutor<'a> {
    evidence: &'a EvidenceStore,
}

impl ToolExecutor for PassingVerificationExecutor<'_> {
    type Error = local_ai_store::EvidenceError;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        let output = serde_json::json!({"suite": "fixture", "tests_passed": 3});
        let bytes = serde_json::to_vec(&output).expect("serialize fixture output");
        let retained = self.evidence.put_bytes(&bytes)?;
        Ok(ActionObservation {
            action_id: proposal.action_id,
            status: ActionStatus::Passed,
            summary: "declared fixture verification passed".into(),
            output,
            evidence_sha256: Some(retained.sha256),
        })
    }
}

fn identity() -> WorkspaceToolIdentity {
    WorkspaceToolIdentity {
        version: ToolVersion::parse("1.0.0").expect("version"),
        adapter_revision: "git-detached-candidate-v1".into(),
        adapter_sha256: Sha256Digest::hash(b"workspace adapter fixture"),
        qualification: QualificationState::Qualified,
        qualification_evidence_sha256: Some(Sha256Digest::hash(b"workspace qualification")),
        health: ToolHealth {
            state: ToolHealthState::Available,
            checked_at_ms: 100,
            detail: "fixture available".into(),
        },
    }
}

#[test]
#[ignore = "requires exact native Git and Linux sandbox helper on Linux; Windows uses explicit native Full profile"]
#[allow(clippy::too_many_lines)]
fn detached_candidate_materializes_without_copying_dirty_main_state_or_running_hooks_unconfined() {
    #[cfg(target_os = "linux")]
    let helper = PathBuf::from(
        std::env::var_os("LOCAL_AI_TEST_SANDBOX_HELPER").expect("LOCAL_AI_TEST_SANDBOX_HELPER"),
    );
    #[cfg(target_os = "linux")]
    let bubblewrap = PathBuf::from(
        std::env::var_os("LOCAL_AI_TEST_BUBBLEWRAP").unwrap_or_else(|| "/usr/bin/bwrap".into()),
    );
    let git = PathBuf::from(std::env::var_os("LOCAL_AI_TEST_GIT").unwrap_or_else(|| {
        if cfg!(windows) {
            r"C:\Program Files\Git\cmd\git.exe".into()
        } else {
            "/usr/bin/git".into()
        }
    }));
    let root = if let Some(parent) = std::env::var_os("LOCAL_AI_NATIVE_GIT_EVIDENCE_ROOT") {
        tempfile::Builder::new()
            .prefix("native-git-")
            .tempdir_in(parent)
            .expect("evidence root")
    } else {
        tempfile::tempdir().expect("root")
    };
    let repository = root.path().join(if cfg!(windows) {
        "repository Ω"
    } else {
        "repository"
    });
    let candidates = root.path().join("candidates");
    let state = root.path().join("state");
    fs::create_dir(&repository).expect("repository");
    fs::create_dir(&candidates).expect("candidates");
    fs::create_dir(&state).expect("state");
    command("/usr/bin/git", &["init", "--quiet"], &repository);
    command(
        "/usr/bin/git",
        &["config", "user.name", "Local AI Fixture"],
        &repository,
    );
    command(
        "/usr/bin/git",
        &["config", "user.email", "fixture@local.invalid"],
        &repository,
    );
    fs::write(repository.join("tracked.txt"), "exact base\n").expect("tracked");
    fs::write(repository.join(".gitattributes"), "*.txt filter=evil\n").expect("attributes");
    command("/usr/bin/git", &["add", "--all"], &repository);
    command(
        "/usr/bin/git",
        &["commit", "--quiet", "-m", "base"],
        &repository,
    );
    #[cfg(target_os = "linux")]
    let marker = repository.join("filter-escaped");
    #[cfg(target_os = "linux")]
    let filter = format!(
        "/bin/sh -c 'printf escaped > {}; /bin/cat'",
        marker.display()
    );
    #[cfg(target_os = "linux")]
    command(
        "/usr/bin/git",
        &["config", "filter.evil.smudge", &filter],
        &repository,
    );
    #[cfg(target_os = "linux")]
    let hook_marker = repository.join("hook-escaped");
    #[cfg(target_os = "linux")]
    {
        let hook = repository.join(".git/hooks/post-checkout");
        fs::write(
            &hook,
            format!("#!/bin/sh\nprintf escaped > {}\n", hook_marker.display()),
        )
        .expect("hook");
        let mut permissions = fs::metadata(&hook).expect("hook metadata").permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&hook, permissions).expect("hook permissions");
    }
    fs::write(
        repository.join("dirty-main-only.txt"),
        "must remain in main\n",
    )
    .expect("dirty");

    let git_version = command("/usr/bin/git", &["--version"], &repository)
        .trim_end()
        .to_owned();
    let evidence = EvidenceStore::open(state.join("evidence")).expect("evidence");
    let profile = GitWorkspaceProfile {
        #[cfg(windows)]
        runtime_tree: None,
        version: 1,
        git: executable("git", &git),
        git_version,
        #[cfg(windows)]
        mode: local_ai_tools::process::WindowsAccessMode::Full,
        #[cfg(target_os = "linux")]
        bubblewrap: executable("bubblewrap", &bubblewrap),
        #[cfg(target_os = "linux")]
        sandbox_helper: executable("local-ai-sandbox", &helper),
        repository_root: repository.canonicalize().expect("repository root"),
        candidates_root: candidates.canonicalize().expect("candidate root"),
        #[cfg(target_os = "linux")]
        runtime_read_only_roots: vec![
            PathBuf::from("/usr"),
            PathBuf::from("/etc/ld.so.cache"),
            PathBuf::from("/proc"),
            PathBuf::from("/dev/null"),
            PathBuf::from("/dev/urandom"),
        ],
        #[cfg(target_os = "linux")]
        root_symlinks: root_symlinks(),
        #[cfg(target_os = "linux")]
        fixed_environment: BTreeMap::from([
            ("GIT_CONFIG_NOSYSTEM".to_owned(), "1".to_owned()),
            ("GIT_LFS_SKIP_SMUDGE".to_owned(), "1".to_owned()),
            ("GIT_TERMINAL_PROMPT".to_owned(), "0".to_owned()),
            ("HOME".to_owned(), "/tmp/home".to_owned()),
            ("LC_ALL".to_owned(), "C".to_owned()),
            ("PATH".to_owned(), "/usr/bin".to_owned()),
            ("TMPDIR".to_owned(), "/tmp".to_owned()),
            ("XDG_CONFIG_HOME".to_owned(), "/tmp/home".to_owned()),
        ]),
        #[cfg(windows)]
        fixed_environment: BTreeMap::from([
            ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
            ("GIT_CONFIG_GLOBAL".into(), "NUL".into()),
            ("GIT_LFS_SKIP_SMUDGE".into(), "1".into()),
            ("GIT_TERMINAL_PROMPT".into(), "0".into()),
            ("SystemRoot".into(), std::env::var("SystemRoot").unwrap()),
        ]),
        #[cfg(target_os = "linux")]
        landlock_abi: LandlockAbi::V4,
        #[cfg(target_os = "linux")]
        seccomp_profile: SeccompProfile::InferenceOfflineV1,
        setup_timeout_ms: 10_000,
        materialization_timeout_ms: 10_000,
        terminate_grace_ms: 250,
        maximum_output_bytes: 64 * 1024,
    };
    let manager = GitWorkspaceManager::open(profile, &evidence).expect("workspace manager");
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    catalog
        .register(workspace_tool_registration(&identity(), &manager).expect("registration"))
        .expect("register tool");
    catalog
        .register(
            workspace_seal_tool_registration(&identity(), &manager).expect("seal registration"),
        )
        .expect("register seal tool");
    catalog
        .register(
            workspace_attest_tool_registration(&identity(), &manager).expect("attest registration"),
        )
        .expect("register attest tool");
    catalog
        .register(
            workspace_promote_tool_registration(&identity(), &manager)
                .expect("promote registration"),
        )
        .expect("register promote tool");
    let required_grant = grant();
    let seal_required_grant = seal_grant();
    let attest_required_grant = attest_grant();
    let verification_required_grant = verification_grant();
    let promotion_required_grant = promotion_grant();
    let input = serde_json::json!({"base_revision": "HEAD"});
    let action_id = ActionId::new();
    let search = catalog
        .search(&local_ai_tools::ToolSearchRequest {
            query: "create isolated git candidate".into(),
            required_capabilities: vec![required_grant.name.clone()],
            max_results: 5,
        })
        .expect("search");
    let attempt = catalog
        .pin_attempt(
            search.catalog_revision,
            &ToolName::parse(WORKSPACE_CANDIDATE_CREATE_TOOL).expect("tool name"),
            action_id,
            &input,
            vec![required_grant.clone()],
            manager.profile_sha256(),
            manager.isolation_profile_sha256(),
        )
        .expect("pin attempt");
    let action = ActionProposal {
        action_id,
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        retry_safety: RetrySafety::RequiresReconciliation,
        action_kind: WORKSPACE_CANDIDATE_CREATE_TOOL.into(),
        required_grant: required_grant.clone(),
        input,
    };
    let mut executor = WorkspaceToolExecutor::new(&manager, &evidence, &catalog, attempt, 500);
    let mut controller = Controller::new(
        local_ai_store::Ledger::open(state.join("ledger.db"), 1).expect("ledger"),
        CapabilitySet::new([
            required_grant,
            seal_required_grant.clone(),
            attest_required_grant.clone(),
            verification_required_grant.clone(),
            promotion_required_grant.clone(),
        ]),
        ProducerIdentity {
            adapter: "workspace-controller-fixture".into(),
            implementation_version: "1".into(),
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::Offline,
        },
    );
    let settled = controller
        .run(&action, &mut executor, 500)
        .expect("settled candidate creation");
    assert_eq!(
        settled.observation.status,
        ActionStatus::Passed,
        "{}",
        settled.observation.output
    );
    let creation_receipt: GitCandidateReceipt =
        serde_json::from_value(settled.observation.output.clone()).expect("creation receipt");
    let candidate_path = creation_receipt.candidate_path.clone();
    let git_admin_path = creation_receipt.git_admin_path.clone();
    let execution = manager
        .verify_candidate_for_execution(&creation_receipt, 501)
        .expect("fresh candidate is an executable target");
    assert_eq!(execution.candidate_path, candidate_path);
    assert_eq!(execution.git_admin_path, git_admin_path);
    assert_eq!(
        execution.creation_receipt_sha256,
        Sha256Digest::hash(
            &serde_json::to_vec(&serde_json::to_value(&creation_receipt).expect("creation value"))
                .expect("creation JSON")
        )
    );
    assert_ne!(
        execution.integrity_sha256,
        Sha256Digest::from_bytes([0; 32])
    );
    let mut changed_creation = creation_receipt.clone();
    changed_creation.base_tree = "b".repeat(changed_creation.base_tree.len());
    assert!(matches!(
        manager.verify_candidate_for_execution(&changed_creation, 502),
        Err(GitWorkspaceError::CandidateIdentityMismatch)
    ));
    command(
        "/usr/bin/git",
        &["worktree", "unlock", candidate_path.to_str().expect("path")],
        &repository,
    );
    assert!(matches!(
        manager.verify_candidate_for_execution(&creation_receipt, 503),
        Err(GitWorkspaceError::CandidateIdentityMismatch)
    ));
    command(
        "/usr/bin/git",
        &[
            "worktree",
            "lock",
            "--reason",
            &format!("local-ai-candidate:{action_id}"),
            candidate_path.to_str().expect("path"),
        ],
        &repository,
    );

    assert_eq!(
        fs::read_to_string(candidate_path.join("tracked.txt")).expect("candidate file"),
        "exact base\n"
    );
    assert!(!candidate_path.join("dirty-main-only.txt").exists());
    assert_eq!(
        fs::read_to_string(repository.join("dirty-main-only.txt")).expect("main dirty file"),
        "must remain in main\n"
    );
    #[cfg(target_os = "linux")]
    assert!(
        !marker.exists(),
        "smudge filter escaped its read-only source mount"
    );
    #[cfg(target_os = "linux")]
    assert!(!hook_marker.exists(), "post-checkout hook unexpectedly ran");
    assert_eq!(
        settled.observation.output["clean_status"]["stdout"]["total_bytes"],
        0
    );
    assert_eq!(
        settled.observation.output["materialization"]["exit_code"],
        0
    );
    assert!(git_admin_path.starts_with(manager.git_common_directory().unwrap()));
    evidence
        .verify(
            settled
                .observation
                .evidence_sha256
                .expect("observation evidence"),
        )
        .expect("retained observation");

    #[cfg(target_os = "linux")]
    command(
        "/usr/bin/git",
        &["config", "filter.evil.clean", &filter],
        &repository,
    );
    fs::write(candidate_path.join("tracked.txt"), "sealed change\n").expect("candidate edit");
    fs::write(candidate_path.join("new-source.txt"), "new source\n").expect("new source");
    manager
        .verify_candidate_for_execution(&creation_receipt, 504)
        .expect("dirty candidate retains its execution identity");
    let seal_input = serde_json::json!({
        "candidate_id": action_id,
        "expected_base_commit": settled.observation.output["base_commit"],
        "expected_base_tree": settled.observation.output["base_tree"],
    });
    let seal_action_id = ActionId::new();
    let seal_search = catalog
        .search(&local_ai_tools::ToolSearchRequest {
            query: "seal exact candidate snapshot".into(),
            required_capabilities: vec![seal_required_grant.name.clone()],
            max_results: 5,
        })
        .expect("search seal tool");
    let seal_attempt = catalog
        .pin_attempt(
            seal_search.catalog_revision,
            &ToolName::parse(WORKSPACE_CANDIDATE_SEAL_TOOL).expect("seal tool name"),
            seal_action_id,
            &seal_input,
            vec![seal_required_grant.clone()],
            manager.profile_sha256(),
            manager.isolation_profile_sha256(),
        )
        .expect("pin seal attempt");
    let seal_action = ActionProposal {
        action_id: seal_action_id,
        session_id: action.session_id,
        correlation_id: action.correlation_id,
        idempotency_key: IdempotencyKey::new(),
        retry_safety: RetrySafety::RequiresReconciliation,
        action_kind: WORKSPACE_CANDIDATE_SEAL_TOOL.into(),
        required_grant: seal_required_grant,
        input: seal_input,
    };
    let mut seal_executor =
        WorkspaceSealToolExecutor::new(&manager, &evidence, &catalog, seal_attempt, 600);
    let sealed = controller
        .run(&seal_action, &mut seal_executor, 600)
        .expect("settled candidate seal");
    assert_eq!(sealed.observation.status, ActionStatus::Passed);
    assert_ne!(
        sealed.observation.output["candidate_tree"],
        sealed.observation.output["base_tree"]
    );
    assert!(
        sealed.observation.output["binary_diff_bytes"]
            .as_u64()
            .expect("diff bytes")
            > 0
    );
    let private_objects = PathBuf::from(
        sealed.observation.output["private_object_directory"]
            .as_str()
            .expect("private objects"),
    );
    assert!(private_objects.starts_with(&git_admin_path));
    assert!(private_objects.is_dir());
    #[cfg(target_os = "linux")]
    assert!(
        !marker.exists(),
        "clean filter escaped while candidate source was sealed"
    );
    evidence
        .verify(
            sealed.observation.output["binary_diff_evidence_sha256"]
                .as_str()
                .expect("diff evidence")
                .parse()
                .expect("diff digest"),
        )
        .expect("retained binary diff");

    let attest_input = serde_json::json!({
        "candidate_id": action_id,
        "expected_base_commit": sealed.observation.output["base_commit"],
        "expected_base_tree": sealed.observation.output["base_tree"],
        "expected_candidate_tree": sealed.observation.output["candidate_tree"],
        "expected_candidate_commit": sealed.observation.output["candidate_commit"],
    });
    let attest_action_id = ActionId::new();
    let attest_search = catalog
        .search(&local_ai_tools::ToolSearchRequest {
            query: "attest unchanged sealed candidate".into(),
            required_capabilities: vec![attest_required_grant.name.clone()],
            max_results: 5,
        })
        .expect("search attest tool");
    let attest_attempt = catalog
        .pin_attempt(
            attest_search.catalog_revision,
            &ToolName::parse(WORKSPACE_CANDIDATE_ATTEST_TOOL).expect("attest tool name"),
            attest_action_id,
            &attest_input,
            vec![attest_required_grant.clone()],
            manager.profile_sha256(),
            manager.isolation_profile_sha256(),
        )
        .expect("pin attest attempt");
    let attest_action = ActionProposal {
        action_id: attest_action_id,
        session_id: action.session_id,
        correlation_id: action.correlation_id,
        idempotency_key: IdempotencyKey::new(),
        retry_safety: RetrySafety::Idempotent,
        action_kind: WORKSPACE_CANDIDATE_ATTEST_TOOL.into(),
        required_grant: attest_required_grant,
        input: attest_input,
    };
    let mut attest_executor =
        WorkspaceAttestToolExecutor::new(&manager, &evidence, &catalog, attest_attempt, 700);
    let attested = controller
        .run(&attest_action, &mut attest_executor, 700)
        .expect("settled candidate attestation");
    assert_eq!(attested.observation.status, ActionStatus::Passed);
    assert_eq!(
        attested.observation.output["candidate_tree"],
        sealed.observation.output["candidate_tree"]
    );
    assert!(
        controller
            .ledger()
            .action_request(attest_action_id)
            .expect("read attest request")
            .is_some()
    );
    assert!(
        controller
            .ledger()
            .settled_action_event(attest_action_id)
            .expect("read attest event")
            .is_some()
    );

    let verification_action_id = ActionId::new();
    let verification_action = ActionProposal {
        action_id: verification_action_id,
        session_id: action.session_id,
        correlation_id: action.correlation_id,
        idempotency_key: IdempotencyKey::new(),
        retry_safety: RetrySafety::Idempotent,
        action_kind: "test.fixture".into(),
        required_grant: verification_required_grant,
        input: serde_json::json!({"suite": "fixture"}),
    };
    let mut verification_executor = PassingVerificationExecutor {
        evidence: &evidence,
    };
    let verification_settled = controller
        .run(&verification_action, &mut verification_executor, 710)
        .expect("settle declared verification");
    assert_eq!(
        verification_settled.observation.status,
        ActionStatus::Passed
    );

    let post_attest_action_id = ActionId::new();
    let post_attest_input = attest_action.input.clone();
    let post_attest_attempt = catalog
        .pin_attempt(
            attest_search.catalog_revision,
            &ToolName::parse(WORKSPACE_CANDIDATE_ATTEST_TOOL).expect("attest tool name"),
            post_attest_action_id,
            &post_attest_input,
            vec![attest_action.required_grant.clone()],
            manager.profile_sha256(),
            manager.isolation_profile_sha256(),
        )
        .expect("pin post-verification attest attempt");
    let post_attest_action = ActionProposal {
        action_id: post_attest_action_id,
        session_id: action.session_id,
        correlation_id: action.correlation_id,
        idempotency_key: IdempotencyKey::new(),
        retry_safety: RetrySafety::Idempotent,
        action_kind: WORKSPACE_CANDIDATE_ATTEST_TOOL.into(),
        required_grant: attest_action.required_grant.clone(),
        input: post_attest_input,
    };
    let mut post_attest_executor =
        WorkspaceAttestToolExecutor::new(&manager, &evidence, &catalog, post_attest_attempt, 720);
    let post_attested = controller
        .run(&post_attest_action, &mut post_attest_executor, 720)
        .expect("settled post-verification attestation");
    assert_eq!(post_attested.observation.status, ActionStatus::Passed);

    let plan_sha256 = Sha256Digest::hash(b"fixture verification plan v1");
    let bundle = CandidateVerificationManager::new(controller.ledger(), &evidence)
        .build_bundle(
            seal_action_id,
            attest_action_id,
            &[VerificationActionExpectation {
                action_id: verification_action_id,
                action_kind: "test.fixture".into(),
            }],
            post_attest_action_id,
            plan_sha256,
            730,
        )
        .expect("build candidate verification bundle");
    assert_eq!(bundle.bundle.candidate_id, action_id);
    assert_eq!(bundle.bundle.verification_plan_sha256, plan_sha256);
    assert_eq!(bundle.bundle.verification_actions.len(), 1);
    evidence
        .verify(bundle.bundle_sha256)
        .expect("retained verification bundle");
    let validated = CandidateVerificationManager::new(controller.ledger(), &evidence)
        .validate_retained_bundle(bundle.bundle_sha256)
        .expect("revalidate retained verification bundle");
    let wrong_promotion_input = serde_json::json!({
        "verification_bundle_sha256": "0".repeat(64),
    });
    let wrong_promotion_action_id = ActionId::new();
    let wrong_promotion_search = catalog
        .search(&local_ai_tools::ToolSearchRequest {
            query: "publish verified candidate reference".into(),
            required_capabilities: vec![promotion_required_grant.name.clone()],
            max_results: 5,
        })
        .expect("search promotion tool for recoverable mismatch");
    let wrong_promotion_attempt = catalog
        .pin_attempt(
            wrong_promotion_search.catalog_revision,
            &ToolName::parse(WORKSPACE_CANDIDATE_PROMOTE_TOOL).expect("promotion tool name"),
            wrong_promotion_action_id,
            &wrong_promotion_input,
            vec![promotion_required_grant.clone()],
            manager.profile_sha256(),
            manager.isolation_profile_sha256(),
        )
        .expect("pin recoverable mismatched promotion attempt");
    let wrong_promotion_action = ActionProposal {
        action_id: wrong_promotion_action_id,
        session_id: action.session_id,
        correlation_id: action.correlation_id,
        idempotency_key: IdempotencyKey::new(),
        retry_safety: RetrySafety::RequiresReconciliation,
        action_kind: WORKSPACE_CANDIDATE_PROMOTE_TOOL.into(),
        required_grant: promotion_required_grant.clone(),
        input: wrong_promotion_input,
    };
    let mut wrong_promotion_executor = WorkspacePromoteToolExecutor::new(
        &manager,
        &validated,
        &evidence,
        &catalog,
        wrong_promotion_attempt,
        740,
    );
    let rejected = controller
        .run(&wrong_promotion_action, &mut wrong_promotion_executor, 740)
        .expect("settle recoverable mismatched promotion");
    assert_eq!(rejected.observation.status, ActionStatus::Failed);
    assert_eq!(
        rejected.observation.output["error_code"],
        "verification_bundle_mismatch"
    );
    assert_eq!(
        rejected.observation.output["expected_verification_bundle_sha256"],
        serde_json::to_value(validated.sha256()).expect("validated digest JSON")
    );
    let promotion_input = serde_json::json!({
        "verification_bundle_sha256": validated.sha256(),
    });
    let promotion_action_id = ActionId::new();
    let promotion_search = catalog
        .search(&local_ai_tools::ToolSearchRequest {
            query: "publish verified candidate reference".into(),
            required_capabilities: vec![promotion_required_grant.name.clone()],
            max_results: 5,
        })
        .expect("search promotion tool");
    let promotion_attempt = catalog
        .pin_attempt(
            promotion_search.catalog_revision,
            &ToolName::parse(WORKSPACE_CANDIDATE_PROMOTE_TOOL).expect("promotion tool name"),
            promotion_action_id,
            &promotion_input,
            vec![promotion_required_grant.clone()],
            manager.profile_sha256(),
            manager.isolation_profile_sha256(),
        )
        .expect("pin promotion attempt");
    let promotion_action = ActionProposal {
        action_id: promotion_action_id,
        session_id: action.session_id,
        correlation_id: action.correlation_id,
        idempotency_key: IdempotencyKey::new(),
        retry_safety: RetrySafety::RequiresReconciliation,
        action_kind: WORKSPACE_CANDIDATE_PROMOTE_TOOL.into(),
        required_grant: promotion_required_grant,
        input: promotion_input,
    };
    let mut promotion_executor = WorkspacePromoteToolExecutor::new(
        &manager,
        &validated,
        &evidence,
        &catalog,
        promotion_attempt,
        750,
    );
    let promoted = controller
        .run(&promotion_action, &mut promotion_executor, 750)
        .expect("settled candidate promotion");
    assert_eq!(
        promoted.observation.status,
        ActionStatus::Passed,
        "{}",
        promoted.observation.output
    );
    assert_eq!(
        promoted.observation.output["published_ref"],
        format!("refs/local-ai/verified/{action_id}")
    );
    assert_eq!(
        command(
            "/usr/bin/git",
            &[
                "rev-parse",
                promoted.observation.output["published_ref"]
                    .as_str()
                    .expect("published ref"),
            ],
            &repository,
        )
        .trim_end(),
        sealed.observation.output["candidate_commit"]
            .as_str()
            .expect("candidate commit")
    );
    assert_eq!(
        command("/usr/bin/git", &["rev-parse", "HEAD"], &repository).trim_end(),
        sealed.observation.output["base_commit"]
            .as_str()
            .expect("base commit")
    );
    assert_eq!(
        fs::read_to_string(repository.join("dirty-main-only.txt")).expect("main dirty file"),
        "must remain in main\n"
    );
    evidence
        .verify(
            promoted
                .observation
                .evidence_sha256
                .expect("promotion evidence"),
        )
        .expect("retained promotion receipt");

    if std::env::var_os("LOCAL_AI_NATIVE_GIT_EVIDENCE_ROOT").is_some() {
        for (name, value) in [
            (
                "creation.json",
                serde_json::to_value(&creation_receipt).unwrap(),
            ),
            ("sealed.json", sealed.observation.output.clone()),
            ("attested.json", post_attested.observation.output.clone()),
            ("promoted.json", promoted.observation.output.clone()),
        ] {
            fs::write(
                root.path().join(name),
                serde_json::to_vec_pretty(&value).unwrap(),
            )
            .unwrap();
        }
    }
    fs::write(candidate_path.join("tracked.txt"), "changed after seal\n").expect("post-seal edit");
    assert!(matches!(
        manager.attest_candidate(
            action_id,
            sealed.observation.output["base_commit"]
                .as_str()
                .expect("base commit"),
            sealed.observation.output["base_tree"]
                .as_str()
                .expect("base tree"),
            sealed.observation.output["candidate_tree"]
                .as_str()
                .expect("candidate tree"),
            sealed.observation.output["candidate_commit"]
                .as_str()
                .expect("candidate commit"),
            800,
        ),
        Err(GitWorkspaceError::CandidateChangedAfterSeal)
    ));
    if std::env::var_os("LOCAL_AI_NATIVE_GIT_EVIDENCE_ROOT").is_some() {
        println!("Native Git component evidence: {}", root.keep().display());
    }
}

fn directory_binding_profile(repository: &Path, candidates: &Path) -> GitWorkspaceProfile {
    let git = PathBuf::from(std::env::var_os("LOCAL_AI_TEST_GIT").unwrap_or_else(|| {
        if cfg!(windows) { r"C:\Program Files\Git\cmd\git.exe".into() } else { "/usr/bin/git".into() }
    }));
    #[cfg(target_os = "linux")]
    let helper = PathBuf::from(std::env::var_os("LOCAL_AI_TEST_SANDBOX_HELPER").expect("LOCAL_AI_TEST_SANDBOX_HELPER"));
    #[cfg(target_os = "linux")]
    let bubblewrap = PathBuf::from(std::env::var_os("LOCAL_AI_TEST_BUBBLEWRAP").unwrap_or_else(|| "/usr/bin/bwrap".into()));
    let git_version = command("/usr/bin/git", &["--version"], repository).trim_end().to_owned();
    GitWorkspaceProfile {
        #[cfg(windows)]
        runtime_tree: None,
        version: 1,
        git: executable("git", &git),
        git_version,
        #[cfg(windows)]
        mode: local_ai_tools::process::WindowsAccessMode::Full,
        #[cfg(target_os = "linux")]
        bubblewrap: executable("bubblewrap", &bubblewrap),
        #[cfg(target_os = "linux")]
        sandbox_helper: executable("local-ai-sandbox", &helper),
        repository_root: repository.canonicalize().expect("repository root"),
        candidates_root: candidates.canonicalize().expect("candidate root"),
        #[cfg(target_os = "linux")]
        runtime_read_only_roots: vec![
            PathBuf::from("/usr"),
            PathBuf::from("/etc/ld.so.cache"),
            PathBuf::from("/proc"),
            PathBuf::from("/dev/null"),
            PathBuf::from("/dev/urandom"),
        ],
        #[cfg(target_os = "linux")]
        root_symlinks: root_symlinks(),
        #[cfg(target_os = "linux")]
        fixed_environment: BTreeMap::from([
            ("GIT_CONFIG_NOSYSTEM".to_owned(), "1".to_owned()),
            ("GIT_LFS_SKIP_SMUDGE".to_owned(), "1".to_owned()),
            ("GIT_TERMINAL_PROMPT".to_owned(), "0".to_owned()),
            ("HOME".to_owned(), "/tmp/home".to_owned()),
            ("LC_ALL".to_owned(), "C".to_owned()),
            ("PATH".to_owned(), "/usr/bin".to_owned()),
            ("TMPDIR".to_owned(), "/tmp".to_owned()),
            ("XDG_CONFIG_HOME".to_owned(), "/tmp/home".to_owned()),
        ]),
        #[cfg(windows)]
        fixed_environment: BTreeMap::from([
            ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
            ("GIT_CONFIG_GLOBAL".into(), "NUL".into()),
            ("GIT_LFS_SKIP_SMUDGE".into(), "1".into()),
            ("GIT_TERMINAL_PROMPT".into(), "0".into()),
            ("SystemRoot".into(), std::env::var("SystemRoot").unwrap()),
        ]),
        #[cfg(target_os = "linux")]
        landlock_abi: LandlockAbi::V4,
        #[cfg(target_os = "linux")]
        seccomp_profile: SeccompProfile::InferenceOfflineV1,
        setup_timeout_ms: 10_000,
        materialization_timeout_ms: 10_000,
        terminate_grace_ms: 250,
        maximum_output_bytes: 64 * 1024,
    }
}

#[test]
#[ignore = "requires pinned native Git and accepted Linux helper profile on Linux"]
fn directory_binding_nonrepository_retains_all_git_tools_without_creating_git_or_candidates() {
    let root = tempfile::tempdir().unwrap();
    let repository = root.path().join("plain Ω");
    fs::create_dir(&repository).unwrap();
    let candidates = repository.join("private candidates");
    fs::create_dir(&candidates).unwrap();
    fs::write(repository.join("owner.txt"), b"preserved").unwrap();
    let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
    let profile = directory_binding_profile(&repository, &candidates);
    let manager = GitWorkspaceManager::open_for_directory(profile.clone(), &evidence).unwrap();
    let repeated = GitWorkspaceManager::open_for_directory(profile, &evidence).unwrap();
    assert_eq!(manager.profile_sha256(), repeated.profile_sha256());
    assert_eq!(manager.isolation_profile_sha256(), repeated.isolation_profile_sha256());
    assert!(manager.git_common_directory().is_none());
    assert!(manager.object_format().is_none());
    let digest = manager.directory_binding_evidence_sha256().unwrap();
    let retained = evidence.verify(digest).unwrap();
    let record: serde_json::Value = serde_json::from_slice(&evidence.read_verified(digest, retained.bytes, 1024*1024).unwrap()).unwrap();
    assert_eq!(record["repository_state"], "not_repository");
    assert_eq!(record["execution_host"], std::env::consts::OS);
    assert!(record.get("git_common_directory").is_none());
    assert!(record.get("object_format").is_none());
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    for registration in [workspace_tool_registration(&identity(), &manager).unwrap(), workspace_seal_tool_registration(&identity(), &manager).unwrap(), workspace_attest_tool_registration(&identity(), &manager).unwrap(), workspace_promote_tool_registration(&identity(), &manager).unwrap()] {
        catalog.register(registration).unwrap();
    }
    assert!(matches!(manager.create_candidate(ActionId::new(), "HEAD", 100), Err(GitWorkspaceError::NotRepository { .. })));
    assert_eq!(fs::read(repository.join("owner.txt")).unwrap(), b"preserved");
    assert!(!repository.join(".git").exists());
    assert_eq!(fs::read_dir(&candidates).unwrap().count(), 0);
}

#[test]
#[ignore = "requires pinned native Git and accepted Linux helper profile on Linux"]
fn directory_binding_later_init_requires_fresh_identity_before_any_git_effect() {
    let root = tempfile::tempdir().unwrap();
    let repository = root.path().join("plain Ω");
    let candidates = root.path().join("candidates");
    fs::create_dir(&repository).unwrap(); fs::create_dir(&candidates).unwrap();
    let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
    let profile = directory_binding_profile(&repository, &candidates);
    let stale = GitWorkspaceManager::open_for_directory(profile.clone(), &evidence).unwrap();
    command("/usr/bin/git", &["init", "--quiet"], &repository);
    assert!(matches!(stale.create_candidate(ActionId::new(), "HEAD", 100), Err(GitWorkspaceError::RepositoryBindingChanged { .. })));
    assert_eq!(fs::read_dir(&candidates).unwrap().count(), 0);
    let fresh = GitWorkspaceManager::open_for_directory(profile.clone(), &evidence).unwrap();
    let strict = GitWorkspaceManager::open(profile, &evidence).unwrap();
    assert_eq!(fresh.profile_sha256(), strict.profile_sha256());
    assert_eq!(fresh.isolation_profile_sha256(), strict.isolation_profile_sha256());
    assert_ne!(fresh.isolation_profile_sha256(), stale.isolation_profile_sha256());
    assert!(fresh.git_common_directory().is_some()); assert!(fresh.object_format().is_some());
    assert!(matches!(fresh.create_candidate(ActionId::new(), "--invalid", 100), Err(GitWorkspaceError::InvalidRevision)));
    assert_eq!(fs::read_dir(&candidates).unwrap().count(), 0);
    // A malformed explicit repository must be a discovery failure, never
    // silently relabeled an ordinary directory.
    let broken = root.path().join("broken"); fs::create_dir(&broken).unwrap();
    fs::write(broken.join(".git"), b"gitdir: missing-target\n").unwrap();
    let mut broken_profile = directory_binding_profile(&broken, &candidates);
    broken_profile.fixed_environment.insert("GIT_DIR".into(), "missing-explicit-git-dir".into());
    assert!(matches!(GitWorkspaceManager::open_for_directory(broken_profile, &evidence), Err(GitWorkspaceError::GitCommandFailed { .. })));
}
