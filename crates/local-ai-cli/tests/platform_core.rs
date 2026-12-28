#![cfg(target_os = "linux")]

use local_ai_cli::platform::{CumulativePlatform, CumulativePlatformError, PlatformCheckStatus};
use local_ai_core::{ControllerConfig, OperationConfig, PlatformConfig, StateConfig};
use std::{
    fs,
    os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink},
    path::{Path, PathBuf},
    process::Command,
};

fn config(state_root: PathBuf) -> PlatformConfig {
    PlatformConfig {
        format_version: 1,
        operation: OperationConfig {
            offline_by_default: true,
            automatic_cloud_fallback: false,
        },
        state: StateConfig {
            directory: state_root,
        },
        controller: ControllerConfig {
            sqlite_busy_timeout_ms: 5_000,
            max_event_json_bytes: 1024 * 1024,
            max_evidence_bytes: 1024 * 1024 * 1024,
        },
    }
}

fn assert_private_directory(path: &Path) {
    let metadata = fs::symlink_metadata(path).expect("private directory metadata");
    assert!(metadata.is_dir());
    assert!(!metadata.file_type().is_symlink());
    assert_eq!(metadata.permissions().mode() & 0o077, 0);
}

fn assert_private_regular_file(path: &Path) {
    let metadata = fs::symlink_metadata(path).expect("private file metadata");
    assert!(metadata.is_file());
    assert!(!metadata.file_type().is_symlink());
    assert_eq!(metadata.nlink(), 1);
    assert_eq!(metadata.permissions().mode() & 0o077, 0);
}

fn assert_private_tree(path: &Path) {
    for entry in fs::read_dir(path).expect("read private tree") {
        let entry = entry.expect("private tree entry");
        let metadata = fs::symlink_metadata(entry.path()).expect("private tree metadata");
        assert_eq!(
            metadata.permissions().mode() & 0o077,
            0,
            "shared mode on {}",
            entry.path().display()
        );
        assert!(!metadata.file_type().is_symlink());
        if metadata.is_dir() {
            assert_private_tree(&entry.path());
        }
    }
}

#[test]
fn complete_durable_core_opens_verifies_and_replays_exact_identity() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let state_root = parent.path().join("state");
    let config = config(state_root.clone());

    let platform =
        CumulativePlatform::open(&config, 1_788_832_800_000).expect("open cumulative durable core");
    let identity = platform.identity().clone();
    let owner_authority = platform.owner_authority().clone();
    let health = platform.verify().expect("verify cumulative durable core");

    assert_eq!(platform.profile().version, 1);
    assert_eq!(platform.profile().state_root, state_root);
    assert!(owner_authority.owner_id.is_v7());
    assert_eq!(
        owner_authority.effective_uid,
        rustix::process::geteuid().as_raw()
    );
    assert_eq!(owner_authority.bound_at_ms, identity.initialized_at_ms);
    assert_eq!(health.owner_authority, owner_authority);
    assert_eq!(platform.shadow_workspaces().profile().version, 2);
    assert_eq!(platform.agent_workflows().profile().version, 1);
    assert_eq!(platform.workspace_publications().profile().version, 1);
    assert_eq!(platform.promotion_reconciliation().profile().version, 1);
    assert_eq!(
        health.sqlite_version_qualification,
        PlatformCheckStatus::Passed
    );
    assert_eq!(health.sqlite_version, "3.53.2");
    assert_eq!(health.ledger_integrity, "ok");
    assert_eq!(health.ledger_foreign_key_violations, 0);
    assert_eq!(health.memory_integrity, "ok");
    assert_eq!(health.memory_foreign_key_violations, 0);
    assert!(health.secure_deletion.primary_store);
    assert!(health.secure_deletion.memory_search);
    assert!(health.secure_deletion.knowledge_search);
    assert_eq!(health.draft_integrity, "ok");
    assert_eq!(
        health.workspace_grants_integrity,
        PlatformCheckStatus::Passed
    );
    assert_eq!(health.opened_components.len(), 17);
    assert!(health.opened_components.contains(&"tactical_plans"));
    assert!(health.opened_components.contains(&"agent_sessions"));
    assert!(health.opened_components.contains(&"project_resumes"));
    assert_eq!(health.owner_task_intake.proposals, 0);
    assert_eq!(health.owner_followups.followups, 0);
    assert!(!health.admission.ready_for_main_tests);
    assert!(health.admission.disconnected_capabilities.is_empty());

    assert_private_directory(&state_root);
    for directory in [
        &platform.layout().evidence,
        &platform.layout().tool_runtime,
        &platform.layout().tool_runtime.join("durable-processes"),
        &platform.layout().tool_runtime.join("durable-terminals"),
        &platform.layout().workspace_grants,
        &platform.layout().shadow_workspaces,
        &platform.layout().agent_workflows,
        &platform.layout().workspace_publications,
        &platform.layout().promotion_reconciliation,
        &platform.layout().project_catalogs,
    ] {
        assert_private_directory(directory);
    }
    for file in [
        &platform.layout().ledger,
        &platform.layout().memory,
        &platform.layout().drafts,
        &state_root.join("owner-authority.json"),
        &state_root.join("cumulative-platform.json"),
        &state_root.join("cumulative-platform.lock"),
    ] {
        assert_private_regular_file(file);
    }
    assert_private_tree(&state_root);

    assert!(matches!(
        CumulativePlatform::open(&config, 1_788_832_800_001),
        Err(CumulativePlatformError::LockUnavailable)
    ));
    drop(platform);

    let reopened = CumulativePlatform::open(&config, 1_788_832_900_000)
        .expect("reopen cumulative durable core");
    assert_eq!(reopened.identity(), &identity);
    assert_eq!(reopened.owner_authority(), &owner_authority);
    reopened.verify().expect("verify reopened durable core");
}

#[test]
fn interrupted_owner_authority_publication_resumes_before_identity_creation() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let state_root = parent.path().join("state");
    let config = config(state_root.clone());
    let platform = CumulativePlatform::open(&config, 1_788_832_800_000)
        .expect("initialize cumulative platform");
    let authority = platform.owner_authority().clone();
    let saved_authority = parent.path().join("saved-owner-authority.json");
    fs::copy(state_root.join("owner-authority.json"), &saved_authority)
        .expect("save staged authority fixture");
    drop(platform);

    fs::remove_dir_all(&state_root).expect("remove disposable completed fixture");
    fs::create_dir(&state_root).expect("recreate state root");
    fs::set_permissions(&state_root, fs::Permissions::from_mode(0o700))
        .expect("make recreated state root private");
    fs::copy(
        saved_authority,
        state_root.join(".owner-authority.json.staging"),
    )
    .expect("restore interrupted owner authority staging record");

    let resumed = CumulativePlatform::open(&config, 1_788_832_900_000)
        .expect("resume owner authority then initialize identity");
    assert_eq!(resumed.owner_authority(), &authority);
    assert_eq!(resumed.identity().initialized_at_ms, authority.bound_at_ms);
    assert!(state_root.join("owner-authority.json").is_file());
    assert!(!state_root.join(".owner-authority.json.staging").exists());
}

#[test]
fn changed_profile_is_rejected_after_lock_release() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let state_root = parent.path().join("state");
    let initial = config(state_root.clone());
    drop(CumulativePlatform::open(&initial, 1_788_832_800_000).expect("initialize platform"));

    let mut changed = config(state_root);
    changed.controller.max_event_json_bytes += 1;
    assert!(matches!(
        CumulativePlatform::open(&changed, 1_788_832_800_001),
        Err(CumulativePlatformError::ChangedProfile)
    ));
}

#[test]
fn interrupted_identity_publication_resumes_the_exact_record() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let state_root = parent.path().join("state");
    let config = config(state_root.clone());
    let platform = CumulativePlatform::open(&config, 1_788_832_800_000)
        .expect("initialize cumulative platform");
    let identity = platform.identity().clone();
    drop(platform);

    fs::rename(
        state_root.join("cumulative-platform.json"),
        state_root.join(".cumulative-platform.json.staging"),
    )
    .expect("simulate interruption before identity rename");
    let resumed = CumulativePlatform::open(&config, 1_788_832_900_000)
        .expect("resume exact identity publication");
    assert_eq!(resumed.identity(), &identity);
    assert!(state_root.join("cumulative-platform.json").is_file());
    assert!(
        !state_root
            .join(".cumulative-platform.json.staging")
            .exists()
    );
}

#[test]
fn verification_detects_durable_identity_tampering() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let state_root = parent.path().join("state");
    let platform = CumulativePlatform::open(&config(state_root.clone()), 1_788_832_800_000)
        .expect("initialize cumulative platform");
    fs::write(state_root.join("cumulative-platform.json"), b"{}").expect("tamper durable identity");
    assert!(matches!(
        platform.research_gateway_runtime_receipt(),
        Err(CumulativePlatformError::Json(_))
    ));
    assert!(matches!(
        platform.verify(),
        Err(CumulativePlatformError::Json(_))
    ));
}

#[test]
fn missing_or_tampered_owner_authority_fails_closed() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let state_root = parent.path().join("state");
    let config = config(state_root.clone());
    let platform = CumulativePlatform::open(&config, 1_788_832_800_000)
        .expect("initialize cumulative platform");
    fs::write(state_root.join("owner-authority.json"), b"{}")
        .expect("tamper durable owner authority");
    assert!(matches!(
        platform.research_gateway_runtime_receipt(),
        Err(CumulativePlatformError::Json(_))
    ));
    assert!(matches!(
        platform.verify(),
        Err(CumulativePlatformError::Json(_))
    ));
    drop(platform);

    fs::remove_file(state_root.join("owner-authority.json"))
        .expect("remove disposable owner authority fixture");
    assert!(matches!(
        CumulativePlatform::open(&config, 1_788_832_800_001),
        Err(CumulativePlatformError::MissingOwnerAuthority)
    ));
    assert!(!state_root.join("owner-authority.json").exists());
}

#[test]
fn owner_authority_is_not_silently_assigned_to_unidentified_existing_state() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let state_root = parent.path().join("state");
    fs::create_dir(&state_root).expect("create legacy state root");
    fs::set_permissions(&state_root, fs::Permissions::from_mode(0o700))
        .expect("make legacy state root private");
    fs::create_dir(state_root.join("evidence")).expect("create legacy durable store");
    fs::set_permissions(
        state_root.join("evidence"),
        fs::Permissions::from_mode(0o700),
    )
    .expect("make legacy durable store private");

    assert!(matches!(
        CumulativePlatform::open(&config(state_root.clone()), 1_788_832_800_000),
        Err(CumulativePlatformError::MissingOwnerAuthority)
    ));
    assert!(!state_root.join("owner-authority.json").exists());
    assert!(!state_root.join(".owner-authority.json.staging").exists());
}

#[test]
fn relative_and_symlink_state_roots_are_rejected() {
    assert!(matches!(
        CumulativePlatform::open(&config(PathBuf::from("relative-state")), 0),
        Err(CumulativePlatformError::Config(
            local_ai_core::ConfigError::InvalidStateDirectory
        ))
    ));

    let parent = tempfile::tempdir().expect("temporary parent");
    let real = parent.path().join("real");
    fs::create_dir(&real).expect("create real directory");
    fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).expect("make real private");
    let alias = parent.path().join("alias");
    symlink(&real, &alias).expect("create state symlink");
    assert!(matches!(
        CumulativePlatform::open(&config(alias), 0),
        Err(CumulativePlatformError::UnsafeStateObject)
    ));
}

#[test]
fn shipped_init_and_verify_commands_use_the_complete_core_composition() {
    let parent = tempfile::tempdir().expect("temporary parent");
    let state_root = parent.path().join("state");
    let config_path = parent.path().join("platform.toml");
    fs::write(
        &config_path,
        format!(
            r"format_version = 1

[operation]
offline_by_default = true
automatic_cloud_fallback = false

[state]
directory = {state_root:?}

[controller]
sqlite_busy_timeout_ms = 5000
max_event_json_bytes = 1048576
max_evidence_bytes = 1073741824
",
        ),
    )
    .expect("write platform config");

    for command in ["init", "verify"] {
        let output = Command::new(env!("CARGO_BIN_EXE_local-ai"))
            .arg(command)
            .arg(&config_path)
            .output()
            .expect("run shipped platform command");
        assert!(
            output.status.success(),
            "{command} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("parse command result");
        assert_eq!(
            result["platform"]["opened_components"]
                .as_array()
                .expect("opened component array")
                .len(),
            17
        );
        assert!(
            result["platform"]["opened_components"]
                .as_array()
                .expect("opened component array")
                .iter()
                .any(|component| component == "tactical_plans")
        );
        assert!(
            result["platform"]["opened_components"]
                .as_array()
                .expect("opened component array")
                .iter()
                .any(|component| component == "agent_sessions")
        );
        assert!(
            result["platform"]["opened_components"]
                .as_array()
                .expect("opened component array")
                .iter()
                .any(|component| component == "owner_followups")
        );
        assert!(
            result["platform"]["opened_components"]
                .as_array()
                .expect("opened component array")
                .iter()
                .any(|component| component == "project_resumes")
        );
        assert_eq!(result["platform"]["admission"]["status"], "blocked");
        assert_eq!(result["platform"]["sqlite_version"], "3.53.2");
        assert_eq!(
            result["layout"]["promotion_reconciliation"],
            state_root.join("reconciliation").display().to_string()
        );
        assert_eq!(
            result["layout"]["tool_runtime"],
            state_root.join("tool-runtime").display().to_string()
        );
    }
}
