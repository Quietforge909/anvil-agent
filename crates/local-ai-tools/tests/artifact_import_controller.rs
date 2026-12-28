#![cfg(any(target_os = "linux", windows))]

use local_ai_controller::{
    ActionObservation, ActionProposal, ActionStatus, Controller, ToolExecutor,
};
use local_ai_core::{
    ActionId, CapabilityGrant, CapabilityName, CapabilitySet, CorrelationId, EgressPolicy,
    GrantBudget, IdempotencyKey, Locality, ProducerIdentity, ResourceId, ResourceScope,
    RetrySafety, SessionId, Sha256Digest, ToolSchemaLimits,
};
use local_ai_store::{EvidenceStore, Ledger};
use local_ai_tools::{
    ARTIFACT_IMPORT_TOOL, ArtifactImportManager, ArtifactImportProfile, ArtifactImportReceipt,
    ArtifactImportRequest, ArtifactImportToolExecutor, ArtifactImportToolIdentity,
    NativeProjectFilesystem, QualificationState, ToolCatalog, ToolHealth, ToolHealthState,
    ToolName, ToolVersion, artifact_import_tool_registration,
};
use serde_json::{Value, json};
use std::{fs, path::Path};

#[cfg(target_os = "linux")]
use std::os::unix::fs::{PermissionsExt as _, symlink};

fn store_object(root: &Path, identity: Sha256Digest, bytes: &[u8]) {
    let encoded = identity.to_hex();
    let parent = root.join("sha256").join(&encoded[..2]);
    fs::create_dir_all(&parent).expect("object parent");
    let path = parent.join(encoded);
    if path.exists() {
        #[cfg(windows)]
        {
            let mut permissions = fs::metadata(&path).unwrap().permissions();
            permissions.set_readonly(false);
            fs::set_permissions(&path, permissions).unwrap();
        }
        fs::remove_file(&path).expect("replace fixture object");
    }
    fs::write(&path, bytes).expect("object");
    #[cfg(target_os = "linux")]
    fs::set_permissions(path, fs::Permissions::from_mode(0o400)).expect("object mode");
    #[cfg(windows)]
    {
        let mut permissions = fs::metadata(&path).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(path, permissions).unwrap();
    }
}

fn identity() -> ArtifactImportToolIdentity {
    ArtifactImportToolIdentity {
        version: ToolVersion::parse("1.0.0").expect("version"),
        adapter_revision: "rust-quarantine-import-v1".into(),
        adapter_sha256: Sha256Digest::hash(b"artifact import fixture"),
        qualification: QualificationState::Qualified,
        qualification_evidence_sha256: Some(Sha256Digest::hash(b"fixture qualification")),
        health: ToolHealth {
            state: ToolHealthState::Available,
            checked_at_ms: 100,
            detail: "fixture available".into(),
        },
    }
}

fn grant() -> CapabilityGrant {
    CapabilityGrant {
        name: CapabilityName::parse(ARTIFACT_IMPORT_TOOL).expect("capability"),
        scope: ResourceScope::Exact(
            ResourceId::parse("workspace:candidate/downloads").expect("resource"),
        ),
        budget: GrantBudget {
            max_calls: Some(10),
            max_bytes: Some(1024 * 1024),
            expires_at_ms: Some(10_000),
        },
    }
}

fn pin(
    catalog: &ToolCatalog,
    manager: &ArtifactImportManager<'_>,
    action_id: ActionId,
    input: &Value,
) -> local_ai_tools::PinnedToolAttempt {
    catalog
        .pin_attempt(
            catalog.revision(),
            &ToolName::parse(ARTIFACT_IMPORT_TOOL).expect("tool"),
            action_id,
            input,
            vec![grant()],
            manager.configuration_sha256(),
            manager.isolation_profile_sha256(),
        )
        .expect("pin")
}

fn proposal(action_id: ActionId, input: Value) -> ActionProposal {
    ActionProposal {
        action_id,
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        retry_safety: RetrySafety::RequiresReconciliation,
        action_kind: ARTIFACT_IMPORT_TOOL.into(),
        required_grant: grant(),
        input,
    }
}

fn controller(state: &Path) -> Controller {
    Controller::new(
        Ledger::open(state.join("ledger.sqlite3"), 1).expect("ledger"),
        CapabilitySet::new([grant()]),
        ProducerIdentity {
            adapter: "artifact-import-controller-fixture".into(),
            implementation_version: "1".into(),
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::Offline,
        },
    )
}

struct InterruptedArtifactImport<'a> {
    manager: &'a ArtifactImportManager<'a>,
    publish: bool,
    imported_at_ms: i64,
}

impl ToolExecutor for InterruptedArtifactImport<'_> {
    type Error = std::io::Error;

    fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
        if self.publish {
            let request: ArtifactImportRequest =
                serde_json::from_value(proposal.input.clone()).map_err(std::io::Error::other)?;
            self.manager
                .import(proposal.action_id, &request, self.imported_at_ms)
                .map_err(std::io::Error::other)?;
        }
        Err(std::io::Error::other("injected controller interruption"))
    }
}

#[test]
fn exact_quarantine_object_imports_through_catalog_controller_and_replays_once() {
    let root = tempfile::tempdir().expect("root");
    let quarantine = root.path().join("quarantine");
    let candidate = root.path().join("candidate");
    let state = root.path().join("state");
    fs::create_dir_all(quarantine.join("sha256")).expect("quarantine");
    fs::create_dir_all(candidate.join("downloads")).expect("candidate");
    fs::create_dir_all(&state).expect("state");
    let bytes = (0_u32..100_000)
        .flat_map(u32::to_le_bytes)
        .collect::<Vec<_>>();
    let sha256 = Sha256Digest::hash(&bytes);
    let filesystem =
        NativeProjectFilesystem::open(&candidate, 1024 * 1024, 100).expect("filesystem");
    let manager = ArtifactImportManager::open(
        ArtifactImportProfile {
            version: 1,
            quarantine_root: quarantine.clone(),
            maximum_import_bytes: 1024 * 1024,
        },
        &filesystem,
    )
    .expect("manager");
    assert!(!manager.has_quarantined_objects().unwrap());
    store_object(&quarantine, sha256, &bytes);
    let objects = manager.quarantined_objects().unwrap();
    let reference = format!("artifact-{}", &sha256.to_string()[..16]);
    assert_eq!(objects[&reference].sha256, sha256);
    assert_eq!(objects[&reference].bytes, bytes.len() as u64);
    let registration = artifact_import_tool_registration(&identity(), &manager).unwrap();
    let definition = local_ai_core::ToolDefinition {
        name: "artifact.import".into(),
        description: registration.descriptor.summary,
        input_schema: registration.input_schema,
    };
    let frozen_state = local_ai_core::tool_owned_state::OwnedToolState {
        workspace_revision: Sha256Digest::hash(b"fixture"),
        new_handle: local_ai_core::MessageId::new().to_string(),
        open_handles: vec![],
        open_write_ids: None,
        resources: Some(local_ai_core::tool_owned_state::ToolResourceAvailability {
            artifacts: objects,
            ..Default::default()
        }),
    };
    let bound = local_ai_core::tool_owned_state::project(&[definition], &frozen_state).unwrap();
    let wire = local_ai_core::ToolCallProposal {
        call_id: local_ai_core::MessageId::new(),
        name: "artifact.import".into(),
        arguments: json!({"artifact_ref":reference,"destination":"downloads/from-reference.bin"}),
    };
    let native = local_ai_core::tool_owned_state::decode(&bound[0], &wire).unwrap();
    let request: ArtifactImportRequest = serde_json::from_value(native.arguments).unwrap();
    manager.import(ActionId::new(), &request, 899).unwrap();
    assert_eq!(
        fs::read(candidate.join("downloads/from-reference.bin")).unwrap(),
        bytes
    );
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    catalog
        .register(artifact_import_tool_registration(&identity(), &manager).expect("registration"))
        .expect("register");
    assert!(
        manager.has_quarantined_objects().unwrap(),
        "retained cache works without a fresh download"
    );
    let evidence = EvidenceStore::open(state.join("evidence")).expect("evidence");
    let mut controller = controller(&state);
    let invalid_id = ActionId::new();
    let outside = root.path().join("outside.bin");
    let invalid_input = json!({"sha256":sha256,"expected_bytes":bytes.len(),"destination":outside});
    let invalid_attempt = pin(&catalog, &manager, invalid_id, &invalid_input);
    let invalid_proposal = proposal(invalid_id, invalid_input);
    let mut invalid_executor =
        ArtifactImportToolExecutor::new(&manager, &evidence, &catalog, invalid_attempt, 900);
    let failed = controller
        .run(&invalid_proposal, &mut invalid_executor, 900)
        .expect("invalid arguments settle without terminating the controller");
    assert_eq!(failed.observation.status, ActionStatus::Failed);
    assert_eq!(
        failed.observation.output["error_code"],
        "invalid_tool_arguments"
    );
    assert_eq!(failed.observation.output["operation_started"], false);
    assert!(!outside.exists());
    let repeated = controller
        .run(&invalid_proposal, &mut invalid_executor, 901)
        .expect("failed argument replay");
    assert!(!repeated.executor_was_called);
    assert_eq!(repeated.observation, failed.observation);
    let input = json!({
        "sha256": sha256,
        "expected_bytes": bytes.len(),
        "destination": "downloads/artifact.bin"
    });
    let action_id = ActionId::new();
    let attempt = pin(&catalog, &manager, action_id, &input);
    let proposal = proposal(action_id, input);
    let mut executor =
        ArtifactImportToolExecutor::new(&manager, &evidence, &catalog, attempt, 1_000);
    let settled = controller
        .run(&proposal, &mut executor, 1_000)
        .expect("settled");
    assert_eq!(settled.observation.status, ActionStatus::Passed);
    let receipt =
        serde_json::from_value::<ArtifactImportReceipt>(settled.observation.output.clone())
            .expect("receipt");
    assert_eq!(receipt.quarantine_sha256, sha256);
    assert_eq!(receipt.destination.sha256, sha256);
    assert_eq!(
        fs::read(candidate.join("downloads/artifact.bin")).expect("imported"),
        bytes
    );
    evidence
        .verify(settled.observation.evidence_sha256.expect("evidence"))
        .expect("verified evidence");

    let replayed = controller
        .run(&proposal, &mut executor, 1_100)
        .expect("replay");
    assert!(!replayed.executor_was_called);
    assert_eq!(replayed.observation, settled.observation);
}

#[test]
#[allow(clippy::too_many_lines)]
fn interrupted_import_reconciles_only_exact_preimage_or_postimage() {
    let root = tempfile::tempdir().expect("root");
    let quarantine = root.path().join("quarantine");
    let candidate = root.path().join("candidate");
    let state = root.path().join("state");
    fs::create_dir_all(quarantine.join("sha256")).expect("quarantine");
    fs::create_dir_all(&candidate).expect("candidate");
    fs::create_dir_all(&state).expect("state");
    let bytes = b"exact recovered artifact bytes";
    let sha256 = Sha256Digest::hash(bytes);
    store_object(&quarantine, sha256, bytes);

    let filesystem = NativeProjectFilesystem::open(&candidate, 1024, 100).expect("filesystem");
    let manager = ArtifactImportManager::open(
        ArtifactImportProfile {
            version: 1,
            quarantine_root: quarantine,
            maximum_import_bytes: 1024,
        },
        &filesystem,
    )
    .expect("manager");
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    catalog
        .register(artifact_import_tool_registration(&identity(), &manager).expect("registration"))
        .expect("register");
    let evidence = EvidenceStore::open(state.join("evidence")).expect("evidence");
    let mut controller = controller(&state);

    let published_input = json!({
        "sha256": sha256,
        "expected_bytes": bytes.len(),
        "destination": "published.bin"
    });
    let published_id = ActionId::new();
    let published_attempt = pin(&catalog, &manager, published_id, &published_input);
    let published_proposal = proposal(published_id, published_input);
    assert!(
        controller
            .run(
                &published_proposal,
                &mut InterruptedArtifactImport {
                    manager: &manager,
                    publish: true,
                    imported_at_ms: 1_000,
                },
                1_000,
            )
            .is_err()
    );
    let mut published_reconciler =
        ArtifactImportToolExecutor::new(&manager, &evidence, &catalog, published_attempt, 1_000);
    let published = controller
        .reconcile_action(published_id, &mut published_reconciler, 1_100)
        .expect("reconcile exact postimage");
    assert!(published.reconciler_was_called);
    assert_eq!(published.observation.status, ActionStatus::Passed);
    assert_eq!(
        published.observation.output["destination"]["sha256"],
        sha256.to_string()
    );
    let replay = controller
        .reconcile_action(published_id, &mut published_reconciler, 1_101)
        .expect("replay reconciled postimage");
    assert!(!replay.reconciler_was_called);
    assert_eq!(replay.observation, published.observation);

    let absent_input = json!({
        "sha256": sha256,
        "expected_bytes": bytes.len(),
        "destination": "absent.bin"
    });
    let absent_id = ActionId::new();
    let absent_attempt = pin(&catalog, &manager, absent_id, &absent_input);
    let absent_proposal = proposal(absent_id, absent_input);
    assert!(
        controller
            .run(
                &absent_proposal,
                &mut InterruptedArtifactImport {
                    manager: &manager,
                    publish: false,
                    imported_at_ms: 1_200,
                },
                1_200,
            )
            .is_err()
    );
    let mut absent_reconciler =
        ArtifactImportToolExecutor::new(&manager, &evidence, &catalog, absent_attempt, 1_200);
    let absent = controller
        .reconcile_action(absent_id, &mut absent_reconciler, 1_300)
        .expect("settle exact preimage");
    assert_eq!(absent.observation.status, ActionStatus::Failed);
    assert_eq!(
        absent.observation.output["error_code"],
        "interrupted_before_artifact_publication"
    );
    assert!(!candidate.join("absent.bin").exists());

    let mismatch_input = json!({
        "sha256": sha256,
        "expected_bytes": bytes.len(),
        "destination": "mismatch.bin"
    });
    let mismatch_id = ActionId::new();
    let mismatch_attempt = pin(&catalog, &manager, mismatch_id, &mismatch_input);
    let mismatch_proposal = proposal(mismatch_id, mismatch_input);
    assert!(
        controller
            .run(
                &mismatch_proposal,
                &mut InterruptedArtifactImport {
                    manager: &manager,
                    publish: false,
                    imported_at_ms: 1_400,
                },
                1_400,
            )
            .is_err()
    );
    fs::write(candidate.join("mismatch.bin"), b"unrelated bytes").expect("third state");
    let mut mismatch_reconciler =
        ArtifactImportToolExecutor::new(&manager, &evidence, &catalog, mismatch_attempt, 1_400);
    assert!(
        controller
            .reconcile_action(mismatch_id, &mut mismatch_reconciler, 1_500)
            .is_err()
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn changed_object_and_stale_destination_are_settled_without_partial_publication() {
    let root = tempfile::tempdir().expect("root");
    let quarantine = root.path().join("quarantine");
    let candidate = root.path().join("candidate");
    let state = root.path().join("state");
    fs::create_dir_all(quarantine.join("sha256")).expect("quarantine");
    fs::create_dir_all(&candidate).expect("candidate");
    fs::create_dir_all(&state).expect("state");
    fs::write(candidate.join("existing.bin"), b"current").expect("existing");
    let expected = b"downloaded artifact";
    let sha256 = Sha256Digest::hash(expected);
    let mut tampered = expected.to_vec();
    tampered[0] ^= 1;
    store_object(&quarantine, sha256, &tampered);

    let filesystem = NativeProjectFilesystem::open(&candidate, 1024, 100).expect("filesystem");
    let manager = ArtifactImportManager::open(
        ArtifactImportProfile {
            version: 1,
            quarantine_root: quarantine,
            maximum_import_bytes: 1024,
        },
        &filesystem,
    )
    .expect("manager");
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    catalog
        .register(artifact_import_tool_registration(&identity(), &manager).expect("registration"))
        .expect("register");
    let evidence = EvidenceStore::open(state.join("evidence")).expect("evidence");
    let mut controller = controller(&state);

    let changed_input = json!({
        "sha256": sha256,
        "expected_bytes": expected.len(),
        "destination": "new.bin"
    });
    let changed_id = ActionId::new();
    let changed_attempt = pin(&catalog, &manager, changed_id, &changed_input);
    let mut changed_executor =
        ArtifactImportToolExecutor::new(&manager, &evidence, &catalog, changed_attempt, 1_000);
    let changed = controller
        .run(
            &proposal(changed_id, changed_input),
            &mut changed_executor,
            1_000,
        )
        .expect("changed settled");
    assert_eq!(changed.observation.status, ActionStatus::Failed);
    assert_eq!(
        changed.observation.output["error_code"],
        "source_digest_mismatch"
    );
    assert!(!candidate.join("new.bin").exists());

    #[cfg(target_os = "linux")]
    {
        let encoded = sha256.to_hex();
        let object_path = manager
            .profile()
            .quarantine_root
            .join("sha256")
            .join(&encoded[..2])
            .join(encoded);
        fs::remove_file(&object_path).expect("remove changed object");
        let outside = root.path().join("outside.bin");
        fs::write(&outside, expected).expect("outside object");
        symlink(&outside, &object_path).expect("object symlink");
        let linked_input = json!({
            "sha256": sha256,
            "expected_bytes": expected.len(),
            "destination": "linked.bin"
        });
        let linked_id = ActionId::new();
        let linked_attempt = pin(&catalog, &manager, linked_id, &linked_input);
        let mut linked_executor =
            ArtifactImportToolExecutor::new(&manager, &evidence, &catalog, linked_attempt, 1_050);
        let linked_result = controller
            .run(
                &proposal(linked_id, linked_input),
                &mut linked_executor,
                1_050,
            )
            .expect("linked settled");
        assert_eq!(linked_result.observation.status, ActionStatus::Failed);
        assert_eq!(linked_result.observation.output["error_code"], "io_failed");
        assert!(!candidate.join("linked.bin").exists());
    }

    store_object(&manager.profile().quarantine_root, sha256, expected);
    let stale_input = json!({
        "sha256": sha256,
        "expected_bytes": expected.len(),
        "destination": "existing.bin",
        "expected_destination_sha256": Sha256Digest::hash(b"older")
    });
    let stale_id = ActionId::new();
    let stale_attempt = pin(&catalog, &manager, stale_id, &stale_input);
    let mut stale_executor =
        ArtifactImportToolExecutor::new(&manager, &evidence, &catalog, stale_attempt, 1_100);
    let stale_result = controller
        .run(&proposal(stale_id, stale_input), &mut stale_executor, 1_100)
        .expect("stale settled");
    assert_eq!(stale_result.observation.status, ActionStatus::Failed);
    assert_eq!(
        stale_result.observation.output["error_code"],
        "stale_destination"
    );
    assert_eq!(
        fs::read(candidate.join("existing.bin")).expect("unchanged"),
        b"current"
    );
    assert!(
        fs::read_dir(&candidate)
            .expect("candidate entries")
            .all(|entry| {
                !entry
                    .expect("candidate entry")
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".local-ai-import-")
            })
    );
}

#[test]
fn catalog_rejects_import_larger_than_profile_before_execution() {
    let root = tempfile::tempdir().expect("root");
    let quarantine = root.path().join("quarantine");
    let candidate = root.path().join("candidate");
    fs::create_dir_all(quarantine.join("sha256")).expect("quarantine");
    fs::create_dir_all(&candidate).expect("candidate");
    let filesystem = NativeProjectFilesystem::open(&candidate, 1024, 100).expect("filesystem");
    let manager = ArtifactImportManager::open(
        ArtifactImportProfile {
            version: 1,
            quarantine_root: quarantine,
            maximum_import_bytes: 512,
        },
        &filesystem,
    )
    .expect("manager");
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    catalog
        .register(artifact_import_tool_registration(&identity(), &manager).expect("registration"))
        .expect("register");
    let input = json!({
        "sha256": Sha256Digest::hash(b"object"),
        "expected_bytes": 513,
        "destination": "artifact.bin"
    });
    assert!(
        catalog
            .pin_attempt(
                catalog.revision(),
                &ToolName::parse(ARTIFACT_IMPORT_TOOL).expect("tool"),
                ActionId::new(),
                &input,
                vec![grant()],
                manager.configuration_sha256(),
                manager.isolation_profile_sha256(),
            )
            .is_err()
    );
}

#[test]
fn optional_destination_digest_is_omitted_not_nullable_in_model_contract() {
    let root = tempfile::tempdir().expect("root");
    let quarantine = root.path().join("quarantine");
    let candidate = root.path().join("candidate");
    fs::create_dir_all(quarantine.join("sha256")).expect("quarantine");
    fs::create_dir_all(&candidate).expect("candidate");
    let filesystem = NativeProjectFilesystem::open(&candidate, 1024, 100).expect("filesystem");
    let manager = ArtifactImportManager::open(
        ArtifactImportProfile {
            version: 1,
            quarantine_root: quarantine,
            maximum_import_bytes: 1024,
        },
        &filesystem,
    )
    .expect("manager");
    let registration =
        artifact_import_tool_registration(&identity(), &manager).expect("registration");
    let validator = local_ai_core::ToolSchemaValidator::compile(
        &registration.input_schema,
        ToolSchemaLimits::default(),
    )
    .expect("validator");
    let omitted = json!({
        "sha256": Sha256Digest::hash(b"object"),
        "expected_bytes": 6,
        "destination": "artifact.bin"
    });

    validator
        .validate(&omitted)
        .expect("omitted optional digest");
    let decoded: ArtifactImportRequest = serde_json::from_value(omitted).expect("request");
    assert_eq!(decoded.expected_destination_sha256, None);
    for invalid in [
        json!({
            "sha256": Sha256Digest::hash(b"object"),
            "expected_bytes": 6,
            "destination": "artifact.bin",
            "expected_destination_sha256": null
        }),
        json!({
            "sha256": Sha256Digest::hash(b"object"),
            "expected_bytes": 6,
            "destination": "artifact.bin",
            "expected_destination_sha256": "null"
        }),
    ] {
        assert!(validator.validate(&invalid).is_err());
    }
}
