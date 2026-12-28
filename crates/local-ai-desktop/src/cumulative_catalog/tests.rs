//! Retained metadata integrity tests, moved across the same production registry.
//! Registrations here are explicit fixtures, not executable-handler qualification.
use super::*;
use crate::cumulative_action_meta::controller_action_binding;
use local_ai_core::{EgressPolicy, Locality};
use local_ai_tools::{ToolDescriptor, ToolHealth, ToolResourceCost, ToolVersion, project_tool_registrations, ProjectToolIdentity, filesystem_tool_registrations, FilesystemToolIdentity, draft_tool_registrations, DraftToolIdentity, credential_tool_registrations, CredentialToolIdentity, research_tool_registrations, ResearchToolIdentity};
use serde_json::json;
use std::io::Write;
const NOW_MS: i64 = 1_788_836_400_000;

#[test]
fn native_catalog_metadata_retains_exact_receipt_contract_and_semantic_bytes() {
    // Explicit synthetic descriptors prove registry integrity only. They do
    // not pretend that a Windows executable or practical model is qualified.
    let policy = CumulativeToolCatalogPolicy::retained_stage5();
    let mut built = build_cumulative_tool_catalog(
        &policy,
        complete_families(&policy),
        NOW_MS,
        ToolSchemaLimits::default(),
    )
    .unwrap();
    built
        .bind_runtime_profile_evidence(Sha256Digest::hash(b"Synthetic native registry profile"))
        .unwrap();
    built.verify(&policy).unwrap();
    let contracts = built
        .receipt()
        .tools
        .iter()
        .map(|name| built.action_contract(name).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(contracts.len(), 50);
    if let Some(parent) = std::env::var_os("LOCAL_AI_NATIVE_CATALOG_EVIDENCE_ROOT") {
        let root = std::path::PathBuf::from(parent)
            .join(format!("native-catalog-{}", uuid::Uuid::now_v7()));
        local_ai_host::private_fs::create_directory(&root).unwrap();
        for (name, bytes) in [
            ("policy.json", serde_json::to_vec(&policy).unwrap()),
            ("registrations.json", serde_json::to_vec(&built.catalog().registrations()).unwrap()),
            ("receipt.json", serde_json::to_vec(built.receipt()).unwrap()),
            ("contracts.json", serde_json::to_vec(&contracts).unwrap()),
            ("readback.json", serde_json::to_vec(&json!({
                "scope":"catalog metadata component; synthetic descriptors, not executor/model/UI qualification",
                "execution_os":std::env::consts::OS,"core_families":12,"core_names":50,
                "semantic_sha256":built.semantic_integrity_sha256().unwrap(),
                "model_work_started":false,"installed_runtime_replaced":false,
            })).unwrap()),
        ] {
            let mut file = local_ai_host::private_fs::create_file(&root.join(name), false).unwrap();
            file.write_all(&bytes).unwrap();
            file.sync_all().unwrap();
        }
        println!("Native catalog metadata evidence: {}", root.display());
    }
}

#[test]
fn complete_retained_catalog_contains_every_exact_tool_once() {
    let policy = CumulativeToolCatalogPolicy::retained_stage5();
    let mut families = complete_families(&policy);
    families
        .iter_mut()
        .flat_map(|family| family.registrations.iter_mut())
        .find(|registration| registration.descriptor.name.as_str() == "process.run")
        .expect("process.run fixture")
        .descriptor
        .effects = vec![EffectClass::WorkspaceMutation, EffectClass::ProcessControl];
    let built =
        build_cumulative_tool_catalog(&policy, families, NOW_MS, ToolSchemaLimits::default())
            .expect("complete catalog");

    let required_inventory = policy.required_inventory().expect("required inventory");
    let required_tool_count = required_inventory.values().map(Vec::len).sum::<usize>();
    assert_eq!(built.receipt().tool_count, required_tool_count);
    assert_eq!(built.receipt().tools.len(), required_tool_count);
    assert_eq!(built.catalog().registrations().len(), required_tool_count);
    assert_eq!(built.receipt().family_tools, required_inventory);
    assert_eq!(built.receipt().catalog_revision, built.catalog().revision());
    assert_eq!(built.receipt().runtime_profile_evidence_sha256, None);
    assert_eq!(
        built
            .action_contract(&ToolName::parse("file.read").expect("file.read"))
            .expect("file.read contract")
            .effects,
        vec![EffectClass::ReadOnly]
    );
    assert_eq!(
        built
            .action_contract(&ToolName::parse("file.patch").expect("file.patch"))
            .expect("file.patch contract")
            .effects,
        vec![EffectClass::WorkspaceMutation]
    );
    assert_eq!(
        built
            .action_contract(&ToolName::parse("process.run").expect("process.run"))
            .expect("process.run contract")
            .effects,
        vec![EffectClass::WorkspaceMutation, EffectClass::ProcessControl]
    );
    let arguments_sha256 = Sha256Digest::hash(b"catalog-wide-action-binding");
    for name in &built.receipt().tools {
        let contract = built
            .action_contract(name)
            .expect("catalog action contract");
        let binding = controller_action_binding(name.as_str(), &contract.effects, arguments_sha256);
        assert_eq!(binding.tool, name.as_str());
        assert_eq!(binding.effects, contract.effects);
        assert_eq!(binding.arguments_sha256, arguments_sha256);
    }
    // Historical recommendation assertions remain in the compatibility-runner test.
}

#[test]
fn live_catalog_receipt_binds_runtime_profile_evidence() {
    let policy = CumulativeToolCatalogPolicy::retained_stage5();
    let mut built = build_cumulative_tool_catalog(
        &policy,
        complete_families(&policy),
        NOW_MS,
        ToolSchemaLimits::default(),
    )
    .expect("complete catalog");
    let previous_integrity = built.receipt().integrity_sha256;
    let runtime_profile = Sha256Digest::hash(b"exact-live-runtime-profile");

    built
        .bind_runtime_profile_evidence(runtime_profile)
        .expect("bind live runtime profile");

    assert_eq!(
        built.receipt().runtime_profile_evidence_sha256,
        Some(runtime_profile)
    );
    assert_ne!(built.receipt().integrity_sha256, previous_integrity);
    built.verify(&policy).expect("bound receipt integrity");
    assert!(matches!(
        built.bind_runtime_profile_evidence(super::zero_digest()),
        Err(CumulativeToolCatalogError::MissingRuntimeProfileEvidence)
    ));
}

#[test]
fn completed_turn_replay_preserves_contracts_across_runtime_reobservation() {
    let policy = CumulativeToolCatalogPolicy::retained_stage5();
    let mut original = build_cumulative_tool_catalog(
        &policy,
        complete_families(&policy),
        NOW_MS,
        ToolSchemaLimits::default(),
    )
    .unwrap();
    original
        .bind_runtime_profile_evidence(Sha256Digest::hash(b"old-runtime"))
        .unwrap();
    let refresh = |change: u8| {
        let mut families = complete_families(&policy);
        for registration in families
            .iter_mut()
            .flat_map(|family| &mut family.registrations)
        {
            registration.descriptor.health.checked_at_ms = NOW_MS + 1_000;
            if registration.descriptor.name.as_str() == "file.read" {
                match change {
                    1 => {
                        registration.input_schema = json!({"type":"object","properties":{"changed":{"type":"string"}},"additionalProperties":false})
                    }
                    2 => registration.descriptor.health.detail.push_str(" changed"),
                    3 => registration.descriptor.summary.push_str(" changed"),
                    _ => {}
                }
            }
        }
        let mut catalog = build_cumulative_tool_catalog(
            &policy,
            families,
            NOW_MS + 1_000,
            ToolSchemaLimits::default(),
        )
        .unwrap();
        catalog
            .bind_runtime_profile_evidence(Sha256Digest::hash(b"replacement-runtime"))
            .unwrap();
        catalog
    };
    let current = refresh(0);
    assert_ne!(
        original.receipt().integrity_sha256,
        current.receipt().integrity_sha256
    );
    assert_ne!(
        original.semantic_integrity_sha256().unwrap(),
        current.semantic_integrity_sha256().unwrap()
    );
    current
        .verify_completed_turn_contract(original.receipt())
        .unwrap();
    assert!(
        refresh(1)
            .verify_completed_turn_contract(original.receipt())
            .is_err(),
        "changed input schema must never replay an old response"
    );
    for change in 2..=3 {
        refresh(change)
            .verify_completed_turn_contract(original.receipt())
            .unwrap();
    }
    for field in 0..5 {
        let mut corrupt = original.receipt().clone();
        match field {
            0 => corrupt.policy_sha256 = Sha256Digest::hash(b"different policy"),
            1 => corrupt.catalog_revision += 1,
            2 => corrupt.tools.pop().map(|_| ()).unwrap(),
            3 => corrupt.capability_index.clear(),
            _ => corrupt.integrity_sha256 = Sha256Digest::hash(b"forged receipt"),
        }
        assert!(current.verify_completed_turn_contract(&corrupt).is_err());
    }
}

#[test]
fn every_retained_tool_resolves_to_one_exact_runtime_component() {
    fn component(label: &'static [u8]) -> CumulativeRuntimeComponentBinding {
        CumulativeRuntimeComponentBinding {
            configuration_sha256: Sha256Digest::hash(label),
            isolation_profile_sha256: Sha256Digest::hash(label),
        }
    }
    let bindings = CumulativeToolRuntimeBindings {
        artifact_download: component(b"artifact-download"),
        artifact_import: component(b"artifact-import"),
        browser: component(b"browser"),
        credentials: component(b"credentials"),
        drafts: component(b"drafts"),
        filesystem: component(b"filesystem"),
        mcp_documents: component(b"mcp-documents"),
        process_durable_jobs: component(b"process-durable-jobs"),
        process_immediate: component(b"process-immediate"),
        project: component(b"project"),
        public_research: component(b"public-research"),
        terminal_durable: component(b"terminal-durable"),
        workspace_git: component(b"workspace-git"),
    };
    let policy = CumulativeToolCatalogPolicy::retained_stage5();
    for family in REQUIRED_FAMILIES {
        for name in expected_names(*family, &policy) {
            let expected = match (family, name.as_str()) {
                (CumulativeToolFamily::ArtifactLifecycle, "artifact.download") => {
                    bindings.artifact_download
                }
                (CumulativeToolFamily::ArtifactLifecycle, "artifact.import") => {
                    bindings.artifact_import
                }
                (CumulativeToolFamily::BrowserSessions, _) => bindings.browser,
                (CumulativeToolFamily::CredentialVault, _) => bindings.credentials,
                (CumulativeToolFamily::Drafts, _) => bindings.drafts,
                (CumulativeToolFamily::Filesystem, _) => bindings.filesystem,
                (CumulativeToolFamily::McpDocuments, _) => bindings.mcp_documents,
                (CumulativeToolFamily::ProcessDurableJobs, _) => bindings.process_durable_jobs,
                (CumulativeToolFamily::ProcessImmediate, _) => bindings.process_immediate,
                (CumulativeToolFamily::ProjectIntelligence, _) => bindings.project,
                (CumulativeToolFamily::PublicResearch, _) => bindings.public_research,
                (CumulativeToolFamily::TerminalSessions, _) => bindings.terminal_durable,
                (CumulativeToolFamily::WorkspaceGit, _) => bindings.workspace_git,
                _ => panic!("unexpected retained tool family mapping"),
            };
            assert_eq!(bindings.for_tool(&name), Some(expected), "{name}");
        }
    }
    assert_eq!(
        bindings.for_tool(&ToolName::parse("unaccepted.tool").unwrap()),
        None
    );
}

#[test]
fn missing_family_is_rejected_before_catalog_creation() {
    let policy = CumulativeToolCatalogPolicy::retained_stage5();
    let mut families = complete_families(&policy);
    families.retain(|family| family.family != CumulativeToolFamily::PublicResearch);

    let error =
        build_cumulative_tool_catalog(&policy, families, NOW_MS, ToolSchemaLimits::default())
            .err()
            .expect("missing family must fail");
    assert!(matches!(
        error,
        CumulativeToolCatalogError::MissingFamily(CumulativeToolFamily::PublicResearch)
    ));
}

#[test]
fn narrowed_or_substituted_family_is_rejected() {
    let policy = CumulativeToolCatalogPolicy::retained_stage5();
    let mut families = complete_families(&policy);
    let filesystem = families
        .iter_mut()
        .find(|family| family.family == CumulativeToolFamily::Filesystem)
        .expect("filesystem family");
    filesystem.registrations.pop();
    filesystem
        .registrations
        .push(registration(ToolName::parse("file.unaccepted").unwrap()));

    let error =
        build_cumulative_tool_catalog(&policy, families, NOW_MS, ToolSchemaLimits::default())
            .err()
            .expect("substitution must fail");
    assert!(matches!(
        error,
        CumulativeToolCatalogError::ToolSetMismatch {
            family: CumulativeToolFamily::Filesystem,
            ..
        }
    ));
}

#[test]
fn changed_mcp_snapshot_or_policy_is_rejected() {
    let mut policy = CumulativeToolCatalogPolicy::retained_stage5();
    policy.mcp_document_tools.pop();
    let error = build_cumulative_tool_catalog(
        &policy,
        complete_families(&CumulativeToolCatalogPolicy::retained_stage5()),
        NOW_MS,
        ToolSchemaLimits::default(),
    )
    .err()
    .expect("changed policy must fail");
    assert!(matches!(error, CumulativeToolCatalogError::PolicyMismatch));
}

#[test]
fn stale_or_unqualified_runtime_is_rejected() {
    let policy = CumulativeToolCatalogPolicy::retained_stage5();
    let mut families = complete_families(&policy);
    let research = families
        .iter_mut()
        .find(|family| family.family == CumulativeToolFamily::PublicResearch)
        .expect("research family");
    research.registrations[0].descriptor.health.checked_at_ms =
        NOW_MS - policy.maximum_health_age_ms - 1;
    assert!(matches!(
        build_cumulative_tool_catalog(&policy, families, NOW_MS, ToolSchemaLimits::default(),)
            .err()
            .expect("stale tool must fail"),
        CumulativeToolCatalogError::StaleHealth(_)
    ));

    let mut families = complete_families(&policy);
    families[0].registrations[0].descriptor.qualification = QualificationState::Candidate;
    families[0].registrations[0]
        .descriptor
        .qualification_evidence_sha256 = None;
    assert!(matches!(
        build_cumulative_tool_catalog(&policy, families, NOW_MS, ToolSchemaLimits::default(),)
            .err()
            .expect("candidate tool must fail"),
        CumulativeToolCatalogError::ToolNotQualified(_)
    ));
}

fn complete_families(
    policy: &CumulativeToolCatalogPolicy,
) -> Vec<CumulativeToolFamilyRegistration> {
    REQUIRED_FAMILIES
        .iter()
        .map(|family| CumulativeToolFamilyRegistration {
            family: *family,
            registrations: expected_names(*family, policy)
                .into_iter()
                .map(registration)
                .collect(),
        })
        .collect()
}

fn registration(name: ToolName) -> ToolRegistration {
    let effects = if matches!(name.as_str(), "file.edit" | "file.patch" | "file.replace") {
        vec![EffectClass::WorkspaceMutation]
    } else {
        vec![EffectClass::ReadOnly]
    };
    ToolRegistration {
        descriptor: ToolDescriptor {
            name,
            version: ToolVersion::parse("1.0.0").unwrap(),
            title: "Qualified fixture".into(),
            summary: "Qualified fixture for the exact cumulative catalog inventory.".into(),
            keywords: vec!["fixture".into()],
            effects,
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline,
            required_capabilities: vec![CapabilityName::parse("fixture.use").unwrap()],
            resource_cost: ToolResourceCost::default(),
            adapter_revision: "fixture-v1".into(),
            adapter_sha256: Sha256Digest::hash(b"fixture-adapter"),
            runtime_sha256: Some(Sha256Digest::hash(b"fixture-runtime")),
            health: ToolHealth {
                state: ToolHealthState::Available,
                checked_at_ms: NOW_MS,
                detail: "fixture runtime checked".into(),
            },
            qualification: QualificationState::Qualified,
            qualification_evidence_sha256: Some(Sha256Digest::hash(b"fixture evidence")),
        },
        input_schema: json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {},
            "additionalProperties": false
        }),
        output_schema: Some(json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {},
            "additionalProperties": false
        })),
    }
}

pub(crate) fn full_catalog_stress_fixture() -> CumulativeToolCatalog {
    let policy = CumulativeToolCatalogPolicy::retained_stage5();
    build_cumulative_tool_catalog(
        &policy,
        semantic_broker_families(&policy),
        1_788_836_400_000,
        local_ai_core::ToolSchemaLimits::default(),
    )
    .unwrap()
}


    pub(super) fn semantic_broker_families(
        policy: &CumulativeToolCatalogPolicy,
    ) -> Vec<CumulativeToolFamilyRegistration> {
        let version = ToolVersion::parse("1.0.0").expect("semantic fixture version");
        let evidence = Some(Sha256Digest::hash(b"semantic broker qualification"));
        let health = ToolHealth {
            state: ToolHealthState::Available,
            checked_at_ms: NOW_MS,
            detail: "semantic broker fixture available".into(),
        };
        let mut families = complete_families(policy);
        let replacements = [
            (
                CumulativeToolFamily::ProjectIntelligence,
                project_tool_registrations(&ProjectToolIdentity {
                    version: version.clone(),
                    adapter_revision: "semantic-project-v1".into(),
                    adapter_sha256: Sha256Digest::hash(b"semantic project adapter"),
                    qualification: QualificationState::Qualified,
                    qualification_evidence_sha256: evidence,
                    health: health.clone(),
                })
                .expect("project semantic registrations"),
            ),
            (
                CumulativeToolFamily::Filesystem,
                filesystem_tool_registrations(&FilesystemToolIdentity {
                    version: version.clone(),
                    adapter_revision: "semantic-filesystem-v1".into(),
                    adapter_sha256: Sha256Digest::hash(b"semantic filesystem adapter"),
                    qualification: QualificationState::Qualified,
                    qualification_evidence_sha256: evidence,
                    health: health.clone(),
                })
                .expect("filesystem semantic registrations"),
            ),
            (
                CumulativeToolFamily::Drafts,
                draft_tool_registrations(&DraftToolIdentity {
                    version: version.clone(),
                    adapter_revision: "semantic-draft-v1".into(),
                    adapter_sha256: Sha256Digest::hash(b"semantic draft adapter"),
                    qualification: QualificationState::Qualified,
                    qualification_evidence_sha256: evidence,
                    health: health.clone(),
                })
                .expect("draft semantic registrations"),
            ),
            (
                CumulativeToolFamily::CredentialVault,
                credential_tool_registrations(&CredentialToolIdentity {
                    version: version.clone(),
                    adapter_revision: "semantic-credential-v1".into(),
                    adapter_sha256: Sha256Digest::hash(b"semantic credential adapter"),
                    qualification: QualificationState::Qualified,
                    qualification_evidence_sha256: evidence,
                    health: health.clone(),
                })
                .expect("credential semantic registrations"),
            ),
            (
                CumulativeToolFamily::PublicResearch,
                research_tool_registrations(&ResearchToolIdentity {
                    workflow: local_ai_tools::ResearchWorkflowMode::default(),
                    version,
                    adapter_revision: "semantic-research-v1".into(),
                    adapter_sha256: Sha256Digest::hash(b"semantic research adapter"),
                    qualification: QualificationState::Qualified,
                    qualification_evidence_sha256: evidence,
                    health,
                })
                .expect("research semantic registrations"),
            ),
        ];
        for (family, registrations) in replacements {
            families
                .iter_mut()
                .find(|entry| entry.family == family)
                .expect("required semantic family")
                .registrations = registrations;
        }
        families
    }
