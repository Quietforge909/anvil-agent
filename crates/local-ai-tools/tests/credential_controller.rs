use local_ai_controller::{ActionProposal, ActionStatus, Controller, SettledAction};
use local_ai_core::{
    ActionId, CapabilityGrant, CapabilityName, CapabilitySet, CorrelationId, CredentialId,
    EgressPolicy, GrantBudget, IdempotencyKey, Locality, ProducerIdentity, ResourceId,
    ResourceScope, RetrySafety, SessionId, Sha256Digest, ToolSchemaLimits,
};
use local_ai_store::{EvidenceStore, Ledger};
use local_ai_tools::{
    CREDENTIAL_GENERATE_TOOL, CREDENTIAL_HANDLE_ISSUE_TOOL, CREDENTIAL_HANDLE_REVOKE_TOOL,
    CREDENTIAL_LIST_TOOL, CREDENTIAL_REVOKE_TOOL, CredentialGenerateReceipt,
    CredentialToolExecutor, CredentialToolIdentity, QualificationState, ToolCatalog, ToolHealth,
    ToolHealthState, ToolName, ToolSearchRequest, ToolVersion, credential_tool_registrations,
};
use local_ai_vault::{CredentialHandle, CredentialVault, VaultError, VaultMasterKey};
use serde_json::{Value, json};
use std::{fs, path::Path};

const CONFIGURATION: &[u8] = b"credential fixture configuration";
const ISOLATION: &[u8] = b"credential fixture isolation";

fn grant(name: &str) -> CapabilityGrant {
    CapabilityGrant {
        name: CapabilityName::parse(name).expect("capability"),
        scope: ResourceScope::Exact(
            ResourceId::parse("vault:owner/credentials").expect("resource"),
        ),
        budget: GrantBudget {
            max_calls: Some(20),
            max_bytes: Some(1024 * 1024),
            expires_at_ms: Some(100_000),
        },
    }
}

fn catalog() -> ToolCatalog {
    let identity = CredentialToolIdentity {
        version: ToolVersion::parse("2.0.0").expect("version"),
        adapter_revision: "rust-encrypted-credential-tools-v2".into(),
        adapter_sha256: Sha256Digest::hash(b"credential tool fixture"),
        qualification: QualificationState::Qualified,
        qualification_evidence_sha256: Some(Sha256Digest::hash(b"fixture qualification")),
        health: ToolHealth {
            state: ToolHealthState::Available,
            checked_at_ms: 100,
            detail: "fixture available".into(),
        },
    };
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    for registration in credential_tool_registrations(&identity).expect("registrations") {
        catalog.register(registration).expect("register");
    }
    catalog
}

fn run(
    controller: &mut Controller,
    catalog: &ToolCatalog,
    vault: &mut CredentialVault,
    evidence: &EvidenceStore,
    tool: &str,
    input: Value,
    now_ms: i64,
) -> SettledAction {
    let action_id = ActionId::new();
    let required_grant = grant(tool);
    let search = catalog
        .search(&ToolSearchRequest {
            query: tool.into(),
            required_capabilities: vec![required_grant.name.clone()],
            max_results: 5,
        })
        .expect("search");
    let attempt = catalog
        .pin_attempt(
            search.catalog_revision,
            &ToolName::parse(tool).expect("tool"),
            action_id,
            &input,
            vec![required_grant.clone()],
            Sha256Digest::hash(CONFIGURATION),
            Sha256Digest::hash(ISOLATION),
        )
        .expect("pin");
    let proposal = ActionProposal {
        action_id,
        session_id: SessionId::new(),
        correlation_id: CorrelationId::new(),
        idempotency_key: IdempotencyKey::new(),
        retry_safety: RetrySafety::RequiresReconciliation,
        action_kind: tool.into(),
        required_grant,
        input,
    };
    let mut executor = CredentialToolExecutor::new(
        vault,
        evidence,
        catalog,
        attempt,
        Sha256Digest::hash(CONFIGURATION),
        Sha256Digest::hash(ISOLATION),
        now_ms,
    );
    controller
        .run(&proposal, &mut executor, now_ms)
        .expect("settled credential action")
}

fn tree_contains(path: &Path, needle: &[u8]) -> bool {
    fs::read_dir(path).expect("directory").any(|entry| {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            tree_contains(&path, needle)
        } else {
            fs::read(path)
                .is_ok_and(|bytes| bytes.windows(needle.len()).any(|window| window == needle))
        }
    })
}

#[test]
#[allow(clippy::too_many_lines)]
fn model_facing_tools_generate_use_list_and_revoke_without_returning_secret_bytes() {
    let state = tempfile::tempdir().expect("state");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let mut vault = CredentialVault::create_with_key(
        state.path().join("credentials.sqlite3"),
        VaultMasterKey::from_bytes([0x61; 32]),
    )
    .expect("vault");
    let catalog = catalog();
    let grants = [
        CREDENTIAL_GENERATE_TOOL,
        CREDENTIAL_LIST_TOOL,
        CREDENTIAL_HANDLE_ISSUE_TOOL,
        CREDENTIAL_REVOKE_TOOL,
        CREDENTIAL_HANDLE_REVOKE_TOOL,
    ]
    .into_iter()
    .map(grant);
    let mut controller = Controller::new(
        Ledger::open(state.path().join("ledger.sqlite3"), 1).expect("ledger"),
        CapabilitySet::new(grants),
        ProducerIdentity {
            adapter: "credential-controller-fixture".into(),
            implementation_version: "1".into(),
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::Offline,
        },
    );

    let generated = run(
        &mut controller,
        &catalog,
        &mut vault,
        &evidence,
        CREDENTIAL_GENERATE_TOOL,
        json!({
            "service": "example.com",
            "purpose": "owner account",
            "known_utf8_fields": {
                "username": "owner@example.invalid"
            },
            "generated_password_fields": {
                "password": {
                    "length": 32,
                    "lowercase": true,
                    "uppercase": true,
                    "digits": true,
                    "symbols": "!@"
                }
            }
        }),
        1_000,
    );
    assert_eq!(generated.observation.status, ActionStatus::Passed);
    let generated_receipt =
        serde_json::from_value::<CredentialGenerateReceipt>(generated.observation.output.clone())
            .expect("generated receipt");
    assert_eq!(generated_receipt.generated_fields, ["password"]);
    assert_eq!(generated_receipt.field_names, ["password", "username"]);

    let listed = run(
        &mut controller,
        &catalog,
        &mut vault,
        &evidence,
        CREDENTIAL_LIST_TOOL,
        json!({"include_revoked": false}),
        1_100,
    );
    assert_eq!(
        listed.observation.output["credentials"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );

    let issued = run(
        &mut controller,
        &catalog,
        &mut vault,
        &evidence,
        CREDENTIAL_HANDLE_ISSUE_TOOL,
        json!({
            "credential_id": generated_receipt.credential.credential_id,
            "adapter": "browser.playwright",
            "operation": "account.create",
            "lifetime_ms": 10_000,
            "maximum_resolutions": 3
        }),
        1_200,
    );
    let handle =
        serde_json::from_value::<CredentialHandle>(issued.observation.output).expect("handle");
    let username = vault
        .resolve_field(
            handle.handle_id,
            "browser.playwright",
            "account.create",
            "username",
            1_250,
        )
        .expect("username");
    assert_eq!(username.expose(), b"owner@example.invalid");
    let password = vault
        .resolve_field(
            handle.handle_id,
            "browser.playwright",
            "account.create",
            "password",
            1_251,
        )
        .expect("password")
        .expose()
        .to_vec();
    assert_eq!(password.len(), 32);
    assert!(!tree_contains(&state.path().join("evidence"), &password));
    assert!(
        !serde_json::to_vec(&generated.observation.output)
            .expect("output")
            .windows(password.len())
            .any(|window| window == password)
    );

    let revoked_handle = run(
        &mut controller,
        &catalog,
        &mut vault,
        &evidence,
        CREDENTIAL_HANDLE_REVOKE_TOOL,
        json!({"handle_id": handle.handle_id}),
        1_300,
    );
    assert_eq!(revoked_handle.observation.status, ActionStatus::Passed);
    assert!(matches!(
        vault.resolve_field(
            handle.handle_id,
            "browser.playwright",
            "account.create",
            "password",
            1_301
        ),
        Err(VaultError::HandleNotFound)
    ));

    let revoked = run(
        &mut controller,
        &catalog,
        &mut vault,
        &evidence,
        CREDENTIAL_REVOKE_TOOL,
        json!({
            "credential_id": generated_receipt.credential.credential_id,
            "expected_version": generated_receipt.credential.version
        }),
        1_400,
    );
    assert_eq!(revoked.observation.status, ActionStatus::Passed);

    let refused = run(
        &mut controller,
        &catalog,
        &mut vault,
        &evidence,
        CREDENTIAL_HANDLE_ISSUE_TOOL,
        json!({
            "credential_id": generated_receipt.credential.credential_id,
            "adapter": "browser.playwright",
            "operation": "account.login",
            "lifetime_ms": 10_000,
            "maximum_resolutions": 1
        }),
        1_500,
    );
    assert_eq!(refused.observation.status, ActionStatus::Failed);
    assert_eq!(
        refused.observation.output["error_code"],
        "credential_revoked"
    );
}

#[test]
fn catalog_schema_rejects_undersized_generated_password_before_execution() {
    let catalog = catalog();
    let input = json!({
        "service": "example.com",
        "purpose": "owner account",
        "known_utf8_fields": {},
        "generated_password_fields": {
            "password": {
                "length": 7,
                "lowercase": true,
                "uppercase": true,
                "digits": true,
                "symbols": null
            }
        }
    });
    let result = catalog.pin_attempt(
        catalog.revision(),
        &ToolName::parse(CREDENTIAL_GENERATE_TOOL).expect("tool"),
        ActionId::new(),
        &input,
        vec![grant(CREDENTIAL_GENERATE_TOOL)],
        Sha256Digest::hash(CONFIGURATION),
        Sha256Digest::hash(ISOLATION),
    );
    assert!(result.is_err());
}

#[test]
fn generation_v2_schema_separates_known_values_from_generated_password_recipes() {
    let catalog = catalog();
    let definition = catalog
        .tool_definition(
            catalog.revision(),
            &ToolName::parse(CREDENTIAL_GENERATE_TOOL).expect("tool"),
        )
        .expect("definition");
    let properties = definition.input_schema["properties"]
        .as_object()
        .expect("properties");
    assert!(properties.contains_key("known_utf8_fields"));
    assert!(properties.contains_key("generated_password_fields"));
    assert!(!properties.contains_key("fields"));
    let schema_text = serde_json::to_string(&definition.input_schema).expect("schema");
    assert!(!schema_text.contains("CredentialFieldSource"));
    assert!(!schema_text.contains("\"source\""));
}

#[test]
fn catalog_search_normalizes_inflected_outcome_terms() {
    let catalog = catalog();
    let result = catalog
        .search(&ToolSearchRequest {
            query: "credential generation and management".into(),
            required_capabilities: Vec::new(),
            max_results: 1,
        })
        .expect("search");
    assert_eq!(result.matches.len(), 1);
    assert_eq!(
        result.matches[0].tool.descriptor.name.as_str(),
        CREDENTIAL_GENERATE_TOOL
    );
}

#[test]
fn catalog_search_prefers_exact_name_terms_over_a_more_specific_sibling() {
    let catalog = catalog();
    let result = catalog
        .search(&ToolSearchRequest {
            query: "revoke credential".into(),
            required_capabilities: Vec::new(),
            max_results: 1,
        })
        .expect("search");
    assert_eq!(result.matches.len(), 1);
    assert_eq!(
        result.matches[0].tool.descriptor.name.as_str(),
        CREDENTIAL_REVOKE_TOOL
    );
}

#[test]
fn unknown_credential_id_is_a_settled_failure_not_false_success() {
    let state = tempfile::tempdir().expect("state");
    let evidence = EvidenceStore::open(state.path().join("evidence")).expect("evidence");
    let mut vault = CredentialVault::create_with_key(
        state.path().join("credentials.sqlite3"),
        VaultMasterKey::from_bytes([0x62; 32]),
    )
    .expect("vault");
    let catalog = catalog();
    let mut controller = Controller::new(
        Ledger::open(state.path().join("ledger.sqlite3"), 1).expect("ledger"),
        CapabilitySet::new([grant(CREDENTIAL_HANDLE_ISSUE_TOOL)]),
        ProducerIdentity {
            adapter: "credential-controller-fixture".into(),
            implementation_version: "1".into(),
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::Offline,
        },
    );
    let settled = run(
        &mut controller,
        &catalog,
        &mut vault,
        &evidence,
        CREDENTIAL_HANDLE_ISSUE_TOOL,
        json!({
            "credential_id": CredentialId::new(),
            "adapter": "browser.playwright",
            "operation": "account.login",
            "lifetime_ms": 1_000,
            "maximum_resolutions": 1
        }),
        1_000,
    );
    assert_eq!(settled.observation.status, ActionStatus::Failed);
    assert_eq!(
        settled.observation.output["error_code"],
        "credential_not_found"
    );
}
