use local_ai_core::{CapabilityName, EgressPolicy, Locality, Sha256Digest, ToolSchemaLimits};
use local_ai_tools::{
    EffectClass, QualificationState, ToolCatalog, ToolDescriptor, ToolHealth, ToolHealthState,
    ToolName, ToolRegistration, ToolResourceCost, ToolSearchRequest, ToolVersion,
};
use serde_json::json;
use std::time::Instant;

const DOMAINS: [&str; 20] = [
    "archive",
    "browser",
    "database",
    "document",
    "firmware",
    "graphics",
    "ledger",
    "mailbox",
    "network",
    "package",
    "process",
    "project",
    "repository",
    "research",
    "spreadsheet",
    "storage",
    "telemetry",
    "terminal",
    "timeline",
    "workspace",
];
const DOMAIN_ALIASES: [&str; 20] = [
    "bundle",
    "webpage",
    "datastore",
    "textfile",
    "fpga",
    "render",
    "journal",
    "inbox",
    "socket",
    "dependency",
    "command",
    "codebase",
    "sourcecontrol",
    "evidence",
    "workbook",
    "disk",
    "metrics",
    "shell",
    "chronology",
    "checkout",
];
const OPERATIONS: [&str; 10] = [
    "analyze", "build", "compare", "discover", "export", "inspect", "repair", "search", "validate",
    "verify",
];
const OPERATION_ALIASES: [&str; 10] = [
    "diagnose", "compile", "diff", "locate", "emit", "examine", "fix", "find", "check", "prove",
];
const MODES: [&str; 5] = ["batch", "forensic", "incremental", "live", "replay"];
const MODE_ALIASES: [&str; 5] = ["bulk", "evidentiary", "delta", "realtime", "reproduce"];

fn registration(index: usize, domain: &str, operation: &str, mode: &str) -> ToolRegistration {
    let domain_alias = DOMAIN_ALIASES[DOMAINS
        .iter()
        .position(|candidate| candidate == &domain)
        .expect("known domain")];
    let operation_alias = OPERATION_ALIASES[OPERATIONS
        .iter()
        .position(|candidate| candidate == &operation)
        .expect("known operation")];
    let mode_alias = MODE_ALIASES[MODES
        .iter()
        .position(|candidate| candidate == &mode)
        .expect("known mode")];
    let name = format!("stress.{domain}.{operation}.{mode}.{index:04}");
    ToolRegistration {
        descriptor: ToolDescriptor {
            name: ToolName::parse(name).expect("synthetic tool name"),
            version: ToolVersion::parse("1.0.0").expect("tool version"),
            title: format!("{operation} {domain} in {mode} mode"),
            summary: format!(
                "A qualified scale fixture for {mode} {operation} operations over {domain} data."
            ),
            keywords: vec![
                domain.into(),
                operation.into(),
                mode.into(),
                domain_alias.into(),
                operation_alias.into(),
                mode_alias.into(),
                "catalog-scale".into(),
            ],
            effects: vec![EffectClass::ReadOnly],
            locality: Locality::SameProcess,
            egress_policy: EgressPolicy::Offline,
            required_capabilities: vec![
                CapabilityName::parse(format!("stress.{domain}")).expect("synthetic capability"),
            ],
            resource_cost: ToolResourceCost {
                expected_memory_mib: Some(1),
                expected_duration_ms: Some(10),
                supports_background: false,
            },
            adapter_revision: "catalog-scale-v1".into(),
            adapter_sha256: Sha256Digest::hash(
                format!("catalog-scale-adapter-{domain}-{operation}-{mode}").as_bytes(),
            ),
            runtime_sha256: None,
            health: ToolHealth {
                state: ToolHealthState::Available,
                checked_at_ms: 1,
                detail: "deterministic scale fixture available".into(),
            },
            qualification: QualificationState::Qualified,
            qualification_evidence_sha256: Some(Sha256Digest::hash(
                format!("catalog-scale-qualification-{index}").as_bytes(),
            )),
        },
        input_schema: json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {
                "resource": {"type": "string", "minLength": 1, "maxLength": 256},
                "options": {
                    "type": "object",
                    "additionalProperties": {"type": "string", "maxLength": 64}
                }
            },
            "required": ["resource"],
            "additionalProperties": false
        }),
        output_schema: Some(json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {
                "status": {"enum": ["passed", "failed"]},
                "receipt": {"type": "string", "minLength": 1}
            },
            "required": ["status", "receipt"],
            "additionalProperties": false
        })),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn thousand_tool_catalog_preserves_exact_recall_and_defers_schemas() {
    let started = Instant::now();
    let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
    let mut expected = Vec::with_capacity(1_000);

    for domain in DOMAINS {
        for operation in OPERATIONS {
            for mode in MODES {
                let index = expected.len();
                let registration = registration(index, domain, operation, mode);
                let name = registration.descriptor.name.clone();
                catalog
                    .register(registration)
                    .expect("register one of 1,000 scale tools");
                expected.push((
                    name,
                    domain,
                    operation,
                    mode,
                    DOMAIN_ALIASES[DOMAINS.iter().position(|value| value == &domain).unwrap()],
                    OPERATION_ALIASES[OPERATIONS
                        .iter()
                        .position(|value| value == &operation)
                        .unwrap()],
                    MODE_ALIASES[MODES.iter().position(|value| value == &mode).unwrap()],
                ));
            }
        }
    }

    assert_eq!(catalog.registrations().len(), 1_000);
    assert_eq!(catalog.revision(), 1_000);

    let mut direct_recall_at_1 = 0_usize;
    let mut direct_recall_at_5 = 0_usize;
    let mut alias_recall_at_1 = 0_usize;
    let mut exact_name_recall_at_1 = 0_usize;
    let mut largest_compact_result_bytes = 0_usize;
    let mut slowest_query_micros = 0_u128;
    for (expected_name, domain, operation, mode, domain_alias, operation_alias, mode_alias) in
        &expected
    {
        let query_started = Instant::now();
        let result = catalog
            .search(&ToolSearchRequest {
                query: format!("{operation} {domain} using {mode} mode"),
                required_capabilities: vec![],
                max_results: 5,
            })
            .expect("search the 1,000-tool catalog");
        slowest_query_micros = slowest_query_micros.max(query_started.elapsed().as_micros());

        direct_recall_at_1 += usize::from(
            result
                .matches
                .first()
                .is_some_and(|found| found.tool.descriptor.name == *expected_name),
        );
        direct_recall_at_5 += usize::from(
            result
                .matches
                .iter()
                .any(|found| found.tool.descriptor.name == *expected_name),
        );

        let encoded = serde_json::to_vec(&result).expect("serialize compact search result");
        largest_compact_result_bytes = largest_compact_result_bytes.max(encoded.len());
        let encoded = String::from_utf8(encoded).expect("JSON is UTF-8");
        assert!(!encoded.contains("\"input_schema\":"));
        assert!(!encoded.contains("\"output_schema\":"));
        assert!(!encoded.contains("\"$schema\":"));
        assert!(!encoded.contains("properties"));

        let query_started = Instant::now();
        let alias_result = catalog
            .search(&ToolSearchRequest {
                query: format!(
                    "Please {operation_alias} the {domain_alias} in {mode_alias} workflow safely"
                ),
                required_capabilities: vec![],
                max_results: 5,
            })
            .expect("search by natural-language aliases");
        slowest_query_micros = slowest_query_micros.max(query_started.elapsed().as_micros());
        alias_recall_at_1 += usize::from(
            alias_result
                .matches
                .first()
                .is_some_and(|found| found.tool.descriptor.name == *expected_name),
        );

        let query_started = Instant::now();
        let exact_result = catalog
            .search(&ToolSearchRequest {
                query: expected_name.to_string(),
                required_capabilities: vec![],
                max_results: 1,
            })
            .expect("search by remembered exact name");
        slowest_query_micros = slowest_query_micros.max(query_started.elapsed().as_micros());
        exact_name_recall_at_1 += usize::from(
            exact_result
                .matches
                .first()
                .is_some_and(|found| found.tool.descriptor.name == *expected_name),
        );
    }

    assert_eq!(direct_recall_at_1, expected.len());
    assert_eq!(direct_recall_at_5, expected.len());
    assert_eq!(alias_recall_at_1, expected.len());
    assert_eq!(exact_name_recall_at_1, expected.len());
    assert!(
        largest_compact_result_bytes <= 32 * 1_024,
        "compact top-five discovery result grew to {largest_compact_result_bytes} bytes"
    );

    let missing_capability = catalog
        .search(&ToolSearchRequest {
            query: "verify firmware using forensic mode".into(),
            required_capabilities: vec![
                CapabilityName::parse("stress.not-installed").expect("missing capability"),
            ],
            max_results: 5,
        })
        .expect("missing-capability search remains valid");
    assert!(missing_capability.matches.is_empty());

    let elapsed = started.elapsed();
    eprintln!(
        "catalog_scale tools=1000 queries={} direct_recall_at_1={direct_recall_at_1} direct_recall_at_5={direct_recall_at_5} alias_recall_at_1={alias_recall_at_1} exact_name_recall_at_1={exact_name_recall_at_1} max_result_bytes={largest_compact_result_bytes} slowest_query_us={slowest_query_micros} elapsed_ms={}",
        expected.len() * 3,
        elapsed.as_millis()
    );
}
