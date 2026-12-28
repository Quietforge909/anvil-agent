use local_ai_controller::{
    CodingAuditFindingCategory, CodingAuditFindingProposal, CodingAuditFindingReviewProposal,
    CodingAuditFindingSeverity, CodingAuditLanguage, CodingAuditSlice, CodingAuditSliceReview,
    CodingAuditSliceReviewProposal, CodingAuditSourceFile, CodingSlicedAuditConfig,
    CodingSlicedAuditError, CodingSlicedAuditReconciliation,
    CodingSlicedAuditReconciliationProposal, CodingSlicedAuditSession,
    CodingSlicedAuditSessionStatus, CodingSlicedAuditSource, build_sliced_audit_manifest,
};
use local_ai_core::{MessageId, Sha256Digest};
use serde_json::json;
use std::collections::BTreeSet;
use std::fmt::Write as _;

fn source_file(path: &str, before: &str, after: &str) -> CodingAuditSourceFile {
    CodingAuditSourceFile {
        path: path.to_owned(),
        prior_path: None,
        before_content: Some(before.to_owned()),
        after_content: Some(after.to_owned()),
        before_sha256: Some(Sha256Digest::hash(before.as_bytes())),
        after_sha256: Some(Sha256Digest::hash(after.as_bytes())),
        before_bytes: Some(u64::try_from(before.len()).expect("before length")),
        after_bytes: Some(u64::try_from(after.len()).expect("after length")),
        before_mode: Some(0o100_644),
        after_mode: Some(0o100_644),
        binary: false,
        generated: false,
    }
}

fn source(files: Vec<CodingAuditSourceFile>) -> CodingSlicedAuditSource {
    let candidate_bytes = serde_json::to_vec(&files).expect("source files serialize");
    CodingSlicedAuditSource::new(
        Sha256Digest::hash(&candidate_bytes),
        Sha256Digest::hash(b"sliced-audit-test-base"),
        true,
        files,
    )
}

fn manifest(
    source: &CodingSlicedAuditSource,
    config: CodingSlicedAuditConfig,
) -> local_ai_controller::CodingSlicedAuditManifest {
    build_sliced_audit_manifest(
        source,
        &json!({"requirement": "entry returns helper plus one"}),
        &json!({"cargo_check": true}),
        &json!([]),
        config,
    )
    .expect("manifest")
}

fn separate_small_units_config() -> CodingSlicedAuditConfig {
    CodingSlicedAuditConfig {
        max_slice_source_bytes: 54,
        ..CodingSlicedAuditConfig::default()
    }
}

fn core_span(slice: &CodingAuditSlice) -> Sha256Digest {
    slice
        .after_span
        .as_ref()
        .or(slice.before_span.as_ref())
        .expect("core span")
        .span_id
}

fn review(
    audit_id: MessageId,
    candidate: Sha256Digest,
    slice: &CodingAuditSlice,
    previous_note: Sha256Digest,
    note: &str,
    findings: Vec<CodingAuditFindingProposal>,
) -> CodingAuditSliceReview {
    CodingAuditSliceReview {
        schema_version: 1,
        audit_id,
        candidate_revision_sha256: candidate,
        slice_id: slice.slice_id,
        previous_logic_note_sha256: previous_note,
        observed_span_ids: vec![core_span(slice)],
        logic_note: note.to_owned(),
        unresolved_context: Vec::new(),
        findings,
    }
}

#[test]
fn rust_manifest_uses_semantic_units_overlap_and_direct_dependency_context() {
    let rust = r"fn helper(value: i32) -> i32 {
    value * 2
}

fn entry(value: i32) -> i32 {
    helper(value) + 1
}
";
    let source = source(vec![source_file("src/lib.rs", "", rust)]);
    let manifest = manifest(&source, separate_small_units_config());

    assert_eq!(manifest.changed_path_count, 1);
    assert_eq!(manifest.slices.len(), 2);
    assert!(manifest.slices[0].successor_slice_id.is_some());
    assert!(manifest.slices[1].predecessor_slice_id.is_some());
    assert!(!manifest.slices[0].overlaps.is_empty());
    assert!(!manifest.slices[1].overlaps.is_empty());
    let entry = manifest
        .slices
        .iter()
        .find(|slice| slice.semantic_symbol_path.ends_with("::entry"))
        .expect("entry slice");
    let helper = manifest
        .slices
        .iter()
        .find(|slice| slice.semantic_symbol_path.ends_with("::helper"))
        .expect("helper slice");
    assert!(
        entry
            .dependencies
            .iter()
            .any(|dependency| dependency.target_slice_id == Some(helper.slice_id))
    );
    let encoded = serde_json::to_vec(&manifest).expect("manifest serializes");
    let decoded = serde_json::from_slice(&encoded).expect("manifest decodes");
    assert_eq!(manifest, decoded);
}

#[test]
fn adjacent_semantic_units_pack_to_the_byte_budget_and_keep_cross_batch_dependencies() {
    let mut rust = String::new();
    for index in 0..80 {
        writeln!(rust, "fn function_{index:03}() -> usize {{ {index} }}")
            .expect("write packed source fixture");
    }
    rust.push_str("fn entry() -> usize { function_000() }\n");
    let source = source(vec![source_file("src/lib.rs", "", &rust)]);
    let config = CodingSlicedAuditConfig {
        max_slice_source_bytes: 512,
        ..CodingSlicedAuditConfig::default()
    };
    let manifest = manifest(&source, config);

    assert!(manifest.slices.len() > 1);
    assert!(manifest.slices.len() < 20);
    assert!(
        manifest
            .slices
            .iter()
            .all(|slice| slice.after_content.len() <= config.max_slice_source_bytes)
    );
    for index in 0..80 {
        let declaration = format!("fn function_{index:03}");
        assert!(
            manifest
                .slices
                .iter()
                .any(|slice| slice.after_content.contains(&declaration))
        );
    }
    let entry = manifest
        .slices
        .iter()
        .find(|slice| slice.after_content.contains("fn entry()"))
        .expect("entry batch");
    let helper = manifest
        .slices
        .iter()
        .find(|slice| slice.after_content.contains("fn function_000()"))
        .expect("helper batch");
    assert_ne!(entry.slice_id, helper.slice_id);
    assert!(
        entry
            .dependencies
            .iter()
            .any(|dependency| dependency.target_slice_id == Some(helper.slice_id))
    );
}

#[test]
fn semantic_model_labels_bind_to_exact_audit_evidence_without_identity_echo() {
    let rust = r"fn helper(value: i32) -> i32 {
    value * 2
}

fn entry(value: i32) -> i32 {
    helper(value) + 1
}
";
    let source = source(vec![source_file("src/lib.rs", "", rust)]);
    let manifest = manifest(&source, separate_small_units_config());
    let audit_id = MessageId::new();
    let packet_sha256 = Sha256Digest::hash(b"frozen-packet");
    let candidate = manifest.candidate_revision_sha256;
    let first_slice = manifest.slices[0].slice_id;
    let first_span = core_span(&manifest.slices[0]);
    let mut session =
        CodingSlicedAuditSession::new(audit_id, packet_sha256, manifest).expect("session");

    let model_packet = session.model_review_slice().expect("semantic slice");
    let encoded = serde_json::to_string(&model_packet).expect("packet JSON");
    assert!(!encoded.contains(&audit_id.to_string()));
    assert!(!encoded.contains(&candidate.to_hex()));
    assert!(!encoded.contains(&first_slice.to_hex()));
    assert!(!encoded.contains(&first_span.to_hex()));
    assert!(!encoded.contains("span_id"));
    let first_label = model_packet["after_span"]["label"]
        .as_str()
        .or_else(|| model_packet["before_span"]["label"].as_str())
        .expect("core semantic label")
        .to_owned();
    let bound = session
        .bind_review_proposal(CodingAuditSliceReviewProposal {
            schema_version: 1,
            observed_span_labels: vec![first_label.clone()],
            logic_note: "reviewed first connected unit".to_owned(),
            unresolved_context: Vec::new(),
            findings: vec![CodingAuditFindingReviewProposal {
                category: CodingAuditFindingCategory::IntegrationGap,
                severity: CodingAuditFindingSeverity::High,
                causal_description: "entry path lacks an integration assertion".to_owned(),
                affected_requirement: "entry returns helper plus one".to_owned(),
                causal_symbol_span_labels: vec![first_label.clone()],
                evidence_span_labels: vec![first_label],
                proposed_repair: "add an integration assertion for entry".to_owned(),
            }],
        })
        .expect("controller binds semantic proposal");
    assert_eq!(bound.audit_id, audit_id);
    assert_eq!(bound.candidate_revision_sha256, candidate);
    assert_eq!(bound.slice_id, first_slice);
    assert_eq!(bound.observed_span_ids, [first_span]);
    session
        .accept_review(bound, CodingSlicedAuditConfig::default())
        .expect("accept exact bound review");

    while session.next_slice().is_some() {
        let label = session.model_span_labels().expect("next labels")[0].clone();
        let review = session
            .bind_review_proposal(CodingAuditSliceReviewProposal {
                schema_version: 1,
                observed_span_labels: vec![label],
                logic_note: "reviewed all connected units".to_owned(),
                unresolved_context: Vec::new(),
                findings: Vec::new(),
            })
            .expect("bind next proposal");
        session
            .accept_review(review, CodingSlicedAuditConfig::default())
            .expect("accept next review");
    }

    let exact_finding = *session.findings.keys().next().expect("normalized finding");
    let reconciliation_packet = session
        .model_reconciliation_packet()
        .expect("semantic reconciliation");
    let encoded = serde_json::to_string(&reconciliation_packet).expect("reconciliation JSON");
    assert!(encoded.contains("finding-1"));
    assert!(!encoded.contains(&exact_finding.to_hex()));
    assert!(!encoded.contains(&candidate.to_hex()));
    assert!(matches!(
        session.bind_reconciliation_proposal(
            CodingSlicedAuditReconciliationProposal::RepairRequired {
                finding_labels: vec!["finding-unavailable".to_owned()]
            }
        ),
        Err(CodingSlicedAuditError::InvalidFindingSelection)
    ));
    let bound = session
        .bind_reconciliation_proposal(CodingSlicedAuditReconciliationProposal::RepairRequired {
            finding_labels: vec!["finding-1".to_owned()],
        })
        .expect("bind finding label");
    assert_eq!(
        bound,
        CodingSlicedAuditReconciliation::RepairRequired {
            finding_sha256: vec![exact_finding]
        }
    );
}

#[test]
fn consequential_parser_error_unsupported_tcl_generated_and_oversized_units_fail_closed() {
    let invalid = source(vec![source_file("src/lib.rs", "", "fn broken( {\n")]);
    assert!(matches!(
        build_sliced_audit_manifest(
            &invalid,
            &json!({}),
            &json!({}),
            &json!([]),
            CodingSlicedAuditConfig::default(),
        ),
        Err(CodingSlicedAuditError::ParserCoverageMissing(_))
    ));

    let tcl = source(vec![source_file("build.tcl", "", "puts ok\n")]);
    assert!(matches!(
        build_sliced_audit_manifest(
            &tcl,
            &json!({}),
            &json!({}),
            &json!([]),
            CodingSlicedAuditConfig::default(),
        ),
        Err(CodingSlicedAuditError::UnsupportedLanguage(_))
    ));

    let mut generated_file = source_file("src/generated.rs", "", "fn generated() {}\n");
    generated_file.generated = true;
    let generated = source(vec![generated_file]);
    assert!(matches!(
        build_sliced_audit_manifest(
            &generated,
            &json!({}),
            &json!({}),
            &json!([]),
            CodingSlicedAuditConfig::default(),
        ),
        Err(CodingSlicedAuditError::GeneratedSourceChanged(_))
    ));

    let oversized_text = format!(
        "fn giant() {{\n    let _value = \"{}\";\n}}\n",
        "x".repeat(2_000)
    );
    let oversized = source(vec![source_file("src/lib.rs", "", &oversized_text)]);
    let config = CodingSlicedAuditConfig {
        max_slice_source_bytes: 256,
        ..CodingSlicedAuditConfig::default()
    };
    assert!(matches!(
        build_sliced_audit_manifest(&oversized, &json!({}), &json!({}), &json!([]), config,),
        Err(CodingSlicedAuditError::OversizedUnit(_))
    ));
}

#[test]
fn consequential_json_jsonl_and_markdown_artifacts_are_audited_while_invalid_json_fails_closed() {
    let mut json_artifact = source_file(
        "model-audit.json",
        "",
        "{\"schema_version\":1,\"resources\":[]}",
    );
    json_artifact.before_content = None;
    json_artifact.before_sha256 = None;
    json_artifact.before_bytes = None;
    json_artifact.before_mode = None;
    let mut markdown_artifact =
        source_file("model-audit.md", "", "# Lease audit\n\nNo active leases.\n");
    markdown_artifact.before_content = None;
    markdown_artifact.before_sha256 = None;
    markdown_artifact.before_bytes = None;
    markdown_artifact.before_mode = None;
    let mut valid_jsonl_artifact = source_file(
        "fixtures/sample.jsonl",
        "",
        "{\"event\":\"acquire\"}\n{\"event\":\"release\"}\n",
    );
    valid_jsonl_artifact.before_content = None;
    valid_jsonl_artifact.before_sha256 = None;
    valid_jsonl_artifact.before_bytes = None;
    valid_jsonl_artifact.before_mode = None;
    let mut intentionally_invalid_jsonl_artifact =
        source_file("fixtures/negative.jsonl", "", "{not-json}\n");
    intentionally_invalid_jsonl_artifact.before_content = None;
    intentionally_invalid_jsonl_artifact.before_sha256 = None;
    intentionally_invalid_jsonl_artifact.before_bytes = None;
    intentionally_invalid_jsonl_artifact.before_mode = None;
    let artifacts = source(vec![
        json_artifact,
        valid_jsonl_artifact,
        intentionally_invalid_jsonl_artifact,
        markdown_artifact,
    ]);
    let manifest = build_sliced_audit_manifest(
        &artifacts,
        &json!({}),
        &json!({}),
        &json!([]),
        CodingSlicedAuditConfig::default(),
    )
    .expect("JSON, JSONL, and Markdown artifacts are bounded audit input");
    assert_eq!(manifest.changed_path_count, 4);
    assert_eq!(manifest.changed_semantic_unit_count, 4);
    assert_eq!(
        manifest
            .slices
            .iter()
            .map(|slice| slice.language)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            CodingAuditLanguage::Json,
            CodingAuditLanguage::JsonLines,
            CodingAuditLanguage::Markdown,
        ])
    );
    assert!(manifest.slices.iter().any(|slice| {
        slice.path == "fixtures/negative.jsonl"
            && slice.language == CodingAuditLanguage::JsonLines
            && slice.after_content == "{not-json}\n"
    }));

    let invalid = source(vec![source_file("broken.json", "", "{not-json}")]);
    assert!(matches!(
        build_sliced_audit_manifest(
            &invalid,
            &json!({}),
            &json!({}),
            &json!([]),
            CodingSlicedAuditConfig::default(),
        ),
        Err(CodingSlicedAuditError::ParserCoverageMissing(path)) if path == "broken.json"
    ));
}

#[test]
fn oversized_function_partitions_only_at_nested_structural_boundaries() {
    let mut rust = String::from("fn many_steps() -> usize {\n");
    for index in 0..80 {
        writeln!(rust, "    let value_{index} = {index};").expect("write source fixture");
    }
    rust.push_str("    value_79\n}\n");
    let source = source(vec![source_file("src/lib.rs", "", &rust)]);
    let config = CodingSlicedAuditConfig {
        max_slice_source_bytes: 320,
        ..CodingSlicedAuditConfig::default()
    };
    let manifest = manifest(&source, config);
    assert!(manifest.slices.len() > 2);
    assert!(
        manifest
            .slices
            .iter()
            .all(|slice| slice.after_content.len() <= config.max_slice_source_bytes)
    );
    assert!(
        manifest
            .slices
            .iter()
            .all(|slice| { slice.semantic_symbol_path.ends_with("::many_steps") })
    );
}

#[test]
fn rename_mode_and_deletion_are_explicit_while_binary_changes_abort() {
    let mut renamed = source_file(
        "src/new_name.rs",
        "fn renamed() -> i32 { 1 }\n",
        "fn renamed() -> i32 { 1 }\n",
    );
    renamed.prior_path = Some("src/old_name.rs".to_owned());
    let mut mode_changed = source_file(
        "src/mode.rs",
        "fn mode() -> i32 { 2 }\n",
        "fn mode() -> i32 { 2 }\n",
    );
    mode_changed.after_mode = Some(0o100_755);
    let mut deleted = source_file("src/deleted.rs", "fn deleted() {}\n", "");
    deleted.after_content = None;
    deleted.after_sha256 = None;
    deleted.after_bytes = None;
    deleted.after_mode = None;
    let text_source = source(vec![renamed, mode_changed, deleted]);
    let manifest = manifest(&text_source, CodingSlicedAuditConfig::default());
    assert_eq!(manifest.changed_path_count, 3);
    assert!(manifest.slices.iter().any(|slice| {
        slice.path == "src/new_name.rs" && slice.prior_path.as_deref() == Some("src/old_name.rs")
    }));
    assert!(manifest.slices.iter().any(|slice| {
        slice.path == "src/deleted.rs" && slice.after_span.is_none() && slice.before_span.is_some()
    }));

    let binary = CodingAuditSourceFile {
        path: "assets/table.bin".to_owned(),
        prior_path: None,
        before_content: None,
        after_content: None,
        before_sha256: Some(Sha256Digest::hash(b"before-binary")),
        after_sha256: Some(Sha256Digest::hash(b"after-binary")),
        before_bytes: Some(13),
        after_bytes: Some(12),
        before_mode: Some(0o100_644),
        after_mode: Some(0o100_644),
        binary: true,
        generated: false,
    };
    let binary_source = source(vec![binary]);
    assert!(matches!(
        build_sliced_audit_manifest(
            &binary_source,
            &json!({}),
            &json!({}),
            &json!([]),
            CodingSlicedAuditConfig::default(),
        ),
        Err(CodingSlicedAuditError::BinarySourceChanged(_))
    ));
}

#[test]
fn pinned_mixed_language_parsers_produce_typed_slices() {
    let source = source(vec![
        source_file("src/lib.rs", "", "pub fn rust_value() -> i32 { 1 }\n"),
        source_file("src/value.c", "", "int c_value(void) { return 2; }\n"),
        source_file("src/value.cpp", "", "int cpp_value() { return 3; }\n"),
        source_file("src/value.py", "", "def py_value():\n    return 4\n"),
        source_file(
            "rtl/value.sv",
            "",
            "module value(output logic out); assign out = 1'b1; endmodule\n",
        ),
        source_file(
            "rtl/value.vhd",
            "",
            "entity value is port(out_bit : out bit); end entity; architecture rtl of value is begin out_bit <= '1'; end architecture;\n",
        ),
    ]);
    let manifest = manifest(&source, CodingSlicedAuditConfig::default());
    let languages = manifest
        .slices
        .iter()
        .map(|slice| slice.language)
        .collect::<BTreeSet<_>>();
    assert_eq!(
        languages,
        BTreeSet::from([
            CodingAuditLanguage::Rust,
            CodingAuditLanguage::C,
            CodingAuditLanguage::Cpp,
            CodingAuditLanguage::Python,
            CodingAuditLanguage::SystemVerilog,
            CodingAuditLanguage::Vhdl,
        ])
    );
}

#[test]
fn note_chain_resumes_exactly_and_stale_or_tampered_state_is_rejected() {
    let rust = "fn first() -> i32 { 1 }\nfn second() -> i32 { first() + 1 }\n";
    let source = source(vec![source_file("src/lib.rs", "", rust)]);
    let manifest = manifest(&source, separate_small_units_config());
    let audit_id = MessageId::new();
    let packet_sha256 = Sha256Digest::hash(b"packet");
    let mut session =
        CodingSlicedAuditSession::new(audit_id, packet_sha256, manifest).expect("session");
    let first = session.next_slice().expect("first").clone();
    let first_review = review(
        audit_id,
        session.manifest.candidate_revision_sha256,
        &first,
        session.logic_note_sha256,
        "first returns one",
        Vec::new(),
    );
    session
        .accept_review(first_review, CodingSlicedAuditConfig::default())
        .expect("first review");
    let encoded = serde_json::to_vec(&session).expect("session serializes");
    let resumed: CodingSlicedAuditSession =
        serde_json::from_slice(&encoded).expect("session decodes");
    resumed
        .validate_resume(CodingSlicedAuditConfig::default())
        .expect("exact resume");

    let mut tampered = resumed.clone();
    tampered.logic_note.push_str(" invented");
    assert!(matches!(
        tampered.validate_resume(CodingSlicedAuditConfig::default()),
        Err(CodingSlicedAuditError::InvalidResumedSession)
    ));

    let next = session.next_slice().expect("next").clone();
    let stale = review(
        audit_id,
        session.manifest.candidate_revision_sha256,
        &next,
        Sha256Digest::hash(b"stale-note"),
        "second calls first",
        Vec::new(),
    );
    assert!(matches!(
        session.accept_review(stale, CodingSlicedAuditConfig::default()),
        Err(CodingSlicedAuditError::StaleReviewIdentity)
    ));
}

#[test]
fn overlap_findings_deduplicate_and_no_issue_cannot_hide_them() {
    let rust = r"fn helper(value: i32) -> i32 {
    value * 2
}

fn entry(value: i32) -> i32 {
    helper(value) + 1
}
";
    let source = source(vec![source_file("src/lib.rs", "", rust)]);
    let manifest = manifest(&source, separate_small_units_config());
    let helper = manifest
        .slices
        .iter()
        .find(|slice| slice.semantic_symbol_path.ends_with("::helper"))
        .expect("helper")
        .clone();
    let audit_id = MessageId::new();
    let mut session =
        CodingSlicedAuditSession::new(audit_id, Sha256Digest::hash(b"packet"), manifest)
            .expect("session");
    while let Some(slice) = session.next_slice().cloned() {
        let helper_span = if slice.slice_id == helper.slice_id {
            core_span(&helper)
        } else {
            slice
                .dependencies
                .iter()
                .find(|dependency| dependency.target_slice_id == Some(helper.slice_id))
                .expect("helper dependency")
                .source_span
                .span_id
        };
        let finding = CodingAuditFindingProposal {
            category: CodingAuditFindingCategory::Bug,
            severity: if slice.slice_id == helper.slice_id {
                CodingAuditFindingSeverity::Medium
            } else {
                CodingAuditFindingSeverity::High
            },
            causal_description: "helper doubles a value but the requirement expects identity"
                .to_owned(),
            affected_requirement: "entry returns helper plus one".to_owned(),
            causal_symbol_span_ids: vec![helper_span],
            evidence_span_ids: vec![core_span(&slice)],
            proposed_repair: "make helper preserve the input".to_owned(),
        };
        let review = review(
            audit_id,
            session.manifest.candidate_revision_sha256,
            &slice,
            session.logic_note_sha256,
            "helper doubles input; entry calls helper and adds one",
            vec![finding],
        );
        session
            .accept_review(review, CodingSlicedAuditConfig::default())
            .expect("review");
    }
    assert_eq!(session.findings.len(), 1);
    let finding = session.findings.values().next().expect("finding");
    assert_eq!(finding.supporting_slice_ids.len(), 2);
    assert_eq!(finding.severity, CodingAuditFindingSeverity::High);
    let finding_sha256 = finding.finding_sha256;
    assert_eq!(
        session.status,
        CodingSlicedAuditSessionStatus::ReadyToReconcile
    );
    assert!(matches!(
        session.accept_reconciliation(CodingSlicedAuditReconciliation::NoIssueFound {}),
        Err(CodingSlicedAuditError::UnresolvedNoIssue)
    ));
    session
        .accept_reconciliation(CodingSlicedAuditReconciliation::RepairRequired {
            finding_sha256: vec![finding_sha256],
        })
        .expect("repair settles");
    assert_eq!(session.status, CodingSlicedAuditSessionStatus::Settled);
    session
        .validate_resume(CodingSlicedAuditConfig::default())
        .expect("settled resume");
}

#[test]
fn rejected_review_is_transactional_even_when_an_earlier_finding_is_valid() {
    let rust = "fn entry(value: i32) -> i32 { value + 1 }\n";
    let source = source(vec![source_file("src/lib.rs", "", rust)]);
    let manifest = manifest(&source, CodingSlicedAuditConfig::default());
    let audit_id = MessageId::new();
    let mut session = CodingSlicedAuditSession::new(
        audit_id,
        Sha256Digest::hash(b"transactional-review-packet"),
        manifest,
    )
    .expect("session");
    let before = session.clone();
    let slice = session.next_slice().expect("slice").clone();
    let valid = CodingAuditFindingProposal {
        category: CodingAuditFindingCategory::Bug,
        severity: CodingAuditFindingSeverity::Medium,
        causal_description: "entry adds one unexpectedly".to_owned(),
        affected_requirement: "entry preserves input".to_owned(),
        causal_symbol_span_ids: vec![core_span(&slice)],
        evidence_span_ids: vec![core_span(&slice)],
        proposed_repair: "return the input unchanged".to_owned(),
    };
    let invalid = CodingAuditFindingProposal {
        causal_symbol_span_ids: Vec::new(),
        ..valid.clone()
    };
    let rejected = review(
        audit_id,
        session.manifest.candidate_revision_sha256,
        &slice,
        session.logic_note_sha256,
        "entry adds one",
        vec![valid, invalid],
    );

    assert!(matches!(
        session.accept_review(rejected, CodingSlicedAuditConfig::default()),
        Err(CodingSlicedAuditError::InvalidFinding)
    ));
    assert_eq!(session, before);
}

#[test]
fn changed_slice_receives_hash_bound_dependency_from_unchanged_source() {
    let helper = "pub fn stable_helper(value: i32) -> i32 { value * 2 }\n";
    let before = "pub fn entry(_value: i32) -> i32 { 0 }\n";
    let after = "pub fn entry(value: i32) -> i32 { stable_helper(value) + 1 }\n";
    let source = source(vec![
        source_file("src/helper.rs", helper, helper),
        source_file("src/entry.rs", before, after),
    ]);
    let manifest = manifest(&source, CodingSlicedAuditConfig::default());

    assert_eq!(manifest.changed_path_count, 1);
    assert!(
        manifest
            .slices
            .iter()
            .all(|slice| slice.path == "src/entry.rs")
    );
    let dependency = manifest.slices[0]
        .dependencies
        .iter()
        .find(|dependency| {
            dependency.reason == "unchanged_direct_identifier_reference:stable_helper"
        })
        .expect("unchanged helper dependency");
    assert_eq!(dependency.target_slice_id, None);
    assert_eq!(dependency.source_span.path, "src/helper.rs");
    assert_eq!(
        dependency.source_span.source_sha256,
        Sha256Digest::hash(helper.as_bytes())
    );
    assert_eq!(dependency.content, helper.trim_end());
}

#[test]
fn finding_fingerprint_survives_unrelated_line_insertion_but_distinct_symbol_does_not_merge() {
    fn fingerprint(source_text: &str, target: &str) -> Sha256Digest {
        let source = source(vec![source_file("src/lib.rs", "", source_text)]);
        let manifest = manifest(
            &source,
            CodingSlicedAuditConfig {
                max_slice_source_bytes: 40,
                ..CodingSlicedAuditConfig::default()
            },
        );
        let audit_id = MessageId::new();
        let mut session =
            CodingSlicedAuditSession::new(audit_id, Sha256Digest::hash(b"packet"), manifest)
                .expect("session");
        while let Some(slice) = session.next_slice().cloned() {
            let findings = if slice.semantic_symbol_path.ends_with(&format!("::{target}")) {
                vec![CodingAuditFindingProposal {
                    category: CodingAuditFindingCategory::ApiMismatch,
                    severity: CodingAuditFindingSeverity::High,
                    causal_description: "public return contract differs".to_owned(),
                    affected_requirement: "stable public API".to_owned(),
                    causal_symbol_span_ids: vec![core_span(&slice)],
                    evidence_span_ids: vec![core_span(&slice)],
                    proposed_repair: "restore the public return contract".to_owned(),
                }]
            } else {
                Vec::new()
            };
            let review = review(
                audit_id,
                session.manifest.candidate_revision_sha256,
                &slice,
                session.logic_note_sha256,
                "ordered source contract",
                findings,
            );
            session
                .accept_review(review, CodingSlicedAuditConfig::default())
                .expect("review");
        }
        session
            .findings
            .keys()
            .next()
            .copied()
            .expect("fingerprint")
    }

    let original = "pub fn alpha() -> i32 { 1 }\npub fn beta() -> i32 { 2 }\n";
    let shifted =
        "// unrelated heading\n\npub fn alpha() -> i32 { 1 }\npub fn beta() -> i32 { 2 }\n";
    assert_eq!(fingerprint(original, "beta"), fingerprint(shifted, "beta"));
    assert_ne!(
        fingerprint(original, "alpha"),
        fingerprint(original, "beta")
    );
}
