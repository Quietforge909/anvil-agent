use local_ai_core::Sha256Digest;
use std::collections::BTreeSet;
use std::process::Command;

#[test]
#[allow(clippy::too_many_lines)] // Keep the public schema review and its exact bundle hash in one gate.
fn shipped_contract_bundle_is_draft_2020_12_and_reviewed() {
    let output = Command::new(env!("CARGO_BIN_EXE_local-ai"))
        .arg("contracts")
        .output()
        .expect("run shipped CLI contract generator");
    assert!(
        output.status.success(),
        "contract generator failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let contract_bytes = output
        .stdout
        .strip_suffix(b"\n")
        .expect("CLI contract display must end with one newline");
    assert!(!contract_bytes.ends_with(b"\n"));
    let value: serde_json::Value = serde_json::from_slice(contract_bytes).expect("parse contracts");
    let contracts = value.as_object().expect("contract object");
    assert_eq!(
        contracts
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "action_observation",
            "action_proposal",
            "artifact_lifecycle",
            "artifact_manifest",
            "artifact_promotion_receipt",
            "artifact_snapshot_receipt",
            "capability_set",
            "compaction_draft",
            "compaction_revision",
            "context_pack_request",
            "continuation_capsule",
            "conversation_deletion_receipt",
            "conversation_deletion_request",
            "filesystem_capacity",
            "hot_topic_manifest",
            "hot_topic_manifest_request",
            "knowledge_draft",
            "knowledge_transition",
            "memory_draft",
            "memory_storage_quota",
            "memory_storage_quota_update",
            "memory_storage_usage",
            "memory_transition",
            "message_envelope_artifact_lifecycle",
            "model_identity",
            "model_request",
            "model_response",
            "platform_config",
            "prompt_disposition",
            "retrieval_audit",
            "retrieval_audit_request",
            "role_separated_context_pack_request",
            "search_projection_rebuild_receipt",
            "storage_budget",
            "storage_plan",
            "storage_topology",
            "trusted_time_context",
            "working_context_artifact",
            "working_context_artifact_draft",
            "working_context_artifact_transition",
        ])
    );
    assert!(
        contracts
            .values()
            .all(|schema| schema["$schema"] == "https://json-schema.org/draft/2020-12/schema")
    );
    for transition in ["memory_transition", "knowledge_transition"] {
        let definitions = &contracts[transition]["$defs"];
        assert_eq!(
            definitions["MemoryAdmission"]["enum"],
            serde_json::json!(["candidate", "recallable"])
        );
        assert_eq!(
            definitions["MemoryVerification"]["enum"],
            serde_json::json!([
                "hypothesis",
                "unverified",
                "verified",
                "owner_approved",
                "disputed"
            ])
        );
        assert_eq!(
            definitions["MemoryLifecycle"]["enum"],
            serde_json::json!(["current", "superseded", "rejected", "expired", "deleted"])
        );
    }
    assert_eq!(
        contracts["memory_draft"]["$defs"]["MemoryScope"]["enum"],
        serde_json::json!(["conversation", "task", "project", "profile", "owner_global"])
    );
    assert_eq!(
        contracts["context_pack_request"]["$defs"]["ContextItemClass"]["enum"],
        serde_json::json!([
            "controller_boundary",
            "trusted_time",
            "active_goal",
            "current_owner_message",
            "active_step_input",
            "owner_correction",
            "unresolved_failure",
            "active_execution_state",
            "current_evidence",
            "working_memory",
            "continuation",
            "conversation",
            "standing_anchor",
            "episodic_memory",
            "procedural_memory",
            "durable_memory",
            "new_knowledge"
        ])
    );
    for contract in [
        "context_pack_request",
        "role_separated_context_pack_request",
    ] {
        let item = &contracts[contract]["$defs"]["ContextItem"];
        let properties = item["properties"]
            .as_object()
            .expect("context-item properties");
        assert!(properties.contains_key("semantic_key"));
        assert!(properties.contains_key("representation"));
        let required = item["required"]
            .as_array()
            .expect("context-item required fields");
        assert!(!required.iter().any(|field| field == "semantic_key"));
        assert!(!required.iter().any(|field| field == "representation"));
        assert_eq!(
            contracts[contract]["$defs"]["ContextRepresentation"]["oneOf"]
                .as_array()
                .expect("context representation variants")
                .iter()
                .map(|variant| variant["const"].as_str().expect("string variant"))
                .collect::<Vec<_>>(),
            vec!["exact", "summary", "reference"]
        );
    }
    assert_eq!(
        contracts["role_separated_context_pack_request"]["$defs"]["ContextTurnKind"]["enum"],
        serde_json::json!(["foreground_owner", "background_continuation"])
    );
    assert_eq!(
        contracts["role_separated_context_pack_request"]["required"],
        serde_json::json!([
            "turn_kind",
            "delivery_profile",
            "context_window_tokens",
            "reserved_output_tokens",
            "items"
        ])
    );
    assert_eq!(
        contracts["role_separated_context_pack_request"]["$defs"]["ModelDeliveryProfile"]["enum"],
        serde_json::json!(["interactive", "focused_execution"])
    );
    assert_eq!(
        contracts["role_separated_context_pack_request"]["$defs"]["DeliveryProfileBinding"]["required"],
        serde_json::json!(["profile", "revision", "head_sha256"])
    );
    for contract in ["memory_storage_quota", "memory_storage_quota_update"] {
        assert_eq!(
            contracts[contract]["properties"]["limit_bytes"]["minimum"],
            1_073_741_824_u64
        );
        assert_eq!(
            contracts[contract]["properties"]["limit_bytes"]["maximum"],
            1_649_267_441_664_u64
        );
    }
    assert_eq!(
        contracts["conversation_deletion_request"]["properties"]
            .as_object()
            .expect("conversation-deletion request fields")
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "authorizing_owner_id",
            "conversation_id",
            "expected_conversation_sha256",
            "occurred_at_ms",
            "operation_id",
        ])
    );
    assert_eq!(
        contracts["conversation_deletion_receipt"]["properties"]["evidence_gc_candidates"]["maxItems"],
        4096
    );
    assert_eq!(
        contracts["conversation_deletion_receipt"]["$defs"]["ConversationDeletionCounts"]
            ["properties"]
            .as_object()
            .expect("conversation-deletion count fields")
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "branches",
            "capsules",
            "compactions",
            "curation_events",
            "dispositions",
            "external_context_exposures",
            "inbox_entries",
            "knowledge_heads_deleted",
            "memory_heads_deleted",
            "messages",
            "retrieval_audits",
            "source_knowledge_deleted",
            "source_knowledge_rewritten",
            "source_memory_deleted",
            "source_memory_rewritten",
            "time_contexts",
            "topic_observations",
            "topics_removed",
            "turn_attachments",
            "working_context_artifacts",
        ])
    );
    assert_eq!(
        contracts["conversation_deletion_receipt"]["$defs"]["ConversationDeletionCounts"]["properties"]
            ["turn_attachments"]["type"],
        "integer"
    );
    for draft in ["memory_draft", "knowledge_draft"] {
        let fields = contracts[draft]["$defs"]["ClaimApplicability"]["properties"]
            .as_object()
            .expect("claim-applicability properties");
        assert_eq!(
            fields.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            BTreeSet::from(["branch_id", "task_id", "workspace_revision"])
        );
        assert_eq!(
            contracts[draft]["properties"]["derivation"]["default"],
            serde_json::Value::Null
        );
        assert_eq!(
            contracts[draft]["$defs"]["DerivationKind"]["enum"],
            serde_json::json!(["consolidation", "summary", "reflection"])
        );
        let parents = contracts[draft]["$defs"]["DerivationParent"]["oneOf"]
            .as_array()
            .expect("typed derivation parents");
        assert_eq!(parents.len(), 2);
        assert_eq!(
            parents
                .iter()
                .map(|parent| parent["properties"]["domain"]["const"]
                    .as_str()
                    .expect("derivation domain"))
                .collect::<BTreeSet<_>>(),
            BTreeSet::from(["memory", "new_knowledge"])
        );
        assert_eq!(
            contracts[draft]["$defs"]["DerivationSpec"]["required"],
            serde_json::json!(["derivation_id", "kind", "parents", "occurred_at_ms"])
        );
    }
    assert_eq!(
        contracts["hot_topic_manifest_request"]["properties"]["maximum_entries"]["maximum"],
        200
    );
    assert_eq!(
        contracts["hot_topic_manifest_request"]["properties"]["maximum_utf8_bytes"]["maximum"],
        25_600
    );
    assert_eq!(
        contracts["hot_topic_manifest"]["properties"]["entries"]["maxItems"],
        200
    );
    assert_eq!(
        contracts["hot_topic_manifest"]["properties"]["rendered_index"]["maxLength"],
        25_600
    );
    let hot_entry_fields =
        contracts["hot_topic_manifest"]["$defs"]["HotTopicManifestEntry"]["properties"]
            .as_object()
            .expect("content-free hot-topic entry");
    assert!(!hot_entry_fields.contains_key("content"));
    assert!(!hot_entry_fields.contains_key("sources"));
    assert!(!hot_entry_fields.contains_key("provenance"));
    assert_eq!(
        contracts["compaction_draft"]["properties"]["blocks"]["maxItems"],
        128
    );
    assert_eq!(
        contracts["compaction_draft"]["properties"]["through_seq"]["minimum"],
        1
    );
    assert_eq!(
        contracts["compaction_draft"]["$defs"]["CompactionBlockDraft"]["properties"]["source_message_ids"]
            ["maxItems"],
        500
    );
    assert_eq!(
        contracts["compaction_draft"]["$defs"]["CompactionFidelity"]["enum"],
        serde_json::json!(["exact", "derived"])
    );
    assert_eq!(
        contracts["working_context_artifact_draft"]["properties"]["sources"]["maxItems"],
        128
    );
    assert_eq!(
        contracts["working_context_artifact_draft"]["properties"]["content"]["maxLength"],
        4_194_304
    );
    assert_eq!(
        contracts["working_context_artifact"]["properties"]["compressed_bytes"]["maximum"],
        4_259_840
    );
    assert_eq!(
        contracts["working_context_artifact"]["$defs"]["WorkingContextArtifactStatus"]["enum"],
        serde_json::json!(["active", "expired", "evicted", "corrupt", "deleted"])
    );
    assert_eq!(
        contracts["working_context_artifact_draft"]["$defs"]["WorkingContextSourceDomain"]["enum"],
        serde_json::json!(["message", "compaction", "capsule", "evidence"])
    );
    let model_request_fields = contracts["model_request"]["properties"]
        .as_object()
        .expect("model-request properties");
    assert!(model_request_fields.contains_key("output_constraint"));
    assert!(model_request_fields.contains_key("max_reasoning_tokens"));
    assert_eq!(
        contracts["model_request"]["properties"]["max_reasoning_tokens"]["maximum"],
        2_147_483_647_u64
    );
    assert_eq!(
        contracts["model_request"]["$defs"]["ModelOutputConstraint"]["properties"]["json_schema"]["type"],
        "object"
    );
    assert!(
        !contracts["model_request"]["required"]
            .as_array()
            .expect("model-request required fields")
            .iter()
            .any(|field| field == "output_constraint")
    );
    assert!(
        !contracts["model_request"]["required"]
            .as_array()
            .expect("model-request required fields")
            .iter()
            .any(|field| field == "max_reasoning_tokens")
    );
    // Held-context summary capacity is optional and stays inside the existing
    // output allowance. Older requests can omit it without changing their wire form.
    let summary_reserve = &contracts["model_request"]["properties"]["summary_reserve_tokens"];
    assert_eq!(summary_reserve["type"], "integer");
    assert_eq!(summary_reserve["minimum"], 0);
    assert!(
        !contracts["model_request"]["required"]
            .as_array()
            .expect("model-request required fields")
            .iter()
            .any(|field| field == "summary_reserve_tokens")
    );
    assert_eq!(
        contracts["model_response"]["properties"]["incomplete_tool_calls"]["maxItems"],
        1
    );
    assert!(
        !contracts["model_response"]["required"]
            .as_array()
            .expect("model-response required fields")
            .iter()
            .any(|field| field == "incomplete_tool_calls")
    );
    let incomplete_call_fields =
        contracts["model_response"]["$defs"]["IncompleteToolCall"]["properties"]
            .as_object()
            .expect("incomplete-call public fields");
    assert_eq!(
        incomplete_call_fields
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["arguments_bytes", "arguments_sha256", "call_id", "name"])
    );
    assert!(!incomplete_call_fields.contains_key("arguments"));
    let retrieval_audit_fields = contracts["retrieval_audit"]["properties"]
        .as_object()
        .expect("retrieval audit properties");
    assert!(!retrieval_audit_fields.contains_key("text"));
    assert!(!retrieval_audit_fields.contains_key("hits"));
    assert!(!retrieval_audit_fields.contains_key("content"));
    let retrieval_source_fields =
        contracts["retrieval_audit"]["$defs"]["RetrievalSourceHandle"]["properties"]
            .as_object()
            .expect("retrieval source handle properties");
    assert!(!retrieval_source_fields.contains_key("provenance"));
    assert_eq!(
        contracts["retrieval_audit"]["$defs"]["RetrievalExclusionReason"]["enum"],
        serde_json::json!(["duplicate_revision", "exact_source_limit", "global_limit"])
    );
    assert_eq!(
        Sha256Digest::hash(contract_bytes).to_hex(),
        "4e0caaa200fdbbc7655257f1187a6e098afac752613aa7880fa7f57e105282d8"
    );
}
