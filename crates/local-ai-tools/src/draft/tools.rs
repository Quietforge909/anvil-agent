use crate::catalog::{
    CatalogError, EffectClass, QualificationState, ToolDescriptor, ToolHealth, ToolName,
    ToolRegistration, ToolResourceCost, ToolVersion,
};
use crate::filesystem::project_refresh_output_schema;
use local_ai_core::{CapabilityName, EgressPolicy, Locality, Sha256Digest};
use serde_json::{Value, json};

pub const DRAFT_BEGIN_TOOL: &str = "draft.begin";
pub const DRAFT_APPEND_TOOL: &str = "draft.append";
pub const DRAFT_INSPECT_TOOL: &str = "draft.inspect";
pub const DRAFT_REBASE_TOOL: &str = "draft.rebase";
pub const DRAFT_COMMIT_TOOL: &str = "draft.commit";
pub const DRAFT_ABANDON_TOOL: &str = "draft.abandon";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DraftToolIdentity {
    pub version: ToolVersion,
    pub adapter_revision: String,
    pub adapter_sha256: Sha256Digest,
    pub qualification: QualificationState,
    pub qualification_evidence_sha256: Option<Sha256Digest>,
    pub health: ToolHealth,
}

#[allow(clippy::too_many_lines)]
pub fn draft_tool_registrations(
    identity: &DraftToolIdentity,
) -> Result<Vec<ToolRegistration>, CatalogError> {
    let read = CapabilityName::parse("file.read")
        .map_err(|_| CatalogError::InvalidDescriptor("built-in file.read capability"))?;
    let write = CapabilityName::parse("file.write")
        .map_err(|_| CatalogError::InvalidDescriptor("built-in file.write capability"))?;
    let mut registrations = vec![
        registration(
            identity,
            DRAFT_BEGIN_TOOL,
            "Begin staged file draft",
            "Start an empty draft for a new file or complete replacement. Publish with draft.commit; use file.edit for targeted repairs. Abandon an unintended replacement.",
            &[
                "draft",
                "file",
                "begin",
                "create",
                "write",
                "source",
                "code",
                "scaffold",
                "package",
                "module",
                "large-edit",
            ],
            EffectClass::MachineMutation,
            write.clone(),
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "path": {"type": "string", "minLength": 1, "maxLength": 4096}
                },
                "required": ["path"],
                "additionalProperties": false
            }),
            mutation_output_schema(),
        )?,
        registration(
            identity,
            DRAFT_APPEND_TOOL,
            "Append staged draft bytes",
            "Append new UTF-8 bytes at the exact draft version and offset. Source changes on commit. Inspect the retained tail before another append; do not repeat existing bytes.",
            &["draft", "append", "continue", "large-edit", "replay"],
            EffectClass::MachineMutation,
            write.clone(),
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "draft_id": described_id_schema("Exact draft_id from the current open draft record."),
                    "expected_version": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Exact current version from the open draft record before this append."
                    },
                    "expected_offset": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Exact accepted_bytes from the current open draft record; never use a draft.inspect read offset or tail-read offset."
                    },
                    "expected_workspace_revision": {
                        "type": "string",
                        "pattern": "^[0-9a-f]{64}$",
                        "description": "Exact base_workspace_revision from the current open draft record."
                    },
                    "text": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 65536,
                        "description": "UTF-8 continuation beginning exactly at expected_offset."
                    }
                },
                "required": [
                    "draft_id", "expected_version", "expected_offset",
                    "expected_workspace_revision", "text"
                ],
                "additionalProperties": false
            }),
            mutation_output_schema(),
        )?,
        registration(
            identity,
            DRAFT_INSPECT_TOOL,
            "Inspect staged draft",
            "Read a draft range and its current version, offset and digest. After appending, inspect the tail before continuing or committing.",
            &["draft", "inspect", "read", "offset"],
            EffectClass::ReadOnly,
            read,
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "draft_id": id_schema(),
                    "offset": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Read-only byte position inside retained draft content; this is not the expected_offset for a later append."
                    },
                    "limit_bytes": {"type": "integer", "minimum": 1, "maximum": 16384}
                },
                "required": ["draft_id", "offset", "limit_bytes"],
                "additionalProperties": false
            }),
            inspection_output_schema(),
        )?,
        registration(
            identity,
            DRAFT_REBASE_TOOL,
            "Rebase unchanged draft target",
            "Rebind an open draft to the current workspace revision after confirming its old base. The target file must still match the original preimage.",
            &["draft", "rebase", "revision", "stale"],
            EffectClass::MachineMutation,
            write.clone(),
            rebase_input_schema(),
            mutation_output_schema(),
        )?,
        registration(
            identity,
            DRAFT_COMMIT_TOOL,
            "Commit staged file draft",
            "Atomically publish exact staged bytes only when the workspace revision and target preimage still match.",
            &["draft", "commit", "publish", "atomic", "file"],
            EffectClass::WorkspaceMutation,
            write.clone(),
            head_input_schema(),
            mutation_output_schema(),
        )?,
        registration(
            identity,
            DRAFT_ABANDON_TOOL,
            "Abandon staged file draft",
            "Close one exact open draft without changing its target source file; retained events remain auditable.",
            &["draft", "abandon", "cancel", "close"],
            EffectClass::MachineMutation,
            write,
            head_input_schema(),
            mutation_output_schema(),
        )?,
    ];
    let write_schema=super::executor::write::input_schema();
    let write_summary=local_ai_core::tool_compact::simple_write_guidance(&write_schema).unwrap_or(
        "operation=complete publishes/replaces named files with preimage checks; stage retains chunks. Choose file:{path,text}, files:[{path,text}] (1-8), OR path,text. No complete flag. append: write_id,offset=next_offset,text,complete. Legacy forms remain; finish/replace publish drafts; inspect/skip/rebase manage them. Cuts stage.");
    registrations.push(registration(
        identity, super::executor::write::FILE_WRITE_TOOL, "Write files with resumable content",
        write_summary,
        &["file", "write", "create", "new", "append", "replace", "multiple-files", "source", "code", "draft", "scaffold"],
        EffectClass::WorkspaceMutation, CapabilityName::parse("file.write").expect("static capability"),
        write_schema, json!({"anyOf":[mutation_output_schema(),super::executor::write::output_schema()]}),
    )?);
    Ok(registrations)
}

#[allow(clippy::too_many_arguments)]
fn registration(
    identity: &DraftToolIdentity,
    name: &str,
    title: &str,
    summary: &str,
    keywords: &[&str],
    effect: EffectClass,
    capability: CapabilityName,
    input_schema: Value,
    output_schema: Value,
) -> Result<ToolRegistration, CatalogError> {
    Ok(ToolRegistration {
        descriptor: ToolDescriptor {
            name: ToolName::parse(name.to_owned())?,
            version: identity.version.clone(),
            title: title.to_owned(),
            summary: summary.to_owned(),
            keywords: keywords
                .iter()
                .map(|keyword| (*keyword).to_owned())
                .collect(),
            effects: vec![effect],
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline,
            required_capabilities: vec![capability],
            resource_cost: ToolResourceCost {
                expected_memory_mib: Some(16),
                expected_duration_ms: Some(500),
                supports_background: false,
            },
            adapter_revision: identity.adapter_revision.clone(),
            adapter_sha256: identity.adapter_sha256,
            runtime_sha256: None,
            health: identity.health.clone(),
            qualification: identity.qualification,
            qualification_evidence_sha256: identity.qualification_evidence_sha256,
        },
        input_schema,
        output_schema: Some(output_schema),
    })
}

fn head_input_schema() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            "draft_id": id_schema(),
            "expected_version": {"type": "integer", "minimum": 1},
            "expected_workspace_revision": digest_schema()
        },
        "required": ["draft_id", "expected_version", "expected_workspace_revision"],
        "additionalProperties": false
    })
}

fn rebase_input_schema() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            "draft_id": id_schema(),
            "expected_version": {"type": "integer", "minimum": 1},
            "expected_workspace_revision": {
                "type": "string",
                "pattern": "^[0-9a-f]{64}$",
                "description": "Exact base_workspace_revision currently recorded on the open draft before rebase; not the newer project-head revision."
            }
        },
        "required": ["draft_id", "expected_version", "expected_workspace_revision"],
        "additionalProperties": false
    })
}

fn mutation_output_schema() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            "draft": draft_record_schema(),
            "replayed": {"type": "boolean"},
            "workspace_mutated": {"type": "boolean"},
            "replayed_prefix_bytes_removed": {"type": "integer", "minimum": 0},
            "appended_bytes": {"type": "integer", "minimum": 0},
            "reconciled_after_publication": {"type": "boolean"},
            "recovery": {
                "anyOf": [
                    {"type": "null"},
                    {
                        "type": "object",
                        "properties": {
                            "kind": {"type": "string"},
                            "binding_source": {"type": "string"},
                            "source_arguments_sha256": digest_schema(),
                            "complete_prefix_bytes": {"type": "integer", "minimum": 0},
                            "skipped_replayed_prefix_bytes": {"type": "integer", "minimum": 0},
                            "staged_bytes": {"type": "integer", "minimum": 1, "maximum": 65536},
                            "discarded_complete_prefix_bytes": {"type": "integer", "minimum": 0},
                            "maximum_staged_bytes": {"type": "integer", "minimum": 1, "maximum": 65536}
                        },
                        "required": [
                            "kind", "binding_source", "source_arguments_sha256",
                            "complete_prefix_bytes", "skipped_replayed_prefix_bytes",
                            "staged_bytes", "discarded_complete_prefix_bytes",
                            "maximum_staged_bytes"
                        ],
                        "additionalProperties": false
                    }
                ]
            },
            "file_receipt": {
                "anyOf": [
                    {"type": "null"},
                    {
                        "type": "object",
                        "properties": {
                            "operation_id": id_schema(),
                            "path": {"type": "string"},
                            "created": {"type": "boolean"},
                            "previous_sha256": {
                                "anyOf": [{"type": "null"}, digest_schema()]
                            },
                            "sha256": digest_schema(),
                            "bytes": {"type": "integer", "minimum": 0}
                        },
                        "required": [
                            "operation_id", "path", "created", "previous_sha256", "sha256", "bytes"
                        ],
                        "additionalProperties": false
                    }
                ]
            },
            "project_refresh": project_refresh_output_schema(),
            "research_grounding": research_grounding_output_schema(),
            "continuation_tail": {
                "anyOf": [
                    {"type": "null"},
                    inspection_output_schema()
                ],
                "description": "Bounded authoritative draft suffix returned by draft.append; use its version, offset, total_bytes, and content directly instead of calling draft.inspect only to recover the continuation boundary."
            }
        },
        "required": [
            "draft", "replayed", "workspace_mutated", "replayed_prefix_bytes_removed",
            "appended_bytes", "reconciled_after_publication", "file_receipt", "recovery"
        ],
        "additionalProperties": false
    })
}

fn research_grounding_output_schema() -> Value {
    json!({
        "type": "object",
        "description": "Content-bound controller receipt emitted when a JSON draft attributes factual content to retained citation-gated research sources.",
        "properties": {
            "version": {"type": "integer", "minimum": 1},
            "algorithm_revision": {"type": "string", "minLength": 1},
            "artifact_sha256": digest_schema(),
            "report_evidence_sha256": {
                "type": "array",
                "minItems": 1,
                "items": digest_schema()
            },
            "matched_source_ids": {
                "type": "array",
                "minItems": 1,
                "items": {"type": "string", "minLength": 1}
            },
            "checked_literals": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "json_pointer": {"type": "string"},
                        "literal": {"type": "string", "minLength": 1},
                        "source_id": {"type": "string", "minLength": 1}
                    },
                    "required": ["json_pointer", "literal", "source_id"],
                    "additionalProperties": false
                }
            },
            "integrity_sha256": digest_schema()
        },
        "required": [
            "version", "algorithm_revision", "artifact_sha256",
            "report_evidence_sha256", "matched_source_ids", "checked_literals",
            "integrity_sha256"
        ],
        "additionalProperties": false
    })
}

fn inspection_output_schema() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            "draft": draft_record_schema(),
            "offset": {"type": "integer", "minimum": 0},
            "returned_bytes": {"type": "integer", "minimum": 0},
            "total_bytes": {"type": "integer", "minimum": 0},
            "has_more": {"type": "boolean"},
            "next_offset": {
                "anyOf": [
                    {"type": "null"},
                    {"type": "integer", "minimum": 0}
                ]
            },
            "content": {"type": "string"}
        },
        "required": [
            "draft", "offset", "returned_bytes", "total_bytes", "has_more",
            "next_offset", "content"
        ],
        "additionalProperties": false
    })
}

fn draft_record_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "draft_id": id_schema(),
            "task_id": id_schema(),
            "path": {"type": "string"},
            "base_workspace_revision": digest_schema(),
            "preimage_sha256": {"anyOf": [{"type": "null"}, digest_schema()]},
            "content_sha256": digest_schema(),
            "accepted_bytes": {"type": "integer", "minimum": 0},
            "append_count": {"type": "integer", "minimum": 0},
            "version": {"type": "integer", "minimum": 1},
            "status": {"enum": ["open", "committed", "abandoned"]},
            "created_by_action_id": id_schema(),
            "updated_by_action_id": id_schema(),
            "created_at_ms": {"type": "integer"},
            "updated_at_ms": {"type": "integer"}
        },
        "required": [
            "draft_id", "task_id", "path", "base_workspace_revision", "preimage_sha256",
            "content_sha256", "accepted_bytes", "append_count", "version", "status",
            "created_by_action_id", "updated_by_action_id", "created_at_ms", "updated_at_ms"
        ],
        "additionalProperties": false
    })
}

fn id_schema() -> Value {
    json!({"type": "string", "minLength": 36, "maxLength": 36})
}

fn described_id_schema(description: &str) -> Value {
    json!({
        "type": "string",
        "minLength": 36,
        "maxLength": 36,
        "description": description,
    })
}

fn digest_schema() -> Value {
    json!({"type": "string", "pattern": "^[0-9a-f]{64}$"})
}
