use crate::catalog::{
    CatalogError, EffectClass, QualificationState, ToolDescriptor, ToolHealth, ToolName,
    ToolRegistration, ToolResourceCost, ToolVersion,
};
use local_ai_core::{CapabilityName, EgressPolicy, Locality, Sha256Digest};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const FILE_LIST_TOOL: &str = "file.list";
pub const FILE_READ_TOOL: &str = "file.read";
pub const FILE_REPLACE_TOOL: &str = "file.replace";
pub const FILE_EDIT_TOOL: &str = "file.edit";
pub const FILE_PATCH_TOOL: &str = "file.patch";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FilesystemToolIdentity {
    pub version: ToolVersion,
    pub adapter_revision: String,
    pub adapter_sha256: Sha256Digest,
    pub qualification: QualificationState,
    pub qualification_evidence_sha256: Option<Sha256Digest>,
    pub health: ToolHealth,
}

// Keeping the closely related schemas together makes their shared
// identity and capability mapping auditable.
#[allow(clippy::too_many_lines)]
pub fn filesystem_tool_registrations(
    identity: &FilesystemToolIdentity,
) -> Result<Vec<ToolRegistration>, CatalogError> {
    let read = CapabilityName::parse("file.read")
        .map_err(|_| CatalogError::InvalidDescriptor("built-in file.read capability"))?;
    let write = CapabilityName::parse("file.write")
        .map_err(|_| CatalogError::InvalidDescriptor("built-in file.write capability"))?;
    Ok(vec![
        registration(
            identity,
            FILE_LIST_TOOL,
            "List project directory",
            "List directory entries; directory=\".\" is project root.",
            &["file", "list", "directory"],
            EffectClass::ReadOnly,
            read.clone(),
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "directory": {
                        "type": ["string", "null"],
                        "maxLength": 4096,
                        "description": "Use null, an empty string, or . for the project root; otherwise use a project-relative directory."
                    }
                },
                "required": ["directory"],
                "additionalProperties": false
            }),
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "entries": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "path": {"type": "string"},
                                "kind": {"enum": ["file", "directory", "symlink", "other"]}
                            },
                            "required": ["path", "kind"],
                            "additionalProperties": false
                        }
                    }
                },
                "required": ["entries"],
                "additionalProperties": false
            }),
        )?,
        registration(
            identity,
            FILE_READ_TOOL,
            "Read project file or directory",
            "Read files or directory entries. start_line alone=one line; paired or omitted bounds return up to128 lines. next_start_line continues. Function mode reads full bodies/searches siblings; no line bounds. save_for_next_turn requests post-compaction reuse. For binaries use mode=binary for format, SHA-256 and a bounded hex preview.",
            &["file", "read", "text", "source", "function", "definition", "binary", "hex"],
            EffectClass::ReadOnly,
            read,
            path_input_schema(),
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "text": {"type": "string"},
                    "numbered_text": {"type": "string"},
                    "start_line": {"type": "integer", "minimum": 1},
                    "end_line": {"type": "integer", "minimum": 0},
                    "total_lines": {"type": "integer", "minimum": 0},
                    "truncated": {"type": "boolean"},
                    "next_start_line": {"type": "integer", "minimum": 1},
                    "bytes": {"type": "integer", "minimum": 0},
                    "encoding": {"enum":["utf-8","utf-8-bom","utf-16le","utf-16be"]},
                    "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"}
                    ,"save_for_next_turn":{"type":"boolean"},
                    "mode":{"enum":["file","function","binary"]},
                    "format":{"enum":["pe","elf","xilinx_bit","png","jpeg","zip","pdf","unknown"]},
                    "offset_bytes":{"type":"integer","minimum":0},
                    "preview_bytes":{"type":"integer","minimum":0,"maximum":512},
                    "hex":{"type":"string","pattern":"^[0-9a-f]*$","maxLength":1024},
                    "next_offset_bytes":{"type":"integer","minimum":1},
                    "functions":{"type":"array","items":{"type":"object"}},
                    "missing_functions":{"type":"array","items":{"type":"string"}},
                    "ambiguous_functions":{"type":"array","items":{"type":"string"}},
                    "matches":{"type":"array","items":{"type":"object"}},
                    "entries":{"type":"array","items":{"type":"object"}},
                    "write_id":{"type":"string"},"source":{"const":"draft"},"next_offset":{"type":"integer","minimum":0},
                    "search_complete":{"type":"boolean"},
                    "search_skipped":{"type":"array","items":{"type":"object"}}
                },
                "anyOf": [
                    {"required":["path","text","bytes","sha256"]},
                    {"required":["entries"]},
                    {"properties":{"mode":{"const":"binary"}},
                     "required":["mode","path","bytes","sha256","format","offset_bytes","preview_bytes","hex","truncated"]}
                ],
                "additionalProperties": false
            }),
        )?,
        registration(
            identity,
            FILE_REPLACE_TOOL,
            "Create or overwrite one complete small project file",
            "Write one complete UTF-8 file atomically, creating parent directories. Existing files require overwrite=true and a checked base digest. Use file.edit for targeted changes or drafts for large files.",
            &["file", "write", "whole-file", "create", "overwrite"],
            EffectClass::WorkspaceMutation,
            write.clone(),
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "path": {"type": "string", "minLength": 1, "maxLength": 4096},
                    "expected_sha256": {
                        "type": ["string", "null"],
                        "pattern": "^[0-9a-f]{64}$",
                        "description": "Optional exact preimage digest. Omit for creation or with overwrite true, which binds the current digest in the controller. A supplied digest must match."
                    },
                    "overwrite": {
                        "type": "boolean",
                        "description": "Set true to replace an existing file without supplying a digest. Defaults to false for creation."
                    },
                    "text": {"type": "string", "description": "Complete UTF-8 file contents, never a partial fragment."}
                },
                "required": ["path", "text"],
                "additionalProperties": false
            }),
            mutation_output_schema(),
        )?,
        registration(
            identity,
            FILE_EDIT_TOOL,
            "Replace exact old and new text in an existing project file",
            "Apply exact old/new text edits atomically. Each old text must match once; edits must not overlap. The file digest is checked before writing.",
            &[
                "file", "edit", "repair", "replace", "text", "exact", "old", "new", "targeted",
            ],
            EffectClass::WorkspaceMutation,
            write.clone(),
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "path": {"type": "string", "minLength": 1, "maxLength": 4096},
                    "edits": {
                        "type": "array", "minItems": 1, "maxItems": 32,
                        "items": {
                            "type": "object",
                            "properties": {
                                "old": {"type": "string", "minLength": 1},
                                "new": {"type": "string"}
                            },
                            "required": ["old", "new"],
                            "additionalProperties": false
                        }
                    }
                },
                "required": ["path", "edits"],
                "additionalProperties": false
            }),
            mutation_output_schema(),
        )?,
        registration(
            identity,
            FILE_PATCH_TOOL,
            "Patch exact text or selected lines",
            "Atomic existing-file patch: old_text+new_text, edits, OR ranges. Copy text without line numbers; empty replacement deletes. Unique matches; original coordinates; no overlap. Exact bytes win; multiline copies tolerate uniform LF/CRLF and preserve endings. Single-line terminators stay exact.",
            &[
                "file", "patch", "inspect", "edit", "context", "lines", "range", "targeted",
                "atomic",
            ],
            EffectClass::WorkspaceMutation,
            write,
            json!({
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "additionalProperties": false,
    "oneOf": [
        {
            "required": [
                "ranges"
            ]
        },
        {
            "required": [
                "edits"
            ]
        },
        {
            "required": [
                "old_text",
                "new_text"
            ]
        }
    ],
    "properties": {
        "edits": {
            "description": "Each old must match once. Copy spaces and other characters exactly; add context or optional bounds for repeated text. Empty new deletes the match.",
            "items": {
                "additionalProperties": false,
                "dependentRequired": {
                    "end_line": [
                        "start_line"
                    ]
                },
                "properties": {
                    "end_line": {
                        "description": "Inclusive search end; requires start_line.",
                        "minimum": 1,
                        "type": "integer"
                    },
                    "new": {
                        "maxLength": 16384,
                        "type": "string"
                    },
                    "old": {
                        "maxLength": 16384,
                        "minLength": 1,
                        "type": "string"
                    },
                    "start_line": {
                        "description": "Optional 1-based search start; alone targets one line. Omit both bounds to search the file.",
                        "minimum": 1,
                        "type": "integer"
                    }
                },
                "required": [
                    "old",
                    "new"
                ],
                "type": "object"
            },
            "maxItems": 32,
            "minItems": 1,
            "type": "array"
        },
        "path": {
            "maxLength": 4096,
            "minLength": 1,
            "type": "string"
        },
        "ranges": {
            "description": "Whole-line edits. Default mode replace; empty new_lines deletes. Insert modes use a single-line anchor; line 1 inserts into an existing empty file. Preserve LF/CRLF.",
            "items": {
                "additionalProperties": false,
                "properties": {
                    "end_line": {
                        "description": "Inclusive end.",
                        "minimum": 1,
                        "type": "integer"
                    },
                    "mode": {
                        "enum": [
                            "replace",
                            "insert_before",
                            "insert_after"
                        ]
                    },
                    "new_lines": {
                        "items": {
                            "maxLength": 16384,
                            "type": "string"
                        },
                        "maxItems": 128,
                        "type": "array"
                    },
                    "start_line": {
                        "description": "1-based start; end_line defaults to this line.",
                        "minimum": 1,
                        "type": "integer"
                    }
                },
                "required": [
                    "start_line",
                    "new_lines"
                ],
                "type": "object"
            },
            "maxItems": 32,
            "minItems": 1,
            "type": "array"
        },
        "old_text": {
            "maxLength": 16384,
            "minLength": 1,
            "type": "string"
        },
        "new_text": {
            "maxLength": 16384,
            "type": "string"
        }
    },
    "required": [
        "path"
    ],
    "type": "object",
    "dependentRequired": {
        "old_text": [
            "new_text"
        ],
        "new_text": [
            "old_text"
        ]
    }
}),
            mutation_output_schema(),
        )?,
    ])
}

fn mutation_output_schema() -> Value {
    json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "operation_id": {"type": "string"},
                    "path": {"type": "string"},
                    "created": {"type": "boolean"},
                    "previous_sha256": {
                        "type": ["string", "null"],
                        "pattern": "^[0-9a-f]{64}$"
                    },
                    "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                    "bytes": {"type": "integer", "minimum": 0},
                    "project_refresh": project_refresh_output_schema(),
                    "read_view_advisory": {
                        "type": "object",
                        "properties": {
                            "code": {"const": "line_view_stale_or_missing"},
                            "blocking": {"const": false},
                            "message": {"type": "string"}
                        },
                        "required": ["code", "blocking", "message"],
                        "additionalProperties": false
                    },
                    "previews": {
                        "type": "array", "maxItems": 32,
                        "items": {
                            "type": "object",
                            "properties": {
                                "path": {"type": "string"},
                                "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                                "text": {"type": "string"},
                                "numbered_text": {"type": "string"},
                                "start_line": {"type": "integer", "minimum": 1},
                                "end_line": {"type": "integer", "minimum": 0},
                                "total_lines": {"type": "integer", "minimum": 0},
                                "truncated": {"type": "boolean"},
                                "next_start_line": {"type": "integer", "minimum": 1}
                            },
                            "required": ["path", "sha256", "text", "numbered_text", "start_line", "end_line", "total_lines", "truncated"],
                            "additionalProperties": false
                        }
                    }
                },
                "required": [
                    "operation_id", "path", "created", "previous_sha256", "sha256", "bytes"
                ],
                "additionalProperties": false
    })
}

pub(crate) fn project_refresh_output_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "ticket": {
                "type": "object",
                "properties": {
                    "action_id": {"type": "string", "format": "uuid"},
                    "ticket_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                    "project_id": {"type": "string", "format": "uuid"},
                    "path": {"type": "string", "minLength": 1, "maxLength": 4096},
                    "prior_snapshot_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                    "prior_workspace_revision": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                    "prior_path_sha256": {
                        "type": ["string", "null"],
                        "pattern": "^[0-9a-f]{64}$"
                    },
                    "prior_path_bytes": {"type": ["integer", "null"], "minimum": 0},
                    "status": {
                        "enum": ["prepared", "published_pending_refresh", "refreshed", "canceled"]
                    },
                    "prepared_at": {"type": "string", "minLength": 1}
                },
                "required": [
                    "action_id", "ticket_sha256", "project_id", "path",
                    "prior_snapshot_sha256", "prior_workspace_revision",
                    "prior_path_sha256", "prior_path_bytes", "status", "prepared_at"
                ],
                "additionalProperties": false
            },
            "workspace_mutated": {"type": "boolean"},
            "project_context_current": {"type": "boolean"},
            "reconciled_after_interruption": {"type": "boolean"},
            "current_snapshot_sha256": {
                "type": ["string", "null"], "pattern": "^[0-9a-f]{64}$"
            },
            "current_workspace_revision": {
                "type": ["string", "null"], "pattern": "^[0-9a-f]{64}$"
            },
            "current_manifest_sha256": {
                "type": ["string", "null"], "pattern": "^[0-9a-f]{64}$"
            },
            "created_paths": {"type": "array", "items": {"type": "string"}},
            "changed_paths": {"type": "array", "items": {"type": "string"}},
            "deleted_paths": {"type": "array", "items": {"type": "string"}},
            "refresh_error": {"type": ["string", "null"]},
            "settled_at": {"type": "string", "minLength": 1}
        },
        "required": [
            "ticket", "workspace_mutated", "project_context_current",
            "reconciled_after_interruption", "current_snapshot_sha256",
            "current_workspace_revision", "current_manifest_sha256", "created_paths",
            "changed_paths", "deleted_paths", "refresh_error", "settled_at"
        ],
        "additionalProperties": false
    })
}

#[allow(clippy::too_many_arguments)]
fn registration(
    identity: &FilesystemToolIdentity,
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
            title: title.into(),
            summary: summary.into(),
            keywords: keywords
                .iter()
                .map(|keyword| (*keyword).to_owned())
                .collect(),
            effects: vec![effect],
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline,
            required_capabilities: vec![capability],
            resource_cost: ToolResourceCost {
                expected_memory_mib: Some(8),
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

fn path_input_schema() -> Value {
    if local_ai_core::tool_presentation::var("LOCAL_AI_SIMPLE_FILE_DRAFTS").as_deref()==Ok("1") {
        return json!({"oneOf":[published_path_input_schema(),{
            "type":"object","properties":{
              "write_id":{"type":"string","description":"Draft handle from file.write, scoped to this chat/task."},
              "start_line":{"type":"integer","minimum":1},"end_line":{"type":"integer","minimum":1},
              "line_numbers":{"type":"boolean","default":true},
              "offset_bytes":{"type":"integer","minimum":0},"max_bytes":{"type":"integer","minimum":1,"maximum":16384}
            },"not":{"anyOf":[{"required":["offset_bytes","start_line"]},{"required":["max_bytes","start_line"]}]},"required":["write_id"],"dependentRequired":{"end_line":["start_line"]},"additionalProperties":false
        }]});
    }
    published_path_input_schema()
}
fn published_path_input_schema() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            "mode": {"enum":["file","function","binary"],"default":"file","description":"file reads text or directory entries. function requires functions and omits line bounds. binary reads format, size, SHA-256 and hex with offset_bytes and max_bytes; omit text options."},
            "offset_bytes":{"type":"integer","minimum":0,"description":"Binary mode only. Zero-based byte offset, default 0."},
            "max_bytes":{"type":"integer","minimum":1,"maximum":512,"description":"Binary mode only. Bytes to show in hex, default 256. Continue with next_offset_bytes."},
            "functions": {"type":"array","minItems":1,"maxItems":8,"uniqueItems":true,"items":{"type":"string","minLength":1,"maxLength":256},"description":"Requires mode=function; omit start_line/end_line. Select real source function names, not task labels or shell commands. Names or Class::method / outer::nested. Parsers: Python, Rust, C/C++, Verilog/SystemVerilog, VHDL. Full bodies include nested code and decorators; documents/unsupported code use file mode."},
            "path": {"type": "string", "minLength": 1, "maxLength": 4096, "description":"Project-relative file or directory. A directory returns entries; path=. lists project-root children. Directory listing forbids line bounds and function mode. Retained research documents are not files: use research.select read_source with document_sha256, not research:// URIs."},
            "line_numbers": {"type": "boolean", "default": true, "description": "Numbered by default; false requests plain text. Selected ranges always include numbers."},
            "save_for_next_turn":{"type":"boolean","default":false,"description":"Request this observed version/range in the first turn after compaction, within the shared 2000-token file allowance. Changed versions are reported instead of replayed. False cancels an earlier saved selection for this path."},
            "start_line": {"type": "integer", "minimum": 1,
                "description": "File mode only. 1-based inclusive start; when end_line is omitted, read exactly this line. Beyond EOF returns empty text."},
            "end_line": {"type": "integer", "minimum": 1,
                "description": "File mode only; omit functions and pair with start_line. Inclusive requested end; may exceed EOF. Returns at most 128 available lines with actual bounds and next_start_line if more were requested."}
        },
        "required": ["path"],
        "dependentRequired": {"end_line": ["start_line"], "functions":["mode"]},
        "oneOf":[
            {"properties":{"mode":{"const":"file"}},"not":{"anyOf":[{"required":["functions"]},{"required":["offset_bytes"]},{"required":["max_bytes"]}]}},
            {"properties":{"mode":{"const":"function"}},"required":["mode","functions"],
             "not":{"anyOf":[{"required":["start_line"]},{"required":["end_line"]},{"required":["offset_bytes"]},{"required":["max_bytes"]}]}},
            {"properties":{"mode":{"const":"binary"}},"required":["mode"],
             "not":{"anyOf":[{"required":["functions"]},{"required":["start_line"]},{"required":["end_line"]},
                            {"required":["line_numbers"]},{"required":["save_for_next_turn"]}]}}
        ],
        "additionalProperties": false
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListArguments {
    directory: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PathArguments {
    path: String,
    #[serde(default)]
    mode: ReadMode,
    #[serde(default)]
    functions: Vec<String>,
    #[serde(default = "default_line_numbers")]
    line_numbers: bool,
    start_line: Option<usize>,
    end_line: Option<usize>,
    offset_bytes: Option<u64>,
    max_bytes: Option<usize>,
    #[serde(default)]
    save_for_next_turn: Option<bool>,
}

#[derive(Clone, Copy, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all="snake_case")]
enum ReadMode { #[default] File, Function, Binary }

const fn default_line_numbers() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplaceArguments {
    path: String,
    expected_sha256: Option<Sha256Digest>,
    #[serde(default)]
    overwrite: bool,
    text: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditArguments {
    path: String,
    edits: Vec<local_ai_controller::SealedRepositoryTextEdit>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContextPatchHunk {
    #[serde(default)]
    context_before: Vec<String>,
    old_lines: Vec<String>,
    new_lines: Vec<String>,
    #[serde(default)]
    context_after: Vec<String>,
}

#[derive(Clone, Debug)]
struct PatchArguments {
    path: String,
    hunks: Vec<ContextPatchHunk>,
    ranges: Vec<LinePatchRange>,
    edits: Vec<RangeTextEdit>,
}

// The declared single-edit wire form maps to the existing exact-edit engine.
// Preserve raw action arguments in evidence; never guess names or mixed forms.
impl<'de> Deserialize<'de> for PatchArguments {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut value = Value::deserialize(deserializer)?;
        if let Some(object) = value.as_object_mut() {
            if object.contains_key("old_text") || object.contains_key("new_text") {
                if ["edits", "ranges", "hunks"].iter().any(|key|object.contains_key(*key)) {
                    return Err(serde::de::Error::custom("choose single old_text/new_text OR edits OR ranges; do not mix forms"));
                }
                let old = object.remove("old_text").and_then(|v|v.as_str().filter(|s|!s.is_empty()).map(str::to_owned))
                    .ok_or_else(||serde::de::Error::custom("old_text must be a nonempty string"))?;
                let new = object.remove("new_text").and_then(|v|v.as_str().map(str::to_owned))
                    .ok_or_else(||serde::de::Error::custom("new_text must be a string; use empty string to delete"))?;
                object.insert("edits".into(),json!([{"old":old,"new":new}]));
            }
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Canonical {
            path: String,
            #[serde(default)] hunks: Vec<ContextPatchHunk>,
            #[serde(default)] ranges: Vec<LinePatchRange>,
            #[serde(default)] edits: Vec<RangeTextEdit>,
        }
        let args: Canonical = serde_json::from_value(value).map_err(serde::de::Error::custom)?;
        Ok(Self {path:args.path,hunks:args.hunks,ranges:args.ranges,edits:args.edits})
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinePatchRange {
    start_line: usize,
    end_line: Option<usize>,
    new_lines: Vec<String>,
    #[serde(default)]
    mode: LinePatchMode,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum LinePatchMode {
    #[default]
    Replace,
    InsertBefore,
    InsertAfter,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RangeTextEdit {
    start_line: Option<usize>,
    end_line: Option<usize>,
    old: String,
    new: String,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum ContextPatchMatchMode {
    Exact,
    IgnoreTrailingWhitespace,
    IgnoreSurroundingWhitespace,
}

#[derive(Clone, Debug, Serialize)]
struct ContextPatchCandidate {
    line: usize,
    excerpt: String,
}

#[derive(Clone, Debug, Serialize)]
struct ContextPatchFailure {
    reason: &'static str,
    hunk_index: usize,
    match_count: usize,
    candidates: Vec<ContextPatchCandidate>,
}

#[derive(Clone, Debug)]
struct SourceLine<'a> {
    start: usize,
    content_end: usize,
    end: usize,
    text: &'a str,
}

#[derive(Clone, Debug)]
struct ResolvedContextPatch {
    start: usize,
    end: usize,
    replacement: String,
    #[allow(dead_code)]
    match_mode: ContextPatchMatchMode,
}

fn source_lines(content: &str) -> Vec<SourceLine<'_>> {
    let mut result = Vec::new();
    let mut start = 0;
    for segment in content.split_inclusive('\n') {
        let end = start + segment.len();
        let without_lf = segment.strip_suffix('\n').unwrap_or(segment);
        let text = if segment.ends_with('\n') {
            without_lf.strip_suffix('\r').unwrap_or(without_lf)
        } else {
            without_lf
        };
        let content_end = start + text.len();
        result.push(SourceLine {
            start,
            content_end,
            end,
            text,
        });
        start = end;
    }
    result
}

fn patch_line_matches(actual: &str, expected: &str, mode: ContextPatchMatchMode) -> bool {
    match mode {
        ContextPatchMatchMode::Exact => actual == expected,
        ContextPatchMatchMode::IgnoreTrailingWhitespace => {
            actual.trim_end_matches([' ', '\t']) == expected.trim_end_matches([' ', '\t'])
        }
        ContextPatchMatchMode::IgnoreSurroundingWhitespace => {
            actual.trim_matches([' ', '\t']) == expected.trim_matches([' ', '\t'])
        }
    }
}

fn patch_sequence_matches(
    actual: &[SourceLine<'_>],
    expected: &[String],
    mode: ContextPatchMatchMode,
) -> bool {
    actual.len() == expected.len()
        && actual
            .iter()
            .zip(expected)
            .all(|(actual, expected)| patch_line_matches(actual.text, expected, mode))
}

fn patch_match_positions(
    lines: &[SourceLine<'_>],
    hunk: &ContextPatchHunk,
    mode: ContextPatchMatchMode,
) -> Vec<usize> {
    if hunk.old_lines.len() > lines.len() {
        return Vec::new();
    }
    let mut positions = Vec::new();
    for start in 0..=lines.len() - hunk.old_lines.len() {
        let end = start + hunk.old_lines.len();
        if start < hunk.context_before.len()
            || end + hunk.context_after.len() > lines.len()
            || !patch_sequence_matches(&lines[start..end], &hunk.old_lines, mode)
            || !patch_sequence_matches(
                &lines[start - hunk.context_before.len()..start],
                &hunk.context_before,
                mode,
            )
            || !patch_sequence_matches(
                &lines[end..end + hunk.context_after.len()],
                &hunk.context_after,
                mode,
            )
        {
            continue;
        }
        positions.push(start);
    }
    positions
}

fn patch_excerpt(lines: &[SourceLine<'_>], position: usize) -> ContextPatchCandidate {
    let start = position.saturating_sub(1);
    let end = (position + 2).min(lines.len());
    let mut excerpt = lines[start..end]
        .iter()
        .map(|line| line.text)
        .collect::<Vec<_>>()
        .join("\n");
    excerpt.truncate(512);
    ContextPatchCandidate {
        line: position.saturating_add(1),
        excerpt,
    }
}

fn approximate_patch_candidates(
    lines: &[SourceLine<'_>],
    hunk: &ContextPatchHunk,
) -> Vec<ContextPatchCandidate> {
    let needle = hunk
        .old_lines
        .first()
        .or_else(|| hunk.context_before.last())
        .or_else(|| hunk.context_after.first())
        .map(|line| line.trim())
        .unwrap_or_default();
    let words = needle
        .split(|character: char| !character.is_alphanumeric() && character != '_')
        .filter(|word| word.len() >= 2)
        .collect::<Vec<_>>();
    let mut ranked = lines
        .iter()
        .enumerate()
        .filter_map(|(index, line)| {
            let score = words
                .iter()
                .filter(|word| line.text.contains(**word))
                .count();
            (score > 0).then_some((score, index))
        })
        .collect::<Vec<_>>();
    ranked.sort_unstable_by(|left, right| right.cmp(left));
    ranked.dedup_by_key(|(_, index)| *index);
    ranked
        .into_iter()
        .take(3)
        .map(|(_, index)| patch_excerpt(lines, index))
        .collect()
}

fn preferred_line_ending(content: &str) -> &'static str {
    if content.matches("\r\n").count() > content.matches('\n').count() / 2 {
        "\r\n"
    } else {
        "\n"
    }
}

fn render_patch_lines(lines: &[String], line_ending: &str, terminated: bool) -> String {
    let mut rendered = lines.join(line_ending);
    if terminated && !lines.is_empty() {
        rendered.push_str(line_ending);
    }
    rendered
}

fn normalize_patch_lines(chunks: &[String]) -> Vec<String> {
    let mut lines = Vec::new();
    for chunk in chunks {
        if chunk.is_empty() {
            lines.push(String::new());
        } else {
            lines.extend(chunk.lines().map(str::to_owned));
        }
    }
    lines
}

fn normalize_context_patch_hunk(hunk: &ContextPatchHunk) -> ContextPatchHunk {
    ContextPatchHunk {
        context_before: normalize_patch_lines(&hunk.context_before),
        old_lines: normalize_patch_lines(&hunk.old_lines),
        new_lines: normalize_patch_lines(&hunk.new_lines),
        context_after: normalize_patch_lines(&hunk.context_after),
    }
}

fn contextual_patch_conflicts(left: &ResolvedContextPatch, right: &ResolvedContextPatch) -> bool {
    if left.start == left.end {
        return left.start >= right.start && left.start <= right.end;
    }
    if right.start == right.end {
        return right.start >= left.start && right.start <= left.end;
    }
    left.start < right.end && right.start < left.end
}

#[allow(clippy::too_many_lines)]
fn apply_contextual_patches(
    content: &str,
    hunks: &[ContextPatchHunk],
) -> Result<String, ContextPatchFailure> {
    if hunks.is_empty() || hunks.len() > 32 {
        return Err(ContextPatchFailure {
            reason: "invalid_hunk_count",
            hunk_index: 0,
            match_count: 0,
            candidates: Vec::new(),
        });
    }
    let lines = source_lines(content);
    let line_ending = preferred_line_ending(content);
    let modes = [
        ContextPatchMatchMode::Exact,
        ContextPatchMatchMode::IgnoreTrailingWhitespace,
        ContextPatchMatchMode::IgnoreSurroundingWhitespace,
    ];
    let normalized_hunks = hunks
        .iter()
        .map(normalize_context_patch_hunk)
        .collect::<Vec<_>>();
    let mut resolved = Vec::with_capacity(hunks.len());
    for (hunk_index, hunk) in normalized_hunks.iter().enumerate() {
        let invalid_line = hunk
            .context_before
            .iter()
            .chain(&hunk.old_lines)
            .chain(&hunk.new_lines)
            .chain(&hunk.context_after)
            .any(|line| line.contains(['\n', '\r']));
        if invalid_line
            || hunk.context_before.len() > 16
            || hunk.context_after.len() > 16
            || hunk.old_lines.len() > 128
            || hunk.new_lines.len() > 128
            || (hunk.old_lines.is_empty()
                && hunk.context_before.is_empty()
                && hunk.context_after.is_empty())
            || (hunk.old_lines.is_empty() && hunk.new_lines.is_empty())
        {
            return Err(ContextPatchFailure {
                reason: "invalid_hunk",
                hunk_index,
                match_count: 0,
                candidates: Vec::new(),
            });
        }
        let mut selected = None;
        for mode in modes {
            let positions = patch_match_positions(&lines, hunk, mode);
            if positions.len() == 1 {
                selected = Some((positions[0], mode));
                break;
            }
            if positions.len() > 1 {
                return Err(ContextPatchFailure {
                    reason: "ambiguous_context",
                    hunk_index,
                    match_count: positions.len(),
                    candidates: positions
                        .into_iter()
                        .take(3)
                        .map(|position| patch_excerpt(&lines, position))
                        .collect(),
                });
            }
        }
        let Some((position, match_mode)) = selected else {
            return Err(ContextPatchFailure {
                reason: "context_not_found",
                hunk_index,
                match_count: 0,
                candidates: approximate_patch_candidates(&lines, hunk),
            });
        };
        let (start, end, replacement) = if hunk.old_lines.is_empty() {
            let offset = lines.get(position).map_or(content.len(), |line| line.start);
            let at_end = position == lines.len();
            let content_terminated = content.ends_with('\n');
            let mut replacement =
                render_patch_lines(&hunk.new_lines, line_ending, !at_end || content_terminated);
            if at_end && !content.is_empty() && !content_terminated {
                replacement.insert_str(0, line_ending);
            }
            (offset, offset, replacement)
        } else {
            let first = &lines[position];
            let last = &lines[position + hunk.old_lines.len() - 1];
            let terminated = last.end > last.content_end;
            (
                first.start,
                last.end,
                render_patch_lines(&hunk.new_lines, line_ending, terminated),
            )
        };
        resolved.push(ResolvedContextPatch {
            start,
            end,
            replacement,
            match_mode,
        });
    }
    resolved.sort_unstable_by_key(|patch| (patch.start, patch.end));
    for pair in resolved.windows(2) {
        if contextual_patch_conflicts(&pair[0], &pair[1]) {
            return Err(ContextPatchFailure {
                reason: "overlapping_hunks",
                hunk_index: 0,
                match_count: 0,
                candidates: Vec::new(),
            });
        }
    }
    let mut next = content.to_owned();
    for patch in resolved.into_iter().rev() {
        next.replace_range(patch.start..patch.end, &patch.replacement);
    }
    Ok(next)
}

fn line_patch_failure(reason: &'static str, index: usize) -> ContextPatchFailure {
    ContextPatchFailure {
        reason,
        hunk_index: index,
        match_count: 0,
        candidates: Vec::new(),
    }
}

fn selected_lines<'a>(
    lines: &'a [SourceLine<'a>],
    start: usize,
    end: usize,
    index: usize,
) -> Result<&'a [SourceLine<'a>], ContextPatchFailure> {
    if start == 0 || end < start || end > lines.len() {
        return Err(line_patch_failure("invalid_line_range", index));
    }
    Ok(&lines[start - 1..end])
}

// Original contextual hunks are decoded only for retained pinned actions.
// The current registration exposes ranges or exact literal edits.
fn resolve_line_range(
    content: &str,
    lines: &[SourceLine<'_>],
    range: &LinePatchRange,
    index: usize,
) -> Result<ResolvedContextPatch, ContextPatchFailure> {
    let end_line = range.end_line.unwrap_or(range.start_line);
    let new_lines = normalize_patch_lines(&range.new_lines);
    if new_lines.len() > 128
        || new_lines
            .iter()
            .any(|line| line.chars().count() > 16384 || line.contains('\0'))
    {
        return Err(line_patch_failure("invalid_replacement_lines", index));
    }
    // An existing zero-byte file has no real line to select. Only explicit
    // insertion at its sole boundary is valid; publication retains the normal
    // captured-preimage check and atomic project-refresh path.
    if content.is_empty()
        && range.start_line == 1
        && end_line == 1
        && matches!(range.mode, LinePatchMode::InsertBefore | LinePatchMode::InsertAfter)
    {
        if new_lines.is_empty() {
            return Err(line_patch_failure("invalid_insertion_anchor", index));
        }
        return Ok(ResolvedContextPatch {
            start: 0,
            end: 0,
            replacement: render_patch_lines(&new_lines, preferred_line_ending(content), true),
            match_mode: ContextPatchMatchMode::Exact,
        });
    }
    let selected = selected_lines(lines, range.start_line, end_line, index)?;
    let first = &selected[0];
    let last = selected.last().expect("nonempty range");
    let ending = if first.end > first.content_end {
        &content[first.content_end..first.end]
    } else {
        preferred_line_ending(content)
    };
    let (start, end, replacement) = match range.mode {
        LinePatchMode::Replace => (
            first.start,
            last.end,
            render_patch_lines(&new_lines, ending, last.end > last.content_end),
        ),
        LinePatchMode::InsertBefore | LinePatchMode::InsertAfter => {
            if range.start_line != end_line || new_lines.is_empty() {
                return Err(line_patch_failure("invalid_insertion_anchor", index));
            }
            if matches!(range.mode, LinePatchMode::InsertBefore) {
                (
                    first.start,
                    first.start,
                    render_patch_lines(&new_lines, ending, true),
                )
            } else if last.end > last.content_end {
                (
                    last.end,
                    last.end,
                    render_patch_lines(&new_lines, ending, true),
                )
            } else {
                // Appending to an unterminated EOF preserves its EOF style.
                (
                    last.end,
                    last.end,
                    format!("{ending}{}", render_patch_lines(&new_lines, ending, false)),
                )
            }
        }
    };
    Ok(ResolvedContextPatch {
        start,
        end,
        replacement,
        match_mode: ContextPatchMatchMode::Exact,
    })
}

// Numbered model views deliberately omit duplicate raw text and render LF.
// Match that view without relaxing spaces, identifiers or explicit bounds.
// Byte-exact requests still take priority, including intentional EOL changes.
fn logical_line_ending_positions(region: &str, old: &str, limit: usize) -> Vec<(usize, usize)> {
    if !old.contains('\n') || (!region.contains("\r\n") && !old.contains("\r\n")) {
        return Vec::new();
    }
    let logical_region = region.replace("\r\n", "\n");
    let logical_old = old.replace("\r\n", "\n");
    // A one-line pattern that names a terminator remains byte-exact. This
    // preserves explicit boundary/terminator edits; the new view repair is for
    // copying multiline source code out of a normalized numbered view.
    if logical_old.lines().count() < 2 {
        return Vec::new();
    }
    let raw_offset = |logical_offset: usize| {
        let bytes = region.as_bytes();
        let mut raw = 0;
        let mut logical = 0;
        while logical < logical_offset {
            raw += if bytes[raw] == b'\r' && bytes.get(raw + 1) == Some(&b'\n') { 2 } else { 1 };
            logical += 1;
        }
        raw
    };
    logical_region.char_indices()
        .filter(|(offset, _)| logical_region[*offset..].starts_with(&logical_old))
        .take(limit)
        .map(|(start, _)| (raw_offset(start), raw_offset(start + logical_old.len())))
        .collect()
}

fn resolve_range_text_edit(
    content: &str,
    lines: &[SourceLine<'_>],
    edit: &RangeTextEdit,
    index: usize,
) -> Result<ResolvedContextPatch, ContextPatchFailure> {
    let (begin, end, bounded) = match (edit.start_line, edit.end_line) {
        (None, None) => (0, content.len(), false),
        (Some(start), end) => {
            let selected = selected_lines(lines, start, end.unwrap_or(start), index)?;
            (selected[0].start, selected.last().expect("nonempty range").end, true)
        }
        _ => return Err(line_patch_failure("invalid_line_range", index)),
    };
    // The region includes selected terminators, but never the next line's text.
    let region = &content[begin..end];
    if edit.old.is_empty() || edit.old.contains('\0') || edit.new.contains('\0') {
        return Err(line_patch_failure("invalid_text_edit", index));
    }
    let mut matches = region
        .char_indices()
        .filter(|(offset, _)| region[*offset..].starts_with(&edit.old))
        .take(2)
        .map(|(offset, _)| (offset, offset + edit.old.len()))
        .collect::<Vec<_>>();
    let mut replacement = edit.new.clone();
    if matches.is_empty() {
        matches = logical_line_ending_positions(region, &edit.old, 2);
        if let [(start, end)] = matches.as_slice() {
            let matched = &region[*start..*end];
            let crlf = matched.matches("\r\n").count();
            let newline_count = matched.bytes().filter(|byte| *byte == b'\n').count();
            // Mixed-ending spans require an exact request, so normalization
            // cannot choose which physical representation the owner intended.
            if crlf != 0 && crlf != newline_count {
                return Err(line_patch_failure("mixed_line_endings_need_exact_text", index));
            }
            let logical_new = edit.new.replace("\r\n", "\n");
            replacement = if crlf == 0 { logical_new } else { logical_new.replace('\n', "\r\n") };
        }
    }
    if matches.len() != 1 {
        let mut failure = line_patch_failure(
            if matches.is_empty() {
                if bounded { "text_not_found_in_range" } else { "text_not_found" }
            } else {
                if bounded { "ambiguous_text_in_range" } else { "ambiguous_text" }
            },
            index,
        );
        failure.match_count = matches.len();
        // Show exact current locations, including matches outside an explicit
        // range, but never silently widen that range or choose an ambiguous edit.
        let mut candidates = content.char_indices()
            .filter(|(offset, _)| content[*offset..].starts_with(&edit.old))
            .take(8)
            .map(|(offset, _)| offset).collect::<Vec<_>>();
        if candidates.is_empty() {
            candidates = logical_line_ending_positions(content, &edit.old, 8)
                .into_iter().map(|(start, _)| start).collect();
        }
        failure.candidates = candidates.into_iter()
            .map(|offset| {
                let line = content[..offset].bytes().filter(|byte| *byte == b'\n').count() + 1;
                ContextPatchCandidate {
                    line,
                    excerpt: lines.get(line - 1).map_or_else(String::new,
                        |source| source.text.chars().take(160).collect()),
                }
            }).collect();
        return Err(failure);
    }
    let start = begin + matches[0].0;
    Ok(ResolvedContextPatch {
        start,
        end: begin + matches[0].1,
        replacement,
        match_mode: ContextPatchMatchMode::Exact,
    })
}

fn apply_patch_arguments(
    content: &str,
    arguments: &PatchArguments,
) -> Result<(String, Vec<usize>), ContextPatchFailure> {
    if arguments.ranges.is_empty() && arguments.edits.is_empty() {
        return apply_contextual_patches(content, &arguments.hunks).map(|text| (text, Vec::new()));
    }
    if !arguments.hunks.is_empty()
        || (!arguments.ranges.is_empty() && !arguments.edits.is_empty())
        || arguments.ranges.len() + arguments.edits.len() > 32
    {
        return Err(line_patch_failure("invalid_patch_mode", 0));
    }
    let lines = source_lines(content);
    let mut resolved = Vec::new();
    for (index, range) in arguments.ranges.iter().enumerate() {
        resolved.push(resolve_line_range(content, &lines, range, index)?);
    }
    for (index, edit) in arguments.edits.iter().enumerate() {
        resolved.push(resolve_range_text_edit(content, &lines, edit, index)?);
    }
    resolved.sort_unstable_by_key(|patch| (patch.start, patch.end));
    if resolved
        .windows(2)
        .any(|pair| contextual_patch_conflicts(&pair[0], &pair[1]))
    {
        return Err(line_patch_failure("overlapping_ranges", 0));
    }
    let mut next = String::new();
    let mut cursor = 0;
    let mut changed_offsets = Vec::new();
    for patch in resolved {
        next.push_str(&content[cursor..patch.start]);
        changed_offsets.push(next.len());
        next.push_str(&patch.replacement);
        cursor = patch.end;
    }
    next.push_str(&content[cursor..]);
    let changed_lines = changed_offsets
        .into_iter()
        .map(|offset| next[..offset].bytes().filter(|byte| *byte == b'\n').count() + 1)
        .collect();
    Ok((next, changed_lines))
}

fn numbered_preview(content: &str, start: usize, end: usize, budget: &mut usize) -> Value {
    let lines = source_lines(content);
    let total = lines.len();
    let start = start.max(1).min(total.max(1));
    let end = end.min(total);
    let mut numbered = String::new();
    let mut actual_end = start.saturating_sub(1);
    let mut truncated = false;
    for (index, line) in lines
        .iter()
        .enumerate()
        .take(end)
        .skip(start.saturating_sub(1))
    {
        let row = format!("{}: {}\n", index + 1, line.text);
        if row.len() > *budget {
            truncated = true;
            break;
        }
        numbered.push_str(&row);
        *budget -= row.len();
        actual_end = index + 1;
    }
    let text = if actual_end >= start {
        &content[lines[start - 1].start..lines[actual_end - 1].end]
    } else {
        ""
    };
    json!({"text": text, "start_line": start, "end_line": actual_end, "total_lines": total,
        "numbered_text": numbered, "truncated": truncated})
}

#[derive(Serialize)]
struct ListOutput<T> {
    entries: Vec<T>,
}

mod native_executor {
    use super::{
        EditArguments, FILE_EDIT_TOOL, FILE_LIST_TOOL, FILE_PATCH_TOOL, FILE_READ_TOOL,
        FILE_REPLACE_TOOL, ListArguments, ListOutput, PatchArguments, PathArguments, ReadMode,
        ReplaceArguments, apply_patch_arguments, numbered_preview, source_lines,
    };
    use crate::catalog::{CatalogError, PinnedToolAttempt, ToolCatalog};
    use crate::filesystem::{
        FileWriteReceipt, FileWriteRequest, FilesystemError, NativeProjectFilesystem, ProjectPath, FileKind,
    };
    use local_ai_controller::sealed_repository::apply_text_edits;
    use local_ai_controller::{
        ActionObservation, ActionProposal, ActionReconciler, ActionStatus, ToolExecutor,
    };
    use local_ai_core::Sha256Digest;
    use local_ai_project::{ProjectCatalog, ProjectCatalogError, ProjectMutationReceipt};
    use local_ai_store::{EvidenceError, EvidenceStore};
    use serde::Serialize;
    use serde_json::{Value, json};
    use std::fmt::Write as _;
    use thiserror::Error;

    fn binary_format(bytes: &[u8]) -> &'static str {
        if bytes.starts_with(b"MZ")
            && bytes.get(0x3c..0x40)
                .and_then(|offset| <[u8; 4]>::try_from(offset).ok())
                .map(u32::from_le_bytes)
                .is_some_and(|offset| {
                    bytes.get(offset as usize..).is_some_and(|tail| tail.starts_with(b"PE\0\0"))
                })
        {
            "pe"
        } else if bytes.starts_with(b"\x7fELF") {
            "elf"
        } else if bytes.starts_with(b"\0\x09\x0f\xf0\x0f\xf0\x0f\xf0\x0f\xf0\0\0\x01a") {
            "xilinx_bit"
        } else if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            "png"
        } else if bytes.starts_with(b"\xff\xd8\xff") {
            "jpeg"
        } else if matches!(bytes.get(..4), Some(b"PK\x03\x04" | b"PK\x05\x06" | b"PK\x07\x08")) {
            "zip"
        } else if bytes.starts_with(b"%PDF-") {
            "pdf"
        } else {
            "unknown"
        }
    }

    pub struct FilesystemToolExecutor<'a> {
        filesystem: &'a NativeProjectFilesystem,
        evidence: &'a EvidenceStore,
        catalog: &'a ToolCatalog,
        attempt: PinnedToolAttempt,
        project_catalog: Option<&'a mut ProjectCatalog>,
        project_observed_at: Option<&'a str>,
    }

    struct ReconciledReplace {
        path: ProjectPath,
        prior_path_sha256: Option<Sha256Digest>,
        expected_postimage_sha256: Sha256Digest,
        expected_postimage_bytes: u64,
        project_refresh: ProjectMutationReceipt,
        published: bool,
    }

    impl<'a> FilesystemToolExecutor<'a> {
        #[must_use]
        pub const fn new(
            filesystem: &'a NativeProjectFilesystem,
            evidence: &'a EvidenceStore,
            catalog: &'a ToolCatalog,
            attempt: PinnedToolAttempt,
        ) -> Self {
            Self {
                filesystem,
                evidence,
                catalog,
                attempt,
                project_catalog: None,
                project_observed_at: None,
            }
        }

        #[must_use]
        pub const fn new_with_project_catalog(
            filesystem: &'a NativeProjectFilesystem,
            evidence: &'a EvidenceStore,
            catalog: &'a ToolCatalog,
            attempt: PinnedToolAttempt,
            project_catalog: &'a mut ProjectCatalog,
            project_observed_at: &'a str,
        ) -> Self {
            Self {
                filesystem,
                evidence,
                catalog,
                attempt,
                project_catalog: Some(project_catalog),
                project_observed_at: Some(project_observed_at),
            }
        }

        fn finish<T: Serialize>(
            &self,
            proposal: &ActionProposal,
            result: Result<T, FilesystemError>,
        ) -> Result<ActionObservation, FilesystemToolExecutorError> {
            match result {
                Ok(value) => {
                    let output = serde_json::to_value(value)?;
                    self.catalog.validate_output(&self.attempt, &output)?;
                    self.observation(
                        proposal,
                        ActionStatus::Passed,
                        "filesystem tool completed",
                        output,
                    )
                }
                Err(error) => self.observation(
                    proposal,
                    ActionStatus::Failed,
                    "filesystem tool returned a recoverable error",
                    json!({
                        "error_code": filesystem_error_code(&error),
                        "message": filesystem_error_message(&proposal.action_kind, &error),
                    }),
                ),
            }
        }

        fn observation(
            &self,
            proposal: &ActionProposal,
            status: ActionStatus,
            summary: &str,
            output: Value,
        ) -> Result<ActionObservation, FilesystemToolExecutorError> {
            let receipt = self.evidence.put_bytes(&serde_json::to_vec(&output)?)?;
            Ok(ActionObservation {
                action_id: proposal.action_id,
                status,
                summary: summary.into(),
                output,
                evidence_sha256: Some(receipt.sha256),
            })
        }

        fn read_with_project_inspection(
            &mut self,
            proposal: &ActionProposal,
        ) -> Result<ActionObservation, FilesystemToolExecutorError> {
            let arguments: PathArguments = crate::decode_tool_arguments(proposal.input.clone())?;
            if arguments.path.starts_with("research://") {
                let document = arguments.path.strip_prefix("research://doc:")
                    .filter(|value| value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()));
                return self.observation(
                    proposal,
                    ActionStatus::Failed,
                    "Retained research text must be read with research.select",
                    json!({"error_code":"research_document_not_project_file",
                        "message":"file.read accepts project-relative paths. Use research.select operation=read_source with the retained document_sha256 and byte offsets; use list_sources if its identity is unknown. No file was read or changed.",
                        "path":arguments.path,"next_tool":"research.select",
                        "suggested_arguments":document.map(|digest| json!({"operation":"read_source","document_sha256":digest,"byte_start":0,"max_bytes":16384})),
                        "workspace_mutated":false}),
                );
            }
            if arguments.mode==ReadMode::File {
                let directory = if matches!(arguments.path.as_str(), "" | ".") { Ok(None) }
                    else { ProjectPath::parse(arguments.path.clone()).map(Some) };
                if let Ok(directory)=directory
                    && let Ok(entries)=self.filesystem.list(directory.as_ref()) {
                    if arguments.start_line.is_some() || arguments.end_line.is_some() {
                        return self.observation(proposal, ActionStatus::Failed, "Directory listing does not accept line bounds",
                            json!({"error_code":"directory_line_bounds","path":arguments.path,"workspace_mutated":false}));
                    }
                    return self.finish(proposal, Ok(ListOutput { entries }));
                }
            }
            if arguments.mode==ReadMode::Function {return self.read_functions(proposal, &arguments)}
            if arguments.mode == ReadMode::Binary {
                return self.read_binary(proposal, &arguments);
            }
            let mut detected_encoding="utf-8";
            let read = ProjectPath::parse(arguments.path.clone()).and_then(|path| {
                match self.filesystem.read_text(&path) {
                    Ok(mut source)=>{if source.text.starts_with('\u{feff}') {source.text.remove(0);detected_encoding="utf-8-bom";}Ok(source)},
                    Err(FilesystemError::NonUtf8File)=>{
                        let raw=self.filesystem.read_file_bytes(&path)?;
                        let (text,encoding)=crate::filesystem::text_encoding::decode(&raw.content).ok_or(FilesystemError::NonUtf8File)?;
                        detected_encoding=encoding;
                        Ok(crate::filesystem::FileRead{path,bytes:raw.content.len() as u64,text,sha256:raw.sha256})
                    },
                    Err(error)=>Err(error)
                }
            });
            let source = match read {
                Ok(source) => source,
                Err(FilesystemError::NonUtf8File) => {
                    return self.observation(proposal, ActionStatus::Failed,
                        "Text read encountered a binary file",
                        json!({"error_code":"non_utf8_file","path":arguments.path,
                            "message":"Not valid UTF-8 or BOM-marked UTF-16 text. Use mode=binary to inspect its bytes.",
                            "suggested_arguments":{"path":arguments.path,"mode":"binary"},
                            "workspace_mutated":false}));
                }
                Err(error) if matches!(error, FilesystemError::NotFound | FilesystemError::NotAFile) => {
                    let not_file = matches!(error, FilesystemError::NotAFile);
                    let query = std::path::Path::new(&arguments.path).file_name()
                        .and_then(|name| name.to_str()).unwrap_or(&arguments.path);
                    return self.observation(proposal, ActionStatus::Failed,
                        "Requested path could not be read; no file was changed",
                        json!({"error_code":if not_file {"not_a_file"} else {"not_found"},
                            "message":error.to_string(),"path":arguments.path,
                            "next_tool":if not_file {"file.read"} else {"project.search"},
                            "suggested_arguments":if not_file {json!({"path":arguments.path})} else {json!({"query":query,"limit":16})},
                            "instruction":if not_file {"For directory entries use file.read with path and no line bounds or function mode."} else {"Find the exact current project-relative path with project.search or list its parent directory using file.read, then retry file.read. No alternate path was substituted."},
                            "workspace_mutated":false}));
                }
                Err(error) => return self.finish::<Value>(proposal, Err(error)),
            };
            let selected = match (arguments.start_line, arguments.end_line) {
                (None, None) | (Some(_), _) => {
                    let start=arguments.start_line.unwrap_or(1);
                    let end=arguments.end_line.unwrap_or(if arguments.start_line.is_some() {start} else {128});
                    let lines = source_lines(&source.text);
                    if start == 0 || end < start {
                        return self.observation(
                            proposal,
                            ActionStatus::Failed,
                            "file.read requires start_line >= 1 and end_line >= start_line",
                            json!({"error_code": "invalid_read_range", "total_lines": lines.len(),
                                    "workspace_mutated": false}),
                        );
                    }
                    if start > lines.len() {
                        Some((
                            lines.len() + 1,
                            lines.len(),
                            source.text.len(),
                            source.text.len(),
                        ))
                    } else {
                        let end = end.min(lines.len()).min(start.saturating_add(127));
                        Some((start, end, lines[start - 1].start, lines[end - 1].end))
                    }
                }
                _ => {
                    return self.observation(
                        proposal,
                        ActionStatus::Failed,
                        "file.read needs both start_line and end_line",
                        json!({"error_code": "invalid_read_range", "workspace_mutated": false}),
                    );
                }
            };
            // An empty range beyond EOF reveals no existing lines and must
            // not authorize a patch against an otherwise unread file.
            if let Some(project) = self.project_catalog.as_deref()
                && (selected.is_none_or(|(_, _, begin, end)| begin < end) || source.text.is_empty())
            {
                project.record_file_inspection(source.path.as_str(), source.sha256)?;
            }
            let mut output = serde_json::to_value(&source)?;
            output["encoding"]=json!(detected_encoding);
            if selected.is_some() || arguments.line_numbers {
                let (start, end) = selected.map_or(
                    (1, source_lines(&source.text).len()),
                    |(start, end, _, _)| (start, end),
                );
                let mut budget = source.text.len().saturating_mul(8).saturating_add(1024);
                let preview = if selected.is_some_and(|(_, _, begin, end)| begin == end) {
                    json!({"numbered_text": "", "start_line": start, "end_line": end,
                        "total_lines": source_lines(&source.text).len()})
                } else {
                    numbered_preview(&source.text, start, end, &mut budget)
                };
                let object = output.as_object_mut().expect("file read object");
                for name in ["numbered_text", "start_line", "end_line", "total_lines"] {
                    if name != "numbered_text" || arguments.line_numbers || arguments.start_line.is_some() {
                        object.insert(name.into(), preview[name].clone());
                    }
                }
                if let Some((_, actual_end, _, _)) = selected {
                    let more = arguments
                        .end_line
                        .unwrap_or(if arguments.start_line.is_some() {start} else {128})
                        .min(source_lines(&source.text).len())
                        > actual_end;
                    object.insert("truncated".into(), Value::Bool(more));
                    if actual_end < source_lines(&source.text).len() {
                        object.insert("next_start_line".into(), json!(actual_end + 1));
                    }
                }
            }
            if let Some((_, _, begin, end)) = selected {
                output["text"] = Value::String(source.text[begin..end].into());
            }
            if let Some(save)=arguments.save_for_next_turn {output["save_for_next_turn"]=Value::Bool(save)}
            self.finish(proposal, Ok(output))
        }

        fn read_binary(
            &self,
            proposal: &ActionProposal,
            arguments: &PathArguments,
        ) -> Result<ActionObservation, FilesystemToolExecutorError> {
            let source = match ProjectPath::parse(arguments.path.clone())
                .and_then(|path| self.filesystem.read_file_bytes(&path))
            {
                Ok(source) => source,
                Err(error) => return self.finish::<Value>(proposal, Err(error)),
            };
            let offset = arguments.offset_bytes.unwrap_or(0);
            let start = usize::try_from(offset).unwrap_or(usize::MAX).min(source.content.len());
            let end = start.saturating_add(arguments.max_bytes.unwrap_or(256)).min(source.content.len());
            let preview = &source.content[start..end];
            let mut hex = String::with_capacity(preview.len() * 2);
            for byte in preview {
                write!(&mut hex, "{byte:02x}").expect("write to String");
            }
            let more = end < source.content.len();
            let mut output = json!({
                "mode":"binary","path":source.path,"bytes":source.content.len(),
                "sha256":source.sha256,"format":binary_format(&source.content),
                "offset_bytes":offset,"preview_bytes":preview.len(),"hex":hex,"truncated":more
            });
            if more {
                output["next_offset_bytes"] = json!(end);
            }
            self.finish(proposal, Ok(output))
        }


        fn read_functions(
            &mut self,
            proposal: &ActionProposal,
            arguments: &PathArguments,
        ) -> Result<ActionObservation, FilesystemToolExecutorError> {
            let path = match ProjectPath::parse(&arguments.path) {
                Ok(p) => p,
                Err(e) => return self.finish::<Value>(proposal, Err(e)),
            };
            let source = match self.filesystem.read_text(&path) {
                Ok(s) => Some(s),
                Err(FilesystemError::NotFound) => None,
                Err(FilesystemError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return self.finish::<Value>(proposal, Err(e)),
            };
            let definitions=match source.as_ref().map(|s|local_ai_project::function_source_ranges(path.as_str(),&s.text)).transpose() {
                    Ok(r)=>r.unwrap_or_default(),
                    Err(e)=>return self.observation(proposal,ActionStatus::Failed,"function source could not be parsed",json!({"error_code":e.diagnostic_code(),"message":e.to_string(),"path":path,"sha256":source.as_ref().map(|s|s.sha256),"next_tool":"file.read","mode":"file","workspace_mutated":false})),
                };
            let mut functions = Vec::new();
            let mut missing = Vec::new();
            let mut ambiguous = Vec::new();
            let mut matches = Vec::new();
            let normalize = |s: &str| s.replace('.', "::");
            for requested in &arguments.functions {
                let selected = definitions
                    .iter()
                    .filter(|d| d.name == *requested || d.qualified_name == normalize(requested))
                    .collect::<Vec<_>>();
                match selected.as_slice() {
                    [] => missing.push(requested.clone()),
                    [d] => {
                        let source = source.as_ref().expect("definition has source");
                        let lines = source_lines(&source.text);
                        let start = d.span.start_line as usize;
                        let end = (d.span.end_line as usize).min(lines.len());
                        let mut budget = source.text.len().saturating_mul(8).saturating_add(1024);
                        let preview = numbered_preview(&source.text, start, end, &mut budget);
                        functions.push(json!({"path":path,"name":d.name,"qualified_name":d.qualified_name,"start_line":start,"end_line":end,"total_lines":lines.len(),"text":&source.text[lines[start-1].start..lines[end-1].end],"numbered_text":preview["numbered_text"],"sha256":source.sha256,"bytes":source.bytes,"truncated":false}));
                    }
                    many => {
                        ambiguous.push(requested.clone());
                        for d in many {
                            matches.push(json!({"requested":requested,"path":path,"name":d.name,"qualified_name":d.qualified_name,"start_line":d.span.start_line,"end_line":d.span.end_line,"sha256":source.as_ref().expect("definition source").sha256}))
                        }
                    }
                }
            }
            let mut search_complete = true;
            let mut skipped = Vec::new();
            if !missing.is_empty() {
                let parent = std::path::Path::new(path.as_str())
                    .parent()
                    .and_then(|p| p.to_str())
                    .filter(|p| !p.is_empty())
                    .map(ProjectPath::parse)
                    .transpose()?;
                let entries = match self.filesystem.list(parent.as_ref()) {
                    Ok(v) => v,
                    Err(e) => return self.finish::<Value>(proposal, Err(e)),
                };
                let mut checked = 0;
                for entry in entries {
                    if entry.kind != FileKind::File || entry.path == path {
                        continue;
                    }
                    if checked >= 128 {
                        search_complete = false;
                        break;
                    }
                    checked += 1;
                    let candidate = match self.filesystem.read_text(&entry.path) {
                        Ok(s) => s,
                        Err(_) => {
                            skipped.push(json!({"path":entry.path,"reason":"unreadable_source"}));
                            continue;
                        }
                    };
                    let ranges = match local_ai_project::function_source_ranges(
                        entry.path.as_str(),
                        &candidate.text,
                    ) {
                        Ok(r) => r,
                        Err(local_ai_project::FunctionReadError::UnsupportedLanguage) => continue,
                        Err(_) => {
                            skipped.push(json!({"path":entry.path,"reason":"incomplete_source"}));
                            continue;
                        }
                    };
                    for requested in &missing {
                        for d in ranges.iter().filter(|d| {
                            d.name == *requested || d.qualified_name == normalize(requested)
                        }) {
                            if matches.len() >= 64 {
                                search_complete = false;
                                break;
                            }
                            matches.push(json!({"requested":requested,"path":entry.path,"name":d.name,"qualified_name":d.qualified_name,"start_line":d.span.start_line,"end_line":d.span.end_line,"sha256":candidate.sha256}));
                        }
                    }
                }
            }
            if !functions.is_empty()
                && let (Some(project), Some(source)) =
                    (self.project_catalog.as_deref(), source.as_ref())
            {
                project.record_file_inspection(path.as_str(), source.sha256)?
            }
            // A location-only result must not masquerade as full-file source delivery.
            let mut output = json!({"mode":"function","path":path,"text":"","bytes":source.as_ref().map_or(0,|s|s.bytes),"sha256":source.as_ref().map_or_else(||Sha256Digest::hash(b""),|s|s.sha256),"functions":functions,"missing_functions":missing,"ambiguous_functions":ambiguous,"matches":matches,"search_complete":search_complete,"search_skipped":skipped});
            if let Some(save) = arguments.save_for_next_turn {
                output["save_for_next_turn"] = json!(save)
            }
            self.finish(proposal, Ok(output))
        }

        fn edit_with_project_refresh(
            &mut self,
            proposal: &ActionProposal,
            arguments: EditArguments,
        ) -> Result<ActionObservation, FilesystemToolExecutorError> {
            let project = self
                .project_catalog
                .as_deref()
                .ok_or(FilesystemToolExecutorError::ReconciliationProjectRequired)?;
            if project.load_mutation_ticket(proposal.action_id)?.is_some() {
                return self.reconcile_edit_with_project_refresh(proposal, arguments);
            }
            let prior = match ProjectPath::parse(arguments.path.clone())
                .and_then(|path| self.filesystem.read_text(&path))
            {
                Ok(prior) => prior,
                Err(error) => return self.finish::<Value>(proposal, Err(error)),
            };
            let text =
                match apply_text_edits(&prior.text, &arguments.edits, true) {
                    Ok(text) => text,
                    Err(error) => return self.observation(
                        proposal,
                        ActionStatus::Failed,
                        "exact text edit rejected without changing the file",
                        json!({"error_code": "exact_edit_rejected", "message": error.to_string(),
                           "workspace_mutated": false}),
                    ),
                };
            // Retain the bounded original bytes before the project ticket can
            // bind their digest and before publication. Recovery derives the
            // exact requested postimage from that immutable original and the
            // controller's pinned proposal, never from the live edited file.
            self.evidence.put_bytes(prior.text.as_bytes())?;
            self.replace_with_project_refresh(
                proposal,
                ReplaceArguments {
                    overwrite: false,
                    path: arguments.path,
                    expected_sha256: Some(prior.sha256),
                    text,
                },
            )
        }

        fn reconcile_edit_with_project_refresh(
            &mut self,
            proposal: &ActionProposal,
            arguments: EditArguments,
        ) -> Result<ActionObservation, FilesystemToolExecutorError> {
            let project = self
                .project_catalog
                .as_deref()
                .ok_or(FilesystemToolExecutorError::ReconciliationProjectRequired)?;
            let Some(ticket) = project.load_mutation_ticket(proposal.action_id)? else {
                let project_context_current = project.current_snapshot()?.is_some();
                return self.observation(
                    proposal,
                    ActionStatus::Failed,
                    "exact text edit was interrupted before durable preparation",
                    json!({"error_code": "interrupted_before_mutation_preparation",
                           "workspace_mutated": false, "project_context_current": project_context_current}),
                );
            };
            if ticket.path != arguments.path {
                return Err(FilesystemToolExecutorError::ReconciliationPostimageMismatch);
            }
            let (sha256, bytes) = ticket
                .prior_path_sha256
                .zip(ticket.prior_path_bytes)
                .ok_or(FilesystemToolExecutorError::ReconciliationPostimageMismatch)?;
            let prior = self.evidence.read_verified(
                sha256,
                bytes,
                u64::try_from(self.filesystem.max_file_bytes()).unwrap_or(u64::MAX),
            )?;
            let prior = String::from_utf8(prior)
                .map_err(|_| FilesystemToolExecutorError::ReconciliationPostimageMismatch)?;
            let text = apply_text_edits(&prior, &arguments.edits, true)
                .map_err(|_| FilesystemToolExecutorError::ReconciliationPostimageMismatch)?;
            self.reconcile_replace_with_project_refresh(
                proposal,
                ReplaceArguments {
                    overwrite: false,
                    path: arguments.path,
                    expected_sha256: Some(sha256),
                    text,
                },
            )
        }

        fn patch_with_project_refresh(
            &mut self,
            proposal: &ActionProposal,
            arguments: PatchArguments,
        ) -> Result<ActionObservation, FilesystemToolExecutorError> {
            let project = self
                .project_catalog
                .as_deref()
                .ok_or(FilesystemToolExecutorError::ReconciliationProjectRequired)?;
            if project.load_mutation_ticket(proposal.action_id)?.is_some() {
                return self.reconcile_patch_with_project_refresh(proposal, arguments);
            }
            let prior = match ProjectPath::parse(arguments.path.clone())
                .and_then(|path| self.filesystem.read_text(&path))
            {
                Ok(prior) => prior,
                Err(FilesystemError::NotFound) => {
                    return self.observation(
                        proposal,
                        ActionStatus::Failed,
                        "file.patch target does not exist; create it with file.write",
                        json!({
                            "error_code": "not_found",
                            "path": arguments.path,
                            "message": format!(
                                "File {:?} does not exist. file.patch edits existing files and cannot create a file. To create this file, use file.write with operation=complete and files:[{{path,text}}], supplying the actual complete contents as text. If the path is wrong, locate the existing file before patching. No file was changed.",
                                arguments.path
                            ),
                            "next_tool": "file.write",
                            "next_operation": "complete",
                            "workspace_mutated": false,
                        }),
                    );
                }
                Err(error) => return self.finish::<Value>(proposal, Err(error)),
            };
            // Read history is advisory. Bind this attempt to the current
            // preimage below without requiring an extra model read.
            let read_view_stale_or_missing =
                (!arguments.ranges.is_empty() || !arguments.edits.is_empty())
                    && project.inspected_file_sha256(&arguments.path)? != Some(prior.sha256);
            let (text, changed_lines) = match apply_patch_arguments(&prior.text, &arguments) {
                Ok(text) => text,
                Err(error) => {
                    return self.observation(
                        proposal,
                        ActionStatus::Failed,
                        "file.patch rejected without changing the file",
                        json!({
                            "error_code": if arguments.hunks.is_empty() { "range_patch_rejected" } else { "contextual_patch_rejected" },
                            "reason": error.reason,
                            "hunk_index": error.hunk_index,
                            "match_count": error.match_count,
                            "candidates": error.candidates,
                            "workspace_mutated": false,
                        }),
                    );
                }
            };
            self.evidence.put_bytes(prior.text.as_bytes())?;
            let path = arguments.path.clone();
            let postimage = text.clone();
            let result = self.replace_with_project_refresh(
                proposal,
                ReplaceArguments {
                    overwrite: false,
                    path: arguments.path,
                    expected_sha256: Some(prior.sha256),
                    text,
                },
            )?;
            let mut result = self.finish_patch_preview(result, &path, &postimage, &changed_lines)?;
            if read_view_stale_or_missing && result.status == ActionStatus::Passed {
                result.output["read_view_advisory"] = json!({
                    "code": "line_view_stale_or_missing",
                    "blocking": false,
                    "message": "The prior read is missing or stale; this patch was evaluated against the current file."
                });
                self.catalog.validate_output(&self.attempt, &result.output)?;
                result.evidence_sha256 = Some(
                    self.evidence.put_bytes(&serde_json::to_vec(&result.output)?)?.sha256,
                );
            }
            Ok(result)
        }

        fn finish_patch_preview(
            &self,
            mut result: ActionObservation,
            path: &str,
            text: &str,
            changed_lines: &[usize],
        ) -> Result<ActionObservation, FilesystemToolExecutorError> {
            if result.status == ActionStatus::Passed && !changed_lines.is_empty() {
                // Bind to precisely the postimage we published, never to an
                // externally changed version read during preview delivery.
                if let Some(project) = self.project_catalog.as_deref() {
                    project.record_file_inspection(path, Sha256Digest::hash(text.as_bytes()))?;
                }
                let mut budget = 8192;
                let previews = changed_lines
                    .iter()
                    .map(|line| {
                        let mut preview = numbered_preview(
                            text,
                            line.saturating_sub(2).max(1),
                            line + 5,
                            &mut budget,
                        );
                        preview["path"] = json!(path);
                        preview["sha256"] = json!(Sha256Digest::hash(text.as_bytes()).to_string());
                        if let (Some(end), Some(total)) = (preview["end_line"].as_u64(), preview["total_lines"].as_u64())
                            && end < total
                        {
                            preview["next_start_line"] = json!(end + 1);
                        }
                        preview
                    })
                    .collect::<Vec<_>>();
                result
                    .output
                    .as_object_mut()
                    .expect("mutation receipt")
                    .insert("previews".into(), json!(previews));
                self.catalog
                    .validate_output(&self.attempt, &result.output)?;
                result.evidence_sha256 = Some(
                    self.evidence
                        .put_bytes(&serde_json::to_vec(&result.output)?)?
                        .sha256,
                );
            }
            Ok(result)
        }

        fn reconcile_patch_with_project_refresh(
            &mut self,
            proposal: &ActionProposal,
            arguments: PatchArguments,
        ) -> Result<ActionObservation, FilesystemToolExecutorError> {
            let project = self
                .project_catalog
                .as_deref()
                .ok_or(FilesystemToolExecutorError::ReconciliationProjectRequired)?;
            let Some(ticket) = project.load_mutation_ticket(proposal.action_id)? else {
                let project_context_current = project.current_snapshot()?.is_some();
                return self.observation(
                    proposal,
                    ActionStatus::Failed,
                    "contextual patch was interrupted before durable preparation",
                    json!({
                        "error_code": "interrupted_before_mutation_preparation",
                        "workspace_mutated": false,
                        "project_context_current": project_context_current,
                    }),
                );
            };
            if ticket.path != arguments.path {
                return Err(FilesystemToolExecutorError::ReconciliationPostimageMismatch);
            }
            let (sha256, bytes) = ticket
                .prior_path_sha256
                .zip(ticket.prior_path_bytes)
                .ok_or(FilesystemToolExecutorError::ReconciliationPostimageMismatch)?;
            let prior = self.evidence.read_verified(
                sha256,
                bytes,
                u64::try_from(self.filesystem.max_file_bytes()).unwrap_or(u64::MAX),
            )?;
            let prior = String::from_utf8(prior)
                .map_err(|_| FilesystemToolExecutorError::ReconciliationPostimageMismatch)?;
            let (text, changed_lines) = apply_patch_arguments(&prior, &arguments)
                .map_err(|_| FilesystemToolExecutorError::ReconciliationPostimageMismatch)?;
            let path = arguments.path.clone();
            let postimage = text.clone();
            let result = self.reconcile_replace_with_project_refresh(
                proposal,
                ReplaceArguments {
                    overwrite: false,
                    path: arguments.path,
                    expected_sha256: Some(sha256),
                    text,
                },
            )?;
            self.finish_patch_preview(result, &path, &postimage, &changed_lines)
        }

        fn replace_with_project_refresh(
            &mut self,
            proposal: &ActionProposal,
            arguments: ReplaceArguments,
        ) -> Result<ActionObservation, FilesystemToolExecutorError> {
            let path = match ProjectPath::parse(arguments.path) {
                Ok(path) => path,
                Err(error) => return self.finish::<Value>(proposal, Err(error)),
            };
            let expected_postimage_sha256 = Sha256Digest::hash(arguments.text.as_bytes());
            let expected_postimage_bytes = u64::try_from(arguments.text.len()).unwrap_or(u64::MAX);
            let Some(project_catalog) = self.project_catalog.as_deref_mut() else {
                let expected_sha256 = if arguments.overwrite && arguments.expected_sha256.is_none()
                {
                    match self.filesystem.read_text(&path) {
                        Ok(prior) => Some(prior.sha256),
                        Err(FilesystemError::NotFound) => None,
                        Err(error) => return self.finish::<Value>(proposal, Err(error)),
                    }
                } else {
                    arguments.expected_sha256
                };
                return self.finish(
                    proposal,
                    self.filesystem.replace_text(&FileWriteRequest {
                        operation_id: proposal.action_id,
                        path,
                        expected_sha256,
                        text: arguments.text,
                    }),
                );
            };
            let observed_at = self
                .project_observed_at
                .expect("project catalog constructor supplies observed time");
            let mut preparation =
                project_catalog.prepare_target_mutation(proposal.action_id, path.as_str(), observed_at);
            if matches!(
                &preparation,
                Err(ProjectCatalogError::ContextStale | ProjectCatalogError::MissingSnapshot)
            ) {
                // Bootstrap an evidence anchor if needed; exact target checks
                // below guard publication independently of unrelated changes.
                preparation = project_catalog.refresh(observed_at).and_then(|_| {
                    project_catalog.prepare_target_mutation(proposal.action_id, path.as_str(), observed_at)
                });
            }
            let ticket = match preparation {
                Ok(ticket) => ticket,
                Err(error) => return self.observation(proposal, ActionStatus::Failed,
                    "project mutation ticket failed closed before workspace publication",
                    json!({"error_code":"project_mutation_prepare_failed", "message":error.to_string(), "workspace_mutated":false, "project_context_current":false})),
            };
            // The ticket binds the pinned controller-owned workspace version.
            // Never fill a stale model-supplied digest with a newer one.
            let expected_sha256 = if arguments.overwrite && arguments.expected_sha256.is_none() {
                ticket.prior_path_sha256
            } else {
                arguments.expected_sha256
            };
            let file_result = self.filesystem.replace_text(&FileWriteRequest {
                operation_id: proposal.action_id,
                path: path.clone(),
                expected_sha256,
                text: arguments.text,
            });
            let published = file_result.is_ok();
            let settlement =
                project_catalog.settle_mutation(proposal.action_id, published, observed_at);
            self.settled_replace_observation(
                proposal,
                &path,
                expected_postimage_sha256,
                expected_postimage_bytes,
                file_result,
                settlement,
            )
        }

        fn settled_replace_observation(
            &self,
            proposal: &ActionProposal,
            path: &ProjectPath,
            expected_postimage_sha256: Sha256Digest,
            expected_postimage_bytes: u64,
            file_result: Result<FileWriteReceipt, FilesystemError>,
            settlement: Result<ProjectMutationReceipt, ProjectCatalogError>,
        ) -> Result<ActionObservation, FilesystemToolExecutorError> {
            match (file_result, settlement) {
                (Ok(file_receipt), Ok(project_refresh)) => {
                    validate_replace_refresh(
                        &project_refresh,
                        &file_receipt.path,
                        file_receipt.previous_sha256,
                        file_receipt.sha256,
                        file_receipt.bytes,
                        true,
                    )?;
                    let mut output = serde_json::to_value(file_receipt)?;
                    output
                        .as_object_mut()
                        .expect("file receipt serializes as an object")
                        .insert(
                            "project_refresh".into(),
                            serde_json::to_value(&project_refresh)?,
                        );
                    self.catalog.validate_output(&self.attempt, &output)?;
                    self.observation(
                        proposal,
                        if project_refresh.project_context_current {
                            ActionStatus::Passed
                        } else {
                            ActionStatus::Failed
                        },
                        if project_refresh.project_context_current {
                            "filesystem mutation and project-context refresh completed"
                        } else {
                            "workspace mutated but project context remains invalid pending reconciliation"
                        },
                        output,
                    )
                }
                (Err(filesystem_error), Ok(project_refresh)) => {
                    validate_replace_refresh(
                        &project_refresh,
                        path,
                        project_refresh.ticket.prior_path_sha256,
                        expected_postimage_sha256,
                        expected_postimage_bytes,
                        false,
                    )?;
                    self.observation(
                        proposal,
                        ActionStatus::Failed,
                        "filesystem mutation failed without publishing requested bytes",
                        json!({
                            "error_code": filesystem_error_code(&filesystem_error),
                            "message": filesystem_error_message(&proposal.action_kind, &filesystem_error),
                            "project_refresh": project_refresh,
                        }),
                    )
                }
                (Ok(file_receipt), Err(_)) => self.observation(
                    proposal,
                    ActionStatus::Failed,
                    "workspace mutated but project refresh settlement failed closed",
                    json!({
                        "error_code": "project_mutation_settlement_failed",
                        "workspace_mutated": true,
                        "project_context_current": false,
                        "file_receipt": file_receipt,
                    }),
                ),
                (Err(filesystem_error), Err(_)) => self.observation(
                    proposal,
                    ActionStatus::Failed,
                    "filesystem mutation and project settlement both failed closed",
                    json!({
                        "error_code": filesystem_error_code(&filesystem_error),
                        "workspace_mutated": false,
                        "project_context_current": false,
                    }),
                ),
            }
        }

        fn reconcile_replace_with_project_refresh(
            &mut self,
            proposal: &ActionProposal,
            arguments: ReplaceArguments,
        ) -> Result<ActionObservation, FilesystemToolExecutorError> {
            let path = ProjectPath::parse(arguments.path)?;
            let expected_postimage_sha256 = Sha256Digest::hash(arguments.text.as_bytes());
            let expected_postimage_bytes = u64::try_from(arguments.text.len()).unwrap_or(u64::MAX);
            let observed = match self.filesystem.read_file_bytes(&path) {
                Ok(file) => Some((
                    file.sha256,
                    u64::try_from(file.content.len()).unwrap_or(u64::MAX),
                )),
                Err(FilesystemError::NotFound) => None,
                Err(error) => return Err(error.into()),
            };
            let Some(project_catalog) = self.project_catalog.as_deref_mut() else {
                return Err(FilesystemToolExecutorError::ReconciliationProjectRequired);
            };
            let observed_at = self
                .project_observed_at
                .ok_or(FilesystemToolExecutorError::ReconciliationProjectRequired)?;
            let ticket = project_catalog.load_mutation_ticket(proposal.action_id)?;
            let Some(ticket) = ticket else {
                let preimage = arguments.expected_sha256.map(|sha256| {
                    (
                        sha256,
                        observed
                            .filter(|(observed_sha256, _)| *observed_sha256 == sha256)
                            .map_or(0, |(_, bytes)| bytes),
                    )
                });
                if arguments.overwrite && arguments.expected_sha256.is_none()
                    || (arguments.expected_sha256.is_none() && observed.is_none())
                    || (arguments.expected_sha256.is_some() && observed == preimage)
                {
                    return self.observation(
                        proposal,
                        ActionStatus::Failed,
                        "filesystem mutation was interrupted before durable preparation",
                        json!({
                            "error_code": "interrupted_before_mutation_preparation",
                            "workspace_mutated": false,
                            "project_context_current": true,
                        }),
                    );
                }
                return Err(FilesystemToolExecutorError::ReconciliationPostimageMismatch);
            };
            if ticket.path != path.as_str()
                || !(arguments.overwrite && arguments.expected_sha256.is_none())
                    && ticket.prior_path_sha256 != arguments.expected_sha256
            {
                return Err(FilesystemToolExecutorError::ReconciliationPostimageMismatch);
            }
            let prior = ticket.prior_path_sha256.zip(ticket.prior_path_bytes);
            let published =
                if observed == Some((expected_postimage_sha256, expected_postimage_bytes)) {
                    true
                } else if observed == prior {
                    false
                } else {
                    return Err(FilesystemToolExecutorError::ReconciliationPostimageMismatch);
                };
            let project_refresh =
                project_catalog.settle_mutation(proposal.action_id, false, observed_at)?;
            validate_replace_refresh(
                &project_refresh,
                &path,
                ticket.prior_path_sha256,
                expected_postimage_sha256,
                expected_postimage_bytes,
                published,
            )?;
            self.reconciled_replace_observation(
                proposal,
                ReconciledReplace {
                    path,
                    prior_path_sha256: ticket.prior_path_sha256,
                    expected_postimage_sha256,
                    expected_postimage_bytes,
                    project_refresh,
                    published,
                },
            )
        }

        fn reconciled_replace_observation(
            &self,
            proposal: &ActionProposal,
            reconciled: ReconciledReplace,
        ) -> Result<ActionObservation, FilesystemToolExecutorError> {
            let ReconciledReplace {
                path,
                prior_path_sha256,
                expected_postimage_sha256,
                expected_postimage_bytes,
                project_refresh,
                published,
            } = reconciled;
            if !published {
                return self.observation(
                    proposal,
                    ActionStatus::Failed,
                    "filesystem mutation was interrupted before publishing requested bytes",
                    json!({
                        "error_code": "interrupted_before_publication",
                        "workspace_mutated": false,
                        "project_context_current": true,
                        "project_refresh": project_refresh,
                    }),
                );
            }
            let file_receipt = crate::FileWriteReceipt {
                operation_id: proposal.action_id,
                path,
                created: prior_path_sha256.is_none(),
                previous_sha256: prior_path_sha256,
                sha256: expected_postimage_sha256,
                bytes: expected_postimage_bytes,
            };
            let mut output = serde_json::to_value(file_receipt)?;
            output
                .as_object_mut()
                .expect("file receipt serializes as an object")
                .insert(
                    "project_refresh".into(),
                    serde_json::to_value(&project_refresh)?,
                );
            self.catalog.validate_output(&self.attempt, &output)?;
            self.observation(
                proposal,
                if project_refresh.project_context_current {
                    ActionStatus::Passed
                } else {
                    ActionStatus::Failed
                },
                if project_refresh.project_context_current {
                    "filesystem mutation exact postimage reconciled"
                } else {
                    "filesystem postimage exists but project context remains invalid"
                },
                output,
            )
        }
    }

    impl ToolExecutor for FilesystemToolExecutor<'_> {
        type Error = FilesystemToolExecutorError;

        fn execute(&mut self, proposal: &ActionProposal) -> Result<ActionObservation, Self::Error> {
            let result: Result<ActionObservation,Self::Error>=(|| {
                if proposal.action_id != self.attempt.action_id
                    || proposal.action_kind != self.attempt.tool.descriptor.name.as_str()
                    || !self
                        .attempt
                        .required_grants
                        .contains(&proposal.required_grant)
                {
                    return Err(FilesystemToolExecutorError::AttemptMismatch);
                }
                self.catalog
                    .validate_pinned_arguments(&self.attempt, &proposal.input)?;
                match proposal.action_kind.as_str() {
                    FILE_LIST_TOOL => {
                        let arguments: ListArguments = crate::decode_tool_arguments(proposal.input.clone())?;
                        let directory = match arguments.directory.as_deref() {
                            None | Some("" | ".") => Ok(None),
                            Some(directory) => ProjectPath::parse(directory).map(Some),
                        };
                        match directory {
                            Ok(directory) => self.finish(
                                proposal,
                                self.filesystem
                                    .list(directory.as_ref())
                                    .map(|entries| ListOutput { entries }),
                            ),
                            Err(error) => self.finish::<ListOutput<Value>>(proposal, Err(error)),
                        }
                    }
                    FILE_READ_TOOL => self.read_with_project_inspection(proposal),
                    FILE_REPLACE_TOOL => {
                        let arguments: ReplaceArguments =
                            crate::decode_tool_arguments(proposal.input.clone())?;
                        self.replace_with_project_refresh(proposal, arguments)
                    }
                    FILE_EDIT_TOOL => {
                        let arguments: EditArguments = crate::decode_tool_arguments(proposal.input.clone())?;
                        self.edit_with_project_refresh(proposal, arguments)
                    }
                    FILE_PATCH_TOOL => {
                        let arguments: PatchArguments = crate::decode_tool_arguments(proposal.input.clone())?;
                        self.patch_with_project_refresh(proposal, arguments)
                    }
                    _ => Err(FilesystemToolExecutorError::AttemptMismatch),
                }
            })();
            crate::recover_tool_argument_result(self.evidence,proposal,result)
        }
    }

    impl ActionReconciler for FilesystemToolExecutor<'_> {
        type Error = FilesystemToolExecutorError;

        fn reconcile(
            &mut self,
            proposal: &ActionProposal,
        ) -> Result<ActionObservation, Self::Error> {
            if proposal.action_id != self.attempt.action_id
                || !matches!(
                    proposal.action_kind.as_str(),
                    FILE_REPLACE_TOOL | FILE_EDIT_TOOL | FILE_PATCH_TOOL
                )
                || proposal.retry_safety != local_ai_core::RetrySafety::RequiresReconciliation
                || proposal.action_kind != self.attempt.tool.descriptor.name.as_str()
                || !self
                    .attempt
                    .required_grants
                    .contains(&proposal.required_grant)
            {
                return Err(FilesystemToolExecutorError::AttemptMismatch);
            }
            self.catalog
                .validate_pinned_arguments(&self.attempt, &proposal.input)?;
            if proposal.action_kind == FILE_EDIT_TOOL {
                let arguments: EditArguments = crate::decode_tool_arguments(proposal.input.clone())?;
                return self.reconcile_edit_with_project_refresh(proposal, arguments);
            }
            if proposal.action_kind == FILE_PATCH_TOOL {
                let arguments: PatchArguments = crate::decode_tool_arguments(proposal.input.clone())?;
                return self.reconcile_patch_with_project_refresh(proposal, arguments);
            }
            let arguments: ReplaceArguments = crate::decode_tool_arguments(proposal.input.clone())?;
            self.reconcile_replace_with_project_refresh(proposal, arguments)
        }
    }

    fn validate_replace_refresh(
        receipt: &ProjectMutationReceipt,
        path: &ProjectPath,
        prior_sha256: Option<Sha256Digest>,
        expected_postimage_sha256: Sha256Digest,
        expected_postimage_bytes: u64,
        published: bool,
    ) -> Result<(), FilesystemToolExecutorError> {
        if receipt.ticket.path != path.as_str()
            || receipt.ticket.prior_path_sha256 != prior_sha256
            || !receipt.project_context_current
            || receipt.workspace_mutated != published
            || receipt.current_snapshot_sha256.is_none()
            || receipt.current_workspace_revision.is_none()
            || receipt.current_manifest_sha256.is_none()
            || receipt.refresh_error.is_some()
        {
            return Err(FilesystemToolExecutorError::ReconciliationPostimageMismatch);
        }
        let target = path.as_str();
        let created = exact_optional_target_delta(&receipt.created_paths, target)?;
        let changed = exact_optional_target_delta(&receipt.changed_paths, target)?;
        let deleted = exact_optional_target_delta(&receipt.deleted_paths, target)?;
        let delta_count = u8::from(created) + u8::from(changed) + u8::from(deleted);
        let content_changed = prior_sha256 != Some(expected_postimage_sha256)
            || receipt.ticket.prior_path_bytes != Some(expected_postimage_bytes);
        let valid_delta = if !published || !content_changed {
            delta_count == 0
        } else if prior_sha256.is_none() {
            !changed && !deleted && delta_count <= 1
        } else {
            delta_count <= 1
        };
        if !valid_delta {
            return Err(FilesystemToolExecutorError::ReconciliationPostimageMismatch);
        }
        Ok(())
    }

    fn exact_optional_target_delta(
        paths: &[String],
        target: &str,
    ) -> Result<bool, FilesystemToolExecutorError> {
        // The refreshed manifest covers the shared project, so it can include
        // unrelated peer/Unity changes as well as our exact target. Those are
        // observations, not additional effects attributed to this mutation.
        match paths.iter().filter(|path| path.as_str() == target).count() {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(FilesystemToolExecutorError::ReconciliationPostimageMismatch),
        }
    }

    fn filesystem_error_message(tool: &str, error: &FilesystemError) -> String {
        if tool == FILE_REPLACE_TOOL && matches!(error, FilesystemError::ExpectedDigestRequired) {
            "Existing file: set overwrite true for a complete replacement; the controller binds its digest. An explicitly supplied expected_sha256 must match.".into()
        } else {
            error.to_string()
        }
    }

    fn filesystem_error_code(error: &FilesystemError) -> &'static str {
        match error {
            FilesystemError::InvalidLimits => "invalid_limits",
            FilesystemError::InvalidPath => "invalid_path",
            FilesystemError::RootNotDirectory => "root_not_directory",
            FilesystemError::InvalidWriteScope => "invalid_write_scope",
            FilesystemError::WriteOutsideScope => "write_outside_scope",
            FilesystemError::NotFound => "not_found",
            FilesystemError::NotAFile => "not_a_file",
            FilesystemError::NotADirectory => "not_a_directory",
            FilesystemError::NonUtf8Name => "non_utf8_name",
            FilesystemError::NonUtf8File => "non_utf8_file",
            FilesystemError::FileTooLarge { .. } => "file_too_large",
            FilesystemError::DirectoryTooLarge { .. } => "directory_too_large",
            FilesystemError::DirectoryCreationLimit { .. } => "directory_creation_limit",
            FilesystemError::ExpectedDigestRequired => "expected_digest_required",
            FilesystemError::ExpectedDigestForMissingFile => "expected_digest_for_missing_file",
            FilesystemError::StaleFile => "stale_file",
            FilesystemError::ResolutionRejected => "resolution_rejected",
            FilesystemError::CreateConflict => "create_conflict",
            FilesystemError::SourceLengthMismatch { .. } => "source_length_mismatch",
            FilesystemError::SourceDigestMismatch => "source_digest_mismatch",
            FilesystemError::Io(_) => "io",
        }
    }

    #[derive(Debug, Error)]
    pub enum FilesystemToolExecutorError {
    #[error("{0}")]
    Arguments(#[from] crate::ToolArgumentError),
        #[error("action does not match its exact pinned tool attempt")]
        AttemptMismatch,
        #[error("tool catalog contract failed: {0}")]
        Catalog(#[from] CatalogError),
        #[error("filesystem arguments or output JSON failed: {0}")]
        Json(#[from] serde_json::Error),
        #[error("evidence retention failed: {0}")]
        Evidence(#[from] EvidenceError),
        #[error("filesystem state inspection failed: {0}")]
        Filesystem(#[from] FilesystemError),
        #[error("project mutation state failed: {0}")]
        Project(#[from] ProjectCatalogError),
        #[error("filesystem reconciliation requires the exact project catalog")]
        ReconciliationProjectRequired,
        #[error("filesystem reconciliation found neither the exact preimage nor postimage")]
        ReconciliationPostimageMismatch,
    }
}

pub use native_executor::{FilesystemToolExecutor, FilesystemToolExecutorError};

#[cfg(test)]
#[path = "contextual_patch_tests.rs"]
mod contextual_patch_tests;
