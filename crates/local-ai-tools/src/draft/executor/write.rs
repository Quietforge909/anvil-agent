//! One model-facing writer over the retained transactional draft backend.
use super::{DraftToolExecutor, DraftToolExecutorError, HeadArguments};
use crate::draft::{DraftManagerError, DraftMutationReceipt};
use crate::filesystem::{FileKind, ProjectPath};
use local_ai_controller::{ActionObservation, ActionProposal, ActionStatus};
use local_ai_core::{
    ActionId, DraftId, FinishReason, IncompleteToolCall, Sha256Digest, ToolCallProposal,
};
use local_ai_store::{DraftRecord, DraftStatus};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use uuid::Uuid;

pub const FILE_WRITE_TOOL: &str = "file.write";

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct NewFile {
    path: ProjectPath,
    text: String,
    #[serde(default)]
    complete: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupFile { path: ProjectPath, text: String }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SingleWriteGroup { file: GroupFile, complete: bool }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchWriteGroup { files: Vec<GroupFile>, complete: bool }
#[derive(Deserialize)]
#[serde(untagged)]
enum WriteGroup { Single(SingleWriteGroup), Batch(BatchWriteGroup) }

fn flatten_write_groups(groups: Value) -> Option<Vec<NewFile>> {
    let groups: Vec<WriteGroup> = serde_json::from_value(groups).ok()?;
    if groups.is_empty() || groups.len()>8 { return None; }
    let mut files=Vec::new();
    for group in groups {
        let (items,complete)=match group {
            WriteGroup::Single(g)=>(vec![g.file],g.complete),
            WriteGroup::Batch(g)=>(g.files,g.complete),
        };
        if items.is_empty() || items.len()>8 || files.len()+items.len()>8 { return None; }
        files.extend(items.into_iter().map(|f|NewFile{path:f.path,text:f.text,complete}));
    }
    Some(files)
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum WriteArguments {
    New {
        files: Vec<NewFile>,
    },
    Append {
        write_id: DraftId,
        offset: u64,
        text: String,
        #[serde(default)]
        complete: bool,
    },
    Finish {
        write_id: DraftId,
    },
    Replace {
        write_id: DraftId,
    },
    Skip {
        write_id: DraftId,
    },
    Inspect {
        write_id: DraftId,
        #[serde(default)]
        path: Option<ProjectPath>,
        #[serde(default)]
        staged: bool,
        #[serde(default)]
        offset: usize,
        #[serde(default = "inspect_limit")]
        limit_bytes: usize,
    },
    Rebase {
        write_id: DraftId,
    },
}

// This controller annotation is admitted on model-facing action schemas, but
// an interrupted write cannot satisfy it. Accept only its two declared values
// during recovery and discard it before staging the canonical writer payload.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum RecoveryStepStatus {
    Completed,
    Implemented,
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum AnnotatedRecoveryArguments {
    New {
        files: Vec<NewFile>,
        #[serde(rename = "after_success_step_status")]
        _step_status: RecoveryStepStatus,
    },
    Append {
        write_id: DraftId,
        offset: u64,
        text: String,
        #[serde(default)]
        complete: bool,
        #[serde(rename = "after_success_step_status")]
        _step_status: RecoveryStepStatus,
    },
}

// The declared single-file form normalizes to the same transactional batch.
// Do not parse strings as JSON or accept a mixed single/batch payload.
fn canonical_new_input(mut input:Value)->Value {
    if input["operation"]=="stage" && input.get("write_id").is_some() {
        input["operation"]=json!("append");input["complete"]=json!(false);return input;
    }
    if input["operation"]=="discard" {input["operation"]=json!("skip");return input;}
    if matches!(input["operation"].as_str(),Some("complete" | "stage")) {
        let complete=input["operation"]=="complete";
        if input.get("complete").is_some() || input.get("writes").is_some() { return input; }
        let choices=[input.get("file").is_some(),input.get("files").is_some(),input.get("path").is_some()||input.get("text").is_some()];
        if choices.into_iter().filter(|v|*v).count()!=1 { return input; }
        let raw=if let Some(file)=input.get("file") {json!([file])} else if let Some(files)=input.get("files") {files.clone()} else {json!([{"path":input["path"],"text":input["text"]}])};
        let Ok(files)=serde_json::from_value::<Vec<GroupFile>>(raw) else { return input; };
        let object=input.as_object_mut().expect("object with operation");
        for key in ["file","files","path","text"] {object.remove(key);}
        object.insert("operation".into(),json!("new"));
        object.insert("files".into(),json!(files.into_iter().map(|f|NewFile{path:f.path,text:f.text,complete}).collect::<Vec<_>>()));
        return input;
    }
    if input["operation"]=="new" && input.get("writes").is_some() {
        if ["files","path","text","complete"].iter().any(|key|input.get(*key).is_some()) { return input; }
        if let Some(files)=flatten_write_groups(input["writes"].clone()) {
            let object=input.as_object_mut().expect("new object");
            object.remove("writes");object.insert("files".into(),serde_json::to_value(files).expect("write files"));
        }
        return input;
    }
    if input["operation"]=="new" && input.get("files").is_none()
        && ["path","text","complete"].iter().all(|key|input.get(*key).is_some()) {
        let object=input.as_object_mut().expect("new object");
        let file=json!({"path":object.remove("path").unwrap(),"text":object.remove("text").unwrap(),"complete":object.remove("complete").unwrap()});
        object.insert("files".into(),json!([file]));
    }
    input
}

fn recovery_new_input(mut input:Value)->Value {
    // Interrupted complete requests retain content without authorizing publication.
    if matches!(input["operation"].as_str(),Some("complete" | "stage")) {
        input["operation"]=json!("stage");
    }
    // Output-limit recovery may see content before the group's final flag.
    // Force every recovered group to staging; never infer publication.
    if input["operation"]=="new" {
        if let Some(groups)=input.get_mut("writes").and_then(Value::as_array_mut) {
            for group in groups {
                if let Some(object)=group.as_object_mut() {
                    if object.get("complete").is_none_or(Value::is_boolean) {
                        object.insert("complete".into(),json!(false));
                    }
                }
            }
        }
    }
    if input["operation"]=="new" && input.get("files").is_none() && input.get("path").is_some() && input.get("text").is_some() && input.get("complete").is_none(){input["complete"]=json!(false);}
    canonical_new_input(input)
}

fn parse_recovery_arguments(input: &str) -> Option<WriteArguments> {
    serde_json::from_value::<WriteArguments>(recovery_new_input(serde_json::from_str(input).ok()?))
        .ok()
        .or_else(|| {
            serde_json::from_value::<AnnotatedRecoveryArguments>(recovery_new_input(serde_json::from_str(input).ok()?))
                .ok()
                .map(|arguments| match arguments {
                    AnnotatedRecoveryArguments::New { files, .. } => WriteArguments::New { files },
                    AnnotatedRecoveryArguments::Append {
                        write_id,
                        offset,
                        text,
                        complete,
                        ..
                    } => WriteArguments::Append {
                        write_id,
                        offset,
                        text,
                        complete,
                    },
                })
        })
}

// A Value alone discards duplicate keys. Preserve their rejection before
// removing the v2 facade discriminator and parsing the typed native payload.
struct RecoveryValue(Value);
impl<'de> Deserialize<'de> for RecoveryValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = RecoveryValue;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON without duplicate object keys")
            }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(RecoveryValue(v.into()))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(RecoveryValue(v.into()))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(RecoveryValue(v.into()))
            }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(v)
                    .map(|n| RecoveryValue(Value::Number(n)))
                    .ok_or_else(|| E::custom("invalid JSON number"))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(RecoveryValue(v.into()))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(RecoveryValue(Value::Null))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(RecoveryValue(value)) = seq.next_element()? {
                    values.push(value);
                }
                Ok(RecoveryValue(Value::Array(values)))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut values = serde_json::Map::new();
                while let Some((key, RecoveryValue(value))) =
                    map.next_entry::<String, RecoveryValue>()?
                {
                    if values.insert(key, value).is_some() {
                        return Err(serde::de::Error::custom("duplicate JSON field"));
                    }
                }
                Ok(RecoveryValue(Value::Object(values)))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

fn parse_recovery_value(input: &str) -> Option<Value> {
    let RecoveryValue(mut value) = serde_json::from_str(input).ok()?;
    let facade = value.get("action").is_some();
    if facade {
        if value["action"] != "write" {
            return None;
        }
        value.as_object_mut()?.remove("action");
    }
    let arguments = parse_recovery_arguments(&serde_json::to_string(&value).ok()?)?;
    let mut value = serde_json::to_value(arguments).ok()?;
    if facade {
        value["action"] = json!("write");
    }
    Some(value)
}

/// Diagnose wrapper fields only; never repeat generated source text.
#[must_use]
pub fn file_write_argument_hint(input: &Value) -> Option<String> {
    let object=input.as_object()?;
    let mut errors=Vec::new();
    let operation=object.get("operation").and_then(Value::as_str);
    if simple_drafts_enabled(){
        if matches!(operation,Some("append"|"replace"|"inspect"|"skip"|"rebase"|"new"|"batch")){return Some("Use complete, stage, finish or discard. Continue with stage plus write_id, offset=returned next_offset and text. Read a draft with file.read(write_id). No action was executed.".into())}
        if operation==Some("stage")&&object.contains_key("write_id")&&(!object.contains_key("offset")||!object.contains_key("text")){return Some("Draft continuation requires stage, write_id, offset=returned next_offset, and text containing only the new chunk. No action was executed.".into())}
    }
    if operation == Some("batch") {
        let missing=object.get("files").and_then(Value::as_array).map(|files|
            files.iter().enumerate().filter(|(_,f)|!f.get("publish").is_some_and(Value::is_boolean))
                .map(|(i,_)|format!("files[{i}].publish")).collect::<Vec<_>>()).unwrap_or_default();
        return Some(format!("For the retained batch/publish interface, every entry requires publish:boolean; missing or invalid: {}. New requests use operation:\"complete\" with files:[{{path,text}}] and no per-file flags; use stage for unfinished files. Follow the active schema. No action was executed.",missing.join(", ")));
    }
    if !object.contains_key("operation") {
        return Some(format!("{}Missing operation. One complete file: {{operation:\"complete\",path:\"relative/file.py\",text:\"your file contents\"}}. Multiple files: {{operation:\"complete\",files:[{{path,text}}]}}. Use text, not content. These forms need no complete flag. Use operation:\"stage\" for unfinished content; nothing was written.", if object.contains_key("complete") {"Remove top-level complete. "} else {""}));
    }
    if operation == Some("finish") && object.contains_key("publish") {
        return Some("finish publishes a staged new file and accepts no publish flag. To publish, use operation:\"finish\" with write_id only; otherwise leave it staged.".into());
    }
    if matches!(operation,Some("complete" | "stage")) {
        if object.contains_key("content") {errors.push("Unsupported content field: the file body belongs in text".to_owned());}
        if object.get("files").and_then(Value::as_array)
            .is_some_and(|files| files.iter().any(Value::is_array)) {
            errors.push("Each files item must be a JSON object with path and text fields. Replace [path,text] arrays with {path,text} objects".into());
        }
        if object.contains_key("complete") || object.get("file").is_some_and(|f|f.get("complete").is_some())
            || object.get("files").and_then(Value::as_array).is_some_and(|files|files.iter().any(|f|f.get("complete").is_some())) {
            errors.push("operation already selects complete or stage; omit complete flags from this form".into());
        }
        if errors.is_empty(){return None;}
        errors.push("Use path + text OR files:[{path,text}]; keep operation unchanged. Omit file wrappers and per-file flags in the current interface. No file was written".into());
        return Some(errors.join("; "));
    }
    if operation.is_some_and(|op|op!="new") { return None; }
    if let Some(groups)=object.get("writes") {
        for key in ["path","text","files","complete"] {if object.contains_key(key) {errors.push(format!("Remove top-level {key}; do not mix writes with legacy forms"));}}
        if let Some(groups)=groups.as_array() {
            for (i,g) in groups.iter().take(8).enumerate() {
                let prefix=format!("writes[{i}]");
                if g.get("file").is_some()==g.get("files").is_some() { errors.push(format!("{prefix} needs exactly one of file or files")); }
                if !g.get("complete").is_some_and(Value::is_boolean) { errors.push(format!("{prefix}.complete must be true (finalize) or false (stage)")); }
                let files:Vec<&Value>=g.get("file").into_iter().chain(g.get("files").and_then(Value::as_array).into_iter().flatten()).collect();
                for f in files {
                    if f.get("complete").is_some(){errors.push(format!("{prefix}: put complete on the group, not inside file entries"));}
                    for key in ["path","text"] {if !f.get(key).is_some_and(Value::is_string){errors.push(format!("{prefix} file entry needs {key}:string"));}}
                }
            }
        } else { errors.push("writes must be an actual array, not JSON encoded as a string".into()); }
    } else if let Some(files)=object.get("files") {
        if object.contains_key("complete") {errors.push("Remove top-level complete in the legacy batch form; put complete inside each file, or use writes groups".into());}
        if let Some(files)=files.as_array() {
            for (i,f) in files.iter().take(8).enumerate() {
                for key in ["path","text","complete"] {if f.get(key).is_none(){errors.push(format!("Missing files[{i}].{key}"));}}
            }
        } else {errors.push("files must be an actual array, not JSON encoded as a string".into());}
    } else if object.contains_key("path") || object.contains_key("text") {
        for key in ["path","text","complete"] {if !object.contains_key(key){errors.push(format!("Missing {key} for legacy single-file form"));}}
    }
    if errors.is_empty(){None}else{
        let details=errors.into_iter().take(8).collect::<Vec<_>>().join("; ");
        Some(format!("{details}; preferred complete-file form: operation:\"complete\" with path+text or files:[{{path,text}}], no complete flags. Use operation:\"stage\" for unfinished content. Legacy new/writes remains available for mixed groups. No file was written"))
    }
}

fn simple_drafts_enabled() -> bool {local_ai_core::tool_presentation::var("LOCAL_AI_SIMPLE_FILE_DRAFTS").as_deref()==Ok("1")}
fn simple_input_schema()->Value {
    // Explicit object leaves let the shared XML projection expose numeric and
    // array fields at the root; the root object type alone does not do that.
    let path=json!({"type":"string","minLength":1,"maxLength":4096});
    let text=json!({"type":"string","maxLength":262144});
    let id=json!({"type":"string","pattern":"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"});
    json!({"type":"object","oneOf":[
        {"type":"object","properties":{"operation":{"enum":["complete","stage"]},"path":path,"text":text},"required":["operation","path","text"],"additionalProperties":false},
        {"type":"object","properties":{"operation":{"enum":["complete","stage"]},"files":{"type":"array","minItems":1,"maxItems":8,"items":{"type":"object","properties":{"path":path,"text":text},"required":["path","text"],"additionalProperties":false}}},"required":["operation","files"],"additionalProperties":false},
        {"type":"object","properties":{"operation":{"const":"stage"},"write_id":id,"offset":{"type":"integer","minimum":0},"text":text},"required":["operation","write_id","offset","text"],"additionalProperties":false},
        {"type":"object","properties":{"operation":{"enum":["finish","discard"]},"write_id":id},"required":["operation","write_id"],"additionalProperties":false}
    ]})
}

const fn inspect_limit() -> usize {
    16_384
}

pub(crate) fn input_schema() -> Value {
    if simple_drafts_enabled() { return simple_input_schema(); }
    let id = json!({"type":"string","pattern":"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$","description":"Reuse the write_id returned for this staged content, not a file-read or tool-call ID."});
    let path = json!({"type":"string","minLength":1,"maxLength":4096,"description":"Path relative to the project root, such as app/report.py. Absolute paths (/tmp/...) and parent traversal (../) are unsupported. This is a filename, not a shell command."});
    let text = json!({"type":"string","maxLength":262_144});
    let group_file=json!({"type":"object","properties":{"path":path,"text":text},"required":["path","text"],"additionalProperties":false});
    let mut alternatives = vec![
        json!({"type":"object","properties":{"operation":{"enum":["complete","stage"]},"file":group_file},"required":["operation","file"],"additionalProperties":false}),
        json!({"type":"object","properties":{"operation":{"enum":["complete","stage"]},"files":{"type":"array","minItems":1,"maxItems":8,"items":group_file}},"required":["operation","files"],"additionalProperties":false}),
        json!({"type":"object","properties":{"operation":{"enum":["complete","stage"]},"path":path,"text":text},"required":["operation","path","text"],"additionalProperties":false}),
        json!({"type":"object","properties":{"operation":{"const":"new"},"writes":{"type":"array","minItems":1,"maxItems":8,"description":"One call containing groups; at most 8 distinct files in total. Each group has file OR files and one complete flag for the group.","items":{"oneOf":[
            {"type":"object","properties":{"file":group_file,"complete":{"type":"boolean"}},"required":["file","complete"],"additionalProperties":false},
            {"type":"object","properties":{"files":{"type":"array","minItems":1,"maxItems":8,"items":group_file},"complete":{"type":"boolean"}},"required":["files","complete"],"additionalProperties":false}
        ]}}},"required":["operation","writes"],"additionalProperties":false}),
        json!({"type":"object","properties":{"operation":{"const":"new"},"path":path,"text":text,"complete":{"type":"boolean","description":"true publishes; false stages content for append."}},"required":["operation","path","text","complete"],"additionalProperties":false}),
        json!({"type":"object","properties":{"operation":{"const":"new"},"files":{"type":"array","minItems":1,"maxItems":8,"items":{"type":"object","properties":{"path":path,"text":text,"complete":{"type":"boolean","description":"true explicitly finalizes this file; false retains a continuation."}},"required":["path","text","complete"],"additionalProperties":false}}},"required":["operation","files"],"additionalProperties":false}),
        json!({"type":"object","properties":{"operation":{"const":"append"},"write_id":id,"offset":{"type":"integer","minimum":0,"description":"Exact returned next_offset, in UTF-8 bytes."},"text":text,"complete":{"type":"boolean"}},"required":["operation","write_id","offset","text","complete"],"additionalProperties":false}),
    ];
    for operation in ["finish", "replace", "skip", "rebase"] {
        alternatives.push(json!({"type":"object","properties":{"operation":{"const":operation},"write_id":id},"required":["operation","write_id"],"additionalProperties":false}));
    }
    alternatives.push(json!({"type":"object","properties":{"operation":{"const":"inspect"},"write_id":id,"path":path,"staged":{"type":"boolean","description":"true reads retained new content; default reads the existing target or selected duplicate."},"offset":{"type":"integer","minimum":0},"limit_bytes":{"type":"integer","minimum":1,"maximum":16384}},"required":["operation","write_id"],"additionalProperties":false}));
    json!({"$schema":"https://json-schema.org/draft/2020-12/schema","oneOf":alternatives})
}

pub(crate) fn output_schema() -> Value {
    json!({"type":"object","properties":{"writes":{"type":"array","maxItems":8,"items":{"type":"object"}},"workspace_mutated":{"type":"boolean"},"complete":{"type":"boolean"},"errors":{"type":"array","items":{"type":"object"}},"open_writes":{"type":"array","items":{"type":"object"}}},"required":["writes","workspace_mutated","complete","errors","open_writes"],"additionalProperties":false})
}

// The parent UUID's timestamp stays intact. Phase-specific random bits make
// replay identities stable without asking the model to mint IDs or hashes.
fn subaction(parent: ActionId, index: usize, phase: &str) -> ActionId {
    let hash = Sha256Digest::hash(format!("file.write-v1:{parent}:{index}:{phase}").as_bytes());
    let mut bytes = *parent.as_bytes();
    bytes[6..].copy_from_slice(&hash.as_bytes()[..10]);
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    ActionId::from_uuid(Uuid::from_bytes(bytes))
}

fn request(parent: Sha256Digest, phase: &str) -> Sha256Digest {
    Sha256Digest::hash(format!("file.write-v1:{parent}:{phase}").as_bytes())
}

impl DraftToolExecutor<'_, '_, '_> {
    pub(super) fn execute_file_write(
        &mut self,
        proposal: &ActionProposal,
        reconcile: bool,
    ) -> Result<ActionObservation, DraftToolExecutorError> {
        let mut writes = Vec::new();
        let mut errors = Vec::new();
        // Catalog JSON validation does not enforce ProjectPath's typed rules.
        // Bad model arguments must settle as tool feedback before any mutation.
        match serde_json::from_value::<WriteArguments>(canonical_new_input(proposal.input.clone())) {
            Ok(WriteArguments::New { files }) => {
                let mut paths = BTreeSet::new();
                if files.is_empty()
                    || files.len() > 8
                    || files
                        .iter()
                        .any(|file| !paths.insert(file.path.clone()) || file.text.chars().count() > 262_144)
                {
                    errors.push(json!({"error_code":"invalid_file_batch","message":"Choose one to eight distinct relative paths with bounded content."}));
                } else {
                    for (index, file) in files.iter().enumerate() {
                        match self.write_new(proposal, index, file, reconcile) {
                            Ok(receipt) => writes.push(receipt),
                            Err(error) => {
                                errors.push(json!({"path":file.path,"message":error.to_string(),"error_code":"file_write_recoverable"}));
                                break;
                            }
                        }
                    }
                }
            }
            Ok(other) => match self.write_existing(proposal, other, reconcile) {
                Ok(receipt) => writes.push(receipt),
                Err(error) => errors.push(
                    json!({"message":error.to_string(),"error_code":"file_write_recoverable"}),
                ),
            },
            Err(error) => errors.push(json!({
                "error_code":"invalid_file_write_arguments",
                "message":format!("Invalid file.write arguments: {error}. Use paths relative to the project workspace, for example tests/neg_tests.py.")
            })),
        }
        for write in &writes {
            if write["status"] == "publication_failed" {
                errors.push(json!({"write_id":write["write_id"],"path":write["path"],"error_code":"file_write_publication_failed","publication":write["publication"]}));
            }
        }
        let complete = errors.is_empty()
            && writes
                .iter()
                .all(|write| matches!(write["status"].as_str(), Some("committed" | "skipped" | "discarded")));
        let mutated = writes
            .iter()
            .any(|write| write["workspace_mutated"] == true);
        let open_writes = self.manager.open_drafts()?.into_iter().map(|record| json!({"write_id":record.draft_id,"path":record.path,"next_offset":record.accepted_bytes,"content_sha256":record.content_sha256})).collect::<Vec<_>>();
        let output = json!({"writes":writes,"errors":errors,"workspace_mutated":mutated,"complete":complete,"open_writes":open_writes});
        self.catalog.validate_output(&self.attempt, &output)?;
        self.observation(
            proposal,
            if errors.is_empty() {
                ActionStatus::Passed
            } else {
                ActionStatus::Failed
            },
            "file.write retained content and returned current publication state",
            output,
        )
    }

    fn write_new(
        &mut self,
        proposal: &ActionProposal,
        index: usize,
        file: &NewFile,
        reconcile: bool,
    ) -> Result<Value, DraftToolExecutorError> {
        let digest = Self::request_sha256(proposal)?;
        let begun = if reconcile {
            let event = self
                .manager
                .file_write_event(subaction(proposal.action_id, index, "begin"))?
                .ok_or(DraftToolExecutorError::AttemptMismatch)?;
            if event.request_sha256 != request(digest, &format!("{index}:begin")) {
                return Err(DraftToolExecutorError::AttemptMismatch);
            }
            event.record
        } else {
            self.manager
                .begin(
                    subaction(proposal.action_id, index, "begin"),
                    request(digest, &format!("{index}:begin")),
                    &file.path,
                    self.occurred_at_ms,
                )?
                .draft
        };
        if reconcile {
            let record = self.manager.draft_record(begun.draft_id)?;
            return self.reconcile_write(proposal, index, record, file.complete, proposal.input["operation"]=="complete");
        }
        let mut record = self.append_write_chunks(proposal, index, begun, &file.text, 0)?;
        // A resumed batch may have published an earlier file already. Replay
        // never repeats that mutation or stages its content a second time.
        record = self.manager.draft_record(record.draft_id)?;
        if record.status == DraftStatus::Committed {
            return self.write_state(record, false, None);
        }
        let conflicts=self.conflicts(&record)?;
        let explicit_replacement=proposal.input["operation"]=="complete" && record.preimage_sha256.is_some();
        if file.complete && (explicit_replacement || conflicts.is_empty()) {
            return self.publish_write(proposal, index, record);
        }
        self.write_state(record, false, None)
    }

    fn append_write_chunks(
        &mut self,
        proposal: &ActionProposal,
        index: usize,
        mut record: DraftRecord,
        text: &str,
        offset: u64,
    ) -> Result<DraftRecord, DraftToolExecutorError> {
        let digest = Self::request_sha256(proposal)?;
        let mut start = 0;
        let mut ordinal = 0;
        while start < text.len() {
            let mut end = start
                .saturating_add(self.manager.limits().max_chunk_bytes)
                .min(text.len());
            while end > start && !text.is_char_boundary(end) {
                end -= 1;
            }
            let phase = format!("append-{ordinal}");
            let receipt = self.manager.append_file_write(
                subaction(proposal.action_id, index, &phase),
                request(digest, &format!("{index}:{phase}")),
                record.draft_id,
                record.version,
                offset + u64::try_from(start).map_err(|_| DraftManagerError::Overflow)?,
                record.base_workspace_revision,
                &text[start..end],
                self.occurred_at_ms,
            )?;
            record = receipt.draft;
            start = end;
            ordinal += 1;
        }
        Ok(record)
    }

    fn current_write(
        &mut self,
        proposal: &ActionProposal,
        id: DraftId,
    ) -> Result<DraftRecord, DraftToolExecutorError> {
        let record = self.manager.draft_record(id)?;
        if record.status != DraftStatus::Open {
            return Ok(record);
        }
        if record.base_workspace_revision == self.manager.current_workspace_revision()? {
            return Ok(record);
        }
        let digest = Self::request_sha256(proposal)?;
        Ok(self
            .manager
            .rebase(
                subaction(proposal.action_id, 0, "rebase"),
                request(digest, "rebase"),
                id,
                record.version,
                record.base_workspace_revision,
                self.occurred_at_ms,
            )?
            .draft)
    }

    #[allow(clippy::too_many_lines)]
    fn write_existing(
        &mut self,
        proposal: &ActionProposal,
        arguments: WriteArguments,
        reconcile: bool,
    ) -> Result<Value, DraftToolExecutorError> {
        let id = match &arguments {
            WriteArguments::Append { write_id, .. }
            | WriteArguments::Finish { write_id }
            | WriteArguments::Replace { write_id }
            | WriteArguments::Skip { write_id }
            | WriteArguments::Inspect { write_id, .. }
            | WriteArguments::Rebase { write_id } => *write_id,
            WriteArguments::New { .. } => return Err(DraftToolExecutorError::AttemptMismatch),
        };
        let before = self.manager.draft_record(id)?;
        if before.status != DraftStatus::Open
            && let WriteArguments::Append { offset, text, .. } = &arguments
        {
            if text.is_empty() {
                return Err(DraftManagerError::EmptyAppend.into());
            }
            // A closed write can only replay this exact action's retained
            // append events. New text must fail rather than silently return
            // the earlier publication as if it had accepted the new bytes.
            self.verify_closed_append(proposal, &before, text, *offset)?;
            return self.write_state(before, false, None);
        }
        if reconcile {
            let publication_requested = matches!(
                &arguments,
                WriteArguments::Finish { .. }
                    | WriteArguments::Replace { .. }
                    | WriteArguments::Append { complete: true, .. }
            );
            let replacement = matches!(&arguments, WriteArguments::Replace { .. });
            return self.reconcile_write(proposal, 0, before, publication_requested, replacement);
        }
        if before.status != DraftStatus::Open {
            return self.write_state(before, false, None);
        }
        if let WriteArguments::Inspect {
            path,
            staged,
            offset,
            limit_bytes,
            ..
        } = arguments
        {
            let path = path.unwrap_or(
                ProjectPath::parse(before.path.clone()).map_err(DraftManagerError::from)?,
            );
            let target =
                ProjectPath::parse(before.path.clone()).map_err(DraftManagerError::from)?;
            if staged {
                if path != target {
                    return Err(DraftToolExecutorError::AttemptMismatch);
                }
                let inspected = self.manager.inspect(
                    id,
                    u64::try_from(offset).map_err(|_| DraftManagerError::Overflow)?,
                    limit_bytes,
                )?;
                return self.write_state(before, false, Some(serde_json::to_value(inspected)?));
            }
            if path != target && !self.conflicts(&before)?.contains(&path.to_string()) {
                return Err(DraftToolExecutorError::AttemptMismatch);
            }
            if limit_bytes == 0 || limit_bytes > 16_384 {
                return Err(DraftManagerError::InspectLimit {
                    maximum: 16_384,
                    actual: limit_bytes,
                }
                .into());
            }
            let read = self.manager.file_write_read(&path)?;
            if offset > read.text.len() || !read.text.is_char_boundary(offset) {
                return Err(DraftManagerError::InvalidInspectRange.into());
            }
            let mut end = offset.saturating_add(limit_bytes).min(read.text.len());
            while end > offset && !read.text.is_char_boundary(end) {
                end -= 1;
            }
            let inspected = json!({"tool":"file.read","path":path,"offset":offset,"content":&read.text[offset..end],"total_bytes":read.bytes,"sha256":read.sha256,"has_more":end<read.text.len(),"next_offset":end});
            return self.write_state(before, false, Some(inspected));
        }
        let record = if simple_drafts_enabled() && matches!(&arguments,WriteArguments::Skip{..}) {before} else {self.current_write(proposal, id)?};
        let digest = Self::request_sha256(proposal)?;
        match arguments {
            WriteArguments::Append {
                offset,
                text,
                complete,
                ..
            } => {
                if text.is_empty() {
                    return Err(DraftManagerError::EmptyAppend.into());
                }
                let record = self.append_write_chunks(proposal, 0, record, &text, offset)?;
                if complete && self.conflicts(&record)?.is_empty() {
                    self.publish_write(proposal, 0, record)
                } else {
                    self.write_state(record, false, None)
                }
            }
            WriteArguments::Finish { .. } => {
                if simple_drafts_enabled() || self.conflicts(&record)?.is_empty() {
                    self.publish_write(proposal, 0, record)
                } else {
                    self.write_state(record, false, None)
                }
            }
            WriteArguments::Replace { .. } => self.publish_write(proposal, 0, record),
            WriteArguments::Skip { .. } => {
                let receipt = self.manager.abandon(
                    subaction(proposal.action_id, 0, "skip"),
                    request(digest, "skip"),
                    id,
                    record.version,
                    record.base_workspace_revision,
                    self.occurred_at_ms,
                )?;
                self.write_state(receipt.draft, false, None)
            }
            WriteArguments::Rebase { .. } => self.write_state(record, false, None),
            WriteArguments::New { .. } | WriteArguments::Inspect { .. } => {
                Err(DraftToolExecutorError::AttemptMismatch)
            }
        }
    }

    fn verify_closed_append(
        &self,
        proposal: &ActionProposal,
        record: &DraftRecord,
        text: &str,
        offset: u64,
    ) -> Result<(), DraftToolExecutorError> {
        let digest = Self::request_sha256(proposal)?;
        let mut start = 0;
        let mut ordinal = 0;
        while start < text.len() {
            let mut end = start
                .saturating_add(self.manager.limits().max_chunk_bytes)
                .min(text.len());
            while end > start && !text.is_char_boundary(end) {
                end -= 1;
            }
            let phase = format!("append-{ordinal}");
            let event = self
                .manager
                .file_write_event(subaction(proposal.action_id, 0, &phase))?
                .ok_or(DraftManagerError::DraftClosed(record.draft_id))?;
            let accepted = offset
                .checked_add(u64::try_from(end).map_err(|_| DraftManagerError::Overflow)?)
                .ok_or(DraftManagerError::Overflow)?;
            if event.request_sha256 != request(digest, &format!("0:{phase}"))
                || event.record.draft_id != record.draft_id
                || event.record.accepted_bytes != accepted
            {
                return Err(DraftToolExecutorError::AttemptMismatch);
            }
            start = end;
            ordinal += 1;
        }
        Ok(())
    }

    fn publish_write(
        &mut self,
        proposal: &ActionProposal,
        index: usize,
        record: DraftRecord,
    ) -> Result<Value, DraftToolExecutorError> {
        let mut child = proposal.clone();
        child.action_id = subaction(proposal.action_id, index, "commit");
        let digest = request(Self::request_sha256(proposal)?, &format!("{index}:commit"));
        let grounding = self.research_grounding(record.draft_id)?;
        let result = self.commit_with_project_refresh(
            &child,
            &HeadArguments {
                draft_id: record.draft_id,
                expected_version: record.version,
                expected_workspace_revision: record.base_workspace_revision,
            },
            digest,
            grounding.as_ref(),
        )?;
        self.publication_state(record, result)
    }

    fn reconcile_write(
        &mut self,
        proposal: &ActionProposal,
        index: usize,
        record: DraftRecord,
        requested: bool,
        replacement: bool,
    ) -> Result<Value, DraftToolExecutorError> {
        let mut child = proposal.clone();
        child.action_id = subaction(proposal.action_id, index, "commit");
        let digest = request(Self::request_sha256(proposal)?, &format!("{index}:commit"));
        let event = self.manager.file_write_event(child.action_id)?;
        if event
            .as_ref()
            .is_some_and(|event| event.request_sha256 != digest)
        {
            return Err(DraftToolExecutorError::AttemptMismatch);
        }
        let ticket = self
            .project_catalog
            .as_deref()
            .map(|catalog| catalog.load_mutation_ticket(child.action_id))
            .transpose()?
            .flatten();
        let proven_target = requested
            && (replacement || record.preimage_sha256.is_none())
            && self.manager.verify_file_write_publication(&record).is_ok();
        if event.is_none() && ticket.is_none() && !proven_target {
            return self.write_state(record, false, None);
        }
        let grounding = self.research_grounding(record.draft_id)?;
        let result = self.reconcile_commit_with_project_refresh(
            &child,
            &HeadArguments {
                draft_id: record.draft_id,
                expected_version: record.version,
                expected_workspace_revision: record.base_workspace_revision,
            },
            digest,
            grounding.as_ref(),
        )?;
        self.publication_state(record, result)
    }

    #[allow(clippy::needless_pass_by_value)]
    fn publication_state(
        &self,
        record: DraftRecord,
        result: ActionObservation,
    ) -> Result<Value, DraftToolExecutorError> {
        if result.status != ActionStatus::Passed {
            return Ok(
                json!({"write_id":record.draft_id,"path":record.path,"status":"publication_failed","workspace_mutated":result.output["workspace_mutated"],"publication":result.output}),
            );
        }
        let receipt: DraftMutationReceipt =
            serde_json::from_value(result.output.clone()).or_else(|_| {
                let mut value = result.output.clone();
                value
                    .as_object_mut()
                    .expect("receipt object")
                    .remove("project_refresh");
                value
                    .as_object_mut()
                    .expect("receipt object")
                    .remove("research_grounding");
                serde_json::from_value(value)
            })?;
        let mut state = self.write_state(receipt.draft, receipt.workspace_mutated, None)?;
        state["previous_read_ranges_stale"] = json!(
            result.output["file_receipt"]["previous_sha256"]
                != result.output["file_receipt"]["sha256"]
        );
        state["patch_instruction"] = json!(
            "Previous read ranges may refer to the old version. file.patch uses the current file; read again if you need updated line numbers."
        );
        state["publication"] = result.output;
        Ok(state)
    }

    fn conflicts(&self, record: &DraftRecord) -> Result<Vec<String>, DraftToolExecutorError> {
        let path = ProjectPath::parse(record.path.clone()).map_err(DraftManagerError::from)?;
        let filename = path.as_str().rsplit('/').next().unwrap_or(path.as_str());
        let normalized = filename.to_lowercase().replace('-', "_");
        let stem = normalized
            .rsplit_once('.')
            .map_or(normalized.as_str(), |(stem, _)| stem);
        let mut candidates = Vec::new();
        for entry in self.manager.file_write_siblings(&path)? {
            if entry.kind != FileKind::File {
                continue;
            }
            let name = entry
                .path
                .as_str()
                .rsplit('/')
                .next()
                .unwrap_or(entry.path.as_str())
                .to_lowercase()
                .replace('-', "_");
            let other = name
                .rsplit_once('.')
                .map_or(name.as_str(), |(stem, _)| stem);
            if name == normalized || (stem.len() >= 3 && other == stem) {
                candidates.push(entry.path.to_string());
            }
            if candidates.len() == 8 {
                break;
            }
        }
        if record.preimage_sha256.is_some() && !candidates.contains(&record.path) {
            candidates.insert(0, record.path.clone());
        }
        Ok(candidates)
    }

    #[allow(clippy::needless_pass_by_value)]
    fn write_state(
        &self,
        record: DraftRecord,
        mutated: bool,
        inspected: Option<Value>,
    ) -> Result<Value, DraftToolExecutorError> {
        if record.status == DraftStatus::Committed {
            self.manager.verify_file_write_publication(&record)?;
        }
        let content = if record.status == DraftStatus::Abandoned {
            None
        } else {
            Some(self.manager.read_task_draft_text(record.draft_id)?)
        };
        let status = match record.status {
            DraftStatus::Open => "staged",
            DraftStatus::Committed => "committed",
            DraftStatus::Abandoned => if simple_drafts_enabled(){"discarded"}else{"skipped"},
        };
        let tail = if record.status == DraftStatus::Open {
            let text = content.as_deref().expect("open draft text");
            let mut start = text.len().saturating_sub(2048);
            while start < text.len() && !text.is_char_boundary(start) {
                start += 1;
            }
            Some(json!({"offset":start,"content":&text[start..],"total_bytes":text.len()}))
        } else {
            None
        };
        let duplicates = if record.status == DraftStatus::Open {
            self.conflicts(&record)?
        } else {
            Vec::new()
        };
        let choices = if record.status != DraftStatus::Open {
            Vec::new()
        } else if simple_drafts_enabled() {
            vec!["stage", "finish", "discard", "file.read"]
        } else if duplicates.is_empty() {
            vec!["append", "finish", "skip"]
        } else {
            vec!["replace", "skip", "inspect"]
        };
        let mut output = json!({"write_id":record.draft_id,"path":record.path,"status":status,"next_offset":record.accepted_bytes,"content_sha256":record.content_sha256,"workspace_mutated":mutated,"tail":tail,"duplicates":duplicates,"choices":choices,"inspected_existing":inspected,"replace_target":"replace publishes only the retained requested path; similar filenames are never overwritten implicitly"});
        if simple_drafts_enabled(){output["replace_target"]=json!("finish publishes only this draft's target after captured-preimage checks; read drafts with file.read(write_id) and published files with file.read(path)");}
        if let Some(content) = content {
            let lines = content.lines().count();
            output["content_lines"] = json!(lines);
            if record.status == DraftStatus::Committed {
                output["total_lines"] = json!(lines);
            }
        }
        Ok(output)
    }
}

/// Recover only a hash-bound output-limited writer fragment. Recovered files
/// are always staged, even if a completed earlier item said complete=true.
/// An explicit subsequent finish/replace call is required for publication.
pub fn prepare_output_limited_file_write(
    reason: FinishReason,
    fragments: &[IncompleteToolCall],
) -> Result<ToolCallProposal, DraftManagerError> {
    if reason != FinishReason::OutputLimit {
        return Err(DraftManagerError::RecoveryRequiresOutputLimit);
    }
    let [fragment] = fragments else {
        return Err(DraftManagerError::RecoveryRequiresOneToolCall);
    };
    if !matches!(fragment.name.as_str(), FILE_WRITE_TOOL | "file") {
        return Err(DraftManagerError::RecoveryWrongTool);
    }
    if fragment.arguments_sha256 != Sha256Digest::hash(fragment.arguments.as_bytes())
        || fragment.arguments_bytes
            != u64::try_from(fragment.arguments.len()).map_err(|_| DraftManagerError::Overflow)?
    {
        return Err(DraftManagerError::RecoveryFragmentIdentityMismatch);
    }
    let mut value =
        close_partial_json(&fragment.arguments).ok_or(DraftManagerError::UnrecoverableArguments)?;
    if fragment.name == "file" {
        // Identity is checked on original bytes above; normalize only after
        // recovering a complete action discriminator. Never guess it.
        if value["action"] != "write" {
            return Err(DraftManagerError::RecoveryWrongTool);
        }
        value
            .as_object_mut()
            .ok_or(DraftManagerError::UnrecoverableArguments)?
            .remove("action");
    }
    match value["operation"].as_str() {
        Some("new") => {
            let files = value["files"]
                .as_array_mut()
                .ok_or(DraftManagerError::UnrecoverableArguments)?;
            if files
                .last()
                .is_some_and(|file| serde_json::from_value::<NewFile>(file.clone()).is_err())
            {
                files.pop();
            }
            if files.is_empty() || files.len() > 8 {
                return Err(DraftManagerError::UnrecoverableArguments);
            }
            for file in files {
                let file = file
                    .as_object_mut()
                    .ok_or(DraftManagerError::UnrecoverableArguments)?;
                file.insert("complete".into(), Value::Bool(false));
            }
        }
        Some("append") => {
            value["complete"] = Value::Bool(false);
        }
        _ => return Err(DraftManagerError::UnrecoverableArguments),
    }
    let _: WriteArguments = serde_json::from_value(canonical_new_input(value.clone()))
        .map_err(|_| DraftManagerError::UnrecoverableArguments)?;
    if simple_drafts_enabled(){
        if value["operation"]=="new" {
            if let Some(files)=value["files"].as_array_mut(){for file in files {file.as_object_mut().unwrap().remove("complete");}}
            value["operation"]=json!("stage");
        } else if value["operation"]=="append" {
            value.as_object_mut().unwrap().remove("complete");value["operation"]=json!("stage");
        }
    }
    Ok(ToolCallProposal {
        call_id: fragment.call_id,
        name: FILE_WRITE_TOOL.into(),
        arguments: value,
    })
}

fn close_partial_json(input: &str) -> Option<Value> {
    if let Some(value) = parse_recovery_value(input) {
        return Some(value);
    }
    let mut closed = input.trim_end().to_owned();
    let mut stack = Vec::new();
    let mut in_string = false;
    let mut escaped = false;
    let mut start = 0;
    for (i, byte) in input.bytes().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
        } else {
            match byte {
                b'"' => {
                    in_string = true;
                    start = i + 1;
                }
                b'{' => stack.push('}'),
                b'[' => stack.push(']'),
                b'}' | b']' if stack.pop()? != char::from(byte) => return None,
                _ => {}
            }
        }
    }
    if in_string {
        // Only a content string may be partial. A cut filename, operation,
        // write_id, or key must never be interpreted as a complete identity.
        let before = input.get(..start - 1)?.trim_end();
        if "complete".starts_with(input.get(start..)?) && before.ends_with(',') {
            // The final publication flag is incomplete. Content and path are
            // already complete; retain them without inventing finalization.
            before.strip_suffix(',')?.trim_end().clone_into(&mut closed);
            while let Some(end) = stack.pop() {
                closed.push(end);
            }
            return parse_recovery_value(&closed);
        }
        if !before.strip_suffix(':')?.trim_end().ends_with("\"text\"") {
            return None;
        }
        let mut raw =
            super::super::recovery::complete_truncated_json_string_prefix(input.get(start..)?)?;
        // A complete high-surrogate escape with a cut low-surrogate is still
        // an incomplete character. Retain everything before that character.
        if let Some(suffix) = raw.len().checked_sub(6).and_then(|start| raw.get(start..))
            && suffix.starts_with("\\u")
            && u16::from_str_radix(&suffix[2..], 16)
                .is_ok_and(|code| (0xd800..=0xdbff).contains(&code))
            && raw[..raw.len() - 6]
                .bytes()
                .rev()
                .take_while(|byte| *byte == b'\\')
                .count()
                % 2
                == 0
        {
            raw = &raw[..raw.len() - 6];
        }
        closed.truncate(start);
        closed.push_str(raw);
        closed.push('"');
    } else if let Some(trailing) = input.get(start.saturating_sub(1)..)
        && let Some(value) = trailing.trim_start().strip_prefix("\"complete\"")
        && let Some(value) = value.trim_start().strip_prefix(':')
        && ["", "t", "tr", "tru", "f", "fa", "fal", "fals"].contains(&value.trim())
    {
        input
            .get(..start - 1)?
            .trim_end()
            .strip_suffix(',')?
            .trim_end()
            .clone_into(&mut closed);
    }
    if closed.trim_end().ends_with(',') {
        closed = closed.trim_end().trim_end_matches(',').to_owned();
    }
    while let Some(end) = stack.pop() {
        closed.push(end);
    }
    // Typed deserialization rejects duplicate identity/content fields before
    // conversion to Value can collapse them.
    parse_recovery_value(&closed)
}

#[cfg(test)]
mod write_hint_tests {
    use super::*;
    #[test]
    fn batch_write_feedback_corrects_operation_and_tuple_items() {
        let schema=local_ai_core::ToolSchemaValidator::compile(&input_schema(),local_ai_core::ToolSchemaLimits::default()).unwrap();
        for operation in ["batch", "complete", "stage"] {
            let args=json!({"operation":operation,"files":[["a.md","private body"],["b.md","private body"]]});
            assert!(schema.validate(&args).is_err());
            let hint=file_write_argument_hint(&args).unwrap();
            assert!(hint.contains("path") && hint.contains("text"));
            assert!(!hint.contains("private body"));
            if operation=="batch" {
                // Retired batch calls are corrected to the active complete
                // operation before diagnosing each tuple entry.
                assert!(hint.contains("operation:\"complete\""));
                assert!(hint.contains("files:[{path,text}]"));
            } else {
                assert!(hint.contains("JSON object"));
                assert!(hint.contains("Replace [path,text] arrays"));
            }
        }
    }

    #[test]
    fn canonical_write_hints_do_not_mix_legacy_completion_fields() {
        let hint=file_write_argument_hint(&json!({"path":"diag.py","content":"print(1)"})).unwrap();
        assert!(hint.contains("Missing operation"));assert!(hint.contains("operation:\"complete\""));
        assert!(hint.contains("Use text, not content"));assert!(!hint.contains("Missing complete"));
        for op in ["complete","stage"] {
            for args in [json!({"operation":op,"path":"a.py","text":"x"}),json!({"operation":op,"file":{"path":"a.py","text":"x"}}),json!({"operation":op,"files":[{"path":"a.py","text":"x"},{"path":"b.py","text":"y"}]})] {
                assert!(file_write_argument_hint(&args).is_none());
                let schema=local_ai_core::ToolSchemaValidator::compile(&input_schema(),local_ai_core::ToolSchemaLimits::default()).unwrap();
                assert!(schema.validate(&args).is_ok());
            }
            let args=json!({"operation":op,"files":[{"path":"tests.py","text":"x","complete":true}]});
            assert!(file_write_argument_hint(&args).unwrap().contains("omit complete flags"));
            assert!(file_write_argument_hint(&json!({"operation":op,"path":"x","content":"x"})).unwrap().contains("Unsupported content"));
        }
        assert!(file_write_argument_hint(&json!({"operation":"new","path":"legacy.py","text":"x","complete":true})).is_none());
    }
}

#[cfg(test)]
mod simple_draft_contract_tests {
 use super::*;
 #[test]
 fn simple_writer_registration_and_grouped_guidance_only_advertise_accepted_operations() {
  use local_ai_core::{ToolDefinition,tool_compact,tool_interface,tool_owned_state,tool_presentation::{ToolPresentationSettings,SchemaMode}};
  let settings=std::sync::Arc::new(ToolPresentationSettings::from_behavior_manifest(br#"{"id":"simple-guide-audit","environment":{"LOCAL_AI_SIMPLE_FILE_DRAFTS":"1"}}"#,SchemaMode::Requested).unwrap());
  let _scope=settings.enter();
  let sha=Sha256Digest::hash(b"simple-guide-audit");
  let identity=crate::DraftToolIdentity {version:crate::ToolVersion::parse("1.0.0").unwrap(),adapter_revision:"audit".into(),adapter_sha256:sha,
   qualification:crate::QualificationState::Qualified,qualification_evidence_sha256:Some(sha),
   health:crate::ToolHealth{state:crate::ToolHealthState::Available,checked_at_ms:0,detail:"component fixture".into()}};
  let registered=crate::draft_tool_registrations(&identity).unwrap().into_iter().find(|r|r.descriptor.name.as_str()==FILE_WRITE_TOOL).unwrap();
  assert_eq!(registered.input_schema,simple_input_schema(),"guidance must not widen the schema");
  let source=ToolDefinition{name:FILE_WRITE_TOOL.into(),description:registered.descriptor.summary,input_schema:registered.input_schema};
  assert_eq!(source.description,tool_compact::SIMPLE_WRITE_GUIDANCE);
  for modern in [false,true] {
   let state=tool_owned_state::OwnedToolState {workspace_revision:sha,new_handle:"new".into(),open_handles:vec![],open_write_ids:Some(vec![]),
    resources:Some(tool_owned_state::ToolResourceAvailability{stable_contracts:true,modern_contracts:modern,..Default::default()})};
   for grouped in [false,true] {
    let definitions=if grouped {tool_interface::project(std::slice::from_ref(&source)).unwrap()}else{vec![source.clone()]};
    let projected=tool_owned_state::project(&definitions,&state).unwrap();
    assert_eq!(tool_owned_state::sources(&projected,&state).unwrap(),definitions,"retained schemas/bindings must round trip unchanged");
    let readable=tool_compact::readable_definition(&projected[0]);
    for bad in ["operation=new","append:","inspect/skip","finish/replace","file:{","Legacy"] {assert!(!readable.description.contains(bad),"{bad}: {}",readable.description);}
    for good in ["complete","stage","finish(write_id)","discard(write_id)"] {assert!(readable.description.contains(good),"{good}: {}",readable.description);}
    assert!(readable.description.contains(if grouped {"file(action=read)"}else{"file.read"}));
   }
  }
 }
 #[test]
 fn scoped_writer_schema_is_effective_and_isolated_between_agents() {
  use local_ai_core::tool_presentation::{ToolPresentationSettings,SchemaMode,CapturedScope};
  let threads:Vec<_>=[true,false].into_iter().map(|simple|std::thread::spawn(move|| {
   let raw=serde_json::to_vec(&json!({"id":"writer-scope","environment":{"LOCAL_AI_SIMPLE_FILE_DRAFTS":if simple {"1"}else{"0"}}})).unwrap();
   let settings=std::sync::Arc::new(ToolPresentationSettings::from_behavior_manifest(&raw,SchemaMode::Requested).unwrap());
   let _scope=settings.enter();
   let captured=CapturedScope::capture();
   std::thread::spawn(move||captured.run(||{
    let schema=input_schema();let text=schema.to_string();
    assert_eq!(text.contains("\"inspect\""),!simple);
    if simple {
     assert!(text.contains("\"stage\""));
     let validator=local_ai_core::ToolSchemaValidator::compile(&schema,local_ai_core::ToolSchemaLimits::default()).unwrap();
     assert!(validator.validate(&json!({"operation":"complete","files":[{"path":"demo.txt","text":"done"}]})).is_ok());
     assert!(validator.validate(&json!({"operation":"complete","files":"[]"})).is_err());
    }
   })).join().unwrap();
  })).collect();
  for thread in threads {thread.join().unwrap();}
 }

 #[test] fn xml_wire_exposes_append_number_and_batch_array_without_loosening_validation(){
  use local_ai_core::{tool_compact,ToolSchemaLimits,ToolSchemaValidator};
  let native=simple_input_schema();
  let mut previous=native.clone();
  for branch in previous["oneOf"].as_array_mut().unwrap(){branch.as_object_mut().unwrap().remove("type");}
  assert!(tool_compact::expose_xml_parameters(&previous).pointer("/properties/offset").is_none(),"retained failing shape hid the numeric field");
  // Thinking metadata is injected before the actual XML projection.
  let mut annotated=native.clone();annotated["properties"]=json!({"thinking":{"type":"string","enum":["medium","high","max"]}});
  let thinking=annotated["properties"]["thinking"].clone();
  for branch in annotated["oneOf"].as_array_mut().unwrap(){branch["properties"]["thinking"]=thinking.clone();}
  let wire=tool_compact::compact_schema(&tool_compact::expose_xml_parameters(&annotated));
  assert_eq!(wire["properties"]["offset"]["type"],"integer");
  assert_eq!(wire["properties"]["files"]["type"],"array");
  let old=ToolSchemaValidator::compile(&previous,ToolSchemaLimits::default()).unwrap();
  let current=ToolSchemaValidator::compile(&native,ToolSchemaLimits::default()).unwrap();
  let projected=ToolSchemaValidator::compile(&wire,ToolSchemaLimits::default()).unwrap();
  let id="01a21b66-fdba-7fc2-afde-8217f0a033e6";
  for value in [json!({"operation":"stage","write_id":id,"offset":13,"text":"third\n"}),json!({"operation":"stage","write_id":id,"offset":"13","text":"third\n"}),json!({"operation":"stage","write_id":id,"offset":-1,"text":"third\n"}),json!({"operation":"stage","write_id":id,"offset":true,"text":"third\n"}),json!({"operation":"complete","files":[{"path":"a","text":"x"}]}),json!({"operation":"complete","files":"[]"}),json!({"operation":"finish","write_id":id}),json!({"operation":"discard","write_id":id}),json!({"operation":"stage","write_id":id,"offset":13,"path":"a","text":"x"})] {
   assert_eq!(old.validate(&value).is_ok(),current.validate(&value).is_ok(),"{value}");
   assert_eq!(current.validate(&value).is_ok(),projected.validate(&value).is_ok(),"{value}");
  }
 }
 #[test] fn four_operations_and_continuation_are_unambiguous(){
  let schema=local_ai_core::ToolSchemaValidator::compile(&simple_input_schema(),local_ai_core::ToolSchemaLimits::default()).unwrap();
  let id="01a21b29-b33f-7951-9ac7-0d27f3f2c939";
  for args in [json!({"operation":"complete","path":"a.txt","text":"done"}),json!({"operation":"stage","path":"a.txt","text":"part"}),json!({"operation":"stage","write_id":id,"offset":4,"text":"next"}),json!({"operation":"finish","write_id":id}),json!({"operation":"discard","write_id":id})] {
    assert!(schema.validate(&args).is_ok(),"{args}");
    assert!(serde_json::from_value::<WriteArguments>(canonical_new_input(args)).is_ok());
  }
  for op in ["append","replace","inspect","skip","rebase"] {assert!(schema.validate(&json!({"operation":op,"write_id":id})).is_err());}
  assert!(schema.validate(&json!({"operation":"stage","write_id":id,"path":"a.txt","offset":0,"text":"bad mixed targets"})).is_err());
 }
}

#[cfg(test)]
mod draft_token_export {
 use super::*;
 #[test] #[ignore="CPU-only native contract export for token measurement"]
 fn export_file_draft_contracts(){
  use crate::{DraftToolIdentity,FilesystemToolIdentity,QualificationState,ToolHealth,ToolHealthState,ToolVersion};
  let health=ToolHealth{state:ToolHealthState::Available,checked_at_ms:0,detail:"measurement".into()};
  let version=ToolVersion::parse("1.0.0").unwrap();let sha=Sha256Digest::hash(b"measurement");
  let d=DraftToolIdentity{version:version.clone(),adapter_revision:"measurement".into(),adapter_sha256:sha,qualification:QualificationState::Qualified,qualification_evidence_sha256:Some(sha),health:health.clone()};
  let f=FilesystemToolIdentity{version,adapter_revision:"measurement".into(),adapter_sha256:sha,qualification:QualificationState::Qualified,qualification_evidence_sha256:Some(sha),health};
  let registrations=crate::draft_tool_registrations(&d).unwrap().into_iter().chain(crate::filesystem_tool_registrations(&f).unwrap());
  let definitions=registrations.filter(|r|matches!(r.descriptor.name.as_str(),"file.write"|"file.read")).map(|r|local_ai_core::ToolDefinition{name:r.descriptor.name.as_str().into(),description:r.descriptor.summary,input_schema:r.input_schema}).collect::<Vec<_>>();
  let state=local_ai_core::tool_owned_state::OwnedToolState{workspace_revision:sha,new_handle:"new".into(),open_handles:vec![],open_write_ids:Some(vec![]),resources:Some(local_ai_core::tool_owned_state::ToolResourceAvailability{stable_contracts:true,modern_contracts:true,line_range_version:1,..Default::default()})};
  let projected=local_ai_core::tool_owned_state::project(&definitions,&state).unwrap();
  let tools=projected.iter().map(|t|{let p=local_ai_core::tool_compact::readable_definition(t);let schema=local_ai_core::tool_numbered::wire_schema(&p.input_schema);let schema=local_ai_core::tool_compact::compact_schema(&local_ai_core::tool_compact::expose_xml_parameters(&schema));json!({"type":"function","function":{"name":p.name,"description":p.description,"parameters":schema}})}).collect::<Vec<_>>();
  std::fs::write(std::env::var_os("LOCAL_AI_DRAFT_TOKEN_EXPORT").unwrap(),serde_json::to_vec(&tools).unwrap()).unwrap();
 }
}
