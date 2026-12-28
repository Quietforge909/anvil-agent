//! Deterministic file bookkeeping, separate from model-authored understanding.

use crate::context_error::ContextError as CumulativePlatformError;
use crate::context_evidence::read_evidence_json;
use local_ai_core::{BranchId, ContentPart, ConversationId, ModelRole, ModelTurnId, Sha256Digest};
use local_ai_memory::{
    CompactionRevision, CompiledRoleSeparatedContext, MemoryStore, MessageRecord, MessageRole,
};
use local_ai_project::{LinuxProjectSource, ProjectIndexLimits};
use local_ai_store::EvidenceStore;
use local_ai_tools::ProjectPath;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

// Model-facing outcome labels differ from the retained RPC status. Only
// content-bearing, nonfailure outcomes can advance delivered-file coverage.
fn delivered_content_status(value: &Value) -> bool {
    matches!(value.as_str(),Some("passed"|"read"|"partial_read"|"observed"|"results_found"|"retrieved"|"partial"))
}

pub const FACTS_PREFIX: &str = "PLATFORM_FILE_FACTS_V1\n";
pub const UNDERSTANDING_PREFIX: &str = "AI_UNDERSTANDING_V1\n";

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct PlatformFileFacts {
    pub through_seq: u64,
    pub files: BTreeMap<String, FileFact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_next_turn_files: Vec<crate::cumulative_file_feed::Request>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_task_id: Option<local_ai_core::TaskId>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct FileFact {
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub save_for_next_turn: Option<bool>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub saved_range: Option<(u64,u64)>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub saved_functions: Option<Vec<String>>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub saved_sha256: Option<Sha256Digest>,
    pub successful_read_operations: u64,
    pub committed_write_operations: u64,
    pub last_operation_seq: u64,
    pub last_delivered_seq: u64,
    pub delivered_sha256: Option<Sha256Digest>,
    pub delivered_full_file: bool,
    pub delivered_ranges: Vec<(u64, u64)>,
    #[serde(default,skip_serializing_if="Vec::is_empty")]
    pub delivered_byte_ranges: Vec<(u64,u64)>,
}

pub fn previous_facts(
    previous: Option<&CompactionRevision>,
) -> Result<Option<PlatformFileFacts>, CumulativePlatformError> {
    previous
        .into_iter()
        .flat_map(|previous| &previous.blocks)
        .find_map(|block| block.content.strip_prefix(FACTS_PREFIX))
        .map(|content| serde_json::from_str(content).map_err(Into::into))
        .transpose()
}

pub fn facts_for_prefix(
    memory: &MemoryStore,
    evidence: &EvidenceStore,
    conversation: ConversationId,
    branch: BranchId,
    previous: Option<&CompactionRevision>,
    messages: &[MessageRecord],
) -> Result<PlatformFileFacts, CumulativePlatformError> {
    let inherited = previous_facts(previous)?;
    let mut facts = inherited.clone().unwrap_or_default();
    // One migration replay when the predecessor predates deterministic facts.
    // Subsequent revisions process only the new uncompacted message batch.
    if inherited.is_none()
        && let Some(previous) = previous
    {
        let mut after = None;
        loop {
            let page = memory.visible_message_page(conversation, branch, after, 500)?;
            let prefix = page
                .messages
                .into_iter()
                .take_while(|message| message.seq <= previous.through_seq)
                .collect::<Vec<_>>();
            if prefix.is_empty() {
                break;
            }
            let last = prefix.last().expect("nonempty prefix").seq;
            accumulate(&mut facts, memory, evidence, &prefix)?;
            if last >= previous.through_seq {
                break;
            }
            after = Some(last);
        }
    }
    accumulate(&mut facts, memory, evidence, messages)?;
    Ok(facts)
}

pub fn accumulate(
    facts: &mut PlatformFileFacts,
    memory: &MemoryStore,
    evidence: &EvidenceStore,
    messages: &[MessageRecord],
) -> Result<(), CumulativePlatformError> {
    for message in messages {
        if message.seq <= facts.through_seq {
            continue;
        }
        let value = serde_json::from_str::<Value>(&message.content).unwrap_or(Value::Null);
        if message.role == MessageRole::Tool && value["kind"] == "model_action_outcome" {
            if value["observation"]["output_truncated"] == true {
                // Count the successful operation from its retained result;
                // its complete body still does not count as model delivery.
                let digest = serde_json::from_value(value["result_sha256"].clone())?;
                let observation: local_ai_controller::ActionObservation =
                    read_evidence_json(evidence, digest)?;
                let mut original = value;
                original["observation"] = json!({"status":observation.status,
                    "output_json":observation.output.to_string(),"output_truncated":false});
                record_operation(facts, &original, message.seq);
            } else {
                record_operation(facts, &value, message.seq);
            }
        } else if message.role == MessageRole::Assistant
            && value["kind"] == "settled_model_response"
        {
            let turn_id: ModelTurnId = serde_json::from_value(value["model_turn_id"].clone())?;
            let bound = memory
                .bound_model_turn_by_id(turn_id, evidence)?
                .ok_or(CumulativePlatformError::InvalidModelTurn)?;
            let context: CompiledRoleSeparatedContext =
                read_evidence_json(evidence, bound.binding.compiled_context_evidence_sha256)?;
            if context.integrity_sha256 != bound.binding.compiled_context_integrity_sha256 {
                return Err(CumulativePlatformError::InvalidModelTurn);
            }
            if facts.active_task_id.is_some_and(|task| task != bound.binding.task_id) {
                facts.pending_next_turn_files.clear();
                for fact in facts.files.values_mut() { fact.save_for_next_turn = None; }
            }
            facts.active_task_id = Some(bound.binding.task_id);
            crate::cumulative_file_feed_resume::record_acknowledged(facts, evidence, &context)?;
            record_delivered_context(facts, &context, message.seq);
        }
        facts.through_seq = message.seq;
    }
    Ok(())
}

fn record_operation(facts: &mut PlatformFileFacts, value: &Value, seq: u64) {
    let Some(observation) = value.get("observation") else {
        return;
    };
    if observation["status"] != "passed" || observation["output_truncated"] == true {
        return;
    }
    let Some(output) = observation["output_json"]
        .as_str()
        .and_then(|text| serde_json::from_str::<Value>(text).ok())
    else {
        return;
    };
    let Some(tool) = value["tool_name"].as_str() else {
        return;
    };
    let mut read = Vec::new();
    let mut written = Vec::new();
    match tool {
        "file.read" => {
            if output["mode"]=="function" {read.extend(output["functions"].as_array().into_iter().flatten().filter_map(|entry|entry["path"].as_str()))}
            else {read.extend(output["path"].as_str())}
        },
        "file.write" => {
            for write in output["writes"].as_array().into_iter().flatten() {
                if write["status"] == "committed" {
                    written.extend(write["path"].as_str());
                }
                read.extend(write["inspected_existing"]["path"].as_str());
            }
        }
        "file.replace" | "file.edit" | "file.patch" => written.extend(output["path"].as_str()),
        "draft.commit" => written.extend(output["draft"]["path"].as_str()),
        "project.context" | "project.explore" => {
            let paths = if tool == "project.explore" {
                &output["context"]["selected_paths"]
            } else {
                &output["selected_paths"]
            };
            read.extend(
                paths
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str),
            );
        }
        "project.search" | "project.navigate" => {
            for key in [
                "results",
                "definitions",
                "inbound_references",
                "outbound_references",
            ] {
                read.extend(
                    output[key]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|entry| entry["path"].as_str()),
                );
            }
        }
        _ => return,
    }
    read.sort_unstable();
    read.dedup();
    written.sort_unstable();
    written.dedup();
    for (paths, mutation) in [(read, false), (written, true)] {
        for path in paths {
            if ProjectPath::parse(path).is_err() {
                continue;
            }
            let fact = facts.files.entry(path.into()).or_default();
            if mutation {
                fact.committed_write_operations = fact.committed_write_operations.saturating_add(1);
            } else {
                fact.successful_read_operations = fact.successful_read_operations.saturating_add(1);
            }
            fact.last_operation_seq = seq;
            if tool=="file.read" && let Some(save)=output["save_for_next_turn"].as_bool() {
                facts.pending_next_turn_files.retain(|request|request.path!=*path);
                fact.save_for_next_turn=Some(save);
                fact.saved_sha256=serde_json::from_value(output["sha256"].clone()).ok();
                fact.saved_range=output["start_line"].as_u64().zip(output["end_line"].as_u64());
                fact.saved_functions=(output["mode"]=="function").then(||output["functions"].as_array().into_iter().flatten().filter_map(|entry|entry["qualified_name"].as_str().map(str::to_owned)).collect());
                if fact.saved_functions.as_ref().is_some_and(Vec::is_empty) {fact.save_for_next_turn=Some(false)}
            }
        }
    }
}

pub fn record_delivered_context(
    facts: &mut PlatformFileFacts,
    context: &CompiledRoleSeparatedContext,
    seq: u64,
) {
    for group in crate::cumulative_file_feed::delivered(context) {
        let saved=if group["kind"]=="explicit_next_turn_files_v2" {None}else{Some(false)};
        for entry in group["files"].as_array().into_iter().flatten() {
            record_content(facts,entry,seq);
            if let Some(path)=entry["path"].as_str() && let Some(fact)=facts.files.get_mut(path) {fact.save_for_next_turn=saved}
        }
        for entry in group["skipped"].as_array().into_iter().flatten() {
            if let Some(path)=entry["path"].as_str() && let Some(fact)=facts.files.get_mut(path) {fact.save_for_next_turn=saved}
        }
    }
    for message in &context.messages {
        if message.role != ModelRole::Tool {
            continue;
        }
        for part in &message.content {
            if let ContentPart::ToolResult { result, .. } = part
                && delivered_content_status(&result["status"])
            {
                visit_delivered_content(facts, &result["output"], seq, 0);
            }
        }
    }
    // Packed metadata alone has no body. Resolve only the actual rendered
    // trusted node in this request; a candidate/omitted node cannot count.
    for message in &context.messages {
        if message.role != ModelRole::System {
            continue;
        }
        for part in &message.content {
            let ContentPart::Text(text) = part else {
                continue;
            };
            let Some((_, nodes)) = text.split_once("[CONTROLLER_CONTEXT_V1]") else {
                continue;
            };
            let Some(Ok(nodes)) = serde_json::Deserializer::from_str(nodes.trim_start())
                .into_iter::<Value>()
                .next()
            else {
                continue;
            };
            for node in nodes.as_array().into_iter().flatten() {
                let Some(id) = node["stable_id"].as_str() else {
                    continue;
                };
                if !context.packed.iter().any(|item| item.stable_id == id) {
                    continue;
                }
                let Some(value) = node["content"]
                    .as_str()
                    .and_then(|content| serde_json::from_str::<Value>(content).ok())
                else {
                    continue;
                };
                if id == "revision-bound-mutation-working-set" {
                    for key in ["mutated_files", "inspected_files"] {
                        for file in value[key].as_array().into_iter().flatten() {
                            record_content(facts, file, seq);
                        }
                    }
                } else if id.starts_with(crate::cumulative_deferred_result::ITEM)
                    && value["kind"] == "deferred_settled_tool_result"
                    && delivered_content_status(&value["actual_status"])
                    && value["start_byte"] == 0
                    && value["complete"] == true
                    && value["end_byte"].as_u64().is_some()
                    && value["end_byte"] == value["total_bytes"]
                    && delivered_content_status(&value["body"]["result"]["status"])
                {
                    // A full deferred result is delivered in the System
                    // context after compaction, rather than a Tool message.
                    // JSON fragments and source continuations cannot prove
                    // project-file coverage from their metadata alone.
                    visit_delivered_content(facts, &value["body"]["result"]["output"], seq, 0);
                }
            }
        }
    }
}

fn visit_delivered_content(facts: &mut PlatformFileFacts, value: &Value, seq: u64, depth: usize) {
    if depth > 8 {
        return;
    }
    record_content(facts, value, seq);
    match value {
        Value::Object(object) => {
            for (key, nested) in object {
                // These are path/digest indexes or prior state, never delivered code.
                if !matches!(
                    key.as_str(),
                    "mutation_ledger" | "inspection_ledger" | "writes" | "source_body_candidates"
                ) {
                    visit_delivered_content(facts, nested, seq, depth + 1);
                } else if key == "writes" {
                    for write in nested.as_array().into_iter().flatten() {
                        visit_delivered_content(
                            facts,
                            &write["inspected_existing"],
                            seq,
                            depth + 1,
                        );
                    }
                }
            }
        }
        Value::Array(array) => {
            for nested in array {
                visit_delivered_content(facts, nested, seq, depth + 1);
            }
        }
        _ => {}
    }
}

fn record_content(facts: &mut PlatformFileFacts, value: &Value, seq: u64) {
    if value["mode"]=="function" {return} // Only the individual function entries carry source coverage.
    let Some(path) = value["path"]
        .as_str()
        .filter(|path| ProjectPath::parse(*path).is_ok())
    else {
        return;
    };
    let text = value["text"].as_str().or_else(|| value["content"].as_str());
    let sha256 = value
        .get("sha256")
        .or_else(|| value.get("source_sha256"))
        .and_then(|digest| serde_json::from_value::<Sha256Digest>(digest.clone()).ok());
    let numbered_range = numbered_delivered_range(value);
    let empty_numbered_file = value["numbered_text"] == ""
        && value["start_line"] == 1
        && value["end_line"] == 0
        && value["total_lines"] == 0
        && sha256 == Some(Sha256Digest::hash(b""));
    if text.is_none() && numbered_range.is_none() && !empty_numbered_file {
        return;
    }
    // Numbered rows are the delivered representation, not a second raw body.
    // Their source digest identifies the version; contiguous row labels prove
    // coverage without pretending normalized line endings are original bytes.
    let full = value["truncated"] != true
        && value["content_truncated"] != true
        && (text.is_some_and(|text| {
            sha256 == Some(Sha256Digest::hash(text.as_bytes())) && value.get("start_line").is_none()
        }) || numbered_range
            .is_some_and(|(start, end)| start == 1 && Some(end) == value["total_lines"].as_u64())
            || empty_numbered_file);
    let range = text
        .and_then(|_| {
            value["start_line"]
                .as_u64()
                .zip(value["end_line"].as_u64())
                .map(|(start,end)|(start+u64::from(value["partial_first_line"]==true),end.saturating_sub(u64::from(value["partial_last_line"]==true))))
                .filter(|(start, end)| *start > 0 && end >= start)
        })
        .or(numbered_range);
    let fact = facts.files.entry(path.into()).or_default();
    // Do not replace exact coverage with an unversioned snippet or an old
    // cached body that happens to appear later in the same request.
    if fact.last_delivered_seq > seq || sha256.is_none() {
        return;
    }
    if fact.delivered_sha256 != sha256 {
        fact.delivered_full_file = false;
        fact.delivered_ranges.clear();
        fact.delivered_byte_ranges.clear();
    }
    fact.delivered_sha256 = sha256;
    fact.delivered_full_file |= full;
    if let Some((start,end))=value["start_byte"].as_u64().zip(value["end_byte"].as_u64()).filter(|(start,end)|end>=start) {
        fact.delivered_byte_ranges.push((start,end));
        fact.delivered_byte_ranges.sort_unstable();
        let mut merged:Vec<(u64,u64)>=Vec::new();
        for (start,end) in fact.delivered_byte_ranges.drain(..) {
            if let Some(previous)=merged.last_mut() && start<=previous.1 {previous.1=previous.1.max(end)}
            else {merged.push((start,end))}
        }
        fact.delivered_byte_ranges=merged;
        if let Some(bytes)=value["bytes"].as_u64() {
            fact.delivered_full_file|=fact.delivered_byte_ranges==[(0,bytes)];
        }
    }
    if let Some(range) = range
        && !fact.delivered_ranges.contains(&range)
    {
        fact.delivered_ranges.push(range);
    }
    fact.last_delivered_seq = seq;
}

fn numbered_delivered_range(value: &Value) -> Option<(u64, u64)> {
    let numbered = value["numbered_text"].as_str()?;
    let start = value["start_line"].as_u64()?;
    let end = value["end_line"].as_u64()?;
    if numbered.is_empty() || start == 0 || end < start || end > value["total_lines"].as_u64()? {
        return None;
    }
    let mut next = start;
    for row in numbered.split_inclusive('\n') {
        let (number, _) = row.strip_suffix('\n')?.split_once(": ")?;
        if number.parse::<u64>().ok()? != next {
            return None;
        }
        next = next.checked_add(1)?;
    }
    (next - 1 == end).then_some((start, end))
}

pub fn compact_view(
    facts: &PlatformFileFacts,
    current_source: Option<&LinuxProjectSource>,
) -> Value {
    let mut files = facts.files.iter().collect::<Vec<_>>();
    files.sort_by_key(|(path, fact)| {
        (
            std::cmp::Reverse(fact.last_operation_seq.max(fact.last_delivered_seq)),
            *path,
        )
    });
    let rows = files.iter().take(32).map(|(path, fact)| {
        let current = current_source.and_then(|source| source.digest_regular_file(path, ProjectIndexLimits::default().max_text_file_bytes).ok().flatten());
        let freshness = match (current_source, fact.delivered_sha256, &current) {
            (Some(_), Some(seen), Some((now, _))) if seen == *now => "unchanged_since_delivery",
            (Some(_), Some(_), Some(_)) => "changed_since_delivery",
            (Some(_), _, None) => "missing_or_unreadable",
            _ => "not_checked",
        };
        json!({"path":path,"reads":fact.successful_read_operations,"writes":fact.committed_write_operations,
            "delivered_coverage":if fact.delivered_full_file { "full" } else if fact.delivered_ranges.is_empty() { "unknown" } else { "ranges" },
            "delivered_ranges":fact.delivered_ranges,"freshness":freshness})
    }).collect::<Vec<_>>();
    json!({"files":rows,"other_files":files.len().saturating_sub(rows.len()),
        "instruction":"Read/write counts describe successful operations. Delivered coverage describes exact content that reached a prior model request, not understanding. Reload changed or omitted source only when needed; use problems for reported defects."})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_or_staged_writes_do_not_become_committed_files() {
        let mut facts = PlatformFileFacts::default();
        for (seq, status, write_status) in [
            (1, "failed", "committed"),
            (2, "passed", "staged"),
            (3, "passed", "committed"),
        ] {
            record_operation(
                &mut facts,
                &json!({"tool_name":"file.write","observation":{"status":status,
                "output_json":json!({"writes":[{"path":"auth.py","status":write_status}]}).to_string()}}),
                seq,
            );
        }
        assert_eq!(facts.files["auth.py"].committed_write_operations, 1);
    }

    #[test]
    fn path_only_metadata_and_partial_text_never_claim_full_delivery() {
        let mut facts = PlatformFileFacts::default();
        record_content(
            &mut facts,
            &json!({"path":"auth.py","sha256":Sha256Digest::hash(b"complete")}),
            1,
        );
        assert!(facts.files.is_empty());
        record_content(
            &mut facts,
            &json!({"path":"auth.py","text":"part","sha256":Sha256Digest::hash(b"complete"),"start_line":1,"end_line":2}),
            2,
        );
        assert!(!facts.files["auth.py"].delivered_full_file);
        assert_eq!(facts.files["auth.py"].delivered_ranges, vec![(1, 2)]);
        record_content(
            &mut facts,
            &json!({"path":"auth.py","text":"complete","sha256":Sha256Digest::hash(b"complete")}),
            3,
        );
        assert!(facts.files["auth.py"].delivered_full_file);
    }

    #[test]
    fn patch_previews_advance_version_and_only_record_returned_line_coverage() {
        let mut facts = PlatformFileFacts::default();
        record_content(
            &mut facts,
            &json!({"path":"app.py","text":"old full file", "sha256":Sha256Digest::hash(b"old full file")}),
            1,
        );
        let new_sha = Sha256Digest::hash(b"prefix\nchanged\nsuffix\n");
        visit_delivered_content(
            &mut facts,
            &json!({"path":"app.py","sha256":new_sha,"previews":[{
                "path":"app.py", "sha256":new_sha, "text":"changed\n", "numbered_text":"2: changed\n",
                "start_line":2,"end_line":2,"total_lines":3,"truncated":false
            }]}),
            2,
            0,
        );
        assert_eq!(facts.files["app.py"].delivered_sha256, Some(new_sha));
        assert!(!facts.files["app.py"].delivered_full_file);
        assert_eq!(facts.files["app.py"].delivered_ranges, vec![(2, 2)]);
    }

    #[test]
    fn numbered_delivery_tracks_versions_and_rejects_incomplete_or_empty_ranges() {
        let mut facts = PlatformFileFacts::default();
        record_content(
            &mut facts,
            &json!({"path":"app.py","text":"old file",
            "sha256":Sha256Digest::hash(b"old file")}),
            1,
        );
        let new_sha = Sha256Digest::hash(b"first\nchanged\nlast\n");
        record_content(
            &mut facts,
            &json!({"path":"app.py","sha256":new_sha,
            "numbered_text":"2: changed\n", "start_line":2,"end_line":2,"total_lines":3}),
            2,
        );
        assert_eq!(facts.files["app.py"].delivered_sha256, Some(new_sha));
        assert_eq!(facts.files["app.py"].delivered_ranges, vec![(2, 2)]);
        assert!(!facts.files["app.py"].delivered_full_file);
        for invalid in [
            json!({"numbered_text":"2: changed", "start_line":2,"end_line":2,"total_lines":3}),
            json!({"numbered_text":"2: changed\n", "start_line":1,"end_line":3,"total_lines":3}),
            json!({"numbered_text":"", "start_line":4,"end_line":3,"total_lines":3}),
        ] {
            let mut invalid = invalid;
            invalid["path"] = json!("app.py");
            invalid["sha256"] = json!(Sha256Digest::hash(b"later unseen file"));
            record_content(&mut facts, &invalid, 3);
        }
        assert_eq!(facts.files["app.py"].last_delivered_seq, 2);
        assert_eq!(facts.files["app.py"].delivered_sha256, Some(new_sha));
        record_content(
            &mut facts,
            &json!({"path":"empty.py","sha256":Sha256Digest::hash(b""),
            "numbered_text":"", "start_line":1,"end_line":0,"total_lines":0}),
            4,
        );
        assert!(facts.files["empty.py"].delivered_full_file);
    }

    #[test]
    #[ignore = "requires retained read/search context and a private memory snapshot; no inference"]
    fn retained_rolling_read_paths_and_delivery_ranges_survive_narrative_path_loss() {
        let config_path = std::env::var_os("LOCAL_AI_RETAINED_ROLLING_PATH_CONFIG").expect("retained path config");
        let config:Value=serde_json::from_slice(&std::fs::read(config_path).unwrap()).unwrap();
        let root=tempfile::tempdir().unwrap();
        let db=root.path().join("memory.db");
        std::fs::copy(config["memory_snapshot"].as_str().unwrap(),&db).unwrap();
        let memory=MemoryStore::open(&db,config["observed_at_ms"].as_i64().unwrap()).unwrap();
        let evidence=EvidenceStore::open(config["evidence_path"].as_str().unwrap()).unwrap();
        let original:CompiledRoleSeparatedContext=read_evidence_json(&evidence,serde_json::from_value(config["compiled_context_sha256"].clone()).unwrap()).unwrap();
        let path=config["path"].as_str().unwrap();
        assert!(!serde_json::to_string(&original.messages).unwrap().contains(path),"retained failing input omitted the exact path");
        let conversation=serde_json::from_value(config["conversation_id"].clone()).unwrap();
        let branch=serde_json::from_value(config["branch_id"].clone()).unwrap();
        let page=memory.visible_message_page(conversation,branch,None,500).unwrap();
        let messages=page.messages.into_iter().take_while(|m|m.seq<=config["through_seq"].as_u64().unwrap()).collect::<Vec<_>>();
        let facts=facts_for_prefix(&memory,&evidence,conversation,branch,None,&messages).unwrap();
        let fact=&facts.files[path];
        assert!(fact.successful_read_operations>=config["minimum_successful_reads"].as_u64().unwrap());
        assert!(!fact.delivered_ranges.is_empty() || fact.delivered_full_file);
        let mut items=vec![local_ai_memory::ContextItem::new("platform-file-facts",local_ai_memory::ContextItemClass::CurrentEvidence,compact_view(&facts,None).to_string(),vec!["retained-path-audit".into()])];
        crate::cumulative_rolling_context::exclude_legacy_injected_context(&mut items,true).unwrap();
        assert_eq!(items.len(),1);
        assert!(items[0].content.contains(path));
        let visible:Value=serde_json::from_str(&items[0].content).unwrap();
        assert!(visible["files"].as_array().unwrap().iter().any(|row|row["path"]==path && row["freshness"]=="not_checked"));
    }

    #[test]
    #[ignore = "requires owner-retained compiled model contexts and memory snapshot"]
    fn retained_numbered_read_contexts_produce_correct_delivery_facts() {
        let config_path = std::env::var_os("LOCAL_AI_RETAINED_NUMBERED_FACTS_CONFIG")
            .expect("retained numbered-read evidence config");
        let config: Value = serde_json::from_slice(&std::fs::read(config_path).unwrap()).unwrap();
        let root = tempfile::tempdir().unwrap();
        let memory_path = root.path().join("memory.db");
        std::fs::copy(config["memory_snapshot"].as_str().unwrap(), &memory_path).unwrap();
        let memory =
            MemoryStore::open(&memory_path, config["observed_at_ms"].as_i64().unwrap()).unwrap();
        let evidence = EvidenceStore::open(config["evidence_path"].as_str().unwrap()).unwrap();
        let conversation = serde_json::from_value(config["conversation_id"].clone()).unwrap();
        let branch = serde_json::from_value(config["branch_id"].clone()).unwrap();
        let page = memory
            .visible_message_page(conversation, branch, None, 500)
            .unwrap();
        let messages = page
            .messages
            .into_iter()
            .take_while(|message| message.seq <= config["through_seq"].as_u64().unwrap())
            .collect::<Vec<_>>();
        let facts =
            facts_for_prefix(&memory, &evidence, conversation, branch, None, &messages).unwrap();
        for expected in config["files"].as_array().unwrap() {
            let fact = &facts.files[expected["path"].as_str().unwrap()];
            assert_eq!(fact.successful_read_operations, 1);
            assert_eq!(
                fact.delivered_ranges,
                vec![(1, expected["total_lines"].as_u64().unwrap())]
            );
            assert_eq!(
                fact.delivered_sha256,
                Some(serde_json::from_value(expected["sha256"].clone()).unwrap())
            );
            assert!(fact.delivered_full_file);
            assert!(fact.last_delivered_seq > 0);
        }
        println!(
            "RETAINED_NUMBERED_DELIVERY_FACTS={}",
            serde_json::to_string(&facts).unwrap()
        );
    }

    fn compiled_working_set(body: &Value, packed: bool) -> CompiledRoleSeparatedContext {
        compiled_platform_node("revision-bound-mutation-working-set", body, packed)
    }

    fn compiled_platform_node(id: &str, body: &Value, packed: bool) -> CompiledRoleSeparatedContext {
        let digest = Sha256Digest::hash(b"fixture");
        let nodes = json!([{"stable_id":id,"content":body.to_string()}]);
        serde_json::from_value(json!({"turn_kind":"background_continuation",
            "messages":[{"role":"system","content":[{"type":"text","data":format!("[CONTROLLER_CONTEXT_V1]\n{nodes}\n[END_CONTROLLER_CONTEXT_V1]")}],"tool_calls":[]}],
            "exact_input_tokens":1,"context_window_tokens":1000,"reserved_output_tokens":100,
            "maximum_input_tokens":900,"exact_count_calls":1,
            "packed":if packed { vec![json!({"stable_id":id,
                "class":"current_evidence","priority":900,"source_ids":[],"integrity_sha256":digest})] } else { vec![] },
            "omitted_item_ids":[],"controller_context_sha256":digest,"integrity_sha256":digest})).unwrap()
    }

    #[test]
    fn complete_deferred_result_records_file_delivery_after_compaction() {
        let source = "def login():\n    return True\n";
        let sha = Sha256Digest::hash(source.as_bytes());
        let body = json!({"kind":"deferred_settled_tool_result","actual_status":"read",
            "start_byte":0,"end_byte":500,"total_bytes":500,"complete":true,
            "body":{"result":{"status":"read","output":{"path":"auth.py","sha256":sha,
                "start_line":1,"end_line":2,"total_lines":2,"numbered_text":"1: def login():\n2:     return True\n"}}}});
        let id = format!("{}fixture:500", crate::cumulative_deferred_result::ITEM);
        let mut facts = PlatformFileFacts::default();
        record_delivered_context(&mut facts, &compiled_platform_node(&id, &body, true), 17);
        let file = &facts.files["auth.py"];
        assert_eq!(file.delivered_sha256, Some(sha));
        assert!(file.delivered_full_file);
        assert_eq!(file.delivered_ranges, vec![(1, 2)]);
        assert_eq!(file.last_delivered_seq, 17);
        assert_eq!(file.successful_read_operations, 0, "delivery is not another read operation");
    }

    #[test]
    fn deferred_metadata_and_partial_or_failed_results_are_not_file_delivery() {
        let source = "secret = True\n";
        let body = json!({"kind":"deferred_settled_tool_result","actual_status":"passed",
            "start_byte":0,"end_byte":500,"total_bytes":500,"complete":true,
            "body":{"result":{"status":"passed","output":{"path":"auth.py",
                "sha256":Sha256Digest::hash(source.as_bytes()),"text":source}}}});
        let id = format!("{}fixture:500", crate::cumulative_deferred_result::ITEM);
        let mut variants = Vec::new();
        variants.push((body.clone(), false));
        let mut partial = body.clone();
        partial["start_byte"] = json!(200);
        variants.push((partial, true));
        let mut incomplete = body.clone();
        incomplete["complete"] = json!(false);
        variants.push((incomplete, true));
        let mut failed = body.clone();
        failed["body"]["result"]["status"] = json!("failed");
        variants.push((failed, true));
        let mut fragment = body.clone();
        fragment["body"] = json!({"result_json_fragment":body["body"]["result"].to_string()});
        variants.push((fragment, true));
        let mut public_source = body;
        public_source["kind"] = json!("retained_public_source_continuation");
        variants.push((public_source, true));
        for (value, packed) in variants {
            let mut facts = PlatformFileFacts::default();
            record_delivered_context(&mut facts, &compiled_platform_node(&id, &value, packed), 9);
            assert!(facts.files.is_empty());
        }
    }

    #[test]
    #[ignore = "requires retained compiled context and expected source digest"]
    fn retained_deferred_file_delivery_context_replay() {
        let path = std::env::var("LOCAL_AI_DEFERRED_FILE_CONTEXT_REPLAY").expect("context path");
        let bytes = std::fs::read(path).unwrap();
        let expected_context: Sha256Digest = serde_json::from_value(json!(
            std::env::var("LOCAL_AI_DEFERRED_FILE_CONTEXT_SHA256").expect("context hash")
        )).unwrap();
        assert_eq!(Sha256Digest::hash(&bytes), expected_context);
        let context: CompiledRoleSeparatedContext = serde_json::from_slice(&bytes).unwrap();
        let path = std::env::var("LOCAL_AI_DEFERRED_FILE_PATH").expect("source path");
        let expected_source: Sha256Digest = serde_json::from_value(json!(
            std::env::var("LOCAL_AI_DEFERRED_FILE_SHA256").expect("source hash")
        )).unwrap();
        let mut facts = PlatformFileFacts::default();
        record_delivered_context(&mut facts, &context, 1);
        assert_eq!(facts.files[&path].delivered_sha256, Some(expected_source));
        assert!(facts.files[&path].delivered_full_file);
        println!("RETAINED_DEFERRED_FILE_FACTS={}", serde_json::to_string(&facts).unwrap());
    }

    #[test]
    fn omitted_working_body_is_not_delivery_and_changed_file_requires_reload() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("auth.py"), "token_expiry = True\n").unwrap();
        let text = "token_expiry = True\n";
        let node = json!({"inspected_files":[{"path":"auth.py","content":text,"sha256":Sha256Digest::hash(text.as_bytes())}]});
        let mut facts = PlatformFileFacts::default();
        record_delivered_context(&mut facts, &compiled_working_set(&node, false), 1);
        assert!(facts.files.is_empty());
        record_delivered_context(&mut facts, &compiled_working_set(&node, true), 2);
        assert!(facts.files["auth.py"].delivered_full_file);
        let source = LinuxProjectSource::open(root.path(), ProjectIndexLimits::default()).unwrap();
        assert_eq!(
            compact_view(&facts, Some(&source))["files"][0]["freshness"],
            "unchanged_since_delivery"
        );
        std::fs::write(root.path().join("auth.py"), "token_expiry = False\n").unwrap();
        assert_eq!(
            compact_view(&facts, Some(&source))["files"][0]["freshness"],
            "changed_since_delivery"
        );
        assert_eq!(facts.files["auth.py"].committed_write_operations, 0);
    }

    #[test]
    fn owner_json_cannot_create_platform_file_facts_and_replay_does_not_double_count() {
        let root = tempfile::tempdir().unwrap();
        let memory = MemoryStore::open(root.path().join("memory.sqlite3"), 1).unwrap();
        let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
        let content = json!({"kind":"model_action_outcome","tool_name":"file.read",
            "observation":{"status":"passed","output_json":json!({"path":"auth.py"}).to_string()}})
        .to_string();
        let mut message = MessageRecord {
            seq: 1,
            message_id: local_ai_core::MessageId::new(),
            conversation_id: ConversationId::new(),
            branch_id: BranchId::new(),
            role: MessageRole::Owner,
            integrity_sha256: Sha256Digest::hash(content.as_bytes()),
            content,
            occurred_at_ms: 1,
            parent_message_id: None,
            retry_of_message_id: None,
            edit_of_message_id: None,
        };
        let mut facts = PlatformFileFacts::default();
        accumulate(&mut facts, &memory, &evidence, &[message.clone()]).unwrap();
        assert!(facts.files.is_empty());
        message.seq = 2;
        message.role = MessageRole::Tool;
        accumulate(&mut facts, &memory, &evidence, &[message.clone()]).unwrap();
        accumulate(&mut facts, &memory, &evidence, &[message]).unwrap();
        assert_eq!(facts.files["auth.py"].successful_read_operations, 1);
        assert!(!facts.files["auth.py"].delivered_full_file);
    }
}

#[cfg(test)]
mod function_read_fact_tests {
    use super::*;

    #[test]
    fn function_read_records_disjoint_delivered_ranges_and_saves_only_selected_names() {
        let sha=Sha256Digest::hash(b"complete file version");
        let output=json!({"mode":"function","path":"auth.py","text":"","sha256":sha,"bytes":100,
            "functions":[{"path":"auth.py","qualified_name":"login","sha256":sha,"text":"def login():\n    return 1\n","start_line":2,"end_line":3,"total_lines":20},
                         {"path":"auth.py","qualified_name":"reset","sha256":sha,"text":"def reset():\n    return 2\n","start_line":10,"end_line":11,"total_lines":20}],
            "save_for_next_turn":true,"matches":[]});
        let mut facts=PlatformFileFacts::default();
        record_operation(&mut facts,&json!({"tool_name":"file.read","observation":{"status":"passed","output_truncated":false,"output_json":output.to_string()}}),1);
        visit_delivered_content(&mut facts,&output,2,0);
        let fact=&facts.files["auth.py"];assert!(!fact.delivered_full_file);assert_eq!(fact.delivered_ranges,vec![(2,3),(10,11)]);
        let requested=crate::cumulative_file_feed::proposal_requests(Some(&facts),r#"{"topic":"Build API","body":"Continue"}"#);
        assert_eq!(requested[0]["functions"],json!(["login","reset"]));assert_eq!(requested[0]["expected_sha256"],json!(sha));assert!(requested[0].get("start_line").is_none());
        let mut locations=output.clone();locations["functions"]=json!([]);let mut empty=PlatformFileFacts::default();record_operation(&mut empty,&json!({"tool_name":"file.read","observation":{"status":"passed","output_truncated":false,"output_json":locations.to_string()}}),1);assert!(empty.files.is_empty());
    }
}
