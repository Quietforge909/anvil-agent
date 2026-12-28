//! Resumable extension of the existing explicit next-turn file feed. Legacy
//! checkpoints retain their one-shot 2,000-token behavior. New checkpoints
//! carry unread immutable byte ranges through the deterministic file facts.
use crate::cumulative_file_feed::{self as legacy, Request};
use crate::context_error::ContextError as CumulativePlatformError;
use local_ai_core::{ModelMessage, Sha256Digest};
use local_ai_memory::{
    CompiledRoleSeparatedContext, ContextItem, ContextItemClass, ExactModelMessageTokenCounter,
    RoleSeparatedContextCompiler, RoleSeparatedContextPackRequest,
};
use local_ai_project::{LinuxProjectSource, ProjectIndexLimits};
use local_ai_store::EvidenceStore;
use local_ai_tools::ProjectPath;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::PathBuf;

const MAX_FILE_BYTES: u64 = 1024 * 1024;
const MAX_FRAGMENT_BYTES: usize = 256 * 1024;

/// Settled action results have priority over optional saved files. Remove all
/// private file directives before counting either native request projection.
pub fn prepare_all<C: ExactModelMessageTokenCounter>(
    pack: &mut RoleSeparatedContextPackRequest,
    history: &[ModelMessage],
    owner_prior: Option<usize>,
    complete: bool,
    counter: &C,
    evidence: &EvidenceStore,
) -> Result<(), CumulativePlatformError> {
    let mut files = Vec::new();
    pack.items.retain(|item| {
        if matches!(
            item.stable_id.as_str(),
            legacy::ROOT_ITEM | legacy::REQUEST_ITEM
        ) {
            files.push(item.clone());
            false
        } else {
            true
        }
    });
    crate::cumulative_deferred_result::prepare(
        pack,
        history,
        owner_prior,
        complete,
        counter,
        evidence,
    )?;
    if crate::tool_surface_config::permanent_enabled() { return Ok(()); }
    pack.items.extend(files);
    prepare(pack, history, owner_prior, complete, counter, evidence)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ByteRange {
    pub start: usize,
    pub end: usize,
    pub function: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct QueueReference {
    sha256: Sha256Digest,
    bytes: u64,
    entries: usize,
}

/// The shared compaction epilogue also preserves cursors when a different
/// summary backend publishes the next revision.
pub fn carry_compaction(
    memory: &local_ai_memory::MemoryStore,
    evidence: &EvidenceStore,
    task: local_ai_core::TaskId,
    previous: Option<&local_ai_memory::CompactionRevision>,
    messages: &[local_ai_memory::MessageRecord],
    blocks: &mut Vec<local_ai_memory::CompactionBlockDraft>,
) -> Result<(), CumulativePlatformError> {
    if crate::tool_surface_config::permanent_enabled() {
        blocks.retain(|b| !b.content.starts_with(legacy::PREFIX));
        return Ok(());
    }

    if let Some(position) = blocks
        .iter()
        .position(|block| block.content.starts_with(legacy::PREFIX))
    {
        let block = &mut blocks[position];
        let mut value: Value =
            serde_json::from_str(block.content.strip_prefix(legacy::PREFIX).unwrap())?;
        if value["resumable"] == true {
            if value["origin_task_id"]
                .as_str()
                .is_some_and(|origin| origin != task.to_string())
            {
                blocks.remove(position);
                return Ok(());
            }
            value["origin_task_id"] = json!(task);
            block.content = format!("{}{}", legacy::PREFIX, value);
        }
        return Ok(());
    }
    let Some(previous) = previous else {
        return Ok(());
    };
    let current_facts = blocks
        .iter()
        .find_map(|block| {
            block
                .content
                .strip_prefix(crate::cumulative_context_facts::FACTS_PREFIX)
        })
        .map(serde_json::from_str::<crate::cumulative_context_facts::PlatformFileFacts>)
        .transpose()?;
    let had_current_facts = current_facts.is_some();
    let facts = if let Some(facts) = current_facts {
        facts
    } else {
        crate::cumulative_context_facts::facts_for_prefix(
            memory,
            evidence,
            previous.conversation_id,
            previous.branch_id,
            Some(previous),
            messages,
        )?
    };
    if facts.active_task_id != Some(task) || facts.pending_next_turn_files.is_empty() {
        return Ok(());
    }
    if !had_current_facts {
        blocks.push(local_ai_memory::CompactionBlockDraft {
            block_id: local_ai_core::CompactionBlockId::new(),
            kind: local_ai_memory::CompactionBlockKind::Evidence,
            fidelity: local_ai_memory::CompactionFidelity::Derived,
            content: format!(
                "{}{}",
                crate::cumulative_context_facts::FACTS_PREFIX,
                serde_json::to_string(&facts)?
            ),
            source_message_ids: messages.iter().map(|message| message.message_id).collect(),
        });
    }
    blocks.push(local_ai_memory::CompactionBlockDraft {
        block_id: local_ai_core::CompactionBlockId::new(),
        kind: local_ai_memory::CompactionBlockKind::Evidence,
        fidelity: local_ai_memory::CompactionFidelity::Derived,
        content: format!(
            "{}{}",
            legacy::PREFIX,
            json!({"requests":facts.pending_next_turn_files,
            "resumable":true,"origin_task_id":task})
        ),
        source_message_ids: messages.iter().map(|message| message.message_id).collect(),
    });
    Ok(())
}

fn retain_queue(
    evidence: &EvidenceStore,
    requests: &[Request],
) -> Result<QueueReference, CumulativePlatformError> {
    let receipt = evidence.put_bytes(&serde_json::to_vec(requests)?)?;
    Ok(QueueReference {
        sha256: receipt.sha256,
        bytes: receipt.bytes,
        entries: requests.len(),
    })
}

/// Called exclusively while replaying a completed, scope-bound model response.
/// A queued or interrupted request cannot change deterministic file cursors.
pub fn record_acknowledged(
    facts: &mut crate::cumulative_context_facts::PlatformFileFacts,
    evidence: &EvidenceStore,
    context: &CompiledRoleSeparatedContext,
) -> Result<(), CumulativePlatformError> {
    for group in legacy::delivered(context) {
        let Some(reference) = group.get("remaining_queue") else {
            continue;
        };
        let reference: QueueReference = serde_json::from_value(reference.clone())?;
        let requests: Vec<Request> = serde_json::from_slice(&evidence.read_verified(
            reference.sha256,
            reference.bytes,
            evidence.max_object_bytes(),
        )?)?;
        if requests.len() != reference.entries {
            return Err(CumulativePlatformError::InvalidModelTurn);
        }
        facts.pending_next_turn_files = requests;
    }
    Ok(())
}

struct Selection {
    request: Request,
    text: String,
    total_lines: usize,
}

#[allow(clippy::too_many_lines)] // Validate version, authority and structural selections together.
fn resolve(
    source: &LinuxProjectSource,
    request: &Request,
) -> Result<(Vec<Selection>, Vec<Value>), &'static str> {
    if ProjectPath::parse(&request.path).is_err()
        || matches!(
            (request.start_line, request.end_line),
            (Some(0), _) | (_, Some(0))
        )
        || request
            .start_line
            .zip(request.end_line)
            .is_some_and(|(a, b)| a > b)
        || request.functions.as_ref().is_some_and(|names| {
            names.is_empty()
                || names.len() > 8
                || request.start_line.is_some()
                || request.end_line.is_some()
        })
    {
        return Err("invalid_project_path_or_range");
    }
    let (sha, _) = source
        .digest_regular_file(&request.path, MAX_FILE_BYTES)
        .map_err(|_| "missing_unreadable_or_too_large")?
        .ok_or("missing_unreadable_or_too_large")?;
    if request
        .expected_sha256
        .is_some_and(|expected| expected != sha)
    {
        return Err("version_changed");
    }
    let text = source
        .read_verified_text(&request.path, sha, MAX_FILE_BYTES)
        .map_err(|_| "source_changed_or_not_utf8")?;
    let total_lines = text.split_inclusive('\n').count();
    let mut starts = text
        .match_indices('\n')
        .map(|(offset, _)| offset + 1)
        .collect::<Vec<_>>();
    starts.insert(0, 0);
    let line_range = |start: usize, end: usize, function: Option<String>| ByteRange {
        start: starts
            .get(start.saturating_sub(1))
            .copied()
            .unwrap_or(text.len()),
        end: starts.get(end).copied().unwrap_or(text.len()),
        function,
    };
    let mut skipped = Vec::new();
    let ranges = if let Some(cursor) = &request.continuation {
        if request.expected_sha256.is_none()
            || request.functions.is_some()
            || request.start_line.is_some()
            || request.end_line.is_some()
            || cursor.start > cursor.end
            || cursor.end > text.len()
            || !text.is_char_boundary(cursor.start)
            || !text.is_char_boundary(cursor.end)
        {
            return Err("invalid_continuation");
        }
        vec![cursor.clone()]
    } else if let Some(names) = &request.functions {
        let functions = local_ai_project::function_source_ranges(&request.path, &text)
            .map_err(|_| "unsupported_function_boundaries")?;
        let mut ranges = Vec::new();
        for name in names {
            let found = functions
                .iter()
                .filter(|range| {
                    range.qualified_name == name.replace('.', "::") || range.name == *name
                })
                .collect::<Vec<_>>();
            let [range] = found.as_slice() else {
                skipped.push(json!({"path":request.path,"function":name,"reason":"missing_or_ambiguous_function"}));
                continue;
            };
            ranges.push(line_range(
                usize::try_from(range.span.start_line).map_err(|_| "function_range_overflow")?,
                usize::try_from(range.span.end_line).map_err(|_| "function_range_overflow")?,
                Some(range.qualified_name.clone()),
            ));
        }
        ranges
    } else {
        vec![line_range(
            request.start_line.unwrap_or(1),
            request.end_line.unwrap_or(total_lines).min(total_lines),
            None,
        )]
    };
    // Merge overlapping selections within this request. Nested functions and
    // repeated names must not cause the same source bytes to be sent twice.
    let mut ranges = ranges;
    ranges.sort_by_key(|range| (range.start, range.end));
    let mut merged: Vec<ByteRange> = Vec::new();
    for range in ranges {
        if let Some(previous) = merged.last_mut()
            && range.start < previous.end
        {
            previous.end = previous.end.max(range.end);
            previous.function = None;
        } else {
            merged.push(range);
        }
    }
    Ok((
        merged
            .into_iter()
            .map(|range| Selection {
                request: Request {
                    path: request.path.clone(),
                    functions: None,
                    start_line: None,
                    end_line: None,
                    expected_sha256: Some(sha),
                    continuation: Some(range),
                },
                text: text.clone(),
                total_lines,
            })
            .collect(),
        skipped,
    ))
}

fn item(
    id: &str,
    files: &[Value],
    skipped: &[Value],
    requested: usize,
    remaining: &[Request],
    evidence: &EvidenceStore,
) -> Result<ContextItem, CumulativePlatformError> {
    let queue = retain_queue(evidence, remaining)?;
    Ok(ContextItem::new(id, ContextItemClass::CurrentEvidence,
        json!({"kind":"explicit_next_turn_files_v2","requested":requested,"files":files,
            "skipped":skipped,"remaining_queue":queue,"unread_selections":remaining.len(),
            "not_a_full_repository_view":true,
            "continuation":"Unread selections remain queued for the next compaction. A completed response acknowledges only these exact byte ranges."}).to_string(),
        vec![format!("platform:{id}:verified-source")])
        .with_priority(1000).with_semantic_key(format!("workspace.explicit_next_turn_files:{id}")))
}

/// Counts the same complete native-role history as dispatch. No token estimate
/// or fixed content ratio determines whether the next source fragment fits.
#[allow(clippy::too_many_lines)]
pub fn prepare<C: ExactModelMessageTokenCounter>(
    pack: &mut RoleSeparatedContextPackRequest,
    history: &[ModelMessage],
    owner_prior: Option<usize>,
    complete: bool,
    counter: &C,
    evidence: &EvidenceStore,
) -> Result<(), CumulativePlatformError> {
    let request = pack
        .items
        .iter()
        .find(|item| item.stable_id == legacy::REQUEST_ITEM)
        .map(|item| serde_json::from_str::<Value>(&item.content))
        .transpose()?;
    let Some(request) = request.filter(|request| request["resumable"] == true) else {
        return legacy::prepare(pack, counter);
    };
    let root = pack
        .items
        .iter()
        .find(|item| item.stable_id == legacy::ROOT_ITEM)
        .map(|item| serde_json::from_str::<Value>(&item.content))
        .transpose()?
        .and_then(|value| value["workspace_root"].as_str().map(PathBuf::from));
    pack.items.retain(|item| {
        item.stable_id != legacy::REQUEST_ITEM && item.stable_id != legacy::ROOT_ITEM
    });
    let id = request["group_id"]
        .as_str()
        .ok_or(CumulativePlatformError::InvalidModelTurn)?;
    let raw = request["requests"].as_array().cloned().unwrap_or_default();
    if raw.is_empty() {
        return Ok(());
    }
    let mut requests = Vec::new();
    let mut skipped = Vec::new();
    for value in &raw {
        match serde_json::from_value::<Request>(value.clone()) {
            Ok(request) => requests.push(request),
            Err(_) => skipped.push(json!({"path":value["path"],"reason":"invalid_request"})),
        }
    }
    let Some(root) = root else { return Ok(()) }; // Keep the unacknowledged queue for a later input.
    let source = LinuxProjectSource::open(&root, ProjectIndexLimits::default())?;
    let mut selections: Vec<Selection> = Vec::new();
    for request in &requests {
        match resolve(&source, request) {
            Ok((resolved, warnings)) => {
                skipped.extend(warnings);
                for selection in &resolved {
                    evidence.put_bytes(selection.text.as_bytes())?;
                }
                selections.extend(resolved);
            }
            Err(reason) => skipped.push(json!({"path":request.path,"reason":reason})),
        }
    }
    let mut index = 0;
    while index < selections.len() {
        let mut other = index + 1;
        while other < selections.len() {
            let a = selections[index].request.continuation.as_ref().unwrap();
            let b = selections[other].request.continuation.as_ref().unwrap();
            if selections[index].request.path == selections[other].request.path
                && selections[index].request.expected_sha256
                    == selections[other].request.expected_sha256
                && a.start < b.end
                && b.start < a.end
            {
                let (start, end) = (a.start.min(b.start), a.end.max(b.end));
                let range = selections[index].request.continuation.as_mut().unwrap();
                range.start = start;
                range.end = end;
                range.function = None;
                selections.remove(other);
                // A later bridge may overlap an earlier disjoint selection.
                other = index + 1;
            } else {
                other += 1;
            }
        }
        index += 1;
    }
    let compile = |pack| {
        let count = |messages: &[ModelMessage]| {
            counter
                .count_message_tokens(messages)
                .map_err(std::io::Error::other)
        };
        let compiler = RoleSeparatedContextCompiler::new(count);
        if let Some(prior) = owner_prior {
            compiler.compile_with_owner_tool_history(pack, history, prior, complete)
        } else if complete {
            compiler.compile_with_complete_tool_history(pack, history)
        } else {
            compiler.compile_with_recent_tool_history(pack, history)
        }
    };
    let base = compile(pack.clone())?;
    let fits = |candidate: &ContextItem| -> Result<bool, CumulativePlatformError> {
        let mut trial = pack.clone();
        trial.items.push(candidate.clone());
        match compile(trial) {
            Ok(observed) => Ok(observed.packed.iter().any(|item| item.stable_id == id)
                && base.packed.iter().all(|before| {
                    observed
                        .packed
                        .iter()
                        .any(|after| after.stable_id == before.stable_id)
                })),
            Err(
                local_ai_memory::ContextCompileError::FinalContextOverflow
                | local_ai_memory::ContextCompileError::RequiredContextOverflow { .. },
            ) => Ok(false),
            Err(error) => Err(error.into()),
        }
    };
    let mut files = Vec::new();
    let mut remaining = selections
        .iter()
        .map(|selection| selection.request.clone())
        .collect::<Vec<_>>();
    for (index, selection) in selections.iter().enumerate() {
        let range = selection
            .request
            .continuation
            .as_ref()
            .expect("resolved selection");
        let text = &selection.text;
        let mut ceiling = range
            .end
            .min(range.start.saturating_add(MAX_FRAGMENT_BYTES));
        while !text.is_char_boundary(ceiling) {
            ceiling -= 1;
        }
        let view = |end: usize| {
            let body = &text[range.start..end];
            let start_line = text[..range.start]
                .bytes()
                .filter(|byte| *byte == b'\n')
                .count()
                + 1;
            json!({"path":selection.request.path,"function":range.function,"sha256":selection.request.expected_sha256,
                "source_evidence_sha256":selection.request.expected_sha256,
                "bytes":text.len(),"start_byte":range.start,"end_byte":end,"requested_end_byte":range.end,
                "start_line":start_line,"end_line":start_line.saturating_add(body.lines().count()).saturating_sub(1),
                "total_lines":selection.total_lines,"text":body,"truncated":end<range.end,
                "partial_first_line":range.start>0 && !text[..range.start].ends_with('\n'),
                "partial_last_line":end<range.end && !body.ends_with('\n')})
        };
        let candidate = |end: usize| {
            let mut trial_files = files.clone();
            trial_files.push(view(end));
            let mut tail = selections[index + 1..]
                .iter()
                .map(|selection| selection.request.clone())
                .collect::<Vec<_>>();
            if end < range.end {
                let mut request = selection.request.clone();
                request.continuation.as_mut().unwrap().start = end;
                tail.insert(0, request);
            }
            item(id, &trial_files, &skipped, raw.len(), &tail, evidence)
                .map(|item| (item, trial_files, tail))
        };
        let full = candidate(ceiling)?;
        let accepted = if fits(&full.0)? {
            Some(full)
        } else {
            let offsets = text[range.start..ceiling]
                .char_indices()
                .map(|(offset, _)| range.start + offset)
                .chain(std::iter::once(ceiling))
                .collect::<Vec<_>>();
            let (mut low, mut high) = (0, offsets.len());
            while low + 1 < high {
                let middle = low + (high - low) / 2;
                if fits(&candidate(offsets[middle])?.0)? {
                    low = middle;
                } else {
                    high = middle;
                }
            }
            if low == 0 {
                None
            } else {
                Some(candidate(offsets[low])?)
            }
        };
        let Some((_, accepted_files, tail)) = accepted else {
            break;
        };
        let partial = accepted_files
            .last()
            .and_then(|file| file["end_byte"].as_u64())
            != Some(range.end as u64);
        files = accepted_files;
        remaining = tail;
        if partial {
            break;
        }
    }
    let mut candidate = item(id, &files, &skipped, raw.len(), &remaining, evidence)?;
    while !fits(&candidate)? && !skipped.is_empty() {
        skipped.pop();
        candidate = item(id, &files, &skipped, raw.len(), &remaining, evidence)?;
    }
    if fits(&candidate)? {
        pack.items.push(candidate);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cumulative_context_facts::{PlatformFileFacts, record_delivered_context};
    use local_ai_core::{ContentPart, ModelRole};
    use local_ai_memory::{ContextTurnKind, DeliveryProfileBinding, ModelDeliveryProfile};

    fn count(messages: &[ModelMessage]) -> Result<u32, std::io::Error> {
        Ok(u32::try_from(serde_json::to_vec(messages)?.len()).unwrap())
    }
    fn pack(root: &std::path::Path, requests: Value) -> RoleSeparatedContextPackRequest {
        let mut items = vec![
            legacy::workspace_item(root),
            ContextItem::new(
                legacy::REQUEST_ITEM,
                ContextItemClass::CurrentEvidence,
                json!({"group_id":"next-turn-files:fixture",
                "resumable":true,"requests":requests})
                .to_string(),
                vec!["fixture:requests".into()],
            ),
        ];
        for (id, class) in [
            ("boundary", ContextItemClass::ControllerBoundary),
            ("goal", ContextItemClass::ActiveGoal),
            ("time", ContextItemClass::TrustedTime),
            ("step", ContextItemClass::ActiveStepInput),
            ("continue", ContextItemClass::Continuation),
        ] {
            items.push(ContextItem::new(
                id,
                class,
                "Preserve the original task",
                vec!["fixture:source".into()],
            ));
        }
        RoleSeparatedContextPackRequest {
            turn_kind: ContextTurnKind::BackgroundContinuation,
            delivery_profile: DeliveryProfileBinding {
                profile: ModelDeliveryProfile::FocusedExecution,
                revision: 1,
                head_sha256: Sha256Digest::hash(b"profile"),
            },
            context_window_tokens: 8192,
            reserved_output_tokens: 1024,
            items,
        }
    }
    fn compile(pack: RoleSeparatedContextPackRequest) -> CompiledRoleSeparatedContext {
        RoleSeparatedContextCompiler::new(count)
            .compile_with_complete_tool_history(pack, &[])
            .unwrap()
    }

    #[test]
    fn multibyte_long_lines_resume_after_ack_and_reopen_without_missing_or_repeated_bytes() {
        let root = tempfile::tempdir().unwrap();
        let workspace = root.path().join("work");
        std::fs::create_dir(&workspace).unwrap();
        let text = format!(
            "first\n{}\nlast without newline",
            "🦀 α literal \\\" ".repeat(2000)
        );
        std::fs::write(workspace.join("large.txt"), &text).unwrap();
        let store_root = root.path().join("evidence");
        let mut facts = PlatformFileFacts::default();
        let mut requests = json!([{"path":"large.txt"}]);
        let mut assembled = String::new();
        let mut pages = 0;
        loop {
            let evidence = EvidenceStore::open(&store_root).unwrap();
            let mut input = pack(&workspace, requests.clone());
            prepare(&mut input, &[], None, true, &count, &evidence).unwrap();
            let before = facts.clone();
            let mut retry = pack(&workspace, requests.clone());
            prepare(&mut retry, &[], None, true, &count, &evidence).unwrap();
            assert_eq!(
                compile(input.clone()),
                compile(retry),
                "unacknowledged retry is identical"
            );
            assert_eq!(facts, before, "preparing never consumes bytes");
            let compiled = compile(input);
            assert!(compiled.exact_input_tokens <= compiled.maximum_input_tokens);
            let groups = legacy::delivered(&compiled);
            assert_eq!(groups.len(), 1);
            for file in groups[0]["files"].as_array().unwrap() {
                let start = file["start_byte"].as_u64().unwrap() as usize;
                let end = file["end_byte"].as_u64().unwrap() as usize;
                assert_eq!(start, assembled.len());
                assert_eq!(file["text"], &text[start..end]);
                assembled.push_str(file["text"].as_str().unwrap());
            }
            record_acknowledged(&mut facts, &evidence, &compiled).unwrap();
            record_delivered_context(&mut facts, &compiled, pages + 1);
            // This component test explicitly acknowledges the compiled input;
            // the durable settlement integration is checked separately.
            facts = serde_json::from_slice(&serde_json::to_vec(&facts).unwrap()).unwrap();
            requests = legacy::proposal_requests(
                Some(&facts),
                r#"{"topic":"Continue","body":"Read the remaining source"}"#,
            );
            pages += 1;
            assert!(pages < 100);
            if requests.as_array().unwrap().is_empty() {
                break;
            }
        }
        assert!(pages > 2);
        assert_eq!(assembled, text);
        assert_eq!(
            facts.files["large.txt"].delivered_byte_ranges,
            vec![(0, text.len() as u64)]
        );
        assert!(facts.pending_next_turn_files.is_empty());
        assert!(facts.files["large.txt"].delivered_full_file);
    }

    #[test]
    fn function_boundaries_and_overlapping_requests_do_not_duplicate_source() {
        let root = tempfile::tempdir().unwrap();
        let text = "def login():\n    def nested():\n        return 'inner'\n    return nested()\n\ndef reset():\n    return 'other'\n";
        std::fs::write(root.path().join("api.py"), text).unwrap();
        let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
        let mut input = pack(
            root.path(),
            json!([
            {"path":"api.py","functions":["login","nested","missing"]},
                {"path":"api.py","start_line":2,"end_line":4}
            ]),
        );
        prepare(&mut input, &[], None, true, &count, &evidence).unwrap();
        let compiled = compile(input);
        let groups = legacy::delivered(&compiled);
        let files = groups[0]["files"].as_array().unwrap();
        assert_eq!(files.len(), 1);
        let body = files[0]["text"].as_str().unwrap();
        assert_eq!(body.matches("def nested").count(), 1);
        assert!(body.starts_with("def login"));
        assert!(!body.contains("def reset"));
        assert_eq!(groups[0]["unread_selections"], 0);
    }

    #[test]
    fn changed_version_is_reported_and_stop_overrides_pending_cursor() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("source.txt"), "original").unwrap();
        let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
        let request: Request = serde_json::from_value(json!({"path":"source.txt",
            "expected_sha256":Sha256Digest::hash(b"original"),
            "continuation":{"start":2,"end":8,"function":null}}))
        .unwrap();
        let mut facts = PlatformFileFacts {
            pending_next_turn_files: vec![request.clone()],
            ..Default::default()
        };
        assert_eq!(
            legacy::proposal_requests(Some(&facts), r#"{"next_turn_files":[]}"#),
            json!([])
        );
        std::fs::write(root.path().join("source.txt"), "new data").unwrap();
        let mut input = pack(root.path(), json!([request]));
        prepare(&mut input, &[], None, true, &count, &evidence).unwrap();
        let compiled = compile(input);
        let groups = legacy::delivered(&compiled);
        assert_eq!(groups[0]["skipped"][0]["reason"], "version_changed");
        assert_eq!(groups[0]["files"], json!([]));
        record_acknowledged(&mut facts, &evidence, &compiled).unwrap();
        assert!(facts.pending_next_turn_files.is_empty());
        assert!(!compiled.messages.iter().any(|message| {
            message.role == ModelRole::Tool
                && message.content.iter().any(
                    |part| matches!(part, ContentPart::Text(text) if text.contains("new data")),
                )
        }));
    }

    #[test]
    fn settled_result_and_saved_file_share_the_window_without_losing_either_queue() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("source.txt"), "saved file content").unwrap();
        let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
        let payload = serde_json::to_vec(
            &json!({"status":"passed","stdout":"retained result ".repeat(4000)}),
        )
        .unwrap();
        let pending = crate::cumulative_deferred_result::Pending {
            sha256: evidence.put_bytes(&payload).unwrap().sha256,
            tool: "process.run".into(),
            status: json!("passed"),
            bytes: payload.len(),
            offset: 0,
            delivered_end: 0,
            overview_delivered: false,
            source: None,
            origin_task_id: None,
        };
        let requests = json!([{"path":"source.txt"}]);
        let mut input = pack(root.path(), requests.clone());
        crate::cumulative_deferred_result::recall(&mut input.items, &[pending]).unwrap();
        prepare_all(&mut input, &[], None, true, &count, &evidence).unwrap();
        assert!(
            input
                .items
                .iter()
                .any(|item| item.stable_id.starts_with("deferred-tool-result:"))
        );
        assert!(!input.items.iter().any(|item| matches!(
            item.stable_id.as_str(),
            legacy::ROOT_ITEM | legacy::REQUEST_ITEM
        )));
        let compiled = compile(input);
        assert!(compiled.exact_input_tokens <= compiled.maximum_input_tokens);
        let mut facts = PlatformFileFacts {
            pending_next_turn_files: serde_json::from_value(requests.clone()).unwrap(),
            ..Default::default()
        };
        record_acknowledged(&mut facts, &evidence, &compiled).unwrap();
        assert!(
            !facts.pending_next_turn_files.is_empty(),
            "omitted or empty delivery cannot erase the file queue"
        );
        let mut later = pack(root.path(), legacy::proposal_requests(Some(&facts), "{}"));
        prepare_all(&mut later, &[], None, true, &count, &evidence).unwrap();
        assert_eq!(
            legacy::delivered(&compile(later))[0]["files"][0]["text"],
            "saved file content"
        );
    }

    #[test]
    fn invalid_optional_selection_is_diagnostic_and_keeps_valid_requested_file() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("valid.txt"), "valid content").unwrap();
        let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
        let mut input = pack(
            root.path(),
            json!([{"path":"invalid.txt","unknown":true},{"path":"valid.txt"}]),
        );
        prepare_all(&mut input, &[], None, true, &count, &evidence).unwrap();
        let groups = legacy::delivered(&compile(input));
        assert_eq!(groups[0]["files"][0]["text"], "valid content");
        assert_eq!(groups[0]["skipped"][0]["reason"], "invalid_request");
    }
}
