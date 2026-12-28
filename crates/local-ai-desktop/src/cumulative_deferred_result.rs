//! Durable delivery of a settled result which could not fit before compaction.
//! Summary blocks contain references, never a second copy of the payload.
use crate::context_error::ContextError as CumulativePlatformError;
use crate::context_evidence::read_evidence_json;
use local_ai_core::CompactionBlockId;
use local_ai_core::{
    ActionAttemptId, BranchId, ConversationId, MessageId, ModelMessage, Sha256Digest, TaskId,
};
use local_ai_memory::{
    ActionAttemptState, CompactionRevision, CompiledRoleSeparatedContext, ContextItem,
    ContextItemClass, ExactModelMessageTokenCounter, MemoryStore, MessageRecord, MessageRole,
    RoleSeparatedContextCompiler, RoleSeparatedContextPackRequest,
};
use local_ai_memory::{CompactionBlockDraft, CompactionBlockKind, CompactionFidelity};
use local_ai_research::{DocumentReadReport, PublicDocumentLibrary};
use local_ai_store::EvidenceStore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const PREFIX: &str = "PLATFORM_DEFERRED_RESULTS_V1\n";
const REFERENCE_PREFIX: &str = "PLATFORM_DEFERRED_RESULTS_V2\n";
const REQUEST_ITEM: &str = "private-deferred-tool-results";
pub const ITEM: &str = "deferred-tool-result:";
const OVERVIEW_ITEM: &str = "deferred-tool-overview:";
// A source may be larger than the adapter's entire HTTP request allowance.
// Bound each candidate's source bytes before calling the exact tokenizer;
// this is a transport/memory ceiling, never a token-count estimate.
const MAX_FRAGMENT_BYTES: usize = 256 * 1024;
// Native Qwen exact-count qualification retained the full prompt and reduced
// fitting time with at most256 source bytes deferred. Keep the tolerance below
// 1% of the observed fitting fragment as well, so a nearly-full input retains
// precise small-fragment progress. Stable promotion follows full Main testing.
const FIT_SEARCH_MARGIN_BYTES: usize = 256;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Pending {
    pub sha256: Sha256Digest,
    pub tool: String,
    pub status: Value,
    pub bytes: usize,
    pub offset: usize,
    #[serde(default)]
    pub delivered_end: usize,
    #[serde(default)]
    pub overview_delivered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceContinuation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_task_id: Option<TaskId>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceContinuation {
    pub attempt_id: ActionAttemptId,
    pub session_id: String,
    pub document_sha256: Sha256Digest,
    pub source_message_id: MessageId,
}

struct SourceReadOrigin {
    task_id: TaskId,
    attempt_id: ActionAttemptId,
    message_id: MessageId,
    session_id: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct QueueReference {
    sha256: Sha256Digest,
    bytes: u64,
    entries: usize,
}

fn queue_block_content(
    evidence: &EvidenceStore,
    pending: &[Pending],
) -> Result<String, CumulativePlatformError> {
    let object = evidence.put_bytes(&serde_json::to_vec(pending)?)?;
    Ok(format!(
        "{REFERENCE_PREFIX}{}",
        serde_json::to_string(&QueueReference {
            sha256: object.sha256,
            bytes: object.bytes,
            entries: pending.len(),
        })?
    ))
}

fn pending_from_block(
    evidence: &EvidenceStore,
    content: &str,
) -> Result<Option<Vec<Pending>>, CumulativePlatformError> {
    if let Some(text) = content.strip_prefix(PREFIX) {
        return Ok(Some(serde_json::from_str(text)?));
    }
    let Some(text) = content.strip_prefix(REFERENCE_PREFIX) else {
        return Ok(None);
    };
    let reference: QueueReference = serde_json::from_str(text)?;
    let bytes = evidence.read_verified(
        reference.sha256,
        reference.bytes,
        evidence.max_object_bytes(),
    )?;
    let pending: Vec<Pending> = serde_json::from_slice(&bytes)?;
    if pending.len() != reference.entries {
        return Err(CumulativePlatformError::InvalidModelTurn);
    }
    Ok(Some(pending))
}

fn delivery_key(pending: &Pending) -> String {
    if pending.source.is_some() {
        format!("{ITEM}source:{}", pending.sha256)
    } else {
        format!("{ITEM}{}", pending.sha256)
    }
}

pub fn pressure_reached(tokens: u64, limit: u32) -> bool {
    limit > 0 && tokens.saturating_mul(100) >= u64::from(limit) * 85
}

pub fn notice(pending: &Pending) -> Value {
    json!({"delivery":"pending_next_context","tool":pending.tool,
        "actual_status":pending.status,"result_evidence_sha256":pending.sha256,
        "instruction":"The action has settled. Its result body has NOT been shown. Summarize prior observed work; leave processing this result as the next action. Platform will deliver it after compaction."})
}

fn delivered_end(id: &str, pending: &Pending) -> Option<usize> {
    id.strip_prefix(&format!("{}:", delivery_key(pending)))?
        .parse()
        .ok()
}

/// Only a completed model response acknowledges delivery. A queued/crashed
/// request cannot consume the result; reopening the database preserves it.
pub fn for_context(
    memory: &MemoryStore,
    evidence: &EvidenceStore,
    revision: &CompactionRevision,
    task_id: TaskId,
) -> Result<Vec<Pending>, CumulativePlatformError> {
    let mut pending = Vec::new();
    for block in &revision.blocks {
        if let Some(entries) = pending_from_block(evidence, &block.content)? {
            pending.extend(entries);
        }
    }
    if pending.is_empty() {
        return Ok(pending);
    }
    let mut scoped = Vec::new();
    for p in pending {
        // A new task cancels active feeds from the old task. Original results
        // remain archived; this does not turn unrelated work into a resume gate.
        if p.origin_task_id.is_some_and(|origin| origin != task_id) {
            continue;
        }
        if let Some(source) = &p.source {
            let origin = memory.message(source.source_message_id)?;
            let visible = memory.visible_message_page(
                revision.conversation_id,
                revision.branch_id,
                Some(origin.seq.saturating_sub(1)),
                1,
            )?;
            if !visible
                .messages
                .first()
                .is_some_and(|message| message.message_id == source.source_message_id)
            {
                continue;
            }
            let origin_value: Value = serde_json::from_str(&origin.content)?;
            if origin.role != MessageRole::Tool
                || origin_value["action_attempt_id"] != json!(source.attempt_id)
                || origin_value["result_sha256"] != json!(p.sha256)
            {
                return Err(CumulativePlatformError::InvalidModelTurn);
            }
            let report = verified_source_read(
                memory,
                evidence,
                task_id,
                revision.conversation_id,
                origin.branch_id,
                source.attempt_id,
                p.sha256,
            )?;
            if source.session_id != revision.conversation_id.to_string()
                || source.document_sha256 != report.document.document_sha256
                || report.save_for_next_turn != Some(true)
                || p.bytes as u64 != report.requested_byte_end
                || (p.offset as u64) < report.byte_end
            {
                return Err(CumulativePlatformError::InvalidModelTurn);
            }
        }
        scoped.push(p);
    }
    let mut pending = scoped;
    let mut after = Some(revision.through_seq);
    loop {
        let page = memory.visible_message_page(
            revision.conversation_id,
            revision.branch_id,
            after,
            500,
        )?;
        for message in page.messages {
            if message.role != MessageRole::Assistant {
                continue;
            }
            let Ok(value) = serde_json::from_str::<Value>(&message.content) else {
                continue;
            };
            if value["kind"] != "settled_model_response" {
                continue;
            }
            let turn = serde_json::from_value(value["model_turn_id"].clone())?;
            let Some(bound) = memory.bound_model_turn_by_id(turn, evidence)? else {
                continue;
            };
            let context: CompiledRoleSeparatedContext =
                read_evidence_json(evidence, bound.binding.compiled_context_evidence_sha256)?;
            if context.integrity_sha256 != bound.binding.compiled_context_integrity_sha256 {
                return Err(CumulativePlatformError::InvalidModelTurn);
            }
            for entry in &context.packed {
                for p in &mut pending {
                    acknowledge(p, &entry.stable_id);
                }
            }
        }
        after = page.next_after_seq;
        if after.is_none() {
            break;
        }
    }
    Ok(pending)
}

fn acknowledge(pending: &mut Pending, stable_id: &str) {
    if stable_id == format!("{OVERVIEW_ITEM}{}", pending.sha256) {
        pending.overview_delivered = true;
    }
    if let Some(end) = delivered_end(stable_id, pending) {
        pending.delivered_end = pending.delivered_end.max(end);
    }
}

pub fn outstanding(
    memory: &MemoryStore,
    evidence: &EvidenceStore,
    revision: &CompactionRevision,
    task_id: TaskId,
) -> Result<Vec<Pending>, CumulativePlatformError> {
    let mut pending = for_context(memory, evidence, revision, task_id)?;
    for p in &mut pending {
        p.offset = p.offset.max(p.delivered_end);
        p.delivered_end = 0;
    }
    pending.retain(|p| p.offset < p.bytes);
    Ok(pending)
}

/// Only successful, scope-bound source-read observations can arm or cancel a
/// feed. Model summary prose and tool-result previews cannot mint requests.
pub fn collect_source_reads(
    pending: &mut Vec<Pending>,
    memory: &MemoryStore,
    evidence: &EvidenceStore,
    task_id: TaskId,
    messages: &[MessageRecord],
) -> Result<(), CumulativePlatformError> {
    for message in messages
        .iter()
        .filter(|message| message.role == MessageRole::Tool)
    {
        let Ok(value) = serde_json::from_str::<Value>(&message.content) else {
            continue;
        };
        if value["kind"] != "model_action_outcome" || value["tool_name"] != "research.select" {
            continue;
        }
        let attempt_id: ActionAttemptId =
            serde_json::from_value(value["action_attempt_id"].clone())?;
        let Some(sha) = value.get("result_sha256").filter(|sha| !sha.is_null()) else {
            continue;
        };
        let sha = serde_json::from_value(sha.clone())?;
        let observation: local_ai_controller::ActionObservation =
            read_evidence_json(evidence, sha)?;
        if observation.status != local_ai_controller::ActionStatus::Passed
            || observation.output["operation"] != "read_source"
        {
            continue;
        }
        let report = verified_source_read(
            memory,
            evidence,
            task_id,
            message.conversation_id,
            message.branch_id,
            attempt_id,
            sha,
        )?;
        apply_source_read(
            pending,
            &SourceReadOrigin {
                task_id,
                attempt_id,
                message_id: message.message_id,
                session_id: message.conversation_id.to_string(),
            },
            sha,
            &report,
        )?;
    }
    Ok(())
}

/// All compaction backends carry verified source cursors and undelivered
/// settled results through this controller-owned bookkeeping block.
#[allow(clippy::too_many_arguments)]
pub fn append_compaction_state(
    memory: &MemoryStore,
    evidence: &EvidenceStore,
    task_id: TaskId,
    previous: Option<&CompactionRevision>,
    messages: &[MessageRecord],
    blocks: &mut Vec<CompactionBlockDraft>,
    extra_result: Option<Pending>,
) -> Result<(), CumulativePlatformError> {
    crate::cumulative_file_feed_resume::carry_compaction(
        memory, evidence, task_id, previous, messages, blocks,
    )?;
    let mut pending = previous
        .map(|previous| outstanding(memory, evidence, previous, task_id))
        .transpose()?
        .unwrap_or_default();
    if let Some(result) = extra_result {
        pending.push(result);
    }
    collect_source_reads(&mut pending, memory, evidence, task_id, messages)?;
    if !pending.is_empty() {
        blocks.push(CompactionBlockDraft {
            block_id: CompactionBlockId::new(),
            kind: CompactionBlockKind::Evidence,
            fidelity: CompactionFidelity::Derived,
            content: queue_block_content(evidence, &pending)?,
            source_message_ids: messages.iter().map(|message| message.message_id).collect(),
        });
    }
    Ok(())
}

fn verified_source_read(
    memory: &MemoryStore,
    evidence: &EvidenceStore,
    task_id: TaskId,
    conversation_id: ConversationId,
    branch_id: BranchId,
    attempt_id: ActionAttemptId,
    sha: Sha256Digest,
) -> Result<DocumentReadReport, CumulativePlatformError> {
    let attempt = memory.action_attempt(attempt_id)?;
    let head = memory.action_attempt_head(attempt_id)?;
    let scope = memory
        .action_attempt_model_conversation(attempt_id, evidence)?
        .ok_or(CumulativePlatformError::InvalidModelTurn)?;
    if attempt.task_id != task_id
        || attempt.tool_name != "research.select"
        || scope.conversation_id != conversation_id
        || scope.branch_id != branch_id
        || head.result_sha256 != Some(sha)
        || !matches!(
            head.state,
            ActionAttemptState::Observed
                | ActionAttemptState::Verified
                | ActionAttemptState::Settled
        )
    {
        return Err(CumulativePlatformError::InvalidModelTurn);
    }
    let observation: local_ai_controller::ActionObservation = read_evidence_json(evidence, sha)?;
    let output_sha = observation
        .evidence_sha256
        .ok_or(CumulativePlatformError::InvalidModelTurn)?;
    let output: Value = read_evidence_json(evidence, output_sha)?;
    if observation.action_id != attempt.controller_action_id
        || observation.status != local_ai_controller::ActionStatus::Passed
        || output != observation.output
        || output["operation"] != "read_source"
    {
        return Err(CumulativePlatformError::InvalidModelTurn);
    }
    Ok(serde_json::from_value(output)?)
}

fn apply_source_read(
    pending: &mut Vec<Pending>,
    origin: &SourceReadOrigin,
    sha: Sha256Digest,
    report: &DocumentReadReport,
) -> Result<(), CumulativePlatformError> {
    let Some(enabled) = report.save_for_next_turn else {
        return Ok(());
    };
    pending.retain(|p| {
        p.source.as_ref().is_none_or(|source| {
            source.session_id != origin.session_id
                || source.document_sha256 != report.document.document_sha256
        })
    });
    if enabled && report.byte_end < report.requested_byte_end {
        pending.push(Pending {
            sha256: sha,
            tool: "research.select".into(),
            status: json!("retrieved"),
            bytes: usize::try_from(report.requested_byte_end).map_err(std::io::Error::other)?,
            offset: usize::try_from(report.byte_end).map_err(std::io::Error::other)?,
            delivered_end: 0,
            overview_delivered: false,
            source: Some(SourceContinuation {
                attempt_id: origin.attempt_id,
                session_id: origin.session_id.clone(),
                document_sha256: report.document.document_sha256,
                source_message_id: origin.message_id,
            }),
            origin_task_id: Some(origin.task_id),
        });
    }
    Ok(())
}

pub fn recall(
    items: &mut Vec<ContextItem>,
    pending: &[Pending],
) -> Result<(), serde_json::Error> {
    if !pending.is_empty() {
        items.push(ContextItem::new(
            REQUEST_ITEM,
            ContextItemClass::CurrentEvidence,
            serde_json::to_string(pending)?,
            vec!["platform:pending-settled-results".into()],
        ));
    }
    Ok(())
}

/// The same complete-history compiler/counter used for dispatch checks the
/// actual assembled input, including tool schemas. Never token-estimate a fit.
pub fn prepare<C: ExactModelMessageTokenCounter>(
    pack: &mut RoleSeparatedContextPackRequest,
    history: &[ModelMessage],
    owner_prior: Option<usize>,
    complete: bool,
    counter: &C,
    evidence: &EvidenceStore,
) -> Result<(), CumulativePlatformError> {
    prepare_with_fit_margin(pack, history, owner_prior, complete, counter, evidence,
        FIT_SEARCH_MARGIN_BYTES)
}

pub fn prepare_with_fit_margin<C: ExactModelMessageTokenCounter>(
    pack: &mut RoleSeparatedContextPackRequest,
    history: &[ModelMessage],
    owner_prior: Option<usize>,
    complete: bool,
    counter: &C,
    evidence: &EvidenceStore,
    fit_margin_bytes: usize,
) -> Result<(), CumulativePlatformError> {
    let requests = pack
        .items
        .iter()
        .find(|i| i.stable_id == REQUEST_ITEM)
        .cloned();
    pack.items.retain(|i| i.stable_id != REQUEST_ITEM);
    let Some(requests) = requests else {
        return Ok(());
    };
    let mut pending: Vec<Pending> = serde_json::from_str(&requests.content)?;
    // Actual settled results precede optional unread source tails. Otherwise
    // a large old source can fill every new input and hide the results of the
    // model's newer actions until that source reaches EOF. Keep stable order
    // within each class; partial settled results still cannot be overtaken.
    pending.sort_by_key(|result| result.source.is_some());
    // An older JSON metadata tail must not hide the answer to a newer action.
    // Deliver one exact, compact overview before draining the original FIFO.
    // This acknowledges no payload bytes and never replaces the raw feed.
    if let Some((index, fresh)) = pending.iter().enumerate().rfind(|(_, p)| {
        p.source.is_none() && p.offset == 0 && !p.overview_delivered
    }) && index > 0 {
        prepare_overview(pack, history, owner_prior, complete, counter, evidence, fresh)?;
    }
    for (index, p) in pending.iter().enumerate() {
        if !prepare_pending(
            pack,
            history,
            owner_prior,
            complete,
            counter,
            evidence,
            p,
            pending.len().saturating_sub(index + 1),
            fit_margin_bytes,
        )? {
            break;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments, reason = "Same exact compiler and history contract as full result delivery")]
fn prepare_overview<C: ExactModelMessageTokenCounter>(
    pack: &mut RoleSeparatedContextPackRequest,
    history: &[ModelMessage],
    owner_prior: Option<usize>,
    complete: bool,
    counter: &C,
    evidence: &EvidenceStore,
    pending: &Pending,
) -> Result<(), CumulativePlatformError> {
    let receipt = evidence.verify(pending.sha256)?;
    let bytes = evidence.read_verified(pending.sha256, receipt.bytes, receipt.bytes.max(1))?;
    if bytes.len() != pending.bytes {
        return Err(CumulativePlatformError::InvalidModelTurn);
    }
    let Ok(result) = serde_json::from_slice::<Value>(&bytes) else { return Ok(()); };
    let Some(overview) = crate::context_result_overview::settled_result_overview(&result) else { return Ok(()); };
    let item = ContextItem::new(
        format!("{OVERVIEW_ITEM}{}", pending.sha256),
        ContextItemClass::ActiveExecutionState,
        json!({"kind":"settled_tool_result_overview","tool":pending.tool,
            "actual_status":pending.status,"result_evidence_sha256":pending.sha256,
            "full_result_bytes":pending.bytes,"body":overview,
            "full_result_delivery":"retained; original byte feed continues automatically",
            "instruction":"This is the newer action's result overview, not a new action or the full raw result. Use it now; remaining detail stays in the retained feed."}).to_string(),
        vec![format!("evidence:{}", pending.sha256)],
    );
    if item.content.len() > MAX_FRAGMENT_BYTES { return Ok(()); }
    let compile = |request: RoleSeparatedContextPackRequest| {
        let compiler = RoleSeparatedContextCompiler::new(|messages: &[ModelMessage]| {
            counter.count_message_tokens(messages).map_err(std::io::Error::other)
        });
        if let Some(prior) = owner_prior {
            compiler.compile_with_owner_tool_history(request, history, prior, complete)
        } else if complete {
            compiler.compile_with_complete_tool_history(request, history)
        } else {
            compiler.compile_with_recent_tool_history(request, history)
        }
    };
    let base = compile(pack.clone())?;
    let mut trial = pack.clone();
    trial.items.push(item.clone());
    match compile(trial) {
        Ok(observed) if observed.packed.iter().any(|p| p.stable_id == item.stable_id)
            && base.packed.iter().all(|before| observed.packed.iter()
                .any(|after| after.stable_id == before.stable_id)) => pack.items.push(item),
        Ok(_) | Err(local_ai_memory::ContextCompileError::FinalContextOverflow
            | local_ai_memory::ContextCompileError::RequiredContextOverflow { .. }) => {},
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

#[allow(clippy::too_many_arguments, reason = "One exact compiler transaction binds history, evidence, cursor and search precision")]
fn prepare_pending<C: ExactModelMessageTokenCounter>(
    pack: &mut RoleSeparatedContextPackRequest,
    history: &[ModelMessage],
    owner_prior: Option<usize>,
    complete: bool,
    counter: &C,
    evidence: &EvidenceStore,
    p: &Pending,
    other_pending: usize,
    fit_margin_bytes: usize,
) -> Result<bool, CumulativePlatformError> {
    let (text, document) = if let Some(source) = &p.source {
        // This transport holds an already-issued full SHA, never a model alias.
        // Reopening exact retained text requires no owner-global alias allocation.
        let library = PublicDocumentLibrary::open_with_references(evidence, &source.session_id, None)
            .map_err(|error| CumulativePlatformError::ModelPreflight(error.to_string()))?;
        let (document, mut text) = library
            .read_text(source.document_sha256)
            .map_err(|error| CumulativePlatformError::ModelPreflight(error.to_string()))?;
        if p.bytes > text.len() || !text.is_char_boundary(p.bytes) {
            return Err(CumulativePlatformError::InvalidModelTurn);
        }
        text.truncate(p.bytes);
        (text, Some(document))
    } else {
        let receipt = evidence.verify(p.sha256)?;
        let bytes = evidence.read_verified(p.sha256, receipt.bytes, receipt.bytes.max(1))?;
        if bytes.len() != p.bytes {
            return Err(CumulativePlatformError::InvalidModelTurn);
        }
        (
            String::from_utf8(bytes).map_err(std::io::Error::other)?,
            None,
        )
    };
    if p.offset > text.len()
        || !text.is_char_boundary(p.offset)
        || p.delivered_end > text.len()
        || !text.is_char_boundary(p.delivered_end)
    {
        return Err(CumulativePlatformError::InvalidModelTurn);
    }
    let entry = |end: usize| {
        let complete = p.offset == 0 && end == text.len();
        let body = if document.is_some() {
            json!({"source_text":&text[p.offset..end]})
        } else if complete {
            json!({"result":serde_json::from_str::<Value>(&text).unwrap_or_else(|_| json!(&text))})
        } else {
            json!({"result_json_fragment":&text[p.offset..end]})
        };
        let mut view = json!({"kind":if document.is_some(){"retained_public_source_continuation"}else{"deferred_settled_tool_result"},"advisory_only":true,"tool":p.tool,"actual_status":p.status,
                "result_evidence_sha256":p.sha256,"start_byte":p.offset,"end_byte":end,
                "total_bytes":text.len(),"complete":end==text.len(),"body":body,
                "instruction":"Actual retained result from before compaction; do not repeat the action. If partial, more follows in subsequent input."});
        if let Some(document) = &document {
            view["source_document"] = json!(document);
        }
        if other_pending > 0 {
            view["other_pending_results"] = json!(other_pending);
        }
        ContextItem::new(
            format!("{}:{end}", delivery_key(p)),
            ContextItemClass::ActiveExecutionState,
            view.to_string(),
            vec![format!("evidence:{}", p.sha256)],
        )
    };
    if p.delivered_end > p.offset {
        // Reuse the observed piece without another count RPC. The ordinary
        // final compiler checks it and triggers held-context compaction if it
        // no longer fits; never shrink already-observed source silently.
        pack.items.push(entry(p.delivered_end));
        return Ok(p.delivered_end == text.len());
    }
    let compile = |p: RoleSeparatedContextPackRequest| {
        let count = |messages: &[ModelMessage]| {
            counter
                .count_message_tokens(messages)
                .map_err(std::io::Error::other)
        };
        let compiler = RoleSeparatedContextCompiler::new(count);
        if let Some(prior) = owner_prior {
            compiler.compile_with_owner_tool_history(p, history, prior, complete)
        } else if complete {
            compiler.compile_with_complete_tool_history(p, history)
        } else {
            compiler.compile_with_recent_tool_history(p, history)
        }
    };
    // Validate the required envelope/history first. A real settled result is
    // packing-required and may replace optional recall under the compiler's
    // ordinary priority policy. Treating every base-selected optional item as
    // mandatory deadlocks a full input even when the complete result fits.
    // Previously delivered result pieces remain required; preparation never
    // acknowledges bytes and complete native history is still enforced.
    // Optional unread public-source tails retain their existing no-eviction
    // contract; they are not a newly settled action's result.
    let base = compile(pack.clone())?;
    let fits = |candidate: &ContextItem| -> Result<bool, CumulativePlatformError> {
        let mut trial = pack.clone();
        trial.items.push(candidate.clone());
        match compile(trial) {
            Ok(observed) => Ok(observed
                .packed
                .iter()
                .any(|i| i.stable_id == candidate.stable_id)
                && (p.source.is_none() || base.packed.iter().all(|before| {
                    observed.packed.iter().any(|after| after.stable_id == before.stable_id)
                }))),
            Err(
                local_ai_memory::ContextCompileError::FinalContextOverflow
                | local_ai_memory::ContextCompileError::RequiredContextOverflow { .. },
            ) => Ok(false),
            Err(error) => Err(error.into()),
        }
    };
    let mut candidate_end = text.len().min(p.offset.saturating_add(MAX_FRAGMENT_BYTES));
    while !text.is_char_boundary(candidate_end) {
        candidate_end -= 1;
    }
    let full = entry(candidate_end);
    if fits(&full)? {
        pack.items.push(full);
        return Ok(candidate_end == text.len());
    }
    // Exceptionally large results advance in UTF-8 safe pieces. The unmodified
    // result remains evidence-backed, with explicit offsets and coverage.
    let offsets = text[p.offset..candidate_end]
        .char_indices()
        .map(|(i, _)| p.offset + i)
        .chain(std::iter::once(candidate_end))
        .collect::<Vec<_>>();
    let (mut lo, mut hi) = (
        offsets
            .partition_point(|end| *end <= p.delivered_end)
            .saturating_sub(1),
        offsets.len(),
    );
    while lo + 1 < hi {
        // `lo` must be an actually observed fit. Search precision controls
        // unused space only; it never substitutes for the exact tokenizer or
        // consumes the undelivered tail. Tiny fitting fragments retain the
        // original character-level fallback until a nonempty fit is known.
        let upper = offsets[hi.min(offsets.len() - 1)];
        let observed_fragment_bytes = offsets[lo].saturating_sub(p.offset);
        let margin = fit_margin_bytes.min(observed_fragment_bytes / 128);
        if lo > 0 && upper.saturating_sub(offsets[lo]) <= margin {
            break;
        }
        let mid = lo + (hi - lo) / 2;
        if fits(&entry(offsets[mid]))? {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    if lo > 0 {
        pack.items.push(entry(offsets[lo]));
    } else {
        // Explicit pending notice rather than pretending unseen content arrived.
        let item = ContextItem::new(
            "deferred-tool-result-waiting",
            ContextItemClass::ActiveExecutionState,
            notice(p).to_string(),
            vec![format!("evidence:{}", p.sha256)],
        );
        if fits(&item)? {
            pack.items.push(item);
        } else if !pack
            .items
            .iter()
            .any(|item| item.stable_id.starts_with(ITEM))
        {
            return Err(local_ai_memory::ContextCompileError::FinalContextOverflow.into());
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use local_ai_memory::{ContextTurnKind, DeliveryProfileBinding, ModelDeliveryProfile};
    use std::cell::Cell;

    #[derive(Default)]
    struct Counter(Cell<usize>);
    impl ExactModelMessageTokenCounter for Counter {
        type Error = std::io::Error;
        fn count_message_tokens(&self, messages: &[ModelMessage]) -> Result<u32, Self::Error> {
            self.0.set(self.0.get() + 1);
            Ok(serde_json::to_vec(messages).unwrap().len() as u32 + 500)
        }
    }
    fn pack(pending: &Pending) -> RoleSeparatedContextPackRequest {
        let mut items = Vec::new();
        for (id, class, text) in [
            (
                "boundary",
                ContextItemClass::ControllerBoundary,
                "Fixture boundary",
            ),
            ("time", ContextItemClass::TrustedTime, "Elapsed work only"),
            (
                "goal",
                ContextItemClass::ActiveGoal,
                "Preserve owner requirements",
            ),
            (
                "step",
                ContextItemClass::ActiveStepInput,
                "Process retained result",
            ),
            (
                "continue",
                ContextItemClass::Continuation,
                "Continue after summary",
            ),
        ] {
            items.push(ContextItem::new(
                id,
                class,
                text,
                vec!["fixture:bound-source".into()],
            ));
        }
        recall(&mut items, std::slice::from_ref(pending)).unwrap();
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
    fn pending(evidence: &EvidenceStore, result: Value) -> Pending {
        let bytes = serde_json::to_vec(&result).unwrap();
        Pending {
            sha256: evidence.put_bytes(&bytes).unwrap().sha256,
            tool: "file.read".into(),
            status: json!("passed"),
            bytes: bytes.len(),
            offset: 0,
            delivered_end: 0,
            overview_delivered: false,
            source: None,
            origin_task_id: None,
        }
    }
    #[test]
    fn a_real_pending_result_can_replace_optional_recall_without_losing_required_history() {
        // Serialized-message byte counter is a deterministic packing fixture,
        // not a measurement of live model tokens.
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path()).unwrap();
        let original = json!({"status":"passed","text":"newly observed source ".repeat(40)});
        let pending = pending(&evidence, original.clone());
        let mut input = pack(&pending);
        input.items.push(ContextItem::new("optional-old-recall",ContextItemClass::WorkingMemory,
            "Older optional recall ".repeat(120),vec!["recall:archive".into()]));
        let call_id = MessageId::new();
        let history = vec![
            ModelMessage {role:local_ai_core::ModelRole::Assistant,
                content:vec![local_ai_core::ContentPart::Text(String::new())],reasoning_content:None,
                tool_calls:vec![local_ai_core::ToolCallProposal {call_id,name:"file.read".into(),arguments:json!({"path":"source.rs"})}]},
            ModelMessage {role:local_ai_core::ModelRole::Tool,
                content:vec![local_ai_core::ContentPart::ToolResult {call_id,result:json!({"text":"retained exact native history"})}],
                reasoning_content:None,tool_calls:vec![]},
        ];
        let counter = Counter::default();
        let mut base = input.clone();
        base.items.retain(|i| i.stable_id != REQUEST_ITEM);
        let baseline = RoleSeparatedContextCompiler::new(|messages: &[ModelMessage]|
            counter.count_message_tokens(messages)).compile_with_complete_tool_history(base,&history).unwrap();
        assert!(baseline.packed.iter().any(|p| p.stable_id=="optional-old-recall"));
        input.context_window_tokens = baseline.exact_input_tokens + input.reserved_output_tokens;
        prepare(&mut input,&history,None,true,&counter,&evidence).unwrap();
        let item = input.items.iter().find(|p| p.stable_id.starts_with(ITEM)).unwrap();
        let body:Value = serde_json::from_str(&item.content).unwrap();
        assert_eq!(body["complete"],true);
        assert_eq!(body["body"]["result"],original);
        let compiled = RoleSeparatedContextCompiler::new(|messages: &[ModelMessage]|
            counter.count_message_tokens(messages)).compile_with_complete_tool_history(input,&history).unwrap();
        assert_eq!(&compiled.messages[2..],history.as_slice());
        for id in ["boundary","time","goal","step","continue"] {
            assert!(compiled.packed.iter().any(|p| p.stable_id==id));
        }
        assert!(compiled.omitted_item_ids.iter().any(|id| id=="optional-old-recall"));
        assert!(compiled.exact_input_tokens <= compiled.maximum_input_tokens);
        assert_eq!(pending.offset,0,"Preparation acknowledges no payload bytes");
        assert_eq!(read_evidence_json::<Value>(&evidence,pending.sha256).unwrap(),original);
    }

    #[test]
    fn admission_starts_at_exactly_eighty_five_percent() {
        assert!(!pressure_reached(27852, 32768));
        assert!(pressure_reached(27853, 32768));
        assert!(!pressure_reached(0, 0));
        assert!(pressure_reached(u64::MAX, 32768));
    }

    #[test]
    fn new_research_answer_precedes_old_metadata_without_acknowledging_raw_bytes() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path()).unwrap();
        let old = pending(&evidence, json!({"packing_ledger":"old metadata ".repeat(3000)}));
        let answer = json!({"outcome":"partial","claims":[
            {"claim_id":"C1","text":"BEGIN IMMEDIATE can fail with SQLITE_BUSY.",
             "citation_suffix":"[source:1]","evidence_ids":["source:1"]},
            {"claim_id":"G1","text":"Coverage gap: atomicity page was not retrieved."}]});
        let original = json!({"status":"passed","output":{"answer":answer,
            "sources":[{"source_id":"source:1","final_url":"https://sqlite.org/lang_transaction.html","http_status":200}],
            "failures":[{"stage":"fetch","detail":"atomicity source unavailable"}],
            "model_evidence_packing":{"large_ledger":"retained bytes ".repeat(1000)}}});
        let mut fresh = pending(&evidence, original.clone());
        fresh.tool = "research".into();
        let mut input = pack(&old);
        input.items.retain(|item| item.stable_id != REQUEST_ITEM);
        recall(&mut input.items, &[old.clone(), fresh.clone()]).unwrap();
        let counter = Counter::default();
        prepare(&mut input, &[], None, true, &counter, &evidence).unwrap();
        let overview = input.items.iter().find(|item| item.stable_id.starts_with(OVERVIEW_ITEM)).unwrap().clone();
        let view: Value = serde_json::from_str(&overview.content).unwrap();
        assert_eq!(view["body"]["answer"], answer);
        assert_eq!(view["body"]["sources"][0]["final_url"], "https://sqlite.org/lang_transaction.html");
        assert_eq!(view["body"]["failures"], original["output"]["failures"]);
        assert_eq!(view["body"]["complete_raw_result"], false);
        assert_eq!(fresh.offset, 0, "Preparing does not consume the result");
        assert!(!fresh.overview_delivered, "A queued or cancelled request cannot acknowledge it");
        let compiled = RoleSeparatedContextCompiler::new(|messages: &[ModelMessage]| counter.count_message_tokens(messages)).compile(input).unwrap();
        assert!(compiled.packed.iter().any(|p| p.stable_id == overview.stable_id));
        assert!(compiled.exact_input_tokens <= compiled.maximum_input_tokens);
        acknowledge(&mut fresh, &overview.stable_id);
        assert!(fresh.overview_delivered);
        assert_eq!(fresh.delivered_end, 0, "A useful overview is not complete raw delivery");
        let restored: Pending = serde_json::from_slice(&serde_json::to_vec(&fresh).unwrap()).unwrap();
        assert!(restored.overview_delivered);
        assert_eq!(restored.offset, 0);
        let mut next = pack(&old);
        next.items.retain(|item| item.stable_id != REQUEST_ITEM);
        recall(&mut next.items, &[old, restored]).unwrap();
        prepare(&mut next, &[], None, true, &counter, &evidence).unwrap();
        assert!(!next.items.iter().any(|item| item.stable_id.starts_with(OVERVIEW_ITEM)));
        assert_eq!(read_evidence_json::<Value>(&evidence, fresh.sha256).unwrap(), original);
    }

    #[test]
    fn overview_never_evicts_existing_input_and_legacy_cursors_remain_readable() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path()).unwrap();
        let old = pending(&evidence, json!({"metadata":"x".repeat(20000)}));
        let mut fresh = pending(&evidence, json!({"output":{"answer":{"claims":[{"text":"大".repeat(10000)}]},"sources":[]}}));
        let mut serialized = serde_json::to_value(&fresh).unwrap();
        serialized.as_object_mut().unwrap().remove("overview_delivered");
        fresh = serde_json::from_value(serialized).unwrap();
        assert!(!fresh.overview_delivered);
        let mut input = pack(&old);
        input.items.retain(|item| item.stable_id != REQUEST_ITEM);
        recall(&mut input.items, &[old, fresh]).unwrap();
        prepare(&mut input, &[], None, true, &Counter::default(), &evidence).unwrap();
        assert!(!input.items.iter().any(|p| p.stable_id.starts_with(OVERVIEW_ITEM)));
        for required in ["boundary", "time", "goal", "step", "continue"] {
            assert!(input.items.iter().any(|p| p.stable_id == required));
        }
        assert!(input.items.iter().any(|p| p.stable_id.starts_with(ITEM)));
    }

    #[test]
    fn a_new_failure_keeps_actionable_diagnostics_ahead_of_old_result_detail() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path()).unwrap();
        let old = pending(&evidence, json!({"metadata":"x".repeat(30000)}));
        let mut failed = pending(&evidence, json!({"status":"failed","summary":"Command exited1",
            "output":{"exit_code":1,"stderr":{"tail_text":"NameError: MissingHandler"}}}));
        failed.status = json!("failed");
        let mut input = pack(&old);
        input.items.retain(|p| p.stable_id != REQUEST_ITEM);
        recall(&mut input.items, &[old, failed]).unwrap();
        prepare(&mut input, &[], None, true, &Counter::default(), &evidence).unwrap();
        let item = input.items.iter().find(|p| p.stable_id.starts_with(OVERVIEW_ITEM)).unwrap();
        let view: Value = serde_json::from_str(&item.content).unwrap();
        assert_eq!(view["actual_status"], "failed");
        assert_eq!(view["body"]["output"]["exit_code"], 1);
        assert_eq!(view["body"]["output"]["stderr"]["tail_text"], "NameError: MissingHandler");
    }

    #[test]
    #[ignore = "Explicit retained native research backlog; projection only, no inference or actions"]
    fn retained_research_backlog_delivers_fresh_answer_before_metadata_tail() {
        let config: Value = serde_json::from_slice(&std::fs::read(
            std::env::var("LOCAL_AI_RETAINED_RESULT_BACKLOG").unwrap()).unwrap()).unwrap();
        let evidence = EvidenceStore::open(config["evidence_root"].as_str().unwrap()).unwrap();
        let old: Pending = serde_json::from_value(config["old"].clone()).unwrap();
        let fresh: Pending = serde_json::from_value(config["fresh"].clone()).unwrap();
        let original: Value = read_evidence_json(&evidence, fresh.sha256).unwrap();
        let mut input = pack(&old);
        input.context_window_tokens = 32768;
        input.items.retain(|p| p.stable_id != REQUEST_ITEM);
        recall(&mut input.items, &[old.clone(), fresh.clone()]).unwrap();
        prepare(&mut input, &[], None, true, &Counter::default(), &evidence).unwrap();
        let head = input.items.iter().find(|p| p.stable_id.starts_with(OVERVIEW_ITEM)).unwrap();
        let view: Value = serde_json::from_str(&head.content).unwrap();
        assert_eq!(view["body"]["answer"], original["output"]["answer"]);
        assert_eq!(view["body"]["failures"], original["output"]["failures"]);
        assert!(input.items.iter().any(|p| p.stable_id.starts_with(ITEM)));
        assert_eq!(fresh.offset, 0);
        assert!(!fresh.overview_delivered);
        let result = json!({"fresh_result_sha256":fresh.sha256,"old_result_sha256":old.sha256,
            "original_bytes":fresh.bytes,"overview_bytes":head.content.len(),
            "complete_answer_preserved":true,"claim_count":original["output"]["answer"]["claims"].as_array().unwrap().len(),
            "all_failures_preserved":true,"old_raw_feed_preserved":true,
            "raw_bytes_acknowledged_by_overview":0,"source_evidence_unchanged":true,
            "counter_scope":"deterministic serialized-message byte counter; not a model-token or throughput measurement"});
        std::fs::write(config["output"].as_str().unwrap(), serde_json::to_vec_pretty(&result).unwrap()).unwrap();
    }

    #[test]
    #[ignore = "retained owned function read behind project backlog; no inference or action execution"]
    fn retained_function_overview_keeps_all_requested_signatures_before_old_backlog() {
        let config: Value = serde_json::from_slice(&std::fs::read(
            std::env::var("LOCAL_AI_RETAINED_FUNCTION_OVERVIEW").unwrap()).unwrap()).unwrap();
        let evidence = EvidenceStore::open(config["evidence_root"].as_str().unwrap()).unwrap();
        let old: Pending = serde_json::from_value(config["old"].clone()).unwrap();
        let mut fresh: Pending = serde_json::from_value(config["fresh"].clone()).unwrap();
        let original: Value = read_evidence_json(&evidence, fresh.sha256).unwrap();
        let mut input = pack(&old); input.context_window_tokens = 32768;
        input.items.retain(|item| item.stable_id != REQUEST_ITEM);
        recall(&mut input.items, &[old.clone(), fresh.clone()]).unwrap();
        prepare(&mut input, &[], None, true, &Counter::default(), &evidence).unwrap();
        let item = input.items.iter().find(|item| item.stable_id.starts_with(OVERVIEW_ITEM))
            .expect("new function result must have a useful overview");
        let overview: Value = serde_json::from_str(&item.content).unwrap();
        let functions = overview["body"]["output"]["functions"].as_array().unwrap();
        let actual = original["output"]["functions"].as_array().unwrap();
        assert_eq!(functions.len(), actual.len()); assert_eq!(functions.len(), 8);
        for (function, source) in functions.iter().zip(actual) {
            for key in ["name", "qualified_name", "path", "sha256", "start_line", "end_line"] {
                assert_eq!(function[key], source[key]);
            }
            let prefix = function["numbered_text_prefix"].as_str().unwrap();
            assert!(source["numbered_text"].as_str().unwrap().starts_with(prefix));
            assert!(prefix.contains(&format!("def {}(", source["name"].as_str().unwrap())));
            assert_eq!(function["prefix_complete"], false);
        }
        assert!(input.items.iter().any(|item| item.stable_id.starts_with(ITEM)));
        let compiled = RoleSeparatedContextCompiler::new(|messages: &[ModelMessage]|
            Counter::default().count_message_tokens(messages)).compile(input.clone()).unwrap();
        assert!(compiled.packed.iter().any(|item| item.stable_id.starts_with(OVERVIEW_ITEM)));
        assert!(compiled.exact_input_tokens <= compiled.maximum_input_tokens);
        acknowledge(&mut fresh, &item.stable_id);
        assert!(fresh.overview_delivered); assert_eq!(fresh.delivered_end, 0);
        assert_eq!(read_evidence_json::<Value>(&evidence, fresh.sha256).unwrap(), original);
        std::fs::write(config["output"].as_str().unwrap(), serde_json::to_vec_pretty(&json!({
            "fresh_sha256":fresh.sha256,"old_sha256":old.sha256,
            "exact_function_identities_and_signatures":functions.len(),
            "overview_bytes":item.content.len(),"raw_bytes_acknowledged_by_overview":0,
            "old_fifo_and_original_function_bodies_preserved":true,
            "counter_scope":"deterministic serialized-message byte counter; live resume verifies model context"
        })).unwrap()).unwrap();
    }

    #[test]
    fn large_cursor_queue_stays_outside_the_summary_and_detects_corruption() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path()).unwrap();
        let queue = (0..2000)
            .map(|index| pending(&evidence, json!({"result":index})))
            .collect::<Vec<_>>();
        let content = queue_block_content(&evidence, &queue).unwrap();
        assert!(
            content.len() < 256,
            "Summary contains a reference, not thousands of cursor rows"
        );
        let restored = pending_from_block(&evidence, &content).unwrap().unwrap();
        assert_eq!(restored.len(), queue.len());
        for (before, after) in queue.iter().zip(&restored) {
            assert_eq!(before.sha256, after.sha256);
            assert_eq!(before.bytes, after.bytes);
        }
        // Retained V1 checkpoints remain readable.
        let old = format!("{PREFIX}{}", serde_json::to_string(&queue[..1]).unwrap());
        assert_eq!(
            pending_from_block(&evidence, &old).unwrap().unwrap().len(),
            1
        );
        let reference: QueueReference =
            serde_json::from_str(content.strip_prefix(REFERENCE_PREFIX).unwrap()).unwrap();
        let object = evidence.verify(reference.sha256).unwrap();
        std::fs::write(object.path, "x".repeat(reference.bytes as usize)).unwrap();
        assert!(pending_from_block(&evidence, &content).is_err());
    }

    #[test]
    fn later_pending_notice_cannot_overflow_an_input_that_already_contains_a_result() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path()).unwrap();
        let first = pending(&evidence, json!({"text":"a".repeat(3000)}));
        let second = pending(&evidence, json!({"text":"b".repeat(3000)}));
        let counter = Counter::default();
        let mut single = pack(&first);
        prepare(&mut single, &[], None, true, &counter, &evidence).unwrap();
        let compiled = RoleSeparatedContextCompiler::new(|messages: &[ModelMessage]| {
            counter.count_message_tokens(messages)
        })
        .compile(single)
        .unwrap();
        let mut input = pack(&first);
        input.context_window_tokens =
            compiled.exact_input_tokens + input.reserved_output_tokens + 64;
        input.items.retain(|item| item.stable_id != REQUEST_ITEM);
        let first_sha = first.sha256;
        let second_sha = second.sha256;
        recall(&mut input.items, &[first, second]).unwrap();
        prepare(&mut input, &[], None, true, &counter, &evidence).unwrap();
        let compiled = RoleSeparatedContextCompiler::new(|messages: &[ModelMessage]| {
            counter.count_message_tokens(messages)
        })
        .compile(input.clone())
        .unwrap();
        assert!(compiled.exact_input_tokens <= compiled.maximum_input_tokens);
        let views = input
            .items
            .iter()
            .filter(|item| item.stable_id.starts_with(ITEM))
            .map(|item| serde_json::from_str::<Value>(&item.content).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(views.len(), 1);
        assert_eq!(views[0]["result_evidence_sha256"], json!(first_sha));
        assert_eq!(views[0]["complete"], views[0]["end_byte"] == views[0]["total_bytes"]);
        assert_eq!(views[0]["other_pending_results"], 1);
        assert_ne!(views[0]["result_evidence_sha256"], json!(second_sha));
    }

    fn source_fixture(evidence: &EvidenceStore, text: &str) -> (Pending, DocumentReadReport) {
        source_fixture_with_status(evidence, text, None)
    }

    fn source_fixture_with_status(
        evidence: &EvidenceStore, text: &str, http_status: Option<u16>,
    ) -> (Pending, DocumentReadReport) {
        use local_ai_research::{
            DocumentReport, DocumentRequest, PublicDocument, PublicDocumentReference,
        };
        let text_receipt = evidence.put_bytes(text.as_bytes()).unwrap();
        let document = PublicDocument {
            http_status,
            version: 1,
            source_id: "source:fixture".into(),
            url: "https://example.org/large-report".into(),
            snapshot_sha256: text_receipt.sha256,
            text_sha256: text_receipt.sha256,
            text_bytes: text_receipt.bytes,
            retrieved_at_unix_ms: 1,
        };
        let record = evidence
            .put_bytes(&serde_json::to_vec(&document).unwrap())
            .unwrap();
        let reference = PublicDocumentReference {
            document_sha256: record.sha256,
            document,
        };
        let library = PublicDocumentLibrary::open(evidence, "fixture-session").unwrap();
        library.issue(&reference).unwrap();
        let DocumentReport::Read(report) = library
            .execute(DocumentRequest::ReadSource {
                document_sha256: record.sha256,
                byte_start: 0,
                byte_end: None,
                max_bytes: 32,
                save_for_next_turn: Some(true),
            })
            .unwrap()
        else {
            panic!("read report")
        };
        let sha = evidence
            .put_bytes(&serde_json::to_vec(&report).unwrap())
            .unwrap()
            .sha256;
        let mut queue = Vec::new();
        apply_source_read(
            &mut queue,
            &SourceReadOrigin {
                task_id: TaskId::new(),
                attempt_id: ActionAttemptId::new(),
                message_id: MessageId::new(),
                session_id: "fixture-session".into(),
            },
            sha,
            &report,
        )
        .unwrap();
        (queue.remove(0), report)
    }

    #[test]
    fn error_page_status_survives_budgeted_source_feed_and_cursor_reopen() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path()).unwrap();
        let text = "Not found. Navigation links and UTF-8 界 remain error-page text.\n".repeat(400);
        let (mut pending, report) = source_fixture_with_status(&evidence, &text, Some(404));
        let mut reconstructed = report.text;
        let counter = Counter::default();
        let mut pages = 0;
        while pending.offset < pending.bytes {
            pending = serde_json::from_slice(&serde_json::to_vec(&pending).unwrap()).unwrap();
            let before = pending.offset;
            let mut input = pack(&pending);
            prepare(&mut input, &[], None, true, &counter, &evidence).unwrap();
            let entry = input.items.iter().find(|item| item.stable_id.starts_with(ITEM)).unwrap();
            let view: Value = serde_json::from_str(&entry.content).unwrap();
            assert_eq!(view["source_document"]["document"]["http_status"], 404);
            let end = view["end_byte"].as_u64().unwrap() as usize;
            assert_eq!(before, reconstructed.len());
            assert_eq!(view["body"]["source_text"], &text[before..end]);
            reconstructed.push_str(view["body"]["source_text"].as_str().unwrap());
            pending.offset = end;
            pages += 1;
            assert!(pages < 100);
        }
        assert!(pages > 1);
        assert_eq!(reconstructed, text);
    }

    #[test]
    fn source_tail_uses_exact_budget_and_reopens_without_loss_or_duplicate_bytes() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path()).unwrap();
        let text = "αβγ 🦀 source line with quotes \"literal\" and \\ escapes.\n".repeat(1200);
        let (mut pending, report) = source_fixture(&evidence, &text);
        let counter = Counter::default();
        let mut reconstructed = report.text;
        let mut pages = 0;
        while pending.offset < pending.bytes {
            // Persist/reopen cursor state between pages. Preparing a request
            // alone cannot acknowledge it or consume source bytes.
            pending = serde_json::from_slice(&serde_json::to_vec(&pending).unwrap()).unwrap();
            let before = pending.offset;
            let mut input = pack(&pending);
            prepare(&mut input, &[], None, true, &counter, &evidence).unwrap();
            let compiled = RoleSeparatedContextCompiler::new(|messages: &[ModelMessage]| {
                counter.count_message_tokens(messages)
            })
            .compile(input.clone())
            .unwrap();
            assert!(compiled.exact_input_tokens <= compiled.maximum_input_tokens);
            for required in ["boundary", "time", "goal", "step", "continue"] {
                assert!(
                    compiled
                        .packed
                        .iter()
                        .any(|entry| entry.stable_id == required)
                );
            }
            let entry = input
                .items
                .iter()
                .find(|item| item.stable_id.starts_with(ITEM))
                .unwrap();
            let view: Value = serde_json::from_str(&entry.content).unwrap();
            let chunk = view["body"]["source_text"].as_str().unwrap();
            let end = view["end_byte"].as_u64().unwrap() as usize;
            assert_eq!(before, reconstructed.len());
            assert_eq!(&text[before..end], chunk);
            assert!(view["body"].get("result_json_fragment").is_none());
            let mut retry = pack(&pending);
            prepare(&mut retry, &[], None, true, &counter, &evidence).unwrap();
            assert_eq!(
                retry
                    .items
                    .iter()
                    .find(|item| item.stable_id == entry.stable_id)
                    .unwrap()
                    .content,
                entry.content
            );
            assert_eq!(pending.offset, before);
            reconstructed.push_str(chunk);
            // This test drives the packer only; production advances from
            // settled-response evidence in for_context/outstanding.
            pending.offset = end;
            pages += 1;
            assert!(pages < 200);
        }
        assert!(pages > 1);
        assert_eq!(reconstructed, text);
    }

    #[test]
    fn unread_source_tail_leaves_room_for_new_settled_tool_results() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path()).unwrap();
        let text = "αβγ source content with exact UTF-8 offsets.\n".repeat(2000);
        let (source, _) = source_fixture(&evidence, &text);
        let original_offset = source.offset;
        let fresh_result = json!({"operation":"open_youtube", "captions":"Actual newly fetched caption text, not video metadata."});
        let fresh = pending(&evidence, fresh_result.clone());
        let mut input = pack(&source);
        input.items.retain(|item| item.stable_id != REQUEST_ITEM);
        // This is the chronological order observed in the native regression:
        // an earlier requested source tail, followed by a new settled action.
        recall(&mut input.items, &[source, fresh]).unwrap();
        let counter = Counter::default();
        prepare(&mut input, &[], None, true, &counter, &evidence).unwrap();
        let views = input
            .items
            .iter()
            .filter(|item| item.stable_id.starts_with(ITEM))
            .map(|item| serde_json::from_str::<Value>(&item.content).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(views.len(), 2);
        assert_eq!(views[0]["body"]["result"], fresh_result);
        assert_eq!(views[0]["complete"], true);
        let tail = &views[1];
        assert_eq!(tail["kind"], "retained_public_source_continuation");
        assert_eq!(tail["start_byte"], original_offset);
        let end = tail["end_byte"].as_u64().unwrap() as usize;
        assert!(end > original_offset && end < text.len());
        assert_eq!(tail["body"]["source_text"], &text[original_offset..end]);
        let compiled =
            RoleSeparatedContextCompiler::new(|m: &[ModelMessage]| counter.count_message_tokens(m))
                .compile(input)
                .unwrap();
        assert!(compiled.exact_input_tokens <= compiled.maximum_input_tokens);
    }

    #[test]
    fn oversized_source_is_paged_before_native_request_byte_limit() {
        struct BoundedCounter(Cell<usize>);
        impl ExactModelMessageTokenCounter for BoundedCounter {
            type Error = std::io::Error;
            fn count_message_tokens(&self, messages: &[ModelMessage]) -> Result<u32, Self::Error> {
                let bytes = serde_json::to_vec(messages)?.len();
                self.0.set(self.0.get().max(bytes));
                if bytes > 1024 * 1024 {
                    return Err(std::io::Error::other("fixture native request byte limit"));
                }
                // Compressible fixture: the token window permits a whole
                // fragment, but the full source would exceed transport.
                Ok(u32::try_from(bytes / 16 + 500).unwrap())
            }
        }
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path()).unwrap();
        let text = "α 🦀 oversized retained source\n".repeat(180_000);
        assert!(text.len() > 4 * 1024 * 1024);
        let (pending, _) = source_fixture(&evidence, &text);
        let counter = BoundedCounter(Cell::new(0));
        let mut input = pack(&pending);
        input.context_window_tokens = 65536;
        prepare(&mut input, &[], None, true, &counter, &evidence).unwrap();
        let view: Value = serde_json::from_str(
            &input
                .items
                .iter()
                .find(|item| item.stable_id.starts_with(ITEM))
                .unwrap()
                .content,
        )
        .unwrap();
        let start = view["start_byte"].as_u64().unwrap() as usize;
        let end = view["end_byte"].as_u64().unwrap() as usize;
        assert_eq!(start, pending.offset);
        assert!(end > start && end < pending.bytes);
        assert!(end - start <= MAX_FRAGMENT_BYTES);
        assert_eq!(view["body"]["source_text"], &text[start..end]);
        assert_eq!(view["complete"], false);
        assert!(counter.0.get() < 1024 * 1024);
    }

    #[test]
    fn explicit_stop_cancels_only_that_source_and_raw_results_keep_their_order() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path()).unwrap();
        let (source, mut report) = source_fixture(&evidence, &"source body ".repeat(100));
        let raw = pending(&evidence, json!({"actual_result":"not a continuation"}));
        let raw_sha = raw.sha256;
        let mut queue = vec![raw, source.clone()];
        report.save_for_next_turn = None;
        apply_source_read(
            &mut queue,
            &SourceReadOrigin {
                task_id: TaskId::new(),
                attempt_id: ActionAttemptId::new(),
                message_id: MessageId::new(),
                session_id: "fixture-session".into(),
            },
            source.sha256,
            &report,
        )
        .unwrap();
        assert_eq!(queue.len(), 2);
        report.save_for_next_turn = Some(false);
        apply_source_read(
            &mut queue,
            &SourceReadOrigin {
                task_id: TaskId::new(),
                attempt_id: ActionAttemptId::new(),
                message_id: MessageId::new(),
                session_id: "fixture-session".into(),
            },
            source.sha256,
            &report,
        )
        .unwrap();
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].sha256, raw_sha);
        report.save_for_next_turn = Some(true);
        apply_source_read(
            &mut queue,
            &SourceReadOrigin {
                task_id: TaskId::new(),
                attempt_id: ActionAttemptId::new(),
                message_id: MessageId::new(),
                session_id: "fixture-session".into(),
            },
            source.sha256,
            &report,
        )
        .unwrap();
        assert_eq!(queue.len(), 2);
        assert_eq!(queue[1].offset, report.byte_end as usize);
    }

    #[test]
    fn raw_result_and_source_tail_cannot_acknowledge_each_others_offsets() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path()).unwrap();
        let (source, _) = source_fixture(&evidence, &"source body ".repeat(100));
        let mut raw = source.clone();
        raw.source = None;
        let raw_id = format!("{}:123", delivery_key(&raw));
        let source_id = format!("{}:456", delivery_key(&source));
        assert_eq!(delivered_end(&raw_id, &raw), Some(123));
        assert_eq!(delivered_end(&source_id, &source), Some(456));
        assert_eq!(delivered_end(&raw_id, &source), None);
        assert_eq!(delivered_end(&source_id, &raw), None);
    }

    #[test]
    fn corrupted_source_is_never_substituted_into_a_queued_read() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path()).unwrap();
        let text = "source body ".repeat(100);
        let (pending, report) = source_fixture(&evidence, &text);
        let receipt = evidence
            .verify(report.document.document.text_sha256)
            .unwrap();
        std::fs::write(receipt.path, "x".repeat(text.len())).unwrap();
        let mut input = pack(&pending);
        assert!(prepare(&mut input, &[], None, true, &Counter::default(), &evidence).is_err());
        assert!(
            !input
                .items
                .iter()
                .any(|item| item.stable_id.starts_with(ITEM))
        );
    }

    #[test]
    fn post_compaction_delivery_keeps_full_result_and_no_new_count_on_ordinary_path() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path()).unwrap();
        let result =
            json!({"status":"passed","lines":["α exact source","historical replay required"]});
        let p = pending(&evidence, result.clone());
        let mut input = pack(&p);
        let counter = Counter::default();
        prepare(&mut input, &[], None, true, &counter, &evidence).unwrap();
        assert!(counter.0.get() > 0);
        let item = input
            .items
            .iter()
            .find(|i| i.stable_id.starts_with(ITEM))
            .unwrap();
        let view: Value = serde_json::from_str(&item.content).unwrap();
        assert_eq!(view["body"]["result"], result);
        assert_eq!(view["result_evidence_sha256"], json!(p.sha256));
        assert_eq!(view["complete"], true);
        assert!(!input.items.iter().any(|i| i.stable_id == REQUEST_ITEM));
        let before = counter.0.get();
        prepare(&mut input, &[], None, true, &counter, &evidence).unwrap();
        assert_eq!(
            counter.0.get(),
            before,
            "No pending result adds no token-count request"
        );
    }

    #[test]
    fn already_seen_result_cannot_silently_shrink_before_compaction() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path()).unwrap();
        let mut p = pending(
            &evidence,
            json!({"status":"passed","text":"important source ".repeat(200)}),
        );
        p.delivered_end = p.bytes;
        let mut input = pack(&p);
        input.context_window_tokens = 2048;
        let counter = Counter::default();
        prepare(&mut input, &[], None, true, &counter, &evidence).unwrap();
        assert_eq!(counter.0.get(), 0, "Reuse the normal final token check");
        let error =
            RoleSeparatedContextCompiler::new(|m: &[ModelMessage]| counter.count_message_tokens(m))
                .compile(input)
                .unwrap_err();
        assert!(matches!(
            error,
            local_ai_memory::ContextCompileError::FinalContextOverflow
                | local_ai_memory::ContextCompileError::RequiredContextOverflow { .. }
        ));
    }

    #[test]
    fn observed_complete_head_does_not_starve_newer_settled_results() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path()).unwrap();
        let first_result = json!({"status":"passed","text":"earlier file observation"});
        let second_result = json!({"status":"passed","stdout":"PAGES_COMPILE_OK"});
        let mut first = pending(&evidence, first_result.clone());
        first.delivered_end = first.bytes;
        let second = pending(&evidence, second_result.clone());
        let mut input = pack(&first);
        input.items.retain(|item| item.stable_id != REQUEST_ITEM);
        recall(&mut input.items, &[first, second]).unwrap();
        let counter = Counter::default();
        prepare(&mut input, &[], None, true, &counter, &evidence).unwrap();
        let delivered = input
            .items
            .iter()
            .filter(|item| item.stable_id.starts_with(ITEM))
            .map(|item| serde_json::from_str::<Value>(&item.content).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            delivered.len(),
            2,
            "An observed head must not hide a newer result"
        );
        assert_eq!(delivered[0]["body"]["result"], first_result);
        assert_eq!(delivered[1]["body"]["result"], second_result);
        assert!(
            counter.0.get() > 0,
            "Exact fit must be checked for the new result"
        );
        let compiled =
            RoleSeparatedContextCompiler::new(|m: &[ModelMessage]| counter.count_message_tokens(m))
                .compile(input)
                .unwrap();
        assert!(compiled.exact_input_tokens <= compiled.maximum_input_tokens);
    }

    #[test]
    fn consecutive_unseen_results_are_delivered_together_when_they_fit() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path()).unwrap();
        let results = [
            json!({"stdout":"first"}),
            json!({"stdout":"second"}),
            json!({"stdout":"third"}),
        ];
        let pending = results
            .iter()
            .cloned()
            .map(|v| pending(&evidence, v))
            .collect::<Vec<_>>();
        let mut input = pack(&pending[0]);
        input.items.retain(|item| item.stable_id != REQUEST_ITEM);
        recall(&mut input.items, &pending).unwrap();
        let counter = Counter::default();
        prepare(&mut input, &[], None, true, &counter, &evidence).unwrap();
        let delivered = input
            .items
            .iter()
            .filter(|item| item.stable_id.starts_with(ITEM))
            .map(|item| serde_json::from_str::<Value>(&item.content).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(delivered.len(), results.len());
        for (actual, expected) in delivered.iter().zip(&results) {
            assert_eq!(actual["body"]["result"], *expected);
            assert_eq!(actual["complete"], true);
        }
        let compiled =
            RoleSeparatedContextCompiler::new(|m: &[ModelMessage]| counter.count_message_tokens(m))
                .compile(input)
                .unwrap();
        assert!(compiled.exact_input_tokens <= compiled.maximum_input_tokens);
    }

    #[test]
    fn later_results_cannot_overtake_a_partially_delivered_result() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path()).unwrap();
        let first = pending(&evidence, json!({"stdout":"small first result"}));
        let second = pending(
            &evidence,
            json!({"stdout":"αβγ exact output\n".repeat(2000)}),
        );
        let third = pending(&evidence, json!({"stdout":"later result must wait"}));
        let third_sha = third.sha256;
        let mut input = pack(&first);
        input.items.retain(|item| item.stable_id != REQUEST_ITEM);
        recall(&mut input.items, &[first, second, third]).unwrap();
        let counter = Counter::default();
        prepare(&mut input, &[], None, true, &counter, &evidence).unwrap();
        let delivered = input
            .items
            .iter()
            .filter(|item| item.stable_id.starts_with(ITEM))
            .map(|item| serde_json::from_str::<Value>(&item.content).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(delivered.len(), 2);
        assert_eq!(delivered[0]["complete"], true);
        assert_eq!(delivered[1]["complete"], false);
        assert!(
            delivered
                .iter()
                .all(|v| v["result_evidence_sha256"] != json!(third_sha))
        );
        let compiled =
            RoleSeparatedContextCompiler::new(|m: &[ModelMessage]| counter.count_message_tokens(m))
                .compile(input)
                .unwrap();
        assert!(compiled.exact_input_tokens <= compiled.maximum_input_tokens);
    }

    #[test]
    fn huge_unicode_result_is_paged_with_exact_offsets_without_overflow_or_data_loss() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path()).unwrap();
        let result = json!({"status":"passed","text":"αβγ source\\n".repeat(2000)});
        let mut p = pending(&evidence, result.clone());
        let counter = Counter::default();
        let mut reconstructed = String::new();
        let mut pages = 0;
        while p.offset < p.bytes {
            let mut input = pack(&p);
            prepare(&mut input, &[], None, true, &counter, &evidence).unwrap();
            let compiled = RoleSeparatedContextCompiler::new(|m: &[ModelMessage]| {
                counter.count_message_tokens(m)
            })
            .compile(input.clone())
            .unwrap();
            assert!(compiled.exact_input_tokens <= compiled.maximum_input_tokens);
            let entry = input
                .items
                .iter()
                .find(|i| i.stable_id.starts_with(ITEM))
                .unwrap();
            let value: Value = serde_json::from_str(&entry.content).unwrap();
            assert_eq!(value["start_byte"], p.offset);
            reconstructed.push_str(value["body"]["result_json_fragment"].as_str().unwrap());
            let end = value["end_byte"].as_u64().unwrap() as usize;
            assert!(end > p.offset);
            p.offset = end;
            pages += 1;
            assert!(pages < 100);
        }
        assert_eq!(
            serde_json::from_str::<Value>(&reconstructed).unwrap(),
            result
        );
        assert!(pages > 1);
    }

    #[test]
    fn fit_precision_preserves_progress_when_the_remaining_input_is_tiny() {
        let dir = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(dir.path()).unwrap();
        let (pending, _) = source_fixture(&evidence, &"s".repeat(2048));
        let seed = pack(&pending);
        let counter = Counter::default();
        let mut full = seed.clone();
        prepare_with_fit_margin(&mut full, &[], None, true, &counter, &evidence, 0).unwrap();
        let compiled = RoleSeparatedContextCompiler::new(|messages: &[ModelMessage]| {
            counter.count_message_tokens(messages)
        }).compile_with_complete_tool_history(full, &[]).unwrap();
        for allowance in [80, 512] {
            let mut limited = seed.clone();
            let reduction = (pending.bytes - pending.offset - allowance) as u32;
            limited.context_window_tokens = compiled.exact_input_tokens - reduction
                + limited.reserved_output_tokens;
            let mut ends = Vec::new();
            for margin in [0, 256] {
                let mut input = limited.clone();
                prepare_with_fit_margin(&mut input, &[], None, true, &counter, &evidence, margin).unwrap();
                let item = input.items.iter().find(|item| item.stable_id.starts_with(ITEM)).unwrap();
                let value: Value = serde_json::from_str(&item.content).unwrap();
                let end = value["end_byte"].as_u64().unwrap() as usize;
                let observed = RoleSeparatedContextCompiler::new(|messages: &[ModelMessage]| {
                    counter.count_message_tokens(messages)
                }).compile_with_complete_tool_history(input, &[]).unwrap();
                assert!(observed.exact_input_tokens <= observed.maximum_input_tokens);
                ends.push(end);
            }
            let exact_bytes = ends[0] - pending.offset;
            assert!(exact_bytes > 0 && exact_bytes < 1024);
            assert!(ends[0] >= ends[1]);
            assert!(ends[0] - ends[1] <= exact_bytes / 128);
            if allowance == 80 {
                assert!(exact_bytes < 128);
                assert_eq!(ends[0], ends[1], "Tiny fits retain character-level precision");
            }
        }
    }

    #[test]
    fn native_fit_diagnostic_preserves_optional_base_after_precise_packing() {
        let dir = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(dir.path()).unwrap();
        let (pending, _) = source_fixture(&evidence, &"retained source text\n".repeat(9000));
        let mut input = pack(&pending);
        input.context_window_tokens = 65536;
        input.reserved_output_tokens = 32768;
        input.items.push(ContextItem::new(
            "retained-platform-base",
            ContextItemClass::CurrentEvidence,
            "frozen prompt base ".repeat(450),
            vec!["fixture:frozen-platform-prompt".into()],
        ));
        let result = crate::context_source_fit::measure_retained_source_fit(
            &input, &Counter::default(), &evidence, 0,
        ).unwrap();
        let digest = serde_json::from_value(result["compiled_context_sha256"].clone()).unwrap();
        let compiled: CompiledRoleSeparatedContext = read_evidence_json(&evidence, digest).unwrap();
        assert!(compiled.exact_input_tokens > compiled.maximum_input_tokens * 8 / 10,
            "Exercise the gap between complete-history capacity and ordinary focused soft target");
        assert!(compiled.exact_input_tokens <= compiled.maximum_input_tokens);
        assert!(compiled.packed.iter().any(|item| item.stable_id == "retained-platform-base"));
        assert_eq!(result["ranges"].as_array().unwrap().len(), 1);
        assert!(result["ranges"][0]["end"].as_u64().unwrap() > pending.offset as u64);
    }

    #[test]
    #[ignore = "Explicit fit-search component comparison; byte-surrogate counter, not native model speed"]
    fn source_fit_precision_component_comparison() {
        let output = std::env::var("LOCAL_AI_SOURCE_FIT_PROBE_OUTPUT").unwrap();
        let mut cases = vec![
            ("ascii", "A bounded paragraph describing a retained source and its next range.\n".repeat(7500)),
            ("unicode_escaped", "αβγ 🦀 source with quotes \"literal\" and \\ escapes.\n".repeat(7500)),
            ("single_line", "single_line_without_paragraph_boundary_".repeat(14000)),
        ];
        if let Ok(path) = std::env::var("LOCAL_AI_SOURCE_FIT_PROBE_TEXT") {
            cases.push(("retained_primary_source", std::fs::read_to_string(path).unwrap()));
        }
        let mut results = Vec::new();
        for (name, text) in &cases {
            let root = tempfile::tempdir().unwrap();
            let evidence = EvidenceStore::open(root.path()).unwrap();
            let (original, report) = source_fixture(&evidence, text);
            for margin in [0, 64, 256, 1024, 4096] {
                let mut cursor = original.clone();
                let counter = Counter::default();
                let mut reconstructed = report.text.clone();
                let mut calls = 0;
                let mut pages = 0;
                let mut unused = Vec::new();
                let started = std::time::Instant::now();
                while cursor.offset < cursor.bytes {
                    let mut input = pack(&cursor);
                    input.context_window_tokens = 65536;
                    input.reserved_output_tokens = 32768;
                    *input.items.iter_mut().find(|item| item.stable_id == "boundary").unwrap() =
                        ContextItem::new("boundary", ContextItemClass::ControllerBoundary,
                            "Retained platform boundary. ".repeat(500),
                            vec!["fixture:bound-source".into()]);
                    let before = counter.0.get();
                    prepare_with_fit_margin(&mut input, &[], None, true, &counter, &evidence, margin).unwrap();
                    calls += counter.0.get() - before;
                    let compiled = RoleSeparatedContextCompiler::new(|messages: &[ModelMessage]| {
                        counter.count_message_tokens(messages)
                    }).compile(input.clone()).unwrap();
                    assert!(compiled.exact_input_tokens <= compiled.maximum_input_tokens);
                    for required in ["boundary", "time", "goal", "step", "continue"] {
                        assert!(compiled.packed.iter().any(|item| item.stable_id == required));
                    }
                    let entry = input.items.iter().find(|item| item.stable_id.starts_with(ITEM)).unwrap();
                    let view: Value = serde_json::from_str(&entry.content).unwrap();
                    let end = view["end_byte"].as_u64().unwrap() as usize;
                    assert_eq!(view["start_byte"], reconstructed.len());
                    assert!(end > cursor.offset && text.is_char_boundary(end));
                    let chunk = view["body"]["source_text"].as_str().unwrap();
                    assert_eq!(chunk, &text[cursor.offset..end]);
                    reconstructed.push_str(chunk);
                    unused.push(compiled.maximum_input_tokens - compiled.exact_input_tokens);
                    cursor.offset = end;
                    pages += 1;
                    assert!(pages < 500);
                }
                assert_eq!(&reconstructed, text);
                results.push(json!({"case":name,"margin_bytes":margin,
                    "source_bytes":text.len(),"source_sha256":Sha256Digest::hash(text.as_bytes()),
                    "pages":pages,"prepare_counter_calls":calls,
                    "unused_counter_units":unused,"elapsed_us":started.elapsed().as_micros(),
                    "exact_reconstruction":true}));
            }
        }
        std::fs::write(output, serde_json::to_vec_pretty(&json!({
            "schema":"local-ai.source-fit-precision-component.v1",
            "counter":"serialized UTF-8 message bytes plus500; not native token counts",
            "production_margin_bytes":FIT_SEARCH_MARGIN_BYTES,
            "scope":"Same complete source base and compiler; component evidence only. Native exact tokenizer comparison and integrated qualification still required.",
            "results":results,
        })).unwrap()).unwrap();
    }
}
