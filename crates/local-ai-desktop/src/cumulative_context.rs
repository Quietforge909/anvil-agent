//! Scoped recall for the ordinary foreground, background and audit compiler.

use crate::context_error::ContextError as CumulativePlatformError;
use local_ai_core::MessageId;
use local_ai_memory::{
    ClaimApplicability, CompactionBlockKind, CompactionFidelity, ContextItem, ContextItemClass,
    ContextRepresentation, ContextScope, GoalPlanStartReceipt, HotTopicManifestRequest, MemoryKind,
    MemoryPlane, MemoryStore, MemoryStoreError, MessageRecord, PlanNodeHead, RetrievalDomain,
    RetrievalHit, RetrievalQuery, decode_experience_content,
};
use local_ai_store::EvidenceStore;
use serde_json::json;
use std::cmp::Reverse;
use std::collections::VecDeque;

/// Keep the complete uncompacted tail visible until automatic maintenance can
/// compact a useful batch. This must be at least the maintenance threshold.
pub const UNCOMPACTED_MESSAGE_RECALL_LIMIT: usize = 32;
const MAX_EPISODE_CHECKPOINT_CONTENT_BYTES: usize = 8 * 1024;

pub struct MemoryContextRequest<'a> {
    pub active: &'a GoalPlanStartReceipt,
    pub node: &'a PlanNodeHead,
    pub branch_source_message_id: MessageId,
    pub text: &'a str,
    pub observed_at_ms: i64,
    pub preserve_uncompacted_history: bool,
}

/// Library selection belongs to the execution desktop/session, independently
/// of inference. Explicitly disabled memory never falls back to a global root.
#[derive(Clone, Copy)]
pub enum PersistentMemoryBinding<'a> {
    LegacyEnvironment,
    Disabled,
    Selected {
        store: &'a crate::persistent_memory::Store,
        project: &'a str,
        rank: &'a MemoryRanker<'a>,
    },
}

pub type MemoryRanker<'a> = dyn Fn(
    &str,
    &str,
    &[crate::semantic_finder::Document],
) -> Result<crate::semantic_finder::Ranking, String> + 'a;

pub fn recalled_context_items(
    memory: &mut MemoryStore,
    evidence: &EvidenceStore,
    request: &MemoryContextRequest<'_>,
) -> Result<Vec<ContextItem>, CumulativePlatformError> {
    recalled_context_items_using(memory, evidence, request, PersistentMemoryBinding::LegacyEnvironment)
}

pub fn recalled_context_items_using(
    memory: &mut MemoryStore,
    evidence: &EvidenceStore,
    request: &MemoryContextRequest<'_>,
    persistent: PersistentMemoryBinding<'_>,
) -> Result<Vec<ContextItem>, CumulativePlatformError> {
    let _phase_timer = crate::cumulative_phase_timing::PhaseTimer::new(
        "scoped_memory_recall",
        request.active.goal.task_id,
    );
    let goal = &request.active.goal;
    let source = memory.message(request.branch_source_message_id)?;
    if source.conversation_id != goal.conversation_id {
        return Err(CumulativePlatformError::InvalidBackgroundContext);
    }
    let scope = ContextScope {
        owner_id: goal.owner_id,
        profile_id: goal.profile_id,
        project_id: goal.project_id,
        conversation_id: Some(goal.conversation_id),
    };
    let applicability = ClaimApplicability {
        task_id: Some(goal.task_id),
        branch_id: Some(source.branch_id),
        workspace_revision: request.node.workspace_revision.clone(),
    };
    let mut items = Vec::new();
    let persistent_project = match &persistent {
        PersistentMemoryBinding::LegacyEnvironment if crate::persistent_memory_tools::enabled() =>
            Some(std::env::var("LOCAL_AI_MEMORY_PROJECT").unwrap_or_else(|_|goal.project_id.map_or_else(||"General".into(),|id|id.to_string()))),
        PersistentMemoryBinding::Selected { project, .. } => {
            if project.is_empty() || project.len() > 192 {
                return Err(CumulativePlatformError::PersistentMemory("Missing or invalid selected project memory scope".into()));
            }
            Some((*project).to_owned())
        }
        PersistentMemoryBinding::LegacyEnvironment | PersistentMemoryBinding::Disabled => None,
    };
    if let Some(project) = persistent_project {
        let persistent_scope=crate::persistent_memory::Scope{project,chat:goal.conversation_id.to_string(),source:json!({"message":source.message_id})};
        let epoch=match memory.current_compaction(&scope,goal.conversation_id,source.branch_id) {
            Ok(c)=>format!("{}:{}",c.compaction_id,c.version),
            Err(MemoryStoreError::NotFound)=>"initial".into(),
            Err(error)=>return Err(error.into()),
        };
        let recalled = match persistent {
            PersistentMemoryBinding::LegacyEnvironment =>
                crate::persistent_memory_recall::context(&persistent_scope,&epoch,&source.content),
            PersistentMemoryBinding::Selected { store, rank, .. } =>
                crate::persistent_memory_recall::context_using(store,&persistent_scope,&epoch,&source.content,rank),
            PersistentMemoryBinding::Disabled => unreachable!("disabled memory has no project scope"),
        };
        items.extend(recalled
            .map_err(|error|CumulativePlatformError::PersistentMemory(error.to_string()))?);
    }
    recall_conversation(memory, evidence, &scope, &applicability, request, &mut items)?;
    recall_capsule(memory, evidence, &scope, request, &mut items)?;
    let text = request.text.chars().take(2_048).collect::<String>();
    // Keep independent frontiers: ordinary facts cannot crowd out procedures,
    // experience or the separate new-knowledge plane before context packing.
    for plane in [
        MemoryPlane::OwnerProfile,
        MemoryPlane::Project,
        MemoryPlane::Conversation,
        MemoryPlane::Experience,
        MemoryPlane::Procedure,
        MemoryPlane::NewKnowledge,
    ] {
        let knowledge = plane == MemoryPlane::NewKnowledge;
        for hit in memory.retrieve_plane(
            &RetrievalQuery {
                scope: scope.clone(),
                applicability: applicability.clone(),
                text: text.clone(),
                limit: 8,
                applicable_at_ms: request.observed_at_ms,
                include_memory: !knowledge,
                include_new_knowledge: knowledge,
            },
            plane,
        )? {
            push_hit(&mut items, &hit)?;
        }
    }
    let manifest = memory.build_hot_topic_manifest(&HotTopicManifestRequest {
        scope,
        applicability,
        applicable_at_ms: request.observed_at_ms,
        maximum_entries: 32,
        maximum_utf8_bytes: 4_096,
    })?;
    if !manifest.entries.is_empty() {
        items.push(ContextItem::new(
            "recalled-memory-topics",
            ContextItemClass::StandingAnchor,
            manifest.rendered_index.clone(),
            manifest
                .entries
                .iter()
                .map(|entry| entry.topic_id.to_string())
                .collect(),
        ));
    }
    for entry in manifest.entries.iter().take(4) {
        if let Some(hit) = memory.retrieve_hot_topic_detail(&manifest, entry)? {
            push_hit(&mut items, &hit)?;
        }
    }
    Ok(items)
}

fn recall_capsule(
    memory: &MemoryStore,
    evidence: &EvidenceStore,
    scope: &ContextScope,
    request: &MemoryContextRequest<'_>,
    items: &mut Vec<ContextItem>,
) -> Result<(), CumulativePlatformError> {
    // Missing workspace identity never broadens task-bound recall. The plan
    // node head supplies the revision; model prose cannot select a capsule.
    let Some(revision) = request.node.workspace_revision.as_deref() else {
        return Ok(());
    };
    let capsule = match memory.load_capsule(request.active.goal.task_id, scope, revision, evidence)
    {
        Ok(capsule) => capsule,
        Err(MemoryStoreError::NotFound | MemoryStoreError::StaleRevision) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let sources = vec![format!(
        "capsule:{}:{}:{}",
        capsule.capsule_id, capsule.version, capsule.integrity_sha256
    )];
    if !capsule.task_state.failed_checks.is_empty() {
        items.push(
            ContextItem::new(
                "recalled-capsule-failed-checks",
                ContextItemClass::UnresolvedFailure,
                serde_json::to_string(&capsule.task_state.failed_checks)?,
                sources.clone(),
            )
            .with_semantic_key("task.unresolved_failed_checks")
            .with_representation(ContextRepresentation::Summary),
        );
    }
    let mut task_state = capsule.task_state.clone();
    // Failed checks already occupy the required unresolved-failure slot. Keep
    // one canonical copy instead of repeating them inside optional task state.
    task_state.failed_checks.clear();
    items.push(
        ContextItem::new(
            "recalled-task-capsule",
            ContextItemClass::WorkingMemory,
            serde_json::to_string(&task_state)?,
            sources,
        )
        .with_semantic_key("task.durable_state")
        .with_representation(ContextRepresentation::Summary)
        .with_priority(900),
    );
    Ok(())
}

#[allow(clippy::too_many_lines)] // Typed compaction plus bounded exact tail form one recall transaction.
fn recall_conversation(
    memory: &MemoryStore,
    evidence: &EvidenceStore,
    scope: &ContextScope,
    applicability: &ClaimApplicability,
    request: &MemoryContextRequest<'_>,
    items: &mut Vec<ContextItem>,
) -> Result<(), CumulativePlatformError> {
    let conversation = request.active.goal.conversation_id;
    let branch = applicability
        .branch_id
        .expect("derived from retained source message");
    let compacted_through = match memory.current_compaction(scope, conversation, branch) {
        Ok(compaction) => {
            let compaction_id = compaction.compaction_id;
            let through_seq = compaction.through_seq;
            let advisory_only = compaction.advisory_only;
            crate::cumulative_deferred_result::recall(items,
                &crate::cumulative_deferred_result::for_context(memory, evidence, &compaction, request.active.goal.task_id)?)?;
            // Explicit file requests are independent of the compaction narrative format.
            if let Some(text)=compaction.blocks.iter().find_map(|block|block.content.strip_prefix(crate::cumulative_file_feed::PREFIX))
                && !crate::cumulative_file_feed::consumed(memory,evidence,&compaction)? {
                let value:serde_json::Value=serde_json::from_str(text)?;
                if value["origin_task_id"].as_str().is_none_or(|origin|origin==request.active.goal.task_id.to_string()) {
                    items.push(ContextItem::new(crate::cumulative_file_feed::REQUEST_ITEM,ContextItemClass::CurrentEvidence,
                        serde_json::json!({"group_id":crate::cumulative_file_feed::group_id(compaction_id),"requests":value["requests"],"resumable":value["resumable"]==true}).to_string(),
                        vec![format!("compaction:{compaction_id}:explicit-file-requests")]));
                }
            }

            // The revision digest binds every block and its source lineage.
            // Repeating each digest both here and in archive metadata can
            // make a small semantic checkpoint larger than the source code.
            let sources = vec![format!(
                "compaction:{}:{}",
                compaction_id, compaction.integrity_sha256
            )];
            if let Some(text) = compaction.blocks.iter().find_map(|block| {
                block
                    .content
                    .strip_prefix(crate::cumulative_rolling_context::PREFIX)
            }) {
                let rolling = crate::cumulative_rolling_context::RollingMemory::parse(text)
                    .map_err(CumulativePlatformError::BackgroundSemanticCompactor)?;
                // Rolling prose cannot substitute for exact owner updates.
                // Keep the already-retained blocks as dated history, rather
                // than replaying an old instruction as the current request.
                for block in &compaction.blocks {
                    if block.fidelity != CompactionFidelity::Exact
                        || !matches!(block.kind, CompactionBlockKind::Instruction | CompactionBlockKind::Goal)
                        || block.sources.iter().all(|source| {
                            source.message_id == request.active.goal.source_message_id
                                || source.message_id == request.branch_source_message_id
                        })
                        || block.content == request.active.goal.immutable_objective
                    {
                        continue;
                    }
                    items.push(
                        ContextItem::new(
                            format!("recalled-owner-update:{}", block.block_id),
                            ContextItemClass::WorkingMemory,
                            serde_json::to_string(&json!({
                                "kind": "retained_owner_history_v1",
                                "historical": true,
                                "source_started_at_ms": block.source_started_at_ms,
                                "source_ended_at_ms": block.source_ended_at_ms,
                                "content": block.content,
                                "sources": block.sources,
                            }))?,
                            vec![format!("compaction:{compaction_id}:{}:{}", block.block_id, block.integrity_sha256)],
                        )
                        .with_semantic_key(format!("conversation.owner_update:{}", block.sources[0].message_id))
                        .with_representation(ContextRepresentation::Exact)
                        .with_priority(950),
                    );
                }
                items.push(crate::cumulative_rolling_context::memory_item(
                    &rolling,
                    &serde_json::Value::Null,
                    sources,
                ));
                if let Some(text) = compaction.blocks.iter().find_map(|block| {
                    block.content.strip_prefix(crate::cumulative_rolling_recovery::PREFIX)
                }) {
                    let notice: crate::cumulative_rolling_recovery::Notice = serde_json::from_str(text)?;
                    items.push(ContextItem::new(
                        crate::cumulative_rolling_recovery::ITEM,
                        ContextItemClass::ActiveExecutionState,
                        notice.footer().to_string(),
                        vec![format!("compaction:{compaction_id}:incomplete-summary")],
                    ).with_priority(1000));
                }
            } else {
                let mut ranked_blocks = compaction.blocks.into_iter().filter(|block| !block.content.starts_with(crate::cumulative_file_feed::PREFIX)).collect::<Vec<_>>();
                ranked_blocks.sort_by_key(|block| {
                    let kind_rank = match block.kind {
                        CompactionBlockKind::OpenLoop => 0_u8,
                        CompactionBlockKind::Goal => 1,
                        CompactionBlockKind::Instruction => 2,
                        CompactionBlockKind::Decision => 3,
                        CompactionBlockKind::Evidence => 4,
                        CompactionBlockKind::Conversation => 5,
                    };
                    let fidelity_rank = match block.fidelity {
                        CompactionFidelity::Derived => 0_u8,
                        CompactionFidelity::Exact => 1,
                    };
                    (kind_rank, fidelity_rank, Reverse(block.source_ended_at_ms))
                });
                let mut remaining_content_bytes = MAX_EPISODE_CHECKPOINT_CONTENT_BYTES;
                let mut blocks = Vec::new();
                let mut archived_block_refs = Vec::new();
                for block in ranked_blocks {
                    if block
                        .content
                        .starts_with(crate::cumulative_context_facts::FACTS_PREFIX)
                        || block.content.starts_with("PLATFORM_ARCHIVE_V1")
                    {
                        archived_block_refs.push(json!({"block_id":block.block_id}));
                        continue;
                    }
                    if archived_exact_compaction_reason(
                        block.fidelity,
                        &block.content,
                        &request.active.goal.immutable_objective,
                    )
                    .is_some()
                    {
                        archived_block_refs.push(json!({
                            "block_id": block.block_id,
                        }));
                        continue;
                    }
                    if block.content.len() <= remaining_content_bytes {
                        remaining_content_bytes -= block.content.len();
                        blocks.push(json!({
                            "block_id": block.block_id,
                            "kind": block.kind,
                            "fidelity": block.fidelity,
                            "source_ended_at_ms": block.source_ended_at_ms,
                            "content": block.content,
                        }));
                    } else {
                        archived_block_refs.push(json!({
                            "block_id": block.block_id,
                        }));
                    }
                }
                if !blocks.is_empty() || !archived_block_refs.is_empty() {
                    items.push(
                    ContextItem::new(
                        format!("recalled-compaction:{compaction_id}"),
                        ContextItemClass::WorkingMemory,
                        serde_json::to_string(&json!({
                            "kind": "semantic_episode_checkpoint_v1",
                            "compaction_id": compaction_id,
                            "through_seq": through_seq,
                            "advisory_only": advisory_only,
                            "active_blocks": blocks,
                            "archived_block_refs": archived_block_refs,
                            "retrieval_instruction": "Archived blocks remain in exact durable history. Retrieve them only when the current task query makes their omitted detail relevant.",
                        }))?,
                        sources,
                    )
                    .with_semantic_key("conversation.episode_checkpoint")
                    .with_representation(ContextRepresentation::Summary)
                    .with_priority(900),
                );
                }
            }
            through_seq
        }
        Err(MemoryStoreError::NotFound) => 0,
        Err(error) => return Err(error.into()),
    };
    let mut after = Some(compacted_through);
    let mut recent: VecDeque<MessageRecord> =
        VecDeque::with_capacity(UNCOMPACTED_MESSAGE_RECALL_LIMIT);
    let mut omitted_count = 0_u64;
    let mut omitted_first = None;
    let mut omitted_last = None;
    loop {
        let page = memory.visible_message_page(conversation, branch, after, 500)?;
        for message in page.messages {
            // The original task prompt and current foreground trigger already
            // have dedicated controller bindings. Never replay them as history.
            if message.message_id == request.active.goal.source_message_id
                || message.message_id == request.branch_source_message_id
            {
                continue;
            }
            if !request.preserve_uncompacted_history
                && recent.len() == UNCOMPACTED_MESSAGE_RECALL_LIMIT
            {
                let omitted = recent
                    .pop_front()
                    .expect("the bounded recent-message queue is full");
                omitted_count = omitted_count.saturating_add(1);
                omitted_first.get_or_insert((
                    omitted.seq,
                    omitted.message_id,
                    omitted.integrity_sha256,
                ));
                omitted_last = Some((omitted.seq, omitted.message_id, omitted.integrity_sha256));
            }
            recent.push_back(message);
        }
        after = page.next_after_seq;
        if after.is_none() {
            break;
        }
    }
    push_bounded_conversation_gap(
        items,
        compacted_through,
        omitted_count,
        omitted_first,
        omitted_last,
    )?;
    for (index, message) in recent.into_iter().rev().enumerate() {
        items.push(
            ContextItem::new(
                format!("recalled-conversation:{}", message.message_id),
                if request.preserve_uncompacted_history {
                    ContextItemClass::ActiveExecutionState
                } else {
                    ContextItemClass::Conversation
                },
                serde_json::to_string(&json!({
                    "role": message.role, "content": message.content,
                    "occurred_at_ms": message.occurred_at_ms, "advisory_only": true,
                }))?,
                vec![format!(
                    "message:{}:{}",
                    message.message_id, message.integrity_sha256
                )],
            )
            .with_priority(200_u32.saturating_sub(u32::try_from(index).unwrap_or(u32::MAX))),
        );
    }
    Ok(())
}

fn archived_exact_compaction_reason(
    fidelity: CompactionFidelity,
    content: &str,
    active_goal: &str,
) -> Option<&'static str> {
    if fidelity != CompactionFidelity::Exact {
        return None;
    }
    if content == active_goal {
        return Some("duplicated_active_goal");
    }
    let value = serde_json::from_str::<serde_json::Value>(content).ok()?;
    match value.get("kind").and_then(serde_json::Value::as_str) {
        Some("settled_model_response") => Some("raw_model_response_projected_by_summary"),
        Some("model_action_outcome")
            if value
                .pointer("/observation/status")
                .and_then(serde_json::Value::as_str)
                == Some("passed") =>
        {
            Some("passed_tool_outcome_projected_by_current_state")
        }
        _ => None,
    }
}

fn push_bounded_conversation_gap(
    items: &mut Vec<ContextItem>,
    compacted_through: u64,
    omitted_count: u64,
    first: Option<(u64, MessageId, local_ai_core::Sha256Digest)>,
    last: Option<(u64, MessageId, local_ai_core::Sha256Digest)>,
) -> Result<(), CumulativePlatformError> {
    let (Some(first), Some(last)) = (first, last) else {
        return Ok(());
    };
    items.push(
        ContextItem::new(
            "recalled-conversation-bounded-gap",
            ContextItemClass::CurrentEvidence,
            serde_json::to_string(&json!({
                "kind": "bounded_uncompacted_conversation_gap_v1",
                "compacted_through_seq": compacted_through,
                "omitted_message_count": omitted_count,
                "first_omitted_seq": first.0,
                "last_omitted_seq": last.0,
                "raw_messages_retained": true,
                "advisory_only": true,
                "instruction": "Do not infer completion or success from this bounded gap. Automatic compaction must advance the retained frontier; exact unresolved failures are supplied separately as required controller context.",
            }))?,
            vec![
                format!("message:{}:{}", first.1, first.2),
                format!("message:{}:{}", last.1, last.2),
            ],
        )
        .with_priority(1_000),
    );
    Ok(())
}

fn push_hit(
    items: &mut Vec<ContextItem>,
    hit: &RetrievalHit,
) -> Result<(), CumulativePlatformError> {
    if items.iter().any(|item| item.stable_id == hit.stable_id) {
        return Ok(());
    }
    let class = if hit.explanation.domain == RetrievalDomain::NewKnowledge {
        ContextItemClass::NewKnowledge
    } else if hit.kind == MemoryKind::Procedure {
        if decode_experience_content(&hit.content).is_ok() {
            ContextItemClass::EpisodicMemory
        } else {
            ContextItemClass::ProceduralMemory
        }
    } else {
        ContextItemClass::DurableMemory
    };
    items.push(ContextItem::new(
        hit.stable_id.clone(),
        class,
        serde_json::to_string(hit)?,
        hit.explanation
            .sources
            .iter()
            .map(|source| source.source_id.clone())
            .collect(),
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::archived_exact_compaction_reason;
    use local_ai_memory::CompactionFidelity;

    #[test]
    fn compact_recall_archives_redundant_exact_state_but_keeps_failures() {
        assert_eq!(
            archived_exact_compaction_reason(
                CompactionFidelity::Exact,
                "build the project",
                "build the project",
            ),
            Some("duplicated_active_goal")
        );
        assert_eq!(
            archived_exact_compaction_reason(
                CompactionFidelity::Exact,
                r#"{"kind":"settled_model_response"}"#,
                "goal",
            ),
            Some("raw_model_response_projected_by_summary")
        );
        assert_eq!(
            archived_exact_compaction_reason(
                CompactionFidelity::Exact,
                r#"{"kind":"model_action_outcome","observation":{"status":"passed"}}"#,
                "goal",
            ),
            Some("passed_tool_outcome_projected_by_current_state")
        );
        assert_eq!(
            archived_exact_compaction_reason(
                CompactionFidelity::Exact,
                r#"{"kind":"model_action_outcome","observation":{"status":"failed"}}"#,
                "goal",
            ),
            None
        );
        assert_eq!(
            archived_exact_compaction_reason(
                CompactionFidelity::Derived,
                r#"{"kind":"model_action_outcome","observation":{"status":"passed"}}"#,
                "goal",
            ),
            None
        );
    }
}
