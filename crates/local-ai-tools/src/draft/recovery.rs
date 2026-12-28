use super::{DRAFT_APPEND_TOOL, DraftManager, DraftManagerError, DraftMutationReceipt};
use local_ai_core::{
    ActionId, DraftId, FinishReason, IncompleteToolCall, MessageId, Sha256Digest, ToolCallProposal,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DraftRecoveryEvidence {
    pub kind: String,
    pub binding_source: String,
    pub source_arguments_sha256: Sha256Digest,
    pub complete_prefix_bytes: u64,
    pub skipped_replayed_prefix_bytes: u64,
    pub staged_bytes: u64,
    pub discarded_complete_prefix_bytes: u64,
    pub maximum_staged_bytes: u64,
}

/// Controller-bound recovery prepared without changing draft or workspace
/// state. Its private fields prevent callers from forging a prepared result.
pub struct PreparedDraftRecovery {
    call_id: MessageId,
    source_arguments_sha256: Sha256Digest,
    draft_id: DraftId,
    expected_version: u64,
    expected_offset: u64,
    expected_workspace_revision: Sha256Digest,
    content: String,
    evidence: DraftRecoveryEvidence,
}

impl PreparedDraftRecovery {
    #[must_use]
    pub fn tool_call(&self) -> ToolCallProposal {
        ToolCallProposal {
            call_id: self.call_id,
            name: DRAFT_APPEND_TOOL.to_owned(),
            arguments: serde_json::json!({
                "draft_id": self.draft_id,
                "expected_version": self.expected_version,
                "expected_offset": self.expected_offset,
                "expected_workspace_revision": self.expected_workspace_revision,
                "text": self.content,
            }),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoverableArguments {
    draft_id: Option<DraftId>,
    expected_version: Option<u64>,
    expected_offset: Option<u64>,
    expected_workspace_revision: Option<Sha256Digest>,
    text: String,
}

struct ParsedRecovery {
    arguments: RecoverableArguments,
    complete_prefix_bytes: usize,
    source_arguments_sha256: Sha256Digest,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct RecoveryRequestIdentity {
    kind: &'static str,
    call_id: MessageId,
    source_arguments_sha256: Sha256Digest,
    draft_id: DraftId,
    expected_version: u64,
    expected_offset: u64,
    expected_workspace_revision: Sha256Digest,
    recovered_content_sha256: Sha256Digest,
    recovered_content_bytes: u64,
}

impl DraftManager<'_> {
    /// Prepare the only admitted malformed-output recovery without changing
    /// draft or workspace state.
    #[allow(clippy::too_many_lines)]
    pub fn prepare_output_limited_append(
        &self,
        finish_reason: FinishReason,
        fragments: &[IncompleteToolCall],
    ) -> Result<PreparedDraftRecovery, DraftManagerError> {
        if finish_reason != FinishReason::OutputLimit {
            return Err(DraftManagerError::RecoveryRequiresOutputLimit);
        }
        let [fragment] = fragments else {
            return Err(DraftManagerError::RecoveryRequiresOneToolCall);
        };
        if fragment.name != DRAFT_APPEND_TOOL {
            return Err(DraftManagerError::RecoveryWrongTool);
        }
        if fragment.arguments_sha256 != Sha256Digest::hash(fragment.arguments.as_bytes())
            || fragment.arguments_bytes
                != u64::try_from(fragment.arguments.len())
                    .map_err(|_| DraftManagerError::Overflow)?
        {
            return Err(DraftManagerError::RecoveryFragmentIdentityMismatch);
        }
        let parsed = parse_truncated_arguments(&fragment.arguments)
            .ok_or(DraftManagerError::UnrecoverableArguments)?;
        let current_revision = self.current_workspace_revision()?;
        let open = self.open_drafts()?;
        let record = if let Some(draft_id) = parsed.arguments.draft_id {
            open.into_iter()
                .find(|draft| draft.draft_id == draft_id)
                .ok_or(DraftManagerError::UnknownDraft(draft_id))?
        } else {
            let mut candidates = open
                .into_iter()
                .filter(|draft| draft.base_workspace_revision == current_revision);
            let candidate = candidates
                .next()
                .ok_or(DraftManagerError::AmbiguousRecoveryDraft)?;
            if candidates.next().is_some() {
                return Err(DraftManagerError::AmbiguousRecoveryDraft);
            }
            candidate
        };
        if record.base_workspace_revision != current_revision {
            return Err(DraftManagerError::CurrentWorkspaceRevisionChanged {
                expected: record.base_workspace_revision,
                actual: current_revision,
            });
        }
        if let Some(actual) = parsed.arguments.expected_version
            && actual != record.version
        {
            return Err(DraftManagerError::StaleVersion {
                expected: record.version,
                actual,
            });
        }
        if let Some(actual) = parsed.arguments.expected_offset
            && actual != record.accepted_bytes
        {
            return Err(DraftManagerError::StaleOffset {
                expected: record.accepted_bytes,
                actual,
            });
        }
        if let Some(actual) = parsed.arguments.expected_workspace_revision
            && actual != record.base_workspace_revision
        {
            return Err(DraftManagerError::StaleWorkspaceRevision {
                expected: record.base_workspace_revision,
                actual,
            });
        }

        let existing = self.read_draft_bytes(&record)?;
        let supplied = parsed.arguments.text.as_bytes();
        let (continuation, skipped_replayed_prefix_bytes) = if existing.is_empty() {
            (supplied, 0)
        } else if supplied.starts_with(&existing) {
            (&supplied[existing.len()..], existing.len())
        } else if existing.starts_with(supplied) {
            return Err(DraftManagerError::ReplaySubset);
        } else {
            let common = common_prefix_bytes(&existing, supplied);
            if common >= self.limits().replay_conflict_prefix_bytes {
                return Err(DraftManagerError::DivergentReplay {
                    matching_prefix_bytes: common,
                });
            }
            if parsed.arguments.expected_offset.is_none() && record.accepted_bytes > 0 {
                return Err(DraftManagerError::AmbiguousRecoveryContinuation);
            }
            (supplied, 0)
        };
        let utf8_end = utf8_prefix_boundary(
            &parsed.arguments.text,
            skipped_replayed_prefix_bytes,
            self.limits().max_recovered_chunk_bytes,
        )?;
        let staged_end = prefer_complete_line_boundary(
            &parsed.arguments.text,
            skipped_replayed_prefix_bytes,
            utf8_end,
        );
        let content = parsed
            .arguments
            .text
            .get(skipped_replayed_prefix_bytes..staged_end)
            .ok_or(DraftManagerError::UnrecoverableArguments)?;
        if content.is_empty() || continuation.is_empty() {
            return Err(DraftManagerError::ReplayHasNoContinuation);
        }
        let staged_bytes = content.len();
        let source_arguments_sha256 = parsed.source_arguments_sha256;
        let binding_source = if parsed.arguments.draft_id.is_some()
            && parsed.arguments.expected_version.is_some()
            && parsed.arguments.expected_offset.is_some()
            && parsed.arguments.expected_workspace_revision.is_some()
        {
            "matching_model_arguments"
        } else {
            "controller_unambiguous_open_draft"
        };
        let discarded = continuation.len().saturating_sub(staged_bytes);
        Ok(PreparedDraftRecovery {
            call_id: fragment.call_id,
            source_arguments_sha256,
            draft_id: record.draft_id,
            expected_version: record.version,
            expected_offset: record.accepted_bytes,
            expected_workspace_revision: record.base_workspace_revision,
            content: content.to_owned(),
            evidence: DraftRecoveryEvidence {
                kind: "output_limited_draft_append_utf8_prefix".to_owned(),
                binding_source: binding_source.to_owned(),
                source_arguments_sha256,
                complete_prefix_bytes: u64::try_from(parsed.complete_prefix_bytes)
                    .map_err(|_| DraftManagerError::Overflow)?,
                skipped_replayed_prefix_bytes: u64::try_from(skipped_replayed_prefix_bytes)
                    .map_err(|_| DraftManagerError::Overflow)?,
                staged_bytes: u64::try_from(staged_bytes)
                    .map_err(|_| DraftManagerError::Overflow)?,
                discarded_complete_prefix_bytes: u64::try_from(discarded)
                    .map_err(|_| DraftManagerError::Overflow)?,
                maximum_staged_bytes: u64::try_from(self.limits().max_recovered_chunk_bytes)
                    .map_err(|_| DraftManagerError::Overflow)?,
            },
        })
    }

    /// Recheck and apply one opaque prepared recovery through the normal
    /// append compare-and-swap boundary.
    pub fn apply_prepared_output_limited_append(
        &mut self,
        action_id: ActionId,
        prepared: &PreparedDraftRecovery,
        occurred_at_ms: i64,
    ) -> Result<DraftMutationReceipt, DraftManagerError> {
        let request_identity = RecoveryRequestIdentity {
            kind: "output_limited_draft_append_utf8_prefix_v1",
            call_id: prepared.call_id,
            source_arguments_sha256: prepared.source_arguments_sha256,
            draft_id: prepared.draft_id,
            expected_version: prepared.expected_version,
            expected_offset: prepared.expected_offset,
            expected_workspace_revision: prepared.expected_workspace_revision,
            recovered_content_sha256: Sha256Digest::hash(prepared.content.as_bytes()),
            recovered_content_bytes: u64::try_from(prepared.content.len())
                .map_err(|_| DraftManagerError::Overflow)?,
        };
        let request_sha256 = Sha256Digest::hash(&serde_json::to_vec(&request_identity)?);
        let mut receipt = self.append(
            action_id,
            request_sha256,
            prepared.draft_id,
            prepared.expected_version,
            prepared.expected_offset,
            prepared.expected_workspace_revision,
            &prepared.content,
            occurred_at_ms,
        )?;
        receipt.recovery = Some(prepared.evidence.clone());
        Ok(receipt)
    }

    /// Convenience wrapper used by deterministic components that prepare and
    /// apply synchronously. Model-facing loops use the two-phase methods so
    /// schema and revision validation occurs between them.
    pub fn recover_output_limited_append(
        &mut self,
        action_id: ActionId,
        finish_reason: FinishReason,
        fragments: &[IncompleteToolCall],
        occurred_at_ms: i64,
    ) -> Result<DraftMutationReceipt, DraftManagerError> {
        let prepared = self.prepare_output_limited_append(finish_reason, fragments)?;
        self.apply_prepared_output_limited_append(action_id, &prepared, occurred_at_ms)
    }
}

fn parse_truncated_arguments(input: &str) -> Option<ParsedRecovery> {
    if serde_json::from_str::<Value>(input).is_ok() {
        return None;
    }
    let content_start = top_level_json_string_value_start(input, "text")?;
    let raw_prefix = complete_truncated_json_string_prefix(&input[content_start..])?;
    if raw_prefix.is_empty() {
        return None;
    }
    let mut closed_content = String::with_capacity(raw_prefix.len().saturating_add(2));
    closed_content.push('"');
    closed_content.push_str(raw_prefix);
    closed_content.push('"');
    let content = serde_json::from_str::<String>(&closed_content).ok()?;
    if content.is_empty() {
        return None;
    }
    let mut closed_arguments = String::with_capacity(content_start.saturating_add(2));
    closed_arguments.push_str(&input[..content_start]);
    closed_arguments.push_str("\"}");
    let mut arguments: RecoverableArguments = serde_json::from_str(&closed_arguments).ok()?;
    if !arguments.text.is_empty() {
        return None;
    }
    arguments.text = content;
    Some(ParsedRecovery {
        complete_prefix_bytes: arguments.text.len(),
        arguments,
        source_arguments_sha256: Sha256Digest::hash(input.as_bytes()),
    })
}

fn top_level_json_string_value_start(input: &str, field: &str) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut index = bytes.iter().position(|byte| !byte.is_ascii_whitespace())?;
    if bytes.get(index) != Some(&b'{') {
        return None;
    }
    let mut object_depth = 1_u32;
    index = index.checked_add(1)?;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => {
                let string_start = index;
                let string_end = complete_json_string_end(bytes, string_start)?;
                if object_depth == 1 {
                    let previous = bytes[..string_start]
                        .iter()
                        .rfind(|byte| !byte.is_ascii_whitespace())
                        .copied();
                    if matches!(previous, Some(b'{' | b',')) {
                        let key =
                            serde_json::from_str::<String>(input.get(string_start..string_end)?)
                                .ok()?;
                        let mut cursor = string_end;
                        while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
                            cursor = cursor.checked_add(1)?;
                        }
                        if bytes.get(cursor) == Some(&b':') {
                            cursor = cursor.checked_add(1)?;
                            while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
                                cursor = cursor.checked_add(1)?;
                            }
                            if key == field && bytes.get(cursor) == Some(&b'"') {
                                return cursor.checked_add(1);
                            }
                        }
                    }
                }
                index = string_end;
            }
            b'{' => {
                object_depth = object_depth.checked_add(1)?;
                index = index.checked_add(1)?;
            }
            b'}' => {
                object_depth = object_depth.checked_sub(1)?;
                if object_depth == 0 {
                    return None;
                }
                index = index.checked_add(1)?;
            }
            _ => index = index.checked_add(1)?,
        }
    }
    None
}

fn complete_json_string_end(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut index = start.checked_add(1)?;
    let mut escaped = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            return index.checked_add(1);
        }
        index = index.checked_add(1)?;
    }
    None
}

pub(crate) fn complete_truncated_json_string_prefix(raw: &str) -> Option<&str> {
    let bytes = raw.as_bytes();
    let mut index = 0_usize;
    let mut complete_end = 0_usize;
    while index < bytes.len() {
        match bytes[index] {
            b'"' | 0x00..=0x1f => return None,
            b'\\' => {
                let escape_start = index;
                let Some(escaped) = bytes.get(index.checked_add(1)?).copied() else {
                    return raw.get(..escape_start);
                };
                match escaped {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                        index = index.checked_add(2)?;
                    }
                    b'u' => {
                        let escape_end = index.checked_add(6)?;
                        if escape_end > bytes.len() {
                            return raw.get(..escape_start);
                        }
                        if !bytes[index + 2..escape_end]
                            .iter()
                            .all(u8::is_ascii_hexdigit)
                        {
                            return None;
                        }
                        index = escape_end;
                    }
                    _ => return None,
                }
            }
            _ => index = index.checked_add(1)?,
        }
        complete_end = index;
    }
    raw.get(..complete_end)
}

fn utf8_prefix_boundary(
    content: &str,
    start: usize,
    maximum: usize,
) -> Result<usize, DraftManagerError> {
    if start > content.len() || !content.is_char_boundary(start) {
        return Err(DraftManagerError::UnrecoverableArguments);
    }
    let mut end = start.saturating_add(maximum).min(content.len());
    while end > start && !content.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    if end == start {
        return Err(DraftManagerError::UnrecoverableArguments);
    }
    Ok(end)
}

fn prefer_complete_line_boundary(content: &str, start: usize, utf8_end: usize) -> usize {
    content[start..utf8_end]
        .rfind('\n')
        .map_or(utf8_end, |relative| start + relative + 1)
}

fn common_prefix_bytes(left: &[u8], right: &[u8]) -> usize {
    left.iter()
        .zip(right)
        .take_while(|(left, right)| left == right)
        .count()
}

#[cfg(test)]
mod tests {
    use super::prefer_complete_line_boundary;

    #[test]
    fn recovery_prefers_the_last_complete_line_but_long_lines_still_advance() {
        let lines = "first\nsecond\npartial";
        assert_eq!(
            prefer_complete_line_boundary(lines, 0, lines.len()),
            "first\nsecond\n".len()
        );
        assert_eq!(prefer_complete_line_boundary("long-line", 0, 4), 4);
        assert_eq!(
            prefer_complete_line_boundary("replay\nnext\npartial", 7, 19),
            "replay\nnext\n".len()
        );
    }
}
