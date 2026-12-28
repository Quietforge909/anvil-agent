//! One compact model-authored focus register and controller-derived action bindings.
//!
//! An optional focus-register update may travel in assistant content beside a native tool call or
//! as a metadata-only response. It never grants authority or counts as project progress. The
//! controller binds any actual native call to catalog-owned effects and retained arguments instead
//! of asking the model to reproduce internal effect taxonomy.

use local_ai_core::{ModelMessage, ModelTurnId, Sha256Digest};
use local_ai_tools::{EffectClass, ToolName};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const MAX_META_BYTES: usize = 4 * 1024;
const MAX_LEGACY_NOTE_DELTAS: usize = 4;
const MAX_ACTIVE_NOTES: usize = 24;
const MAX_KEY_BYTES: usize = 64;
const MAX_LEGACY_TEXT_BYTES: usize = 512;
const MAX_FOCUS_TEXT_BYTES: usize = 160;
const MAX_TARGET_BYTES: usize = 256;
const FOCUS_REGISTER_KEY: &str = "focus";

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CumulativeActionMetaProtocol {
    #[default]
    Disabled,
    ActiveNotes,
    DecisionPin,
    Combined,
}

impl CumulativeActionMetaProtocol {
    #[must_use]
    pub const fn is_disabled(&self) -> bool {
        matches!(self, Self::Disabled)
    }

    #[must_use]
    pub const fn active_notes(self) -> bool {
        matches!(self, Self::ActiveNotes | Self::Combined)
    }

    #[must_use]
    pub const fn controller_binding(self) -> bool {
        matches!(self, Self::DecisionPin | Self::Combined)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CumulativeDecisionMode {
    Inspect,
    Discover,
    Research,
    Create,
    Modify,
    Delete,
    Execute,
    Verify,
    Recover,
    Finalize,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeDecisionPin {
    pub tool: ToolName,
    pub mode: CumulativeDecisionMode,
    pub expected_effect: EffectClass,
    pub target: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CumulativeActiveNoteKind {
    ObservedFact,
    Hypothesis,
    Invariant,
    Risk,
    OpenQuestion,
    Decision,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CumulativeActiveNoteSource {
    LastObservation,
    ControllerContext,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum CumulativeLegacyActiveNoteDelta {
    Upsert {
        key: String,
        kind: CumulativeActiveNoteKind,
        text: String,
        source: CumulativeActiveNoteSource,
    },
    Resolve {
        key: String,
    },
}

/// The complete model-authored mutation language for the single focus
/// register. Omitting `active_note` is equivalent to `keep`; explicit `keep`
/// exists so a model can state its choice without manufacturing another note.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum CumulativeFocusRegisterDelta {
    Keep,
    Replace { text: String },
    Clear,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeActionMeta {
    /// Optional compute preference for the next inference in Auto mode. It
    /// conveys no project, tool or completion authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking: Option<CumulativeNextThinking>,
    /// Brief public effort-choice rationale; never a reasoning transcript.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking_reason: Option<String>,
    /// Legacy model-authored field retained only to diagnose older turns. The
    /// controller never uses it to authorize or classify a native action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<CumulativeDecisionPin>,
    #[serde(default, alias = "focus", skip_serializing_if = "Option::is_none")]
    pub active_note: Option<CumulativeFocusRegisterDelta>,
    /// Read-only compatibility for pending turns that retained the former v1
    /// prompt. New turns never request this shape. It is normalized into the
    /// one focus register and can no longer accumulate multiple notes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<CumulativeLegacyActiveNoteDelta>,
}

pub type CumulativeNextThinking = local_ai_core::tool_interface::ToolThinkingChoice;

/// Non-authoritative inspection of the optional model sidecar. A malformed or
/// ordinary-prose sidecar is diagnostic only: it cannot invalidate an
/// otherwise admissible native tool call.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CumulativeActionMetaInspection {
    pub meta: Option<CumulativeActionMeta>,
    pub ignored_error: Option<ActionMetaError>,
}

/// Controller-owned binding for the exact native action. Effects come from the
/// admitted catalog descriptor and arguments are bound by digest, so the model
/// never has to guess `machine_mutation` versus `workspace_mutation`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeControllerActionBinding {
    pub tool: String,
    pub effects: Vec<EffectClass>,
    pub arguments_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeActiveNote {
    pub key: String,
    pub kind: CumulativeActiveNoteKind,
    pub text: String,
    pub source: CumulativeActiveNoteSource,
    pub source_evidence_sha256: Sha256Digest,
    pub workspace_state_sha256: Sha256Digest,
    pub updated_turn_id: ModelTurnId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CumulativeActiveNoteSources {
    pub last_observation: Option<Sha256Digest>,
    pub controller_context: Sha256Digest,
}

pub fn parse_action_meta(
    message: &ModelMessage,
) -> Result<Option<CumulativeActionMeta>, ActionMetaError> {
    let mut text = String::new();
    for part in &message.content {
        match part {
            local_ai_core::ContentPart::Text(fragment) => text.push_str(fragment),
            local_ai_core::ContentPart::Image { .. }
            | local_ai_core::ContentPart::Video { .. }
            | local_ai_core::ContentPart::ToolResult { .. } => {
                return Err(ActionMetaError::InvalidEnvelope);
            }
        }
    }
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    if text.len() > MAX_META_BYTES {
        return Err(ActionMetaError::EnvelopeTooLarge);
    }
    let meta: CumulativeActionMeta = serde_json::from_str(text).map_err(|error| {
        if error.is_data() {
            ActionMetaError::InvalidSchema {
                detail: bounded_schema_error(error.to_string()),
            }
        } else {
            ActionMetaError::InvalidEnvelope
        }
    })?;
    if meta.thinking_reason.as_ref().is_some_and(|text|
        text.is_empty() || text.chars().count() > 160 || text.contains(['\r','\n'])) {
        return Err(ActionMetaError::InvalidSchema {
            detail: "thinking_reason must be one short public line, at most160 characters".into(),
        });
    }
    if let Some(pin) = &meta.decision {
        validate_pin_shape(pin)?;
    }
    if meta.active_note.is_some() && !meta.notes.is_empty() {
        return Err(ActionMetaError::ConflictingFocusInstructions);
    }
    if meta.notes.len() > MAX_LEGACY_NOTE_DELTAS {
        return Err(ActionMetaError::TooManyNoteDeltas);
    }
    if let Some(delta) = &meta.active_note {
        validate_focus_delta(delta)?;
    }
    for delta in &meta.notes {
        validate_legacy_delta(delta)?;
    }
    Ok(Some(meta))
}

#[must_use]
pub fn inspect_optional_action_meta(message: &ModelMessage) -> CumulativeActionMetaInspection {
    match parse_action_meta(message) {
        Ok(meta) => CumulativeActionMetaInspection {
            meta,
            ignored_error: None,
        },
        Err(error) => CumulativeActionMetaInspection {
            meta: None,
            ignored_error: Some(error),
        },
    }
}

#[must_use]
pub fn controller_action_binding(
    actual_tool: &str,
    effects: &[EffectClass],
    arguments_sha256: Sha256Digest,
) -> CumulativeControllerActionBinding {
    CumulativeControllerActionBinding {
        tool: actual_tool.to_owned(),
        effects: effects.to_vec(),
        arguments_sha256,
    }
}

pub fn apply_focus_register(
    retained: &[CumulativeActiveNote],
    instruction: CumulativeFocusRegisterDelta,
    sources: CumulativeActiveNoteSources,
    workspace_state_sha256: Sha256Digest,
    turn_id: ModelTurnId,
) -> Result<Vec<CumulativeActiveNote>, ActionMetaError> {
    let next = match instruction {
        CumulativeFocusRegisterDelta::Keep => current_focus_register(retained),
        CumulativeFocusRegisterDelta::Clear => Vec::new(),
        CumulativeFocusRegisterDelta::Replace { text } => {
            validate_focus_text(&text)?;
            let (source, source_evidence_sha256) = sources.last_observation.map_or(
                (
                    CumulativeActiveNoteSource::ControllerContext,
                    sources.controller_context,
                ),
                |digest| (CumulativeActiveNoteSource::LastObservation, digest),
            );
            vec![CumulativeActiveNote {
                key: FOCUS_REGISTER_KEY.into(),
                kind: CumulativeActiveNoteKind::ObservedFact,
                text,
                source,
                source_evidence_sha256,
                workspace_state_sha256,
                updated_turn_id: turn_id,
            }]
        }
    };
    validate_focus_register(&next)?;
    Ok(next)
}

/// Normalize either the v2 focus-register shape or a retained v1 note list.
/// Legacy changes are folded in order and only the last operation survives.
#[must_use]
pub fn focus_register_instruction(
    meta: Option<&CumulativeActionMeta>,
) -> CumulativeFocusRegisterDelta {
    let Some(meta) = meta else {
        return CumulativeFocusRegisterDelta::Keep;
    };
    if let Some(instruction) = &meta.active_note {
        return instruction.clone();
    }
    meta.notes
        .iter()
        .fold(CumulativeFocusRegisterDelta::Keep, |_, delta| match delta {
            CumulativeLegacyActiveNoteDelta::Upsert { text, .. } => {
                CumulativeFocusRegisterDelta::Replace { text: text.clone() }
            }
            CumulativeLegacyActiveNoteDelta::Resolve { .. } => CumulativeFocusRegisterDelta::Clear,
        })
}

#[must_use]
pub fn focus_register_replaced(meta: Option<&CumulativeActionMeta>) -> bool {
    matches!(
        focus_register_instruction(meta),
        CumulativeFocusRegisterDelta::Replace { .. }
    )
}

fn current_focus_register(notes: &[CumulativeActiveNote]) -> Vec<CumulativeActiveNote> {
    notes
        .iter()
        .filter(|note| validate_focus_text(&note.text).is_ok())
        .max_by(|left, right| {
            left.updated_turn_id
                .as_uuid()
                .cmp(&right.updated_turn_id.as_uuid())
        })
        .map(|note| {
            let mut normalized = note.clone();
            normalized.key = FOCUS_REGISTER_KEY.into();
            normalized.kind = CumulativeActiveNoteKind::ObservedFact;
            normalized
        })
        .into_iter()
        .collect()
}

/// Return the one normalized model-authored focus value. This is an internal
/// compatibility projection: model-facing code presents it inside the current
/// plan/handoff status rather than as an independent memory system.
#[must_use]
pub fn focus_register_text(notes: &[CumulativeActiveNote]) -> Option<&str> {
    notes
        .iter()
        .filter(|note| validate_focus_text(&note.text).is_ok())
        .max_by(|left, right| {
            left.updated_turn_id
                .as_uuid()
                .cmp(&right.updated_turn_id.as_uuid())
        })
        .map(|note| note.text.as_str())
}

pub fn validate_focus_register(notes: &[CumulativeActiveNote]) -> Result<(), ActionMetaError> {
    if notes.len() > 1 {
        return Err(ActionMetaError::InvalidFocusRegister);
    }
    if let Some(note) = notes.first() {
        validate_focus_text(&note.text)?;
        if note.key != FOCUS_REGISTER_KEY
            || note.kind != CumulativeActiveNoteKind::ObservedFact
            || note.source_evidence_sha256 == zero_digest()
            || note.workspace_state_sha256 == zero_digest()
            || !note.updated_turn_id.is_v7()
        {
            return Err(ActionMetaError::InvalidFocusRegister);
        }
    }
    Ok(())
}

pub fn validate_active_notes(notes: &[CumulativeActiveNote]) -> Result<(), ActionMetaError> {
    if notes.len() > MAX_ACTIVE_NOTES {
        return Err(ActionMetaError::TooManyActiveNotes);
    }
    let mut keys = std::collections::BTreeSet::new();
    for note in notes {
        validate_key(&note.key)?;
        validate_legacy_text(&note.text)?;
        if note.source_evidence_sha256 == zero_digest()
            || note.workspace_state_sha256 == zero_digest()
            || !note.updated_turn_id.is_v7()
            || !keys.insert(note.key.as_str())
        {
            return Err(ActionMetaError::InvalidActiveNote);
        }
    }
    Ok(())
}

#[must_use]
pub fn prune_stale_notes(
    notes: &[CumulativeActiveNote],
    current_workspace_revision: Sha256Digest,
) -> Vec<CumulativeActiveNote> {
    current_focus_register(
        &notes
            .iter()
            .filter(|note| note.workspace_state_sha256 == current_workspace_revision)
            .cloned()
            .collect::<Vec<_>>(),
    )
}

/// Settle the advisory register against the post-action workspace. An old
/// unchanged note is invalidated by a workspace change. A replacement written
/// on this exact successful turn is controller-rebound to the resulting
/// workspace so it can guide the next action.
#[must_use]
pub fn settle_focus_register_after_action(
    notes: &[CumulativeActiveNote],
    resulting_workspace_revision: Sha256Digest,
    replaced_on_this_turn: bool,
) -> Vec<CumulativeActiveNote> {
    if !replaced_on_this_turn {
        return prune_stale_notes(notes, resulting_workspace_revision);
    }
    let mut settled = current_focus_register(notes);
    for note in &mut settled {
        note.workspace_state_sha256 = resulting_workspace_revision;
    }
    settled
}

fn validate_pin_shape(pin: &CumulativeDecisionPin) -> Result<(), ActionMetaError> {
    let target = pin.target.trim();
    if target.is_empty() || target.len() > MAX_TARGET_BYTES || target != pin.target {
        return Err(ActionMetaError::InvalidDecisionTarget);
    }
    Ok(())
}

fn validate_focus_delta(delta: &CumulativeFocusRegisterDelta) -> Result<(), ActionMetaError> {
    match delta {
        CumulativeFocusRegisterDelta::Replace { text } => validate_focus_text(text),
        CumulativeFocusRegisterDelta::Keep | CumulativeFocusRegisterDelta::Clear => Ok(()),
    }
}

fn validate_legacy_delta(delta: &CumulativeLegacyActiveNoteDelta) -> Result<(), ActionMetaError> {
    match delta {
        CumulativeLegacyActiveNoteDelta::Upsert { key, text, .. } => {
            validate_key(key)?;
            validate_legacy_text(text)
        }
        CumulativeLegacyActiveNoteDelta::Resolve { key } => validate_key(key),
    }
}

fn validate_key(value: &str) -> Result<(), ActionMetaError> {
    if value.is_empty()
        || value.len() > MAX_KEY_BYTES
        || value.bytes().any(|byte| {
            !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_'))
        })
    {
        return Err(ActionMetaError::InvalidNoteKey);
    }
    Ok(())
}

fn validate_legacy_text(value: &str) -> Result<(), ActionMetaError> {
    if value.trim().is_empty() || value.len() > MAX_LEGACY_TEXT_BYTES || value.trim() != value {
        return Err(ActionMetaError::InvalidNoteText);
    }
    Ok(())
}

fn validate_focus_text(value: &str) -> Result<(), ActionMetaError> {
    if value.trim().is_empty() || value.len() > MAX_FOCUS_TEXT_BYTES || value.trim() != value {
        return Err(ActionMetaError::InvalidFocusText);
    }
    Ok(())
}

const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}

fn bounded_schema_error(detail: String) -> String {
    const MAX_SCHEMA_ERROR_BYTES: usize = 256;
    if detail.len() <= MAX_SCHEMA_ERROR_BYTES {
        return detail;
    }
    let mut end = MAX_SCHEMA_ERROR_BYTES;
    while !detail.is_char_boundary(end) {
        end -= 1;
    }
    detail[..end].to_owned()
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum ActionMetaError {
    #[error(
        "assistant action metadata must be one compact JSON object and contain no user-facing prose"
    )]
    InvalidEnvelope,
    #[error("assistant action metadata does not match its schema: {detail}")]
    InvalidSchema { detail: String },
    #[error("assistant action metadata exceeds its 4096-byte limit")]
    EnvelopeTooLarge,
    #[error("decision target must be a trimmed nonempty string of at most 256 bytes")]
    InvalidDecisionTarget,
    #[error("one action may carry at most four active-note changes")]
    TooManyNoteDeltas,
    #[error("one action cannot carry both active_note and legacy notes")]
    ConflictingFocusInstructions,
    #[error("active-note key is not canonical")]
    InvalidNoteKey,
    #[error("active-note text must be trimmed, nonempty, and at most 512 bytes")]
    InvalidNoteText,
    #[error("active note must be trimmed, nonempty, and at most 160 bytes")]
    InvalidFocusText,
    #[error("one session may retain at most 24 active notes")]
    TooManyActiveNotes,
    #[error("retained active-note state is invalid")]
    InvalidActiveNote,
    #[error("focus register must contain at most one controller-bound note")]
    InvalidFocusRegister,
}

#[cfg(test)]
mod tests {
    use super::*;
    use local_ai_core::{ContentPart, ModelRole};

    fn message(text: &str) -> ModelMessage {
        ModelMessage {
            role: ModelRole::Assistant,
            content: vec![ContentPart::Text(text.into())],
            reasoning_content: Some("private reasoning is not the execution contract".into()),
            tool_calls: Vec::new(),
        }
    }

    #[test]
    fn parses_legacy_decision_as_diagnostic_metadata() {
        let meta = parse_action_meta(&message(
            r#"{"decision":{"tool":"file.read","mode":"inspect","expected_effect":"read_only","target":"src/lib.rs"},"notes":[]}"#,
        ))
        .unwrap()
        .unwrap();
        let decision = meta.decision.expect("legacy diagnostic decision");
        assert_eq!(decision.tool.as_str(), "file.read");
        assert_eq!(decision.expected_effect, EffectClass::ReadOnly);
    }

    #[test]
    fn focus_register_requires_only_the_short_model_text() {
        let meta = parse_action_meta(&message(
            r#"{"active_note":{"op":"replace","text":"Inspect the retry boundary next."}}"#,
        ))
        .unwrap()
        .expect("focus update");
        assert_eq!(
            meta.active_note,
            Some(CumulativeFocusRegisterDelta::Replace {
                text: "Inspect the retry boundary next.".into()
            })
        );
        assert!(meta.notes.is_empty());
    }

    #[test]
    fn accepts_trailing_whitespace_around_valid_action_metadata() {
        let meta = parse_action_meta(&message("{\"active_note\":{\"op\":\"clear\"}}\n\n"))
            .unwrap()
            .expect("valid action metadata");
        assert_eq!(meta.active_note, Some(CumulativeFocusRegisterDelta::Clear));
    }

    #[test]
    fn ordinary_tool_turn_prose_is_diagnostic_not_an_action_gate() {
        let inspection = inspect_optional_action_meta(&message(
            "I inspected the fixtures and will begin the retained draft now.",
        ));
        assert!(inspection.meta.is_none());
        assert_eq!(
            inspection.ignored_error,
            Some(ActionMetaError::InvalidEnvelope)
        );
    }

    #[test]
    fn controller_binding_uses_actual_catalog_effects_and_arguments() {
        let arguments_sha256 = Sha256Digest::hash(br#"{"path":"research.json"}"#);
        let binding = controller_action_binding(
            "draft.begin",
            &[EffectClass::MachineMutation],
            arguments_sha256,
        );
        assert_eq!(binding.tool, "draft.begin");
        assert_eq!(binding.effects, vec![EffectClass::MachineMutation]);
        assert_eq!(binding.arguments_sha256, arguments_sha256);
    }

    #[test]
    fn legacy_model_effect_guess_cannot_override_controller_binding() {
        let inspection = inspect_optional_action_meta(&message(
            r#"{"decision":{"tool":"draft.begin","mode":"create","expected_effect":"workspace_mutation","target":"research.json"},"notes":[]}"#,
        ));
        assert!(inspection.ignored_error.is_none());
        assert_eq!(
            inspection
                .meta
                .expect("legacy sidecar remains diagnostic evidence")
                .decision
                .expect("legacy decision")
                .expected_effect,
            EffectClass::WorkspaceMutation
        );
        let binding = controller_action_binding(
            "draft.begin",
            &[EffectClass::MachineMutation],
            Sha256Digest::hash(b"retained arguments"),
        );
        assert_eq!(binding.effects, vec![EffectClass::MachineMutation]);
    }

    #[test]
    fn focus_register_replaces_wholesale_and_controller_binds_its_source() {
        let source = Sha256Digest::hash(b"observation");
        let workspace = Sha256Digest::hash(b"workspace");
        let turn = ModelTurnId::new();
        let first = apply_focus_register(
            &[],
            CumulativeFocusRegisterDelta::Replace {
                text: "src/lib.rs is a facade over sibling modules.".into(),
            },
            CumulativeActiveNoteSources {
                last_observation: Some(source),
                controller_context: Sha256Digest::hash(b"context"),
            },
            workspace,
            turn,
        )
        .unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].key, FOCUS_REGISTER_KEY);
        assert_eq!(first[0].source_evidence_sha256, source);

        let replaced = apply_focus_register(
            &first,
            CumulativeFocusRegisterDelta::Replace {
                text: "Run the facade integration test next.".into(),
            },
            CumulativeActiveNoteSources {
                last_observation: Some(source),
                controller_context: Sha256Digest::hash(b"context"),
            },
            workspace,
            ModelTurnId::new(),
        )
        .unwrap();
        assert_eq!(replaced.len(), 1);
        assert_eq!(replaced[0].text, "Run the facade integration test next.");
        assert_eq!(
            focus_register_text(&replaced),
            Some("Run the facade integration test next.")
        );

        let cleared = apply_focus_register(
            &replaced,
            CumulativeFocusRegisterDelta::Clear,
            CumulativeActiveNoteSources {
                last_observation: None,
                controller_context: Sha256Digest::hash(b"context"),
            },
            workspace,
            ModelTurnId::new(),
        )
        .unwrap();
        assert!(cleared.is_empty());
        assert_eq!(focus_register_text(&cleared), None);
    }

    #[test]
    fn keep_compacts_legacy_state_and_never_accumulates_notes() {
        let workspace = Sha256Digest::hash(b"workspace");
        let source = Sha256Digest::hash(b"source");
        let legacy = |key: &str, text: &str| CumulativeActiveNote {
            key: key.into(),
            kind: CumulativeActiveNoteKind::Decision,
            text: text.into(),
            source: CumulativeActiveNoteSource::ControllerContext,
            source_evidence_sha256: source,
            workspace_state_sha256: workspace,
            updated_turn_id: ModelTurnId::new(),
        };
        let legacy_notes = vec![
            legacy("first", "Inspect the project map next."),
            legacy("second", "Run the focused test next."),
        ];
        assert!(validate_active_notes(&legacy_notes).is_ok());
        assert_eq!(
            validate_focus_register(&legacy_notes),
            Err(ActionMetaError::InvalidFocusRegister)
        );
        let compacted = apply_focus_register(
            &legacy_notes,
            CumulativeFocusRegisterDelta::Keep,
            CumulativeActiveNoteSources {
                last_observation: None,
                controller_context: source,
            },
            workspace,
            ModelTurnId::new(),
        )
        .unwrap();
        assert_eq!(compacted.len(), 1);
        assert_eq!(compacted[0].key, FOCUS_REGISTER_KEY);
        assert_eq!(compacted[0].kind, CumulativeActiveNoteKind::ObservedFact);
    }

    #[test]
    fn workspace_change_clears_the_single_focus_register() {
        let old_workspace = Sha256Digest::hash(b"old workspace");
        let new_workspace = Sha256Digest::hash(b"new workspace");
        let source = Sha256Digest::hash(b"source");
        let turn = ModelTurnId::new();
        let note = |key: &str, kind| CumulativeActiveNote {
            key: key.into(),
            kind,
            text: format!("{key} text"),
            source: CumulativeActiveNoteSource::LastObservation,
            source_evidence_sha256: source,
            workspace_state_sha256: old_workspace,
            updated_turn_id: turn,
        };
        let notes = vec![note("observed", CumulativeActiveNoteKind::ObservedFact)];

        let retained = prune_stale_notes(&notes, old_workspace);
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].key, FOCUS_REGISTER_KEY);
        assert_eq!(retained[0].text, notes[0].text);
        assert!(prune_stale_notes(&notes, new_workspace).is_empty());
    }

    #[test]
    fn same_turn_replacement_rebinds_to_the_successful_action_workspace() {
        let old_workspace = Sha256Digest::hash(b"old workspace");
        let new_workspace = Sha256Digest::hash(b"new workspace");
        let note = apply_focus_register(
            &[],
            CumulativeFocusRegisterDelta::Replace {
                text: "Run the new integration path next.".into(),
            },
            CumulativeActiveNoteSources {
                last_observation: Some(Sha256Digest::hash(b"prior observation")),
                controller_context: Sha256Digest::hash(b"controller context"),
            },
            old_workspace,
            ModelTurnId::new(),
        )
        .unwrap();

        assert!(
            settle_focus_register_after_action(&note, new_workspace, false).is_empty(),
            "an unchanged old note must not cross a workspace change"
        );
        let rebound = settle_focus_register_after_action(&note, new_workspace, true);
        assert_eq!(rebound.len(), 1);
        assert_eq!(rebound[0].workspace_state_sha256, new_workspace);
        assert_eq!(rebound[0].text, "Run the new integration path next.");
    }

    #[test]
    fn focus_register_is_bounded_and_cannot_mix_with_legacy_notes() {
        let too_long = "x".repeat(MAX_FOCUS_TEXT_BYTES + 1);
        assert_eq!(
            parse_action_meta(&message(&format!(
                "{{\"active_note\":{{\"op\":\"replace\",\"text\":\"{too_long}\"}}}}"
            )))
            .unwrap_err(),
            ActionMetaError::InvalidFocusText
        );
        assert_eq!(
            parse_action_meta(&message(
                r#"{"active_note":{"op":"keep"},"notes":[{"op":"resolve","key":"old"}]}"#,
            ))
            .unwrap_err(),
            ActionMetaError::ConflictingFocusInstructions
        );
    }

    #[test]
    fn retained_v1_note_instruction_folds_into_one_register_operation() {
        let meta = parse_action_meta(&message(
            r#"{"notes":[{"op":"upsert","key":"old","kind":"risk","text":"Old risk","source":"controller_context"},{"op":"resolve","key":"old"}]}"#,
        ))
        .unwrap()
        .expect("legacy pending-turn sidecar");
        assert_eq!(
            focus_register_instruction(Some(&meta)),
            CumulativeFocusRegisterDelta::Clear
        );
    }
}
