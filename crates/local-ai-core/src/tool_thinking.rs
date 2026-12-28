//! Optional compute preferences carried beside native tool arguments.
#[cfg(test)]
use crate::tool_interface::{expand, project, validate_binding};
use crate::{ModelMessage, ModelResponse, ModelRole, ReasoningEffort, ToolCallProposal, ToolDefinition};
use serde::{Deserialize, Serialize};
use schemars::JsonSchema;
#[cfg(test)]
use crate::{ToolSchemaLimits, ToolSchemaValidator};
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// One model-authored preference, independent of tool family or model role.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ToolThinkingChoice {
    /// Read-only compatibility for retained requests from the former Auto profile.
    Low,
    Medium,
    #[default]
    High,
    #[serde(alias = "xhigh")]
    Max,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ThinkingShares { pub medium: u8, pub high: u8, pub max: u8 }
impl Default for ThinkingShares {
    fn default() -> Self { Self { medium:20, high:30, max:50 } }
}
impl ThinkingShares {
    /// Owner preferences only. A prepared dispatch freezes its chosen percentage.
    pub fn from_owner_contract() -> Result<Self, String> {
        let Some(contract)=std::env::var_os("LOCAL_AI_OWNER_ENDURANCE_CONTRACT") else { return Ok(Self::default()); };
        let file=std::path::Path::new(&contract).parent().ok_or("Invalid owner contract path")?.join("owner/thinking-budget.json");
        let shares=match std::fs::read(file) {
            Ok(bytes)=>serde_json::from_slice::<Self>(&bytes).map_err(|_| "Invalid owner thinking percentages")?,
            Err(error) if error.kind()==std::io::ErrorKind::NotFound=>Self::default(),
            Err(_)=>return Err("Cannot read owner thinking percentages".into()),
        };
        if !shares.valid() { return Err("Use 1..90 percent with medium <= high <= max".into()); }
        Ok(shares)
    }

    pub fn budget(self, choice: ToolThinkingChoice, ordinary: u32) -> u32 {
        (u64::from(ordinary)*u64::from(self.percent(choice))/100) as u32
    }
    pub const fn valid(self) -> bool { self.medium>=1 && self.medium<=self.high && self.high<=self.max && self.max<=90 }
    pub const fn percent(self, choice: ToolThinkingChoice) -> u8 {
        match choice { ToolThinkingChoice::Medium=>self.medium, ToolThinkingChoice::Max=>self.max, _=>self.high }
    }
}

impl ToolThinkingChoice {
    /// Owner-selected share of ordinary generation; compaction reserve is excluded.
    pub const fn share_percent(self) -> u8 {
        match self { Self::Medium => 20, Self::Low | Self::High => 30, Self::Max => 50 }
    }

    pub fn shared_budget(self, ordinary_tokens: u32) -> u32 {
        (u64::from(ordinary_tokens) * u64::from(self.share_percent()) / 100) as u32
    }
}

impl From<ReasoningEffort> for ToolThinkingChoice {
    fn from(value: ReasoningEffort) -> Self {
        match value {
            ReasoningEffort::Low => Self::Low,
            ReasoningEffort::High => Self::High,
            ReasoningEffort::Max => Self::Max,
        }
    }
}

/// Shared allocation used by Main and model calls nested inside tools.
pub struct ToolThinkingPolicy {
    pub owner_effort: ReasoningEffort,
    pub owner_ceiling: u32,
}

pub struct ToolThinkingAllocation {
    pub choice: ToolThinkingChoice,
    pub effort: ReasoningEffort,
    pub ceiling: u32,
}

impl ToolThinkingPolicy {
    /// Same maximum thinking share as the qualified Main profile. Remaining
    /// generation stays available for the actual answer or structured result.
    pub fn generation_ceiling(output_tokens: u32) -> u32 {
        (u64::from(output_tokens) * 45 / 100) as u32
    }

    pub fn allocate(&self, choice: Option<ToolThinkingChoice>) -> ToolThinkingAllocation {
        let choice = match choice.unwrap_or_default() {
            ToolThinkingChoice::Low => ToolThinkingChoice::High,
            current => current,
        };
        let (effort, ceiling) = match choice {
            ToolThinkingChoice::Medium => (ReasoningEffort::High, self.owner_ceiling.saturating_mul(2) / 5),
            ToolThinkingChoice::Low | ToolThinkingChoice::High => (ReasoningEffort::High, 4_096),
            ToolThinkingChoice::Max => (ReasoningEffort::Max, self.owner_ceiling),
        };
        let effort = match (self.owner_effort, effort) {
            (ReasoningEffort::Low, _) => ReasoningEffort::Low,
            (ReasoningEffort::High, ReasoningEffort::Max) => ReasoningEffort::High,
            (_, requested) => requested,
        };
        ToolThinkingAllocation { choice, effort, ceiling: ceiling.min(self.owner_ceiling) }
    }
}

/// Read only an assistant's own optional top-level metadata. Tool output and
/// nested business data cannot request a compute change.
pub fn tool_thinking_choice(message: &ModelMessage) -> Result<Option<ToolThinkingChoice>, String> {
    if message.role != ModelRole::Assistant { return Ok(None); }
    let [call] = message.tool_calls.as_slice() else { return Ok(None); };
    call.arguments.get("thinking").map(|value| {
        serde_json::from_value(value.clone()).map_err(|_| "thinking must be medium, high or max (xhigh is an alias)".to_owned())
    }).transpose()
}

/// Project a copy for native decoding while preserving the raw response for
/// evidence, replay and the next model-call choice.
pub fn project_thinking_response(response: &ModelResponse) -> Result<(Option<ToolThinkingChoice>, ModelResponse), String> {
    let choice = tool_thinking_choice(&response.message)?;
    let mut projected = response.clone();
    if projected.message.role == ModelRole::Assistant {
        if let [call] = projected.message.tool_calls.as_mut_slice() {
            if let Some(plain) = without_thinking_metadata(call)? {
                *call = plain;
            }
        }
    }
    Ok((choice, projected))
}

#[cfg(test)]
mod universal_policy_tests {
    use super::*;

    #[test]
    fn choice_is_universal_across_tool_names_and_ignores_untrusted_data() {
        for name in ["file.read", "process.run", "browser.interact", "research.select",
            "document.render", "memory.notes", "goal.resume_after", "future.unknown_tool"] {
            let mut message = ModelMessage {
                role: ModelRole::Assistant, content: Vec::new(), reasoning_content: None,
                tool_calls: vec![ToolCallProposal {call_id:crate::MessageId::new(),
                    name:name.into(),arguments:json!({"payload":{"thinking":"max"},"thinking":"low"})}],
            };
            assert_eq!(tool_thinking_choice(&message).unwrap(), Some(ToolThinkingChoice::Low));
            message.role = ModelRole::Tool;
            assert_eq!(tool_thinking_choice(&message).unwrap(), None);
            message.role = ModelRole::Assistant;
            message.tool_calls[0].arguments.as_object_mut().unwrap().remove("thinking");
            assert_eq!(tool_thinking_choice(&message).unwrap(), None);
        }
    }

    #[test]
    fn all_retained_compute_schema_versions_preserve_native_contracts() {
        let native=ToolDefinition { name:"example.read".into(),description:"Read an example".into(),input_schema:json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}) };
        for version in 0..=4 {
            let projected=metadata_definitions(&[native.clone()],version).unwrap();
            let restored=without_thinking_metadata_definitions(&projected).unwrap();
            assert_eq!(restored,vec![native.clone()]);
        }
    }

    #[test]
    fn common_policy_preserves_output_and_owner_effort_limits() {
        for tokens in [1,512,4096,32768] {
            let owner_ceiling = ToolThinkingPolicy::generation_ceiling(tokens);
            assert!(owner_ceiling < tokens);
            let policy = ToolThinkingPolicy {owner_effort:ReasoningEffort::High,owner_ceiling};
            let requested = policy.allocate(Some(ToolThinkingChoice::Max));
            assert_eq!(requested.effort,ReasoningEffort::High);
            assert!(requested.ceiling<=owner_ceiling);
            assert_eq!(policy.allocate(None).choice,ToolThinkingChoice::High);
        }
    }

    #[test]
    fn retained_low_choice_uses_high_and_max_is_not_sticky() {
        let policy = ToolThinkingPolicy { owner_effort: ReasoningEffort::Max, owner_ceiling: 14_745 };
        let legacy = policy.allocate(Some(ToolThinkingChoice::Low));
        assert_eq!(legacy.choice, ToolThinkingChoice::High);
        assert_eq!(legacy.effort, ReasoningEffort::High);
        assert_eq!(legacy.ceiling, 4_096);
        let max = policy.allocate(Some(ToolThinkingChoice::Max));
        assert_eq!(max.effort, ReasoningEffort::Max);
        assert_eq!(max.ceiling, 14_745);
        assert_eq!(policy.allocate(None).ceiling, 4_096);
    }

    #[test]
    fn fresh_high_max_schema_rejects_low_but_frozen_legacy_binding_replays() {
        let native = vec![ToolDefinition {
            name: "file.read".into(), description: "read".into(),
            input_schema: json!({"type":"object","additionalProperties":false,
                "required":["path"],"properties":{"path":{"type":"string"}}}),
        }];
        let public = project(&native).unwrap();
        let fresh = with_thinking_metadata(&public).unwrap();
        let legacy = thinking_metadata_definitions(&public, true).unwrap();
        for choice in ["high", "max", "low"] {
            let raw = ToolCallProposal { call_id: crate::MessageId::new(), name: "file".into(),
                arguments: json!({"action":"read","path":"app.py","thinking":choice}) };
            let bound = expand(&raw).unwrap().unwrap();
            assert_eq!(validate_binding(&fresh, &raw, &bound), choice != "low");
            assert!(validate_binding(&legacy, &raw, &bound));
            assert_eq!(bound.arguments, json!({"path":"app.py"}));
        }
        assert_eq!(without_thinking_metadata_definitions(&legacy).unwrap(), public);
        let mut widened = fresh;
        widened[0].input_schema["oneOf"][0]["properties"]["thinking"]["enum"] = json!(["high","max","unlimited"]);
        assert!(!has_thinking_metadata(&widened[0]));
    }
}

/// Optional platform compute metadata. Native tool contracts never receive it.
pub fn with_thinking_metadata(
    definitions: &[ToolDefinition],
) -> Result<Vec<ToolDefinition>, String> {
    metadata_definitions(definitions, 5)
}

// Preserve historical extensions for frozen bindings and replay.
fn thinking_metadata_definitions(
    definitions: &[ToolDefinition],
    legacy: bool,
) -> Result<Vec<ToolDefinition>, String> {
    metadata_definitions(definitions, u8::from(!legacy))
}

fn metadata_definitions(
    definitions: &[ToolDefinition], version: u8,
) -> Result<Vec<ToolDefinition>, String> {
    fn add(schema: &mut Value, version: u8) -> Result<(), String> {
        if schema.get("type").and_then(Value::as_str) == Some("object")
            || schema.get("properties").is_some()
        {
            let properties = schema
                .as_object_mut()
                .ok_or("tool schema must be an object")?
                .entry("properties")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .ok_or("invalid properties")?;
            if properties.contains_key("thinking") || version >= 2 && properties.contains_key("thinking_reason") {
                return Err("tool already owns reserved thinking metadata".into());
            }
            let choices = match version {
                0 => json!(["low", "high", "max"]),
                1 => json!(["high", "max"]),
                2..=4 => json!(["high", "xhigh", "max"]),
                _ => json!(["medium", "high", "max", "xhigh"]),
            };
            properties.insert("thinking".into(),json!({"type":"string","enum":choices,
                "description":if version < 2 {"Auto effort for the next model step after this result. Omitted=high. Platform metadata; not passed to the tool."} else if version == 2 {"Effort for the NEXT model step after this result, once. Omitted=high. xhigh uses the existing higher budget; max is its compatibility alias. Platform metadata, never a tool argument."} else if version <= 4 {"Effort for the NEXT model step after this result, once. Omission uses the current compute-control default. high selects routine effort; xhigh selects the existing higher budget; max aliases xhigh. Platform metadata, never a tool argument."} else {"Next model step only: medium, high or max use owner-configured thinking shares (defaults 20%,30%,50%) of generation after compaction reserve. xhigh aliases max. Omission uses owner default. Platform metadata, not a tool argument."}}));
            if matches!(version, 2 | 3) {
                properties.insert("thinking_reason".into(), json!({"type":"string","minLength":1,"maxLength":160,"pattern":"^[^\\r\\n]*$",
                    "description":"Optional short public reason for the next step's effort choice: its complexity or uncertainty. No private reasoning, source code or secrets. Recorded with this call; no extra inference."}));
            }
            if let Some(max) = schema.get("maxProperties").and_then(Value::as_u64) {
                schema["maxProperties"] =
                    json!(max.checked_add(if matches!(version, 2 | 3) { 2 } else { 1 }).ok_or("maxProperties overflow")?);
            }
        }
        for key in ["oneOf", "anyOf", "allOf"] {
            if let Some(branches) = schema.get_mut(key).and_then(Value::as_array_mut) {
                for branch in branches {
                    add(branch, version)?;
                }
            }
        }
        Ok(())
    }
    definitions
        .iter()
        .map(|definition| {
            let mut d = definition.clone();
            let references = top_argument_references(&d.input_schema)?;
            add(&mut d.input_schema, version)?;
            for pointer in references {
                add(d
                    .input_schema
                    .pointer_mut(&pointer)
                    .ok_or("missing schema reference")?, version)?;
            }
            Ok(d)
        })
        .collect()
}

/// Remove only our exact schema extension, so ordinary projection checks still
/// verify every native argument and do not admit arbitrary widened schemas.
pub fn without_thinking_metadata_definitions(
    definitions: &[ToolDefinition],
) -> Result<Vec<ToolDefinition>, String> {
    fn remove(schema: &mut Value) -> bool {
        let mut removed = 0_u64;
        if let Some(properties) = schema.get_mut("properties").and_then(Value::as_object_mut) {
            removed += u64::from(properties.remove("thinking").is_some());
            removed += u64::from(properties.remove("thinking_reason").is_some());
        }
        if removed > 0 && let Some(max) = schema.get("maxProperties").and_then(Value::as_u64) {
            schema["maxProperties"] = json!(max.saturating_sub(removed));
        }
        let mut any_removed = removed > 0;
        for key in ["oneOf", "anyOf", "allOf"] {
            if let Some(branches) = schema.get_mut(key).and_then(Value::as_array_mut) {
                for branch in branches {
                    any_removed |= remove(branch);
                }
            }
        }
        any_removed
    }
    let mut plain = definitions.to_vec();
    for d in &mut plain {
        let references = top_argument_references(&d.input_schema)?;
        let mut removed = remove(&mut d.input_schema);
        for pointer in references {
            removed |= remove(
                d.input_schema
                    .pointer_mut(&pointer)
                    .ok_or("missing schema reference")?,
            );
        }
        if !removed {
            return Err("missing compute metadata declaration".into());
        }
    }
    if with_thinking_metadata(&plain)? != definitions
        && metadata_definitions(&plain, 4)? != definitions
        && metadata_definitions(&plain, 3)? != definitions
        && metadata_definitions(&plain, 2)? != definitions
        && thinking_metadata_definitions(&plain, false)? != definitions
        && thinking_metadata_definitions(&plain, true)? != definitions
    {
        return Err("altered compute metadata schema".into());
    }
    Ok(plain)
}

/// Recognize only the exact reversible compute extension. No private root
/// constraints are sent to runtimes with strict object-union schemas.
#[must_use]
pub fn has_thinking_metadata(definition: &ToolDefinition) -> bool {
    without_thinking_metadata_definitions(std::slice::from_ref(definition)).is_ok()
}

// Follow only references that describe the tool argument object itself. Never
// add metadata inside nested user data, process argv or document contents.
fn top_argument_references(root: &Value) -> Result<Vec<String>, String> {
    fn collect(root: &Value, node: &Value, seen: &mut BTreeSet<String>) -> Result<(), String> {
        if let Some(reference) = node.get("$ref").and_then(Value::as_str) {
            let pointer = reference
                .strip_prefix('#')
                .ok_or("nonlocal argument schema reference")?;
            if seen.insert(pointer.into()) {
                if seen.len() > 128 {
                    return Err("too many argument schema references".into());
                }
                collect(
                    root,
                    root.pointer(pointer)
                        .ok_or("missing argument schema reference")?,
                    seen,
                )?;
            }
        }
        for key in ["oneOf", "anyOf", "allOf"] {
            if let Some(branches) = node.get(key).and_then(Value::as_array) {
                for branch in branches {
                    collect(root, branch, seen)?;
                }
            }
        }
        Ok(())
    }
    let mut seen = BTreeSet::new();
    collect(root, root, &mut seen)?;
    Ok(seen.into_iter().collect())
}

pub fn without_thinking_metadata(
    call: &ToolCallProposal,
) -> Result<Option<ToolCallProposal>, String> {
    if !call.arguments.as_object().is_some_and(|args| args.keys().any(|k| is_thinking_metadata_field(k))) {
        return Ok(None);
    }
    if let Some(value) = call.arguments.get("thinking")
        && !matches!(value.as_str(), Some("low" | "medium" | "high" | "xhigh" | "max")) {
        return Err("thinking must be medium, high or max (xhigh is an alias)".into());
    }
    if let Some(value) = call.arguments.get("thinking_reason")
        && value.as_str().is_none_or(|text| text.is_empty() || text.chars().count() > 160 || text.contains(['\r','\n'])) {
        return Err("thinking_reason must be one short line, at most160 characters".into());
    }
    let mut plain = call.clone();
    let arguments = plain.arguments.as_object_mut().ok_or("tool arguments must be an object")?;
    arguments.remove("thinking");
    arguments.remove("thinking_reason");
    Ok(Some(plain))
}

#[must_use]
pub fn is_thinking_metadata_field(name: &str) -> bool {
    matches!(name, "thinking" | "thinking_reason")
}

#[must_use]
pub fn is_draft_editor_text_call(call: &ToolCallProposal) -> bool {
    let plain = without_thinking_metadata(call)
        .ok()
        .flatten()
        .unwrap_or_else(|| call.clone());
    plain
        .arguments
        .as_object()
        .is_some_and(|a| a.len() == 1 && a.contains_key("text"))
}

#[cfg(test)]
mod thinking_metadata_tests {
    use super::*;
    use crate::MessageId;

    #[test]
    fn fresh_compute_metadata_needs_only_choice_but_old_reasons_remain_readable() {
        let native=ToolDefinition {name:"file.read".into(),description:"Read".into(),input_schema:json!({"type":"object","additionalProperties":false,"properties":{"path":{"type":"string"}},"required":["path"],"maxProperties":1})};
        let fresh=with_thinking_metadata(std::slice::from_ref(&native)).unwrap();
        assert!(fresh[0].input_schema["properties"].get("thinking_reason").is_none());
        assert_eq!(fresh[0].input_schema["maxProperties"],2);
        assert_eq!(without_thinking_metadata_definitions(&fresh).unwrap(),vec![native.clone()]);
        for choice in ["high","xhigh"] {
            let call=ToolCallProposal {call_id:MessageId::new(),name:"file.read".into(),arguments:json!({"path":"app.py","thinking":choice})};
            let numbered=crate::tool_numbered::project(&fresh).unwrap().remove(0);
            let encoded=crate::tool_numbered::encode(&numbered,&call).unwrap();
            let decoded=crate::tool_numbered::decode(&numbered,&encoded).unwrap();
            assert_eq!(decoded.arguments,json!({"path":"app.py"}));
        }
        for version in 2..=3 {
            let retained=metadata_definitions(std::slice::from_ref(&native),version).unwrap();
            assert!(retained[0].input_schema["properties"].get("thinking_reason").is_some());
            assert_eq!(without_thinking_metadata_definitions(&retained).unwrap(),vec![native.clone()]);
        }
    }

    #[test]
    fn xhigh_alias_and_reason_survive_numbering_but_never_reach_native_tools() {
        let native = ToolDefinition { name:"file.read".into(), description:"Read a file".into(),
            input_schema:json!({"type":"object","additionalProperties":false,"required":["path"],"properties":{"path":{"type":"string"},"start_line":{"type":"integer"}}}) };
        let current = metadata_definitions(std::slice::from_ref(&native), 3).unwrap().remove(0);
        let old = thinking_metadata_definitions(std::slice::from_ref(&native), false).unwrap().remove(0);
        let numbered = crate::tool_numbered::project(std::slice::from_ref(&current)).unwrap().remove(0);
        let old_numbered = crate::tool_numbered::project(std::slice::from_ref(&old)).unwrap().remove(0);
        let original = ToolCallProposal {call_id:MessageId::new(),name:native.name.clone(),arguments:json!({"path":"app.py","start_line":7})};
        let old_call = crate::tool_numbered::encode(&old_numbered,&original).unwrap();
        for label in ["xhigh","max"] {
            let mut annotated=original.clone();
            annotated.arguments["thinking"]=json!(label);
            annotated.arguments["thinking_reason"]=json!("Next result needs reconciling conflicting constraints.");
            let raw=crate::tool_numbered::encode(&numbered,&annotated).unwrap();
            assert_eq!(raw.arguments["1"],old_call.arguments["1"]);
            assert_eq!(raw.arguments["2"],old_call.arguments["2"]);
            assert_eq!(raw.arguments["thinking"],label);
            assert!(raw.arguments.get("thinking_reason").is_some());
            let message=ModelMessage {role:ModelRole::Assistant,content:Vec::new(),reasoning_content:None,tool_calls:vec![raw.clone()]};
            let choice=tool_thinking_choice(&message).unwrap().unwrap();
            let allocation=ToolThinkingPolicy {owner_effort:ReasoningEffort::Max,owner_ceiling:19456}.allocate(Some(choice));
            assert_eq!(allocation.ceiling,19456);
            assert_eq!(allocation.effort,ReasoningEffort::Max);
            assert_eq!(crate::tool_numbered::decode(&numbered,&raw).unwrap(),original);
        }
        assert_eq!(crate::tool_numbered::decode(&old_numbered,&old_call).unwrap(),original);
        assert_eq!(serde_json::to_value(ToolThinkingChoice::Max).unwrap(),"max","retained receipt serialization stays unchanged");
    }

    #[test]
    fn effort_reason_is_bounded_optional_and_does_not_change_nested_business_data() {
        let raw=ToolCallProposal {call_id:MessageId::new(),name:"future.tool".into(),arguments:json!({"payload":{"thinking_reason":"business data","thinking":"not metadata"},"thinking_reason":"Routine inspection next."})};
        let plain=without_thinking_metadata(&raw).unwrap().unwrap();
        assert_eq!(plain.arguments,json!({"payload":{"thinking_reason":"business data","thinking":"not metadata"}}));
        for value in [json!("x".repeat(161)),json!("two\nlines"),json!(1),json!("")] {
            let mut bad=raw.clone();bad.arguments["thinking_reason"]=value;
            assert!(without_thinking_metadata(&bad).is_err());
        }
    }

    #[test]
    fn metadata_supports_referenced_and_empty_argument_contracts_without_touching_payloads() {
        let definitions = vec![
            ToolDefinition {
                name: "empty".into(),
                description: String::new(),
                input_schema: json!({"$ref":"#/$defs/Empty","$defs":{"Empty":{"type":"object","properties":{},"maxProperties":0,"additionalProperties":false}}}),
            },
            ToolDefinition {
                name: "payload".into(),
                description: String::new(),
                input_schema: json!({"type":"object","additionalProperties":false,"required":["data"],"properties":{"data":{"type":"object"}}}),
            },
        ];
        let auto = with_thinking_metadata(&definitions).unwrap();
        assert_eq!(
            without_thinking_metadata_definitions(&auto).unwrap(),
            definitions
        );
        for (index, args) in [
            (0, json!({"thinking":"max"})),
            (
                1,
                json!({"data":{"thinking":"business-data"},"thinking":"high"}),
            ),
        ] {
            let raw = ToolCallProposal {
                call_id: MessageId::new(),
                name: definitions[index].name.clone(),
                arguments: args,
            };
            let bound = expand(&raw).unwrap().unwrap();
            assert!(validate_binding(&auto, &raw, &bound));
            ToolSchemaValidator::compile(
                &definitions[index].input_schema,
                ToolSchemaLimits::default(),
            )
            .unwrap()
            .validate(&bound.arguments)
            .unwrap();
            if index == 1 {
                assert_eq!(bound.arguments["data"]["thinking"], json!("business-data"));
            }
        }
    }

    #[test]
    fn universal_metadata_preserves_grouped_and_direct_native_arguments() {
        let native = vec![
            ToolDefinition {
                name: "file.read".into(),
                description: "read".into(),
                input_schema: json!({"type":"object","additionalProperties":false,"required":["path"],"properties":{"path":{"type":"string"}}}),
            },
            ToolDefinition {
                name: "memory.notes".into(),
                description: "notes".into(),
                input_schema: json!({"type":"object","additionalProperties":false,"properties":{"edits":{"type":"array"}}}),
            },
        ];
        let public = project(&native).unwrap();
        let auto = with_thinking_metadata(&public).unwrap();
        for (original, augmented) in public.iter().zip(&auto) {
            if original.input_schema.get("oneOf").is_some() {
                assert_eq!(
                    original
                        .input_schema
                        .as_object()
                        .unwrap()
                        .keys()
                        .collect::<Vec<_>>(),
                    augmented
                        .input_schema
                        .as_object()
                        .unwrap()
                        .keys()
                        .collect::<Vec<_>>()
                );
            }
            assert!(has_thinking_metadata(augmented));
            assert!(!has_thinking_metadata(original));
        }
        assert_eq!(
            without_thinking_metadata_definitions(&auto).unwrap(),
            public
        );
        for (name, args, expected) in [
            (
                "file",
                json!({"action":"read","path":"app.py","thinking":"max"}),
                json!({"path":"app.py"}),
            ),
            (
                "memory.notes",
                json!({"edits":[],"thinking":"high"}),
                json!({"edits":[]}),
            ),
        ] {
            let raw = ToolCallProposal {
                call_id: MessageId::new(),
                name: name.into(),
                arguments: args,
            };
            let bound = expand(&raw).unwrap().unwrap();
            assert!(validate_binding(&auto, &raw, &bound));
            assert!(!validate_binding(&public, &raw, &bound));
            assert_eq!(bound.arguments, expected);
            let definition = native.iter().find(|d| d.name == bound.name).unwrap();
            ToolSchemaValidator::compile(&definition.input_schema, ToolSchemaLimits::default())
                .unwrap()
                .validate(&bound.arguments)
                .unwrap();
            let mut changed = bound.clone();
            changed.arguments["unexpected"] = json!(true);
            assert!(!validate_binding(&auto, &raw, &changed));
        }
        let bad = ToolCallProposal {
            call_id: MessageId::new(),
            name: "memory.notes".into(),
            arguments: json!({"thinking":"unlimited"}),
        };
        assert!(expand(&bad).is_err());
        let mut tampered = auto;
        tampered[0].input_schema["properties"]["unauthorized"] = json!({"type":"string"});
        // The native projection comparison still rejects this changed schema;
        // the extension remover does not erase non-metadata properties.
        assert!(match without_thinking_metadata_definitions(&tampered) {
            Ok(plain) => plain != public,
            Err(_) => true,
        });
    }
}

#[cfg(test)]
mod proportional_thinking_tests {
    use super::*;
    #[test]
    fn levels_scale_with_ordinary_generation_and_accept_medium() {
        for (name, percent, budget) in [("medium",20,6000),("high",30,9000),("max",50,15000),("xhigh",50,15000)] {
            let choice: ToolThinkingChoice=serde_json::from_value(json!(name)).unwrap();
            assert_eq!(choice.share_percent(),percent);
            assert_eq!(choice.shared_budget(30000),budget);
            assert_eq!(choice.shared_budget(0),0);
            assert!(choice.shared_budget(u32::MAX)<u32::MAX);
        }
    }
    #[test]
    fn fresh_medium_metadata_and_all_frozen_schema_versions_round_trip() {
        let native=ToolDefinition{name:"example".into(),description:"test".into(),input_schema:json!({"type":"object","properties":{},"additionalProperties":false})};
        let fresh=with_thinking_metadata(std::slice::from_ref(&native)).unwrap();
        assert!(fresh[0].input_schema["properties"]["thinking"]["enum"].as_array().unwrap().contains(&json!("medium")));
        for version in 0..=5 {
            let frozen=metadata_definitions(std::slice::from_ref(&native),version).unwrap();
            assert_eq!(without_thinking_metadata_definitions(&frozen).unwrap(),vec![native.clone()]);
        }
    }
}
