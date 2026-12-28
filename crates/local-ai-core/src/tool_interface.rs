//! Versioned model-facing tool families. Native contracts remain authoritative.

use crate::{ToolCallProposal, ToolDefinition, ToolSchemaLimits, ToolSchemaValidator};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[path = "tool_thinking.rs"]
mod thinking_metadata;
pub use thinking_metadata::{has_thinking_metadata,with_thinking_metadata, without_thinking_metadata_definitions,
    without_thinking_metadata, is_draft_editor_text_call, ToolThinkingChoice, ToolThinkingPolicy,
    ToolThinkingAllocation, ThinkingShares, tool_thinking_choice, project_thinking_response, is_thinking_metadata_field};

pub const NAMES: [&str; 13] = [
    "file",
    "project",
    "terminal",
    "browser",
    "research",
    "catalog",
    "checklist",
    "problems",
    "plan",
    "goal",
    "artifact",
    "document",
    "credential",
];

/// Native name, public family, public action, optional branch discriminator.
const ROUTES: &[(&str, &str, &str, &str, &str)] = &[
    ("file.list", "file", "list", "", ""),
    ("file.read", "file", "read", "", ""),
    ("file.write", "file", "write", "", ""),
    ("file.patch", "file", "patch", "", ""),
    ("project.explore", "project", "explore", "repeat", "false"),
    ("project.context", "project", "explore", "repeat", "true"),
    ("project.map", "project", "map", "", ""),
    ("project.navigate", "project", "navigate", "", ""),
    ("project.search", "project", "search", "", ""),
    ("project.instructions", "project", "instructions", "", ""),
    (
        "terminal.session.start",
        "terminal",
        "start",
        "background",
        "false",
    ),
    (
        "terminal.session.observe",
        "terminal",
        "observe",
        "background",
        "false",
    ),
    (
        "terminal.session.cancel",
        "terminal",
        "cancel",
        "background",
        "false",
    ),
    ("terminal.session.write", "terminal", "write", "", ""),
    ("terminal.session.resize", "terminal", "resize", "", ""),
    (
        "process.job.start",
        "terminal",
        "start",
        "background",
        "true",
    ),
    (
        "process.job.status",
        "terminal",
        "observe",
        "background",
        "true",
    ),
    (
        "process.job.cancel",
        "terminal",
        "cancel",
        "background",
        "true",
    ),
    ("browser.session.start", "browser", "start", "", ""),
    ("browser.session.close", "browser", "close", "", ""),
    ("browser.navigate", "browser", "navigate", "", ""),
    ("browser.click", "browser", "click", "", ""),
    ("browser.capture", "browser", "capture", "", ""),
    ("browser.action", "browser", "interact", "", ""),
    ("research.select", "research", "select", "", ""),
    ("catalog.auto_search", "catalog", "search", "mode", "auto"),
    ("catalog.search", "catalog", "search", "mode", "manual"),
    ("catalog.load", "catalog", "load", "", ""),
    ("plan.read", "plan", "read", "", ""),
    ("goal.create", "goal", "create", "", ""),
    ("goal.status", "goal", "status", "", ""),
    ("goal.update", "goal", "update", "", ""),
    ("goal.resume_after", "goal", "resume_after", "", ""),
    ("goal.pause", "goal", "pause", "", ""),
    ("goal.resume", "goal", "resume", "", ""),
    ("goal.finish", "goal", "finish", "", ""),
    ("goal.cancel", "goal", "cancel", "", ""),
    ("plan.set", "plan", "set", "", ""),
    ("plan.update", "plan", "update", "", ""),
    ("strategy.set", "plan", "stages_set", "", ""),
    ("strategy.advance", "plan", "stages_advance", "", ""),
    ("artifact.download", "artifact", "download", "", ""),
    ("artifact.import", "artifact", "import", "", ""),
    (
        "mcp.libreoffice.document_2ecreate",
        "document",
        "create",
        "",
        "",
    ),
    (
        "mcp.libreoffice.presentation_2ecreate",
        "document",
        "presentation",
        "",
        "",
    ),
    (
        "mcp.libreoffice.artifact_2erender",
        "document",
        "render",
        "",
        "",
    ),
    ("credential.generate", "credential", "generate", "", ""),
    ("credential.list", "credential", "list", "", ""),
    ("credential.revoke", "credential", "revoke", "", ""),
    (
        "credential.handle.issue",
        "credential",
        "issue_handle",
        "",
        "",
    ),
    (
        "credential.handle.revoke",
        "credential",
        "revoke_handle",
        "",
        "",
    ),
];

#[must_use]
pub fn route(native: &str) -> Option<(&'static str, &'static str)> {
    ROUTES.iter().find(|r| r.0 == native).map(|r| (r.1, r.2))
}

fn discriminator(raw: &str) -> Value {
    match raw {
        "true" => Value::Bool(true),
        "false" => Value::Bool(false),
        _ => Value::String(raw.into()),
    }
}

pub(crate) fn schema_is_operation(native: &str, branch: &Value) -> bool {
    ROUTES.iter().find(|route|route.0 == native).is_some_and(|route| {
        branch.pointer("/properties/action/const").and_then(Value::as_str) == Some(route.2)
            && (route.3.is_empty() || branch["properties"][route.3]["const"] == discriminator(route.4))
    })
}

fn inline(schema: &Value, root: &Value, depth: usize) -> Result<Value, String> {
    if depth > 48 {
        return Err("recursive tool schema exceeds interface limits".into());
    }
    match schema {
        Value::Object(obj) => {
            if let Some(reference) = obj.get("$ref").and_then(Value::as_str) {
                let pointer = reference
                    .strip_prefix('#')
                    .ok_or("external tool schema reference")?;
                let target = root
                    .pointer(pointer)
                    .ok_or("unresolved tool schema reference")?;
                let mut value = inline(target, root, depth + 1)?;
                if let Some(properties) = value.as_object_mut() {
                    for (k, v) in obj {
                        if k != "$ref" {
                            properties.insert(k.clone(), inline(v, root, depth + 1)?);
                        }
                    }
                }
                return Ok(value);
            }
            let mut result = Map::new();
            for (k, v) in obj {
                    if matches!(k.as_str(), "properties" | "patternProperties" | "dependentSchemas") {
                        // These are maps of user field names, not schema keyword
                        // objects. A property named title must never disappear.
                        let mapped=v.as_object().map(|fields|fields.iter()
                            .map(|(name,schema)|Ok((name.clone(),inline(schema,root,depth+1)?)))
                            .collect::<Result<Map<_,_>,String>>()).transpose()?;
                        result.insert(k.clone(),mapped.map_or_else(||v.clone(),Value::Object));
                    } else if matches!(k.as_str(), "const" | "enum" | "default" | "examples") {
                        // Literal data may itself contain title, $ref, or other
                        // schema-looking keys. Preserve its exact meaning.
                        result.insert(k.clone(),v.clone());
                    } else if !matches!(k.as_str(), "$defs" | "definitions" | "$schema" | "title") {
                        result.insert(k.clone(), inline(v, root, depth + 1)?);
                    }
            }
            Ok(Value::Object(result))
        }
        Value::Array(items) => items
            .iter()
            .map(|x| inline(x, root, depth + 1))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        _ => Ok(schema.clone()),
    }
}

/// Project only currently available operations. Nothing becomes callable just
/// because another operation in the same family is loaded.
#[allow(clippy::too_many_lines)]
pub fn project(definitions: &[ToolDefinition]) -> Result<Vec<ToolDefinition>, String> {
    let mut families: BTreeMap<String, (Vec<Value>, Vec<String>)> = BTreeMap::new();
    let mut direct = Vec::new();
    for source in definitions {
        let definition = crate::tool_host_guidance::present(source, crate::tool_host_guidance::ExecutionHost::current());
        if definition.name == "file.edit"
            || definition.name == "file.replace"
            || definition.name == "process.run"
            || definition.name.starts_with("draft.")
            || definition.name.starts_with("workspace.candidate.")
        {
            continue;
        }
        let Some(r) = ROUTES.iter().find(|r| r.0 == definition.name) else {
            let mut definition = definition.clone();
            definition.description = instructions(&definition.description);
            // Execution-host registrations already describe their accepted
            // shell/argv forms. A shared facade must not append Linux-only
            // instructions to a Windows command-string contract.
            definition.input_schema = present_schema(&definition.input_schema);
            direct.push(definition);
            continue;
        };
        let schema = present_schema(&inline(
            &definition.input_schema,
            &definition.input_schema,
            0,
        )?);
        for alternative in object_alternatives(&schema, 0)? {
            let mut branch = alternative
                .as_object()
                .cloned()
                .ok_or("tool branch must be an object schema")?;
            let mut properties = branch
                .remove("properties")
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default();
            if properties.contains_key("action") {
                let p = properties.remove("action").unwrap();
                properties.insert("interaction".into(), p);
            }
            if r.1 == "terminal" && r.2 == "start"
                && properties.get("process").and_then(|p|p.get("properties"))
                    .and_then(|p|p.get("program")).is_some()
            {
                let mut shells = vec![json!("auto")];
                if let Some(programs) = properties
                    .get("process")
                    .and_then(|p| p.get("properties"))
                    .and_then(|p| p.get("program"))
                    .and_then(|p| p.get("enum"))
                    .and_then(Value::as_array)
                {
                    for program in programs.iter().filter_map(Value::as_str) {
                        let basename = program
                            .rsplit(['/', '\\'])
                            .next()
                            .unwrap_or(program)
                            .trim_end_matches(".exe");
                        if matches!(basename, "bash" | "powershell" | "pwsh" | "cmd")
                            && !shells.contains(&json!(basename))
                        {
                            shells.push(json!(basename));
                        }
                    }
                }
                properties.insert("shell".into(), json!({"type":"string", "enum":shells, "description":"Optional shell selection; must match process.program. auto keeps the supplied executable. Only installed bindings are offered."}));
            }
            let mut required = branch
                .remove("required")
                .and_then(|v| v.as_array().cloned())
                .unwrap_or_default();
            for key in &mut required {
                if key == "action" {
                    *key = json!("interaction");
                }
            }
            properties.insert("action".into(), json!({"type":"string","const":r.2}));
            required.push(json!("action"));
            if !r.3.is_empty() {
                properties.insert(r.3.into(), json!({"const":discriminator(r.4)}));
                if !matches!(r.4, "false" | "auto") {
                    required.push(json!(r.3));
                }
            }
            // Native empty-object branches count no fields. The facade adds
            // action/discriminator fields without changing native validation.
            for count in ["minProperties", "maxProperties"] {
                if let Some(n) = branch.get(count).and_then(Value::as_u64) {
                    branch.insert(
                        count.into(),
                        json!(
                            n + 1
                                + u64::from(
                                    !r.3.is_empty()
                                        && (count == "maxProperties"
                                            || !matches!(r.4, "false" | "auto"))
                                )
                                + u64::from(
                                    count == "maxProperties" && properties.contains_key("shell")
                                )
                        ),
                    );
                }
            }
            branch.insert("type".into(), json!("object"));
            branch.insert("additionalProperties".into(), json!(false));
            branch.insert("properties".into(), Value::Object(properties));
            branch.insert("required".into(), Value::Array(required));
            let entry = families.entry(r.1.into()).or_default();
            entry.0.push(Value::Object(branch));
            let description = format!(
                "{}: {}",
                label(&definition.name),
                instructions(&definition.description)
            );
            if !entry.1.contains(&description) {
                entry.1.push(description);
            }
        }
    }
    for (name, (branches, descriptions)) in families {
        let hint = match name.as_str() {
            "catalog" => "Search defaults to mode=auto; mode=manual bypasses the helper. ",
            "project" => {
                "explore advances through unread sources; repeat=true deliberately rereads targeted context. "
            }
            "terminal" => {
                "background=true uses an independently tracked job; otherwise use an interactive session. "
            }
            _ => "",
        };
        direct.push(ToolDefinition {
            name: name.clone(),
            description: format!(
                "{hint}{} Loaded actions:\n{}",
                family_description(&name),
                descriptions.join("\n")
            ),
            input_schema: json!({"oneOf":branches}),
        });
    }
    direct.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(direct)
}

/// Flatten root object unions before adding the family discriminator. Nested
/// unions must receive `action` in each closed object, or their original
/// additionalProperties=false rejects an otherwise valid family call.
fn object_alternatives(schema: &Value, depth: usize) -> Result<Vec<Value>, String> {
    if depth > 48 {
        return Err("nested object union exceeds interface limits".into());
    }
    let mut base = schema
        .as_object()
        .cloned()
        .ok_or("tool schema must be an object")?;
    let alternatives = base.remove("oneOf").or_else(|| base.remove("anyOf"));
    let Some(alternatives) = alternatives else {
        return Ok(vec![schema.clone()]);
    };
    let alternatives = alternatives
        .as_array()
        .ok_or("tool union must contain an array")?;
    let mut result = Vec::new();
    for alternative in alternatives {
        let mut branch = alternative
            .as_object()
            .cloned()
            .ok_or("tool branch must be an object schema")?;
        // Keep the accepted shared-property/refinement behavior for file.patch
        // and other unions, now recursively applied to nested object branches.
        for (key, value) in &base {
            match key.as_str() {
                "properties" => {
                    let mut shared = value.as_object().cloned().unwrap_or_default();
                    if let Some(specific) = branch.get(key).and_then(Value::as_object) {
                        shared.extend(specific.clone());
                    }
                    branch.insert(key.clone(), Value::Object(shared));
                }
                "required" => {
                    let mut shared = value.as_array().cloned().unwrap_or_default();
                    if let Some(specific) = branch.get(key).and_then(Value::as_array) {
                        for item in specific {
                            if !shared.contains(item) {
                                shared.push(item.clone());
                            }
                        }
                    }
                    branch.insert(key.clone(), Value::Array(shared));
                }
                _ => {
                    branch.entry(key.clone()).or_insert_with(|| value.clone());
                }
            }
        }
        result.extend(object_alternatives(&Value::Object(branch), depth + 1)?);
    }
    Ok(result)
}

/// Present an exact native call as a family call (used for retained named
/// constraints). This is the inverse of expand, with no runtime guessing.
#[must_use]
pub fn expose(call: &ToolCallProposal) -> Option<ToolCallProposal> {
    let route = ROUTES.iter().find(|route| route.0 == call.name)?;
    let mut arguments = call.arguments.as_object()?.clone();
    if let Some(value) = arguments.remove("action") {
        arguments.insert("interaction".into(), value);
    }
    arguments.insert("action".into(), json!(route.2));
    if !route.3.is_empty() && !matches!(route.4, "false" | "auto") {
        arguments.insert(route.3.into(), discriminator(route.4));
    }
    Some(ToolCallProposal {
        call_id: call.call_id,
        name: route.1.into(),
        arguments: Value::Object(arguments),
    })
}

/// Accept the common action spelling at ingress. Keep persisted proposals and
/// the model-visible skill schema in their original representation.
pub fn canonical_skill_call(call: &ToolCallProposal) -> Result<Option<ToolCallProposal>, String> {
    if call.name != "skill" || call.arguments.get("action").is_none() {
        return Ok(None);
    }
    if call.arguments.get("operation").is_some() {
        return Err("skill accepts either operation or action; supply one selector".into());
    }
    let mut canonical = call.clone();
    let fields = canonical.arguments.as_object_mut().expect("action belongs to an object");
    let selector = fields.remove("action").expect("action present");
    fields.insert("operation".into(), selector);
    Ok(Some(canonical))
}

/// Expand a public action without executing it or changing its call identity.
/// Native schemas and scope must still validate the expanded arguments.
pub fn expand(call: &ToolCallProposal) -> Result<Option<ToolCallProposal>, String> {
    let alias = canonical_skill_call(call)?;
    let call = alias.as_ref().unwrap_or(call);
    let plain=without_thinking_metadata(call)?;
    if !ROUTES.iter().any(|r| r.1 == call.name) {
        return Ok(plain.or(alias));
    }
    let call=plain.as_ref().unwrap_or(call);
    let mut args = call
        .arguments
        .as_object()
        .cloned()
        .ok_or("tool arguments must be an object")?;
    let action = args
        .remove("action")
        .and_then(|x| x.as_str().map(str::to_owned))
        .ok_or("action is required")?;
    let candidates = ROUTES
        .iter()
        .filter(|r| r.1 == call.name && r.2 == action)
        .collect::<Vec<_>>();
    let r =
        candidates
            .into_iter()
            .find(|r| {
                r.3.is_empty()
                    || args.get(r.3).cloned().unwrap_or_else(|| {
                        discriminator(if r.3 == "mode" { "auto" } else { "false" })
                    }) == discriminator(r.4)
            })
            .ok_or("unknown action or mode")?;
    if !r.3.is_empty() {
        args.remove(r.3);
    }
    if r.1 == "terminal"
        && matches!(r.2, "start")
        && let Some(shell) = args.remove("shell")
    {
        let shell = shell.as_str().ok_or("shell must be a string")?;
        if shell != "auto" {
            let program = args
                .get("process")
                .and_then(|p| p.get("program"))
                .and_then(Value::as_str)
                .ok_or("process.program is required")?;
            let basename = program
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(program)
                .trim_end_matches(".exe");
            if basename != shell {
                return Err("shell must match the available process.program".into());
            }
        }
    }
    if let Some(value) = args.remove("interaction") {
        args.insert("action".into(), value);
    }
    Ok(Some(ToolCallProposal {
        call_id: call.call_id,
        name: r.0.into(),
        arguments: Value::Object(args),
    }))
}

/// Decode against one exact current interface without executing an action.
/// Loaded and automatically loaded tools use this same deterministic path.
pub fn decode_call(tool: &ToolDefinition, raw: &ToolCallProposal) -> Result<ToolCallProposal, String> {
    let alias = canonical_skill_call(raw)?;
    let canonical = alias.as_ref().unwrap_or(raw);
    let recovered = crate::tool_syntax_recovery::recover(tool, canonical);
    let input = recovered.as_ref().map_or(canonical, |value| &value.call);
    let bound = if crate::tool_owned_state::is_bound(tool) {
        crate::tool_owned_state::decode(tool, input)?
    } else if crate::tool_numbered::is_numbered(tool) {
        crate::tool_numbered::decode(tool, input)?
    } else {
        expand(input)?.unwrap_or_else(|| input.clone())
    };
    if !validate_binding(std::slice::from_ref(tool), raw, &bound) {
        return Err(format!("Arguments do not match the current {} interface", tool.name));
    }
    Ok(bound)
}

/// The native interface options frozen in a model turn's settings. Unknown
/// settings belong to generation/context preparation and are not interpreted.
#[derive(Clone, Debug, Default, serde::Deserialize, serde::Serialize)]
pub struct NativeToolDecodeContext {
    #[serde(default)]
    pub auto_thinking: bool,
    #[serde(default)]
    pub numbered_arguments: bool,
    #[serde(default)]
    pub readable_arguments: bool,
    #[serde(default)]
    pub tool_interface_v2: bool,
    #[serde(default)]
    pub owned_tool_state: Option<crate::tool_owned_state::OwnedToolState>,
}

impl NativeToolDecodeContext {
    /// Rebuild the same native interface as ordinary request preparation.
    /// Grouped facades cannot late-load an undeclared native operation.
    pub fn project(&self, source: &ToolDefinition) -> Result<ToolDefinition, String> {
        if self.tool_interface_v2 && !self.readable_arguments && !self.numbered_arguments {
            return Err("Automatic native loading requires a native tool interface".into());
        }
        let mut tools = vec![source.clone()];
        if self.auto_thinking { tools = with_thinking_metadata(&tools)?; }
        if let Some(state) = &self.owned_tool_state {
            tools = crate::tool_owned_state::project(&tools, state)?;
        }
        if self.numbered_arguments { tools = crate::tool_numbered::project(&tools)?; }
        if tools.len() != 1 || tools[0].name != source.name {
            return Err("Native tool is unavailable in the frozen turn state".into());
        }
        Ok(tools.remove(0))
    }
}

#[must_use]
pub fn validate_binding(
    request_tools: &[ToolDefinition],
    raw: &ToolCallProposal,
    bound: &ToolCallProposal,
) -> bool {
    let Ok(alias) = canonical_skill_call(raw) else { return false; };
    let raw = alias.as_ref().unwrap_or(raw);
    let recovery = request_tools.iter().find(|tool| tool.name == raw.name)
        .and_then(|tool| crate::tool_syntax_recovery::recover(tool, raw));
    let raw = recovery.as_ref().map_or(raw, |recovered| &recovered.call);
    if let Some(tool) = request_tools.iter().find(|tool| tool.name == raw.name && crate::tool_owned_state::is_bound(tool)) {
        return crate::tool_owned_state::decode(tool, raw).is_ok_and(|decoded| decoded == *bound);
    }
    if let Some(tool) = request_tools.iter().find(|tool| tool.name == raw.name && crate::tool_numbered::is_numbered(tool)) {
        return crate::tool_numbered::decode(tool, raw).is_ok_and(|decoded| decoded == *bound);
    }
    // A native call can already be canonical. Accept that identity only when
    // expansion is a genuine no-op; metadata and grouped facades must still
    // undergo their exact transformation. Full schema validation remains below.
    (binding_matches(raw, bound) || raw == bound && matches!(expand(raw), Ok(None)))
        && request_tools
            .iter()
            .find(|tool| tool.name == raw.name)
            .is_some_and(|tool| {
                if raw.arguments.as_object().is_some_and(|a| a.keys().any(|k| is_thinking_metadata_field(k))) && !has_thinking_metadata(tool) {return false;}
                ToolSchemaValidator::compile(&tool.input_schema, ToolSchemaLimits::default())
                    .is_ok_and(|validator| validator.validate(&raw.arguments).is_ok())
            })
}

/// Diagnostic only: report fields required by every branch consistent with the
/// supplied const discriminators. Never guess an operation or repair a call.
#[must_use]
pub fn missing_binding_arguments(
    request_tools: &[ToolDefinition],
    raw: &ToolCallProposal,
) -> Vec<String> {
    let Some(arguments) = raw.arguments.as_object() else {
        return Vec::new();
    };
    let Some(tool) = request_tools.iter().find(|tool| tool.name == raw.name) else {
        return Vec::new();
    };
    let schema = &tool.input_schema;
    let branches = schema
        .get("oneOf")
        .and_then(Value::as_array)
        .map_or_else(|| vec![schema], |items| items.iter().collect());
    let mut common: Option<BTreeSet<&str>> = None;
    for branch in branches {
        let compatible = branch
            .get("properties")
            .and_then(Value::as_object)
            .is_none_or(|properties| {
                properties.iter().all(|(key, property)| {
                    property.get("const").is_none_or(|expected| {
                        arguments.get(key).is_none_or(|actual| actual == expected)
                    }) && property.get("enum").and_then(Value::as_array).is_none_or(|options| {
                        arguments.get(key).is_none_or(|actual| options.contains(actual))
                    })
                })
            });
        if !compatible {
            continue;
        }
        let required = [schema, branch]
            .into_iter()
            .filter_map(|value| value.get("required").and_then(Value::as_array))
            .flatten()
            .filter_map(Value::as_str)
            .collect::<BTreeSet<_>>();
        common = Some(common.map_or_else(
            || required.clone(),
            |previous| previous.intersection(&required).copied().collect(),
        ));
    }
    common
        .unwrap_or_default()
        .into_iter()
        .filter(|name| !arguments.contains_key(*name) && name.len() <= 80)
        .take(8)
        .map(str::to_owned)
        .collect()
}

#[must_use]
pub fn binding_matches(raw: &ToolCallProposal, bound: &ToolCallProposal) -> bool {
    expand(raw).is_ok_and(|value| value.as_ref() == Some(bound))
}

/// Rewrite model-visible labels, preserving explicit native identity for load
/// and audits. Runtime routing continues to use the original result.
#[must_use]
pub fn present(value: &Value) -> Value {
    present_value(value, false)
}

#[allow(clippy::too_many_lines)]
fn present_value(value: &Value, context: bool) -> Value {
    match value {
        Value::Object(object) => {
            let semantic =
                context && object.contains_key("findings") && object.contains_key("next_action");
            let block =
                context && object.contains_key("fidelity") && object.contains_key("block_id");
            let mut result = object
                .iter()
                .map(|(k, v)| {
                    let projected = if matches!(
                        k.as_str(),
                        "arguments"
                            | "native_name"
                            | "text"
                            | "owner_changes"
                            | "main_model_text"
                            | "main_model_interpretation"
                            | "relevant_output"
                            | "output_json"
                    ) {
                        v.clone()
                    } else if matches!(
                        k.as_str(),
                        "allowed_actions"
                            | "direct_actions"
                            | "selected_tools"
                            | "preferred_tools"
                            | "activated_tools"
                            | "already_active_tools"
                            | "deferred_tools"
                            | "evicted_tools"
                            | "applies_to"
                    ) {
                        if let Some(names) = v.as_array() {
                            Value::Array(
                                names
                                    .iter()
                                    .map(|name| {
                                        name.as_str()
                                            .map_or_else(|| present_value(name, context), reference)
                                    })
                                    .collect(),
                            )
                        } else {
                            present_value(v, context)
                        }
                    } else if semantic
                        && matches!(
                            k.as_str(),
                            "findings" | "decisions" | "uncertainties" | "next_action"
                        )
                    {
                        v.as_str()
                            .map_or_else(|| v.clone(), |text| json!(instructions(text)))
                    } else if k == "content"
                        && block
                        && object.get("fidelity").and_then(Value::as_str) == Some("derived")
                    {
                        v.as_str()
                            .map_or_else(|| v.clone(), |text| json!(present_semantic_text(text)))
                    } else if k == "previous_understanding" && context && v.is_string() {
                        v.as_str()
                            .and_then(|text| serde_json::from_str::<Value>(text).ok())
                            .filter(|value| {
                                value.get("findings").is_some()
                                    && value.get("next_action").is_some()
                            })
                            .map_or_else(
                                || v.clone(),
                                |nested| json!(present_value(&nested, context).to_string()),
                            )
                    } else if matches!(
                        k.as_str(),
                        "instruction"
                            | "tool_routing"
                            | "plan_control"
                            | "feedback"
                            | "description"
                            | "summary"
                    ) {
                        v.as_str().map_or_else(
                            || present_value(v, context),
                            |text| json!(instructions(text)),
                        )
                    } else if k == "retained_continuation"
                        || (k == "content"
                            && context
                            && object.contains_key("message_id")
                            && object.get("role").and_then(Value::as_str) == Some("tool"))
                    {
                        v.as_str()
                            .and_then(|text| serde_json::from_str::<Value>(text).ok())
                            .filter(is_platform_context)
                            .map_or_else(
                                || v.clone(),
                                |nested| json!(present_value(&nested, context).to_string()),
                            )
                    } else if k == "input_schema" {
                        present_schema(v)
                    } else {
                        present_value(v, context)
                    };
                    (k.clone(), projected)
                })
                .collect::<Map<_, _>>();
            if let Some(native) = object
                .get("name")
                .and_then(Value::as_str)
                .or_else(|| object.get("tool").and_then(Value::as_str))
                .or_else(|| object.get("tool_name").and_then(Value::as_str))
                && let Some((family, action)) = route(native)
            {
                let key = if object.contains_key("name") {
                    "name"
                } else if object.contains_key("tool") {
                    "tool"
                } else {
                    "tool_name"
                };
                result.insert(key.into(), json!(family));
                result.insert("action".into(), json!(action));
                result.insert("native_name".into(), json!(native));
                if let Some(r) = ROUTES.iter().find(|r| r.0 == native) {
                    if !r.3.is_empty() {
                        result.insert(r.3.into(), discriminator(r.4));
                    }
                    if let Some(arguments) = object.get("arguments").and_then(Value::as_object) {
                        let mut arguments = arguments.clone();
                        if let Some(interaction) = arguments.remove("action") {
                            arguments.insert("interaction".into(), interaction);
                        }
                        arguments.insert("action".into(), json!(action));
                        if !r.3.is_empty() {
                            arguments.insert(r.3.into(), discriminator(r.4));
                        }
                        result.insert("arguments".into(), Value::Object(arguments));
                    }
                }
                if let Some(schema) = object.get("input_schema")
                    && let Ok(definitions) = project(&[ToolDefinition {
                        name: native.into(),
                        description: String::new(),
                        input_schema: schema.clone(),
                    }])
                    && let Some(definition) = definitions.first()
                {
                    result.insert("input_schema".into(), definition.input_schema.clone());
                }
            }
            Value::Object(result)
        }
        Value::Array(array) => Value::Array(
            array
                .iter()
                .map(|value| present_value(value, context))
                .collect(),
        ),
        _ => value.clone(),
    }
}

/// A reference describes an operation; its native name remains usable by load.
#[must_use]
pub fn reference(native: &str) -> Value {
    let Some(r) = ROUTES.iter().find(|r| r.0 == native) else {
        return json!(native);
    };
    let mut value = json!({"name":r.1,"action":r.2,"native_name":native});
    if !r.3.is_empty() {
        value[r.3] = discriminator(r.4);
    }
    value
}

fn present_schema(value: &Value) -> Value {
    match value {
        Value::Object(object) => Value::Object(
            object
                .iter()
                .map(|(key, value)| {
                    let value = if key == "description" {
                        value
                            .as_str()
                            .map_or_else(|| value.clone(), |text| json!(instructions(text)))
                    } else if matches!(key.as_str(), "const" | "enum" | "default" | "examples") {
                        value.clone()
                    } else {
                        present_schema(value)
                    };
                    (key.clone(), value)
                })
                .collect(),
        ),
        Value::Array(values) => Value::Array(values.iter().map(present_schema).collect()),
        _ => value.clone(),
    }
}

/// Project serialized platform context and semantic memory. Source bodies stay
/// intact and calls get lossless family wrappers; original records are retained.
#[must_use]
pub fn present_context(value: &Value) -> Value {
    present_value(value, true)
}

fn is_platform_context(value: &Value) -> bool {
    value
        .get("kind")
        .and_then(Value::as_str)
        .is_some_and(|kind| {
            matches!(
                kind,
                "model_action_outcome" | "semantic_episode_checkpoint_v1" | "controller_result"
            )
        })
        || value.get("model_proposal").is_some()
        || value.get("work_capsule").is_some()
        || value.get("disposition").is_some()
        || value.get("controller_exchange").is_some()
        || value.get("automatic_tool_discovery").is_some()
}

fn present_semantic_text(text: &str) -> String {
    for prefix in [
        "AI_UNDERSTANDING_V1\n",
        "AI_UNDERSTANDING_V1 ",
        "AI_UNDERSTANDING_V1:",
    ] {
        if let Some(body) = text.strip_prefix(prefix)
            && let Ok(value) = serde_json::from_str::<Value>(body)
        {
            return format!("{prefix}{}", present_context(&value));
        }
    }
    // Deterministic summaries contain exact previews and archives. Retain them
    // byte for byte rather than treating embedded source as tool guidance.
    text.into()
}

fn instructions(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    let mut routes = ROUTES.iter().collect::<Vec<_>>();
    routes.sort_by_key(|route| std::cmp::Reverse(route.0.len()));
    let mut cursor = 0;
    let mut fenced = false;
    while cursor < text.len() {
        let tail = &text[cursor..];
        if tail.starts_with("```") {
            fenced = !fenced;
            result.push_str("```");
            cursor += 3;
            continue;
        }
        if !fenced && tail.starts_with("process.run")
            && !text[..cursor].chars().next_back().is_some_and(tool_name_part)
            && !tool_name_suffix(&tail["process.run".len()..])
        {
            result.push_str("process.job(action=run)");
            cursor += "process.run".len();
            continue;
        }
        if !fenced
            && let Some(route) = routes.iter().find(|route| {
                tail.starts_with(route.0)
                    && !text[..cursor]
                        .chars()
                        .next_back()
                        .is_some_and(tool_name_part)
                    && !tool_name_suffix(&tail[route.0.len()..])
            })
        {
            result.push_str(&label(route.0));
            cursor += route.0.len();
        } else {
            let character = tail.chars().next().expect("nonempty UTF-8 tail");
            result.push(character);
            cursor += character.len_utf8();
        }
    }
    result
}

fn tool_name_part(character: char) -> bool {
    character.is_alphanumeric() || matches!(character, '_' | '.' | '/' | '\\')
}

fn tool_name_suffix(tail: &str) -> bool {
    let mut characters = tail.chars();
    match characters.next() {
        Some('.') => characters.next().is_some_and(tool_name_part),
        Some(character) => tool_name_part(character),
        None => false,
    }
}

fn family_description(name: &str) -> &'static str {
    match name {
        "file" => "Project files: reads detect UTF-8 or BOM-marked UTF-16; writes use UTF-8. Only loaded actions are callable.",
        "project" => "Find and understand project sources. Results report coverage and omissions.",
        "terminal" => {
            "Use interactive sessions or background jobs. Keep the returned session/job identity for later actions."
        }
        "browser" => {
            "Use browser sessions. Act on element references from the returned page snapshot."
        }
        "research" => {
            "Select bounded evidence-backed research using the configured research worker."
        }
        "catalog" => "Discover and load existing tools. Only loaded actions are callable.",
        "plan" => {
            "Read, set or update recommended planning stages and execution steps. Planning is optional; progress records do not verify work or determine task completion."
        }
        "goal" => "Manage the current durable objective. Existing plans, tools and owner permissions apply.",
        "artifact" => {
            "Download or import an authorized artifact using its exact retained identity and integrity metadata."
        }
        "document" => {
            "Create documents or presentations and render retained office artifacts with the installed adapter."
        }
        "credential" => {
            "Manage task credentials and scoped revocable handles. Secret bytes remain in the vault; ordinary results expose metadata only."
        }
        _ => "",
    }
}

/// Render a native identifier as a call instruction, never as a new capability.
#[must_use]
pub fn label(native: &str) -> String {
    ROUTES.iter().find(|r| r.0 == native).map_or_else(
        || native.into(),
        |r| {
            if r.3.is_empty() {
                format!("{}(action={})", r.1, r.2)
            } else {
                format!("{}(action={},{}={})", r.1, r.2, r.3, r.4)
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MessageId;

    #[test]
    fn document_projection_preserves_required_title_fields_and_literal_objects() {
        let source=definition("mcp.libreoffice.document_2ecreate",json!({
            "title":"Schema annotation","type":"object","additionalProperties":false,
            "properties":{
                "theme":{"type":"object","additionalProperties":false,
                    "properties":{"title":{"type":"string"}},"required":["title"]},
                "payload":{"const":{"title":"literal value"}}
            },"required":["theme","payload"]
        }));
        let public=project(std::slice::from_ref(&source)).unwrap();
        let raw=call("document",json!({"action":"create","theme":{"title":"#112233"},
            "payload":{"title":"literal value"}}));
        let validator=ToolSchemaValidator::compile(&public[0].input_schema,ToolSchemaLimits::default()).unwrap();
        assert!(validator.validate(&raw.arguments).is_ok(),"valid native input became invalid after projection: {}",public[0].input_schema);
        assert_eq!(public[0].input_schema["oneOf"][0]["properties"]["theme"]["properties"]["title"]["type"],"string");
    }

    fn definition(name: &str, schema: Value) -> ToolDefinition {
        ToolDefinition {
            name: name.into(),
            description: name.into(),
            input_schema: schema,
        }
    }
    fn call(name: &str, arguments: Value) -> ToolCallProposal {
        ToolCallProposal {
            call_id: MessageId::new(),
            name: name.into(),
            arguments,
        }
    }
    #[test]
    fn closed_empty_branches_and_discriminators_validate() {
        let empty = json!({"type":"object", "additionalProperties":false, "maxProperties":0});
        let defs = vec![
            definition("catalog.search", empty.clone()),
            definition("catalog.auto_search", empty.clone()),
            definition("plan.read", empty),
        ];
        let projected = project(&defs).unwrap();
        for args in [
            json!({"action":"search"}),
            json!({"action":"search","mode":"auto"}),
            json!({"action":"search","mode":"manual"}),
        ] {
            let raw = call("catalog", args);
            let bound = expand(&raw).unwrap().unwrap();
            assert!(validate_binding(&projected, &raw, &bound));
        }
        let raw = call("plan", json!({"action":"read"}));
        assert!(validate_binding(
            &projected,
            &raw,
            &expand(&raw).unwrap().unwrap()
        ));
        assert!(expand(&call("catalog", json!({"action":"search","mode":"wrong"}))).is_err());
    }
    #[test]
    fn unavailable_actions_tampering_and_retired_names_are_rejected() {
        let defs = vec![
            definition(
                "file.read",
                json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}),
            ),
            definition("file.edit", json!({"type":"object"})),
        ];
        let projected = project(&defs).unwrap();
        assert_eq!(projected.len(), 1);
        let raw = call("file", json!({"action":"read","path":"x.py"}));
        let mut bound = expand(&raw).unwrap().unwrap();
        assert_eq!(bound.call_id, raw.call_id);
        assert!(validate_binding(&projected, &raw, &bound));
        bound.arguments["path"] = json!("other.py");
        assert!(!validate_binding(&projected, &raw, &bound));
        let write = call(
            "file",
            json!({"action":"write","operation":"new","files":[]}),
        );
        assert!(!validate_binding(
            &projected,
            &write,
            &expand(&write).unwrap().unwrap()
        ));
    }
    #[test]
    fn references_stay_local_and_do_not_collide() {
        let schema = json!({"$defs":{"Args":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}},"$ref":"#/$defs/Args"});
        let projected = project(&[definition("file.read", schema)]).unwrap();
        assert!(!projected[0].input_schema.to_string().contains("$ref"));
        let raw = call("file", json!({"action":"read","path":"foo"}));
        assert!(validate_binding(
            &projected,
            &raw,
            &expand(&raw).unwrap().unwrap()
        ));
        assert!(
            project(&[definition(
                "file.read",
                json!({"$ref":"https://example.org/args"})
            )])
            .is_err()
        );
    }
    #[test]
    fn terminal_mode_and_shell_keep_native_process_identity() {
        let schema = json!({"type":"object","properties":{"process":{"type":"object","properties":{"program":{"enum":["/bin/bash"]}},"required":["program"],"additionalProperties":false}},"required":["process"],"additionalProperties":false});
        let defs = project(&[
            definition("terminal.session.start", schema.clone()),
            definition("process.job.start", schema),
        ])
        .unwrap();
        let raw = call(
            "terminal",
            json!({"action":"start","background":true,"shell":"bash","process":{"program":"/bin/bash"}}),
        );
        let bound = expand(&raw).unwrap().unwrap();
        assert_eq!(bound.name, "process.job.start");
        assert!(validate_binding(&defs, &raw, &bound));
        assert!(
            expand(&call(
                "terminal",
                json!({"action":"start","shell":"cmd","process":{"program":"/bin/bash"}})
            ))
            .is_err()
        );
    }

    #[test]
    fn process_guidance_preserves_selected_host_contract_without_linux_suffix() {
        for (description, schema, arguments) in [
            ("Windows shell script; select PowerShell or CMD.",
                json!({"type":"object","additionalProperties":false,"properties":{"shell":{"enum":["powershell","cmd"]},"command":{"type":"string"}},"required":["shell","command"]}),
                json!({"shell":"cmd","command":"echo hello"})),
            ("Linux literal argv; use command for shell text.",
                json!({"type":"object","additionalProperties":false,"properties":{"program":{"type":"string"},"arguments":{"type":"array","items":{"type":"string"}}},"required":["program","arguments"]}),
                json!({"program":"/bin/bash","arguments":["-c","echo hello"]})),
        ] {
            let mut native = definition("process.job", schema.clone());
            native.description = description.into();
            let public = project(&[native]).unwrap();
            assert_eq!(public[0].description, description);
            assert_eq!(public[0].input_schema, schema);
            ToolSchemaValidator::compile(&public[0].input_schema, ToolSchemaLimits::default()).unwrap()
                .validate(&arguments).unwrap();
        }
    }

    #[test]
    fn windows_background_projection_keeps_native_nested_shell_without_argv_selector() {
        let schema = json!({"type":"object","additionalProperties":false,
            "properties":{"process":{"type":"object","additionalProperties":false,
                "properties":{"shell":{"enum":["powershell","cmd"]},"command":{"type":"string"}},
                "required":["shell","command"]}},"required":["process"]});
        let public = project(&[definition("process.job.start", schema)]).unwrap();
        let branches=public[0].input_schema["oneOf"].as_array().unwrap();
        assert_eq!(branches.len(),1);
        assert!(branches[0]["properties"].get("shell").is_none());
        assert_eq!(branches[0]["properties"]["process"]["properties"]["shell"]["enum"],json!(["powershell","cmd"]));
        for shell in ["powershell","cmd"] {
            let raw=call("terminal",json!({"action":"start","background":true,"process":{"shell":shell,"command":"echo hello"}}));
            let native=expand(&raw).unwrap().unwrap();
            assert_eq!(native.name,"process.job.start");
            assert_eq!(native.arguments,json!({"process":{"shell":shell,"command":"echo hello"}}));
            assert!(validate_binding(&public,&raw,&native));
        }
        let invalid=call("terminal",json!({"action":"start","background":true,"shell":"auto","process":{"shell":"cmd","command":"echo hello"}}));
        ToolSchemaValidator::compile(&public[0].input_schema,ToolSchemaLimits::default()).unwrap()
            .validate(&invalid.arguments).expect_err("unavailable facade fields must not be advertised");
    }

    #[test]
    fn discovery_plan_and_memory_references_keep_exact_operation_modes() {
        let native = json!({
            "preferred_tools":["project.context","project.explore","process.job.start","terminal.session.start"],
            "already_active_tools":["catalog.search","catalog.auto_search"],
            "instruction":"Use catalog.auto_search, or catalog.search for manual discovery."
        });
        let view = present_context(&native);
        assert_eq!(view["preferred_tools"][0]["repeat"], true);
        assert_eq!(view["preferred_tools"][1]["repeat"], false);
        assert_eq!(view["preferred_tools"][2]["background"], true);
        assert_eq!(view["preferred_tools"][3]["background"], false);
        assert_eq!(view["already_active_tools"][0]["mode"], "manual");
        assert_eq!(view["already_active_tools"][1]["mode"], "auto");
        assert_eq!(view["preferred_tools"][0]["native_name"], "project.context");
        assert!(
            view["instruction"]
                .as_str()
                .unwrap()
                .contains("catalog(action=search,mode=manual)")
        );
        assert_eq!(present_context(&view), view, "projection is idempotent");
    }

    #[test]
    fn optional_stages_and_steps_share_plan_without_changing_native_calls() {
        let definitions = [
            definition(
                "strategy.set",
                json!({"type":"object","properties":{"stages":{"type":"array"}},"required":["stages"],"additionalProperties":false}),
            ),
            definition(
                "strategy.advance",
                json!({"type":"object","properties":{"completed_stage_id":{"type":"string"}},"required":["completed_stage_id"],"additionalProperties":false}),
            ),
            definition(
                "plan.read",
                json!({"type":"object","properties":{},"additionalProperties":false}),
            ),
        ];
        let projected = project(&definitions).unwrap();
        assert_eq!(projected.len(), 1);
        assert_eq!(projected[0].name, "plan");
        for (native, action, arguments) in [
            ("strategy.set", "stages_set", json!({"stages":[]})),
            (
                "strategy.advance",
                "stages_advance",
                json!({"completed_stage_id":"build"}),
            ),
            ("plan.read", "read", json!({})),
        ] {
            let mut public = arguments.clone();
            public["action"] = json!(action);
            let proposal = call("plan", public);
            let decoded = expand(&proposal).unwrap().unwrap();
            assert!(validate_binding(&projected, &proposal, &decoded));
            assert_eq!(decoded.name, native);
            assert_eq!(decoded.arguments, arguments);
            assert_eq!(decoded.call_id, proposal.call_id);
        }
    }

    #[test]
    fn presented_proposals_round_trip_without_changing_source_or_identity() {
        for native in [
            call(
                "file.write",
                json!({"path":"src/a.py","text":"# file.read\nprint('catalog.search')\n"}),
            ),
            call(
                "browser.action",
                json!({"action":"fill","value":"file.write"}),
            ),
            call("catalog.search", json!({"query":"file.write"})),
            call(
                "process.job.start",
                json!({"process":{"program":"/bin/bash","arguments":["-c","echo file.read"]}}),
            ),
        ] {
            let value = present(&serde_json::to_value(&native).unwrap());
            let public = ToolCallProposal {
                call_id: native.call_id,
                name: value["name"].as_str().unwrap().into(),
                arguments: value["arguments"].clone(),
            };
            assert_eq!(expand(&public).unwrap().unwrap(), native);
        }
    }

    #[test]
    fn compaction_projects_ai_understanding_and_preserves_exact_previews() {
        let understanding = json!({
            "findings":"Files are written with file.write.",
            "decisions":"Use project.context to deliberately reread.",
            "uncertainties":"Check with catalog.search.",
            "next_action":"Use terminal.session.observe.",
            "owner_changes":"Owner said keep file.write in task.md."
        });
        let semantic = format!("AI_UNDERSTANDING_V1\n{understanding}");
        let native = json!({"blocks":[
            {"block_id":"understanding","fidelity":"derived","content":semantic},
            {"block_id":"source","fidelity":"exact","content":"file.write exact source"},
            {"block_id":"preview","fidelity":"derived","content":"Source preview: file.write"}
        ], "previous_understanding":understanding.to_string(),
            "relevant_output":{"instruction":"file.read","name":"file.write"}});
        let view = present_context(&native);
        let body = view["blocks"][0]["content"]
            .as_str()
            .unwrap()
            .strip_prefix("AI_UNDERSTANDING_V1\n")
            .unwrap();
        let body: Value = serde_json::from_str(body).unwrap();
        assert_eq!(
            body["findings"],
            "Files are written with file(action=write)."
        );
        assert_eq!(body["owner_changes"], understanding["owner_changes"]);
        assert_eq!(view["blocks"][1], native["blocks"][1]);
        assert_eq!(view["blocks"][2], native["blocks"][2]);
        assert_eq!(view["relevant_output"], native["relevant_output"]);
        let previous: Value =
            serde_json::from_str(view["previous_understanding"].as_str().unwrap()).unwrap();
        assert_eq!(previous["findings"], body["findings"]);
    }

    #[test]
    fn grouped_guidance_describes_only_loaded_operations() {
        let mut read = definition("file.read", json!({"type":"object"}));
        read.description = "Return current source text and actual line bounds.".into();
        let mut write = definition("file.write", json!({"type":"object"}));
        write.description = "Stage UTF-8 content; publish using the returned write_id.".into();
        let read_only = project(&[read.clone()]).unwrap();
        assert!(read_only[0].description.contains(&read.description));
        assert!(!read_only[0].description.contains("write_id"));
        assert!(!read_only[0].description.contains("write new"));
        let both = project(&[read, write.clone()]).unwrap();
        assert!(both[0].description.contains(&write.description));
        assert_eq!(both[0].description.matches(&write.description).count(), 1);
        assert!(both[0].description.contains("file(action=read)"));
        assert!(both[0].description.contains("file(action=write)"));
    }

    #[test]
    fn schema_guidance_updates_without_changing_literal_validation_or_examples() {
        let schema = json!({"type":"object","properties":{
            "text":{"type":"string","description":"Inspect with file.read.","default":"file.read","enum":["file.read"],"examples":[{"description":"file.read"}]}
        },"additionalProperties":false});
        let projected = project(&[ToolDefinition {
            name: "process.job".into(),
            description: "Interactive work uses terminal.session.start.".into(),
            input_schema: schema.clone(),
        }])
        .unwrap();
        assert!(
            projected[0]
                .description
                .contains("terminal(action=start,background=false)")
        );
        assert_eq!(
            projected[0].input_schema["properties"]["text"]["description"],
            "Inspect with file(action=read)."
        );
        for key in ["default", "enum", "examples"] {
            assert_eq!(
                projected[0].input_schema["properties"]["text"][key],
                schema["properties"]["text"][key]
            );
        }
    }

    #[test]
    fn guidance_rewrites_identifiers_not_paths_longer_names_or_fenced_code() {
        let source = "Read file.read. Use `file.write`; preserve src/file.read.py, file.read_extra, and /file.write.\n```python\nfile.write('source')\n```\nThen call catalog.search.";
        let view = instructions(source);
        assert!(view.starts_with("Read file(action=read). Use `file(action=write)`;"));
        assert!(view.contains("src/file.read.py, file.read_extra, and /file.write."));
        assert!(view.contains("```python\nfile.write('source')\n```"));
        assert!(view.ends_with("catalog(action=search,mode=manual)."));
    }

    #[test]
    fn json_source_content_is_not_mistaken_for_a_retained_platform_message() {
        let content=json!({"kind":"model_action_outcome","tool":"file.read","observation":{"output_json":"source"}}).to_string();
        let file = json!({"path":"fixture.json","content":content});
        assert_eq!(present_context(&file), file);
        let retained = json!({"message_id":"source-message","role":"tool","content":content});
        let view = present_context(&retained);
        let view: Value = serde_json::from_str(view["content"].as_str().unwrap()).unwrap();
        assert_eq!(view["tool"], "file");
        assert_eq!(view["action"], "read");
    }

    #[test]
    fn nested_session_continuations_keep_discovery_and_recovery_guidance_current() {
        let retained = json!({"controller_exchange":{"model_proposal":{"name":"catalog.search","arguments":{"query":"file.read"}},"disposition":{"result":{"activated_tools":["file.read"]}}},"instruction":"Continue using file.read."});
        let source = json!({"retained_continuation":retained.to_string()});
        let view = present_context(&source);
        let inner: Value =
            serde_json::from_str(view["retained_continuation"].as_str().unwrap()).unwrap();
        assert_eq!(
            inner["controller_exchange"]["model_proposal"]["name"],
            "catalog"
        );
        assert_eq!(
            inner["controller_exchange"]["model_proposal"]["mode"],
            "manual"
        );
        assert_eq!(
            inner["controller_exchange"]["model_proposal"]["arguments"]["query"],
            "file.read"
        );
        assert_eq!(inner["instruction"], "Continue using file(action=read).");
        assert_eq!(present_context(&view), view);
    }
}

#[cfg(test)]
mod retired_process_exposure_tests {
    use super::*;
    #[test]
    fn standalone_process_is_hidden_but_saved_calls_remain_recoverable() {
        let native = |name: &str| ToolDefinition { name: name.into(), description: "Run commands.".into(), input_schema: json!({"type":"object"}) };
        let public = project(&[native("process.run"), native("process.job")]).unwrap();
        assert_eq!(public.iter().map(|d|d.name.as_str()).collect::<Vec<_>>(), vec!["process.job"]);
        assert!(project(&[native("process.run")]).unwrap().is_empty());
        let saved = ToolCallProposal { call_id: crate::MessageId::new(), name: "process.run".into(), arguments: json!({"command":"echo retained"}) };
        assert!(expand(&saved).unwrap().is_none(), "native retained calls must not be rewritten");
        assert_eq!(instructions("Use process.run; preserve /process.run.py.\n```\nprocess.run\n```"), "Use process.job(action=run); preserve /process.run.py.\n```\nprocess.run\n```");
    }
}
