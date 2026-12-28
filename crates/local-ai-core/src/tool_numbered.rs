//! Reversible, request-bound numeric aliases for tool argument properties.
//!
//! Only the argument object's keys change. Payloads, native contracts and call
//! identities do not. The retained definition carries its exact source schema;
//! that private metadata is removed before sending a schema to a model.

use crate::{ToolCallProposal, ToolDefinition, ToolSchemaLimits, ToolSchemaValidator};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

const META: &str = "x-local-ai-numbered-v1";
const EXTRA: &str = "extra";
const NAMED: &str = "x-local-ai-named-fields-v1";

pub fn is_numbered(tool: &ToolDefinition) -> bool {
    tool.input_schema.get(META).is_some()
}

/// Opaque source text must not occupy the model's input context.
pub fn wire_schema(schema: &Value) -> Value {
    let mut wire = schema.clone();
    if let Some(object) = wire.as_object_mut() {
        object.remove(META);
        object.remove(NAMED);
        object.remove(crate::tool_owned_state::META);
    }
    remove_impossible_union_branches(&mut wire);
    wire
}

// Native schema grammars require each union arm to be an object. A false
// arm accepts nothing, so removing it from a disjunction preserves validation.
// Walk schema positions only: const/enum/example values are application data.
fn remove_impossible_union_branches(schema: &mut Value) {
    let Some(object) = schema.as_object_mut() else { return; };
    for key in ["properties", "$defs", "definitions", "patternProperties", "dependentSchemas"] {
        if let Some(children) = object.get_mut(key).and_then(Value::as_object_mut) {
            for child in children.values_mut() { remove_impossible_union_branches(child); }
        }
    }
    for key in ["items", "additionalProperties", "unevaluatedProperties", "propertyNames", "contains", "not", "if", "then", "else"] {
        if let Some(child) = object.get_mut(key) { remove_impossible_union_branches(child); }
    }
    for key in ["allOf", "anyOf", "oneOf", "prefixItems"] {
        if let Some(branches) = object.get_mut(key).and_then(Value::as_array_mut) {
            if matches!(key, "anyOf" | "oneOf") && branches.iter().any(|branch| branch != &Value::Bool(false)) {
                branches.retain(|branch| branch != &Value::Bool(false));
            }
            for branch in branches { remove_impossible_union_branches(branch); }
        }
    }
}

fn expand_schema(node: &Value, root: &Value, depth: usize) -> Result<Value, String> {
    if depth > 48 {
        return Err("numbered schema reference depth exceeded".into());
    }
    let Some(object) = node.as_object() else {
        return Ok(node.clone());
    };
    let mut expanded = if let Some(reference) = object.get("$ref").and_then(Value::as_str) {
        let pointer = reference
            .strip_prefix('#')
            .ok_or("external numbered schema reference")?;
        expand_schema(
            root.pointer(pointer)
                .ok_or("missing numbered schema reference")?,
            root,
            depth + 1,
        )?
        .as_object()
        .cloned()
        .ok_or("referenced schema is not an object")?
    } else {
        Map::new()
    };
    for (key, value) in object {
        let transformed = match key.as_str() {
            "$ref" | "$defs" | "definitions" | "$schema" => continue,
            "properties" | "patternProperties" | "dependentSchemas" => Value::Object(
                value
                    .as_object()
                    .ok_or("schema properties must be an object")?
                    .iter()
                    .map(|(k, v)| Ok((k.clone(), expand_schema(v, root, depth + 1)?)))
                    .collect::<Result<Map<_, _>, String>>()?,
            ),
            "allOf" | "anyOf" | "oneOf" | "prefixItems" => Value::Array(
                value
                    .as_array()
                    .ok_or("schema alternatives must be an array")?
                    .iter()
                    .map(|v| expand_schema(v, root, depth + 1))
                    .collect::<Result<_, _>>()?,
            ),
            "not"
            | "if"
            | "then"
            | "else"
            | "items"
            | "contains"
            | "additionalProperties"
            | "unevaluatedProperties"
            | "propertyNames" => expand_schema(value, root, depth + 1)?,
            _ => value.clone(), // In particular, do not interpret arbitrary const/default data.
        };
        expanded.insert(key.clone(), transformed);
    }
    Ok(Value::Object(expanded))
}

fn collect_fields(node: &Value, fields: &mut BTreeSet<String>) {
    if let Some(properties) = node.get("properties").and_then(Value::as_object) {
        fields.extend(properties.keys().cloned());
    }
    for key in ["allOf", "anyOf", "oneOf"] {
        if let Some(branches) = node.get(key).and_then(Value::as_array) {
            for branch in branches {
                collect_fields(branch, fields);
            }
        }
    }
    for key in ["not", "if", "then", "else"] {
        if let Some(branch) = node.get(key) {
            collect_fields(branch, fields);
        }
    }
    if let Some(branches) = node.get("dependentSchemas").and_then(Value::as_object) {
        for branch in branches.values() {
            collect_fields(branch, fields);
        }
    }
}

fn field_map(tool: &ToolDefinition, schema: &Value) -> BTreeMap<String, String> {
    field_map_with_worker_numbers(tool, schema, true)
}

fn field_map_with_worker_numbers(tool: &ToolDefinition, schema: &Value, stable_workers: bool) -> BTreeMap<String, String> {
    let mut fields = BTreeSet::new();
    collect_fields(schema, &mut fields);
    if crate::tool_interface::has_thinking_metadata(tool) {
        fields.remove("thinking");
        fields.remove("thinking_reason");
    }
    // Availability can remove cancel before projection. Reserve its number:
    // starting the first worker must not renumber input/target/wait_ms.
    let worker_fields: &[&str] = match tool.name.as_str() {
        "terminal.session" => &["action", "cancel", "columns", "input", "name", "process", "rows", "submit", "target", "wait_ms"],
        "process.job" => &["action", "cancel", "name", "process", "target", "wait_ms"],
        _ => &[],
    };
    if stable_workers && !worker_fields.is_empty() {
        let mut mapping = BTreeMap::new();
        for (i, name) in worker_fields.iter().enumerate() {
            if fields.remove(*name) {
                mapping.insert((*name).to_owned(), (i + 1).to_string());
            }
        }
        for (i, name) in fields.into_iter().enumerate() {
            mapping.insert(name, (worker_fields.len() + i + 1).to_string());
        }
        return mapping;
    }
    // These stable priorities keep the owner's read example literal and retain
    // write identity/offset before text for interrupted-write prefix recovery.
    let priority: &[&str] = if tool.name == "file.read" {
        &["path", "start_line", "end_line"]
    } else if tool.name == "file.write" {
        &[
            "operation",
            "files",
            "write_id",
            "offset",
            "text",
            "complete",
        ]
    } else {
        &[]
    };
    let mut ordered = Vec::new();
    for field in priority {
        if fields.remove(*field) {
            ordered.push((*field).to_owned());
        }
    }
    // Required root fields precede optional fields without depending on which
    // other tools happen to be loaded in this request.
    if let Some(required) = schema.get("required").and_then(Value::as_array) {
        for field in required.iter().filter_map(Value::as_str) {
            if fields.remove(field) {
                ordered.push(field.to_owned());
            }
        }
    }
    ordered.extend(fields);
    ordered
        .into_iter()
        .enumerate()
        .map(|(i, name)| (name, (i + 1).to_string()))
        .collect()
}

// Historical requests retain the schema actually shown to the model. New
// worker projections reserve unavailable fields, but old calls must still use
// their original numbers after restart (including interrupted prefixes).
fn bound_field_map(tool: &ToolDefinition, original: &ToolDefinition, expanded: &Value) -> Result<BTreeMap<String, String>, String> {
    if matches!(original.name.as_str(), "terminal.session" | "process.job")
        && tool.input_schema["properties"] != project_one(original)?.input_schema["properties"]
    {
        return Ok(field_map_with_worker_numbers(original, expanded, false));
    }
    let mut fields=field_map(original,expanded);
    if tool.input_schema.get(NAMED)==Some(&json!(true)) {for (name,id) in &mut fields {*id=name.clone();}}
    Ok(fields)
}

fn allows_extra(schema: &Value) -> bool {
    if schema == &json!(false) {
        return false;
    }
    if schema.get("additionalProperties") == Some(&json!(false))
        && schema.get("patternProperties").is_none()
        || schema.get("unevaluatedProperties") == Some(&json!(false))
    {
        return false;
    }
    if let Some(branches) = schema.get("allOf").and_then(Value::as_array) {
        if branches.iter().any(|branch| !allows_extra(branch)) {
            return false;
        }
    }
    for key in ["anyOf", "oneOf"] {
        if let Some(branches) = schema.get(key).and_then(Value::as_array) {
            if !branches.iter().any(allows_extra) {
                return false;
            }
        }
    }
    true
}

// Translate constraints on the argument object itself. Nested payload schemas
// keep their original keys. Open-map counts/unknown-name constraints are checked
// against the decoded source contract, because extra bundles unknown keys.
fn argument_constraints(
    schema: &Value,
    fields: &BTreeMap<String, String>,
) -> Result<Value, String> {
    let Some(object) = schema.as_object() else {
        return Ok(schema.clone());
    };
    let alias = |name: &str| fields.get(name).cloned().unwrap_or_else(|| name.into());
    let names = |value: &Value| -> Result<Value, String> {
        Ok(Value::Array(
            value
                .as_array()
                .ok_or("invalid field-name array")?
                .iter()
                .map(|name| {
                    name.as_str()
                        .map(|name| json!(alias(name)))
                        .ok_or("invalid field name".to_owned())
                })
                .collect::<Result<_, _>>()?,
        ))
    };
    let mut out = Map::new();
    for (key, value) in object {
        let value = match key.as_str() {
            "properties" => Value::Object(
                value
                    .as_object()
                    .ok_or("invalid properties")?
                    .iter()
                    .map(|(name, value)| (alias(name), value.clone()))
                    .collect(),
            ),
            "required" => names(value)?,
            "dependentRequired" => Value::Object(
                value
                    .as_object()
                    .ok_or("invalid dependencies")?
                    .iter()
                    .map(|(name, value)| Ok((alias(name), names(value)?)))
                    .collect::<Result<_, String>>()?,
            ),
            "dependentSchemas" => Value::Object(
                value
                    .as_object()
                    .ok_or("invalid dependent schemas")?
                    .iter()
                    .map(|(name, value)| Ok((alias(name), argument_constraints(value, fields)?)))
                    .collect::<Result<_, String>>()?,
            ),
            "allOf" | "anyOf" | "oneOf" => Value::Array(
                value
                    .as_array()
                    .ok_or("invalid alternatives")?
                    .iter()
                    .map(|value| argument_constraints(value, fields))
                    .collect::<Result<_, _>>()?,
            ),
            "not" | "if" | "then" | "else" => argument_constraints(value, fields)?,
            "propertyNames" | "patternProperties" => continue,
            key if key == crate::tool_owned_state::META => continue,
            "minProperties" | "maxProperties" if allows_extra(schema) => continue,
            "additionalProperties" | "unevaluatedProperties" if allows_extra(schema) => json!(true),
            _ => value.clone(),
        };
        out.insert(key.clone(), value);
    }
    Ok(Value::Object(out))
}

fn projected_schema(schema: &Value, fields: &BTreeMap<String, String>) -> Result<Value, String> {
    fn properties(node: &Value, out: &mut BTreeMap<String, Vec<Value>>) {
        if let Some(values) = node.get("properties").and_then(Value::as_object) {
            for (name, value) in values {
                let variants = out.entry(name.clone()).or_default();
                if !variants.contains(value) {
                    variants.push(value.clone());
                }
            }
        }
        for key in ["allOf", "anyOf", "oneOf"] {
            if let Some(branches) = node.get(key).and_then(Value::as_array) {
                for branch in branches {
                    properties(branch, out);
                }
            }
        }
        for key in ["not", "if", "then", "else"] {
            if let Some(branch) = node.get(key) {
                properties(branch, out);
            }
        }
        if let Some(branches) = node.get("dependentSchemas").and_then(Value::as_object) {
            for branch in branches.values() {
                properties(branch, out);
            }
        }
    }
    let mut definitions = BTreeMap::new();
    properties(schema, &mut definitions);
    let mut properties = definitions
        .into_iter()
        .map(|(name, mut variants)| {
            let mut value = if variants.len() == 1 {
                variants.remove(0)
            } else {
                json!({"anyOf": variants})
            };
            // Boolean property schemas must stay boolean. Meaning also appears in
            // the generated mapping, independent of individual schema annotation.
            if let Some(object) = value.as_object_mut() {
                let previous = object
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                object.insert("description".into(), json!(format!("{name}. {previous}")));
            }
            (fields.get(&name).cloned().unwrap_or(name), value)
        })
        .collect::<Map<String, Value>>();
    if allows_extra(schema) {
        properties.insert(EXTRA.into(),json!({"type":"object","description":"Additional original fields only; never repeat declared fields here."}));
    }
    let required = schema
        .get("required")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|name| json!(fields.get(name).map_or(name, String::as_str)))
        .collect::<Vec<_>>();
    // Flat root properties remain visible to Qwen's XML parameter parser.
    // The original alternatives, dependencies and conditionals remain active.
    Ok(
        json!({"type":"object","properties":properties,"required":required,"additionalProperties":false,
        "allOf":[argument_constraints(schema,fields)?]}),
    )
}

/// Stable numeric IDs and their original meanings, for audit and templates.
pub fn mapping(tool: &ToolDefinition) -> Result<Vec<(String, String)>, String> {
    let original = unproject(tool)?;
    let expanded = expand_schema(&original.input_schema, &original.input_schema, 0)?;
    let mut rows = bound_field_map(tool, &original, &expanded)?
        .into_iter()
        .map(|(name, id)| (id, name))
        .collect::<Vec<_>>();
    rows.sort_by(|(a,_),(b,_)|a.parse::<usize>().unwrap_or(usize::MAX).cmp(&b.parse::<usize>().unwrap_or(usize::MAX)).then_with(||a.cmp(b)));
    Ok(rows)
}

pub fn project(tools: &[ToolDefinition]) -> Result<Vec<ToolDefinition>, String> {
    tools.iter().map(project_one).collect()
}

fn project_one(tool: &ToolDefinition) -> Result<ToolDefinition, String> {
    project_one_with_worker_numbers(tool, true)
}

fn project_one_with_worker_numbers(tool: &ToolDefinition, stable_workers: bool) -> Result<ToolDefinition, String> {
    project_one_with_modes(tool,stable_workers,true)
}

fn project_one_with_modes(tool:&ToolDefinition,stable_workers:bool,named_research:bool)->Result<ToolDefinition,String> {
    if is_numbered(tool) {return Err("tool is already numbered".into());}
    let named=named_research && matches!(tool.name.as_str(),"research.select"|"research");
    let expanded = expand_schema(&tool.input_schema, &tool.input_schema, 0)?;
    let mut fields = field_map_with_worker_numbers(tool, &expanded, stable_workers);
    if named {for (name,id) in &mut fields {*id=name.clone();}}
    let mut schema = projected_schema(&expanded, &fields)?;
    let root = schema
        .as_object_mut()
        .ok_or("tool schema must be an object")?;
    root.insert(
        META.into(),
        json!(serde_json::to_string(tool).map_err(|e| e.to_string())?),
    );
    if named {root.insert(NAMED.into(),json!(true));}
    let mapping = fields
        .iter()
        .map(|(name, id)| ((id.parse::<usize>().unwrap_or(usize::MAX),id.clone()), format!("{id}={name}")))
        .collect::<BTreeMap<_, _>>()
        .into_values()
        .collect::<Vec<_>>()
        .join(", ");
    let description = if tool.name == "file.write" {
        let key = |name: &str| fields.get(name).cloned().unwrap_or_else(|| name.into());
        let mut description = format!(
            "Write project files; paths are relative to the project root (app/report.py), never absolute (/tmp/...) or containing ../. To read existing content, use file.read; writing a helper script does not read or execute it. {}=new requires {}=[{{path,text,complete}}] (1–8 paths); nested keys stay named. complete=true publishes a new target. ",
            key("operation"), key("files"),
        );
        if expanded.get("oneOf").and_then(Value::as_array).is_some_and(|bs|bs.iter().any(|b|b.pointer("/properties/operation/const")==Some(&json!("new")) && b.pointer("/properties/text").is_some())) {
            description = description.replace(&format!("{}=new requires {}=", key("operation"), key("files")), &format!("For batch writes use {}=new, {}=", key("operation"), key("files")));
            description.push_str(&format!("For one file prefer {}=new, {}=FILE, {}=literal contents, {}=boolean. Batch files remain available; choose one form, never mix. ",key("operation"),key("path"),key("text"),key("complete")));
        }
        if fields.contains_key("write_id") {
            description.push_str(&format!(
                "{}=append requires {}=returned write_id, {}=returned next_offset, {}=new text, {}=boolean. finish publishes new files; replace publishes staged replacements; inspect/skip/rebase manage open writes. ",
                key("operation"), key("write_id"), key("offset"), key("text"), key("complete"),
            ));
        }
        description.push_str("files must be an actual JSON array, never quoted JSON text. Close every nested string, object and array before ending the call. Split long content with complete=false and append. For existing-line edits, discover file.patch. file.write has no edit operation. Partial writes keep this tool available until publication or discard.");
        description
    } else {
        tool.description.clone()
    };
    Ok(ToolDefinition {
        name: tool.name.clone(),
        description: if named {format!("{description}\nNamed fields: {mapping}. Omit optional fields; nested keys remain named.")} else {format!(
            "{}\nNumbered fields: {mapping}. Keys may appear in any order; omit optional keys. Values keep their declared types. Nested data keeps named fields. Use extra={{original_name:value}} only for additional native fields. thinking remains named when offered.",
            description
        )},
        input_schema: schema,
    })
}

pub fn unproject(tool: &ToolDefinition) -> Result<ToolDefinition, String> {
    let source = tool
        .input_schema
        .get(META)
        .and_then(Value::as_str)
        .ok_or("not a numbered definition")?;
    let native: ToolDefinition = serde_json::from_str(source).map_err(|e| e.to_string())?;
    let current = project_one(&native)?;
    if !matches_retained_projection(&native, &current, tool)? {
        if matches!(native.name.as_str(),"research.select"|"research")
            && matches_retained_projection(&native,&project_one_with_modes(&native,true,false)?,tool)? {return Ok(native);}
        if !matches!(native.name.as_str(), "terminal.session" | "process.job") {
            return Err("altered numbered definition".into());
        }
        let historical = project_one_with_worker_numbers(&native, false)?;
        if !matches_retained_projection(&native, &historical, tool)? {
            return Err("altered numbered definition".into());
        }
    }
    Ok(native)
}

fn matches_retained_projection(native: &ToolDefinition, current: &ToolDefinition, retained: &ToolDefinition) -> Result<bool, String> {
    if current == retained || legacy_projection(native, current.clone())? == *retained {
        return Ok(true);
    }
    if native.name == "file.write" {
        let mut before_array_guidance = current.clone();
        before_array_guidance.description = before_array_guidance.description.replacen(
            "files must be an actual JSON array, never quoted JSON text. Close every nested string, object and array before ending the call. Split long content with complete=false and append. ", "", 1,
        );
        if before_array_guidance != *current
            && matches_retained_projection(native, &before_array_guidance, retained)? {
            return Ok(true);
        }
        let mut previous = current.clone();
        previous.description = previous.description.replacen(
            "For existing-line edits, discover file.patch. file.write has no edit operation. ", "", 1,
        );
        if previous == *retained { return Ok(true); }
        // Accept exact earlier descriptions for retained dispatches only.
        for candidate in [current.clone(), previous] {
            let mut old = candidate;
            old.description = old.description.replacen("Write project files; paths are relative to the project root (app/report.py), never absolute (/tmp/...) or containing ../. To read existing content, use file.read; writing a helper script does not read or execute it. ", "Write files. ", 1);
            if old == *retained { return Ok(true); }
        }
        return Ok(false);
    }
    Ok(false)
}

// Retained requests bind their original description and schema byte-for-byte.
// Recognize the exact former projection without publishing it in fresh input.
fn legacy_projection(native: &ToolDefinition, mut projected: ToolDefinition) -> Result<ToolDefinition, String> {
    if native.name == "file.write" {
        let expanded = expand_schema(&native.input_schema, &native.input_schema, 0)?;
        let fields = field_map(native, &expanded);
        let key = |name: &str| fields.get(name).cloned().unwrap_or_else(|| name.into());
        let (_, suffix) = projected.description.split_once("\nNumbered fields:")
            .ok_or("missing numbered description mapping")?;
        projected.description = format!(
            "Write files. {}=new requires {}=[{{path,text,complete}}] (1–8 paths); nested keys stay named. complete=true publishes a new target. {}=append requires {}=returned write_id, {}=returned next_offset, {}=new text, {}=boolean. finish publishes new files; replace publishes staged replacements; inspect/skip/rebase manage open writes. Interrupted content survives.\nNumbered fields:{suffix}",
            key("operation"), key("files"), key("operation"), key("write_id"),
            key("offset"), key("text"), key("complete"),
        );
    }
    if let Some(binding) = native.input_schema.get(crate::tool_owned_state::META) {
        projected.input_schema["allOf"][0][crate::tool_owned_state::META] = binding.clone();
    }
    Ok(projected)
}

pub fn encode(
    tool: &ToolDefinition,
    native: &ToolCallProposal,
) -> Result<ToolCallProposal, String> {
    let original = unproject(tool)?;
    if native.name != original.name {
        return Err("numbered tool name mismatch".into());
    }
    let owned;
    let native = if crate::tool_owned_state::is_bound(&original) {
        owned = crate::tool_owned_state::encode(&original, native)?;
        &owned
    } else {
        native
    };
    let expanded = expand_schema(&original.input_schema, &original.input_schema, 0)?;
    let fields = bound_field_map(tool, &original, &expanded)?;
    validate(&original.input_schema, &native.arguments)?;
    let mut arguments = Map::new();
    let mut extra = Map::new();
    for (name, value) in native
        .arguments
        .as_object()
        .ok_or("arguments must be an object")?
    {
        if crate::tool_interface::is_thinking_metadata_field(name) && crate::tool_interface::has_thinking_metadata(&original) {
            arguments.insert(name.clone(), value.clone());
        } else if let Some(id) = fields.get(name) {
            arguments.insert(id.clone(), value.clone());
        } else {
            extra.insert(name.clone(), value.clone());
        }
    }
    if !extra.is_empty() {
        arguments.insert(EXTRA.into(), Value::Object(extra));
    }
    Ok(ToolCallProposal {
        arguments: Value::Object(arguments),
        ..native.clone()
    })
}

pub fn decode(tool: &ToolDefinition, raw: &ToolCallProposal) -> Result<ToolCallProposal, String> {
    let original = unproject(tool)?;
    if original.name != raw.name {
        return Err("numbered tool name mismatch".into());
    }
    let expanded = expand_schema(&original.input_schema, &original.input_schema, 0)?;
    let fields = bound_field_map(tool, &original, &expanded)?;
    let wire = wire_schema(&tool.input_schema);
    ToolSchemaValidator::compile(&wire, ToolSchemaLimits::default())
        .map_err(|error| error.to_string())?
        .validate(&raw.arguments)
        .map_err(|error| {
            let detail = error.to_string();
            if matches!(original.name.as_str(), "research.select" | "research" | "skill" | "research.notes") {
                let native = raw.arguments.as_object().map(|args| {
                    Value::Object(args.iter().map(|(id, value)| {
                        let key = fields.iter().find(|(_, number)| *number == id)
                            .map_or(id, |(name, _)| name);
                        (key.clone(), value.clone())
                    }).collect())
                });
                if let Some(hint) = native.as_ref()
                    .and_then(|args| crate::operation_argument_hint(&expanded, args))
                {
                    let aliases = fields.iter()
                        .filter(|(name, _)| hint.contains(name.as_str()))
                        .map(|(name, number)| format!("{number}={name}"))
                        .collect::<Vec<_>>().join(", ");
                    return format!("{hint} Field aliases: {aliases}. {detail}");
                }
            }
            if let crate::ToolSchemaError::InvalidArguments { instance_path, schema_path } = &error {
                if let Some(hint) = numbered_validation_hint(
                    &wire,
                    &raw.arguments,
                    schema_path,
                    instance_path,
                    &fields,
                ) {
                    return format!("{detail}; {hint}");
                }
            }
            if let crate::ToolSchemaError::InvalidArguments { instance_path, .. } = &error
                && let Some(id) = instance_path.strip_prefix('/').and_then(|p| p.split('/').next())
                && let Some((name, _)) = fields.iter().find(|(_, number)| number.as_str() == id)
            {
                return format!("{detail}; field {id}={name}");
            }
            detail
        })?;
    let inverse = fields
        .iter()
        .map(|(name, id)| (id.as_str(), name.as_str()))
        .collect::<BTreeMap<_, _>>();
    let mut arguments = Map::new();
    for (id, value) in raw
        .arguments
        .as_object()
        .ok_or("arguments must be an object")?
    {
        if crate::tool_interface::is_thinking_metadata_field(id) && crate::tool_interface::has_thinking_metadata(&original) {
            arguments.insert(id.clone(), value.clone());
        } else if let Some(name) = inverse.get(id.as_str()) {
            arguments.insert((*name).into(), value.clone());
        } else if id == EXTRA {
            for (name, value) in value.as_object().ok_or("extra must be an object")? {
                if fields.contains_key(name)
                    || crate::tool_interface::is_thinking_metadata_field(name) && crate::tool_interface::has_thinking_metadata(&original)
                {
                    return Err("extra cannot override a declared field".into());
                }
                arguments.insert(name.clone(), value.clone());
            }
        } else {
            return Err(format!("unknown numbered field {id}"));
        }
    }
    validate(&original.input_schema, &Value::Object(arguments.clone()))?;
    let native = ToolCallProposal {
        arguments: Value::Object(arguments),
        ..raw.clone()
    };
    if crate::tool_owned_state::is_bound(&original) {
        crate::tool_owned_state::decode(&original, &native)
    } else if crate::tool_interface::has_thinking_metadata(&original) {
        Ok(crate::tool_interface::without_thinking_metadata(&native)?.unwrap_or(native))
    } else {
        Ok(native)
    }
}

fn numbered_validation_hint(
    schema: &Value,
    arguments: &Value,
    schema_path: &str,
    instance_path: &str,
    fields: &BTreeMap<String, String>,
) -> Option<String> {
    let inverse = fields
        .iter()
        .map(|(name, number)| (number.as_str(), name.as_str()))
        .collect::<BTreeMap<_, _>>();
    let mut parts = instance_path.trim_start_matches('/').split('/');
    let first = parts.next().unwrap_or_default();
    let location = if first.is_empty() {
        "arguments".to_owned()
    } else {
        let mut location = inverse.get(first).copied().unwrap_or(first).to_owned();
        for part in parts {
            if part.parse::<usize>().is_ok() {
                location.push_str(&format!("[{part}]"));
            } else {
                location.push('.');
                location.push_str(part);
            }
        }
        location
    };
    let label = |key: &str| inverse.get(key).map_or_else(
        || key.to_owned(), |name| format!("field {key}={name}"));
    if schema_path.ends_with("/oneOf") {
        let alternatives = schema.pointer(schema_path)?.as_array()?;
        for branch in alternatives {
            let selected = branch.get("properties").and_then(Value::as_object)
                .into_iter().flatten().any(|(key, rule)|
                    rule.get("const").is_some_and(|value| arguments.get(key) == Some(value)));
            if !selected { continue; }
            let missing = branch.get("required").and_then(Value::as_array)
                .into_iter().flatten().filter_map(Value::as_str)
                .filter(|key| arguments.get(*key).is_none()).map(&label).collect::<Vec<_>>();
            let forbidden = branch.pointer("/not/anyOf").and_then(Value::as_array)
                .into_iter().flatten().flat_map(|rule| rule.get("required").and_then(Value::as_array))
                .flatten().filter_map(Value::as_str)
                .filter(|key| arguments.get(*key).is_some()).map(&label).collect::<Vec<_>>();
            if !missing.is_empty() || !forbidden.is_empty() {
                return Some(format!("selected operation: required missing [{}]; omit incompatible [{}]. Omit unused fields entirely",
                    missing.join(", "), forbidden.join(", ")));
            }
        }
        // Disjoint required-field branches, such as exact edits vs ranges.
        let required = alternatives.iter().map(|branch|
            branch.get("required")?.as_array()?.iter()
                .map(|v| Some(label(v.as_str()?))).collect::<Option<Vec<_>>>()
        ).collect::<Option<Vec<_>>>()?;
        if !required.is_empty() && required.iter().all(|set| !set.is_empty()) {
            return Some(format!("provide exactly one alternative: {}", required.iter()
                .map(|set| set.join(" + ")).collect::<Vec<_>>().join(" OR ")));
        }
    }
    if schema_path.ends_with("/anyOf") {
        let mut choices = BTreeSet::new();
        literal_choices(schema.pointer(schema_path)?, &mut choices);
        if !choices.is_empty() {
            return Some(format!("{location} must be a literal string from: {}; not an object or JSON-encoded request",
                choices.into_iter().collect::<Vec<_>>().join(", ")));
        }
    }
    if schema_path.ends_with("/dependentRequired") {
        let dependencies = schema.pointer(schema_path)?.as_object()?;
        let object = arguments.pointer(instance_path)?.as_object()?;
        for (present, needed) in dependencies {
            if object.contains_key(present) {
                for missing in needed.as_array()? {
                    let missing = missing.as_str()?;
                    if !object.contains_key(missing) {
                        let present = inverse.get(present.as_str()).copied().unwrap_or(present);
                        let missing = inverse.get(missing).copied().unwrap_or(missing);
                        return Some(format!("{location}.{present} requires {missing}; include both fields or omit both"));
                    }
                }
            }
        }
    }
    if schema_path.ends_with("/enum") {
        let choices = schema
            .pointer(schema_path)?
            .as_array()?
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>();
        if !choices.is_empty() {
            return Some(format!("{location} must be one of: {}", choices.join(", ")));
        }
    }
    None
}

fn literal_choices(value: &Value, out: &mut BTreeSet<String>) {
    match value {
        Value::Array(values) => for value in values { literal_choices(value, out); },
        Value::Object(object) => {
            if let Some(value) = object.get("const").and_then(Value::as_str) { out.insert(value.into()); }
            if let Some(values) = object.get("enum").and_then(Value::as_array) {
                out.extend(values.iter().filter_map(Value::as_str).map(str::to_owned));
            }
            if let Some(values) = object.get("anyOf") { literal_choices(values, out); }
        }
        _ => {}
    }
}

fn validate(schema: &Value, arguments: &Value) -> Result<(), String> {
    ToolSchemaValidator::compile(schema, ToolSchemaLimits::default())
        .map_err(|e| e.to_string())?
        .validate(arguments)
        .map_err(|e| e.to_string())
}

/// Translate complete root key tokens only, preserving every payload byte,
/// including an unfinished final string. Never search/replace inside code.
pub fn decode_prefix(tool: &ToolDefinition, prefix: &str) -> Result<String, String> {
    let original = unproject(tool)?;
    let expanded = expand_schema(&original.input_schema, &original.input_schema, 0)?;
    let fields = bound_field_map(tool, &original, &expanded)?;
    let inverse = fields
        .iter()
        .map(|(name, id)| (id.as_str(), name.as_str()))
        .collect::<BTreeMap<_, _>>();
    let bytes = prefix.as_bytes();
    let mut pos = 0;
    while bytes.get(pos).is_some_and(u8::is_ascii_whitespace) {
        pos += 1;
    }
    if bytes.get(pos) != Some(&b'{') {
        return Err("numbered prefix must start with an object".into());
    }
    pos += 1;
    let mut out = String::from("{");
    let mut seen = BTreeSet::new();
    let mut count = 0;
    loop {
        while bytes.get(pos).is_some_and(u8::is_ascii_whitespace) {
            pos += 1;
        }
        if pos >= bytes.len() {
            return Ok(out);
        }
        if bytes[pos] == b'}' {
            out.push('}');
            return Ok(out);
        }
        let mut key_stream =
            serde_json::Deserializer::from_slice(&bytes[pos..]).into_iter::<String>();
        let key = match key_stream.next() {
            Some(Ok(key)) => key,
            _ => return Ok(out),
        };
        pos += key_stream.byte_offset();
        if !seen.insert(key.clone()) {
            return Err("duplicate numbered prefix key".into());
        }
        let name = if crate::tool_interface::is_thinking_metadata_field(&key) && crate::tool_interface::has_thinking_metadata(&original) {
            key.as_str()
        } else {
            *inverse
                .get(key.as_str())
                .ok_or("unknown numbered prefix field")?
        };
        while bytes.get(pos).is_some_and(u8::is_ascii_whitespace) {
            pos += 1;
        }
        if bytes.get(pos) != Some(&b':') {
            return Ok(out);
        }
        pos += 1;
        let start = pos;
        let mut stream = serde_json::Deserializer::from_slice(&bytes[start..]).into_iter::<Value>();
        let complete = matches!(stream.next(), Some(Ok(_)));
        let end = if complete {
            start + stream.byte_offset()
        } else {
            bytes.len()
        };
        if !crate::tool_interface::is_thinking_metadata_field(name) {
            if count > 0 {
                out.push(',');
            }
            out.push_str(&serde_json::to_string(name).map_err(|e| e.to_string())?);
            out.push(':');
            out.push_str(&prefix[start..end]);
            count += 1;
        } else if !complete {
            return Ok(out);
        }
        if !complete {
            return Ok(out);
        }
        pos = end;
        while bytes.get(pos).is_some_and(u8::is_ascii_whitespace) {
            pos += 1;
        }
        match bytes.get(pos) {
            Some(b',') => pos += 1,
            Some(b'}') => {
                out.push('}');
                return Ok(out);
            }
            _ => return Ok(out),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MessageId;

    fn read() -> ToolDefinition {
        ToolDefinition {
            name: "file.read".into(),
            description: "Read a file.".into(),
            input_schema: json!({
            "type":"object","required":["path"],"additionalProperties":false,"properties":{
                "path":{"type":"string"},"start_line":{"type":"integer","minimum":1},
                "end_line":{"type":"integer","minimum":1},"payload":{"type":"object"}}}),
        }
    }
    fn call(args: Value) -> ToolCallProposal {
        ToolCallProposal {
            call_id: MessageId::new(),
            name: "file.read".into(),
            arguments: args,
        }
    }

    #[test]
    fn numbered_patch_errors_name_missing_companion_and_enum_values() {
        let native = ToolDefinition {
            name: "file.patch".into(),
            description: "Patch text.".into(),
            input_schema: json!({
                "type":"object", "additionalProperties":false,
                "properties":{
                    "path":{"type":"string"},
                    "coordinates":{"enum":["original","draft"]},
                    "edits":{"type":"array","items":{
                        "type":"object", "additionalProperties":false,
                        "properties":{
                            "old":{"type":"string"},"new":{"type":"string"},
                            "start_line":{"type":"integer"},"end_line":{"type":"integer"}
                        },
                        "required":["old","new"],
                        "dependentRequired":{"start_line":["end_line"],"end_line":["start_line"]}
                    }}
                },
                "required":["path","edits"]
            }),
        };
        let numbered = project_one(&native).unwrap();
        let fields = mapping(&numbered).unwrap();
        let number = |name: &str| fields.iter().find(|(_, field)| field == name).unwrap().0.clone();
        let path = number("path");
        let edits = number("edits");
        let coordinates = number("coordinates");
        let proposal = |arguments| ToolCallProposal {
            call_id: MessageId::new(),
            name: "file.patch".into(),
            arguments,
        };
        let missing_end = json!({
            path.clone():"test.py",
            edits.clone():[{"old":"before","new":"after","start_line":4}]
        });
        let error = decode(&numbered, &proposal(missing_end)).unwrap_err();
        assert!(error.contains("edits[0].start_line requires end_line"), "{error}");

        let invalid_coordinates = json!({
            path:"test.py", edits:[{"old":"before","new":"after"}],
            coordinates:"test.py"
        });
        let error = decode(&numbered, &proposal(invalid_coordinates)).unwrap_err();
        assert!(error.contains("coordinates must be one of: original, draft"), "{error}");
    }

    #[test]
    fn worker_field_numbers_survive_cancellation_availability_changes() {
        for (name, properties, target, wait) in [
            ("terminal.session", json!({"action":{},"cancel":{},"columns":{},"input":{},"name":{},"process":{},"rows":{},"submit":{},"target":{},"wait_ms":{}}), "9", "10"),
            ("process.job", json!({"action":{},"cancel":{},"name":{},"process":{},"target":{},"wait_ms":{}}), "5", "6"),
        ] {
            let mut full = ToolDefinition { name:name.into(), description:"worker".into(), input_schema:json!({"type":"object","required":["action"],"additionalProperties":false,"properties":properties}) };
            full.input_schema["properties"]["name"] = json!({"type":"string","pattern":"^[A-Za-z][A-Za-z0-9_.-]*$"});
            let mut empty = full.clone();
            empty.input_schema["properties"].as_object_mut().unwrap().remove("cancel");
            let call = ToolCallProposal {call_id:MessageId::new(),name:name.into(),arguments:json!({"action":"use","target":"shell","wait_ms":1500})};
            let numbered_full = project_one(&full).unwrap();
            let numbered_empty = project_one(&empty).unwrap();
            let encoded = encode(&numbered_full, &call).unwrap();
            assert_eq!(encoded.arguments[target], "shell");
            assert_eq!(encoded.arguments[wait], 1500);
            assert_eq!(encode(&numbered_empty, &call).unwrap(), encoded);
            assert_eq!(decode(&numbered_empty, &encoded).unwrap(), call);
            assert!(!numbered_empty.input_schema["properties"].as_object().unwrap().contains_key("2"));
            assert!(numbered_full.description.contains(&format!("{target}=target")));
            assert!(numbered_empty.description.contains(&format!("{wait}=wait_ms")));
            let historical = project_one_with_worker_numbers(&empty, false).unwrap();
            assert_eq!(unproject(&historical).unwrap(), empty);
            let old_call = encode(&historical, &call).unwrap();
            assert_ne!(old_call.arguments, encoded.arguments);
            assert_eq!(decode(&historical, &old_call).unwrap(), call);
            assert_eq!(decode_prefix(&historical, &serde_json::to_string(&old_call.arguments).unwrap()).unwrap(), serde_json::to_string(&call.arguments).unwrap());
            assert!(mapping(&historical).unwrap().contains(&((target.parse::<u64>().unwrap()-1).to_string(), "target".into())));
            let mut altered = historical.clone();
            altered.description.push_str(" altered");
            assert!(unproject(&altered).is_err());
            let name_id = if name == "terminal.session" { "5" } else { "3" };
            let mut invalid = json!({"1":"use"});
            invalid[name_id] = json!("1200");
            let error = decode(&numbered_empty, &ToolCallProposal {arguments:invalid,..call.clone()}).unwrap_err();
            assert!(error.contains(&format!("{name_id}=name")), "{error}");
        }
    }

    #[test]
    fn provider_union_normalization_preserves_validation_and_opaque_data() {
        let source = json!({"type":"object","additionalProperties":false,"required":["1"],"properties":{
            "1":{"anyOf":[false,{"type":"string","minLength":2},false,{"type":"integer","minimum":3}]},
            "2":{"oneOf":[false,{"type":"null"},{"type":"array","items":{"anyOf":[false,{"type":"boolean"}]}}]},
            "3":{"const":{"anyOf":[false,{"opaque":true}]}}
        }});
        let wire = wire_schema(&source);
        assert_eq!(wire["properties"]["1"]["anyOf"].as_array().unwrap().len(),2);
        assert_eq!(wire["properties"]["3"],source["properties"]["3"]);
        for first in [json!(null),json!(false),json!(1),json!(3),json!("a"),json!("abc"),json!([]),json!({})] {
            for second in [json!(null),json!([true,false]),json!([1]),json!("x")] {
                let payload=json!({"1":first,"2":second});
                assert_eq!(validate(&source,&payload).is_ok(), validate(&wire,&payload).is_ok(),"{payload}");
            }
        }
    }

    #[test]
    fn keys_are_unordered_optional_and_nested_payloads_are_unchanged() {
        let native = read();
        let numbered = project_one(&native).unwrap();
        assert_eq!(unproject(&numbered).unwrap(), native);
        assert_eq!(
            decode(&numbered, &call(json!({"3":50,"1":"app.py"})))
                .unwrap()
                .arguments,
            json!({"path":"app.py","end_line":50})
        );
        let data = call(
            json!({"path":"app.py","payload":{"1":"literal","path":"data","$ref":"business"}}),
        );
        assert_eq!(
            decode(&numbered, &encode(&numbered, &data).unwrap()).unwrap(),
            data
        );
        assert!(wire_schema(&numbered.input_schema).get(META).is_none());
        for invalid in [
            json!({"1":"app.py","2":"10"}),
            json!({"1":"app.py","path":"x"}),
            json!({"1":"app.py","99":2}),
            json!({"extra":{"path":"x"}}),
        ] {
            assert!(decode(&numbered, &call(invalid)).is_err());
        }
    }

    #[test]
    fn unions_references_and_compute_metadata_keep_native_validation() {
        let mut native = read();
        native.input_schema = json!({"oneOf":[{"$ref":"#/$defs/Read"},{"type":"object","additionalProperties":false,"required":["mode"],"properties":{"mode":{"const":"empty"}}}],"$defs":{"Read":native.input_schema}});
        let auto = crate::tool_interface::with_thinking_metadata(&[native])
            .unwrap()
            .remove(0);
        let numbered = project_one(&auto).unwrap();
        let raw = encode(&numbered, &call(json!({"path":"x","thinking":"max"}))).unwrap();
        assert_eq!(raw.arguments["thinking"], json!("max"));
        assert_eq!(
            decode(&numbered, &raw).unwrap().arguments,
            json!({"path":"x"})
        );
        let mut altered = numbered.clone();
        altered.description.push('!');
        assert!(unproject(&altered).is_err());
    }

    #[test]
    fn open_map_names_can_be_escaped_without_alias_collision() {
        let mut native = read();
        native.input_schema["additionalProperties"] = json!(true);
        let numbered = project_one(&native).unwrap();
        let data = call(json!({"path":"x","1":"extra-data","some_field":12}));
        assert_eq!(
            decode(&numbered, &encode(&numbered, &data).unwrap()).unwrap(),
            data
        );
        assert!(decode(&numbered, &call(json!({"1":"x","extra":{"path":"bad"}}))).is_err());
    }

    #[test]
    fn partial_json_translation_preserves_text_unicode_and_identifiers() {
        let native = ToolDefinition {
            name: "file.write".into(),
            description: String::new(),
            input_schema: json!({"type":"object","properties":{
            "operation":{"type":"string"},"write_id":{"type":"string"},"offset":{"type":"integer"},"text":{"type":"string"},"complete":{"type":"boolean"}}}),
        };
        let tool = project_one(&native).unwrap();
        let prefix = r#"{"1":"append","2":"durable-id","3":12,"4":"α and \"1\":code"#;
        let decoded = decode_prefix(&tool, prefix).unwrap();
        assert_eq!(
            decoded,
            r#"{"operation":"append","write_id":"durable-id","offset":12,"text":"α and \"1\":code"#
        );
        assert!(decode_prefix(&tool, r#"{"1":"append","1":"new"}"#).is_err());
    }

    #[test]
    fn write_array_guidance_preserves_retained_projection() {
        let native = ToolDefinition {
            name: "file.write".into(), description: "native write".into(),
            input_schema: json!({"type":"object","properties":{
                "operation":{"const":"new"},"files":{"type":"array","items":{"type":"object"}}
            }}),
        };
        let current = project_one(&native).unwrap();
        assert!(current.description.contains("never quoted JSON text"));
        let mut retained = current.clone();
        retained.description = retained.description.replacen(
            "files must be an actual JSON array, never quoted JSON text. Close every nested string, object and array before ending the call. Split long content with complete=false and append. ", "", 1,
        );
        assert_eq!(unproject(&current).unwrap(), native);
        assert_eq!(unproject(&retained).unwrap(), native);
        retained.description.push_str("unaccepted alteration");
        assert!(unproject(&retained).is_err());
    }
}

#[cfg(test)]
mod research_history_tests {
    use super::*;
    use crate::MessageId;
    #[test]
    fn named_research_and_retained_numeric_research_both_round_trip() {
        let source=ToolDefinition {name:"research.select".into(),description:"Read sources using named fields".into(),input_schema:json!({"type":"object","additionalProperties":false,"required":["operation","query"],"properties":{"operation":{"const":"search_web"},"query":{"type":"string"}}})};
        let fresh=project_one(&source).unwrap();
        let historical=project_one_with_modes(&source,true,false).unwrap();
        assert!(wire_schema(&fresh.input_schema)["properties"].get("operation").is_some());
        assert!(wire_schema(&fresh.input_schema).get(NAMED).is_none());
        assert!(wire_schema(&historical.input_schema)["properties"].get("1").is_some());
        let call=ToolCallProposal {call_id:MessageId::new(),name:source.name.clone(),arguments:json!({"operation":"search_web","query":"driver"})};
        for tool in [fresh,historical] {
            assert_eq!(unproject(&tool).unwrap(),source);
            let wire=encode(&tool,&call).unwrap();assert_eq!(decode(&tool,&wire).unwrap(),call);
            let retained:ToolDefinition=serde_json::from_value(serde_json::to_value(&tool).unwrap()).unwrap();
            assert_eq!(decode(&retained,&wire).unwrap(),call);
        }
    }
}
