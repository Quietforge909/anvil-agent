//! Schema-guided decoding of serialized JSON parameters, never source text.
use crate::{ToolCallProposal, ToolDefinition, ToolSchemaLimits, ToolSchemaValidator};
use serde::{Deserialize, Deserializer, de::{self, MapAccess, SeqAccess, Visitor}};
use serde_json::{Map, Value};
use std::fmt;

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SyntaxRepair {
    pub field: String,
    pub appended: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveredCall {
    pub call: ToolCallProposal,
    pub repairs: Vec<SyntaxRepair>,
}

/// Original valid calls are unchanged. Only parameters explicitly typed as
/// non-string values qualify, and the complete decoded call must pass the same
/// request-bound schema. No keys or source-string contents are edited.
#[must_use]
pub fn recover(tool: &ToolDefinition, raw: &ToolCallProposal) -> Option<RecoveredCall> {
    if tool.name != raw.name { return None; }
    let schema = crate::tool_numbered::wire_schema(&tool.input_schema);
    let validator = ToolSchemaValidator::compile(&schema, ToolSchemaLimits::default()).ok()?;
    if validator.validate(&raw.arguments).is_ok() { return None; }
    let mut call = raw.clone();
    let mut repairs = Vec::new();
    let fields = call.arguments.as_object_mut()?;
    for (name, value) in fields {
        let Some(text) = value.as_str() else { continue; };
        let mut candidates = Vec::new();
        let mut unconstrained = false;
        property_schemas(&schema, name, &schema, 0, &mut candidates, &mut unconstrained);
        if unconstrained || candidates.is_empty() { continue; }
        let mut kinds = Vec::new();
        for candidate in candidates { types(candidate, &schema, 0, &mut kinds); }
        if kinds.contains(&"string") || kinds.contains(&"unknown") { continue; }
        let Some((parsed, appended)) = decode_parameter(text, &kinds) else { continue; };
        *value = parsed;
        repairs.push(SyntaxRepair { field: format!("/{}", name.replace('~', "~0").replace('/', "~1")), appended });
    }
    if repairs.is_empty() || validator.validate(&call.arguments).is_err() { return None; }
    Some(RecoveredCall { call, repairs })
}

fn property_schemas<'a>(schema: &'a Value, name: &str, root: &'a Value, depth: usize,
    out: &mut Vec<&'a Value>, unconstrained: &mut bool) {
    if depth > 32 { *unconstrained = true; return; }
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        if let Some(target) = reference.strip_prefix('#').and_then(|p| root.pointer(p)) {
            property_schemas(target, name, root, depth + 1, out, unconstrained);
        } else { *unconstrained = true; }
        return;
    }
    // A local property type applies to every sibling constraint. A oneOf that
    // merely selects command versus argv does not erase the global field type.
    // The complete schema still validates every constraint after decoding.
    if let Some(field) = schema.get("properties").and_then(|p| p.get(name)) {
        out.push(field);
        return;
    }
    let mut composed = false;
    for key in ["oneOf", "anyOf", "allOf"] {
        if let Some(branches) = schema.get(key).and_then(Value::as_array) {
            composed = true;
            for branch in branches { property_schemas(branch, name, root, depth + 1, out, unconstrained); }
        }
    }
    if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
        if let Some(field) = properties.get(name) { out.push(field); }
        else if schema.get("additionalProperties") != Some(&Value::Bool(false)) { *unconstrained = true; }
    } else if !composed && schema != &Value::Bool(false) { *unconstrained = true; }
}

fn types<'a>(schema: &'a Value, root: &'a Value, depth: usize, out: &mut Vec<&'a str>) {
    if depth > 32 { out.push("unknown"); return; }
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        if let Some(target) = reference.strip_prefix('#').and_then(|p| root.pointer(p)) {
            types(target, root, depth + 1, out);
        } else { out.push("unknown"); }
        return;
    }
    let mut known = false;
    if let Some(kind) = schema.get("type") {
        known = true;
        if let Some(kind) = kind.as_str() { out.push(kind); }
        else if let Some(kinds) = kind.as_array() { out.extend(kinds.iter().filter_map(Value::as_str)); }
    }
    for key in ["oneOf", "anyOf", "allOf"] {
        if let Some(branches) = schema.get(key).and_then(Value::as_array) {
            known = true;
            for branch in branches { types(branch, root, depth + 1, out); }
        }
    }
    if !known { out.push("unknown"); }
}

fn decode_parameter(text: &str, kinds: &[&str]) -> Option<(Value, String)> {
    match text.trim_start().as_bytes().first()? {
        b'[' if kinds.contains(&"array") => close_collection(text).filter(|(v, _)| v.is_array()),
        b'{' if kinds.contains(&"object") => close_collection(text).filter(|(v, _)| v.is_object()),
        _ if text.len() <= 262_144 => {
            let parsed = serde_json::from_str::<Unique>(text).ok()?.0;
            let allowed = parsed.is_number() && (kinds.contains(&"integer") || kinds.contains(&"number"))
                || parsed.is_boolean() && kinds.contains(&"boolean")
                || parsed.is_null() && kinds.contains(&"null");
            allowed.then_some((parsed, String::new()))
        }
        _ => None,
    }
}

fn close_collection(text: &str) -> Option<(Value, String)> {
    if text.len() > 262_144 { return None; }
    let mut stack = Vec::new();
    let mut quoted = false;
    let mut escaped = false;
    for byte in text.bytes() {
        if quoted {
            if escaped { escaped = false; }
            else if byte == b'\\' { escaped = true; }
            else if byte == b'"' { quoted = false; }
            continue;
        }
        match byte {
            b'"' => quoted = true,
            b'[' => stack.push(b']'),
            b'{' => stack.push(b'}'),
            b']' | b'}' if stack.pop() != Some(byte) => return None,
            _ => (),
        }
        if stack.len() > 32 { return None; }
    }
    if quoted || escaped { return None; }
    let appended: String = stack.iter().rev().map(|c| char::from(*c)).collect();
    let mut complete = text.to_owned();
    complete.push_str(&appended);
    // Reject duplicate keys rather than silently selecting a replacement value.
    let parsed: Unique = serde_json::from_str(&complete).ok()?;
    Some((parsed.0, appended))
}

struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct JsonVisitor;
        impl<'de> Visitor<'de> for JsonVisitor {
            type Value = Unique;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result { f.write_str("JSON with unique keys") }
            fn visit_unit<E: de::Error>(self) -> Result<Unique, E> { Ok(Unique(Value::Null)) }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Unique, E> { Ok(Unique(v.into())) }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Unique, E> { Ok(Unique(v.into())) }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Unique, E> { Ok(Unique(v.into())) }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Unique, E> {
                serde_json::Number::from_f64(v).map(|n| Unique(n.into())).ok_or_else(|| E::custom("nonfinite number"))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Unique, E> { Ok(Unique(v.into())) }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Unique, A::Error> {
                let mut values = Vec::new();
                while let Some(Unique(value)) = seq.next_element()? { values.push(value); }
                Ok(Unique(Value::Array(values)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Unique, A::Error> {
                let mut values = Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if values.contains_key(&key) { return Err(de::Error::custom("duplicate key")); }
                    let Unique(value) = map.next_value()?;
                    values.insert(key, value);
                }
                Ok(Unique(Value::Object(values)))
            }
        }
        deserializer.deserialize_any(JsonVisitor)
    }
}
