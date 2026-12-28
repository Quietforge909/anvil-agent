use jsonschema::{PatternOptions, Validator};
use serde_json::Value;
use std::io::{self, Write};
use std::sync::Arc;
use thiserror::Error;

/// Resource limits for one dynamic tool schema and its model-generated input.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolSchemaLimits {
    pub max_schema_bytes: usize,
    pub max_schema_nodes: usize,
    pub max_schema_depth: usize,
    pub max_argument_bytes: usize,
    pub max_regex_bytes: usize,
    pub max_regex_dfa_bytes: usize,
}

impl Default for ToolSchemaLimits {
    fn default() -> Self {
        Self {
            max_schema_bytes: 256 * 1024,
            max_schema_nodes: 4_096,
            max_schema_depth: 64,
            max_argument_bytes: 1024 * 1024,
            max_regex_bytes: 256 * 1024,
            max_regex_dfa_bytes: 512 * 1024,
        }
    }
}

/// Reusable compiled validator for one controller-declared tool schema.
#[derive(Clone, Debug)]
pub struct ToolSchemaValidator {
    validator: Arc<Validator>,
    max_argument_bytes: usize,
}

#[derive(Debug, Error, PartialEq)]
pub enum ToolSchemaError {
    #[error("tool schema root must be an object")]
    RootNotObject,
    #[error("tool schema exceeds {limit} nodes")]
    TooManyNodes { limit: usize },
    #[error("tool schema exceeds depth {limit}")]
    TooDeep { limit: usize },
    #[error("tool schema exceeds {limit} serialized bytes")]
    SchemaTooLarge { limit: usize },
    #[error("external tool-schema reference is forbidden: {reference}")]
    ExternalReference { reference: String },
    #[error("tool schema is invalid: {message}")]
    InvalidSchema { message: String },
    #[error("tool schema dialect is not the required Draft 2020-12: {dialect}")]
    UnsupportedDialect { dialect: String },
    #[error("tool arguments must be an object")]
    ArgumentsNotObject,
    #[error("tool arguments exceed {limit} serialized bytes")]
    ArgumentsTooLarge { limit: usize },
    #[error("tool arguments do not match schema at {instance_path} (schema {schema_path})")]
    InvalidArguments {
        instance_path: String,
        schema_path: String,
    },
    #[error("tool output must be an object")]
    OutputNotObject,
    #[error("tool output does not match schema at {instance_path} (schema {schema_path})")]
    InvalidOutput {
        instance_path: String,
        schema_path: String,
    },
}

impl ToolSchemaValidator {
    /// Compile one bounded, offline Draft 2020-12 tool schema.
    ///
    /// # Errors
    ///
    /// Returns [`ToolSchemaError`] when the schema exceeds its limits,
    /// references an external resource, selects another dialect, or fails
    /// compilation.
    pub fn compile(schema: &Value, limits: ToolSchemaLimits) -> Result<Self, ToolSchemaError> {
        if !schema.is_object() {
            return Err(ToolSchemaError::RootNotObject);
        }
        inspect_value_limits(schema, limits)?;
        reject_external_references(schema)?;
        if serialized_size_exceeds(schema, limits.max_schema_bytes) {
            return Err(ToolSchemaError::SchemaTooLarge {
                limit: limits.max_schema_bytes,
            });
        }
        let validator = jsonschema::draft202012::options()
            .with_pattern_options(
                PatternOptions::regex()
                    .size_limit(limits.max_regex_bytes)
                    .dfa_size_limit(limits.max_regex_dfa_bytes),
            )
            .should_validate_formats(true)
            .should_ignore_unknown_formats(false)
            .build(schema)
            .map_err(|error| ToolSchemaError::InvalidSchema {
                message: bounded_message(&error.to_string(), 512),
            })?;
        Ok(Self {
            validator: Arc::new(validator),
            max_argument_bytes: limits.max_argument_bytes,
        })
    }

    /// Validate one model-generated argument object.
    ///
    /// # Errors
    ///
    /// Returns [`ToolSchemaError`] when the arguments are not an object, exceed
    /// the byte limit, or do not satisfy the compiled tool schema.
    pub fn validate(&self, arguments: &Value) -> Result<(), ToolSchemaError> {
        if !arguments.is_object() {
            return Err(ToolSchemaError::ArgumentsNotObject);
        }
        if serialized_size_exceeds(arguments, self.max_argument_bytes) {
            return Err(ToolSchemaError::ArgumentsTooLarge {
                limit: self.max_argument_bytes,
            });
        }
        self.validator
            .validate(arguments)
            .map_err(|error| ToolSchemaError::InvalidArguments {
                instance_path: bounded_message(&error.instance_path().to_string(), 512),
                schema_path: bounded_message(&error.schema_path().to_string(), 512),
            })
    }

    /// Validate adapter-produced output using its pinned schema. Response size
    /// is bounded by the adapter's file/transport/evidence contract, separately
    /// from the limit for model-generated arguments.
    ///
    /// # Errors
    ///
    /// Returns [`ToolSchemaError`] when the output is not an object or does not
    /// satisfy the compiled schema.
    pub fn validate_output(&self, output: &Value) -> Result<(), ToolSchemaError> {
        if !output.is_object() {
            return Err(ToolSchemaError::OutputNotObject);
        }
        self.validator
            .validate(output)
            .map_err(|error| ToolSchemaError::InvalidOutput {
                instance_path: bounded_message(&error.instance_path().to_string(), 512),
                schema_path: bounded_message(&error.schema_path().to_string(), 512),
            })
    }
}

fn inspect_value_limits(root: &Value, limits: ToolSchemaLimits) -> Result<(), ToolSchemaError> {
    let mut stack = vec![(root, 0_usize)];
    let mut nodes = 0_usize;
    while let Some((value, depth)) = stack.pop() {
        nodes = nodes.saturating_add(1);
        if nodes > limits.max_schema_nodes {
            return Err(ToolSchemaError::TooManyNodes {
                limit: limits.max_schema_nodes,
            });
        }
        if depth > limits.max_schema_depth {
            return Err(ToolSchemaError::TooDeep {
                limit: limits.max_schema_depth,
            });
        }
        match value {
            Value::Array(values) => {
                stack.extend(values.iter().map(|value| (value, depth + 1)));
            }
            Value::Object(values) => {
                stack.extend(values.values().map(|value| (value, depth + 1)));
            }
            _ => {}
        }
    }
    Ok(())
}

fn reject_external_references(root: &Value) -> Result<(), ToolSchemaError> {
    let mut schemas = vec![root];
    while let Some(schema) = schemas.pop() {
        let Some(object) = schema.as_object() else {
            continue;
        };
        if let Some(dialect) = object.get("$schema").and_then(Value::as_str)
            && !matches!(
                dialect,
                "https://json-schema.org/draft/2020-12/schema"
                    | "https://json-schema.org/draft/2020-12/schema#"
            )
        {
            return Err(ToolSchemaError::UnsupportedDialect {
                dialect: bounded_message(dialect, 512),
            });
        }
        for keyword in ["$ref", "$dynamicRef"] {
            if let Some(reference) = object.get(keyword).and_then(Value::as_str)
                && !reference.starts_with('#')
            {
                return Err(ToolSchemaError::ExternalReference {
                    reference: bounded_message(reference, 512),
                });
            }
        }
        for keyword in [
            "additionalProperties",
            "additionalItems",
            "contains",
            "contentSchema",
            "else",
            "if",
            "items",
            "not",
            "propertyNames",
            "then",
            "unevaluatedItems",
            "unevaluatedProperties",
        ] {
            if let Some(value) = object.get(keyword) {
                if let Some(array) = value.as_array() {
                    schemas.extend(array);
                } else {
                    schemas.push(value);
                }
            }
        }
        for keyword in ["allOf", "anyOf", "oneOf", "prefixItems"] {
            if let Some(values) = object.get(keyword).and_then(Value::as_array) {
                schemas.extend(values);
            }
        }
        for keyword in [
            "$defs",
            "definitions",
            "dependentSchemas",
            "patternProperties",
            "properties",
        ] {
            if let Some(values) = object.get(keyword).and_then(Value::as_object) {
                schemas.extend(values.values());
            }
        }
        if let Some(dependencies) = object.get("dependencies").and_then(Value::as_object) {
            schemas.extend(
                dependencies
                    .values()
                    .filter(|value| value.is_object() || value.is_boolean()),
            );
        }
    }
    Ok(())
}

fn serialized_size_exceeds(value: &Value, limit: usize) -> bool {
    let mut counter = BoundedWriter {
        written: 0,
        limit,
        exceeded: false,
    };
    serde_json::to_writer(&mut counter, value).is_err() || counter.exceeded
}

struct BoundedWriter {
    written: usize,
    limit: usize,
    exceeded: bool,
}

impl Write for BoundedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let Some(total) = self.written.checked_add(bytes.len()) else {
            self.exceeded = true;
            return Err(io::Error::other("serialized size overflow"));
        };
        if total > self.limit {
            self.exceeded = true;
            return Err(io::Error::other("serialized size limit exceeded"));
        }
        self.written = total;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn bounded_message(value: &str, limit: usize) -> String {
    if value.len() <= limit {
        return value.to_owned();
    }
    let mut end = limit;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &value[..end])
}

/// Explain missing/invalid selectors and operation-specific fields without weakening validation.
/// Uses schema positions only; never reads arbitrary const payloads as schemas.
pub fn operation_argument_hint(schema:&Value,args:&Value)->Option<String> {
    use std::collections::{BTreeMap,BTreeSet};
    fn collect<'a>(schema:&'a Value,root:&'a Value,args:&Value,out:&mut Vec<(usize,String,&'a Value)>,selectors:&mut BTreeMap<String,BTreeSet<String>>,depth:usize) {
        if depth>48{return;}
        if let Some(reference)=schema.get("$ref").and_then(Value::as_str).and_then(|r|r.strip_prefix('#')) {
            if let Some(target)=root.pointer(reference){collect(target,root,args,out,selectors,depth+1);}
        }
        if let Some(props)=schema.get("properties").and_then(Value::as_object) {
            for key in ["operation","action"] {
                if let Some(value)=props.get(key).and_then(|p|p.get("const")).and_then(Value::as_str) {
                    if schema.get("required").and_then(Value::as_array).is_some_and(|fields|fields.iter().any(|f|f.as_str()==Some(key))) {
                        selectors.entry(key.into()).or_default().insert(value.into());
                    }
                    if args.get(key).and_then(Value::as_str)==Some(value) {
                        let extra=args.as_object().into_iter().flat_map(|o|o.keys()).filter(|k|!props.contains_key(*k) && !matches!(k.as_str(),"thinking"|"thinking_reason")).count();
                        let missing=schema.get("required").and_then(Value::as_array).into_iter().flatten().filter(|k|k.as_str().is_some_and(|k|args.get(k).is_none())).count();
                        out.push((extra+missing,value.to_owned(),schema));
                    }
                }
            }
        }
        for key in ["oneOf","anyOf","allOf"] {if let Some(branches)=schema.get(key).and_then(Value::as_array){for branch in branches{collect(branch,root,args,out,selectors,depth+1);}}}
    }
    let args_object=args.as_object()?;
    let mut candidates=Vec::new();let mut selectors=BTreeMap::new();collect(schema,schema,args,&mut candidates,&mut selectors,0);candidates.sort_by_key(|r|r.0);
    if candidates.is_empty() {
        for (key,values) in selectors {
            let problem=match args_object.get(&key) {
                None=>format!("Missing required {key}"),
                Some(Value::String(value)) if !values.contains(value)=>format!("Unknown {key}"),
                Some(Value::String(_))=>continue,
                Some(_)=>format!("{key} must be a supported string"),
            };
            return Some(format!("{problem}. Supported values: {}. Choose one explicitly and send only that operation's fields; no operation was inferred or executed.",values.into_iter().collect::<Vec<_>>().join(", ")));
        }
        return None;
    }
    let (_,operation,branch)=candidates.first()?;let props=branch["properties"].as_object()?;
    let extra=args_object.keys().filter(|k|!props.contains_key(*k) && !matches!(k.as_str(),"thinking"|"thinking_reason")).cloned().collect::<Vec<_>>();
    let missing=branch.get("required").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).filter(|k|args.get(*k).is_none()).collect::<Vec<_>>();
    if extra.is_empty() && missing.is_empty(){return None;}
    Some(format!("Operation {operation}: unsupported fields [{}]; missing required fields [{}]. Allowed fields: {}.",extra.join(", "),missing.join(", "),props.keys().cloned().collect::<Vec<_>>().join(", ")))
}

#[cfg(test)]
mod operation_hint_tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn missing_unknown_and_wrong_type_selector_get_specific_non_invented_guidance() {
        let schema=json!({"$defs":{"load":{"properties":{"operation":{"const":"load"},"name":{"type":"string"}},"required":["operation","name"],"additionalProperties":false}},
            "oneOf":[{"$ref":"#/$defs/load"},{"properties":{"operation":{"const":"status"}},"required":["operation"],"additionalProperties":false}],
            "const":{"properties":{"operation":{"const":"not-a-real-operation"}},"required":["operation"]}});
        for (args,expected) in [(json!({"limit":3}),"Missing required operation"),(json!({"operation":3}),"operation must be a supported string"),(json!({"operation":"private-invalid-value"}),"Unknown operation")] {
            let hint=operation_argument_hint(&schema,&args).unwrap();
            assert!(hint.starts_with(expected),"{hint}");assert!(hint.contains("Supported values: load, status"));
            assert!(!hint.contains("private-invalid-value"));assert!(!hint.contains("not-a-real-operation"));
        }
        assert!(operation_argument_hint(&schema,&json!({"operation":"load","name":"skill"})).is_none());
        let extra=operation_argument_hint(&schema,&json!({"operation":"load","name":"skill","limit":6})).unwrap();
        assert!(extra.contains("unsupported fields [limit]"));
    }
}
