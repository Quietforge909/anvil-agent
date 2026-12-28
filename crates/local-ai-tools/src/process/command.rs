//! Existing canonical argv request shared by native process transports.
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessRunRequest {
    pub program: String,
    pub arguments: Vec<String>,
    #[serde(deserialize_with = "deserialize_required_working_directory")]
    #[schemars(required, schema_with = "nullable_working_directory_schema")]
    pub working_directory: Option<String>,
    #[serde(default)]
    pub environment: BTreeMap<String, String>,
    pub timeout_ms: u64,
}

// Normalize the explicit shell form once, before any supervisor or runner uses
// the request. Serialization remains canonical argv for recovery journals.
impl<'de> Deserialize<'de> for ProcessRunRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut value = serde_json::Value::deserialize(deserializer)?;
        if let Some(object) = value.as_object_mut() {
            if object.contains_key("command") {
                if object.contains_key("program") || object.contains_key("arguments") {
                    return Err(serde::de::Error::custom(
                        "choose command OR program + arguments; do not combine forms",
                    ));
                }
                let command = object.remove("command").unwrap();
                let command = command
                    .as_str()
                    .filter(|s| !s.is_empty() && s.len() <= 1_048_576)
                    .ok_or_else(|| {
                        serde::de::Error::custom(
                            "command must be a nonempty string of at most 1048576 bytes",
                        )
                    })?;
                object.insert("program".into(), serde_json::json!("bash"));
                object.insert("arguments".into(), serde_json::json!(["-c", command]));
            }
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Direct {
            program: String,
            arguments: Vec<String>,
            #[serde(deserialize_with = "deserialize_required_working_directory")]
            working_directory: Option<String>,
            #[serde(default)]
            environment: BTreeMap<String, String>,
            timeout_ms: u64,
        }
        let direct: Direct = serde_json::from_value(value).map_err(serde::de::Error::custom)?;
        Ok(Self {
            program: direct.program,
            arguments: direct.arguments,
            working_directory: direct.working_directory,
            environment: direct.environment,
            timeout_ms: direct.timeout_ms,
        })
    }
}

fn deserialize_required_working_directory<'de, D>(
    deserializer: D,
) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer)
}

fn nullable_working_directory_schema(_generator: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": ["string", "null"]})
}
