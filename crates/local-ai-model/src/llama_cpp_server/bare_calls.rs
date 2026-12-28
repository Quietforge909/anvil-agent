//! Opt-in scalar call syntax for three native tools. No expression evaluation.
use super::*;

pub(super) fn enabled() -> bool {
    local_ai_core::tool_presentation::var("LOCAL_AI_TOOL_CALL_SYNTAX").as_deref() == Ok("bare-pilot")
}

pub(super) fn signature(name: &str) -> Option<&'static str> {
    if !enabled() {
        return None;
    }
    match name {
        "project.map" => Some(
            "project.map(max_files=INT?, max_symbols=INT?, max_references=INT?). All limits default to 32 and accept 1..512. project.map() uses defaults.",
        ),
        "project.instructions" => Some(
            "project.instructions(target_path=PATH, token_budget=INT?). Budget defaults to 2048 and accepts 1..16384. Example: project.instructions(target_path=.)",
        ),
        "skill" => Some(
            "skill(operation=load, name=NAME, version=VERSION?, stage=INT?, step=INT?, overview=BOOL?). Also skill(operation=search,query=TEXT,limit=INT?), skill(operation=status), skill(operation=unload,name=NAME), skill(operation=read_resource,name=NAME,path=PATH,byte_start=INT?). Keep operation inside skill(...), e.g. skill(operation=status). Version is text internally; version=2 preserves version 2. Other skill operations use native JSON and catalog.explore for their full contract.",
        ),
        _ => None,
    }
}

fn text_field(name: &str, key: &str) -> bool {
    match name {
        "project.instructions" => key == "target_path",
        "skill" => matches!(
            key,
            "operation" | "action" | "name" | "version" | "path" | "query"
        ),
        _ => false,
    }
}

fn parse(name: &str, body: &str) -> Result<Value, String> {
    let mut fields = Map::new();
    let mut rest = body.trim();
    while !rest.is_empty() {
        let (key, tail) = rest.split_once('=').ok_or("expected field=value")?;
        let key = key.trim();
        if key.is_empty()
            || key.len() > 64
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err("invalid field name".into());
        }
        let tail = tail.trim_start();
        let (value, remaining) = if tail.starts_with('"') {
            let mut stream = serde_json::Deserializer::from_str(tail).into_iter::<String>();
            let value = stream
                .next()
                .ok_or("missing text")?
                .map_err(|_| "invalid quoted text")?;
            (json!(value), &tail[stream.byte_offset()..])
        } else {
            let end = tail.find(',').unwrap_or(tail.len());
            let token = tail[..end].trim();
            if token.is_empty()
                || !token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_./:-".contains(&b))
            {
                return Err("quote text containing whitespace or separators".into());
            }
            let value = if token == "null" {
                Value::Null
            } else if text_field(name, key) {
                json!(token)
            } else {
                serde_json::from_str(token).map_err(|_| "expected number or boolean")?
            };
            (value, &tail[end..])
        };
        if fields.insert(key.into(), value).is_some() {
            return Err("duplicate field".into());
        }
        rest = remaining.trim();
        if rest.is_empty() {
            break;
        }
        rest = rest
            .strip_prefix(',')
            .ok_or("expected comma between fields")?
            .trim_start();
        if rest.is_empty() {
            return Err("missing field after comma".into());
        }
    }
    Ok(Value::Object(fields))
}

/// Only a whole assistant message naming a declared pilot tool is a call.
/// Malformed attempts go to the normal schema rejection path, with no execution.
pub(super) fn decode(text: &str, tools: &[ToolDefinition]) -> Option<ToolCallProposal> {
    if !enabled() || text.len() > 8192 {
        return None;
    }
    let trimmed = text.trim();
    let (name, body) = trimmed.split_once('(')?;
    if signature(name).is_none() || !tools.iter().any(|tool| tool.name == name) {
        return None;
    }
    let args = body
        .strip_suffix(')')
        .ok_or_else(|| "missing closing parenthesis".to_owned())
        .and_then(|body| parse(name, body));
    Some(ToolCallProposal {
        call_id: MessageId::new(),
        name: name.into(),
        arguments: args.unwrap_or_else(|error| json!({"_compact_syntax_error":error})),
    })
}

pub(super) fn arrange(body: &mut Value) {
    if !enabled() {
        return;
    }
    body["chat_template_kwargs"]["platform_bare_call_tools"] =
        json!(["skill", "project.map", "project.instructions"]);
    if let Some(messages) = body["messages"].as_array_mut() {
        for message in messages {
            if let Some(calls) = message["tool_calls"].as_array_mut() {
                for call in calls {
                    let name = call["function"]["name"].as_str().unwrap_or("");
                    if signature(name).is_none() {
                        continue;
                    }
                    let args = if let Some(text) = call["function"]["arguments"].as_str() {
                        serde_json::from_str::<Value>(text).ok()
                    } else {
                        Some(call["function"]["arguments"].clone())
                    };
                    if let Some(args) = args.and_then(|value| value.as_object().cloned()) {
                        let parts = args
                            .iter()
                            .map(|(key, value)| {
                                let value = value
                                    .as_str()
                                    .filter(|text| {
                                        !text.is_empty()
                                            && text.bytes().all(|b| {
                                                b.is_ascii_alphanumeric() || b"_./:-".contains(&b)
                                            })
                                            && !matches!(*text, "null" | "true" | "false")
                                    })
                                    .map(str::to_owned)
                                    .unwrap_or_else(|| value.to_string());
                                format!("{key}={value}")
                            })
                            .collect::<Vec<_>>();
                        call["platform_bare_call"] = json!(format!("{name}({})", parts.join(", ")));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scalar_calls_preserve_types_and_never_evaluate_text() {
        assert_eq!(
            parse(
                "skill",
                "operation=load, name=daily-portfolio-research, version=2"
            )
            .unwrap(),
            json!({"operation":"load","name":"daily-portfolio-research","version":"2"})
        );
        assert_eq!(parse("project.map", "").unwrap(), json!({}));
        assert_eq!(
            parse("project.instructions", "target_path=., token_budget=2048").unwrap(),
            json!({"target_path":".","token_budget":2048})
        );
        let mut query = String::from("files, versions and ");
        query.push(char::from(34));
        query.push_str("quotes");
        query.push(char::from(34));
        let wire = format!("operation=search, query={}", json!(query));
        assert_eq!(parse("skill", &wire).unwrap()["query"], query);
        for body in [
            "max_files=1,max_files=2",
            "max_files=1,",
            "max_files=run()",
            "max_files=x y",
            r#"max_files="x" trailing"#,
        ] {
            assert!(parse("project.map", body).is_err(), "{body}");
        }
    }
}
