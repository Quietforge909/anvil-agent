//! Versioned compact selectors. Numeric engine contracts are never changed.
use super::*;

fn selector() -> Value {
    json!({"type":"string","minLength":1,"maxLength":64,
        "pattern":"^[ \\t]*[1-9][0-9]{0,19}[ \\t]*(;[ \\t]*[1-9][0-9]{0,19}[ \\t]*)?$",
        "description":"1-based inclusive lines: \"100\" selects line 100; \"100;150\" selects lines 100 through 150. Spaces are allowed. End must be >= start."})
}
fn references(schema: &mut Value) {
    let Some(obj) = schema.as_object_mut() else {
        return;
    };
    if let Some(required) = obj.get_mut("required").and_then(Value::as_array_mut) {
        for field in required.iter_mut() {
            if matches!(field.as_str(), Some("start_line" | "end_line")) {
                *field = json!("line");
            }
        }
        required.dedup();
    }
    if let Some(deps) = obj
        .get_mut("dependentRequired")
        .and_then(Value::as_object_mut)
    {
        deps.remove("end_line");
        if deps.is_empty() {
            obj.remove("dependentRequired");
        }
    }
    for key in ["oneOf", "anyOf", "allOf"] {
        if let Some(branches) = obj.get_mut(key).and_then(Value::as_array_mut) {
            for branch in branches.iter_mut() {
                references(branch);
            }
            branches.dedup();
        }
    }
    for key in ["not", "if", "then", "else"] {
        if let Some(child) = obj.get_mut(key) {
            references(child);
        }
    }
}
fn replace_bounds(schema: &mut Value) -> bool {
    let Some(props) = schema.get_mut("properties").and_then(Value::as_object_mut) else {
        return false;
    };
    if !props.contains_key("start_line") {
        return false;
    }
    props.remove("start_line");
    props.remove("end_line");
    props.insert("line".into(), selector());
    references(schema);
    true
}
fn read(schema: &mut Value) -> bool {
    if schema.get("properties").is_none() {
        let mut changed=false;
        if let Some(branches)=schema.get_mut("oneOf").and_then(Value::as_array_mut){for branch in branches {changed|=read(branch);}}
        return changed;
    }
    if !replace_bounds(schema) {
        return false;
    }
    if schema["properties"].get("mode").is_none(){return true;}
    let mut mode = "file reads text or directory entries; line=\"100\" reads one line, line=\"100;150\" reads an inclusive range. Omit line for the default first page. function requires functions and forbids line.".to_owned();
    if schema["properties"].get("offset_bytes").is_some() {
        mode.push_str(" binary returns format, size, SHA-256 and hex using offset_bytes and max_bytes; omit line.");
    }
    schema["properties"]["mode"]["description"] = json!(mode);
    if let Some(desc) = schema
        .pointer("/properties/functions/description")
        .and_then(Value::as_str)
        .map(str::to_owned)
    {
        schema["properties"]["functions"]["description"] =
            json!(desc.replace("start_line/end_line", "line"));
    }
    true
}
fn patch(schema: &mut Value) -> bool {
    let mut changed = false;
    for field in ["ranges", "edits"] {
        if let Some(items) = schema.pointer_mut(&format!("/properties/{field}/items")) {
            changed |= replace_bounds(items);
            if let Some(line) = items.pointer_mut("/properties/line/description") {
                let suffix = if field == "ranges" {
                    " Required target. Insert modes require one line; line 1 inserts into an existing empty file."
                } else {
                    " Optional: omit to search the whole file for old text."
                };
                *line = json!(format!("{}{}", line.as_str().unwrap_or_default(), suffix));
            }
        }
    }
    changed
}
pub(super) fn project(tool: &mut ToolDefinition, version: u8) -> Result<bool, String> {
    if version == 0 || !matches!(tool.name.as_str(), "file.read" | "file.patch" | "file") {
        return Ok(false);
    }
    if version != 1 {
        return Err("unsupported compact line selector version".into());
    }
    let changed = match tool.name.as_str() {
        "file.read" => read(&mut tool.input_schema),
        "file.patch" => patch(&mut tool.input_schema),
        _ => {
            let mut changed = false;
            if let Some(branches) = tool
                .input_schema
                .get_mut("oneOf")
                .and_then(Value::as_array_mut)
            {
                for branch in branches {
                    match branch
                        .pointer("/properties/action/const")
                        .and_then(Value::as_str)
                    {
                        Some("read") => changed |= read(branch),
                        Some("patch") => changed |= patch(branch),
                        _ => {}
                    }
                }
            }
            changed
        }
    };
    if changed {
        if tool.name == "file.read" {
            let old = "Read files or directory entries. start_line alone=one line; paired or omitted bounds return up to128 lines. next_start_line continues. Function mode reads full bodies/searches siblings; no line bounds. save_for_next_turn requests post-compaction reuse.";
            let guide = "Read files or directory entries. line=\"100\" reads one line; line=\"100;150\" reads an inclusive range, returning up to128 lines. Omit line for the default first page. Continue from returned next_start_line with another line selector. Function mode reads full bodies/searches siblings; omit line. save_for_next_turn requests post-compaction reuse.";
            if tool.description.contains(old) {
                tool.description = tool.description.replace(old, guide);
            } else {
                tool.description.push(' ');
                tool.description.push_str(guide);
            }
        } else {
            tool.description=tool.description.replace("start_line alone=one line; paired or omitted bounds return up to128 lines.","line=\"100\" selects one line; line=\"100;150\" selects an inclusive range, up to128 returned lines. Omit line for the default first page.");
            tool.description.push_str(" Compact line selectors: \"100\" selects one line; \"100;150\" selects an inclusive range. ranges entries require line plus new_lines; edits entries may include line to bound old-text matching, or omit it to search the whole file. Insert modes select one line. Existing atomicity, matching and overlap rules still apply.");
        }
    }
    Ok(changed)
}
pub(super) fn applies(call:&ToolCallProposal)->bool {
    matches!(call.name.as_str(),"file.read"|"file.patch") || call.name=="file" && matches!(call.arguments["action"].as_str(),Some("read"|"patch"))
}

fn parse(value: &Value) -> Result<(u64, Option<u64>), String> {
    let text = value
        .as_str()
        .ok_or("line must be a string: \"100\" or \"100;150\"")?;
    let fields = text.split(';').collect::<Vec<_>>();
    if fields.len() > 2 {
        return Err("line accepts one number or two numbers separated by one semicolon".into());
    }
    let number = |s: &str| -> Result<u64, String> {
        let s = s.trim_matches([' ', '\t']);
        if s.is_empty() || s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err("line numbers must be positive decimal integers starting at 1".into());
        }
        let value = s.parse::<u64>().map_err(|_| "line number is too large")?;
        usize::try_from(value).map_err(|_| "line number exceeds this platform's range")?;
        Ok(value)
    };
    let first = number(fields[0])?;
    let last = fields.get(1).map(|s| number(s)).transpose()?;
    if last.is_some_and(|last| last < first) {
        return Err("line range end must be >= its start; no action ran".into());
    }
    Ok((first, last))
}
fn bounds(args: &mut Value, encoding: bool) -> Result<(), String> {
    let Some(obj) = args.as_object_mut() else {
        return Err("line selector requires object arguments".into());
    };
    if encoding {
        if obj.contains_key("line") {
            return Err("canonical line bounds cannot include a compact line field".into());
        }
        let first = obj.remove("start_line");
        let last = obj.remove("end_line");
        match (first, last) {
            (Some(first), last) => {
                let first = first
                    .as_u64()
                    .filter(|n| *n > 0)
                    .ok_or("invalid canonical line start")?;
                let text = if let Some(last) = last {
                    format!(
                        "{first};{}",
                        last.as_u64().ok_or("invalid canonical line end")?
                    )
                } else {
                    first.to_string()
                };
                parse(&json!(text))?;
                obj.insert("line".into(), json!(text));
            }
            (None, Some(_)) => return Err("canonical ending line has no starting line".into()),
            _ => {}
        }
    } else {
        if obj.contains_key("start_line") || obj.contains_key("end_line") {
            return Err("compact calls use line only: \"100\" or \"100;150\"".into());
        }
        if let Some(line) = obj.remove("line") {
            let (first, last) = parse(&line)?;
            obj.insert("start_line".into(), json!(first));
            if let Some(last) = last {
                obj.insert("end_line".into(), json!(last));
            }
        }
    }
    Ok(())
}
fn convert(call: &mut ToolCallProposal, encoding: bool) -> Result<(), String> {
    let kind = if call.name == "file" {
        call.arguments["action"].as_str().unwrap_or("")
    } else {
        call.name.strip_prefix("file.").unwrap_or("")
    }
    .to_owned();
    match kind.as_str() {
        "read" => bounds(&mut call.arguments, encoding),
        "patch" => {
            for key in ["ranges", "edits"] {
                if let Some(entries) = call.arguments.get_mut(key).and_then(Value::as_array_mut) {
                    for entry in entries {
                        bounds(entry, encoding)?;
                    }
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}
pub(super) fn decode(call: &mut ToolCallProposal) -> Result<(), String> {
    convert(call, false)
}
pub(super) fn encode(call: &mut ToolCallProposal) -> Result<(), String> {
    convert(call, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn state(version: u8) -> OwnedToolState {
        OwnedToolState {
            workspace_revision: Sha256Digest::hash(b"current"),
            new_handle: crate::MessageId::new().to_string(),
            open_handles: vec![],
            open_write_ids: None,
            resources: Some(ToolResourceAvailability {
                line_range_version: version,
                ..Default::default()
            }),
        }
    }
    fn source(name: &str) -> ToolDefinition {
        let bounds = json!({"type":"object","properties":{"start_line":{"type":"integer","minimum":1},"end_line":{"type":"integer","minimum":1},"new_lines":{"type":"array","items":{"type":"string"}},"old":{"type":"string"},"new":{"type":"string"}},"dependentRequired":{"end_line":["start_line"]},"additionalProperties":false});
        let schema = if name == "file.read" {
            json!({"type":"object","properties":{"path":{"type":"string"},"mode":{"enum":["file","function"]},"functions":{"type":"array","items":{"type":"string"}},"start_line":{"type":"integer","minimum":1},"end_line":{"type":"integer","minimum":1}},"required":["path"],"dependentRequired":{"end_line":["start_line"]},"oneOf":[{"properties":{"mode":{"const":"file"}},"not":{"required":["functions"]}},{"properties":{"mode":{"const":"function"}},"required":["mode","functions"],"not":{"anyOf":[{"required":["start_line"]},{"required":["end_line"]}]}}],"additionalProperties":false})
        } else {
            let mut ranges = bounds.clone();
            ranges["required"] = json!(["start_line", "new_lines"]);
            let mut edits = bounds;
            edits["required"] = json!(["old", "new"]);
            json!({"type":"object","properties":{"path":{"type":"string"},"ranges":{"type":"array","items":ranges},"edits":{"type":"array","items":edits},"old_text":{"type":"string"},"new_text":{"type":"string"}},"required":["path"],"oneOf":[{"required":["ranges"]},{"required":["edits"]},{"required":["old_text","new_text"]}],"additionalProperties":false})
        };
        ToolDefinition {
            name: name.into(),
            description: "Original atomic matching and byte preservation rules.".into(),
            input_schema: schema,
        }
    }
    fn call(name: &str, args: Value) -> ToolCallProposal {
        ToolCallProposal {
            call_id: crate::MessageId::new(),
            name: name.into(),
            arguments: args,
        }
    }
    #[test]
    fn replacement_contract_covers_single_range_defaults_and_rejections() {
        let tool = super::super::project(&[source("file.read")], &state(1))
            .unwrap()
            .remove(0);
        let wire = crate::tool_numbered::wire_schema(&tool.input_schema);
        assert!(wire["properties"].get("start_line").is_none());
        assert!(wire["properties"].get("end_line").is_none());
        assert!(wire["properties"].get("line").is_some());
        for (args, expected) in [
            (
                json!({"path":"a","line":"100"}),
                json!({"path":"a","start_line":100}),
            ),
            (
                json!({"path":"a","line":" 100 ; 150 "}),
                json!({"path":"a","start_line":100,"end_line":150}),
            ),
            (json!({"path":"a"}), json!({"path":"a"})),
            (
                json!({"path":"a","mode":"function","functions":["main"]}),
                json!({"path":"a","mode":"function","functions":["main"]}),
            ),
        ] {
            let raw = call("file.read", args);
            let bound = super::super::decode(&tool, &raw).unwrap();
            assert_eq!(bound.arguments, expected);
            assert!(crate::tool_interface::validate_binding(
                std::slice::from_ref(&tool),
                &raw,
                &bound
            ));
        }
        for line in [
            json!("0"),
            json!("100;"),
            json!("150;100"),
            json!("1;2;3"),
            json!("-1"),
            json!("001"),
            json!(100),
            json!(null),
            json!("18446744073709551616"),
        ] {
            assert!(
                super::super::decode(&tool, &call("file.read", json!({"path":"a","line":line})))
                    .is_err(),
                "{line}"
            );
        }
        for args in [
            json!({"path":"a","start_line":1}),
            json!({"path":"a","line":"1","end_line":2}),
            json!({"path":"a","mode":"function","functions":["main"],"line":"1"}),
        ] {
            assert!(super::super::decode(&tool, &call("file.read", args)).is_err());
        }
    }
    #[test]
    fn both_patch_selectors_preserve_unbounded_matching_and_exact_binding() {
        let tool = super::super::project(&[source("file.patch")], &state(1))
            .unwrap()
            .remove(0);
        for field in ["ranges", "edits"] {
            let p = &tool.input_schema["properties"][field]["items"]["properties"];
            assert!(p.get("line").is_some());
            assert!(p.get("start_line").is_none());
            assert!(p.get("end_line").is_none());
        }
        for (args, want) in [
            (
                json!({"path":"a","ranges":[{"line":"2;3","new_lines":["b"]}]}),
                json!({"path":"a","ranges":[{"start_line":2,"end_line":3,"new_lines":["b"]}]}),
            ),
            (
                json!({"path":"a","edits":[{"line":"2","old":"a","new":"b"}]}),
                json!({"path":"a","edits":[{"start_line":2,"old":"a","new":"b"}]}),
            ),
            (
                json!({"path":"a","edits":[{"old":"a","new":"b"}]}),
                json!({"path":"a","edits":[{"old":"a","new":"b"}]}),
            ),
            (
                json!({"path":"a","old_text":"a","new_text":"b"}),
                json!({"path":"a","old_text":"a","new_text":"b"}),
            ),
        ] {
            assert_eq!(
                super::super::decode(&tool, &call("file.patch", args))
                    .unwrap()
                    .arguments,
                want
            );
        }
        assert!(
            super::super::decode(
                &tool,
                &call(
                    "file.patch",
                    json!({"path":"a","ranges":[{"new_lines":["b"]}]})
                )
            )
            .is_err()
        );
    }
    #[test]
    fn frozen_legacy_calls_and_new_calls_round_trip_after_reload() {
        for name in ["file.read", "file.patch"] {
            let original = source(name);
            let legacy = super::super::project(&[original.clone()], &state(0))
                .unwrap()
                .remove(0);
            assert!(legacy.input_schema.to_string().contains("start_line"));
            let frozen = state(1);
            let current = super::super::project(&[original.clone()], &frozen)
                .unwrap()
                .remove(0);
            let restored: ToolDefinition =
                serde_json::from_slice(&serde_json::to_vec(&current).unwrap()).unwrap();
            assert_eq!(
                super::super::sources(&[restored.clone()], &frozen).unwrap(),
                vec![original]
            );
            assert!(super::super::sources(&[restored.clone()], &state(0)).is_err());
            let args = if name == "file.read" {
                json!({"path":"a","start_line":1,"end_line":1})
            } else {
                json!({"path":"a","ranges":[{"start_line":1,"end_line":1,"new_lines":["b"]}]})
            };
            let native = call(name, args);
            let raw = super::super::encode(&restored, &native).unwrap();
            assert_eq!(super::super::decode(&restored, &raw).unwrap(), native);
            assert_eq!(
                crate::tool_interface::decode_call(&legacy, &native).unwrap(),
                native
            );
        }
    }
}
