//! Clean model-facing writes; legacy execution contracts remain private.
use super::*;
pub(super) fn project(tool: &mut ToolDefinition, version: u8) -> bool {
    if tool.name != "file.write"
        || !tool
            .input_schema
            .get("oneOf")
            .and_then(Value::as_array)
            .is_some_and(|bs| {
                bs.iter().any(|b| {
                    b.pointer("/properties/operation/enum")
                        .and_then(Value::as_array)
                        .is_some_and(|ops| ops.contains(&json!("complete")))
                })
            })
    {
        return false;
    }
    if version == 0 || version == 2 {
        return project_legacy(tool);
    }
    let source = tool.input_schema.clone();
    let mut batch_files = None;
    let mut branches=source["oneOf"].as_array().unwrap().iter().filter_map(|b|{
        let op=&b["properties"]["operation"];
        if op["const"]=="new" || op["enum"].as_array().is_some_and(|ops|ops.contains(&json!("complete"))) && b["properties"].get("file").is_some(){return None;}
        let mut branch=b.clone();
        if op["const"]=="append" {
            if let Some(p)=branch["properties"].as_object_mut(){
                p.remove("complete");
                p.insert("publish".into(),json!({"type":"boolean","default":false,"description":"true requests publication with this final chunk; false or omitted keeps it staged. Existing-file replacements retain their explicit replace/preimage guard."}));
            }
            if let Some(r)=branch["required"].as_array_mut(){r.retain(|v|v!="complete");}
        }
        Some(branch)
    }).collect::<Vec<_>>();
    // A distinct operation avoids conflicting batch-wide completion flags.
    // Derive the file shape from the native contract so limits stay intact.
    if let Some(original) = source["oneOf"].as_array().unwrap().iter().find(|b| {
        b["properties"]["operation"]["const"] == "new" && b["properties"].get("files").is_some()
    }) {
        let mut batch = original.clone();
        let mut files = resolve(&batch["properties"]["files"], &source);
        let mut item = resolve(&files["items"], &source);
        if let Some(properties) = item["properties"].as_object_mut()
            && let Some(mut flag) = properties.remove("complete")
        {
            flag["description"] = json!(
                "true publishes this file; false retains its unfinished content. Choose independently for each batch entry."
            );
            properties.insert("publish".into(), flag);
            if let Some(required) = item["required"].as_array_mut() {
                for field in required {
                    if field == "complete" {
                        *field = json!("publish");
                    }
                }
            }
            files["items"] = item;
            batch["properties"]["files"] = files.clone();
            batch["properties"]["operation"] = json!({"const":"batch"});
            batch_files = Some(files);
            branches.push(batch);
        }
    }
    tool.input_schema["oneOf"] = json!(branches);
    if let Some(p) = tool
        .input_schema
        .get_mut("properties")
        .and_then(Value::as_object_mut)
    {
        for k in ["complete", "file", "writes"] {
            p.remove(k);
        }
        p.insert("publish".into(), json!({"type":"boolean"}));
        if let Some(files) = batch_files {
            let original = source["properties"].get("files").cloned();
            p.insert(
                "files".into(),
                original.map_or_else(
                    || files.clone(),
                    |old| json!({"type":"array","anyOf":[old,files]}),
                ),
            );
        }
    }
    let defs = tool
        .input_schema
        .get("$defs")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut used = std::collections::BTreeSet::new();
    refs(&tool.input_schema, &defs, &mut used);
    if let Some(d) = tool
        .input_schema
        .get_mut("$defs")
        .and_then(Value::as_object_mut)
    {
        d.retain(|k, _| used.contains(k));
    }
    tool.description = crate::tool_compact::simple_write_guidance(&tool.input_schema).unwrap_or(GUIDANCE).into();
    true
}
// Pending requests retain the exact previously supplied interface. New
// requests use the one-call contract above, without rewriting saved intent.
fn project_legacy(tool: &mut ToolDefinition) -> bool {
    let branches = tool.input_schema["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|b| {
            let op = &b["properties"]["operation"];
            if op["const"] == "new"
                || op["enum"]
                    .as_array()
                    .is_some_and(|ops| ops.contains(&json!("complete")))
                    && b["properties"].get("file").is_some()
            {
                return None;
            }
            let mut branch = b.clone();
            if op["const"] == "append" {
                if let Some(p) = branch["properties"].as_object_mut() {
                    p.remove("complete");
                }
                if let Some(r) = branch["required"].as_array_mut() {
                    r.retain(|v| v != "complete");
                }
            }
            Some(branch)
        })
        .collect::<Vec<_>>();
    tool.input_schema["oneOf"] = json!(branches);
    if let Some(p) = tool
        .input_schema
        .get_mut("properties")
        .and_then(Value::as_object_mut)
    {
        for k in ["complete", "file", "writes"] {
            p.remove(k);
        }
    }
    let defs = tool
        .input_schema
        .get("$defs")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut used = std::collections::BTreeSet::new();
    refs(&tool.input_schema, &defs, &mut used);
    if let Some(d) = tool
        .input_schema
        .get_mut("$defs")
        .and_then(Value::as_object_mut)
    {
        d.retain(|k, _| used.contains(k));
    }
    tool.description = crate::tool_compact::simple_write_guidance(&tool.input_schema).unwrap_or(LEGACY_GUIDANCE).into();
    true
}
fn resolve(schema: &Value, root: &Value) -> Value {
    let mut value = schema.clone();
    for _ in 0..24 {
        let Some(target) = value
            .get("$ref")
            .and_then(Value::as_str)
            .and_then(|r| r.strip_prefix('#'))
            .and_then(|r| root.pointer(r))
        else {
            break;
        };
        let mut expanded = target.clone();
        if let (Some(dst), Some(src)) = (expanded.as_object_mut(), value.as_object()) {
            for (k, v) in src {
                if k != "$ref" {
                    dst.insert(k.clone(), v.clone());
                }
            }
        }
        value = expanded;
    }
    value
}
fn refs(
    v: &Value,
    defs: &serde_json::Map<String, Value>,
    used: &mut std::collections::BTreeSet<String>,
) {
    match v {
        Value::Object(o) => {
            if let Some(r) = o
                .get("$ref")
                .and_then(Value::as_str)
                .and_then(|s| s.strip_prefix("#/$defs/"))
            {
                let name = r
                    .split('/')
                    .next()
                    .unwrap()
                    .replace("~1", "/")
                    .replace("~0", "~");
                if used.insert(name.clone()) {
                    if let Some(s) = defs.get(&name) {
                        refs(s, defs, used);
                    }
                }
            }
            for (k, x) in o {
                if k != "$defs" && !k.starts_with("x-local-ai-") {
                    refs(x, defs, used);
                }
            }
        }
        Value::Array(xs) => {
            for x in xs {
                refs(x, defs, used)
            }
        }
        _ => {}
    }
}
pub const GUIDANCE: &str = "Write project-relative files. operation=complete publishes; stage retains unfinished content. Choose path+text for one file OR files:[{path,text}] for1–8 files. Mixed completion: operation=batch,files:[{path,text,publish:true|false}]; each entry requires publish. stage/batch return write_id,next_offset for unfinished files. append: write_id,offset=next_offset,text=new content; optional publish=true appends and requests publication, false/omitted keeps it staged. Existing-file replacements require replace and retain preimage checks. finish publishes a staged new file; inspect staged=true reads draft content; otherwise reads existing target; skip discards it; rebase reconciles a staged target. No complete boolean or file wrapper. Interrupted content stays staged. Read via file.read; edit via file.patch. Writing code does not execute it.";
pub const LEGACY_GUIDANCE: &str = "Write project files. operation=complete publishes; operation=stage retains unfinished content. Choose path:string + text:string for one file OR files:[{path,text}] for1–8 files. Paths are project-relative. No file wrapper or complete boolean. stage returns write_id,next_offset. operation=append uses that write_id,offset=next_offset,text=new content; it retains content. finish publishes a staged new file; replace publishes a staged existing-file replacement after its captured preimage check. inspect reads staged state; skip discards it; rebase reconciles a staged target. Interrupted content stays staged. Read via file.read; edit lines via file.patch. Writing code does not execute it.";
pub(super) fn decode(call: &mut ToolCallProposal) {
    if call.name != "file.write" {
        return;
    }
    if call.arguments["operation"] == "append" {
        let args = call
            .arguments
            .as_object_mut()
            .expect("validated arguments object");
        let publish = args.remove("publish").unwrap_or(json!(false));
        args.insert("complete".into(), publish);
    } else if call.arguments["operation"] == "batch" {
        call.arguments["operation"] = json!("new");
        for file in call.arguments["files"]
            .as_array_mut()
            .expect("validated files array")
        {
            let fields = file.as_object_mut().expect("validated file object");
            let publish = fields.remove("publish").expect("validated publish flag");
            fields.insert("complete".into(), publish);
        }
    }
}

pub(super) fn encode_version(call: &mut ToolCallProposal, version: u8) -> Result<(), String> {
    if version == 2 && call.name == "file.write" {
        if call.arguments["operation"] == "append" {
            let fields=call.arguments.as_object_mut().ok_or("append arguments object required")?;
            if fields.remove("complete").is_some_and(|v|v!=false) {
                return Err("append retains content; publish with a separate finish or replace call".into());
            }
        } else if call.arguments["operation"] == "new" {
            let files=call.arguments["files"].as_array_mut().ok_or("native files required")?;
            let complete=files.first().and_then(|f|f["complete"].as_bool()).ok_or("native completion flag required")?;
            if files.iter().any(|f|f["complete"].as_bool()!=Some(complete)) {
                return Err("mixed completion requires separate complete and stage calls".into());
            }
            for file in files {file.as_object_mut().ok_or("native file object required")?.remove("complete");}
            call.arguments["operation"]=json!(if complete {"complete"} else {"stage"});
        }
        return Ok(());
    }
    if call.name == "file.write" && call.arguments["operation"] == "append" {
        let fields = call
            .arguments
            .as_object_mut()
            .ok_or("append arguments object required")?;
        let value = fields
            .remove("complete")
            .ok_or("native append requires complete")?;
        if !value.is_boolean() {
            return Err("native append complete must be boolean".into());
        }
        if value == true {
            fields.insert("publish".into(), value);
        }
    } else if call.name == "file.write" && call.arguments["operation"] == "new" {
        let files = call
            .arguments
            .get_mut("files")
            .and_then(Value::as_array_mut)
            .ok_or("native batch files required")?;
        for file in files {
            let fields = file
                .as_object_mut()
                .ok_or("native batch file object required")?;
            let flag = fields
                .remove("complete")
                .ok_or("native batch requires per-file complete")?;
            if !flag.is_boolean() {
                return Err("native batch complete must be boolean".into());
            }
            fields.insert("publish".into(), flag);
        }
        call.arguments["operation"] = json!("batch");
    }
    Ok(())
}
