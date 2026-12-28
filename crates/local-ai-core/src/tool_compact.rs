//! Optional model-wire representation; native contracts and validation stay pinned.
use crate::ToolDefinition;
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn children_mut(schema: &mut Value, visit: &mut impl FnMut(&mut Value)) {
    let Some(o) = schema.as_object_mut() else {
        return;
    };
    for key in ["properties", "patternProperties", "dependentSchemas"] {
        if let Some(map) = o.get_mut(key).and_then(Value::as_object_mut) {
            for v in map.values_mut() {
                visit(v);
            }
        }
    }
    for key in ["allOf", "anyOf", "oneOf", "prefixItems"] {
        if let Some(a) = o.get_mut(key).and_then(Value::as_array_mut) {
            for v in a {
                visit(v);
            }
        }
    }
    for key in [
        "items",
        "additionalProperties",
        "unevaluatedProperties",
        "unevaluatedItems",
        "propertyNames",
        "contains",
        "not",
        "if",
        "then",
        "else",
        "contentSchema",
    ] {
        if let Some(v) = o.get_mut(key) {
            visit(v);
        }
    }
}
fn safe(schema: &Value) -> bool {
    let Some(o) = schema.as_object() else {
        return true;
    };
    if [
        "$id",
        "$anchor",
        "$dynamicAnchor",
        "$dynamicRef",
        "$recursiveRef",
    ]
    .iter()
    .any(|k| o.contains_key(*k))
    {
        return false;
    }
    if let Some(r) = o.get("$ref").and_then(Value::as_str) {
        if !r.starts_with("#/$defs/") && !r.starts_with("#/definitions/") {
            return false;
        }
    }
    let mut okay = true;
    let mut copy = schema.clone();
    children_mut(&mut copy, &mut |v| okay &= safe(v));
    for key in ["$defs", "definitions"] {
        if let Some(d) = o.get(key).and_then(Value::as_object) {
            okay &= d.values().all(safe);
        }
    }
    okay
}
fn tally(schema: &Value, counts: &mut BTreeMap<String, (usize, Value)>) {
    if schema.is_object() {
        let key = schema.to_string();
        if key.len() >= 240 {
            let e = counts.entry(key).or_insert((0, schema.clone()));
            e.0 += 1;
        }
    }
    let mut copy = schema.clone();
    children_mut(&mut copy, &mut |v| tally(v, counts));
}
fn replace(schema: &Value, names: &BTreeMap<String, String>, skip: Option<&str>) -> Value {
    let key = schema.to_string();
    if skip != Some(key.as_str()) {
        if let Some(name) = names.get(&key) {
            return json!({"$ref":format!("#/$defs/{name}")});
        }
    }
    let mut out = schema.clone();
    children_mut(&mut out, &mut |v| *v = replace(v, names, None));
    out
}
// The XML parser determines coercion from a parameter's visible type. A local
// reference remains authoritative; repeat only its entailed type at that field.
fn visible_parameter_types(schema: &Value) -> Value {
    fn kind(node: &Value, root: &Value, depth: usize) -> Option<Value> {
        if depth > 24 {
            return None;
        }
        if let Some(t) = node.get("type") {
            return Some(t.clone());
        }
        for key in ["anyOf","oneOf"] {
            if let Some(branches)=node.get(key).and_then(Value::as_array) {
                let kinds:Option<Vec<Value>>=branches.iter().map(|b|kind(b,root,depth+1)).collect();
                if let Some(kinds) = kinds {
                    let mut types = std::collections::BTreeSet::new();
                    for kind in kinds {
                        match kind {
                            Value::String(name) => { types.insert(name); }
                            Value::Array(names) => {
                                for name in names { types.insert(name.as_str()?.to_owned()); }
                            }
                            _ => return None,
                        }
                    }
                    if types.len() == 1 { return Some(json!(types.first()?)); }
                    if !types.is_empty() { return Some(json!(types)); }
                }
            }
        }
        let reference = node.get("$ref")?.as_str()?.strip_prefix('#')?;
        kind(root.pointer(reference)?, root, depth + 1)
    }
    fn annotate(node: &mut Value, root: &Value) {
        if node.get("type").is_none() {
            if let Some(t) = kind(node, root, 0) {
                node["type"] = t;
            }
        }
        for key in ["anyOf", "oneOf"] {
            if let Some(a) = node.get_mut(key).and_then(Value::as_array_mut) {
                for v in a {
                    annotate(v, root);
                }
            }
        }
    }
    let mut out = schema.clone();
    if let Some(p) = out.get_mut("properties").and_then(Value::as_object_mut) {
        for v in p.values_mut() {
            annotate(v, schema);
        }
    }
    out
}
/// Expose entailed root parameter schemas for XML tool parsers. Original
/// branch validation remains authoritative; unsupported/scoped/cyclic forms stay unchanged.
#[must_use]
pub fn expose_xml_parameters(schema: &Value) -> Value {
    fn leaves<'a>(node:&'a Value,root:&'a Value,depth:usize,out:&mut Vec<&'a Value>)->bool {
        if depth>24 || out.len()>256 {return false;}
        let Some(o)=node.as_object() else{return false};
        if let Some(reference)=o.get("$ref").and_then(Value::as_str) {
            if o.keys().any(|k|!matches!(k.as_str(),"$ref"|"description"|"title")) {return false;}
            return reference.strip_prefix('#').and_then(|p|root.pointer(p)).is_some_and(|n|leaves(n,root,depth+1,out));
        }
        // A closed object's declared property constraints apply even when
        // nested unions/conditions narrow its valid forms. Expose those
        // entailed types without flattening or removing its conditions.
        if node["type"]=="object" && node["additionalProperties"]==false && node["properties"].is_object() {
            out.push(node);return true;
        }
        if let Some(branches)=o.get("anyOf").or_else(||o.get("oneOf")).and_then(Value::as_array) {
            if branches.is_empty() || o.contains_key("allOf") || (o.contains_key("anyOf") && o.contains_key("oneOf")) {return false;}
            if o.keys().any(|k|!matches!(k.as_str(),"$schema"|"$defs"|"definitions"|"title"|"description"|"type"|"properties"|"required"|"oneOf"|"anyOf")) {return false;}
            return branches.iter().all(|b|leaves(b,root,depth+1,out));
        }
        if node["type"]!="object" || node["additionalProperties"]!=false || !node["properties"].is_object() {return false;}
        out.push(node);true
    }
    // The retained Qwen XML grammar understands flat object oneOf, but its
    // generic parameter iterator silently ignores a union AST. Normalize only
    // annotation-only wrappers whose closed leaves are provably disjoint.
    fn wrappers(node:&Value,root:&Value,depth:usize)->bool {
        if depth>24 {return false;}
        if let Some(reference)=node.get("$ref").and_then(Value::as_str) {
            return reference.strip_prefix('#').and_then(|p|root.pointer(p)).is_some_and(|n|wrappers(n,root,depth+1));
        }
        if let Some(children)=node.get("anyOf").or_else(||node.get("oneOf")).and_then(Value::as_array) {
            return node.get("type").is_none_or(|kind|kind=="object") && node.as_object().unwrap().keys().all(|k|matches!(k.as_str(),"$schema"|"$defs"|"definitions"|"title"|"description"|"type"|"oneOf"|"anyOf"))
                && children.iter().all(|child|wrappers(child,root,depth+1));
        }
        true
    }
    fn disjoint(a:&Value,b:&Value)->bool {
        let ap=a["properties"].as_object().unwrap();let bp=b["properties"].as_object().unwrap();
        let required=|v:&Value|v["required"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_owned).collect::<Vec<_>>();
        if required(a).iter().any(|k|!bp.contains_key(k)) || required(b).iter().any(|k|!ap.contains_key(k)) {return true;}
        required(a).iter().any(|k|required(b).contains(k) && ap[k].get("const").is_some() && bp[k].get("const").is_some() && ap[k]["const"]!=bp[k]["const"])
    }
    if !safe(schema) { return schema.clone(); }
    if !(schema.get("anyOf").is_some() || schema.get("oneOf").is_some()) {
        return visible_parameter_types(schema);
    }
    let mut branches=vec![];
    if !leaves(schema,schema,0,&mut branches) || branches.is_empty(){return visible_parameter_types(schema);}
    let native_union=wrappers(schema,schema,0) && branches.iter().enumerate().all(|(i,a)|branches[i+1..].iter().all(|b|disjoint(a,b)));
    let native_branches=branches.iter().map(|b|(*b).clone()).collect::<Vec<_>>();
    let mut fields:BTreeMap<String,Vec<Value>>=BTreeMap::new();
    let mut common:Option<std::collections::BTreeSet<String>>=None;
    for b in branches {
        let props=b["properties"].as_object().unwrap();
        for (k,v) in props {let a=fields.entry(k.clone()).or_default();if !a.contains(v){a.push(v.clone());}}
        let required:std::collections::BTreeSet<String>=b["required"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_owned).collect();
        if !required.iter().all(|k|props.contains_key(k)){return schema.clone();}
        common=Some(match common {None=>required,Some(old)=>old.intersection(&required).cloned().collect()});
    }
    let mut properties:serde_json::Map<String,Value>=fields.into_iter().map(|(k,mut vs)|(k,if vs.len()==1{vs.remove(0)}else{json!({"anyOf":vs})})).collect();
    if let Some(existing)=schema.get("properties").and_then(Value::as_object){for(k,v)in existing{properties.insert(k.clone(),v.clone());}}
    let mut required=common.unwrap_or_default();required.extend(schema["required"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_owned));
    let mut out=schema.clone();
    if native_union {out.as_object_mut().unwrap().remove("anyOf");out["oneOf"]=json!(native_branches);}
    out["type"]=json!("object");out["properties"]=json!(properties);out["required"]=json!(required);
    visible_parameter_types(&out)
}

/// Factor exact repeated subschemas without traversing const/default/example data.
/// Scoped IDs and references to movable locations conservatively retain original form.
#[must_use]
pub fn compact_schema(schema: &Value) -> Value {
    if !schema.is_object() || !safe(schema) {
        return schema.clone();
    }
    let source_with_types = visible_parameter_types(schema);
    let schema = &source_with_types;
    let mut counts = BTreeMap::new();
    let mut source = schema.clone();
    children_mut(&mut source, &mut |v| tally(v, &mut counts));
    let existing = schema.get("$defs").and_then(Value::as_object);
    let mut names = BTreeMap::new();
    let mut index = 0;
    for (key, (count, _)) in &counts {
        if *count < 2 || key.len() * (*count - 1) < 160 {
            continue;
        }
        loop {
            let name = format!("c{index}");
            index += 1;
            if !existing.is_some_and(|d| d.contains_key(&name)) {
                names.insert(key.clone(), name);
                break;
            }
        }
    }
    if names.is_empty() {
        return schema.clone();
    }
    let mut out = replace(schema, &names, Some(&schema.to_string()));
    // Keep each top-level parameter schema visible to XML parsers. Factor its
    // children and union branches; a factored parameter keeps its explicit type.
    if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
        let target = out
            .get_mut("properties")
            .and_then(Value::as_object_mut)
            .unwrap();
        for (name, value) in properties {
            let mut projected = replace(value, &names, Some(&value.to_string()));
            if let Some(kind) = value.get("type") {
                let factored = replace(value, &names, None);
                if factored.get("$ref").is_some() {
                    projected = factored;
                    projected["type"] = kind.clone();
                }
            }
            target.insert(name.clone(), projected);
        }
    }
    let mut defs = existing.cloned().unwrap_or_default();
    for (key, name) in &names {
        defs.insert(name.clone(), replace(&counts[key].1, &names, Some(key)));
    }
    out.as_object_mut()
        .unwrap()
        .insert("$defs".into(), Value::Object(defs));
    if out.to_string().len() < schema.to_string().len() {
        out
    } else {
        schema.clone()
    }
}
/// Named fields with the accepted write guidance. No argument coercion or permission changes.
pub const SIMPLE_WRITE_GUIDANCE: &str = "Always supply operation. complete writes/replaces 1-8 project-relative files with captured-preimage checks; choose path,text OR files:[{path,text}]. stage starts unfinished files using the same forms, or continues with write_id,offset=next_offset,text. No complete boolean or file wrapper. If a draft already exists for a path, continue it instead of starting it again. finish(write_id) publishes that staged target after preimage checks; discard(write_id) drops it. Use the returned next_offset and only new text for continuation; include write_id when the active schema exposes it. Cuts stay staged. Read published files or drafts with file.read; edit existing lines with file.patch. Writing code does not execute it.";

/// Identify the actual simple contract, independently of environment flags and
/// presentation mode. Retained legacy schemas keep their original guidance.
#[must_use]
pub fn simple_write_guidance(schema: &Value) -> Option<&'static str> {
    let branches=schema.get("oneOf")?.as_array()?;
    let mut operations=std::collections::BTreeSet::new();
    for branch in branches {
        let op=branch.pointer("/properties/operation")?;
        if let Some(value)=op.get("const").and_then(Value::as_str) {operations.insert(value);}
        else {for value in op.get("enum")?.as_array()? {operations.insert(value.as_str()?);}}
    }
    (operations==["complete","stage","finish","discard"].into_iter().collect())
        .then_some(SIMPLE_WRITE_GUIDANCE)
}

#[must_use]
pub fn readable_definition(tool: &ToolDefinition) -> ToolDefinition {
    let mut out = tool.clone();
    if tool.name == "file.write" && let Some(guidance)=simple_write_guidance(&tool.input_schema) {
        out.description=guidance.into();
        return out;
    }
    if tool.name == "file.write" && tool.input_schema[crate::tool_owned_state::META]["modern_writer"] == true {
        out.description=crate::tool_owned_state::modern_write_guidance(&tool.input_schema).into();
        return out;
    }
    if tool.name == "file.write" {
        if tool.input_schema.get("oneOf").and_then(Value::as_array).is_some_and(|bs|bs.iter().any(|b|b.pointer("/properties/operation/enum").and_then(Value::as_array).is_some_and(|ops|ops.contains(&json!("complete"))))) {
            out.description=r#"Write 1-8 project-relative files. Single-file example: {"operation":"complete","path":"a.py","text":"print(1)\n"}. Multi-file example: {"operation":"complete","files":[{"path":"a.py","text":"print(1)\n"},{"path":"b.txt","text":"hello\n"}]}. files MUST be an actual JSON array, never a quoted or JSON-encoded string. Each entry needs path (relative filename) and text (literal file contents as a string). Close every string, object and array before ending the call. Prefer flat path/text for one file; no nested JSON object is needed. File-object example: {"operation":"complete","file":{"path":"a.py","text":"print(1)\n"}}. file MUST be an actual JSON object, never a quoted or JSON-encoded string. Choose path/text, file, OR files; do not mix forms. Every form requires operation. operation=complete publishes new files or explicitly replaces named existing files, checking the captured preimage. operation=stage retains unfinished content and returns write_id,next_offset; append uses the returned handle/offset and only new text with its active schema. Prefer one file or short staged chunks for long content. No complete boolean in complete/stage forms. Output-limited content stays staged. Legacy operation=new remains accepted separately; finish/replace manage existing staged writes. Read via file.read; edit lines via file.patch. Writing code does not execute it."#.into();
        } else if tool.input_schema.get("oneOf").and_then(Value::as_array).is_some_and(|bs|bs.iter().any(|b|b.pointer("/properties/writes").is_some())) {
            out.description="Write project files: operation=new,writes=[{file:{path,text},complete} OR {files:[{path,text}],complete}]. One call, at most8 distinct relative paths total. Each group has file OR files and complete=true/false, applying to all its files; no per-file flags inside a group. true publishes new paths; existing paths stay staged until replace(write_id). false stages resumable chunks; append uses returned write_id,next_offset and new text. Truncated output stays staged. Legacy single and batch forms remain accepted; never mix them with writes. Use file.read to read, file.patch to edit lines. Writing code does not execute it.".into();
        } else if tool.input_schema.get("oneOf").and_then(Value::as_array).is_some_and(|bs|bs.iter().any(|b|b.pointer("/properties/operation/const")==Some(&json!("new")) && b.pointer("/properties/text").is_some())) {
            out.description="Write project files. Prefer operation=new,path=FILE,text=literal contents,complete=BOOLEAN for one file. For batches keep operation=new,files=[{path,text,complete}] for1-8 paths. Choose one form; never mix files with path/text/complete. Use relative paths, never absolute or ../. complete=false stages content; append using returned write_id/next_offset and only new text. complete=true publishes a new file. inspect/skip/rebase manage staged writes; finish publishes new files, replace publishes staged replacements. Use file.read to read, file.patch to edit existing lines. Writing a script does not execute it. For long code prefer one file or smaller chunks. Batch files must be an actual array, never quoted JSON; close every nested string/object/array. Partial writes stay available until publication/discard. Never invent IDs/offsets.".into();
        } else {
        out.description="Write project files; paths are project-relative, never absolute or containing ../. Read existing content with file.read. Writing a script does not execute it. operation=new requires files=[{path,text,complete}] for 1–8 paths; complete=true publishes a new target. files must be an actual JSON array, never quoted JSON text. Close every nested string, object and array. For long content use complete=false, then append with the returned write_id and next_offset; inspect open writes after interruption. finish publishes new files; replace publishes staged replacements. Use file.patch for existing-line edits; file.write has no edit operation. Partial writes remain available until publication or discard. Other required fields and supported operations are in the schema; never invent write IDs or offsets.".into();
        }
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ToolSchemaLimits, ToolSchemaValidator};
    #[test]
    fn repeated_schema_preserves_valid_invalid_inputs_and_idempotence() {
        let item = json!({"type":"object","additionalProperties":false,"required":["path","complete"],"properties":{"path":{"type":"string","minLength":1,"maxLength":120,"description":"Exact project-relative output path, never an absolute host path."},"complete":{"type":"boolean","description":"True publishes completed content; false retains a staged write."}}});
        let schema = json!({"type":"object","additionalProperties":false,"properties":{"left":item,"right":item},"required":["left","right"]});
        let compact = compact_schema(&schema);
        assert!(compact.to_string().len() < schema.to_string().len());
        let a = ToolSchemaValidator::compile(&schema, ToolSchemaLimits::default()).unwrap();
        let b = ToolSchemaValidator::compile(&compact, ToolSchemaLimits::default()).unwrap();
        for value in [
            json!({"left":{"path":"a","complete":true},"right":{"path":"b","complete":false}}),
            json!({}),
            json!({"left":{"path":"","complete":true},"right":{"path":"b","complete":false}}),
            json!({"left":{"path":"a","complete":"true"},"right":{"path":"b","complete":false}}),
            json!({"left":{"path":"a","complete":true,"extra":1},"right":{"path":"b","complete":false}}),
        ] {
            assert_eq!(a.validate(&value).is_ok(), b.validate(&value).is_ok());
        }
        assert_eq!(compact_schema(&compact), compact);
    }
    #[test]
    fn data_objects_and_scoped_references_are_untouched() {
        for schema in [
            json!({"type":"object","const":{"properties":{"$id":"data","type":"string"}}}),
            json!({"$id":"https://example.org/root","type":"object"}),
            json!({"properties":{"a":{"$ref":"#/properties/b"},"b":{"type":"string"}}}),
        ] {
            assert_eq!(compact_schema(&schema), schema);
        }
    }
    #[test]
    fn referenced_object_keeps_parser_visible_type_and_contract() {
        let s = json!({"type":"object","$defs":{"Process":{"type":"object","additionalProperties":false,"required":["program"],"properties":{"program":{"type":"string"}}}},"properties":{"process":{"$ref":"#/$defs/Process"}},"required":["process"]});
        let c = compact_schema(&s);
        assert_eq!(c["properties"]["process"]["type"], "object");
        let a = ToolSchemaValidator::compile(&s, ToolSchemaLimits::default()).unwrap();
        let b = ToolSchemaValidator::compile(&c, ToolSchemaLimits::default()).unwrap();
        for v in [
            json!({"process":{"program":"python3"}}),
            json!({"process":"{\"program\":\"python3\"}"}),
            json!({"process":{}}),
        ] {
            assert_eq!(a.validate(&v).is_ok(), b.validate(&v).is_ok());
        }
    }
    #[test]
    fn existing_definitions_are_not_relocated() {
        let s = json!({"type":"object","$defs":{"c0":{"type":"string","minLength":2}},"properties":{"a":{"$ref":"#/$defs/c0"}}});
        let got = compact_schema(&s);
        assert_eq!(got["$defs"], s["$defs"]);
        assert_eq!(got["properties"]["a"]["$ref"], s["properties"]["a"]["$ref"]);
        assert_eq!(got["properties"]["a"]["type"], "string");
    }
}

#[cfg(test)]
mod xml_parameter_tests {
    use super::*;
    use crate::{ToolSchemaLimits,ToolSchemaValidator};
    #[test]
    fn closed_union_branches_expose_types_and_keep_nested_conditions() {
        let schema=json!({"type":"object","oneOf":[
            {"type":"object","additionalProperties":false,"properties":{"path":{"type":"string"},"mode":{"enum":["file","binary"]},"max_bytes":{"type":"integer","minimum":1,"maximum":512}},"required":["path"],"allOf":[{"if":{"required":["max_bytes"]},"then":{"required":["mode"],"properties":{"mode":{"const":"binary"}}}}]},
            {"type":"object","additionalProperties":false,"properties":{"write_id":{"type":"string"},"max_bytes":{"type":"integer","minimum":1,"maximum":16384}},"required":["write_id"]}
        ]});
        let projected=compact_schema(&expose_xml_parameters(&schema));
        assert_eq!(projected["properties"]["max_bytes"]["type"],"integer");
        assert_eq!(projected["oneOf"][0]["allOf"],schema["oneOf"][0]["allOf"]);
        let native=ToolSchemaValidator::compile(&schema,ToolSchemaLimits::default()).unwrap();
        let wire=ToolSchemaValidator::compile(&projected,ToolSchemaLimits::default()).unwrap();
        for value in [json!({"path":"a"}),json!({"path":"a","mode":"binary","max_bytes":512}),json!({"write_id":"draft","max_bytes":16384}),json!({"path":"a","max_bytes":3}),json!({"path":"a","mode":"file","max_bytes":3}),json!({"path":"a","mode":"binary","max_bytes":513}),json!({"write_id":"draft","max_bytes":"3"}),json!({"path":"a","write_id":"draft"})] {
            assert_eq!(native.validate(&value).is_ok(),wire.validate(&value).is_ok(),"{value}");
        }
    }
    #[test]
    fn overlapping_anyof_is_not_misrepresented_as_exclusive_xml_alternatives() {
        let branch=json!({"type":"object","additionalProperties":false,"properties":{"operation":{"const":"read","type":"string"},"limit":{"type":"integer"}},"required":["operation"]});
        let mut narrower=branch.clone();narrower["properties"]["limit"]["minimum"]=json!(5);
        let schema=json!({"anyOf":[branch,narrower]});
        let projected=expose_xml_parameters(&schema);
        assert!(projected.get("anyOf").is_some());assert!(projected.get("oneOf").is_none());
        let original=ToolSchemaValidator::compile(&schema,ToolSchemaLimits::default()).unwrap();
        let wire=ToolSchemaValidator::compile(&projected,ToolSchemaLimits::default()).unwrap();
        for value in [json!({"operation":"read"}),json!({"operation":"read","limit":8}),json!({"operation":"read","limit":1}),json!({})] {
            assert_eq!(original.validate(&value).is_ok(),wire.validate(&value).is_ok());
        }
    }
    #[test]
    fn nested_ref_unions_expose_types_without_changing_validation() {
        let schema=json!({"$defs":{"Ops":{"oneOf":[{"type":"object","additionalProperties":false,"properties":{"operation":{"const":"open","type":"string"},"max_bytes":{"type":"integer","minimum":32},"keep":{"type":"boolean"}},"required":["operation"]},{"type":"object","additionalProperties":false,"properties":{"operation":{"const":"search","type":"string"},"limit":{"type":"integer"},"terms":{"type":"array","items":{"type":"string"}}},"required":["operation","terms"]}]}},"anyOf":[{"$ref":"#/$defs/Ops"}]});
        let projected=expose_xml_parameters(&schema);
        assert_eq!(projected["properties"]["max_bytes"]["type"],"integer");
        assert_eq!(projected["properties"]["keep"]["type"],"boolean");
        assert_eq!(projected["properties"]["terms"]["type"],"array");
        for projected in [projected.clone(),compact_schema(&projected)] {
            let a=ToolSchemaValidator::compile(&schema,ToolSchemaLimits::default()).unwrap();
            let b=ToolSchemaValidator::compile(&projected,ToolSchemaLimits::default()).unwrap();
            for v in [json!({}),json!({"operation":"open","max_bytes":16384,"keep":true}),json!({"operation":"open","max_bytes":"16384"}),json!({"operation":"open","max_bytes":1}),json!({"operation":"open","terms":[]}),json!({"operation":"search","terms":["x"],"limit":8}),json!({"operation":"search","terms":"x"})] {assert_eq!(a.validate(&v).is_ok(),b.validate(&v).is_ok(),"{v}");}
        }
    }
    #[test]
    fn cyclic_and_open_union_branches_do_not_manufacture_constraints() {
        for schema in [json!({"$defs":{"A":{"$ref":"#/$defs/A"}},"anyOf":[{"$ref":"#/$defs/A"}]}),json!({"anyOf":[{"type":"object","properties":{"n":{"type":"integer"}}},{"type":"object","properties":{}}]})] {assert_eq!(expose_xml_parameters(&schema),schema);}
    }
}
