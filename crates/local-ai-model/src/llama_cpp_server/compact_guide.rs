//! Opt-in lossless compact guidance; native tool contracts and XML calls stay intact.
use super::{Value, json, LlamaCppAdapterError};
use std::collections::BTreeMap;
#[path = "research_guidance.rs"]
mod research_guidance;
#[path = "instant_guidance.rs"]
mod instant_guidance;
#[path="host_compact.rs"]
mod host_compact;

const LEGEND: &str = "TOOL GUIDE. Use exact tool and argument names below. Fields are marked required or optional; all types, bounds, alternatives and conditions apply. oneOf means exactly one alternative; anyOf at least one; allOf all; not forbids its schema. Shared contracts S# are expanded by reference. Quoted descriptions, enums, patterns, formats, defaults and conditions retain their literal meaning. Omit unused optional arguments. Call tools using normal argument values and the supplied XML function-call format, not guide labels.";
fn schema_map(value: &mut Value, encode_mode: bool) {
    let Some(o)=value.as_object_mut() else {return;};
    for (k,v) in o {
        if matches!(k.as_str(),"$defs"|"definitions"|"dependentSchemas"|"patternProperties") {
            if let Some(map)=v.as_object_mut(){for item in map.values_mut(){*item=if encode_mode{encode(item)}else{decode(item)};}}
        } else if matches!(k.as_str(),"oneOf"|"anyOf"|"allOf"|"prefixItems") {
            if let Some(xs)=v.as_array_mut(){for x in xs{*x=if encode_mode{encode(x)}else{decode(x)};}}
        } else if matches!(k.as_str(),"not"|"if"|"then"|"else"|"additionalProperties"|"propertyNames"|"contains"|"unevaluatedProperties") && (v.is_object()||v.is_boolean()||!encode_mode&&v.is_array()) {
            *v=if encode_mode{encode(v)}else{decode(v)};
        }
    }
}
fn encode(value:&Value)->Value {
    if value.is_boolean(){return value.clone();}
    let mut o=value.as_object().cloned().expect("schema object");
    let kind=o.remove("type");
    let mut tag=match kind.as_ref().and_then(Value::as_str){Some(t @ ("object"|"array"|"string"|"integer"|"number"|"boolean"|"null"))=>t.to_owned(),_=>{if let Some(t)=kind{o.insert("type".into(),t);} "schema".into()}};
    if o.get("additionalProperties")==Some(&json!(false)){o.remove("additionalProperties");tag.push('!');}
    let mut parts=vec![json!(tag)];
    if tag.trim_end_matches('!')=="object" {
        if let Some(Value::Object(props))=o.remove("properties") {
            let required=o.get("required").and_then(Value::as_array).cloned().unwrap_or_default();
            let fields:serde_json::Map<String,Value>=props.iter().map(|(name,s)|(format!("{name}{}",if required.contains(&json!(name)){"!"}else{"?"}),encode(s))).collect();
            parts.push(json!({"fields":fields}));
        }
    }
    if tag.trim_end_matches('!')=="array" {if let Some(items)=o.remove("items"){parts.push(json!({"items":encode(&items)}));}}
    let mut constraints=Value::Object(o);schema_map(&mut constraints,true);
    if constraints.as_object().is_some_and(|o|!o.is_empty()){parts.push(constraints);}
    json!(parts)
}
fn decode(value:&Value)->Value {
    if value.is_boolean(){return value.clone();}
    let parts=value.as_array().expect("encoded schema");let tag=parts[0].as_str().unwrap();let mut o=serde_json::Map::new();
    if tag.trim_end_matches('!')!="schema"{o.insert("type".into(),json!(tag.trim_end_matches('!')));}
    if tag.ends_with('!'){o.insert("additionalProperties".into(),json!(false));}
    for p in &parts[1..] {
        let map=p.as_object().unwrap();
        if map.len()==1&&map.contains_key("fields") {
            let mut props=serde_json::Map::new();let mut required=vec![];
            for (name,s) in map["fields"].as_object().unwrap(){let key=&name[..name.len()-1];if name.ends_with('!'){required.push(json!(key));}props.insert(key.into(),decode(s));}
            o.insert("properties".into(),json!(props));if !required.is_empty(){o.insert("required".into(),json!(required));}
        }else if map.len()==1&&map.contains_key("items"){o.insert("items".into(),decode(&map["items"]));}
        else {let mut c=p.clone();schema_map(&mut c,false);for (k,v) in c.as_object().unwrap(){o.insert(k.clone(),v.clone());}}
    }
    Value::Object(o)
}
fn collect(v:&Value,counts:&mut BTreeMap<String,usize>){
    if v.is_array()||v.is_object(){let key=v.to_string();if key.len()>=100{*counts.entry(key).or_default()+=1;}}
    match v{Value::Array(xs)=>for x in xs{collect(x,counts)},Value::Object(o)=>for x in o.values(){collect(x,counts)},_=>{}}
}
fn shrink(v:&Value,aliases:&BTreeMap<String,String>,root:bool)->Value{
    if !root {if let Some(name)=aliases.get(&v.to_string()){return json!(["use",name]);}}
    match v{Value::Array(xs)=>json!(xs.iter().map(|x|shrink(x,aliases,false)).collect::<Vec<_>>()),Value::Object(o)=>Value::Object(o.iter().map(|(k,v)|(k.clone(),shrink(v,aliases,false))).collect()),_=>v.clone()}
}
fn expand(v:&Value,shapes:&serde_json::Map<String,Value>)->Value {
    if let Some(a)=v.as_array() {if a.len()==2&&a[0]=="use" {if let Some(name)=a[1].as_str(){if let Some(shape)=shapes.get(name){return expand(shape,shapes);}}}}
    match v{Value::Array(xs)=>json!(xs.iter().map(|x|expand(x,shapes)).collect::<Vec<_>>()),Value::Object(o)=>Value::Object(o.iter().map(|(k,v)|(k.clone(),expand(v,shapes))).collect()),_=>v.clone()}
}
fn readable(v:&Value,aliases:&BTreeMap<String,String>,root:bool,draft:bool)->String {
    if !root {if let Some(name)=aliases.get(&v.to_string()){return format!("see {name}");}}
    let Some(o)=v.as_object() else{return v.to_string();};
    let mut out=Vec::new();
    if let Some(t)=o.get("type"){out.push(format!("type={t}"));}
    if let Some(props)=o.get("properties").and_then(Value::as_object){
        let required=o.get("required").and_then(Value::as_array).cloned().unwrap_or_default();
        let fields=props.iter().map(|(k,s)|format!("{k} ({}): {}",if required.contains(&json!(k)){"required"}else{"optional"},readable(s,aliases,false,draft))).collect::<Vec<_>>();out.push(format!("fields {{ {} }}",fields.join("; ")));
    }
    for (k,x) in o {
        if matches!(k.as_str(),"type"|"properties"){continue;}
        let value=if k=="description" && x.is_string() {
            serde_json::to_string(local_ai_core::tool_wording_draft::render(x.as_str().unwrap(),draft).as_ref()).unwrap()
        }else if matches!(k.as_str(),"oneOf"|"anyOf"|"allOf"|"prefixItems") {
            x.as_array().map(|xs|xs.iter().map(|x|readable(x,aliases,false,draft)).collect::<Vec<_>>().join(" | ")).unwrap_or_else(||x.to_string())
        }else if matches!(k.as_str(),"$defs"|"definitions"|"dependentSchemas"|"patternProperties") {
            x.as_object().map(|m|m.iter().map(|(n,x)|format!("{n}: {}",readable(x,aliases,false,draft))).collect::<Vec<_>>().join("; ")).unwrap_or_else(||x.to_string())
        }else if matches!(k.as_str(),"items"|"not"|"if"|"then"|"else"|"additionalProperties"|"propertyNames"|"contains"|"unevaluatedProperties")&&(x.is_object()||x.is_boolean()) {readable(x,aliases,false,draft)}else{x.to_string()};
        out.push(format!("{k}=[{value}]"));
    }
    out.join("; ")
}
fn bundle(tools:&[&Value],draft:bool)->Result<String,LlamaCppAdapterError>{
    if !draft {if let Some(text)=host_compact::render(tools){return Ok(text);}}
    legacy_bundle(tools,draft)
}
fn legacy_bundle(tools:&[&Value],draft:bool)->Result<String,LlamaCppAdapterError>{
    let mut encoded=vec![];let mut counts=BTreeMap::new();
    for tool in tools{let f=&tool["function"];let s=encode(&f["parameters"]);if decode(&s)!=f["parameters"]{return Err(LlamaCppAdapterError::ContextContinuation(format!("compact contract cannot restore {}",f["name"])));}collect(&f["parameters"],&mut counts);encoded.push(f["parameters"].clone());}
    let aliases:BTreeMap<String,String>=counts.iter().filter(|(k,n)|**n>1 && serde_json::from_str::<Value>(k).ok().and_then(|v|v.as_object().map(|o|["type","properties","$ref","oneOf","anyOf","allOf","required","enum","const"].iter().any(|k|o.contains_key(*k)))).unwrap_or(false)).enumerate().map(|(i,(k,_))|(k.clone(),format!("S{i}"))).collect();
    let shapes:serde_json::Map<String,Value>=aliases.iter().map(|(k,name)|(name.clone(),shrink(&serde_json::from_str::<Value>(k).unwrap(),&aliases,true))).collect();
    for schema in &encoded {if expand(&shrink(schema,&aliases,true),&shapes)!=*schema {return Err(LlamaCppAdapterError::ContextContinuation("compact shared shapes cannot restore exact schema".into()));}}
    let legend=local_ai_core::tool_wording_draft::render(LEGEND,draft);
    let mut text=format!("{legend}\n");
    for (native,name) in &aliases {text.push_str(&format!("SHARED {name}: {}\n",readable(&serde_json::from_str::<Value>(native).unwrap(),&aliases,true,draft)));}
    for (tool,schema) in tools.iter().zip(encoded){let f=&tool["function"];text.push_str(&format!("\nTOOL {}\n{}\nARGUMENTS {}\n",f["name"].as_str().unwrap(),local_ai_core::tool_wording_draft::render(f["description"].as_str().unwrap_or(""),draft),readable(&schema,&aliases,true,draft)));}
    Ok(text)
}
pub(super) fn arrange(body:&mut Value)->Result<(),LlamaCppAdapterError>{
    if local_ai_core::tool_presentation::var("LOCAL_AI_TOOL_GUIDE_FORMAT").as_deref()!=Ok("compact"){return Ok(());}
    arrange_compact(body)
}
fn arrange_compact(body:&mut Value)->Result<(),LlamaCppAdapterError>{
    arrange_wording(body,local_ai_core::tool_wording_draft::enabled())
}
// Discovery and stable identities are native names; the wire may contain v2
// families. Resolve with the same authoritative routes used for execution.
fn guidance_name_matches(names:&[Value],wire:&Value)->bool {
    let Some(wire)=wire.as_str()else{return false};
    names.iter().filter_map(Value::as_str).any(|name|name==wire ||
        local_ai_core::tool_interface::route(name).is_some_and(|(family,_)|family==wire))
}
fn common_guidance_name(wire:&str)->bool {
    ["file.read","file.write","file.patch","process.run","process.job"].iter().any(|name|
        *name==wire || local_ai_core::tool_interface::route(name).is_some_and(|(family,_)|family==wire))
}
fn arrange_wording(body:&mut Value,draft:bool)->Result<(),LlamaCppAdapterError>{
    let tools=body["tools"].as_array().cloned().unwrap_or_default();let names=body["chat_template_kwargs"]["platform_stable_tool_names"].as_array().cloned().unwrap_or_default();
    let split_research=local_ai_core::tool_presentation::var("LOCAL_AI_TOOL_MEMORY_MODE").as_deref()==Ok("permanent");
    let research=tools.iter().find(|tool|matches!(tool["function"]["name"].as_str(),Some("research.select"|"research")));
    let operations=body["chat_template_kwargs"]["platform_research_guidance_operations"].as_array()
        .map(|xs|xs.iter().filter_map(Value::as_str).map(str::to_owned).collect::<Vec<_>>()).unwrap_or_default();
    let extra=if split_research {research.and_then(|tool|research_guidance::detailed(tool,&operations))} else {None};
    let explored=body["chat_template_kwargs"]["platform_extra_tool_guidance"].as_array().cloned().unwrap_or_default();
    for key in ["platform_compact_stable_guide","platform_compact_dynamic_guide","platform_compact_all_guide"] {
        let selected=tools.iter().filter(|tool|{
            let name=&tool["function"]["name"];let raw=name.as_str().unwrap_or("");
            let base=common_guidance_name(raw) || instant_guidance::is_instant(raw) || instant_guidance::render_grouped(tool,&names,draft).is_some();
            let stable=guidance_name_matches(&names,name) && (!split_research || base);
            (key=="platform_compact_all_guide" || stable==(key=="platform_compact_stable_guide"))
                && !(split_research && matches!(raw,"research.select"|"research"))
                && (!split_research || base || guidance_name_matches(&explored,name))
        }).collect::<Vec<_>>();
        let (instant,mut full): (Vec<_>,Vec<_>)=if split_research {
            selected.into_iter().partition(|tool|instant_guidance::render(tool).is_some() || instant_guidance::render_grouped(tool,&names,draft).is_some())
        } else {(Vec::new(),selected)};
        if key!="platform_compact_stable_guide" {
            if let Some(extra)=&extra {full.push(extra);}
            if split_research {
                for tool in &tools {
                    let name=&tool["function"]["name"];
                    if guidance_name_matches(&explored,name) && (instant_guidance::render(tool).is_some() || instant_guidance::render_grouped(tool,&names,draft).is_some()) {full.push(tool);}
                }
            }
        }
        if split_research && key=="platform_compact_dynamic_guide" {
            body["chat_template_kwargs"]["platform_dynamic_tools"]=json!(!full.is_empty() || !instant.is_empty());
        }
        let mut guide=bundle(&full,draft)?;
        if !instant.is_empty() {
            guide.push_str(&local_ai_core::tool_wording_draft::render("\nINSTANT TOOLS. These descriptions and signatures are their usage guidance. ? marks optional fields; omit unused fields. Copy returned resource IDs. Optional thinking=high|xhigh|max applies to the next model step only. Full contracts are validated by the platform.\n",draft));
            for tool in instant {guide.push_str(&instant_guidance::render_wording(tool,draft).or_else(||instant_guidance::render_grouped(tool,&names,draft)).expect("qualified instant signature"));}
        }
        if split_research && research.is_some() && key!="platform_compact_dynamic_guide" {
            guide.push('\n');let core=if research.is_some_and(|t|t["function"]["name"]=="research"){research_guidance::core().replace("research.select","research action=select").replace("Send operation", "Send action=select and operation").replace("{\"operation\":", "{\"action\":\"select\",\"operation\":")}else{research_guidance::core().to_owned()};guide.push_str(&local_ai_core::tool_wording_draft::render(&core,draft));
        }
        body["chat_template_kwargs"][key]=json!(if key=="platform_compact_dynamic_guide" {
            format!("{}{guide}",local_ai_core::tool_wording_draft::render("ADDITIONAL TOOL GUIDANCE. Earlier declared tools remain available subject to their current prerequisites. This section adds guidance; it does not replace the earlier tool list.\n\n",draft))
        } else {guide});
    }
    Ok(())
}
#[cfg(test)] mod tests{
 use super::*;
 #[test]
 #[ignore = "Read-only replay of a retained full-platform wire request"]
 fn replay_grouped_discovery_from_full_platform_request(){
  use local_ai_core::tool_presentation::{ToolPresentationSettings,SchemaMode};
  let settings=std::sync::Arc::new(ToolPresentationSettings::from_behavior_manifest(
    &serde_json::to_vec(&json!({"id":"grouped-replay","environment":{"LOCAL_AI_TOOL_GUIDE_FORMAT":"compact"}})).unwrap(),SchemaMode::Requested).unwrap());
  let _scope=settings.enter();
  let mut body:Value=serde_json::from_slice(&std::fs::read(std::env::var_os("LOCAL_AI_GUIDANCE_REPLAY_INPUT").unwrap()).unwrap()).unwrap();
  let contracts=body["tools"].clone();
  body["chat_template_kwargs"]["platform_extra_tool_guidance"]=json!([]);
  arrange(&mut body).unwrap();
  let stable=body["chat_template_kwargs"]["platform_compact_stable_guide"].clone();
  for native in ["browser.click","file.write","artifact.download","mcp.libreoffice.document_2ecreate"] {
    body["chat_template_kwargs"]["platform_extra_tool_guidance"]=json!([native]);arrange(&mut body).unwrap();
    let (family,_)=local_ai_core::tool_interface::route(native).unwrap();
    let help=body["chat_template_kwargs"]["platform_compact_dynamic_guide"].as_str().unwrap();
    assert!(help.contains(&format!("TOOL {family}\n")) || stable.as_str().unwrap().contains(&format!("TOOL {family}\n")),"missing discovered {native}");
    if family=="document"{for field in ["sections","theme"]{assert!(help.contains(field));}}
    assert_eq!(body["chat_template_kwargs"]["platform_compact_stable_guide"],stable);
    assert_eq!(body["tools"],contracts);
  }
  std::fs::write(std::env::var_os("LOCAL_AI_GUIDANCE_REPLAY_OUTPUT").unwrap(),serde_json::to_vec_pretty(&body).unwrap()).unwrap();
 }
 #[test]
 fn grouped_discovery_delivers_exact_contracts_without_changing_stable_prefix(){
  use local_ai_core::tool_presentation::{ToolPresentationSettings,SchemaMode};
  let settings=std::sync::Arc::new(ToolPresentationSettings::from_behavior_manifest(
   &serde_json::to_vec(&json!({"id":"grouped-discovery","environment":{"LOCAL_AI_TOOL_GUIDE_FORMAT":"compact"}})).unwrap(),SchemaMode::Requested).unwrap());
  let _scope=settings.enter();
  let mut body=json!({"tools":[
   {"type":"function","function":{"name":"file","description":"File operations","parameters":{"type":"object","properties":{"action":{"enum":["read","write"]},"path":{"type":"string"}},"required":["action","path"]}}},
   {"type":"function","function":{"name":"browser","description":"Browser operations","parameters":{"oneOf":[{"type":"object","properties":{"action":{"const":"navigate"},"url":{"type":"string"}},"required":["action","url"]},{"type":"object","properties":{"action":{"const":"click"},"ref":{"type":"string"}},"required":["action","ref"]}]}}},
   {"type":"function","function":{"name":"document","description":"Office operations","parameters":{"type":"object","properties":{"action":{"enum":["create"]},"sections":{"type":"array"},"theme":{"type":"string"}},"required":["action","sections","theme"]}}}
  ],"chat_template_kwargs":{"platform_stable_tool_names":["file.read","file.write","browser.navigate"],"platform_extra_tool_guidance":[]}});
  let contracts=body["tools"].clone();arrange(&mut body).unwrap();
  let stable=body["chat_template_kwargs"]["platform_compact_stable_guide"].clone();
  assert!(stable.as_str().unwrap().contains("TOOL file"));
  assert!(stable.as_str().unwrap().contains("TOOL browser"));
  assert!(!stable.as_str().unwrap().contains("click"));
  body["chat_template_kwargs"]["platform_extra_tool_guidance"]=json!(["browser.click","mcp.libreoffice.document_2ecreate"]);
  arrange(&mut body).unwrap();
  let help=body["chat_template_kwargs"]["platform_compact_dynamic_guide"].as_str().unwrap();
  for expected in ["TOOL browser","TOOL document","sections","theme","navigate","click"]{assert!(help.contains(expected),"missing {expected}");}
  assert_eq!(body["chat_template_kwargs"]["platform_compact_stable_guide"],stable);
  assert_eq!(body["tools"],contracts);
  body["chat_template_kwargs"]["platform_extra_tool_guidance"]=json!(["document"]);arrange(&mut body).unwrap();
  assert!(body["chat_template_kwargs"]["platform_compact_dynamic_guide"].as_str().unwrap().contains("TOOL document"));
 }
 #[test]
 fn scoped_model_rendering_uses_compact_permanent_settings_without_changing_contracts(){
  use local_ai_core::tool_presentation::{ToolPresentationSettings,SchemaMode};
  let threads:Vec<_>=[true,false].into_iter().map(|compact|std::thread::spawn(move|| {
   let raw=serde_json::to_vec(&json!({"id":"model-scope","environment":{"LOCAL_AI_TOOL_GUIDE_FORMAT":if compact {"compact"}else{"full"}}})).unwrap();
   let settings=std::sync::Arc::new(ToolPresentationSettings::from_behavior_manifest(&raw,SchemaMode::Requested).unwrap());
   let _scope=settings.enter();
   let mut body=json!({"tools":[{"type":"function","function":{"name":"file.read","parameters":{"type":"object","properties":{"path":{"type":"string"}}}}}],"chat_template_kwargs":{"platform_stable_tool_names":["file.read"]}});
   let original=body.clone();arrange(&mut body).unwrap();
   assert_eq!(body["tools"],original["tools"]);
   if compact {
    assert!(body["chat_template_kwargs"]["platform_compact_stable_guide"].as_str().unwrap().contains("TOOL file.read"));
    assert_eq!(local_ai_core::tool_presentation::var("LOCAL_AI_TOOL_MEMORY_MODE").as_deref(),Ok("permanent"));
    assert_eq!(local_ai_core::tool_presentation::var("LOCAL_AI_CONTEXT_REUSE_MODE").as_deref(),Ok("stable"));
   }else{assert_eq!(body,original);}
  })).collect();for thread in threads {thread.join().unwrap();}
 }

 #[test] fn additional_help_preserves_stable_tools_and_native_contracts(){
  let mut body=json!({"tools":[
   {"type":"function","function":{"name":"file.read","parameters":{"type":"object","properties":{"path":{"type":"string"}}}}},
   {"type":"function","function":{"name":"browser.action","parameters":{"type":"object","properties":{"session":{"type":"string"}}}}}
  ],"chat_template_kwargs":{"platform_stable_tool_names":["file.read"]}});
  let tools=body["tools"].clone();
  arrange_compact(&mut body).unwrap();
  assert_eq!(body["tools"],tools);
  let k=&body["chat_template_kwargs"];
  assert!(k["platform_compact_stable_guide"].as_str().unwrap().contains("TOOL file.read"));
  let extra=k["platform_compact_dynamic_guide"].as_str().unwrap();
  assert!(extra.starts_with("ADDITIONAL TOOL GUIDANCE."));
  assert!(extra.contains("does not replace the earlier tool list"));
  assert!(extra.contains("TOOL browser.action"));
  let all=k["platform_compact_all_guide"].as_str().unwrap();
  assert!(all.contains("TOOL file.read")&&all.contains("TOOL browser.action"));
 }
 #[test]
 #[ignore = "CPU render of exported current full-catalog contracts; no inference"]
 fn export_initial_instant_guidance_and_additive_variants() {
    let input=std::env::var_os("LOCAL_AI_INITIAL_GUIDANCE_INPUT").unwrap();
    let mut body:Value=serde_json::from_slice(&std::fs::read(input).unwrap()).unwrap();
    let contracts=body["tools"].clone();
    assert!(super::super::platform_prefix::arrange(&mut body).unwrap());
    assert_eq!(body["tools"],contracts,"rendering must not narrow native validation");
    let stable=body["chat_template_kwargs"]["platform_compact_stable_guide"].as_str().unwrap();
    assert!(stable.contains("INSTANT TOOLS."));
    assert!(!stable.contains("TOOL skill"));assert!(!stable.contains("TOOL research.notes"));
    assert!(stable.contains("semantic_source"));assert!(!stable.contains("video_id"));
    let mut skill=body.clone();skill["chat_template_kwargs"]["platform_extra_tool_guidance"]=json!(["skill"]);
    arrange_compact(&mut skill).unwrap();
    assert_eq!(skill["chat_template_kwargs"]["platform_compact_stable_guide"],body["chat_template_kwargs"]["platform_compact_stable_guide"]);
    assert!(skill["chat_template_kwargs"]["platform_compact_dynamic_guide"].as_str().unwrap().contains("TOOL skill"));
    let mut youtube=body.clone();youtube["chat_template_kwargs"]["platform_research_guidance_operations"]=json!(["open_youtube"]);
    arrange_compact(&mut youtube).unwrap();
    assert_eq!(youtube["chat_template_kwargs"]["platform_compact_stable_guide"],body["chat_template_kwargs"]["platform_compact_stable_guide"]);
    assert!(youtube["chat_template_kwargs"]["platform_compact_dynamic_guide"].as_str().unwrap().contains("video_id"));
    let mut instant=body.clone();instant["chat_template_kwargs"]["platform_extra_tool_guidance"]=json!(["artifact.download"]);
    arrange_compact(&mut instant).unwrap();
    assert_eq!(instant["chat_template_kwargs"]["platform_compact_stable_guide"],body["chat_template_kwargs"]["platform_compact_stable_guide"]);
    assert!(instant["chat_template_kwargs"]["platform_compact_dynamic_guide"].as_str().unwrap().contains("TOOL artifact.download"));
    // Full exploration must preserve operational semantics, not repeat an
    // abbreviated opening summary. Use the actual full-platform descriptors.
    for name in ["skill", "browser.action", "credential.generate"] {
        let tool=contracts.as_array().unwrap().iter().find(|t|t["function"]["name"]==name).unwrap();
        let description=tool["function"]["description"].as_str().unwrap();
        let mut explored=body.clone();
        explored["chat_template_kwargs"]["platform_extra_tool_guidance"]=json!([name]);
        arrange_compact(&mut explored).unwrap();
        let help=explored["chat_template_kwargs"]["platform_compact_dynamic_guide"].as_str().unwrap();
        assert!(help.contains(description), "exploration lost native usage instructions for {name}");
        assert_eq!(explored["chat_template_kwargs"]["platform_compact_stable_guide"],body["chat_template_kwargs"]["platform_compact_stable_guide"]);
        assert_eq!(explored["tools"],contracts);
    }
    assert_eq!(skill["tools"],contracts);assert_eq!(youtube["tools"],contracts);assert_eq!(instant["tools"],contracts);
    std::fs::write(std::env::var_os("LOCAL_AI_INITIAL_GUIDANCE_RENDERED").unwrap(),serde_json::to_vec_pretty(&json!({"initial":body,"explored_skill":skill,"explored_youtube":youtube,"explored_instant":instant})).unwrap()).unwrap();
 }
 #[test] fn schema_bounds_conditions_and_metadata_roundtrip(){
  for s in [json!(false),json!({"type":"object","required":["a","missing"],"additionalProperties":false,"properties":{"a":{"type":"array","items":{"type":["string","null"],"minLength":1}},"b":{"type":"integer","minimum":1,"maximum":120000}},"oneOf":[{"required":["b"]}],"if":{"properties":{"a":{"const":[]}}},"then":{"not":false},"$defs":{"x":{"type":"object","properties":{},"required":[]}},"title":"preserved"})]{assert_eq!(decode(&encode(&s)),s);}
 }
 #[test] fn native_api_is_unchanged_by_compact_bundle(){let f=json!({"function":{"name":"file.write","description":"Write files","parameters":{"type":"object","properties":{"path":{"type":"string"},"complete":{"type":"boolean"}},"required":["path"]}}});let before=f.clone();let text=bundle(&[&f],false).unwrap();assert!(text.contains("TOOL file.write"));assert!(text.contains("\"path\""));assert!(!text.contains("[\"object"));assert_eq!(f,before);}

 #[test]
 fn wording_draft_changes_only_reviewed_prose_not_literal_values_or_native_tools() {
    let prose="Optional exact byte count. Omit this field when unknown.";
    let tool=json!({"type":"function","function":{"name":"fixture",
        "description":prose,"parameters":{"type":"object","additionalProperties":false,
        "properties":{"value":{"type":"string","description":prose,"enum":[prose],"default":prose,"examples":[prose]},
        "count":{"type":"integer","minimum":1,"maximum":8}},"required":["value"]}}});
    let before=tool.clone();
    let original=legacy_bundle(&[&tool],false).unwrap();
    let cleaned=legacy_bundle(&[&tool],true).unwrap();
    assert_eq!(original,cleaned);
    assert!(cleaned.contains(prose));
    for field in ["enum","default","examples"] {
        assert!(cleaned.contains(&format!("{field}=[{}]",tool["function"]["parameters"]["properties"]["value"][field])));
    }
    for invariant in ["value (required)","count (optional)","minimum=[1]","maximum=[8]","additionalProperties=[false]"] {
        assert!(original.contains(invariant) && cleaned.contains(invariant),"{invariant}");
    }
    assert_eq!(tool,before);
 }

 #[test]
 #[ignore = "CPU presentation audit of actual complete-platform contracts; no inference"]
 fn export_wording_draft_comparison() {
    let input=std::env::var_os("LOCAL_AI_WORDING_INPUT").unwrap();
    let source:Value=serde_json::from_slice(&std::fs::read(input).unwrap()).unwrap();
    let contracts=source["tools"].clone();
    let mut original=source.clone();arrange_wording(&mut original,false).unwrap();
    let mut draft=source.clone();arrange_wording(&mut draft,true).unwrap();
    assert_eq!(original["tools"],contracts);assert_eq!(draft["tools"],contracts);
    let mut per_tool=vec![];
    for tool in contracts.as_array().unwrap() {
        let name=tool["function"]["name"].as_str().unwrap();
        let mut before=source.clone();before["chat_template_kwargs"]["platform_extra_tool_guidance"]=json!([name]);
        let mut after=before.clone();
        if name=="research.select" {
            let ops=json!(["search_web","open_web","search_sources","list_sources","read_source","search_source","semantic_source","outline_source","continue_source","search_youtube","open_youtube"]);
            before["chat_template_kwargs"]["platform_research_guidance_operations"]=ops.clone();after["chat_template_kwargs"]["platform_research_guidance_operations"]=ops;
        }
        arrange_wording(&mut before,false).unwrap();arrange_wording(&mut after,true).unwrap();
        assert_eq!(before["tools"],contracts);assert_eq!(after["tools"],contracts);
        assert_eq!(before["chat_template_kwargs"]["platform_compact_stable_guide"],original["chat_template_kwargs"]["platform_compact_stable_guide"]);
        assert_eq!(after["chat_template_kwargs"]["platform_compact_stable_guide"],draft["chat_template_kwargs"]["platform_compact_stable_guide"]);
        per_tool.push(json!({"name":name,"original_full":bundle(&[tool],false).unwrap(),"draft_full":bundle(&[tool],true).unwrap(),
            "original_added":before["chat_template_kwargs"]["platform_compact_dynamic_guide"],"draft_added":after["chat_template_kwargs"]["platform_compact_dynamic_guide"]}));
    }
    let all=contracts.as_array().unwrap().iter().collect::<Vec<_>>();
    std::fs::write(std::env::var_os("LOCAL_AI_WORDING_OUTPUT").unwrap(),serde_json::to_vec(&json!({"original":original,"draft":draft,"per_tool":per_tool,
        "original_full_catalog_guide":bundle(&all,false).unwrap(),"draft_full_catalog_guide":bundle(&all,true).unwrap()})).unwrap()).unwrap();
 }
 #[test] #[ignore="CPU-only exact compact renderer token-measurement export"]
 fn export_file_draft_token_pair(){
  let input:Value=serde_json::from_slice(&std::fs::read(std::env::var_os("LOCAL_AI_DRAFT_TOKEN_INPUT").unwrap()).unwrap()).unwrap();
  let mut output=json!({});
  for variant in ["before","after"] {
   let mut body=input["body"].clone();
   for replacement in input[variant].as_array().unwrap(){let name=&replacement["function"]["name"];let tools=body["tools"].as_array_mut().unwrap();let index=tools.iter().position(|t|t["function"]["name"]==*name).unwrap();tools[index]=replacement.clone();}
   arrange_wording(&mut body,false).unwrap();
   output[variant]=body;
   for tool in input[variant].as_array().unwrap(){output[format!("{}_{}",variant,tool["function"]["name"].as_str().unwrap())]=json!(bundle(&[tool],false).unwrap());}
  }
  std::fs::write(std::env::var_os("LOCAL_AI_DRAFT_TOKEN_OUTPUT").unwrap(),serde_json::to_vec(&output).unwrap()).unwrap();
 }

}
