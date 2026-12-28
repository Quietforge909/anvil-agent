use local_ai_core::{MessageId, ToolCallProposal, ToolDefinition, ToolSchemaLimits, ToolSchemaValidator};
use local_ai_core::tool_syntax_recovery::recover;
use serde_json::{Value, json};

fn tool() -> ToolDefinition {
    ToolDefinition {name:"plan.set".into(),description:"Set steps".into(),input_schema:json!({
        "type":"object","additionalProperties":false,"required":["steps"],
        "properties":{"steps":{"type":"array","minItems":1,"maxItems":4,
            "items":{"type":"object","additionalProperties":false,"required":["objective"],
                "properties":{"objective":{"type":"string"},"tags":{"type":"array","items":{"type":"string"}}}}},
            "text":{"type":"string"}}
    })}
}
fn call(arguments:Value)->ToolCallProposal {ToolCallProposal {call_id:MessageId::new(),name:"plan.set".into(),arguments}}

#[test]
fn missing_closer_preserves_literals_and_complete_call_validation() {
    let tool=tool();let source="Unicode λ and literal ] } \\\" code";
    let item=json!({"objective":source});let value=format!("[{}",item);
    let raw=call(json!({"steps":value,"text":"unclosed [ code remains literal"}));
    let before=raw.clone();let fixed=recover(&tool,&raw).unwrap();
    assert_eq!(raw,before);assert_eq!(fixed.call.call_id,raw.call_id);
    assert_eq!(fixed.call.arguments["steps"],json!([item]));
    assert_eq!(fixed.call.arguments["text"],raw.arguments["text"]);
    assert_eq!(fixed.repairs[0].field,"/steps");assert_eq!(fixed.repairs[0].appended,"]");
    assert!(ToolSchemaValidator::compile(&tool.input_schema,ToolSchemaLimits::default()).unwrap().validate(&fixed.call.arguments).is_ok());
    assert!(recover(&tool,&fixed.call).is_none(),"replay must not repair twice");
}

#[test]
fn nested_delimiters_close_without_supplying_missing_values() {
    let fixed=recover(&tool(),&call(json!({"steps":"[{\"objective\":\"work\",\"tags\":[\"a\"]"}))).unwrap();
    assert_eq!(fixed.repairs[0].appended,"}]");
    assert_eq!(fixed.call.arguments["steps"],json!([{"objective":"work","tags":["a"]}]));
    for value in ["[", "[{", "[{\"objective\":", "[{\"objective\":\"unfinished", "[{\"objective\":\"ok\"},", "[{\"objective\":tru", "[{\"objective\":\"ok\"} trailing"] {
        assert!(recover(&tool(),&call(json!({"steps":value}))).is_none(),"{value}");
    }
}

#[test]
fn duplicate_keys_malformed_escapes_and_schema_errors_are_not_repaired() {
    for value in ["[{\"objective\":\"a\",\"objective\":\"b\"}","[{\"objective\":\"bad\\q\"}","[{\"objective\":\"bad\"quote\"}","[{\"objective\":42}","[{\"objective\":\"ok\",\"extra\":true}"] {
        assert!(recover(&tool(),&call(json!({"steps":value}))).is_none(),"{value}");
    }
    assert!(recover(&tool(),&call(json!({"steps":"[{\"objective\":\"ok\"}","unknown":true}))).is_none());
    assert!(recover(&tool(),&call(json!({"steps":[]}))).is_none());
    assert!(recover(&tool(),&call(json!({"steps":"[{\"objective\":\"ok\"}]"}))).is_some(),"complete serialized collections use their exact schema type");
}

#[test]
fn string_or_unconstrained_alternatives_are_never_guessed() {
    let mut tool=tool();
    tool.input_schema["properties"]["steps"]=json!({"anyOf":[{"type":"string"},{"type":"array"}]});
    assert!(recover(&tool,&call(json!({"steps":"[1","unknown":true}))).is_none());
    tool.input_schema=json!({"oneOf":[{"type":"object","properties":{"steps":{"type":"array"}},"additionalProperties":false},
        {"type":"object","properties":{"other":{"const":true}},"required":["other"]}]});
    assert!(recover(&tool,&call(json!({"steps":"[1"}))).is_none());
}

#[test]
fn numbered_field_and_closed_union_facades_recover_identically() {
    let tool=tool();let numbered=local_ai_core::tool_numbered::project(std::slice::from_ref(&tool)).unwrap().remove(0);
    let valid=call(json!({"steps":[{"objective":"work"}]}));
    let mut raw=local_ai_core::tool_numbered::encode(&numbered,&valid).unwrap();
    let key=raw.arguments.as_object().unwrap().iter().find(|(_,v)|v.is_array()).unwrap().0.clone();
    raw.arguments[&key]=json!("[{\"objective\":\"work\"}");
    let fixed=recover(&numbered,&raw).unwrap();let bound=local_ai_core::tool_numbered::decode(&numbered,&fixed.call).unwrap();
    assert_eq!(bound,valid);
    assert!(local_ai_core::tool_interface::validate_binding(&[numbered],&raw,&bound));
    let mut closed=tool.clone();closed.input_schema=json!({"oneOf":[tool.input_schema,
        {"type":"object","properties":{"operation":{"const":"read"}},"required":["operation"],"additionalProperties":false}]});
    assert!(recover(&closed,&call(json!({"steps":"[{\"objective\":\"work\"}"}))).is_some());
}

#[test]
fn serialized_objects_require_complete_members_and_same_tool_name() {
    let tool=ToolDefinition{name:"demo".into(),description:"Object input".into(),input_schema:json!({"type":"object","properties":{"config":{"type":"object","required":["enabled"],"properties":{"enabled":{"type":"boolean"}},"additionalProperties":false}},"required":["config"],"additionalProperties":false})};
    let mut raw=ToolCallProposal{call_id:MessageId::new(),name:"demo".into(),arguments:json!({"config":"{\"enabled\":true"})};
    assert_eq!(recover(&tool,&raw).unwrap().call.arguments["config"],json!({"enabled":true}));
    raw.name="other".into();assert!(recover(&tool,&raw).is_none());
}

#[test]
fn complete_collections_decode_but_ambiguous_types_and_source_text_stay_literal() {
    let tool=tool();
    let raw=call(json!({"steps":"[{\"objective\":\"work\"}]","text":"[literal source]"}));
    let recovered=recover(&tool,&raw).unwrap();
    assert_eq!(recovered.call.arguments["steps"],json!([{"objective":"work"}]));
    assert_eq!(recovered.call.arguments["text"],raw.arguments["text"]);
    assert!(recovered.repairs[0].appended.is_empty());
    assert!(recover(&tool,&call(json!({"steps":"[{\"objective\":\"a\",\"objective\":\"b\"}]"}))).is_none());
    let mut ambiguous=tool.clone();
    ambiguous.input_schema["properties"]["steps"]=json!({"anyOf":[{"type":"string","pattern":"^literal$"},{"type":"array"}]});
    assert!(recover(&ambiguous,&raw).is_none());
}

#[test]
fn loaded_and_late_native_decoders_preserve_state_ids_text_and_metadata_contract() {
    use local_ai_core::tool_interface::{NativeToolDecodeContext, decode_call};
    use local_ai_core::tool_owned_state::OwnedToolState;
    use local_ai_core::Sha256Digest;
    let source=ToolDefinition {name:"process.job.start".into(),description:"Start".into(),input_schema:json!({
        "type":"object","properties":{"job_id":{"type":"string"},"argv":{"type":"array","items":{"type":"string"}},
        "environment":{"type":"object","additionalProperties":{"type":"string"}}},
        "required":["job_id","argv","environment"],"additionalProperties":false})};
    for numbered in [false,true] {
        let context=NativeToolDecodeContext {auto_thinking:true,readable_arguments:!numbered,numbered_arguments:numbered,
            owned_tool_state:Some(OwnedToolState {workspace_revision:Sha256Digest::hash(b"workspace"),new_handle:"job-frozen".into(),
                open_handles:vec![],open_write_ids:None,resources:None}),..NativeToolDecodeContext::default()};
        let tool=context.project(&source).unwrap();
        let native=ToolCallProposal {call_id:MessageId::new(),name:source.name.clone(),
            arguments:json!({"argv":["printf","[source]"],"environment":{},"job_id":"job-frozen"})};
        let encoded=if numbered { local_ai_core::tool_numbered::encode(&tool,&native).unwrap() }
            else { local_ai_core::tool_owned_state::encode(&tool,&native).unwrap() };
        let mut raw=encoded.clone();raw.arguments["thinking"]=json!("high");
        let key=raw.arguments.as_object().unwrap().iter().find(|(_,v)|v.is_object()).unwrap().0.clone();
        raw.arguments[&key]=json!("{}");
        assert_eq!(decode_call(&tool,&raw).unwrap(),native);
        assert_eq!(decode_call(&context.project(&source).unwrap(),&raw).unwrap(),native,"same interface after eviction/replay");
        let mut invalid=raw.clone();invalid.arguments["thinking"]=json!("bogus");assert!(decode_call(&tool,&invalid).is_err());
        let mut invalid=raw.clone();invalid.arguments["invented"]=json!(true);assert!(decode_call(&tool,&invalid).is_err());
        let disabled=NativeToolDecodeContext {auto_thinking:false,..context.clone()}.project(&source).unwrap();
        assert!(decode_call(&disabled,&raw).is_err(),"metadata may not bypass a tool that never offered it");
    }
}

#[test]
#[ignore = "requires retained owner-run replay evidence, no inference or tool execution"]
fn retained_unloaded_calls_decode_without_changing_source_text() {
    let path=std::env::var("LOCAL_AI_NATIVE_TOOL_REPLAY_FIXTURE").unwrap();
    let fixture:Value=serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let cases=fixture["cases"].as_array().unwrap();assert!(!cases.is_empty());
    for case in cases {
        let tool:ToolDefinition=serde_json::from_value(case["definition"].clone()).unwrap();
        let raw:ToolCallProposal=serde_json::from_value(case["call"].clone()).unwrap();
        let before=raw.clone();
        let decoded=local_ai_core::tool_interface::decode_call(&tool,&raw);
        if case["expect_rejection"] == true {
            assert!(decoded.is_err(), "invalid captured arguments must remain rejected");
            assert_eq!(raw,before);
            continue;
        }
        let bound=decoded.unwrap_or_else(|error| panic!("retained turn {}: {error}",case["turn"]));
        assert_eq!(raw,before);assert_eq!(bound.call_id,raw.call_id);assert_eq!(bound.name,raw.name);
        assert!(bound.arguments.get("thinking").is_none());
        for field in ["path","text","command"] {
            if let Some(value)=raw.arguments.get(field) {assert_eq!(&bound.arguments[field],value);}
        }
        if raw.name=="process.run" {assert!(bound.arguments["environment"].is_object());}
        assert!(local_ai_core::tool_interface::validate_binding(&[tool],&raw,&bound));
    }
}

#[test]
fn scalar_wire_types_and_global_properties_survive_command_unions() {
    let tool=ToolDefinition {name:"process.run".into(),description:"Run".into(),input_schema:json!({
        "type":"object","properties":{"command":{"type":"string"},"program":{"type":"string"},
        "environment":{"type":"object"},"timeout_ms":{"type":"integer","minimum":1},"enabled":{"type":"boolean"}},
        "required":["environment","timeout_ms","enabled"],"additionalProperties":false,
        "oneOf":[{"required":["command"],"not":{"required":["program"]}},
                 {"required":["program"],"not":{"required":["command"]}}]})};
    let raw=ToolCallProposal {call_id:MessageId::new(),name:tool.name.clone(),
        arguments:json!({"command":"60000","environment":"{}","timeout_ms":"60000","enabled":"true"})};
    let decoded=local_ai_core::tool_interface::decode_call(&tool,&raw).unwrap();
    assert_eq!(decoded.arguments,json!({"command":"60000","environment":{},"timeout_ms":60000,"enabled":true}));
    for bad in ["060000","6oops","-1","1.5"] {
        let mut call=raw.clone();call.arguments["timeout_ms"]=json!(bad);
        assert!(local_ai_core::tool_interface::decode_call(&tool,&call).is_err(),"{bad}");
    }
    let mut ambiguous=tool.clone();ambiguous.input_schema["properties"]["timeout_ms"]=json!({"type":["integer","string"],"pattern":"^literal$"});
    assert!(recover(&ambiguous,&raw).is_none());
}

#[test]
fn native_identity_calls_require_valid_schema_and_never_keep_compute_metadata() {
    use local_ai_core::tool_interface::{decode_call, validate_binding, with_thinking_metadata};
    let native=ToolDefinition {name:"file.read".into(),description:"Read".into(),input_schema:json!({
        "type":"object","properties":{"path":{"type":"string","minLength":1}},"required":["path"],"additionalProperties":false})};
    let raw=ToolCallProposal {call_id:MessageId::new(),name:"file.read".into(),arguments:json!({"path":"results/report.json"})};
    for tool in [native.clone(),with_thinking_metadata(&[native]).unwrap().remove(0)] {
        assert_eq!(decode_call(&tool,&raw).unwrap(),raw);
        assert!(validate_binding(std::slice::from_ref(&tool),&raw,&raw));
        let mut changed=raw.clone();changed.call_id=MessageId::new();assert!(!validate_binding(std::slice::from_ref(&tool),&raw,&changed));
        changed=raw.clone();changed.arguments["path"]=json!("other");assert!(!validate_binding(std::slice::from_ref(&tool),&raw,&changed));
        for args in [json!({}),json!({"path":1}),json!({"path":"a","extra":true}),json!({"path":"a","thinking":"high"})] {
            let mut bad=raw.clone();bad.arguments=args;
            assert!(!validate_binding(std::slice::from_ref(&tool),&bad,&bad),"identity may not bypass schema or metadata decoding");
        }
    }
}

#[test]
fn skill_action_alias_preserves_evidence_and_checks_the_selected_contract() {
    use local_ai_core::tool_interface::{decode_call, validate_binding};
    let definition = ToolDefinition {name:"skill".into(), description:String::new(), input_schema:json!({
        "type":"object","required":["operation","name"],"additionalProperties":false,
        "properties":{"operation":{"const":"load"},"name":{"type":"string"}}
    })};
    let mut raw = call(json!({"action":"load","name":"grounded-research"}));
    raw.name = "skill".into();
    let bound = decode_call(&definition, &raw).unwrap();
    assert_eq!(raw.arguments, json!({"action":"load","name":"grounded-research"}));
    assert_eq!(bound.arguments, json!({"operation":"load","name":"grounded-research"}));
    assert_eq!(raw.call_id, bound.call_id);
    assert!(validate_binding(std::slice::from_ref(&definition), &raw, &bound));
    assert_eq!(decode_call(&definition, &bound).unwrap(), bound);
    for args in [json!({"action":"load"}), json!({"action":"unknown","name":"x"}),
        json!({"action":"load","operation":"load","name":"x"})] {
        raw.arguments = args;
        assert!(decode_call(&definition, &raw).is_err());
    }
}
