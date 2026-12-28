//! Frozen credential references change control IDs, never vault authority.
use super::*;

pub(super) fn targets(resources:&ToolResourceAvailability)->Vec<(&'static str,String)> {
    if !resources.short_credential_handles {return vec![];}
    resources.allowed_targets.iter().flat_map(|(tool,fields)|fields.iter().filter_map(move |(field,ids)| {
        let prefix=match (tool.as_str(),field.as_str()) {
            ("credential.handle.issue"|"credential.revoke","credential_id")=>"v",
            ("credential.handle.revoke"|"browser.action","handle_id")
                | ("browser.session.start","state_handle_id")=>"h",
            _=>return None,
        };
        Some(ids.iter().filter(|id|serde_json::from_value::<crate::CredentialId>(json!(id)).is_ok())
            .map(move |id|(prefix,id.clone())))
    }).flatten()).collect()
}

pub(super) fn project(tool:&mut ToolDefinition,resources:&ToolResourceAvailability)->bool {
    if !resources.short_credential_handles || !matches!(tool.name.as_str(),
        "credential.handle.issue"|"credential.revoke"|"credential.handle.revoke"|"credential"
        |"browser.action"|"browser.session.start"|"browser") {return false;}
    fn relax(value:&mut Value) {
        match value {
            Value::Object(object)=> {
                if let Some(properties)=object.get_mut("properties").and_then(Value::as_object_mut) {
                    for field in ["credential_id","handle_id","state_handle_id"] {
                        if let Some(property)=properties.get_mut(field).and_then(Value::as_object_mut) {
                            for key in ["enum","format","pattern","minLength","maxLength"] {property.remove(key);}
                        }
                    }
                }
                for child in object.values_mut() {relax(child);}
            }
            Value::Array(values)=>for child in values {relax(child);},
            _=>(),
        }
    }
    relax(&mut tool.input_schema);
    tool.description.push_str(" Use credential_id v… or handle_id h… from credential receipts, or their original full IDs. Handle scope, expiry, use limits and credential versions remain enforced.");
    true
}

pub(super) fn decode(call:&mut ToolCallProposal,binding:&Binding)->Result<(),String> {
    let (field,pointer)=match call.name.as_str() {
        "credential.handle.issue"|"credential.revoke"=>("credential_id","/credential_id"),
        "credential.handle.revoke"=>("handle_id","/handle_id"),
        "browser.action" if call.arguments.pointer("/command/kind").and_then(Value::as_str)==Some("fill")
            && call.arguments.pointer("/command/input/source").and_then(Value::as_str)==Some("secret_handle")
            =>("handle_id","/command/input/handle_id"),
        "browser.session.start" if call.arguments.pointer("/state_mode/mode").and_then(Value::as_str)==Some("persistent")
            =>("state_handle_id","/state_mode/state_handle_id"),
        _=>return Ok(()),
    };
    let Some(value)=call.arguments.pointer_mut(pointer) else {return Ok(());};
    let id=value.as_str().ok_or("credential reference must be a string")?;
    let allowed=binding.targets.as_ref().and_then(|t|t.get(&call.name))
        .and_then(|fields|fields.get(field)).ok_or("credential reference was not observed in this request")?;
    let full=binding.short_handles.get(id).map_or(id,String::as_str);
    if !allowed.iter().any(|known|known==full) || (full!=id && allowed.iter().any(|known|known==id)) {
        return Err("credential reference is ambiguous or unavailable in the retained request".into());
    }
    *value=json!(full);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn credential_short_refs_preserve_frozen_scope_and_browser_secret_controls() {
        let id=crate::CredentialId::new().to_string();let handle=crate::CredentialHandleId::new().to_string();
        let mut r=ToolResourceAvailability{short_credential_handles:true,stable_contracts:true,..Default::default()};
        for (tool,field,ids) in [
            ("credential.handle.issue","credential_id",vec![id.clone()]),
            ("credential.revoke","credential_id",vec![id.clone()]),
            ("credential.handle.revoke","handle_id",vec![handle.clone()]),
            ("browser.action","handle_id",vec![handle.clone()]),
            ("browser.session.start","state_handle_id",vec![handle.clone()]),
        ] {r.allowed_targets.entry(tool.into()).or_default().insert(field.into(),ids);}
        r.inherit_short_handles(None);assert_eq!(r.short_handles.get("v1"),Some(&id));assert_eq!(r.short_handles.get("h1"),Some(&handle));
        assert_eq!(r.short_handles.values().filter(|full|*full==&handle).count(),1);
        let mut state=OwnedToolState{workspace_revision:Sha256Digest::hash(b"credential request"),new_handle:crate::MessageId::new().to_string(),open_handles:vec![],open_write_ids:None,resources:Some(r.clone())};
        for (name,field,alias,full) in [("credential.revoke","credential_id","v1",&id),("credential.handle.revoke","handle_id","h1",&handle)] {
            let source=ToolDefinition{name:name.into(),description:"credential".into(),input_schema:json!({"type":"object","required":[field,"expected_version","body"],"properties":{field:{"type":"string","format":"uuid","minLength":36},"expected_version":{"type":"integer","minimum":1},"body":{"type":"string"}},"additionalProperties":false})};
            let tool=project_tool(source,&state);
            let raw=ToolCallProposal{call_id:crate::MessageId::new(),name:name.into(),arguments:json!({field:alias,"expected_version":2,"body":format!("{alias} {full}")})};
            let decoded=super::super::decode(&tool,&raw).unwrap();assert_eq!(decoded.arguments[field],*full);assert_eq!(decoded.arguments["expected_version"],2);assert_eq!(decoded.arguments["body"],raw.arguments["body"]);
            assert!(super::super::decode(&tool,&ToolCallProposal{arguments:json!({field:full,"expected_version":2,"body":"native"}),..raw.clone()}).is_ok());
            for foreign in ["v9".to_owned(),"h9".to_owned(),crate::CredentialId::new().to_string()] {
                assert!(super::super::decode(&tool,&ToolCallProposal{arguments:json!({field:foreign,"expected_version":2,"body":"x"}),..raw.clone()}).is_err());
            }
        }
        for (name,pointer,args) in [
            ("browser.action","/command/input/handle_id",json!({"command":{"kind":"fill","input":{"source":"secret_handle","handle_id":"h1","field":"password"}},"body":"h1"})),
            ("browser.session.start","/state_mode/state_handle_id",json!({"state_mode":{"mode":"persistent","state_handle_id":"h1","field":"browser_state"},"body":"h1"})),
        ] {
            let source=ToolDefinition{name:name.into(),description:"browser".into(),input_schema:json!({"type":"object","properties":{"command":{"type":"object","properties":{"kind":{"type":"string"},"input":{"type":"object","properties":{"source":{"type":"string"},"handle_id":{"type":"string","format":"uuid","minLength":36},"field":{"type":"string"}}}}},"state_mode":{"type":"object","properties":{"mode":{"type":"string"},"state_handle_id":{"type":"string","format":"uuid","minLength":36},"field":{"type":"string"}}},"body":{"type":"string"}}})};
            let tool=project_tool(source,&state);let raw=ToolCallProposal{call_id:crate::MessageId::new(),name:name.into(),arguments:args};
            let decoded=super::super::decode(&tool,&raw).unwrap();assert_eq!(decoded.arguments.pointer(pointer),Some(&json!(handle)));assert_eq!(decoded.arguments["body"],"h1");
            let mut legacy=raw.clone();*legacy.arguments.pointer_mut(pointer).unwrap()=json!(handle);assert!(super::super::decode(&tool,&legacy).is_ok());
            let mut foreign=raw.clone();*foreign.arguments.pointer_mut(pointer).unwrap()=json!("v1");assert!(super::super::decode(&tool,&foreign).is_err());
        }
        let restored:ToolResourceAvailability=serde_json::from_slice(&serde_json::to_vec(&r).unwrap()).unwrap();
        let mut next=ToolResourceAvailability{short_credential_handles:true,..Default::default()};
        next.allowed_targets.entry("credential.handle.revoke".into()).or_default().insert("handle_id".into(),vec![crate::CredentialHandleId::new().to_string()]);
        next.inherit_short_handles(Some(&restored));assert_eq!(next.short_handles.get("h1"),Some(&handle));assert!(next.short_handles.contains_key("h2"));
        state.resources=Some(next);
        let stale=project_tool(ToolDefinition{name:"credential.handle.revoke".into(),description:"revoke".into(),input_schema:json!({"type":"object","properties":{"handle_id":{"type":"string","format":"uuid"}},"required":["handle_id"]})},&state);
        assert!(super::super::decode(&stale,&ToolCallProposal{call_id:crate::MessageId::new(),name:"credential.handle.revoke".into(),arguments:json!({"handle_id":"h1"})}).is_err());
        assert!(targets(&ToolResourceAvailability::default()).is_empty());
    }
    fn project_tool(source:ToolDefinition,state:&OwnedToolState)->ToolDefinition {super::super::project(&[source],state).unwrap().remove(0)}
}
