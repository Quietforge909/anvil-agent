//! Present credential metadata using the same frozen map as native decoding.
use super::*;
use local_ai_core::tool_owned_state::ToolResourceAvailability;

fn metadata(value:&mut Value,resources:&ToolResourceAvailability) {
    match value {
        Value::Array(rows)=>for row in rows {metadata(row,resources);},
        Value::Object(object)=> {
            for (field,prefix) in [("credential_id",'v'),("handle_id",'h')] {
                if let Some(value)=object.get_mut(field)
                    && let Some(id)=value.as_str()
                    && let Some((alias,_))=resources.short_handles.iter().find(|(alias,full)|alias.starts_with(prefix)&&full.as_str()==id) {
                    *value=serde_json::json!(alias);
                }
            }
            // Trusted receipt containers only; never recurse into caller text,
            // field-value maps, secret material, grants or native call arguments.
            for field in ["output","result","observation","credential","credentials","handle"] {
                if let Some(child)=object.get_mut(field) {metadata(child,resources);}
            }
        }
        _=>(),
    }
}

pub(super) fn project(history:&mut [ModelMessage],resources:Option<&ToolResourceAvailability>) {
    let Some(resources)=resources.filter(|r|r.short_credential_handles) else {return;};
    let calls=history.iter().flat_map(|message|&message.tool_calls)
        .filter(|call|call.name.starts_with("credential.")||call.name=="credential")
        .map(|call|call.call_id).collect::<BTreeSet<_>>();
    for message in history {
        for part in &mut message.content {
            if let ContentPart::ToolResult{call_id,result}=part && calls.contains(call_id) {metadata(result,resources);}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use local_ai_core::CredentialId;
    #[test]
    fn credential_metadata_projection_preserves_secrets_calls_and_scope_facts() {
        let id=CredentialId::new().to_string();let handle=CredentialHandleId::new().to_string();let call_id=MessageId::new();
        let r=ToolResourceAvailability{short_credential_handles:true,short_handles:BTreeMap::from([("v1".into(),id.clone()),("h1".into(),handle.clone())]),..Default::default()};
        let literal=format!("v1 h1 {id} {handle}");
        let output=serde_json::json!({"output":{"credential_id":id,"handle_id":handle,"credential_version":2,"adapter":"browser","operation":"browser.fill","expires_at_ms":2000,"maximum_resolutions":1,"body":literal,"known_utf8_fields":{"credential_id":id,"handle_id":handle},"credentials":[{"credential_id":id,"version":2,"status":"revoked"}]}});
        let mut history=vec![ModelMessage{role:ModelRole::Assistant,reasoning_content:None,content:vec![],tool_calls:vec![ToolCallProposal{call_id,name:"credential.handle.issue".into(),arguments:serde_json::json!({"credential_id":id,"adapter":"browser","operation":"browser.fill","body":literal})}]},ModelMessage{role:ModelRole::Tool,reasoning_content:None,tool_calls:vec![],content:vec![ContentPart::ToolResult{call_id,result:output.clone()}]}];
        let native=history.clone();project(&mut history,Some(&r));assert_eq!(history[0],native[0]);
        let ContentPart::ToolResult{result,..}=&history[1].content[0] else {panic!()};
        assert_eq!(result["output"]["credential_id"],"v1");assert_eq!(result["output"]["handle_id"],"h1");assert_eq!(result["output"]["credentials"][0]["credential_id"],"v1");
        for field in ["credential_version","adapter","operation","expires_at_ms","maximum_resolutions","body","known_utf8_fields"] {assert_eq!(result["output"][field],output["output"][field]);}
        let once=history.clone();project(&mut history,Some(&r));assert_eq!(history,once);
        let mut off=native.clone();project(&mut off,None);assert_eq!(off,native);
    }
}
