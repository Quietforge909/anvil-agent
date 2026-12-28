//! Short draft presentation uses the same frozen resource map as decoding.
use super::*;
use local_ai_core::tool_owned_state::ToolResourceAvailability;

fn metadata(value: &mut Value, resources: &ToolResourceAvailability) -> bool {
    let mut changed=false;
    match value {
        Value::Array(rows) => for row in rows { changed |= metadata(row, resources); },
        Value::Object(object) => {
            for key in ["write_id", "draft_id"] {
                if let Some(value) = object.get_mut(key)
                    && let Some(id) = value.as_str()
                    && let Some((alias, _)) = resources.short_handles.iter()
                        .find(|(alias, full)| alias.starts_with('w') && full.as_str() == id)
                { *value = serde_json::json!(alias); changed=true; }
            }
            // These are platform receipt containers, never arbitrary file text.
            for key in ["output", "result", "observation", "writes", "open_writes", "publication", "draft", "continuation_tail"] {
                if let Some(child) = object.get_mut(key) { changed |= metadata(child, resources); }
            }
        }
        _ => (),
    }
    changed
}

pub(super) fn project(
    items: &mut [ContextItem], history: &mut [ModelMessage],
    resources: Option<&ToolResourceAvailability>,
) {
    let Some(resources) = resources.filter(|r| r.short_write_handles) else { return; };
    let file_calls=history.iter().flat_map(|message|&message.tool_calls)
        .filter(|call|matches!(call.name.as_str(),"file.read"|"file.write")
            || call.name=="file" && matches!(call.arguments["action"].as_str(),Some("read"|"write")))
        .map(|call|call.call_id).collect::<BTreeSet<_>>();
    for message in history {
        // Native calls, owner content and raw evidence remain unchanged.
        for part in &mut message.content {
            if let ContentPart::ToolResult { call_id, result } = part
                && file_calls.contains(call_id) {
                metadata(result, resources);
            }
        }
    }
    for item in items {
        if item.class != ContextItemClass::Continuation { continue; }
        let Ok(mut value) = serde_json::from_str::<Value>(&item.content) else { continue; };
        let changed=value.get_mut("work_capsule").and_then(|capsule|capsule.get_mut("open_writes"))
            .is_some_and(|writes|metadata(writes, resources));
        if !changed { continue; }
        let content = value.to_string();
        if content == item.content { continue; }
        let mut sources = item.source_ids.clone();
        sources.push(format!("draft-reference-source:{}", item.integrity_sha256));
        let mut next = ContextItem::new(item.stable_id.clone(), item.class, content, sources)
            .with_priority(item.priority).with_representation(item.representation);
        if let Some(key) = &item.semantic_key { next = next.with_semantic_key(key.clone()); }
        *item = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use local_ai_core::DraftId;
    #[test]
    fn draft_metadata_projection_preserves_file_content_and_native_calls() {
        let id = DraftId::new().to_string();
        let resources = ToolResourceAvailability {
            short_write_handles: true,
            short_handles: BTreeMap::from([("w1".into(), id.clone())]),
            ..Default::default()
        };
        let literal = format!("write_id: {id}\nw1 is literal text\n");
        let call_id=MessageId::new();
        let mut history = vec![ModelMessage {
            role:ModelRole::Assistant,reasoning_content:None,content:vec![],
            tool_calls:vec![ToolCallProposal {call_id,name:"file.write".into(),arguments:serde_json::json!({"operation":"stage","write_id":id,"offset":0,"text":literal})}],
        },ModelMessage {
            role: ModelRole::Tool, reasoning_content: None, tool_calls: vec![],
            content: vec![ContentPart::ToolResult { call_id, result: serde_json::json!({
                "output":{"write_id":id,"path":format!("{id}.txt"),"text":literal,
                    "writes":[{"write_id":id,"next_offset":literal.len(),"publication":{"draft":{"draft_id":id,"path":format!("{id}.txt")}}}]}}) }],
        }];
        let original = history.clone();
        let mut items = vec![ContextItem::new("continuation", ContextItemClass::Continuation,
            serde_json::json!({"work_capsule":{"open_writes":[{"write_id":id}]},"retained_continuation":literal}).to_string(), vec![])];
        project(&mut items, &mut history, Some(&resources));
        let ContentPart::ToolResult {result,..} = &history[1].content[0] else {panic!()};
        assert_eq!(result["output"]["write_id"],"w1");
        assert_eq!(result["output"]["writes"][0]["write_id"],"w1");
        assert_eq!(result["output"]["writes"][0]["publication"]["draft"]["draft_id"],"w1");
        assert_eq!(result["output"]["writes"][0]["publication"]["draft"]["path"],format!("{id}.txt"));
        assert_eq!(result["output"]["text"],literal);
        assert_eq!(result["output"]["path"],format!("{id}.txt"));
        assert_eq!(history[0],original[0]);
        let context:Value=serde_json::from_str(&items[0].content).unwrap();
        assert_eq!(context["work_capsule"]["open_writes"][0]["write_id"],"w1");
        assert_eq!(context["retained_continuation"],literal);
        let once=(items.clone(),history.clone());project(&mut items,&mut history,Some(&resources));
        assert_eq!((items,history),once);
        let mut off=original.clone();project(&mut [],&mut off,None);assert_eq!(off,original);
    }
}
