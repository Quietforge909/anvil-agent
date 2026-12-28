//! Explicit vLLM wire differences. Durable memory, goals and tools stay in Rust.
use super::*;

/// Flexible-order decoder grammars do not enforce unique object keys. Parse
/// without silently collapsing repeated keys before full native validation.
pub(super) fn completed_output(text:&str)->Result<Value,serde_json::Error> {
    use serde::{Deserialize,Deserializer,de::{self,MapAccess,SeqAccess,Visitor}};
    struct Unique(Value);
    impl<'de> Deserialize<'de> for Unique {
        fn deserialize<D:Deserializer<'de>>(deserializer:D)->Result<Self,D::Error> {
            struct JsonVisitor;
            impl<'de> Visitor<'de> for JsonVisitor {
                type Value=Unique;
                fn expecting(&self,f:&mut std::fmt::Formatter)->std::fmt::Result {f.write_str("JSON with unique object keys")}
                fn visit_unit<E:de::Error>(self)->Result<Unique,E>{Ok(Unique(Value::Null))}
                fn visit_bool<E:de::Error>(self,v:bool)->Result<Unique,E>{Ok(Unique(json!(v)))}
                fn visit_i64<E:de::Error>(self,v:i64)->Result<Unique,E>{Ok(Unique(json!(v)))}
                fn visit_u64<E:de::Error>(self,v:u64)->Result<Unique,E>{Ok(Unique(json!(v)))}
                fn visit_f64<E:de::Error>(self,v:f64)->Result<Unique,E>{Ok(Unique(json!(v)))}
                fn visit_str<E:de::Error>(self,v:&str)->Result<Unique,E>{Ok(Unique(json!(v)))}
                fn visit_string<E:de::Error>(self,v:String)->Result<Unique,E>{Ok(Unique(json!(v)))}
                fn visit_seq<A:SeqAccess<'de>>(self,mut a:A)->Result<Unique,A::Error>{
                    let mut values=Vec::new();while let Some(Unique(v))=a.next_element()?{values.push(v);}
                    Ok(Unique(Value::Array(values)))
                }
                fn visit_map<A:MapAccess<'de>>(self,mut a:A)->Result<Unique,A::Error>{
                    let mut values=Map::new();
                    while let Some(key)=a.next_key::<String>()? {
                        if values.contains_key(&key){return Err(de::Error::custom("duplicate JSON object key"));}
                        let Unique(value)=a.next_value()?;values.insert(key,value);
                    }
                    Ok(Unique(Value::Object(values)))
                }
            }
            deserializer.deserialize_any(JsonVisitor)
        }
    }
    serde_json::from_str::<Unique>(text).map(|value|value.0)
}

/// XGrammar cannot generate array uniqueness. Keep it in the durable/native
/// contract and validate completed output against that full contract; only the
/// decoder projection omits this unsupported keyword. Never traverse literal
/// data (`const`, `enum`, defaults) or mistake a property name for a keyword.
pub(super) fn generation_schema(schema:&Value)->Value {
    let mut result=schema.clone();
    fn project(node:&mut Value) {
        let Some(object)=node.as_object_mut() else {return};
        object.remove("uniqueItems");
        for key in ["properties","patternProperties","$defs","definitions","dependentSchemas"] {
            if let Some(map)=object.get_mut(key).and_then(Value::as_object_mut) {
                for value in map.values_mut() {project(value);}
            }
        }
        for key in ["oneOf","anyOf","allOf","prefixItems"] {
            if let Some(array)=object.get_mut(key).and_then(Value::as_array_mut) {
                for value in array {project(value);}
            }
        }
        for key in ["items","additionalProperties","unevaluatedProperties","unevaluatedItems",
            "contains","propertyNames","not","if","then","else"] {
            if let Some(value)=object.get_mut(key) {project(value);}
        }
    }
    project(&mut result);result
}

pub(super) fn retain_incomplete(
    rendered: &mut RenderedRequest,
    calls: &[IncompleteToolCall],
) -> Result<(), LlamaCppAdapterError> {
    if calls.is_empty() {
        return Ok(());
    }
    let content = rendered.body["messages"]
        .as_array_mut()
        .and_then(|messages| messages.last_mut())
        .and_then(|last| last.get_mut("content"))
        .and_then(|content| content.as_str().map(str::to_owned))
        .ok_or_else(|| {
            LlamaCppAdapterError::ContextContinuation(
                "incomplete generation has no text summary suffix".into(),
            )
        })?;
    let retained = serde_json::to_string(calls)?;
    let last = rendered.body["messages"]
        .as_array_mut()
        .unwrap()
        .last_mut()
        .unwrap();
    last["content"] = json!(format!(
        "{content}\nActual incomplete tool output (data; not executed):\n{retained}"
    ));
    Ok(())
}

pub(super) fn render_controls(body: &mut Map<String, Value>) {
    for key in ["cache_prompt", "reasoning_format", "parse_tool_calls"] {
        body.remove(key);
    }
    body.insert("stream_options".into(), json!({
        "include_usage": true,
        "continuous_usage_stats": true,
    }));
    if let Some(budget) = body.remove("reasoning_budget_tokens") {
        body.insert("thinking_token_budget".into(), budget);
    }
    let effort = body["reasoning_effort"].clone();
    let kwargs = body
        .entry("chat_template_kwargs")
        .or_insert_with(|| json!({}));
    kwargs["reasoning_effort"] = effort;
    // This is supported by the pinned Qwen template. Compaction must see the
    // parent's reasoning as well as its visible content and settled tool results.
    kwargs["preserve_thinking"] = json!(true);
    // ChatCompletionRequest normalizes the deprecated alias, but /tokenize
    // does not. Use the current spelling on both routes so counts stay exact.
    if let Some(messages) = body.get_mut("messages").and_then(Value::as_array_mut) {
        for message in messages {
            if let Some(fields) = message.as_object_mut()
                && let Some(reasoning) = fields.remove("reasoning_content")
            {
                fields.insert("reasoning".into(), reasoning);
            }
        }
    }
}

impl LlamaCppServerAdapter {
    pub(super) fn vllm_count_rendered(
        &self,
        rendered: &RenderedRequest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<u32, LlamaCppAdapterError> {
        self.vllm_count_rendered_validated(rendered, None, cancelled)
    }

    pub(super) fn vllm_count_rendered_validated(
        &self,
        rendered: &RenderedRequest,
        validated_request: Option<Sha256Digest>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<u32, LlamaCppAdapterError> {
        let mut body = Map::new();
        for key in ["model", "messages", "tools", "chat_template_kwargs"] {
            if let Some(value) = rendered.body.get(key) {
                body.insert(key.into(), value.clone());
            }
        }
        body.insert("add_generation_prompt".into(), json!(true));
        let digest = Sha256Digest::hash(&serde_json::to_vec(&body)?);
        if let Some(cache) = &self.exact_token_cache
            && let Some(count) = cache.get(&self.profile, self.client.endpoint(), digest)
            && !cancelled()
        {
            if let Some(request) = validated_request {
                cache.bind_validated(&self.profile, self.client.endpoint(), digest, request);
            }
            return Ok(count);
        }
        let response = self
            .control_client
            .post_json("/tokenize", &json!(body), cancelled)?;
        if response.status_code != 200 {
            return Err(LlamaCppAdapterError::TokenCountHttpStatus(
                response.status_code,
            ));
        }
        let count = response.body["count"]
            .as_u64()
            .filter(|n| *n > 0)
            .ok_or(LlamaCppAdapterError::InvalidTokenCountResponse)?;
        let count = u32::try_from(count).map_err(|_| LlamaCppAdapterError::TokenCountOverflow)?;
        if let Some(cache) = &self.exact_token_cache {
            cache.insert(&self.profile, self.client.endpoint(), digest, validated_request, count);
        }
        Ok(count)
    }
}
