//! Request-frozen browser versions and explicit quarantine references.
use super::*;
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactState {
    pub sha256: Sha256Digest,
    pub bytes: u64,
}
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Versions {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    snapshots: BTreeMap<String, Sha256Digest>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    artifacts: BTreeMap<String, ArtifactState>,
}
fn remove_deep(schema: &mut Value, name: &str) {
    if let Some(obj) = schema.as_object_mut() {
        if let Some(props) = obj.get_mut("properties").and_then(Value::as_object_mut) {
            props.remove(name);
            for child in props.values_mut() {
                remove_deep(child, name);
            }
        }
        if let Some(req) = obj.get_mut("required").and_then(Value::as_array_mut) {
            req.retain(|v| v.as_str() != Some(name));
        }
        for key in ["oneOf", "anyOf", "allOf"] {
            if let Some(branches) = obj.get_mut(key).and_then(Value::as_array_mut) {
                for branch in branches {
                    remove_deep(branch, name);
                }
            }
        }
        for key in ["$defs", "definitions"] {
            if let Some(defs) = obj.get_mut(key).and_then(Value::as_object_mut) {
                for def in defs.values_mut() {
                    remove_deep(def, name);
                }
            }
        }
    }
}
fn import_schema(schema: &mut Value, ids: &[String]) {
    if let Some(props) = schema.get_mut("properties").and_then(Value::as_object_mut)
        && props.contains_key("sha256")
        && props.contains_key("expected_bytes")
    {
        props.remove("sha256");
        props.remove("expected_bytes");
        props.insert("artifact_ref".into(),json!({"type":"string","enum":ids,"description":"Choose a retained artifact reference from current resource state. The platform supplies its checksum and byte count."}));
        if let Some(required) = schema.get_mut("required").and_then(Value::as_array_mut) {
            required.retain(|v| !matches!(v.as_str(), Some("sha256" | "expected_bytes")));
            required.push(json!("artifact_ref"));
        }
    }
    for key in ["oneOf", "anyOf", "allOf"] {
        if let Some(branches) = schema.get_mut(key).and_then(Value::as_array_mut) {
            for branch in branches {
                import_schema(branch, ids);
            }
        }
    }
}
pub(super) fn project(tool: &mut ToolDefinition, state: &OwnedToolState) -> Option<Versions> {
    let resources = state.resources.as_ref()?;
    let mut out = Versions::default();
    if matches!(
        tool.name.as_str(),
        "browser.click" | "browser.action" | "browser"
    ) && (!resources.browser_snapshots.is_empty() || resources.stable_contracts)
    {
        out.snapshots = resources.browser_snapshots.clone();
        remove_deep(&mut tool.input_schema, "expected_snapshot_sha256");
        tool.description = tool
            .description
            .replace("expected_snapshot_sha256,", "")
            .replace(
                "Use the current snapshot digest/ref",
                "Use the current element ref",
            )
            .replace(
                "with the snapshot digest from the same session and page",
                "from the observed session and page",
            );
        tool.description.push_str(" Snapshot versions are supplied internally from this request's observed browser state; stale-page checks remain active. Select the browser session explicitly when needed.");
    }
    if matches!(tool.name.as_str(), "artifact.import" | "artifact")
        && (!resources.artifacts.is_empty() || resources.stable_contracts)
    {
        out.artifacts = resources.artifacts.clone();
        if resources.allowed_targets.get("artifact.import").is_some_and(|fields|fields.contains_key("artifact_ref")) {
            for object in resources.artifacts.values() {
                // Full digest identity survives expansion of a colliding
                // truncated display reference without rebinding a short ID.
                let canonical=format!("artifact-{}",object.sha256);
                out.artifacts.insert(canonical.clone(),object.clone());
                for (alias,identity) in &resources.short_handles {
                    if alias.starts_with('a') && identity==&canonical {
                        out.artifacts.entry(alias.clone()).or_insert_with(||object.clone());
                    }
                }
            }
        }
        import_schema(
            &mut tool.input_schema,
            &out.artifacts.keys().cloned().collect::<Vec<_>>(),
        );
        if resources.stable_contracts { stable_artifact_refs(&mut tool.input_schema); }
        tool.description=tool.description.replace("Use the download result's SHA-256 and byte count", "Choose artifact_ref from current resource state; its SHA-256 and byte count are supplied internally");
    }
    (!out.snapshots.is_empty() || !out.artifacts.is_empty()
        || resources.stable_contracts && matches!(tool.name.as_str(), "browser.click" | "browser.action" | "browser" | "artifact.import" | "artifact")).then_some(out)
}

fn stable_artifact_refs(value: &mut Value) {
    match value {
        Value::Object(object) => {
            if let Some(property) = object.get_mut("properties").and_then(|p|p.get_mut("artifact_ref")).and_then(Value::as_object_mut) { property.remove("enum"); }
            for child in object.values_mut() { stable_artifact_refs(child); }
        }
        Value::Array(values) => for child in values { stable_artifact_refs(child); },
        _ => {}
    }
}
impl Versions {
    pub(super) fn decode(&self, call: &mut ToolCallProposal) -> Result<(), String> {
        if matches!(call.name.as_str(), "browser.click" | "browser.action")
            && !self.snapshots.is_empty()
        {
            let guarded = call.name == "browser.click"
                || matches!(
                    call.arguments
                        .pointer("/command/kind")
                        .and_then(Value::as_str),
                    Some(
                        "read_text" | "click" | "fill" | "press" | "select" | "upload"
                        | "hover" | "drag" | "scroll" | "set_dialog_handler"
                    )
                );
            if guarded {
                let session = call.arguments["browser_session_id"]
                    .as_str()
                    .ok_or("browser session required")?;
                let hash = self
                    .snapshots
                    .get(session)
                    .ok_or("browser snapshot was not observed in this request")?;
                let object = if call.name == "browser.click" {
                    call.arguments.as_object_mut()
                } else {
                    call.arguments
                        .get_mut("command")
                        .and_then(Value::as_object_mut)
                }
                .ok_or("browser command object required")?;
                if object
                    .insert("expected_snapshot_sha256".into(), json!(hash))
                    .is_some()
                {
                    return Err("snapshot version is supplied by the platform".into());
                }
            }
        }
        if call.name == "artifact.import" && !self.artifacts.is_empty() {
            let args = call
                .arguments
                .as_object_mut()
                .ok_or("artifact arguments required")?;
            let id = args
                .remove("artifact_ref")
                .and_then(|v| v.as_str().map(str::to_owned))
                .ok_or("choose artifact_ref")?;
            let artifact = self
                .artifacts
                .get(&id)
                .ok_or("artifact reference not in this request")?;
            if args
                .insert("sha256".into(), json!(artifact.sha256))
                .is_some()
                || args
                    .insert("expected_bytes".into(), json!(artifact.bytes))
                    .is_some()
            {
                return Err("artifact checksum and byte count are platform-owned".into());
            }
        }
        Ok(())
    }
    pub(super) fn encode(&self, call: &mut ToolCallProposal) -> Result<(), String> {
        let native = crate::tool_interface::expand(call)?.unwrap_or_else(|| call.clone());
        if matches!(native.name.as_str(), "browser.click" | "browser.action")
            && !self.snapshots.is_empty()
        {
            let session = call.arguments["browser_session_id"].as_str().unwrap_or("");
            let expected = self.snapshots.get(session).map(|s| json!(s));
            let object = if native.name == "browser.click" {
                call.arguments.as_object_mut()
            } else {
                call.arguments
                    .get_mut("command")
                    .and_then(Value::as_object_mut)
            };
            if let Some(obj) = object
                && let Some(actual) = obj.remove("expected_snapshot_sha256")
                && Some(actual) != expected
            {
                return Err("snapshot differs from retained request".into());
            }
        }
        if native.name == "artifact.import"
            && !self.artifacts.is_empty()
            && call.arguments.get("sha256").is_some()
        {
            let id = self
                .artifacts
                .iter()
                .find(|(_, a)| {
                    call.arguments["sha256"] == json!(a.sha256)
                        && call.arguments["expected_bytes"] == json!(a.bytes)
                })
                .map(|(id, _)| id.clone())
                .ok_or("artifact differs from retained request")?;
            let args = call.arguments.as_object_mut().unwrap();
            args.remove("sha256");
            args.remove("expected_bytes");
            args.insert("artifact_ref".into(), json!(id));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MessageId, tool_interface, tool_numbered};
    fn state() -> OwnedToolState {
        OwnedToolState {
            workspace_revision: Sha256Digest::hash(b"workspace"),
            new_handle: MessageId::new().to_string(),
            open_handles: vec![],
            open_write_ids: None,
            resources: Some(ToolResourceAvailability {
                browser_snapshots: BTreeMap::from([
                    ("session-a".into(), Sha256Digest::hash(b"observed-page")),
                    ("session-b".into(), Sha256Digest::hash(b"other-page")),
                ]),
                artifacts: BTreeMap::from([(
                    "artifact-fixture".into(),
                    ArtifactState {
                        sha256: Sha256Digest::hash(b"payload"),
                        bytes: 7,
                    },
                )]),
                note_sha256: Some(Sha256Digest::hash(b"observed-note")),
                ..Default::default()
            }),
        }
    }
    fn call(name: &str, arguments: Value) -> ToolCallProposal {
        ToolCallProposal {
            call_id: MessageId::new(),
            name: name.into(),
            arguments,
        }
    }
    #[test]
    fn short_artifact_refs_preserve_frozen_bytes_legacy_refs_and_digest_identity() {
        let digest:Sha256Digest=format!("{}{}","1".repeat(16),"2".repeat(48)).parse().unwrap();
        let other:Sha256Digest=format!("{}{}","1".repeat(16),"3".repeat(48)).parse().unwrap();
        let canonical=format!("artifact-{digest}");
        let legacy=format!("artifact-{}",&digest.to_string()[..16]);
        let artifact=ArtifactState{sha256:digest,bytes:7};
        let mut snapshot=state();
        let resources=snapshot.resources.as_mut().unwrap();
        resources.stable_contracts=true;
        resources.artifacts=BTreeMap::from([(legacy.clone(),artifact.clone())]);
        resources.allowed_targets.insert("artifact.import".into(),BTreeMap::from([("artifact_ref".into(),vec![legacy.clone(),canonical.clone()])]));
        resources.inherit_short_handles(None);
        assert_eq!(resources.short_handles.get("a1"),Some(&canonical));
        let definition=ToolDefinition{name:"artifact.import".into(),description:"Import fixture".into(),input_schema:json!({
            "type":"object","additionalProperties":false,"required":["sha256","expected_bytes","destination"],
            "properties":{"sha256":{"type":"string"},"expected_bytes":{"type":"integer"},"destination":{"type":"string"},"expected_destination_sha256":{"type":"string"}}
        })};
        let native=call("artifact.import",json!({"sha256":digest,"expected_bytes":7,"destination":"download.bin","expected_destination_sha256":Sha256Digest::hash(b"existing destination")}));
        let mut frozen=None;
        for grouped in [false,true] {
            let definitions=if grouped {tool_interface::project(std::slice::from_ref(&definition)).unwrap()} else {vec![definition.clone()]};
            let tool=super::super::project(&definitions,&snapshot).unwrap().remove(0);
            let exposed=if grouped {tool_interface::expose(&native).unwrap()} else {native.clone()};
            let wire=super::super::encode(&tool,&exposed).unwrap();
            assert_eq!(wire.arguments["artifact_ref"],"a1");
            assert_eq!(super::super::decode(&tool,&wire).unwrap(),native);
            for id in [&legacy,&canonical] {
                let full=ToolCallProposal{arguments:{let mut args=wire.arguments.clone();args["artifact_ref"]=json!(id);args},..wire.clone()};
                assert_eq!(super::super::decode(&tool,&full).unwrap(),native);
            }
            for wrong in [json!("a2"),json!(format!("artifact-{other}"))] {
                let bad=ToolCallProposal{arguments:{let mut args=wire.arguments.clone();args["artifact_ref"]=wrong;args},..wire.clone()};
                assert!(super::super::decode(&tool,&bad).is_err());
            }
            let override_bytes=ToolCallProposal{arguments:{let mut args=wire.arguments.clone();args["expected_bytes"]=json!(8);args},..wire.clone()};
            assert!(super::super::decode(&tool,&override_bytes).is_err());
            if !grouped {frozen=Some((tool,wire));}
        }
        let restored:OwnedToolState=serde_json::from_slice(&serde_json::to_vec(&snapshot).unwrap()).unwrap();
        let mut changed=restored.clone();let resources=changed.resources.as_mut().unwrap();
        let prior=resources.clone();
        resources.artifacts=BTreeMap::from([(canonical.clone(),ArtifactState{bytes:8,..artifact}),
            (format!("artifact-{other}"),ArtifactState{sha256:other,bytes:9})]);
        resources.allowed_targets.insert("artifact.import".into(),BTreeMap::from([("artifact_ref".into(),vec![canonical.clone(),format!("artifact-{other}")])]));
        resources.inherit_short_handles(Some(&prior));
        assert_eq!(resources.short_handles.get("a1"),Some(&canonical));
        assert_eq!(resources.short_handles.get("a2"),Some(&format!("artifact-{other}")));
        let (tool,wire)=frozen.unwrap();
        assert!(super::super::sources(std::slice::from_ref(&tool),&changed).is_err());
        assert_eq!(super::super::decode(&tool,&wire).unwrap(),native);
        let current=super::super::project(&[definition],&changed).unwrap().remove(0);
        assert_eq!(super::super::decode(&current,&wire).unwrap().arguments["expected_bytes"],8);
    }
    #[test]
    fn stable_version_contracts_keep_empty_and_populated_views_equal_and_decode_frozen_sources() {
        for (name, schema, wire_args) in [
            ("artifact.import", json!({"type":"object","additionalProperties":false,"required":["sha256","expected_bytes","destination"],"properties":{"sha256":{"type":"string"},"expected_bytes":{"type":"integer"},"destination":{"type":"string"}}}), json!({"artifact_ref":"artifact-fixture","destination":"download.bin"})),
            ("browser.click", json!({"type":"object","additionalProperties":false,"required":["browser_session_id","expected_snapshot_sha256","element_ref"],"properties":{"browser_session_id":{"type":"string"},"expected_snapshot_sha256":{"type":"string"},"element_ref":{"type":"string"}}}), json!({"browser_session_id":"session-a","element_ref":"e1"})),
        ] {
            let definition = ToolDefinition { name:name.into(), description:"fixture".into(), input_schema:schema };
            let mut observed=state();
            observed.resources.as_mut().unwrap().stable_contracts=true;
            let mut empty=observed.clone();
            empty.resources.as_mut().unwrap().artifacts.clear();
            empty.resources.as_mut().unwrap().browser_snapshots.clear();
            let project = |state:&OwnedToolState| super::super::project(std::slice::from_ref(&definition),state).unwrap().remove(0);
            let frozen=project(&observed);
            let absent=project(&empty);
            let public = |mut tool:ToolDefinition| { tool.input_schema.as_object_mut().unwrap().remove(super::super::META); tool };
            assert_eq!(public(frozen.clone()),public(absent.clone()));
            let wire=call(name,wire_args);
            assert!(super::super::decode(&absent,&wire).is_err());
            let native=super::super::decode(&frozen,&wire).unwrap();
            if name=="artifact.import" { assert_eq!(native.arguments["expected_bytes"],7); }
            else { assert_eq!(native.arguments["expected_snapshot_sha256"],json!(Sha256Digest::hash(b"observed-page"))); }
            let mut changed=observed.clone();
            changed.resources.as_mut().unwrap().artifacts.clear();
            changed.resources.as_mut().unwrap().browser_snapshots.insert("session-a".into(),Sha256Digest::hash(b"changed page"));
            assert_eq!(super::super::decode(&frozen,&wire).unwrap(),native);
            assert!(super::super::sources(&[frozen],&changed).is_err());
        }
    }
    #[test]
    fn versions_round_trip_native_grouped_numbered_and_stay_request_frozen() {
        let snapshot = state();
        for (name, properties, required, args) in [
            (
                "browser.click",
                json!({"browser_session_id":{"type":"string"},"expected_snapshot_sha256":{"type":"string"},"element_ref":{"type":"string"}}),
                json!([
                    "browser_session_id",
                    "expected_snapshot_sha256",
                    "element_ref"
                ]),
                json!({"browser_session_id":"session-a","expected_snapshot_sha256":Sha256Digest::hash(b"observed-page"),"element_ref":"e1"}),
            ),
            (
                "browser.action",
                json!({"browser_session_id":{"type":"string"},"command":{"type":"object","additionalProperties":false,"required":["kind","expected_snapshot_sha256"],"properties":{"kind":{"const":"read_text"},"expected_snapshot_sha256":{"type":"string"}}}}),
                json!(["browser_session_id", "command"]),
                json!({"browser_session_id":"session-b","command":{"kind":"read_text","expected_snapshot_sha256":Sha256Digest::hash(b"other-page")}}),
            ),
            (
                "artifact.import",
                json!({"sha256":{"type":"string"},"expected_bytes":{"type":"integer"},"destination":{"type":"string"},"expected_destination_sha256":{"type":"string"}}),
                json!(["sha256", "expected_bytes", "destination"]),
                json!({"sha256":Sha256Digest::hash(b"payload"),"expected_bytes":7,"destination":"download.bin","expected_destination_sha256":Sha256Digest::hash(b"old-dest")}),
            ),
            (
                "memory.notes",
                json!({"expected_sha256":{"type":"string"},"edits":{"type":"array"}}),
                json!(["edits"]),
                json!({"expected_sha256":Sha256Digest::hash(b"observed-note"),"edits":[]}),
            ),
        ] {
            let definition = ToolDefinition {
                name: name.into(),
                description: "fixture".into(),
                input_schema: json!({"type":"object","additionalProperties":false,"properties":properties,"required":required}),
            };
            let native = call(name, args);
            for grouped in [false, true] {
                let definitions = if grouped {
                    tool_interface::project(std::slice::from_ref(&definition)).unwrap()
                } else {
                    vec![definition.clone()]
                };
                let source_call = if grouped {
                    tool_interface::expose(&native).unwrap_or_else(|| native.clone())
                } else {
                    native.clone()
                };
                let bound = super::super::project(&definitions, &snapshot).unwrap();
                let wire = super::super::encode(&bound[0], &source_call).unwrap();
                assert!(
                    !wire
                        .arguments
                        .to_string()
                        .contains("expected_snapshot_sha256")
                );
                assert_eq!(super::super::decode(&bound[0], &wire).unwrap(), native);
                let numbered = tool_numbered::project(&bound).unwrap();
                let numeric = tool_numbered::encode(&numbered[0], &wire).unwrap();
                let unnumbered = tool_numbered::decode(&numbered[0], &numeric).unwrap();
                assert_eq!(unnumbered, native);
                assert_eq!(
                    super::super::sources(&bound, &snapshot).unwrap(),
                    definitions
                );
                let mut changed = snapshot.clone();
                changed
                    .resources
                    .as_mut()
                    .unwrap()
                    .browser_snapshots
                    .insert("session-a".into(), Sha256Digest::hash(b"newer-live-page"));
                changed
                    .resources
                    .as_mut()
                    .unwrap()
                    .artifacts
                    .values_mut()
                    .for_each(|a| a.bytes = 9);
                changed.resources.as_mut().unwrap().note_sha256 =
                    Some(Sha256Digest::hash(b"newer-live-note"));
                assert!(super::super::sources(&bound, &changed).is_err());
                assert_eq!(
                    super::super::decode(&bound[0], &wire).unwrap(),
                    native,
                    "later live state cannot silently replace the frozen state"
                );
            }
        }
    }
    #[test]
    fn unobserved_sessions_and_wrong_retained_versions_are_rejected() {
        let frozen = Versions {
            snapshots: state().resources.unwrap().browser_snapshots,
            artifacts: BTreeMap::new(),
        };
        assert!(
            frozen
                .decode(&mut call(
                    "browser.click",
                    json!({"browser_session_id":"unknown"})
                ))
                .is_err()
        );
        assert!(frozen.encode(&mut call("browser.click",json!({"browser_session_id":"session-a","expected_snapshot_sha256":Sha256Digest::hash(b"wrong")}))).is_err());
        let mut observation = call(
            "browser.action",
            json!({"browser_session_id":"unknown","command":{"kind":"observe"}}),
        );
        assert!(
            frozen.decode(&mut observation).is_ok(),
            "observation recovery must remain available"
        );
    }
}
