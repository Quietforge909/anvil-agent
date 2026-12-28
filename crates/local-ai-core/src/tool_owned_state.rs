//! Request-bound platform state, kept outside the model's argument schema.
use crate::{
    Sha256Digest, ToolCallProposal, ToolDefinition, ToolSchemaLimits, ToolSchemaValidator,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[path="tool_owned_state/versions.rs"]
mod versions;
mod modern_writer;
mod line_ranges;
mod credentials;
pub use versions::ArtifactState;

pub const MODERN_WRITE_GUIDANCE: &str = modern_writer::LEGACY_GUIDANCE;
#[must_use]
pub fn modern_write_guidance(schema:&Value)->&'static str {
    if schema["oneOf"].as_array().is_some_and(|branches|branches.iter().any(|b|b["properties"]["operation"]["enum"].as_array().is_some_and(|ops|ops.contains(&json!("discard"))))) {
        return crate::tool_compact::SIMPLE_WRITE_GUIDANCE;
    }
    if matches!(schema[META]["modern_writer_version"].as_u64().unwrap_or(0),0|2) {
        modern_writer::LEGACY_GUIDANCE
    } else {modern_writer::GUIDANCE}
}
pub const META: &str = "x-local-ai-owned-tool-state-v1";

/// Resource identities observed before a fresh request. Historical requests
/// omit this snapshot and keep their original binding byte-for-byte.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ToolResourceAvailability {
    /// Opt-in stable contracts; live targets stay in the private frozen binding.
    #[serde(default, skip_serializing_if = "is_false")]
    pub stable_contracts: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub modern_contracts: bool,
    /// Frozen compact line-selector contract; absent in historical requests.
    #[serde(default, skip_serializing_if="is_zero")]
    pub line_range_version: u8,
    /// Frozen owner lock; historical snapshots omit this field.
    #[serde(default, skip_serializing_if="is_false")]
    pub planning_tools_locked: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub short_handles: BTreeMap<String, String>,
    /// Draft aliases are opt-in and frozen with this request's resource map.
    #[serde(default, skip_serializing_if="is_false")]
    pub short_write_handles: bool,
    /// Credential references are presentation-only and frozen per request.
    #[serde(default, skip_serializing_if="is_false")]
    pub short_credential_handles: bool,
    pub unavailable_tools: BTreeMap<String, String>,
    pub allowed_targets: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    /// Required recovery schemas derived from the live resource managers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recovery_tools: Vec<String>,
    #[serde(default,skip_serializing_if="BTreeMap::is_empty")]
    pub browser_snapshots:BTreeMap<String,Sha256Digest>,
    #[serde(default,skip_serializing_if="BTreeMap::is_empty")]
    pub artifacts:BTreeMap<String,ArtifactState>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub note_sha256:Option<Sha256Digest>,
}

fn is_false(value: &bool) -> bool { !value }

/// Optional model planning namespaces, including grouped and obsolete aliases.
pub fn is_optional_planning_tool(name: &str) -> bool {
    name == "plan" || name.starts_with("plan.") || name == "strategy" || name.starts_with("strategy.")
}

impl ToolResourceAvailability {
    /// Carry the task's existing mapping forward, allocating only new names.
    /// Deleted resources keep their reservations; current targets still govern use.
    pub fn inherit_short_handles(&mut self, prior: Option<&Self>) {
        self.short_handles = prior.map(|p|p.short_handles.clone()).unwrap_or_default();
        let all = self.allowed_targets.values().flat_map(|f|f.values()).flatten().cloned().collect::<Vec<_>>();
        let mut resources = credentials::targets(self);
        for (tool,fields) in &self.allowed_targets {
            let prefix = if tool.starts_with("process.job") {"j"} else if tool.starts_with("terminal.session") {"t"} else if tool.starts_with("browser.") {"b"} else if self.short_write_handles && matches!(tool.as_str(),"file.read"|"file.write") {"w"} else if tool=="artifact.import" && fields.contains_key("artifact_ref") {"a"} else {continue};
            for id in fields.iter().filter(|(field,_)|(prefix!="w" || field.as_str()=="write_id") && (prefix!="a" || field.as_str()=="artifact_ref") && (!self.short_credential_handles || !matches!(field.as_str(),"credential_id"|"handle_id"|"state_handle_id"))).flat_map(|(_,ids)|ids) {
                let valid=if prefix=="a" {id.strip_prefix("artifact-").is_some_and(|digest|digest.parse::<Sha256Digest>().is_ok())}
                    else {serde_json::from_value::<crate::JobId>(json!(id)).is_ok()};
                if valid {resources.push((prefix,id.clone()));}
            }
        }
        resources.sort();resources.dedup();
        for (prefix,id) in resources {
            if self.short_handles.iter().any(|(alias,value)|alias.starts_with(prefix)&&value==&id) {continue;}
            let mut n=1u64;
            loop {
                let mut x=n;let mut digits=Vec::new();
                while x>0 {digits.push(b"0123456789abcdefghijklmnopqrstuvwxyz"[(x%36) as usize] as char);x/=36;}
                let alias=format!("{prefix}{}",digits.into_iter().rev().collect::<String>());
                if !self.short_handles.contains_key(&alias) && !all.contains(&alias) {
                    self.short_handles.insert(alias,id.clone());break;
                }
                n+=1;
            }
        }
    }

    fn presented_targets(&self) -> Self {
        let mut copy=self.clone();
        for fields in copy.allowed_targets.values_mut() {
            for ids in fields.values_mut() {
                let aliases=self.short_handles.iter().filter(|(_,id)|ids.contains(id)).map(|(a,_)|a.clone()).collect::<Vec<_>>();
                ids.extend(aliases);ids.sort();ids.dedup();
            }
        }
        copy
    }
    pub fn allows(&self, name: &str) -> bool {
        !(self.planning_tools_locked && is_optional_planning_tool(name)) && !self.unavailable_tools.contains_key(name)
    }

    pub fn targets(&mut self, tool: &str, field: &str, mut ids: Vec<String>, missing: &str) {
        ids.sort();
        ids.dedup();
        if ids.is_empty() {
            self.unavailable_tools.insert(tool.into(), missing.into());
        }
        self.allowed_targets.entry(tool.into()).or_default().insert(field.into(), ids);
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedToolState {
    pub workspace_revision: Sha256Digest,
    pub new_handle: String,
    pub open_handles: Vec<String>,
    /// None preserves historical pending requests. Fresh requests freeze the
    /// authoritative open writer targets, including an explicitly empty list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_write_ids: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<ToolResourceAvailability>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    #[serde(default, skip_serializing_if="is_zero")]
    line_range_version:u8,
    #[serde(default, skip_serializing_if = "is_false")]
    modern_writer: bool,
    #[serde(default,skip_serializing_if="is_zero")]
    modern_writer_version:u8,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    short_handles: BTreeMap<String,String>,
    #[serde(default,skip_serializing_if="is_false")]
    credential_references: bool,
    source: ToolDefinition,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    implicit_browser_target: bool,
    #[serde(default,skip_serializing_if="Option::is_none")]
    versions:Option<versions::Versions>,
    fields: BTreeMap<String, BTreeMap<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    targets: Option<BTreeMap<String, BTreeMap<String, Vec<String>>>>,
}
const fn is_zero(value:&u8)->bool {*value==0}

#[must_use]
pub fn is_bound(tool: &ToolDefinition) -> bool {
    tool.input_schema.get(META).is_some()
}

/// Recover the exact source definitions, proving the retained facade against
/// the state frozen in the owning turn's intent rather than trusting metadata.
pub fn sources(
    tools: &[ToolDefinition],
    state: &OwnedToolState,
) -> Result<Vec<ToolDefinition>, String> {
    let mut writer_versions=BTreeMap::new();
    let mut implicit_browser_tools = std::collections::BTreeSet::new();
    let sources = tools
        .iter()
        .map(|tool| {
            if !is_bound(tool) {
                return Ok(tool.clone());
            }
            let binding: Binding = serde_json::from_value(tool.input_schema[META].clone())
                .map_err(|e| e.to_string())?;
            if is_bound(&binding.source) {
                return Err("nested owned-state binding".into());
            }
            if binding.modern_writer {writer_versions.insert(tool.name.clone(),binding.modern_writer_version);}
            if binding.implicit_browser_target { implicit_browser_tools.insert(tool.name.clone()); }
            Ok(binding.source)
        })
        .collect::<Result<Vec<_>, String>>()?;
    if project_versions(&sources, state,&writer_versions,Some(&implicit_browser_tools))? != tools {
        return Err("owned-state facade differs from the retained turn state".into());
    }
    Ok(sources)
}

/// Translate an exact retained constraint into the model-facing contract.
/// Supplied internal fields must agree with the frozen binding.
pub fn encode(tool: &ToolDefinition, call: &ToolCallProposal) -> Result<ToolCallProposal, String> {
    if call.name != tool.name {
        return Err("request-bound tool name mismatch".into());
    }
    let binding: Binding = serde_json::from_value(
        tool.input_schema
            .get(META)
            .cloned()
            .ok_or("missing owned-state binding")?,
    )
    .map_err(|e| e.to_string())?;
    let native = crate::tool_interface::expand(call)?.unwrap_or_else(|| call.clone());
    let mut raw = call.clone();
    if binding.modern_writer { modern_writer::encode_version(&mut raw,binding.modern_writer_version)?; }
    if binding.line_range_version==1 {line_ranges::encode(&mut raw)?;} else if binding.line_range_version!=0 {return Err("unsupported compact line selector version".into());}
    if let Some(versions)=&binding.versions { versions.encode(&mut raw)?; }
    if let Some(fields) = binding.fields.get(&native.name) {
        let arguments = raw
            .arguments
            .as_object_mut()
            .ok_or("tool arguments must be an object")?;
        for (field, expected) in fields {
            if arguments
                .remove(field)
                .is_some_and(|actual| actual != *expected)
            {
                return Err(format!("{field} differs from the retained platform state"));
            }
        }
    }
    decode(tool, &raw)?;
    Ok(raw)
}

fn fields(state: &OwnedToolState) -> BTreeMap<String, BTreeMap<String, Value>> {
    let mut all = BTreeMap::new();
    if let Some(hash)=state.resources.as_ref().and_then(|r|r.note_sha256) {
        all.insert("memory.notes".into(),BTreeMap::from([("expected_sha256".into(),json!(hash))]));
    }
    for operation in [
        "context",
        "explore",
        "instructions",
        "map",
        "navigate",
        "search",
    ] {
        all.insert(
            format!("project.{operation}"),
            BTreeMap::from([(
                "expected_workspace_revision".into(),
                json!(state.workspace_revision),
            )]),
        );
    }
    for (name, field) in [
        ("terminal.session.start", "terminal_session_id"),
        ("process.job.start", "job_id"),
    ] {
        all.insert(
            name.into(),
            BTreeMap::from([(field.into(), json!(state.new_handle))]),
        );
    }
    // Only an unambiguous currently open worker is implicit. Multiple workers
    // retain the explicit target field; the platform must never guess a target.
    for (prefix, names, field) in [
        (
            "terminal:",
            &[
                "terminal.session.observe",
                "terminal.session.write",
                "terminal.session.resize",
                "terminal.session.cancel",
            ][..],
            "terminal_session_id",
        ),
        (
            "job:",
            &["process.job.status", "process.job.cancel"][..],
            "job_id",
        ),
    ] {
        let legacy_ids: std::collections::BTreeSet<_> = state
            .open_handles
            .iter()
            .filter_map(|h| h.strip_prefix(prefix))
            .collect();
        for name in names {
            let ids = state.resources.as_ref()
                .and_then(|resources| resources.allowed_targets.get(*name))
                .and_then(|fields| fields.get(field))
                .map(|ids| ids.iter().map(String::as_str).collect())
                .unwrap_or_else(|| legacy_ids.clone());
            if ids.len() == 1 {
                all.insert(
                    (*name).into(),
                    BTreeMap::from([(field.into(), json!(ids.first().unwrap()))]),
                );
            }
        }
    }
    all
}

// Keep explicit IDs valid while allowing the retained request to select a sole
// browser session. A close always requires its own explicit target.
const IMPLICIT_BROWSER_TARGETS: &[&str] = &["browser.navigate", "browser.action", "browser.click", "browser.capture"];

fn allow_implicit_browser_target(tool: &mut ToolDefinition) -> bool {
    fn allow(schema: &mut Value) -> bool {
        let Some(required) = schema.get_mut("required").and_then(Value::as_array_mut) else {
            return false;
        };
        let before = required.len();
        required.retain(|field| field != "browser_session_id");
        required.len() != before
    }

    if IMPLICIT_BROWSER_TARGETS.contains(&tool.name.as_str()) {
        return allow(&mut tool.input_schema);
    }
    if tool.name != "browser" {
        return false;
    }
    let Some(branches) = tool.input_schema.get_mut("oneOf").and_then(Value::as_array_mut) else {
        return false;
    };
    let mut changed = false;
    for branch in branches {
        if IMPLICIT_BROWSER_TARGETS.iter().any(|name| crate::tool_interface::schema_is_operation(name, branch)) {
            changed |= allow(branch);
        }
    }
    changed
}

fn resource_targets(tool: &mut ToolDefinition, resources: &ToolResourceAvailability) -> Result<bool, String> {
    if resources.stable_contracts {
        if tool.name.starts_with("browser.") || matches!(tool.name.as_str(), "browser" | "process.job" | "terminal.session") || resources.short_write_handles && matches!(tool.name.as_str(),"file.read"|"file.write"|"file") {
            stable_resource_fields(&mut tool.input_schema);
        }
        // Retain a private binding even when the public definition is unchanged.
        return Ok(tool.name.starts_with("browser.") || matches!(tool.name.as_str(), "browser" | "process.job" | "terminal.session")
            || resources.allowed_targets.keys().any(|native| native == &tool.name
                || crate::tool_interface::route(native).is_some_and(|(group,_)|group==tool.name)));
    }
    let mut changed = false;
    for (native, fields) in &resources.allowed_targets {
        let direct = tool.name == *native;
        let grouped = crate::tool_interface::route(native).is_some_and(|(group, _)| group == tool.name);
        if !direct && !grouped { continue; }
        if !resources.allows(native) {
            if direct { return Err(format!("selected tool {native} has no applicable resource")); }
            if let Some(branches) = tool.input_schema.get_mut("oneOf").and_then(Value::as_array_mut) {
                branches.retain(|branch| !crate::tool_interface::schema_is_operation(native, branch));
                changed = true;
            }
            continue;
        }
        if direct && matches!(native.as_str(), "terminal.session" | "process.job") {
            if let Some(targets) = fields.get("target") {
                if targets.is_empty() {
                    if let Some(properties) = tool.input_schema["properties"].as_object_mut() {
                        for field in ["target", "input", "submit", "rows", "columns"] {
                            properties.remove(field);
                        }
                    }
                    tool.description.push_str(" No workers of this kind exist. Start one, or use without target to list workers. A terminal ID cannot select a background job, or vice versa.");
                } else {
                    tool.input_schema["properties"]["target"]["enum"] = json!(targets);
                    tool.input_schema["properties"]["target"]["description"] = json!(
                        "Choose a listed name or ID belonging to this worker kind. Finished workers remain readable. Omit target to list workers."
                    );
                }
            }
            if fields.get("cancel").is_none_or(Vec::is_empty) {
                tool.input_schema["properties"]["action"]["enum"] = json!(["start","use"]);
                if let Some(properties) = tool.input_schema["properties"].as_object_mut() { properties.remove("cancel"); }
                // Describe the projected operations, not an unavailable branch.
                // Keep the source definition private for snapshot decoding.
                tool.description = tool.description.replace(
                    "Cancel names/IDs with action=cancel and cancel:[...]; keep that call separate from start/use.",
                    "Cancellation waits for a cancellable worker. Start a worker with process, or use to inspect retained status.",
                ).replace(
                    "Cancel names/IDs with cancel:[...].",
                    "Cancellation waits for a cancellable worker. Start a worker with process, or use to inspect retained status.",
                );
                if let Some(branches) = tool.input_schema.get_mut("oneOf").and_then(Value::as_array_mut) {
                    branches.retain(|branch| branch.pointer("/properties/action/const") != Some(&json!("cancel")));
                }
            }
            changed = true;
            continue;
        }
        let bind = |schema: &mut Value| {
            let mut bound = false;
            for (field, ids) in fields {
                if let Some(property) = schema.get_mut("properties").and_then(|p| p.get_mut(field)).and_then(Value::as_object_mut) {
                    // Observation history may be long. Keep those identities in
                    // the private binding; avoid repeating all of them in input.
                    if !matches!(native.as_str(), "terminal.session.observe" | "process.job.status") || ids.len() <= 1 {
                        property.insert("enum".into(), json!(ids));
                        // The closed enum admits only observed full IDs and
                        // their aliases. Apply UUID/length checks to the full
                        // ID after decoding, not to the short presentation.
                        if resources.short_handles.keys().any(|alias|ids.contains(alias)) {
                            for key in ["format","pattern","minLength","maxLength"] {property.remove(key);}
                        }
                    }
                    bound = true;
                }
            }
            bound
        };
        if direct {
            changed |= bind(&mut tool.input_schema);
        } else if let Some(branches) = tool.input_schema.get_mut("oneOf").and_then(Value::as_array_mut) {
            for branch in branches {
                if crate::tool_interface::schema_is_operation(native, branch) { changed |= bind(branch); }
            }
        }
    }
    Ok(changed)
}

fn stable_resource_fields(schema: &mut Value) {
    fn alias_or_id(property: &mut Value) {
        if let Some(object) = property.as_object_mut() {
            for key in ["enum", "format", "pattern", "minLength", "maxLength"] { object.remove(key); }
            if let Some(items) = object.get_mut("items") { alias_or_id(items); }
        }
    }
    match schema {
        Value::Object(object) => {
            if let Some(properties) = object.get_mut("properties").and_then(Value::as_object_mut) {
                for (key, property) in properties {
                    if matches!(key.as_str(), "browser_session_id" | "terminal_session_id" | "job_id" | "target" | "cancel" | "write_id") { alias_or_id(property); }
                }
            }
            for child in object.values_mut() { stable_resource_fields(child); }
        }
        Value::Array(values) => for child in values { stable_resource_fields(child); },
        _ => {}
    }
}

fn hide(schema: &mut Value, fields: &BTreeMap<String, Value>) -> bool {
    let mut removed = 0;
    if let Some(properties) = schema.get_mut("properties").and_then(Value::as_object_mut) {
        for name in fields.keys() {
            removed += u64::from(properties.remove(name).is_some());
        }
    }
    for key in ["minProperties", "maxProperties"] {
        if let Some(count) = schema.get(key).and_then(Value::as_u64) {
            schema[key] = json!(count.saturating_sub(removed));
        }
    }
    if let Some(required) = schema.get_mut("required").and_then(Value::as_array_mut) {
        required.retain(|name| name.as_str().is_none_or(|n| !fields.contains_key(n)));
    }
    let mut changed = removed > 0;
    for kind in ["oneOf", "anyOf", "allOf"] {
        if let Some(branches) = schema.get_mut(kind).and_then(Value::as_array_mut) {
            for branch in branches {
                changed |= hide(branch, fields);
            }
        }
    }
    changed
}

fn writer_availability(tool: &mut ToolDefinition, ids: &[String]) -> Result<bool, String> {
    if !matches!(tool.name.as_str(), "file.write" | "file") {
        return Ok(false);
    }
    let Some(branches) = tool.input_schema.get_mut("oneOf").and_then(Value::as_array_mut) else {
        return Ok(false);
    };
    let grouped = tool.name == "file";
    let mut changed = false;
    branches.retain_mut(|branch| {
        if grouped && !crate::tool_interface::schema_is_operation("file.write", branch) {
            return true;
        }
        if branch.pointer("/properties/write_id").is_none() {
            return true;
        }
        changed = true;
        if ids.is_empty() {
            return false;
        }
        branch["properties"]["write_id"]["enum"] = json!(ids);
        true
    });
    if changed && ids.is_empty() {
        let mut guidance = "Create project files at project-root-relative paths (app/report.py), never /tmp/... or ../. To read files use file.read, not a helper script. Use operation=new and files:[{path,text,complete}]. For existing-line edits, discover file.patch; file.write has no edit operation. Draft operations become available after a write is staged.";
        if branches.iter().any(|b| b.pointer("/properties/operation/const")==Some(&json!("new")) && b.pointer("/properties/text").is_some()) {
            guidance="Create project files at project-root-relative paths, never /tmp/... or ../. Prefer operation=new,path=FILE,text=CONTENTS,complete=BOOLEAN for one file; text is literal content, not a JSON-encoded string. For batches use operation=new,files=[{path,text,complete}] for1-8 files. Choose one form, never both. complete=false stages resumable content; append uses returned write_id/next_offset. Read via file.read; edit existing lines via file.patch. Other write operations appear after staging.";
        }
        if branches.iter().any(|b|b.pointer("/properties/writes").is_some()) {
            guidance="Create project files with operation=new,writes=[{file:{path,text},complete} OR {files:[{path,text}],complete}]. One call, at most8 distinct project-relative paths. Each group chooses file OR files and complete=true/false once for that group; inner files have path+text only. true finalizes new files; existing targets remain staged until replace. false stages resumable chunks with write_id/next_offset. Output-limited content stays staged. Legacy forms still work; never mix them with writes. Read via file.read; edit lines via file.patch. Draft operations appear after staging.";
        }
        if branches.iter().any(|b|b.pointer("/properties/operation/enum").and_then(Value::as_array).is_some_and(|ops|ops.contains(&json!("complete")))) {
            guidance="Write project-relative files: operation=complete publishes new files or replaces named existing files in one call with preimage checking; operation=stage retains unfinished content. Choose file:{path,text}, files:[{path,text}] (1-8), OR path,text. No complete boolean. stage returns write_id,next_offset for append. Interrupted output stays staged. Legacy forms remain accepted separately. Read via file.read; edit lines via file.patch.";
        }
        if grouped {
            tool.description = tool.description.lines().map(|line| {
                if line.starts_with("file(action=write):") {
                    format!("file(action=write): {guidance}")
                } else { line.to_owned() }
            }).collect::<Vec<_>>().join("\n");
        } else {
            tool.description = guidance.into();
        }
    }
    if branches.is_empty() {
        return Err("writer availability removed all operations".into());
    }
    Ok(changed)
}

pub fn project(
    tools: &[ToolDefinition],
    state: &OwnedToolState,
) -> Result<Vec<ToolDefinition>, String> {
    project_versions(tools,state,&BTreeMap::new(),None)
}

fn project_versions(tools:&[ToolDefinition],state:&OwnedToolState,writer_versions:&BTreeMap<String,u8>, implicit_browser_tools: Option<&std::collections::BTreeSet<String>>) -> Result<Vec<ToolDefinition>,String> {
    let available = fields(state);
    tools.iter().map(|source| {
        if is_bound(source) { return Ok(source.clone()); }
        let mut tool = source.clone();
        let mut selected = BTreeMap::new();
        let writer_changed = state.open_write_ids.as_ref().filter(|_| !state.resources.as_ref().is_some_and(|r|r.stable_contracts))
            .map(|ids| writer_availability(&mut tool, ids)).transpose()?.unwrap_or(false);
        let presented_resources = state.resources.as_ref().map(ToolResourceAvailability::presented_targets);
        let mut resources_changed = presented_resources.as_ref()
            .map(|resources| resource_targets(&mut tool, resources)).transpose()?.unwrap_or(false);
        let implicit_browser_target = state.resources.is_some()
            && implicit_browser_tools.is_none_or(|tools| tools.contains(&source.name))
            && allow_implicit_browser_target(&mut tool);
        if implicit_browser_target {
            tool.description.push_str(" Omit browser_session_id when exactly one eligible browser session is open. For click, send element_ref from observe plus button, click_count, and expect_download directly; do not send command.");
            resources_changed = true;
        }
        let credential_references = presented_resources.as_ref()
            .is_some_and(|resources|credentials::project(&mut tool, resources));
        resources_changed |= credential_references;
        for (native, fields) in &available {
            if source.name == *native {
                if hide(&mut tool.input_schema, fields) { selected.insert(native.clone(), fields.clone()); }
            } else if let Some((group, _)) = crate::tool_interface::route(native) {
                if group != source.name { continue; }
                if let Some(branches) = tool.input_schema.get_mut("oneOf").and_then(Value::as_array_mut) {
                    let mut found = false;
                    for branch in branches {
                        if crate::tool_interface::schema_is_operation(native, branch) {
                            found |= hide(branch, fields);
                        }
                    }
                    if found { selected.insert(native.clone(), fields.clone()); }
                }
            }
        }
        let writer_version=writer_versions.get(&source.name).copied().unwrap_or(2);
        if writer_version>2 {return Err("unsupported retained compact writer version".into());}
        let modern_writer=state.resources.as_ref().is_some_and(|r|r.modern_contracts) && modern_writer::project(&mut tool,writer_version);
        let versions=versions::project(&mut tool,state);
        let line_version=state.resources.as_ref().map_or(0,|r|r.line_range_version);
        let lines_changed=line_ranges::project(&mut tool,line_version)?;
        if !selected.is_empty() || writer_changed || resources_changed || versions.is_some() || modern_writer || lines_changed {
            let has_owned_fields = !selected.is_empty();
            tool.input_schema.as_object_mut().ok_or("owned-state schema must be an object")?
                .insert(META.into(), serde_json::to_value(Binding {
                    line_range_version:if lines_changed {line_version}else{0},
                    modern_writer,
                    modern_writer_version:if modern_writer {writer_version}else{0},
                    short_handles:state.resources.as_ref().map(|r|r.short_handles.clone()).unwrap_or_default(),
                    credential_references,
                    source:source.clone(), fields:selected, versions, implicit_browser_target,
                    targets: state.resources.as_ref().map(|resources| resources.allowed_targets.iter()
                        .filter(|(name, _)| *name == &source.name || crate::tool_interface::route(name).is_some_and(|(group, _)| group == source.name))
                        .map(|(name, fields)| (name.clone(), fields.clone())).collect()),
                }).map_err(|e|e.to_string())?);
            if has_owned_fields {
                if state.resources.is_some() {
                    tool.description.push_str(" Workspace version and new job/session identity are supplied internally. When exactly one valid worker matches this operation its identity is implicit; otherwise choose the explicit target.");
                } else {
                tool.description.push_str(" Workspace version and new job/session identity are supplied internally. When exactly one worker is open its identity is implicit; otherwise choose the explicit target.");
                }
            }
        }
        Ok(tool)
    }).collect()
}

/// Validate the exact model-visible schema, then expand only the retained
/// platform-owned fields. Pending turns never read a newer live snapshot.
pub fn decode(tool: &ToolDefinition, raw: &ToolCallProposal) -> Result<ToolCallProposal, String> {
    if raw.name != tool.name {
        return Err("request-bound tool name mismatch".into());
    }
    if tool.input_schema[META]["line_range_version"]==1 && line_ranges::applies(raw) {
        validate(tool,raw).map_err(|e|format!("Compact line selector: {e}"))?;
    } else {validate(tool, raw)?;}
    let binding: Binding = serde_json::from_value(
        tool.input_schema
            .get(META)
            .cloned()
            .ok_or("missing owned-state binding")?,
    )
    .map_err(|e| e.to_string())?;
    let mut bound = crate::tool_interface::expand(raw)?.unwrap_or_else(|| raw.clone());
    if let Some(targets)=binding.targets.as_ref().and_then(|t|t.get(&bound.name)) {
        for (field,allowed) in targets {
            if binding.implicit_browser_target && field == "browser_session_id"
                && IMPLICIT_BROWSER_TARGETS.contains(&bound.name.as_str())
                && bound.arguments.get(field).is_none()
            {
                let [id] = allowed.as_slice() else {
                    let handles = allowed.iter().map(|id| {
                        binding.short_handles.iter().find(|(alias, value)| alias.starts_with('b') && *value == id)
                            .map_or(id.as_str(), |(alias, _)| alias.as_str())
                    }).collect::<Vec<_>>();
                    return Err(if handles.is_empty() {
                        "No eligible browser session. Start or observe a session as appropriate.".into()
                    } else {
                        format!("Choose browser_session_id from: {}.", handles.join(", "))
                    });
                };
                bound.arguments[field] = json!(id);
                continue;
            }
            if let Some(value)=bound.arguments.get_mut(field) {
                let resolve=|value:&mut Value| -> Result<(),String> {
                    if let Some(alias)=value.as_str() && let Some(id)=binding.short_handles.get(alias) {
                        if allowed.contains(&alias.to_owned()) || !allowed.contains(id) {return Err("short handle is ambiguous or unavailable for this operation".into());}
                        *value=json!(id);
                    }
                    Ok(())
                };
                if let Some(items)=value.as_array_mut() {for item in items {resolve(item)?;}} else {resolve(value)?;}
            }
        }
    }
    if bound.arguments.as_object().is_some_and(|a| a.keys().any(|k| crate::tool_interface::is_thinking_metadata_field(k))) {
        bound = crate::tool_interface::without_thinking_metadata(&bound)?
            .ok_or("invalid thinking metadata")?;
    }
    if binding.credential_references {credentials::decode(&mut bound,&binding)?;}
    if let Some(fields) = binding.fields.get(&bound.name) {
        let arguments = bound
            .arguments
            .as_object_mut()
            .ok_or("tool arguments must be an object")?;
        for (field, value) in fields {
            if arguments.insert(field.clone(), value.clone()).is_some() {
                return Err(format!("{field} is supplied by the platform"));
            }
        }
    }
    if binding.modern_writer { modern_writer::decode(&mut bound); }
    if binding.line_range_version==1 {line_ranges::decode(&mut bound).map_err(|e|format!("Compact line selector: {e}"))?;} else if binding.line_range_version!=0 {return Err("unsupported compact line selector version".into());}
    if let Some(versions)=&binding.versions { versions.decode(&mut bound)?; }
    if let Some(targets) = binding.targets.as_ref().and_then(|targets| targets.get(&bound.name)) {
        for (field, allowed) in targets {
            let invalid = |value: &Value| value.as_str().is_some_and(|id| !allowed.iter().any(|known| known == id));
            if bound.arguments.get(field).is_some_and(invalid) {
                return Err(format!("{field} is not a resource owned by the retained request"));
            }
        }
    }
    let source_call = if binding.source.name == bound.name {
        bound.clone()
    } else {
        crate::tool_interface::expose(&bound).ok_or("cannot restore native tool binding")?
    };
    validate(&binding.source, &source_call)?;
    Ok(bound)
}

pub fn validate(tool: &ToolDefinition, call: &ToolCallProposal) -> Result<(), String> {
    let validator = ToolSchemaValidator::compile(&tool.input_schema, ToolSchemaLimits::default())
        .map_err(|e| e.to_string())?;
    validator.validate(&call.arguments).map_err(|error| {
        if (tool.name=="file.read" || tool.name=="file" && call.arguments["action"]=="read")
            && call.arguments.get("path").is_some() && call.arguments.get("write_id").is_some()
        {
            return format!("Read a published file with path OR a staged draft with write_id, never both. No action was executed. {error}");
        }
        if let crate::ToolSchemaError::InvalidArguments {
            instance_path,
            schema_path,
        } = &error
        {
            if instance_path.is_empty()
                && schema_path == "/additionalProperties"
                && let Some(hint) = extra_argument_hint(tool, call, &validator)
            {
                return format!("{hint} {error}");
            }
            if schema_path == "/oneOf" && tool.name == "browser"
                && call.arguments.get("action") == Some(&json!("click"))
            {
                return format!("{error}. For browser click, send element_ref from observe, button, click_count, and expect_download directly. Omit command. Include browser_session_id if more than one eligible session is open.");
            }
            let actual = call.arguments.pointer(instance_path);
            let constraint = tool.input_schema.pointer(schema_path);
            if schema_path.ends_with("/type") {
                if let (Some(expected), Some(actual)) = (constraint, actual) {
                    let received = match actual {
                        Value::Null => "null", Value::Bool(_) => "boolean",
                        Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
                        Value::Number(_) => "number", Value::String(_) => "string",
                        Value::Array(_) => "array", Value::Object(_) => "object",
                    };
                    return format!("{error}; field {instance_path}: expected {expected}, received {received}. Send the required JSON type, not JSON encoded inside a string.");
                }
            }
            let measure = match (schema_path.rsplit('/').next(), actual) {
                (Some("maxLength" | "minLength"), Some(Value::String(text))) => {
                    format!("actual length {}", text.chars().count())
                }
                (Some("maximum" | "minimum"), Some(Value::Number(number))) => {
                    format!("actual {number}")
                }
                _ => String::new(),
            };
            if !measure.is_empty()
                && let Some(limit) = constraint
            {
                return format!(
                    "{error}; field {instance_path}: {measure}, {} {limit}",
                    schema_path.rsplit('/').next().unwrap()
                );
            }
        }
        error.to_string()
    })
}

fn extra_argument_hint(
    tool: &ToolDefinition,
    call: &ToolCallProposal,
    validator: &ToolSchemaValidator,
) -> Option<String> {
    let schema = &tool.input_schema;
    if schema.get("patternProperties").is_some() {
        return None;
    }
    let properties = schema.get("properties")?.as_object()?;
    let arguments = call.arguments.as_object()?;
    let names = |name: &str| {
        !name.is_empty()
            && name.len() <= 48
            && name.bytes().all(|part| part.is_ascii_alphanumeric() || part == b'_')
    };
    let extra: Vec<_> = arguments
        .keys()
        .filter(|key| !properties.contains_key(*key))
        .map(String::as_str)
        .collect();
    if extra.is_empty() {
        return None;
    }
    let unsupported = extra.iter().copied().filter(|key| names(key)).take(4).collect::<Vec<_>>();
    let mut hint = if unsupported.is_empty() {
        "Omit arguments outside the current schema.".to_owned()
    } else {
        format!("Omit unsupported fields: {}.", unsupported.join(", "))
    };
    if let Some(owned) = schema[META]["fields"].get(&tool.name).and_then(Value::as_object) {
        let owned = owned.keys().map(String::as_str).filter(|key| names(key)).take(3).collect::<Vec<_>>();
        if !owned.is_empty() {
            hint.push_str(&format!(" The platform supplies {} for this request.", owned.join(", ")));
        }
    }
    if extra.len() == arguments.len() && validator.validate(&json!({})).is_ok() {
        hint.push_str(" Use {} for this call.");
    }
    Some(hint)
}

#[cfg(test)]
mod tests {
    #[test]
    fn modern_write_forms_bind_legacy_execution_without_public_completion_conflicts() {
        let source=ToolDefinition{name:"file.write".into(),description:"legacy writes".into(),input_schema:json!({"type":"object","properties":{"operation":{"type":"string"},"path":{"type":"string"},"text":{"type":"string"},"files":{"type":"array"},"file":{"type":"object"},"complete":{"type":"boolean"},"write_id":{"type":"string"},"offset":{"type":"integer"}},"required":["operation"],"oneOf":[
          {"type":"object","additionalProperties":false,"properties":{"operation":{"enum":["complete","stage"]},"path":{"type":"string"},"text":{"type":"string"}},"required":["operation","path","text"]},
          {"type":"object","additionalProperties":false,"properties":{"operation":{"enum":["complete","stage"]},"files":{"type":"array","minItems":1,"maxItems":8,"items":{"type":"object","additionalProperties":false,"properties":{"path":{"type":"string"},"text":{"type":"string"}},"required":["path","text"]}}},"required":["operation","files"]},
          {"type":"object","properties":{"operation":{"enum":["complete","stage"]},"file":{"type":"object"}},"required":["operation","file"]},
          {"type":"object","properties":{"operation":{"const":"new"},"complete":{"type":"boolean"}},"required":["operation","complete"]},
          {"type":"object","additionalProperties":false,"properties":{"operation":{"const":"new"},"files":{"type":"array","minItems":1,"maxItems":8,"items":{"type":"object","additionalProperties":false,"properties":{"path":{"type":"string"},"text":{"type":"string"},"complete":{"type":"boolean"}},"required":["path","text","complete"]}}},"required":["operation","files"]},
          {"type":"object","additionalProperties":false,"properties":{"operation":{"const":"append"},"write_id":{"type":"string"},"offset":{"type":"integer","minimum":0},"text":{"type":"string"},"complete":{"type":"boolean"}},"required":["operation","write_id","offset","text","complete"]}
        ]})};
        let mut state=state();state.resources=Some(ToolResourceAvailability{modern_contracts:true,..Default::default()});
        let tool=project_versions(std::slice::from_ref(&source),&state,&BTreeMap::from([("file.write".into(),1)]),None).unwrap().remove(0);
        assert!(tool.input_schema["properties"].get("complete").is_none());
        assert_eq!(sources(std::slice::from_ref(&tool),&state).unwrap(),vec![source.clone()]);
        let call=|arguments|ToolCallProposal{call_id:MessageId::new(),name:"file.write".into(),arguments};
        for args in [json!({"operation":"complete","path":"a.py","text":"hello"}),json!({"operation":"stage","files":[{"path":"a","text":"one"},{"path":"b","text":"two"}]})] {let c=call(args);assert_eq!(decode(&tool,&c).unwrap(),c);}
        for args in [json!({"operation":"complete","path":"a","text":"x","complete":true}),json!({"operation":"stage","path":"a","text":"x","complete":false}),json!({"operation":"complete","file":{"path":"a","text":"x"}}),json!({"operation":"new","complete":true})] {assert!(decode(&tool,&call(args)).is_err());}
        let wire=call(json!({"operation":"append","write_id":"owned","offset":3,"text":"new"}));let native=decode(&tool,&wire).unwrap();assert_eq!(native.arguments["complete"],false);assert_eq!(encode(&tool,&native).unwrap(),wire);
        let mut publishing=native.clone();publishing.arguments["complete"]=json!(true);
        let published=encode(&tool,&publishing).unwrap();assert_eq!(published.arguments["publish"],true);assert_eq!(decode(&tool,&published).unwrap(),publishing);
        let mixed=call(json!({"operation":"batch","files":[{"path":"a","text":"ready","publish":true},{"path":"b","text":"partial","publish":false}]}));
        let mixed_native=decode(&tool,&mixed).unwrap();assert_eq!(mixed_native.arguments["operation"],"new");
        assert_eq!(mixed_native.arguments["files"][0]["complete"],true);assert_eq!(mixed_native.arguments["files"][1]["complete"],false);
        assert_eq!(encode(&tool,&mixed_native).unwrap(),mixed);
        // Retained v1 calls above keep their original contract. New requests
        // use complete/stage without per-file flags.
        let simple=project(std::slice::from_ref(&source),&state).unwrap().remove(0);
        assert_eq!(simple.input_schema[META]["modern_writer_version"],2);
        assert_eq!(sources(std::slice::from_ref(&simple),&state).unwrap(),vec![source.clone()]);
        assert!(decode(&simple,&mixed).is_err());
        assert!(decode(&simple,&published).is_err());
        for complete in [true,false] {
            let native=call(json!({"operation":"new","files":[{"path":"a","text":"x","complete":complete}]}));
            let wire=encode(&simple,&native).unwrap();
            assert_eq!(wire.arguments["operation"],if complete {"complete"} else {"stage"});
            assert!(wire.arguments["files"][0].get("complete").is_none());
        }
        let simple_native=call(json!({"operation":"append","write_id":"owned","offset":0,"text":"x","complete":false}));
        assert_eq!(decode(&simple,&encode(&simple,&simple_native).unwrap()).unwrap(),simple_native);
        let legacy=project_versions(std::slice::from_ref(&source),&state,&BTreeMap::from([("file.write".into(),0)]),None).unwrap().remove(0);
        assert!(legacy.input_schema[META].get("modern_writer_version").is_none());
        let restored:ToolDefinition=serde_json::from_slice(&serde_json::to_vec(&legacy).unwrap()).unwrap();
        assert_eq!(sources(std::slice::from_ref(&restored),&state).unwrap(),vec![source.clone()]);
        assert_eq!(crate::tool_compact::readable_definition(&restored).description,modern_writer::LEGACY_GUIDANCE);
        assert_eq!(decode(&restored,&wire).unwrap(),native);
        assert!(decode(&restored,&mixed).is_err(),"pending legacy intent cannot gain the new batch operation");
        for args in [json!({"operation":"batch","files":[{"path":"a","text":"x"}]}),json!({"operation":"batch","files":[{"path":"a","text":"x","publish":"true"}]}),json!({"operation":"complete","files":[{"path":"a","text":"x","publish":true}]}),json!({"operation":"append","write_id":"owned","offset":0,"text":"x","complete":true})] {assert!(decode(&tool,&call(args)).is_err());}
        let mut old=state.clone();old.resources.as_mut().unwrap().modern_contracts=false;assert!(sources(&[tool],&old).is_err());
        // Real backend writers expose only oneOf, without root properties.
        // Mutating a missing indexed property must not manufacture properties:null.
        let mut union_only=source.clone();union_only.input_schema.as_object_mut().unwrap().remove("properties");
        let projected=project(std::slice::from_ref(&union_only),&state).unwrap().remove(0);
        assert!(projected.input_schema.get("properties").is_none());
        let wire=crate::tool_numbered::wire_schema(&projected.input_schema);
        ToolSchemaValidator::compile(&wire,ToolSchemaLimits::default()).expect("valid union-only modern writer schema");
        let sample=call(json!({"operation":"complete","path":"a.py","text":"hello"}));assert_eq!(decode(&projected,&sample).unwrap(),sample);

    }
    #[test]
    fn stable_worker_contracts_preserve_frozen_handle_and_cancel_guards() {
        let source = ToolDefinition { name:"process.job".into(), description:"Start, use or cancel workers".into(), input_schema:json!({
            "type":"object","additionalProperties":false,"required":["action"],
            "properties":{"action":{"enum":["start","use","cancel"]},"target":{"type":"string"},"cancel":{"type":"array","items":{"type":"string"},"minItems":1}}
        })};
        let mut public = Vec::new();
        for ids in [vec![],vec!["worker-one".into()],vec!["worker-two".into()]] {
            let mut snapshot = state();
            snapshot.resources = Some(ToolResourceAvailability {stable_contracts:true, allowed_targets:BTreeMap::from([
                ("process.job".into(),BTreeMap::from([("target".into(),ids.clone()),("cancel".into(),ids.clone())]))
            ]),..Default::default()});
            let tool = project(std::slice::from_ref(&source), &snapshot).unwrap().remove(0);
            assert_eq!(sources(std::slice::from_ref(&tool), &snapshot).unwrap(),vec![source.clone()]);
            for (args, accepted) in [(json!({"action":"start"}),true), (json!({"action":"use"}),true),
                (json!({"action":"use","target":"worker-one"}),ids.contains(&"worker-one".into())),
                (json!({"action":"cancel","cancel":["worker-one"]}),true),
                (json!({"action":"cancel","cancel":["foreign"]}),true)] {
                assert_eq!(decode(&tool,&ToolCallProposal {call_id:MessageId::new(),name:source.name.clone(),arguments:args}).is_ok(),accepted);
            }
            let mut wire = tool; wire.input_schema.as_object_mut().unwrap().remove(META); public.push(wire);
        }
        assert!(public.windows(2).all(|p|p[0]==p[1]));
    }
    #[test]
    fn stable_grouped_browser_aliases_resolve_for_navigate_interact_close_with_operation_ownership() {
        // Exercise the production grouping/exposure/decode pipeline, not an
        // invented grouped schema. Native UUID constraints must be restored
        // only after the retained short alias has resolved.
        let sources = ["browser.navigate", "browser.action", "browser.session.close"].into_iter().map(|name| {
            ToolDefinition {name:name.into(),description:"Browser resource contract fixture".into(),
                input_schema:json!({"type":"object","additionalProperties":false,
                    "required":["browser_session_id"],"properties":{
                        "browser_session_id":{"type":"string","format":"uuid","minLength":36,"maxLength":36},
                        "url":{"type":"string","format":"uri"},
                        "command":{"type":"object","properties":{"kind":{"const":"read_text"},"expected_snapshot_sha256":{"type":"string"}},"required":["kind"],"additionalProperties":false}
                    }})}
        }).collect::<Vec<_>>();
        let mut sources = sources;
        sources.push(ToolDefinition {
            name: "browser.click".into(),
            description: "Click the observed element".into(),
            input_schema: json!({
                "type":"object","additionalProperties":false,
                "required":["browser_session_id","expected_snapshot_sha256","element_ref","button","click_count","expect_download"],
                "properties":{
                    "browser_session_id":{"type":"string","format":"uuid","minLength":36,"maxLength":36},
                    "expected_snapshot_sha256":{"type":"string"},
                    "element_ref":{"type":"string"},
                    "button":{"const":"left"},
                    "click_count":{"const":1},
                    "expect_download":{"type":"boolean"}
                }
            }),
        });
        let grouped=tool_interface::project(&sources).unwrap();assert_eq!(grouped.len(),1);assert_eq!(grouped[0].name,"browser");
        let navigation=MessageId::new().to_string();let interaction=MessageId::new().to_string();let foreign=MessageId::new().to_string();
        let mut resources=ToolResourceAvailability{stable_contracts:true,..Default::default()};
        resources.targets("browser.navigate","browser_session_id",vec![navigation.clone()],"");
        resources.targets("browser.action","browser_session_id",vec![interaction.clone()],"");
        resources.targets("browser.session.close","browser_session_id",vec![navigation.clone()],"");
        resources.targets("browser.click","browser_session_id",vec![interaction.clone()],"");
        let observed = crate::Sha256Digest::hash(b"observed");
        resources.browser_snapshots.insert(interaction.clone(), observed);

        resources.short_handles=BTreeMap::from([("b1".into(),navigation.clone()),("b2".into(),interaction.clone()),("j1".into(),foreign.clone())]);
        let mut snapshot=state();snapshot.resources=Some(resources);
        let legacy = project_versions(&grouped, &snapshot, &BTreeMap::new(), Some(&Default::default())).unwrap();
        assert_eq!(super::sources(&legacy, &snapshot).unwrap(), grouped);
        let projected=project(&grouped,&snapshot).unwrap().remove(0);
        assert_eq!(super::sources(std::slice::from_ref(&projected), &snapshot).unwrap(), grouped);
        let click = ToolCallProposal {
            call_id: MessageId::new(), name: "browser".into(),
            arguments: json!({"action":"click","element_ref":"e28","button":"left","click_count":1,"expect_download":false}),
        };
        let resolved = decode(&projected, &click).unwrap();
        assert_eq!(resolved.arguments["browser_session_id"], interaction);
        assert_eq!(resolved.arguments["expected_snapshot_sha256"], json!(observed));
        let malformed = ToolCallProposal {
            arguments: json!({"action":"click","command":{"kind":"observe"}}),
            ..click
        };
        let error = decode(&projected, &malformed).unwrap_err();
        assert!(error.contains("element_ref") && error.contains("Omit command"), "{error}");

        for (native,alias,id,extra) in [("browser.navigate","b1",&navigation,json!({"url":"https://example.org/"})),
            ("browser.action","b2",&interaction,json!({"command":{"kind":"read_text"}})),
            ("browser.session.close","b1",&navigation,json!({}))] {
            let mut arguments=extra;arguments["browser_session_id"]=json!(alias);
            let raw=tool_interface::expose(&ToolCallProposal {call_id:MessageId::new(),name:native.into(),arguments}).unwrap();
            assert!(validate(&grouped[0],&raw).is_err(),"Unprojected native UUID schema must reject short aliases");
            let bound=decode(&projected,&raw).unwrap();assert_eq!(bound.name,native);assert_eq!(bound.arguments["browser_session_id"],*id);
            let mut full=raw.clone();full.arguments["browser_session_id"]=json!(id);assert_eq!(decode(&projected,&full).unwrap().arguments,bound.arguments);
            let mut omitted = raw.clone();
            omitted.arguments.as_object_mut().unwrap().remove("browser_session_id");
            if native == "browser.session.close" {
                assert!(decode(&projected, &omitted).is_err());
            } else {
                assert_eq!(decode(&projected, &omitted).unwrap().arguments, bound.arguments);
                for ids in [vec![], vec![navigation.clone(), interaction.clone()]] {
                    let mut changed = snapshot.clone();
                    changed.resources.as_mut().unwrap().allowed_targets.get_mut(native).unwrap()
                        .insert("browser_session_id".into(), ids.clone());
                    let projected = project(&grouped, &changed).unwrap().remove(0);
                    let error = decode(&projected, &omitted).unwrap_err();
                    if ids.is_empty() {
                        assert!(error.contains("No eligible browser session"), "{error}");
                    } else {
                        assert!(error.contains("b1") && error.contains("b2"), "{error}");
                    }
                }
            }
            for bad in ["b9","j1",if alias=="b1" {"b2"} else {"b1"},foreign.as_str()] {
                let mut wrong=raw.clone();wrong.arguments["browser_session_id"]=json!(bad);
                assert!(decode(&projected,&wrong).is_err(),"{native} must reject unavailable/cross-operation alias {bad}");
            }
            // Reloading the frozen tool does not consult later live resources.
            let frozen:ToolDefinition=serde_json::from_slice(&serde_json::to_vec(&projected).unwrap()).unwrap();
            assert_eq!(decode(&frozen,&raw).unwrap().arguments,bound.arguments);
        }
    }
    #[test]
    fn stable_browser_contract_retains_short_handle_resolution_without_foreign_ids() {
        let id = MessageId::new().to_string();
        let source=ToolDefinition{name:"browser.session.close".into(),description:"Close browser".into(),input_schema:json!({"type":"object","additionalProperties":false,"required":["browser_session_id"],"properties":{"browser_session_id":{"type":"string","format":"uuid","minLength":36}}})};
        let mut snapshot=state();
        snapshot.resources=Some(ToolResourceAvailability{stable_contracts:true,short_handles:BTreeMap::from([("b1".into(),id.clone())]),allowed_targets:BTreeMap::from([("browser.session.close".into(),BTreeMap::from([("browser_session_id".into(),vec![id.clone()])]))]),..Default::default()});
        let tool=project(std::slice::from_ref(&source),&snapshot).unwrap().remove(0);
        let call=ToolCallProposal{call_id:MessageId::new(),name:source.name.clone(),arguments:json!({"browser_session_id":"b1"})};
        assert_eq!(decode(&tool,&call).unwrap().arguments["browser_session_id"],id);
        let wrong=ToolCallProposal{arguments:json!({"browser_session_id":MessageId::new()}),..call};
        assert!(decode(&tool,&wrong).is_err());
    }
    use super::*;
    use crate::{MessageId, tool_interface};
    #[test]
    fn short_handles_survive_reopen_and_do_not_recycle_or_shadow_names() {
        let first=MessageId::new().to_string();let second=MessageId::new().to_string();
        let mut r=ToolResourceAvailability::default();r.targets("process.job","target",vec![first.clone(),"j1".into()],"");r.inherit_short_handles(None);
        assert_eq!(r.short_handles.get("j2"),Some(&first));
        let restored:ToolResourceAvailability=serde_json::from_slice(&serde_json::to_vec(&r).unwrap()).unwrap();
        let mut next=ToolResourceAvailability::default();next.targets("process.job","target",vec![second.clone()],"");next.inherit_short_handles(Some(&restored));
        assert_eq!(next.short_handles.get("j2"),Some(&first));
        assert_eq!(next.short_handles.get("j1"),Some(&second));
        next.inherit_short_handles(Some(&next.clone()));assert_eq!(next.short_handles.len(),2);
    }
    #[test]
    fn short_handles_decode_only_owned_target_fields_with_frozen_identity() {
        for (name,field,alias) in [("process.job","target","j1"),("terminal.session","target","t1"),("browser.action","browser_session_id","b1")] {
            let id=MessageId::new().to_string();let mut resources=ToolResourceAvailability::default();
            resources.targets(name,field,vec![id.clone()],"");resources.inherit_short_handles(None);
            let mut s=state();s.resources=Some(resources.clone());let mut source=definition(name,field);
            if name=="browser.action" {source.input_schema["properties"][field]["pattern"]=json!("^[0-9a-f-]{36}$");}
            let tool=project(std::slice::from_ref(&source),&s).unwrap().remove(0);
            assert_eq!(sources(std::slice::from_ref(&tool),&s).unwrap(),vec![source]);
            let raw=ToolCallProposal{call_id:MessageId::new(),name:name.into(),arguments:json!({field:alias,"query":alias})};
            let native=decode(&tool,&raw).unwrap();assert_eq!(native.arguments[field],id);assert_eq!(native.arguments["query"],alias);assert_eq!(raw.arguments[field],alias);
            let mut tampered=tool.clone();tampered.input_schema[META]["short_handles"][alias]=json!(MessageId::new().to_string());assert!(decode(&tampered,&raw).is_err());
            let full=ToolCallProposal{arguments:json!({field:id,"query":"q"}),..raw.clone()};assert!(decode(&tool,&full).is_ok());
            let foreign=ToolCallProposal{arguments:json!({field:MessageId::new().to_string(),"query":"q"}),..raw.clone()};assert!(decode(&tool,&foreign).is_err());
            let mut absent=ToolResourceAvailability::default();absent.targets(name,field,vec![],"gone");absent.inherit_short_handles(Some(&resources));s.resources=Some(absent);
            assert!(project(std::slice::from_ref(&tool),&s).is_ok()); // already-bound definitions remain frozen
            assert_eq!(decode(&tool,&raw).unwrap().arguments[field],id);
        }
    }
    #[test]
    fn short_handle_cancel_array_resolves_before_native_validation() {
        let id=MessageId::new().to_string();let mut r=ToolResourceAvailability::default();r.targets("process.job","cancel",vec![id.clone()],"");r.inherit_short_handles(None);
        let mut s=state();s.resources=Some(r);
        let source=ToolDefinition{name:"process.job".into(),description:"workers".into(),input_schema:json!({"type":"object","properties":{"action":{"const":"cancel"},"cancel":{"type":"array","items":{"type":"string"}}},"required":["action","cancel"],"additionalProperties":false})};
        let tool=project(&[source],&s).unwrap().remove(0);
        let raw=ToolCallProposal{call_id:MessageId::new(),name:"process.job".into(),arguments:json!({"action":"cancel","cancel":["j1"]})};
        assert_eq!(decode(&tool,&raw).unwrap().arguments["cancel"],json!([id]));
    }
    #[test]
    fn draft_short_handles_keep_frozen_scope_full_ids_and_literal_text() {
        let id=crate::DraftId::new().to_string();
        let other=crate::DraftId::new().to_string();
        let mut resources=ToolResourceAvailability{short_write_handles:true,stable_contracts:true,..Default::default()};
        for name in ["file.read","file.write"] {
            resources.allowed_targets.entry(name.into()).or_default().insert("write_id".into(),vec![id.clone()]);
        }
        resources.inherit_short_handles(None);
        assert_eq!(resources.short_handles.get("w1"),Some(&id));
        let mut frozen=state();frozen.resources=Some(resources.clone());
        for name in ["file.read","file.write"] {
            let source=ToolDefinition{name:name.into(),description:"draft".into(),input_schema:json!({"type":"object","additionalProperties":false,"required":["write_id","text"],"properties":{"write_id":{"type":"string","format":"uuid","minLength":36},"text":{"type":"string"}}})};
            let tool=project(std::slice::from_ref(&source),&frozen).unwrap().remove(0);
            let raw=ToolCallProposal{call_id:MessageId::new(),name:name.into(),arguments:json!({"write_id":"w1","text":format!("w1 {id}")})};
            let native=decode(&tool,&raw).unwrap();
            assert_eq!(native.arguments["write_id"],id);
            assert_eq!(native.arguments["text"],raw.arguments["text"]);
            assert!(decode(&tool,&ToolCallProposal{arguments:json!({"write_id":id,"text":"old full ID"}),..raw.clone()}).is_ok());
            for value in [json!("w2"),json!(other.clone())] {
                assert!(decode(&tool,&ToolCallProposal{arguments:json!({"write_id":value,"text":"x"}),..raw.clone()}).is_err());
            }
        }
        let restored:ToolResourceAvailability=serde_json::from_slice(&serde_json::to_vec(&resources).unwrap()).unwrap();
        let mut next=ToolResourceAvailability{short_write_handles:true,..Default::default()};
        next.allowed_targets.entry("file.write".into()).or_default().insert("write_id".into(),vec![other.clone()]);
        next.inherit_short_handles(Some(&restored));
        assert_eq!(next.short_handles.get("w1"),Some(&id));
        assert_eq!(next.short_handles.get("w2"),Some(&other));
        let mut off=ToolResourceAvailability::default();
        off.allowed_targets=next.allowed_targets.clone();off.inherit_short_handles(None);
        assert!(off.short_handles.is_empty());
    }
    fn state() -> OwnedToolState {
        OwnedToolState {
            workspace_revision: Sha256Digest::hash(b"snapshot-before-edit"),
            new_handle: MessageId::new().to_string(),
            open_handles: vec![],
            open_write_ids: None,
            resources: None,
        }
    }
    fn definition(name: &str, field: &str) -> ToolDefinition {
        ToolDefinition {
            name: name.into(),
            description: "Read project sources".into(),
            input_schema: json!({"type":"object","additionalProperties":false,"properties":{field:{"type":"string"},"query":{"type":"string","maxLength":10}},"required":[field,"query"]}),
        }
    }
    #[test]
    fn validation_type_errors_identify_nested_fields_without_echoing_values() {
        let tool = ToolDefinition { name:"process.run".into(),description:"run".into(),
            input_schema:json!({"type":"object","properties":{"process":{"type":"object","properties":{"arguments":{"type":"array","items":{"type":"string"}}}}}}) };
        let call = ToolCallProposal {call_id:MessageId::new(),name:tool.name.clone(),
            arguments:json!({"process":{"arguments":"private command text"}})};
        let message = validate(&tool,&call).unwrap_err();
        assert!(message.contains("field /process/arguments: expected \"array\", received string"),"{message}");
        assert!(!message.contains("private command text"));
    }

    #[test]
    fn unified_targets_are_scoped_to_the_frozen_worker_kind_in_both_field_modes() {
        for name in ["terminal.session", "process.job"] {
            let source = ToolDefinition { name:name.into(),description:"Start or inspect workers".into(),
                input_schema:json!({"type":"object","additionalProperties":false,"required":["action"],"properties":{
                    "action":{"type":"string","enum":["start","use","cancel"]},"target":{"type":"string"},
                    "cancel":{"type":"array","items":{"type":"string"}}},
                    "oneOf":[{"properties":{"action":{"const":"start"}}},{"properties":{"action":{"const":"use"}}},{"properties":{"action":{"const":"cancel"}},"required":["cancel"]}]}) };
            for targets in [vec![], vec!["worker-id".into(),"worker-name".into()]] {
                let mut snapshot = state();
                snapshot.resources = Some(ToolResourceAvailability { allowed_targets:BTreeMap::from([
                    (name.into(),BTreeMap::from([("target".into(),targets.clone()),("cancel".into(),vec![])]))
                ]), ..Default::default() });
                let tools = project(std::slice::from_ref(&source),&snapshot).unwrap();
                assert_eq!(sources(&tools,&snapshot).unwrap(),vec![source.clone()]);
                for (args, accepted) in [
                    (json!({"action":"start"}),true),
                    (json!({"action":"use"}),true),
                    (json!({"action":"use","target":"worker-id"}),!targets.is_empty()),
                    (json!({"action":"use","target":"worker-name"}),!targets.is_empty()),
                    (json!({"action":"use","target":"different-kind-id"}),false),
                ] {
                    let call = ToolCallProposal {call_id:MessageId::new(),name:name.into(),arguments:args};
                    assert_eq!(decode(&tools[0],&call).is_ok(),accepted,"{name} {:?}",call.arguments);
                    let numbered = crate::tool_numbered::project(&tools).unwrap();
                    let projected = crate::tool_numbered::encode(&numbered[0],&call);
                    assert_eq!(projected.is_ok(),accepted);
                    if let Ok(wire) = projected {
                        let unnumbered = crate::tool_numbered::decode(&numbered[0],&wire).unwrap();
                        assert!(decode(&tools[0],&unnumbered).is_ok());
                    }
                }
            }
        }
    }

    #[test]
    fn unified_workers_keep_start_available_and_cancel_follows_frozen_live_state() {
        for name in ["terminal.session", "process.job"] {
            let source = ToolDefinition { name:name.into(),description:"Start or use named workers. Cancel names/IDs with action=cancel and cancel:[...]; keep that call separate from start/use.".into(),
                input_schema:json!({"type":"object","additionalProperties":false,"required":["action"],"properties":{
                    "action":{"type":"string","enum":["start","use","cancel"]},"target":{"type":"string"},
                    "cancel":{"type":"array","items":{"type":"string"}},"thinking":{"type":"string","enum":["high","max"]}},
                    "oneOf":[{"properties":{"action":{"const":"start"}}},{"properties":{"action":{"const":"use"}}},{"properties":{"action":{"const":"cancel"}},"required":["cancel"]}]}) };
            let mut snapshot = state();
            snapshot.resources=Some(ToolResourceAvailability {unavailable_tools:BTreeMap::new(),
                allowed_targets:BTreeMap::from([(name.into(),BTreeMap::from([("cancel".into(),vec![])]))]), ..Default::default()});
            let empty=project(std::slice::from_ref(&source),&snapshot).unwrap();
            assert!(empty[0].description.contains("Cancellation waits for a cancellable worker"));
            assert!(!empty[0].description.contains("Cancel names/IDs with action=cancel and cancel:[...]; keep that call separate from start/use."));
            assert_eq!(empty[0].input_schema["oneOf"].as_array().unwrap().len(),2);
            let call=|arguments|ToolCallProposal{call_id:MessageId::new(),name:name.into(),arguments};
            assert!(decode(&empty[0],&call(json!({"action":"start","thinking":"max"}))).is_ok());
            assert!(decode(&empty[0],&call(json!({"action":"cancel","cancel":["tests"]}))).is_err());
            snapshot.resources.as_mut().unwrap().allowed_targets.get_mut(name).unwrap().insert("cancel".into(),vec!["live-id".into()]);
            let active=project(std::slice::from_ref(&source),&snapshot).unwrap();
            assert!(active[0].description.contains("Cancel names/IDs with action=cancel and cancel:[...]; keep that call separate from start/use."));
            let cancel=call(json!({"action":"cancel","cancel":["tests","unknown"],"thinking":"high"}));
            assert!(decode(&active[0],&cancel).is_ok());
            let numbered=crate::tool_numbered::project(&active).unwrap();
            let wire=crate::tool_numbered::encode(&numbered[0],&cancel).unwrap();
            assert_eq!(crate::tool_numbered::decode(&numbered[0],&wire).unwrap().arguments["cancel"],json!(["tests","unknown"]));
            assert_eq!(sources(&active,&snapshot).unwrap(),vec![source]);
            // A retained empty observation remains empty after another turn starts workers.
            assert!(decode(&empty[0],&cancel).is_err());
        }
    }

    #[test]
    fn named_and_grouped_calls_bind_snapshot_without_model_hash() {
        let state = state();
        for grouped in [false, true] {
            let source = definition("project.context", "expected_workspace_revision");
            let tools = if grouped {
                tool_interface::project(&[source]).unwrap()
            } else {
                vec![source]
            };
            let tools = project(&tools, &state).unwrap();
            let tool = &tools[0];
            let raw = ToolCallProposal {
                call_id: MessageId::new(),
                name: tool.name.clone(),
                arguments: if grouped {
                    json!({"action":"explore","repeat":true,"query":"login"})
                } else {
                    json!({"query":"login"})
                },
            };
            let bound = decode(tool, &raw).unwrap();
            assert_eq!(bound.name, "project.context");
            assert_eq!(
                bound.arguments["expected_workspace_revision"],
                json!(state.workspace_revision)
            );
            assert!(tool_interface::validate_binding(&tools, &raw, &bound));
            let mut wrong = bound.clone();
            wrong.arguments["expected_workspace_revision"] =
                json!(Sha256Digest::hash(b"different"));
            assert!(!tool_interface::validate_binding(&tools, &raw, &wrong));
            let restored: ToolDefinition =
                serde_json::from_slice(&serde_json::to_vec(tool).unwrap()).unwrap();
            assert_eq!(decode(&restored, &raw).unwrap(), bound);
            let wire = crate::tool_numbered::wire_schema(&tool.input_schema);
            assert!(wire.get(META).is_none());
            assert!(!wire.to_string().contains("expected_workspace_revision"));
        }
    }
    #[test]
    fn caller_cannot_override_platform_snapshot() {
        let tools = project(
            &[definition("project.context", "expected_workspace_revision")],
            &state(),
        )
        .unwrap();
        let raw = ToolCallProposal {
            call_id: MessageId::new(),
            name: "project.context".into(),
            arguments: json!({"query":"login","expected_workspace_revision":"invented"}),
        };
        assert!(decode(&tools[0], &raw).is_err());
    }
    #[test]
    fn creation_ids_survive_exact_pending_request_replay() {
        for (name, field) in [
            ("terminal.session.start", "terminal_session_id"),
            ("process.job.start", "job_id"),
        ] {
            let state = state();
            let tools = project(&[definition(name, field)], &state).unwrap();
            let raw = ToolCallProposal {
                call_id: MessageId::new(),
                name: name.into(),
                arguments: json!({"query":"run"}),
            };
            let a = decode(&tools[0], &raw).unwrap();
            let restored: Vec<ToolDefinition> =
                serde_json::from_str(&serde_json::to_string(&tools).unwrap()).unwrap();
            assert_eq!(decode(&restored[0], &raw).unwrap(), a);
            assert_eq!(a.arguments[field], json!(state.new_handle));
        }
    }
    #[test]
    fn single_open_worker_is_implicit_but_multiple_workers_require_selection() {
        let id = MessageId::new().to_string();
        let mut state = state();
        state.open_handles = vec![format!("terminal:{id}")];
        let source = definition("terminal.session.write", "terminal_session_id");
        let tools = project(std::slice::from_ref(&source), &state).unwrap();
        let raw = ToolCallProposal {
            call_id: MessageId::new(),
            name: source.name.clone(),
            arguments: json!({"query":"status"}),
        };
        assert_eq!(
            decode(&tools[0], &raw).unwrap().arguments["terminal_session_id"],
            json!(id)
        );
        state
            .open_handles
            .push(format!("terminal:{}", MessageId::new()));
        let tools = project(&[source], &state).unwrap();
        assert!(decode(&tools[0], &raw).is_err());
    }
    #[test]
    fn terminal_observe_rejection_explains_implicit_target_and_valid_empty_arguments() {
        let id = MessageId::new().to_string();
        let mut state = state();
        state.open_handles = vec![format!("terminal:{id}")];
        let source = ToolDefinition {
            name: "terminal.session.observe".into(),
            description: "Read a terminal session".into(),
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": { "terminal_session_id": { "type": "string" } },
                "required": ["terminal_session_id"],
            }),
        };
        let tools = tool_interface::with_thinking_metadata(&[source.clone()]).unwrap();
        let tools = project(&tools, &state).unwrap();
        let call = |arguments| ToolCallProposal {
            call_id: MessageId::new(),
            name: source.name.clone(),
            arguments,
        };
        for arguments in [
            json!({"terminal_session_id":id}),
            json!({"target":id,"wait_ms":1000}),
        ] {
            let rejected = call(arguments);
            let hint = tool_interface::decode_call(&tools[0], &rejected).unwrap_err();
            for field in rejected.arguments.as_object().unwrap().keys() {
                assert!(hint.contains(field));
            }
            assert!(hint.contains("The platform supplies terminal_session_id for this request."));
            assert!(hint.contains("Use {} for this call."));
            assert!(!hint.contains(&id));
        }
        let corrected = call(json!({}));
        let bound = tool_interface::decode_call(&tools[0], &corrected).unwrap();
        assert_eq!(bound.arguments, json!({"terminal_session_id":id}));

        state.open_handles.push(format!("terminal:{}", MessageId::new()));
        let tools = project(&[source], &state).unwrap();
        assert!(tool_interface::decode_call(&tools[0], &corrected).is_err());
    }

    #[test]
    fn live_worker_targets_exclude_finished_input_but_retain_observation_after_restart() {
        let running = MessageId::new().to_string();
        let finished = MessageId::new().to_string();
        let mut state = state();
        state.open_handles = vec![format!("terminal:{finished}"), format!("terminal:{running}")];
        let mut resources = ToolResourceAvailability::default();
        resources.targets("terminal.session.write", "terminal_session_id", vec![running.clone()], "not running");
        resources.targets("terminal.session.observe", "terminal_session_id", vec![running.clone(), finished.clone()], "unknown");
        state.resources = Some(resources);
        let sources = [definition("terminal.session.write", "terminal_session_id"), definition("terminal.session.observe", "terminal_session_id")];
        for grouped in [false, true] {
            let tools = if grouped { tool_interface::project(&sources).unwrap() } else { sources.to_vec() };
            let projected = project(&tools, &state).unwrap();
            let restored: Vec<ToolDefinition> = serde_json::from_slice(&serde_json::to_vec(&projected).unwrap()).unwrap();
            for (name, args, accepted) in [
                ("terminal.session.write", json!({"query":"input"}), true),
                ("terminal.session.write", json!({"terminal_session_id":finished,"query":"input"}), false),
                ("terminal.session.observe", json!({"terminal_session_id":finished,"query":"status"}), true),
                ("terminal.session.observe", json!({"terminal_session_id":MessageId::new(),"query":"status"}), false),
            ] {
                let native = ToolCallProposal { call_id:MessageId::new(), name:name.into(), arguments:args };
                let raw = if grouped { tool_interface::expose(&native).unwrap() } else { native };
                let tool = restored.iter().find(|tool| tool.name == raw.name).unwrap();
                let decoded = decode(tool, &raw);
                assert_eq!(decoded.is_ok(), accepted, "{raw:?}: {decoded:?}");
                if name == "terminal.session.write" && accepted {
                    assert_eq!(decoded.unwrap().arguments["terminal_session_id"], running);
                }
            }
        }
    }

    #[test]
    fn length_diagnostic_names_field_and_counts_without_echoing_payload() {
        let tool = definition("project.context", "expected_workspace_revision");
        let raw = ToolCallProposal {
            call_id: MessageId::new(),
            name: tool.name.clone(),
            arguments: json!({"query":"abcdefghijkl","expected_workspace_revision":"revision"}),
        };
        let error = validate(&tool, &raw).unwrap_err();
        assert!(error.contains("/query"));
        assert!(error.contains("actual length 12"));
        assert!(error.contains("maxLength 10"));
        assert!(!error.contains("abcdefghijkl"));
    }
}

#[cfg(test)]
mod planning_lock_tests {
    use super::*;
    #[test]
    fn frozen_planning_lock_blocks_all_aliases_without_retiring_history() {
        let old=ToolResourceAvailability::default();
        let bytes=serde_json::to_string(&old).unwrap();
        assert!(!bytes.contains("planning_tools_locked"));
        let mut locked=old.clone();locked.planning_tools_locked=true;
        let restored:ToolResourceAvailability=serde_json::from_str(&serde_json::to_string(&locked).unwrap()).unwrap();
        for name in ["plan","plan.create","plan.set","plan.read","plan.update","strategy","strategy.set","strategy.advance"] {
            assert!(old.allows(name));assert!(!restored.allows(name));
        }
        for name in ["file.read","file.patch","checklist","goal.update","memory.notes","research.select"] {assert!(restored.allows(name));}
    }
}
