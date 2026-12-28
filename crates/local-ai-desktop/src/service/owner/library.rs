//! Owner memory controls reuse the agents' selected Rust library. Browser
//! requests select records/scopes, never a filesystem root or import source.
use super::OwnerApi;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, io, path::PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeOwnerLibraryBinding {
    pub root: PathBuf,
    pub short_references: bool,
    /// Original project identity -> accepted memory scope; General uses "General".
    pub project_scopes: BTreeMap<String, String>,
}
impl NativeOwnerLibraryBinding {
    /// Explicit accepted mappings win; new native projects use their allocated
    /// source identity, never an editable display name or a chat identity.
    pub(crate) fn project_scope(&self, source: local_ai_core::ProjectId) -> io::Result<String> {
        self.project_scopes.get(&source.to_string()).cloned().map(Ok)
            .unwrap_or_else(|| Self::native_project_scope(source))
    }
    pub(crate) fn native_project_scope(source: local_ai_core::ProjectId) -> io::Result<String> {
        if !source.is_v7() { return Err(io::Error::other("Native project requires its allocated source identity")); }
        Ok(format!("native-project:{source}"))
    }
    pub(crate) fn validate(&self) -> io::Result<()> {
        if !self.root.is_absolute()
            || !local_ai_host::is_canonical_path(&self.root)?
            || !local_ai_host::private_fs::is_owner_private(&self.root)?
            || self.project_scopes.iter().any(|(key, value)| !valid_scope(key) || !valid_scope(value))
        {
            return Err(io::Error::other("Select the existing private agent memory library"));
        }
        local_ai_host::filesystem::Root::open(&self.root)?;
        Ok(())
    }
}
fn valid_scope(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 192 && !value.chars().any(char::is_control)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    #[serde(default = "list_action")]
    action: String,
    kind: Option<String>,
    project: Option<String>,
    id: Option<String>,
    revision: Option<i64>,
    text: Option<String>,
    sources: Option<Vec<String>>,
    request_id: Option<String>,
    query: Option<String>,
}
fn list_action() -> String { "list".into() }

impl OwnerApi {
    pub(in crate::service) fn selected_library(&self) -> io::Result<NativeOwnerLibraryBinding> {
        let selected=self.library.lock().map_err(|_|io::Error::other("Memory selection unavailable"))?.clone().ok_or_else(||io::Error::other("Select the agents' existing owner memory library before enabling synchronization"))?;
        selected.validate()?;
        Ok(selected)
    }
    pub(in crate::service) fn attach_library(&self, binding: NativeOwnerLibraryBinding) -> io::Result<()> {
        binding.validate()?;
        let mut current = self.library.lock().map_err(|_| io::Error::other("Memory selection unavailable"))?;
        if current.is_some() {
            return Err(io::Error::other("Owner memory library already selected"));
        }
        *current = Some(binding);
        Ok(())
    }
    pub(super) fn library_available(&self) -> bool {
        self.library.lock().ok().is_some_and(|binding| binding.as_ref().is_some_and(|b| b.validate().is_ok()))
    }
    pub(super) fn memory_scope(&self, source: Option<local_ai_core::ProjectId>) -> Option<String> {
        let library = self.library.lock().ok()?.as_ref()?.clone();
        if let Some(scope)=library.project_scopes.get(&source.map_or_else(|| "General".into(), |id| id.to_string())) {
            return Some(scope.clone());
        }
        let source=source?;
        // This internal projection accepts a source identity from already
        // verified owner metadata. Do not relock the registry: the connector
        // snapshot holds it while projecting its retained chats/projects.
        library.project_scope(source).ok()
    }
    pub(in crate::service) fn library_control(&self, method: &str, route: &str, body: &[u8]) -> (u16, Value) {
        let (path, query) = route.split_once('?').unwrap_or((route, ""));
        if !matches!(path, "/api/library" | "/api/memory") { return (404, json!({"error":"Unknown memory route"})); }
        let mut request: Request = match method {
            "GET" => match query_request(query) { Ok(value) => value, Err(()) => return (400, json!({"error":"Invalid memory query"})) },
            "POST" if query.is_empty() => match serde_json::from_slice(body) { Ok(value) => value, Err(_) => return (422, json!({"error":"Invalid memory request"})) },
            "POST" => return (400, json!({"error":"Use a JSON body for memory changes"})),
            _ => return (405, json!({"error":"Use GET or POST for memory controls"})),
        };
        if !matches!(request.action.as_str(), "list" | "search" | "save" | "edit" | "forget")
            || (method == "GET" && request.action != "list")
            || request.kind.as_deref().is_some_and(|kind| !matches!(kind, "personal" | "knowledge" | "core" | "project"))
            || (path == "/api/memory" && request.kind.as_deref().is_some_and(|kind| kind != "personal"))
        { return (422, json!({"error":"Choose list, search, save, edit or forget in a supported category"})); }
        let kind = request.kind.take().unwrap_or_else(|| "personal".into());
        let mut project = request.project.take().unwrap_or_else(|| "General".into());
        if !valid_scope(&project) { return (422, json!({"error":"Invalid memory project scope"})); }
        let Ok(library) = self.library.lock() else { return (503, json!({"error":"Memory selection unavailable"})); };
        let Some(selected) = library.as_ref().cloned() else { return (503, json!({"error":"The native agent memory library is not attached"})); };
        drop(library);
        let library = selected;
        if library.validate().is_err() { return (503, json!({"error":"Selected memory library could not be verified"})); }
        // Personal records are global to this owner. Project IDs use original
        // source identity, never the current display name or inference host.
        if kind == "personal" { project = "General".into(); }
        else {
            if project == "General" {
                if let Some(scope)=library.project_scopes.get("General") { project=scope.clone(); }
            }
            let Ok(registry) = self.registry.lock() else { return (503, json!({"error":"Project metadata unavailable"})); };
            if let Ok(record) = registry.project(&project) {
                if record.host_id != self.host_id || record.id != project {
                    return (409, json!({"error":"This project's agent memory scope could not be verified"}));
                }
                let Ok(scope) = library.project_scope(record.source_project_id) else {
                    return (409, json!({"error":"This project's agent memory scope could not be verified"}));
                };
                project = scope;
            }
            // Otherwise the text is an existing/unlinked memory scope. It is
            // only a library selector, never a path or a synthetic project.
        }
        let input = json!({"action":request.action,"kind":kind,"project":project,
            "id":request.id,"revision":request.revision,"text":request.text,
            "sources":request.sources.unwrap_or_default(),"request_id":request.request_id,"query":request.query});
        match crate::persistent_memory_admin::operate_selected(&library.root, library.short_references, &input, jiff::Timestamp::now().as_millisecond()) {
            Ok(value) => (200, value),
            Err(error) => {
                let conflict = matches!(error.to_string().as_str(), "This record changed. Reload before editing." | "Record is no longer active" | "Record category changed");
                if conflict { (409, json!({"error":"This memory changed or was forgotten. Reload before editing."})) }
                else { (422, json!({"error":"Memory request rejected; no successful change was reported"})) }
            }
        }
    }
}

fn query_request(query: &str) -> Result<Request, ()> {
    if query.len() > 4096 { return Err(()); }
    let mut fields = serde_json::Map::new();
    for field in query.split('&').filter(|field| !field.is_empty()) {
        let (key, value) = field.split_once('=').ok_or(())?;
        let key = decode(key)?;
        if !matches!(key.as_str(), "kind" | "project") || fields.insert(key, json!(decode(value)?)).is_some() { return Err(()); }
    }
    serde_json::from_value(Value::Object(fields)).map_err(|_| ())
}
fn decode(value: &str) -> Result<String, ()> {
    let mut bytes = Vec::with_capacity(value.len());
    let mut input = value.as_bytes().iter().copied();
    while let Some(byte) = input.next() {
        bytes.push(match byte {
            b'+' => b' ',
            b'%' => {
                let digit = |byte: u8| (byte as char).to_digit(16).ok_or(());
                (digit(input.next().ok_or(())?)? * 16 + digit(input.next().ok_or(())?)?) as u8
            }
            _ => byte,
        });
    }
    String::from_utf8(bytes).map_err(|_| ())
}

#[cfg(test)]
#[path = "library_scope_tests.rs"]
mod scope_tests;
