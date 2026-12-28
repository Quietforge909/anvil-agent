//! Versioned procedural resources. Task progress remains in the existing checklist.
use local_ai_core::{MessageId, Sha256Digest, TaskId, ToolDefinition, WorkbenchId};
use local_ai_store::{EvidenceError, EvidenceStore};
#[cfg(unix)]
use rustix::fs::{Mode, OFlags, open, openat};
use schemars::{JsonSchema, schema_for};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
};
#[cfg(unix)]
use std::{fs::OpenOptions, os::unix::fs::{MetadataExt, OpenOptionsExt}};
use thiserror::Error;

pub mod workflow;
pub mod builder;

pub const TOOL: &str = "skill";
pub const CONTEXT_ITEM: &str = "platform:skills";
const MANIFEST_LIMIT: u64 = 4 * 1024 * 1024;
const TEXT_LIMIT: u64 = 64 * 1024;
const ACTIVE_TEXT_LIMIT: u64 = 32 * 1024;
const RESOURCE_LIMIT: u64 = 1024 * 1024;
const STATE_LIMIT: u64 = 2 * 1024 * 1024;

pub fn enabled() -> bool {
    crate::skill_runtime_binding::library().is_some()
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SkillResource {
    pub path: String,
    pub sha256: Sha256Digest,
    pub bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SkillPackage {
    pub name: String,
    pub version: String,
    pub description: String,
    pub directory: String,
    pub instructions_sha256: Sha256Digest,
    #[serde(default)]
    pub resources: Vec<SkillResource>,
    #[serde(default)]
    pub checklist: Vec<String>,
    #[serde(default)]
    pub tool_routes: Vec<String>,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub license: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow: Option<workflow::WorkflowTemplate>,
}

impl SkillPackage {
    pub fn discovery_entry(&self) -> Value {
        json!({"name":self.name,"version":self.version,"description":self.description,
            "format":if self.workflow.is_some() {"staged"} else {"legacy"},
            "package_sha256":self.digest().expect("serializable package")})
    }
    pub fn digest(&self) -> Result<Sha256Digest, SkillError> {
        Ok(Sha256Digest::hash(&serde_json::to_vec(self)?))
    }
    fn validate(&self) -> Result<(), SkillError> {
        if let Some(workflow) = &self.workflow { workflow.validate()?; }
        if self.workflow.as_ref().is_some_and(|w|w.stages.iter().flat_map(|s|&s.steps).flat_map(|s|&s.resources).any(|path|path!="SKILL.md"&&!self.resources.iter().any(|r|&r.path==path))) {return Err(SkillError::Invalid("Workflow resource is not bundled in this package".into()));}
        if self.name.is_empty()
            || self.name.len() > 64
            || self.name.starts_with('-')
            || self.name.ends_with('-')
            || self.name.contains("--")
            || !self
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || self.version.is_empty()
            || self.version.len() > 64
            || !self
                .version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            || self.description.trim().is_empty()
            || self.description.len() > 1024
            || self.resources.len() > 32
            || self.checklist.len() > 32
            || self
                .checklist
                .iter()
                .any(|s| s.trim().is_empty() || s.len() > 512)
            || self.tool_routes.len() > 8
            || self.tool_routes.iter().any(|s| s.len() > 64)
            || self.source.len() > 2048
            || self.license.len() > 512
        {
            return Err(SkillError::Invalid(
                "Invalid skill metadata or bounds".into(),
            ));
        }
        relative(&self.directory)?;
        let mut seen = BTreeSet::new();
        let mut total = 0;
        for resource in &self.resources {
            relative(&resource.path)?;
            if resource.path == "SKILL.md"
                || !seen.insert(&resource.path)
                || resource.bytes > RESOURCE_LIMIT
            {
                return Err(SkillError::Integrity);
            }
            total += resource.bytes;
        }
        if total > MANIFEST_LIMIT {
            return Err(SkillError::Integrity);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SkillLibrary {
    pub version: u16,
    pub packages: Vec<SkillPackage>,
}

pub struct SkillCatalog {
    root: PathBuf,
    additional_roots: BTreeMap<(String, String), PathBuf>,
    pub library: SkillLibrary,
    pub sha256: Sha256Digest,
}

impl SkillCatalog {
    pub fn open(root: &Path) -> Result<Self, SkillError> {
        let bytes = read_relative(root, "catalog.json", MANIFEST_LIMIT)?;
        let library: SkillLibrary = serde_json::from_slice(&bytes)?;
        if library.version != 1 || library.packages.len() > 4096 {
            return Err(SkillError::Integrity);
        }
        let mut names = BTreeSet::new();
        for package in &library.packages {
            package.validate()?;
            if !names.insert((&package.name, &package.version)) {
                return Err(SkillError::Integrity);
            }
        }
        Ok(Self {
            root: root.to_path_buf(),
            additional_roots: BTreeMap::new(),
            library,
            sha256: Sha256Digest::hash(&bytes),
        })
    }
    pub fn extend_from(&mut self, root: &Path) -> Result<(), SkillError> {
        match fs::symlink_metadata(root.join("catalog.json")) {
            Ok(_) => (),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        }
        let extra = Self::open(root)?;
        for package in extra.library.packages {
            if self.find(&package.name, Some(&package.version)).is_ok() {
                continue;
            }
            self.additional_roots.insert((package.name.clone(), package.version.clone()), root.into());
            self.library.packages.push(package);
        }
        if !self.additional_roots.is_empty() {
            self.sha256 = Sha256Digest::hash(&serde_json::to_vec(&self.library)?);
        }
        Ok(())
    }
    pub fn search(&self, query: &str, limit: usize) -> Value {
        let terms: Vec<_> = query.split_whitespace().map(str::to_lowercase).collect();
        let mut ranked: Vec<_> = self
            .library
            .packages
            .iter()
            .filter_map(|p| {
                let hay = format!("{} {} {}", p.name, p.description, p.tool_routes.join(" "))
                    .to_lowercase();
                let score = terms.iter().filter(|t| hay.contains(t.as_str())).count();
                (score > 0 || terms.is_empty()).then_some((score, p))
            })
            .collect();
        ranked.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.name.cmp(&b.1.name))
                .then_with(|| a.1.version.cmp(&b.1.version))
        });
        json!({"status":"settled", "catalog_sha256":self.sha256,
            "total_matches":ranked.len(), "skills":ranked.into_iter().take(limit.clamp(1,16)).map(|(_,p)|
                p.discovery_entry()).collect::<Vec<_>>()})
    }
    pub fn find(&self, name: &str, version: Option<&str>) -> Result<&SkillPackage, SkillError> {
        // The importer and skill.save append newly admitted packages.
        // Version labels are opaque, so catalog order defines the newest entry.
        self.library.packages
            .iter()
            .rfind(|p| p.name == name && version.is_none_or(|v| p.version == v))
            .ok_or_else(|| SkillError::Invalid("Skill not found; search the current catalog".into()))
    }
    fn bytes(
        &self,
        package: &SkillPackage,
        path: &str,
        sha: Sha256Digest,
        limit: u64,
    ) -> Result<Vec<u8>, SkillError> {
        let relative = format!("{}/{path}", package.directory);
        let root = self.additional_roots.get(&(package.name.clone(), package.version.clone())).unwrap_or(&self.root);
        let bytes = read_relative(root, &relative, limit)?;
        if Sha256Digest::hash(&bytes) != sha {
            return Err(SkillError::Integrity);
        }
        Ok(bytes)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SkillScope {
    pub task_id: TaskId,
    pub workbench_id: WorkbenchId,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ActiveSkill {
    pub package: SkillPackage,
    pub package_sha256: Sha256Digest,
    pub instructions_bytes: u64,
    pub loaded_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow: Option<workflow::WorkflowBinding>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SkillState {
    pub version: u16,
    pub scope: SkillScope,
    pub revision: u64,
    pub active: Vec<ActiveSkill>,
    pub previous_sha256: Option<Sha256Digest>,
    pub call_id: MessageId,
    pub occurred_at_ms: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Pointer {
    sha256: Sha256Digest,
    bytes: u64,
}

pub struct SkillStore {
    root: PathBuf,
    #[cfg(windows)]
    native_root: local_ai_host::filesystem::Root,
}
impl SkillStore {
    pub fn open(root: &Path) -> Result<Self, SkillError> {
        if !root.is_absolute() {
            return Err(SkillError::Integrity);
        }
        if !root.try_exists()? {
            local_ai_host::private_fs::create_directory(root)?;
        }
        private_object(root, true)?;
        Ok(Self {
            #[cfg(windows)]
            native_root: local_ai_host::filesystem::Root::open(root)?,
            root: root.to_path_buf(),
        })
    }
    #[cfg(unix)]
    fn lock(&self) -> Result<File, SkillError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(OFlags::NOFOLLOW.bits().cast_signed())
            .open(self.root.join(".lock"))?;
        file.lock()?;
        Ok(file)
    }
    #[cfg(windows)]
    fn lock(&self) -> Result<File, SkillError> {
        Ok(crate::private_state::lock(&self.native_root)?)
    }
    pub fn load(
        &self,
        evidence: &EvidenceStore,
        scope: SkillScope,
    ) -> Result<Option<(SkillState, Sha256Digest)>, SkillError> {
        let path = self.root.join(format!("task-{}.json", scope.task_id));
        if !path.try_exists()? {
            return Ok(None);
        }
        private_object(&path, false)?;
        let pointer: Pointer = serde_json::from_slice(&read_relative(
            &self.root,
            path.file_name()
                .and_then(|s| s.to_str())
                .ok_or(SkillError::Integrity)?,
            4096,
        )?)?;
        let state: SkillState = serde_json::from_slice(&evidence.read_verified(
            pointer.sha256,
            pointer.bytes,
            STATE_LIMIT,
        )?)?;
        if state.version != 1
            || state.scope != scope
            || state.revision == 0
            || state.active.len() > 8
            || state
                .active
                .iter()
                .fold(0u64, |sum, a| sum.saturating_add(a.instructions_bytes))
                > ACTIVE_TEXT_LIMIT
        {
            return Err(SkillError::Integrity);
        }
        let mut names = BTreeSet::new();
        for active in &state.active {
            active.package.validate()?;
            if active.package.digest()? != active.package_sha256
                || active.instructions_bytes > TEXT_LIMIT
                || !names.insert(&active.package.name)
            {
                return Err(SkillError::Integrity);
            }
        }
        Ok(Some((state, pointer.sha256)))
    }
    fn save(
        &self,
        evidence: &EvidenceStore,
        state: &SkillState,
    ) -> Result<Sha256Digest, SkillError> {
        let bytes = serde_json::to_vec(state)?;
        if bytes.len() as u64 > STATE_LIMIT {
            return Err(SkillError::Integrity);
        }
        let receipt = evidence.put_bytes(&bytes)?;
        #[cfg(unix)]
        {
        let mut temporary = tempfile::NamedTempFile::new_in(&self.root)?;
        temporary.write_all(&serde_json::to_vec(&Pointer {
            sha256: receipt.sha256,
            bytes: receipt.bytes,
        })?)?;
        temporary.as_file().sync_all()?;
        temporary
            .persist(self.root.join(format!("task-{}.json", state.scope.task_id)))
            .map_err(|e| e.error)?;
        local_ai_host::private_fs::sync_directory(&self.root)?;
        }
        #[cfg(windows)]
        crate::private_state::atomic_pointer(&self.native_root,
            &format!("task-{}.json", state.scope.task_id),
            &serde_json::to_vec(&Pointer {sha256:receipt.sha256,bytes:receipt.bytes})?)?;
        Ok(receipt.sha256)
    }
    pub fn activate(
        &self,
        evidence: &EvidenceStore,
        scope: SkillScope,
        catalog: &SkillCatalog,
        package: &SkillPackage,
        call_id: MessageId,
        at: i64,
    ) -> Result<(SkillState, Sha256Digest), SkillError> {
        self.activate_with_status(evidence, scope, catalog, package, call_id, at)
            .map(|(state, sha, _)| (state, sha))
    }
    /// Return whether this invocation selected a different retained package.
    /// Compute it under the existing lock, without a second store read.
    pub fn activate_with_status(
        &self,
        evidence: &EvidenceStore,
        scope: SkillScope,
        catalog: &SkillCatalog,
        package: &SkillPackage,
        call_id: MessageId,
        at: i64,
    ) -> Result<(SkillState, Sha256Digest, bool), SkillError> {
        let _lock = self.lock()?;
        let old = self.load(evidence, scope)?;
        let package_sha256 = package.digest()?;
        if let Some((state, sha)) = &old
            && state
                .active
                .iter()
                .any(|a| a.package_sha256 == package_sha256)
        {
            return Ok((state.clone(), *sha, false));
        }
        let instructions =
            catalog.bytes(package, "SKILL.md", package.instructions_sha256, TEXT_LIMIT)?;
        std::str::from_utf8(&instructions).map_err(|_| SkillError::Integrity)?;
        if instructions.is_empty() {
            return Err(SkillError::Integrity);
        }
        let retained_bytes: u64 = old.as_ref().map_or(0, |(s, _)| {
            s.active
                .iter()
                .filter(|a| a.package.name != package.name)
                .map(|a| a.instructions_bytes)
                .sum()
        });
        if retained_bytes.saturating_add(instructions.len() as u64) > ACTIVE_TEXT_LIMIT {
            return Err(SkillError::Invalid("Combined active instructions exceed 32 KiB; unload another skill or use a smaller package".into()));
        }
        evidence.put_bytes(&instructions)?;
        // Freeze resources as evidence too: removing/updating the library must
        // never change the selected version in a retained task.
        for resource in &package.resources {
            let bytes = catalog.bytes(package, &resource.path, resource.sha256, RESOURCE_LIMIT)?;
            if bytes.len() as u64 != resource.bytes {
                return Err(SkillError::Integrity);
            }
            evidence.put_bytes(&bytes)?;
        }
        let mut active = old
            .as_ref()
            .map_or_else(Vec::new, |(s, _)| s.active.clone());
        active.retain(|a| a.package.name != package.name);
        if active.len() >= 8 {
            return Err(SkillError::Invalid(
                "At most eight active skills; unload one before adding another".into(),
            ));
        }
        active.push(ActiveSkill {
            package: package.clone(),
            package_sha256: package.digest()?,
            instructions_bytes: instructions.len() as u64,
            loaded_at_ms: at,
            workflow: None,
        });
        let state = SkillState {
            version: 1,
            scope,
            revision: old
                .as_ref()
                .map_or(Some(1), |(s, _)| s.revision.checked_add(1))
                .ok_or(SkillError::Integrity)?,
            active,
            previous_sha256: old.map(|(_, sha)| sha),
            call_id,
            occurred_at_ms: at,
        };
        let sha = self.save(evidence, &state)?;
        Ok((state, sha, true))
    }
    pub fn unload(
        &self,
        evidence: &EvidenceStore,
        scope: SkillScope,
        name: &str,
        call_id: MessageId,
        at: i64,
    ) -> Result<Value, SkillError> {
        let _lock = self.lock()?;
        let Some((mut state, previous)) = self.load(evidence, scope)? else {
            return Ok(json!({"status":"settled","changed":false}));
        };
        let count = state.active.len();
        state.active.retain(|a| a.package.name != name);
        if count == state.active.len() {
            return Ok(json!({"status":"settled","changed":false}));
        }
        state.revision = state.revision.checked_add(1).ok_or(SkillError::Integrity)?;
        state.previous_sha256 = Some(previous);
        state.call_id = call_id;
        state.occurred_at_ms = at;
        let sha = self.save(evidence, &state)?;
        Ok(json!({"status":"settled","changed":true,"state_sha256":sha}))
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum SkillRequest {
    Create { name: String, purpose: String, template: Option<String> },
    ReadDraft {
        name: String,
        #[serde(default)]
        #[schemars(schema_with = "optional_draft_line_schema")]
        start_line: Option<usize>,
        #[serde(default)]
        #[schemars(schema_with = "optional_draft_line_schema")]
        end_line: Option<usize>,
    },
    Update {
        name: String,
        revision: Sha256Digest,
        #[schemars(schema_with = "draft_line_schema")]
        start_line: usize,
        #[schemars(schema_with = "draft_line_schema")]
        end_line: usize,
        replacement: String,
    },
    TestDraft { name: String, revision: Sha256Digest },
    Upload { name: String, revision: Sha256Digest },
    Invoke {
        /// Name of the active skill that bundles the requested tool.
        name: String,
        /// Arguments defined by that skill's bundled tool contract.
        #[schemars(schema_with = "invocation_input_schema")]
        input: Value,
    },
    Save { template: workflow::SkillDraft },
    Search {
        /// Search only: a reusable procedure/topic, not a project filename lookup.
        query: String,
        /// Search only. Omit on load, status, unload and read_resource.
        #[serde(default = "default_limit")]
        #[schemars(schema_with = "search_limit_schema")]
        limit: usize,
    },
    Load {
        /// Exact installed skill name returned by search. Load the full instructions.
        name: String,
        /// Exact installed version. Omit to keep the active version, or select the newest catalog entry when first loading this skill.
        #[serde(default)]
        version: Option<String>,
        #[serde(default)]
        #[schemars(schema_with = "stage_number_schema")]
        stage: Option<usize>,
        #[serde(default)]
        #[schemars(schema_with = "step_number_schema")]
        step: Option<usize>,
        #[serde(default)]
        overview: bool,
    },
    Finish {
        name: String,
        #[serde(default)]
        #[schemars(schema_with = "stage_number_schema")]
        stage: Option<usize>,
        #[serde(default)]
        #[schemars(schema_with = "step_number_schema")]
        step: Option<usize>,
        #[serde(default)]
        #[schemars(schema_with = "workflow_checklist_ids_schema")]
        ids: Vec<u32>,
        #[serde(default)]
        status: workflow::ProgressStatus,
        /// Optional trimmed, nonempty single-line evidence reference or skip reason.
        /// At most 512 UTF-8 bytes; omit when unnecessary and keep long details in a report.
        #[serde(default)]
        #[schemars(length(min = 1, max = 512))]
        note: Option<String>,
    },
    ReadResource {
        /// Exact name of an active skill, not a project or tool name.
        name: String,
        /// Optional exact version of the active skill. Load another version before reading its resources.
        #[serde(default)]
        version: Option<String>,
        /// Read_resource only: SKILL.md or an exact resource path from load/status.
        path: String,
        /// Read_resource only. Omit on load, search, status and unload.
        #[serde(default)]
        #[schemars(schema_with = "resource_offset_schema")]
        byte_start: usize,
    },
    Status,
    Unload {
        name: String,
    },
}
fn invocation_input_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"type":"object","maxProperties":8,
        "description":"Arguments for the bundled tool in the active skill. Follow its loaded contract."})
}
pub const DESKTOP_USE_NAME: &str = "desktop-use";
pub const DESKTOP_USE_TOOL: &str = "{}";

pub fn desktop_use_enabled() -> bool {
    false
}

fn search_limit_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"type":"integer","minimum":1,"maximum":16})
}
fn resource_offset_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"type":"integer","minimum":0,"maximum":1048576})
}
fn default_limit() -> usize {
    6
}
fn stage_number_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"anyOf":[{"type":"integer","minimum":1,"maximum":12},{"type":"null"}]})
}
fn draft_line_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"type":"integer","minimum":1,"maximum":65536})
}
fn short_revision_schema(schema: &mut Value) {
    for branch in schema["oneOf"].as_array_mut().expect("tagged skill alternatives") {
        if matches!(branch["properties"]["operation"]["const"].as_str(), Some("update" | "test_draft" | "upload")) {
            branch["properties"]["revision"] = json!({"type":"string",
                "pattern":"^([0-9A-Fa-f]{64}|r[1-9A-Z][0-9A-Z]*)$", "maxLength":64,
                "description":"Exact revision returned by this chat's draft (r1 or full SHA256). Copy it; stale references cannot update a newer revision."});
        }
    }
}
fn optional_draft_line_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"anyOf":[{"type":"integer","minimum":1,"maximum":65536},{"type":"null"}]})
}
fn step_number_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"anyOf":[{"type":"integer","minimum":1,"maximum":16},{"type":"null"}]})
}
fn workflow_checklist_ids_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"type":"array","maxItems":64,"uniqueItems":true,
        "description":"Optional subset of actual checklist IDs from a loaded skill stage/step. Omit ids to update checklist evidence for the selected section; this never finishes or changes navigation; do not invent IDs or use task requirement labels.",
        "items":{"type":"integer","minimum":2,"maximum":256}})
}
pub fn definition() -> ToolDefinition {
    definition_for_selection(workflow::enabled(), builder::enabled(), schema_selection())
}

/// Schema selection follows retained active skills, not the inference profile.
/// Each runtime scope restores its previous selection on exit so concurrent
/// chats cannot expose each other's bundled operations.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct SchemaSelection {
    pub builder: bool,
    pub workflow: bool,
    pub desktop: bool,
}
thread_local! {
    static SCHEMA_SELECTION: std::cell::Cell<SchemaSelection> = const {
        std::cell::Cell::new(SchemaSelection { builder: false, workflow: false, desktop: false })
    };
}
pub(crate) fn schema_selection() -> SchemaSelection {
    SCHEMA_SELECTION.with(|selection| selection.get())
}
pub(crate) fn select_schema(state: Option<&SkillState>) {
    let mut selection = SchemaSelection::default();
    if let Some(state) = state {
        for active in &state.active {
            selection.builder |= active.package.name == "skill-builder";
            selection.workflow |= active.package.workflow.is_some();
            selection.desktop |= active.package.name == DESKTOP_USE_NAME;
        }
    }
    SCHEMA_SELECTION.with(|current| current.set(selection));
}
pub(crate) struct SchemaScope(SchemaSelection, std::marker::PhantomData<std::rc::Rc<()>>);
impl SchemaScope {
    pub(crate) fn enter() -> Self {
        Self::selected(SchemaSelection::default())
    }
    pub(crate) fn selected(selection: SchemaSelection) -> Self {
        Self(SCHEMA_SELECTION.with(|current| current.replace(selection)), std::marker::PhantomData)
    }
}
impl Drop for SchemaScope {
    fn drop(&mut self) {
        SCHEMA_SELECTION.with(|current| current.set(self.0));
    }
}

fn definition_for_selection(staged: bool, builder_available: bool, active: SchemaSelection) -> ToolDefinition {
    let mut tool = definition_for_modes(staged, builder_available);
    let allowed = |operation: &str| match operation {
        "search" | "load" | "read_resource" | "status" | "unload" => true,
        "create" | "read_draft" | "update" | "test_draft" | "upload" | "save" => active.builder,
        "finish" => active.workflow,
        "invoke" => active.desktop,
        _ => false,
    };
    tool.input_schema["oneOf"].as_array_mut().unwrap().retain(|branch|
        branch["properties"]["operation"]["const"].as_str().is_some_and(allowed));
    tool.input_schema["properties"]["operation"]["enum"].as_array_mut().unwrap()
        .retain(|operation| operation.as_str().is_some_and(allowed));
    tool.input_schema["properties"]["operation"]["description"] = json!(
        "Choose one listed operation and only its fields. search uses query; load uses the exact installed name. Additional operations appear when their specialized skill is loaded.");
    tool.description = "Reusable procedures. search: query, optional limit. load: exact name, optional version; omitted version keeps the active version or selects the newest on first load. read_resource: active name and listed path, optional byte_start and matching version. status: operation only. unload: name. Omit unrelated fields. Loaded instructions remain in ACTIVE SKILLS across turns and compaction; do not reload to execute each step. Use file tools for project files. Load skill-builder to create or revise skills; specialized operations appear only while their skill is active. Skills do not execute work or verify completion.".into();
    if staged {
        tool.description.push_str(" Staged load also accepts stage/step/overview; legacy load does not. Use the returned next_section for navigation. Loading a later section records the previous section as finished; this is navigation, not verified completion.");
    }
    if active.builder {
        tool.description.push_str(" Skill builder: create(name,purpose,template?); read_draft(name,start_line?,end_line?); update(name,revision,start_line,end_line,replacement); test_draft(name,revision); upload(name,revision). save(template) stores an immutable staged template when supported. Follow the loaded skill-builder instructions.");
    }
    if active.workflow {
        tool.description.push_str(" finish edits optional checklist evidence for a loaded staged skill; it never advances navigation. Use actual returned checklist IDs.");
    }
    if active.desktop {
        tool.description.push_str(" invoke uses active skill name plus input following its loaded bundled-tool contract.");
    }
    // Do not retain template/checklist definitions that the common schema no
    // longer references. Keep transitive references for loaded builder tools.
    let mut referenced = BTreeSet::new();
    fn references(value: &Value, found: &mut BTreeSet<String>) {
        match value {
            Value::Object(map) => {
                if let Some(name) = map.get("$ref").and_then(Value::as_str).and_then(|r| r.strip_prefix("#/$defs/")) {
                    found.insert(name.to_owned());
                }
                for (key, value) in map { if key != "$defs" { references(value, found); } }
            }
            Value::Array(values) => for value in values { references(value, found); },
            _ => {}
        }
    }
    references(&tool.input_schema, &mut referenced);
    loop {
        let previous = referenced.clone();
        for name in &previous { references(&tool.input_schema["$defs"][name], &mut referenced); }
        if previous == referenced { break; }
    }
    if let Some(defs) = tool.input_schema.get_mut("$defs").and_then(Value::as_object_mut) {
        defs.retain(|name, _| referenced.contains(name));
        if defs.is_empty() { tool.input_schema.as_object_mut().unwrap().remove("$defs"); }
    }
    tool
}
pub fn definition_for_staged(staged: bool) -> ToolDefinition {
    definition_for_modes(staged, builder::enabled())
}

fn definition_for_modes(staged: bool, skill_builder: bool) -> ToolDefinition {
    let mut schema=serde_json::to_value(schema_for!(SkillRequest)).expect("skill request schema");
    // Every branch already requires operation. Expose the same invariant at
    // the root so flattened native/numbered parsers see it as required too.
    schema["type"]=json!("object");
    schema["required"]=json!(["operation"]);
    schema["properties"]=json!({"operation":{"type":"string","enum":["search","load","read_resource","status","unload","save","finish"],
        "description":"Required selector. Choose one operation; never infer it from other fields. load accepts name and optional version only; omit limit and byte_start on load."}});
    if !staged {
        if !skill_builder { schema.as_object_mut().unwrap().remove("$defs"); }
        schema["oneOf"].as_array_mut().unwrap().retain(|branch|!matches!(branch["properties"]["operation"]["const"].as_str(),Some("save"|"finish")));
        for branch in schema["oneOf"].as_array_mut().unwrap(){if branch["properties"]["operation"]["const"]=="load" {for key in ["stage","step","overview"]{branch["properties"].as_object_mut().unwrap().remove(key);}}}
        schema["properties"]["operation"]["enum"]=json!(["search","load","read_resource","status","unload"]);
    } else {
        schema["properties"]["operation"]["description"]=json!("Choose one operation. Search reports format: legacy accepts load with name/version only; staged also accepts stage/step/overview. save accepts template. Moving forward with load finishes the previous section automatically; finish edits checklist evidence only, never selects another section, and accepts name, optional stage/step/ids/status/note. Numbers start at 1. Omit unrelated fields.");
    }
    if desktop_use_enabled() {
        schema["properties"]["operation"]["enum"].as_array_mut().expect("skill operations").push(json!("invoke"));
        let description = schema["properties"]["operation"]["description"].as_str().unwrap_or_default();
        schema["properties"]["operation"]["description"] = json!(format!(
            "{description} invoke calls a bundled tool by active skill name and its input object."
        ));
    } else {
        schema["oneOf"].as_array_mut().expect("tagged skill alternatives")
            .retain(|branch| branch["properties"]["operation"]["const"] != "invoke");
    }
    let draft_ops = ["create", "read_draft", "update", "test_draft", "upload"];
    if skill_builder {
        if local_ai_store::short_references::enabled("skill-revisions") { short_revision_schema(&mut schema); }
        schema["properties"]["operation"]["enum"].as_array_mut().unwrap().extend(draft_ops.map(|op| json!(op)));
        let description = schema["properties"]["operation"]["description"].as_str().unwrap_or_default();
        schema["properties"]["operation"]["description"] = json!(format!(
            "{description} For Skill Builder, load skill-builder for how to create, read_draft, update, test_draft and upload a chat draft."
        ));
    } else {
        schema["oneOf"].as_array_mut().unwrap().retain(|branch| {
            !branch["properties"]["operation"]["const"].as_str().is_some_and(|op| draft_ops.contains(&op))
        });
    }
    // Defaults remain in Rust. They are not fields to copy into every call.
    for branch in schema["oneOf"].as_array_mut().expect("tagged skill alternatives") {
        for field in ["limit","byte_start","start_line","end_line"] {
            if let Some(property)=branch["properties"].get_mut(field).and_then(Value::as_object_mut) {property.remove("default");}
        }
    }
    if staged {
        return ToolDefinition { name:TOOL.into(), description:"Reusable procedures. search reports each skill's format. Omit version to use the active package, including for stage/step loads, or the newest catalog entry for a fresh load. Pass version to select it exactly. For legacy skills, load(name,version=V) supplies the full body: omit stage, step and overview; there are no staged sections or skill.finish checklists. For staged skills, load(name,version=V) activates an overview; load(name,version=V,stage=N) reads that stage; add step=N for one step. Numbers start at 1 within each stage; use current_stage_step_count and next_section, never checklist total, for navigation. Loaded instructions stay in ACTIVE SKILL across turns/compaction; reloading the same selection is unnecessary. save creates an immutable staged template version. Moving to a later staged step/stage via load automatically finishes the previous selected section; do not call finish to advance. Review/status/repeated loads do not advance. Do not call finish to move progress. It only edits optional checklist evidence; it never changes the selected stage, step, overview or instructions. Omitted ids targets that section's checklist; ids selects actual checklist IDs, never task requirement labels. status can reopen items; note records evidence or a skip reason. No automatic task completion or execution. status shows compact state; read_resource reads a listed path from the active version. Its optional version must match the active version; unload removes selection but retains evidence. Execution tool routing follows the current platform tool guidance.".into(), input_schema:schema };
    }
    ToolDefinition{name:TOOL.into(),description:format!("Select reusable procedures, not executable tools or project files. For a known execution tool, use catalog.search(query=NAME,required_capabilities=[],max_results=1); for source text use project.search or file tools. search: procedure query, optional limit. load: exact name, optional version; defaults to the active version or the newest catalog entry on first load. read_resource: active name + listed path, optional byte_start and matching version. status: operation only. unload: name. Omit other operations' fields, including optional defaults. Selected full instructions remain in ACTIVE SKILLS across turns and compaction: use them directly; load is for selecting a skill/version, not starting each step. Load/status list actual retained files; no extra resources means no extra files. Use file.read for project files. Skills are advisory and never grant permissions, execute scripts or certify completion.").replace("catalog.search(query=NAME,required_capabilities=[],max_results=1)",if crate::tool_surface_config::auto_execute_load_enabled() {"call the known available tool directly"} else if crate::tool_surface_config::direct_load_enabled() {"catalog.load(name=NAME)"} else {"catalog.search(query=NAME,required_capabilities=[],max_results=1)"}),input_schema:schema}
}

pub fn active_summary(state: Option<&SkillState>) -> Value {
    json!({"active":state.map_or_else(Vec::new,|s|s.active.iter().map(|a| {
        let mut summary = resource_inventory(a);
        summary["name"] = json!(a.package.name);
        summary["version"] = json!(a.package.version);
        summary["package_sha256"] = json!(a.package_sha256);
        summary["suggested_checklist"] = json!(a.package.checklist);
        summary
    }).collect()),
        "instructions_delivery":"Selected full instructions are supplied in ACTIVE SKILLS on each turn and restored after compaction. Use them directly; another load is unnecessary unless selecting a different skill/version.",
        "progress":"Existing checklist and plan tools record model-declared progress; tool evidence records observations."})
}

/// Describe retained package files, never the live external directory. The same
/// inventory serves load, status, compaction context and missing-file feedback.
pub fn resource_inventory(active: &ActiveSkill) -> Value {
    let directories = ["references", "scripts", "assets"].into_iter().map(|name| {
        let prefix = format!("{name}/");
        let count = active.package.resources.iter()
            .filter(|resource| resource.path.starts_with(&prefix)).count();
        (name.to_owned(), json!({
            "status": if count == 0 { "not_included" } else { "included" },
            "file_count": count,
        }))
    }).collect::<serde_json::Map<_, _>>();
    json!({
        "entrypoint": {"path":"SKILL.md", "bytes":active.instructions_bytes,
            "sha256":active.package.instructions_sha256, "delivery":"ACTIVE SKILLS context"},
        "resource_count":active.package.resources.len(),
        "resources":active.package.resources,
        "directories":directories,
        "instruction":if active.package.resources.is_empty() {
            "This version contains only SKILL.md, already supplied in ACTIVE SKILLS. No additional resource files are bundled. Project files and task notes are separate from skill resources."
        } else {
            "SKILL.md is already supplied in ACTIVE SKILLS. Read an exact listed resource path when needed; project files and task notes are separate."
        },
    })
}

pub fn missing_resource(active: &ActiveSkill, path: &str) -> Value {
    json!({"status":"failed", "recoverable":true,
        "error_code":"skill_resource_not_found",
        "message":"The requested path is not a file in this selected skill version.",
        "name":active.package.name, "version":active.package.version,
        "requested_path":path.chars().take(1024).collect::<String>(),
        "inventory":resource_inventory(active),
        "instruction":"Choose SKILL.md or an exact path from inventory.resources. An empty resources list means no additional files exist. No script was executed."})
}

pub fn instructions(evidence: &EvidenceStore, active: &ActiveSkill) -> Result<String, SkillError> {
    Ok(String::from_utf8(evidence.read_verified(
        active.package.instructions_sha256,
        active.instructions_bytes,
        TEXT_LIMIT,
    )?)
    .map_err(|_| SkillError::Integrity)?)
}

pub fn resource(
    evidence: &EvidenceStore,
    active: &ActiveSkill,
    path: &str,
    start: usize,
) -> Result<Value, SkillError> {
    let (sha256, bytes) = if path == "SKILL.md" {
        (active.package.instructions_sha256, active.instructions_bytes)
    } else {
        let r = active.package.resources.iter().find(|r| r.path == path)
            .ok_or_else(|| SkillError::Invalid("Resource not listed for this active skill".into()))?;
        (r.sha256, r.bytes)
    };
    let text = String::from_utf8(evidence.read_verified(sha256, bytes, RESOURCE_LIMIT)?)
        .map_err(|_| SkillError::Invalid("Resource is binary; select a text reference".into()))?;
    if start > text.len() || !text.is_char_boundary(start) {
        return Err(SkillError::Invalid(
            "byte_start must identify a UTF-8 boundary inside the resource".into(),
        ));
    }
    let mut end = (start + 16384).min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    Ok(
        json!({"status":"settled","path":path,"version":active.package.version,"sha256":sha256,"total_bytes":bytes,
        "byte_start":start,"byte_end":end,"next_byte_start":(end<text.len()).then_some(end),"text":&text[start..end]}),
    )
}

fn relative(path: &str) -> Result<(), SkillError> {
    if path.is_empty()
        || path.len() > 1024
        || path.contains('\\')
        || path
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
        || Path::new(path)
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(SkillError::Invalid(
            "Skill paths must be relative, without traversal or symlinks".into(),
        ));
    }
    Ok(())
}
#[cfg(unix)]
fn read_relative(root: &Path, path: &str, limit: u64) -> Result<Vec<u8>, SkillError> {
    relative(path)?;
    let mut dir = File::from(open(
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let parts: Vec<_> = path.split('/').collect();
    for parent in &parts[..parts.len() - 1] {
        dir = File::from(openat(
            &dir,
            *parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
    }
    let mut file = File::from(openat(
        &dir,
        parts[parts.len() - 1],
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    if !file.metadata()?.is_file() {
        return Err(SkillError::Integrity);
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(SkillError::Invalid(
            "Skill resource exceeds its declared bound".into(),
        ));
    }
    Ok(bytes)
}
#[cfg(unix)]
fn private_object(path: &Path, dir: bool) -> Result<(), SkillError> {
    let m = fs::symlink_metadata(path)?;
    if m.file_type().is_symlink()
        || (if dir { !m.is_dir() } else { !m.is_file() })
        || m.uid() != rustix::process::getuid().as_raw()
        || m.mode() & 0o077 != 0
    {
        return Err(SkillError::Integrity);
    }
    Ok(())
}

#[cfg(windows)]
fn read_relative(root: &Path, path: &str, limit: u64) -> Result<Vec<u8>, SkillError> {
    relative(path)?;
    let root = local_ai_host::filesystem::Root::open(root)?;
    let (mut file, _) = root.open_read(path).map_err(std::io::Error::other)?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut file).take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(SkillError::Invalid("Skill resource exceeds its declared bound".into()));
    }
    Ok(bytes)
}
#[cfg(windows)]
fn private_object(path: &Path, directory: bool) -> Result<(), SkillError> {
    if directory {
        if !fs::symlink_metadata(path)?.is_dir() || !local_ai_host::private_fs::is_owner_private(path)? {
            return Err(SkillError::Integrity);
        }
        local_ai_host::filesystem::Root::open(path)?;
    } else {
        crate::private_state::open_read(path).map_err(|_| SkillError::Integrity)?;
    }
    Ok(())
}

#[derive(Debug, Error)]
pub enum SkillError {
    #[error("{0}")]
    Invalid(String),
    #[error("Skill package, state or evidence integrity mismatch")]
    Integrity,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    #[cfg(unix)]
    Errno(#[from] rustix::io::Errno),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn skill_revision_references_native_and_numbered_schema_preserves_fields() {
        use local_ai_core::{ToolSchemaLimits, ToolSchemaValidator, ToolCallProposal};
        let original = serde_json::to_value(schema_for!(SkillRequest)).unwrap();
        let validator = ToolSchemaValidator::compile(&original, ToolSchemaLimits::default()).unwrap();
        assert!(validator.validate(&json!({"operation":"test_draft","name":"example","revision":"r1"})).is_err());
        for staged in [false, true] {
            let mut definition = definition_for_modes(staged, true);
            short_revision_schema(&mut definition.input_schema);
            let presented = local_ai_core::tool_interface::with_thinking_metadata(&[definition]).unwrap();
            let native = local_ai_core::tool_interface::without_thinking_metadata_definitions(&presented).unwrap();
            let validator = ToolSchemaValidator::compile(&native[0].input_schema, ToolSchemaLimits::default()).unwrap();
            let grouped = local_ai_core::tool_interface::project(&native).unwrap();
            let numbered = local_ai_core::tool_numbered::project(&grouped).unwrap().remove(0);
            ToolSchemaValidator::compile(&local_ai_core::tool_numbered::wire_schema(&numbered.input_schema), ToolSchemaLimits::default()).unwrap();
            for revision in ["r1".into(), "rA".into(), Sha256Digest::hash(b"draft").to_string(), "A".repeat(64)] {
                for operation in ["update", "test_draft", "upload"] {
                    let mut args = json!({"operation":operation,"name":"example","revision":revision});
                    if operation == "update" { args["start_line"] = json!(1); args["end_line"] = json!(2); args["replacement"] = json!("text"); }
                    validator.validate(&args).unwrap();
                    let call = ToolCallProposal { call_id: MessageId::new(), name: TOOL.into(), arguments: args };
                    let encoded = local_ai_core::tool_numbered::encode(&numbered, &call).unwrap();
                    assert_eq!(local_ai_core::tool_numbered::decode(&numbered, &encoded).unwrap(), call);
                }
            }
            for bad in ["r0", "r01", "r-1", "rfoo", "latest", "r"] {
                assert!(validator.validate(&json!({"operation":"test_draft","name":"example","revision":bad})).is_err());
            }
        }
    }

    #[test]
    fn first_call_skill_load_accepts_action_with_the_actual_skill_definition() {
        use local_ai_core::{MessageId, ToolCallProposal, tool_interface::decode_call};
        let raw = ToolCallProposal {call_id: MessageId::new(), name: "skill".into(),
            arguments: json!({"action":"load","name":"grounded-research"})};
        for staged in [false, true] {
            let tool = definition_for_staged(staged);
            let bound = decode_call(&tool, &raw).unwrap();
            let request: SkillRequest = serde_json::from_value(bound.arguments).unwrap();
            assert!(matches!(request, SkillRequest::Load { name, version: None, .. } if name == "grounded-research"));
        }
    }

    #[test]
    fn both_skill_modes_compile_raw_and_numbered_in_the_actual_model_validator() {
        use local_ai_core::{ToolSchemaLimits,ToolSchemaValidator,ToolCallProposal};
        for staged in [false,true] {
            let definition=definition_for_staged(staged);
            if !staged {
                let retained:Value=serde_json::from_str(include_str!("fixtures/skill-r215-original-schema.json")).unwrap();
                let presented=local_ai_core::tool_interface::with_thinking_metadata(&[definition.clone()]).unwrap().remove(0);
                let mut retained_definition=definition.clone();
                retained_definition.input_schema=retained;
                let old_native=local_ai_core::tool_interface::without_thinking_metadata_definitions(&[retained_definition]).unwrap();
                let new_native=local_ai_core::tool_interface::without_thinking_metadata_definitions(&[presented]).unwrap();
                let mut compatible = definition.input_schema.clone();
                let old_branches = old_native[0].input_schema["oneOf"].as_array().unwrap();
                for branch in compatible["oneOf"].as_array_mut().unwrap() {
                    let operation = branch["properties"]["operation"]["const"].clone();
                    if operation == "read_resource" {
                        branch["properties"].as_object_mut().unwrap().remove("version");
                    } else if operation == "load" {
                        let old_load = old_branches.iter().find(|b| b["properties"]["operation"]["const"] == "load").unwrap();
                        branch["properties"]["version"]["description"] = old_load["properties"]["version"]["description"].clone();
                    }
                }
                assert_eq!(old_native[0].input_schema, compatible, "Unrelated legacy skill schema changed");
                assert_eq!(new_native[0].input_schema,definition.input_schema,"Current metadata changed the native skill contract");
            }
            let validator=ToolSchemaValidator::compile(&definition.input_schema,ToolSchemaLimits::default()).unwrap();
            let projected=local_ai_core::tool_numbered::project(&[definition]).unwrap().remove(0);
            let wire=local_ai_core::tool_numbered::wire_schema(&projected.input_schema);
            ToolSchemaValidator::compile(&wire,ToolSchemaLimits::default()).unwrap();
            let mut cases=vec![json!({"operation":"load","name":"platform-repair"}),json!({"operation":"status"}),
                json!({"operation":"read_resource","name":"platform-repair","path":"SKILL.md"}),
                json!({"operation":"read_resource","name":"platform-repair","path":"SKILL.md","version":"2"})];
            if staged {cases.extend([json!({"operation":"load","name":"platform-repair","stage":1,"step":1}),json!({"operation":"finish","name":"platform-repair","stage":1,"step":1,"ids":[2],"status":"completed"})]);}
            for args in cases {
                validator.validate(&args).unwrap();
                let call=ToolCallProposal{call_id:MessageId::new(),name:TOOL.into(),arguments:args};
                let raw=local_ai_core::tool_numbered::encode(&projected,&call).unwrap();
                assert_eq!(local_ai_core::tool_numbered::decode(&projected,&raw).unwrap(),call);
            }
            if staged {
                for args in [json!({"operation":"load","name":"x","stage":0}),json!({"operation":"load","name":"x","step":17}),json!({"operation":"finish","name":"x","ids":[1]})] {assert!(validator.validate(&args).is_err());}
            }
        }
    }
    #[test]
    fn desktop_skill_builder_compiles_in_the_exact_token_counter_schema() {
        use local_ai_core::{ToolSchemaLimits, ToolSchemaValidator};
        let revision = Sha256Digest::hash(b"draft");
        for staged in [false, true] {
            let raw = definition_for_modes(staged, true);
            let presented = local_ai_core::tool_interface::with_thinking_metadata(&[raw]).unwrap();
            let native = local_ai_core::tool_interface::without_thinking_metadata_definitions(&presented).unwrap();
            let validator = ToolSchemaValidator::compile(&native[0].input_schema, ToolSchemaLimits::default()).unwrap();
            for args in [
                json!({"operation":"create","name":"example","purpose":"Verify totals"}),
                json!({"operation":"read_draft","name":"example","start_line":1}),
                json!({"operation":"update","name":"example","revision":revision,"start_line":1,"end_line":2,"replacement":"text"}),
                json!({"operation":"test_draft","name":"example","revision":revision}),
                json!({"operation":"upload","name":"example","revision":revision}),
            ] {
                validator.validate(&args).unwrap_or_else(|error| panic!("{args}: {error}"));
                serde_json::from_value::<SkillRequest>(args).unwrap();
            }
        }
    }

    #[test]
    fn every_skill_operation_compiles_and_roundtrips_through_live_schema_projection() {
        use local_ai_core::{ToolCallProposal, ToolSchemaLimits, ToolSchemaValidator};
        let native = definition();
        let validator =
            ToolSchemaValidator::compile(&native.input_schema, ToolSchemaLimits::default())
                .unwrap();
        let grouped = local_ai_core::tool_interface::project(&[native]).unwrap();
        let numbered = local_ai_core::tool_numbered::project(&grouped)
            .unwrap()
            .remove(0);
        for args in [
            json!({"operation":"search","query":"debug","limit":6}),
            json!({"operation":"load","name":"debugging","version":"1"}),
            json!({"operation":"read_resource","name":"debugging","path":"references/check.md","byte_start":0}),
            json!({"operation":"status"}),
            json!({"operation":"unload","name":"debugging"}),
        ] {
            validator.validate(&args).unwrap();
            serde_json::from_value::<SkillRequest>(args.clone()).unwrap();
            let call = ToolCallProposal {
                call_id: MessageId::new(),
                name: TOOL.into(),
                arguments: args,
            };
            let wire = local_ai_core::tool_numbered::encode(&numbered, &call).unwrap();
            assert_eq!(
                local_ai_core::tool_numbered::decode(&numbered, &wire).unwrap(),
                call
            );
        }
        assert!(
            validator
                .validate(&json!({"operation":"search","query":"debug","limit":-1}))
                .is_err()
        );
        assert!(
            validator
                .validate(&json!({"operation":"status","unexpected":true}))
                .is_err()
        );
    }
    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    #[cfg(windows)]
    #[test]
    fn junction_resource_is_rejected_without_changing_active_state() {
        use std::os::windows::process::CommandExt;
        let f = fixture();
        let (before, digest) = activate(&f);
        let references = f.root.path().join("library").join("debugging").join("references");
        let outside = f.root.path().join("outside-references");
        fs::rename(&references, &outside).unwrap();
        let output = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"]).arg(&references).arg(&outside)
            .creation_flags(0x0800_0000).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        // A fresh scope must read package resources, even if their bytes would
        // match. A junction cannot grant access outside the retained package.
        assert!(f.store.activate(&f.evidence, SkillScope {
            task_id: TaskId::new(), ..f.scope
        }, &f.catalog, &f.catalog.library.packages[0], MessageId::new(), 2).is_err());
        let (after, retained) = f.store.load(&f.evidence, f.scope).unwrap().unwrap();
        assert_eq!(digest, retained);
        assert_eq!(before.revision, after.revision);
        fs::remove_dir(references).unwrap();
    }

    struct Fixture {
        root: tempfile::TempDir,
        catalog: SkillCatalog,
        evidence: EvidenceStore,
        store: SkillStore,
        scope: SkillScope,
    }
    fn fixture() -> Fixture {
        let root = tempfile::tempdir().unwrap();
        let library = root.path().join("library");
        fs::create_dir_all(library.join("debugging/references")).unwrap();
        let body=b"---\nname: debugging\ndescription: Diagnose and verify defects.\n---\nReproduce the defect, inspect evidence, repair, and verify.\n";
        let reference = "Check the current version. \u{1f9ea}\n";
        fs::write(library.join("debugging/SKILL.md"), body).unwrap();
        fs::write(library.join("debugging/references/check.md"), reference).unwrap();
        let package = SkillPackage {
            name: "debugging".into(),
            version: "1".into(),
            description: "Diagnose and verify defects".into(),
            directory: "debugging".into(),
            instructions_sha256: Sha256Digest::hash(body),
            resources: vec![SkillResource {
                path: "references/check.md".into(),
                sha256: Sha256Digest::hash(reference.as_bytes()),
                bytes: reference.len() as u64,
            }],
            checklist: vec![
                "Reproduce the observed defect".into(),
                "Verify the changed behavior".into(),
            ],
            tool_routes: vec!["inspect".into(), "run".into()],
            source: "local qualification fixture".into(),
            license: "test".into(),
            workflow: None,
        };
        fs::write(
            library.join("catalog.json"),
            serde_json::to_vec(&SkillLibrary {
                version: 1,
                packages: vec![package],
            })
            .unwrap(),
        )
        .unwrap();
        let catalog = SkillCatalog::open(&library).unwrap();
        let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
        let store = SkillStore::open(&root.path().join("skills")).unwrap();
        let scope = SkillScope {
            task_id: TaskId::new(),
            workbench_id: WorkbenchId::new(),
        };
        Fixture {
            root,
            catalog,
            evidence,
            store,
            scope,
        }
    }
    fn activate(f: &Fixture) -> (SkillState, Sha256Digest) {
        f.store
            .activate(
                &f.evidence,
                f.scope,
                &f.catalog,
                &f.catalog.library.packages[0],
                MessageId::new(),
                1,
            )
            .unwrap()
    }
    #[test]
    fn common_skill_schema_only_exposes_five_operations_and_no_builder_definitions() {
        for staged in [false, true] {
            let tool = definition_for_selection(staged, true, SchemaSelection::default());
            assert_eq!(tool.input_schema["properties"]["operation"]["enum"],
                json!(["search", "load", "read_resource", "status", "unload"]));
            assert_eq!(tool.input_schema["oneOf"].as_array().unwrap().len(), 5);
            assert!(tool.input_schema.get("$defs").is_none());
            let validator = local_ai_core::ToolSchemaValidator::compile(
                &tool.input_schema, local_ai_core::ToolSchemaLimits::default()).unwrap();
            validator.validate(&json!({"operation":"search","query":"team manager"})).unwrap();
            assert!(validator.validate(&json!({"operation":"create","name":"test","purpose":"test"})).is_err());
            assert!(validator.validate(&json!({"operation":"finish","name":"test"})).is_err());
        }
    }

    #[test]
    fn specialized_skill_schemas_compile_and_roundtrip_without_unrelated_operations() {
        use local_ai_core::{ToolCallProposal, ToolSchemaLimits, ToolSchemaValidator};
        let cases = [
            (SchemaSelection { builder: true, ..Default::default() },
                json!({"operation":"create","name":"example","purpose":"verify totals"})),
            (SchemaSelection { workflow: true, ..Default::default() },
                json!({"operation":"finish","name":"example","ids":[2],"status":"completed"})),
        ];
        for (selection, args) in cases {
            let tool = definition_for_selection(true, true, selection);
            ToolSchemaValidator::compile(&tool.input_schema, ToolSchemaLimits::default()).unwrap()
                .validate(&args).unwrap();
            let projected = local_ai_core::tool_interface::project(&[tool]).unwrap();
            let numbered = local_ai_core::tool_numbered::project(&projected).unwrap().remove(0);
            let call = ToolCallProposal { call_id: MessageId::new(), name: TOOL.into(), arguments: args };
            let wire = local_ai_core::tool_numbered::encode(&numbered, &call).unwrap();
            assert_eq!(local_ai_core::tool_numbered::decode(&numbered, &wire).unwrap(), call);
            let schema = definition_for_selection(true, true, selection).input_schema;
            assert_eq!(schema["properties"]["operation"]["enum"].as_array().unwrap().contains(&json!("create")), selection.builder);
            assert_eq!(schema["properties"]["operation"]["enum"].as_array().unwrap().contains(&json!("finish")), selection.workflow);
            assert!(!schema["properties"]["operation"]["enum"].as_array().unwrap().contains(&json!("invoke")));
        }
    }

    #[test]
    fn restored_active_skill_selects_schema_and_unload_removes_it_without_cross_chat_leakage() {
        let _scope = SchemaScope::enter();
        let mut f = fixture();
        f.catalog.library.packages[0].name = "skill-builder".into();
        activate(&f);
        let reopened = SkillStore::open(&f.root.path().join("skills")).unwrap();
        let (state, _) = reopened.load(&f.evidence, f.scope).unwrap().unwrap();
        select_schema(Some(&state));
        assert!(schema_selection().builder);
        {
            let _other_chat = SchemaScope::enter();
            assert!(!schema_selection().builder);
        }
        assert!(schema_selection().builder);
        std::thread::spawn(|| assert!(!schema_selection().builder)).join().unwrap();
        let captured = crate::skill_runtime_binding::CapturedScope::capture();
        assert!(std::thread::spawn(move || captured.run(|| schema_selection().builder)).join().unwrap());
        reopened.unload(&f.evidence, f.scope, "skill-builder", MessageId::new(), 2).unwrap();
        let (state, _) = reopened.load(&f.evidence, f.scope).unwrap().unwrap();
        select_schema(Some(&state));
        assert!(!schema_selection().builder);
    }
    #[test]
    fn selected_skill_and_resources_survive_library_removal_and_restart() {
        let f = fixture();
        let (selected, _) = activate(&f);
        fs::remove_dir_all(f.root.path().join("library")).unwrap();
        let reopened = SkillStore::open(&f.root.path().join("skills")).unwrap();
        let (state, _) = reopened.load(&f.evidence, f.scope).unwrap().unwrap();
        assert_eq!(state.active, selected.active);
        assert!(
            instructions(&f.evidence, &state.active[0])
                .unwrap()
                .contains("Reproduce the defect")
        );
        assert!(
            resource(&f.evidence, &state.active[0], "references/check.md", 0).unwrap()["text"]
                .as_str()
                .unwrap()
                .contains('\u{1f9ea}')
        );
        let inventory = resource_inventory(&state.active[0]);
        assert_eq!(inventory["resource_count"], 1);
        assert_eq!(inventory["resources"][0]["path"], "references/check.md");
        assert_eq!(inventory["directories"]["references"]["status"], "included");
        assert_eq!(inventory["directories"]["scripts"]["status"], "not_included");
        assert_eq!(
            resource(&f.evidence, &state.active[0], "SKILL.md", 0).unwrap()["text"],
            instructions(&f.evidence, &state.active[0]).unwrap(),
        );
    }
    #[test]
    fn instruction_only_skill_lists_absent_resources_and_reads_retained_entrypoint() {
        let mut f = fixture();
        f.catalog.library.packages[0].resources.clear();
        let (state, _) = activate(&f);
        let active = &state.active[0];
        let inventory = resource_inventory(active);
        assert_eq!(inventory["entrypoint"]["path"], "SKILL.md");
        assert_eq!(inventory["entrypoint"]["bytes"], active.instructions_bytes);
        assert_eq!(inventory["resource_count"], 0);
        assert_eq!(inventory["resources"], json!([]));
        for folder in ["references", "scripts", "assets"] {
            assert_eq!(inventory["directories"][folder]["status"], "not_included");
            assert_eq!(inventory["directories"][folder]["file_count"], 0);
        }
        let summary = active_summary(Some(&state));
        assert_eq!(summary["active"][0]["resources"], inventory["resources"]);
        assert_eq!(summary["active"][0]["entrypoint"], inventory["entrypoint"]);
        let missing = missing_resource(active, "notes");
        assert_eq!(missing["status"], "failed");
        assert_eq!(missing["error_code"], "skill_resource_not_found");
        assert_eq!(missing["inventory"], inventory);
        assert!(missing["instruction"].as_str().unwrap().contains("empty resources"));
        fs::remove_dir_all(f.root.path().join("library")).unwrap();
        let retained = resource(&f.evidence, active, "SKILL.md", 0).unwrap();
        assert_eq!(retained["text"], instructions(&f.evidence, active).unwrap());
        assert_eq!(retained["sha256"], json!(active.package.instructions_sha256));
        assert!(resource(&f.evidence, active, "notes", 0).is_err());
    }
    #[test]
    fn resource_inventory_preserves_exact_files_and_selected_version() {
        let mut f = fixture();
        for (path, body) in [
            ("scripts/check.py", b"raise RuntimeError('not executed')\n".as_slice()),
            ("guide.md", b"Additional package reference.\n".as_slice()),
        ] {
            let target = f.catalog.root.join("debugging").join(path);
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            fs::write(target, body).unwrap();
            f.catalog.library.packages[0].resources.push(SkillResource {
                path:path.into(), sha256:Sha256Digest::hash(body), bytes:body.len() as u64,
            });
        }
        let (state, _) = activate(&f);
        let active = &state.active[0];
        let inventory = resource_inventory(active);
        assert_eq!(inventory["resource_count"], 3);
        assert_eq!(inventory["directories"]["references"]["file_count"], 1);
        assert_eq!(inventory["directories"]["scripts"]["file_count"], 1);
        assert_eq!(inventory["directories"]["assets"]["status"], "not_included");
        assert_eq!(inventory["resources"], json!(active.package.resources));
        let missing = missing_resource(active, "references/citation-standards.md");
        assert_eq!(missing["inventory"]["resources"], inventory["resources"]);
        assert_eq!(missing["version"], active.package.version);
        assert_eq!(missing_resource(active, &"x".repeat(4096))["requested_path"]
            .as_str().unwrap().len(), 1024);
        // Changing a live library cannot silently replace the selected version's inventory.
        f.catalog.library.packages[0].resources.clear();
        assert_eq!(resource_inventory(active), inventory);
    }
    #[test]
    fn required_operation_is_visible_and_all_skill_operations_keep_their_contracts() {
        let tool=definition();
        assert_eq!(tool.input_schema["required"],json!(["operation"]));
        let native=local_ai_core::tool_interface::with_thinking_metadata(&[tool]).unwrap().remove(0);
        let numbered=local_ai_core::tool_numbered::project(std::slice::from_ref(&native)).unwrap().remove(0);
        let mapping=local_ai_core::tool_numbered::mapping(&numbered).unwrap();
        assert_eq!(mapping.iter().find(|(_,name)|name=="operation").unwrap().0,"1");
        assert!(numbered.input_schema["required"].as_array().unwrap().contains(&json!("1")));
        let validator=local_ai_core::ToolSchemaValidator::compile(&native.input_schema,local_ai_core::ToolSchemaLimits::default()).unwrap();
        for args in [json!({"operation":"search","query":"research"}),json!({"operation":"load","name":"grounded-research"}),json!({"operation":"read_resource","name":"grounded-research","path":"SKILL.md"}),json!({"operation":"status"}),json!({"operation":"unload","name":"grounded-research"})] {
            validator.validate(&args).unwrap();
            let call=local_ai_core::ToolCallProposal{call_id:MessageId::new(),name:TOOL.into(),arguments:args};
            let encoded=local_ai_core::tool_numbered::encode(&numbered,&call).unwrap();
            assert_eq!(local_ai_core::tool_numbered::decode(&numbered,&encoded).unwrap(),call);
        }
        for args in [json!({"limit":3,"byte_start":1}),json!({"operation":"load","name":"grounded-research","limit":6,"byte_start":6})] {
            assert!(validator.validate(&args).is_err());
        }
        for branch in native.input_schema["oneOf"].as_array().unwrap(){
            for field in ["limit","byte_start"]{assert!(branch["properties"][field].get("default").is_none());}
        }
    }
    #[test]
    fn captured_r187_skill_calls_retain_original_numbers_and_get_specific_feedback() {
        let retained:ToolDefinition=serde_json::from_str(include_str!("fixtures/skill-r187-numbered.json")).unwrap();
        let mapping=local_ai_core::tool_numbered::mapping(&retained).unwrap();
        assert_eq!(mapping.iter().find(|(_,name)|name=="operation").unwrap().0,"4");
        for (args,expected) in [(json!({"1":1,"2":3}),"Missing required operation"),(json!({"1":6,"2":6,"3":"grounded-research","4":"load"}),"unsupported fields [byte_start, limit]")] {
            let call=local_ai_core::ToolCallProposal{call_id:MessageId::new(),name:TOOL.into(),arguments:args};
            let original=call.clone();
            let error=local_ai_core::tool_numbered::decode(&retained,&call).unwrap_err();
            assert!(error.contains(expected),"{error}");assert!(error.contains("4=operation"),"{error}");
            assert_eq!(call,original,"Rejected requests must not be silently edited");
        }
        let corrected=local_ai_core::ToolCallProposal{call_id:MessageId::new(),name:TOOL.into(),arguments:json!({"3":"grounded-research","4":"load"})};
        let decoded=local_ai_core::tool_numbered::decode(&retained,&corrected).unwrap();
        assert_eq!(decoded.arguments,json!({"name":"grounded-research","operation":"load"}));
    }

    #[test]
    fn repeated_load_reports_existing_selection_without_rewriting_state() {
        let f=fixture();let package=f.catalog.find("debugging",Some("1")).unwrap();
        let (first,sha,changed)=f.store.activate_with_status(&f.evidence,f.scope,&f.catalog,package,MessageId::new(),1).unwrap();
        assert!(changed);
        let (second,same_sha,changed)=f.store.activate_with_status(&f.evidence,f.scope,&f.catalog,package,MessageId::new(),2).unwrap();
        assert!(!changed);assert_eq!(sha,same_sha);assert_eq!(first.revision,second.revision);
        assert_eq!(first.call_id,second.call_id);assert_eq!(first.occurred_at_ms,second.occurred_at_ms);
    }

    #[test]
    fn replayed_activation_keeps_the_same_revision_and_receipt() {
        let f = fixture();
        let first = activate(&f);
        let second = activate(&f);
        assert_eq!(first.1, second.1);
        assert_eq!(second.0.revision, 1);
        assert_eq!(second.0.call_id,first.0.call_id);
        let summary=active_summary(Some(&second.0));
        assert!(summary["instructions_delivery"].as_str().unwrap().contains("another load is unnecessary"));
        f.store
            .unload(&f.evidence, f.scope, "debugging", MessageId::new(), 2)
            .unwrap();
        let state = f.store.load(&f.evidence, f.scope).unwrap().unwrap().0;
        assert!(state.active.is_empty());
        assert_eq!(state.revision, 2);
        assert_eq!(state.previous_sha256, Some(first.1));
    }
    #[test]
    fn combined_instruction_bound_preserves_the_previous_active_version() {
        let mut f = fixture();
        let body = vec![b'x'; 20 * 1024];
        let mut first = f.catalog.library.packages[0].clone();
        first.instructions_sha256 = Sha256Digest::hash(&body);
        fs::write(
            f.catalog.root.join(&first.directory).join("SKILL.md"),
            &body,
        )
        .unwrap();
        let mut second = first.clone();
        second.name = "other-debugging".into();
        f.catalog.library.packages = vec![first.clone(), second.clone()];
        let saved = f
            .store
            .activate(
                &f.evidence,
                f.scope,
                &f.catalog,
                &first,
                MessageId::new(),
                1,
            )
            .unwrap();
        assert!(
            f.store
                .activate(
                    &f.evidence,
                    f.scope,
                    &f.catalog,
                    &second,
                    MessageId::new(),
                    2
                )
                .is_err()
        );
        assert_eq!(
            f.store.load(&f.evidence, f.scope).unwrap().unwrap().1,
            saved.1
        );
    }
    #[test]
    fn altered_instruction_bytes_are_rejected_without_activating() {
        let f = fixture();
        fs::write(
            f.root.path().join("library/debugging/SKILL.md"),
            "Unverified replacement",
        )
        .unwrap();
        assert!(
            f.store
                .activate(
                    &f.evidence,
                    f.scope,
                    &f.catalog,
                    &f.catalog.library.packages[0],
                    MessageId::new(),
                    1
                )
                .is_err()
        );
        assert!(f.store.load(&f.evidence, f.scope).unwrap().is_none());
    }
    #[test]
    #[cfg(unix)]
    fn symlinked_resources_cannot_escape_the_skill_directory() {
        let f = fixture();
        let path = f.root.path().join("library/debugging/references/check.md");
        let bytes = fs::read(&path).unwrap();
        fs::write(f.root.path().join("foreign.txt"), bytes).unwrap();
        fs::remove_file(&path).unwrap();
        symlink(f.root.path().join("foreign.txt"), path).unwrap();
        assert!(
            f.store
                .activate(
                    &f.evidence,
                    f.scope,
                    &f.catalog,
                    &f.catalog.library.packages[0],
                    MessageId::new(),
                    1
                )
                .is_err()
        );
        assert!(f.store.load(&f.evidence, f.scope).unwrap().is_none());
    }
    #[test]
    fn task_and_workbench_bindings_prevent_state_reuse() {
        let f = fixture();
        activate(&f);
        let other = SkillScope {
            task_id: TaskId::new(),
            ..f.scope
        };
        assert!(f.store.load(&f.evidence, other).unwrap().is_none());
        let wrong = SkillScope {
            workbench_id: WorkbenchId::new(),
            ..f.scope
        };
        assert!(f.store.load(&f.evidence, wrong).is_err());
    }
    #[test]
    fn uses_newest_catalog_entry_or_exact_requested_version() {
        let mut f = fixture();
        let mut next = f.catalog.library.packages[0].clone();
        next.version = "2".into();
        f.catalog.library.packages.push(next);
        assert_eq!(f.catalog.find("debugging", None).unwrap().version, "2");
        assert_eq!(f.catalog.find("debugging", Some("1")).unwrap().version, "1");
        assert!(f.catalog.find("debugging", Some("unknown")).is_err());
        assert_eq!(
            f.catalog.search("defects", 1)["skills"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }
    #[test]
    fn traversal_is_rejected_before_reading_package_files() {
        for path in ["../foreign", "/absolute", "a/../b", "a//b", "a\\b", "."] {
            assert!(relative(path).is_err(), "{path}");
        }
    }
    #[test]
    fn evidence_corruption_and_invalid_resource_offsets_are_reported() {
        let f = fixture();
        let (state, _) = activate(&f);
        let a = &state.active[0];
        let r = &a.package.resources[0];
        let bytes = f
            .evidence
            .read_verified(r.sha256, r.bytes, RESOURCE_LIMIT)
            .unwrap();
        let emoji = String::from_utf8(bytes).unwrap().find('\u{1f9ea}').unwrap();
        assert!(resource(&f.evidence, a, &r.path, emoji + 1).is_err());
        fs::write(
            f.evidence.object_path(a.package.instructions_sha256),
            "corrupted",
        )
        .unwrap();
        assert!(instructions(&f.evidence, a).is_err());
        assert!(resource(&f.evidence, a, "SKILL.md", 0).is_err());
    }
}
