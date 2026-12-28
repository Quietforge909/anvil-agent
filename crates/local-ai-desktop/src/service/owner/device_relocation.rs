//! Destination custody for explicit selected device copies. Original core and
//! evidence bytes are retained; importing never launches or replays a command.
use super::{
    OwnerApi,
    devices::bundle::{PortableBundleManifest, payload_path},
};
use crate::owner_ui_registry::{ChatRecord, ChatTarget, NewChat, NewProject, SelectTarget};
use local_ai_host::private_fs;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    path::{Component, Path, PathBuf},
};

#[path = "device_relocation/import_progress.rs"]
mod import_progress;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
pub(in crate::service) const RELOCATION_FILE: &str = "device-relocation.json";
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeviceRelocation {
    pub version: u16,
    pub transfer_id: String,
    pub manifest_sha256: local_ai_core::Sha256Digest,
    pub source_state_root: PathBuf,
    pub owner_key: PathBuf,
    pub authentication: local_ai_core::Sha256Digest,
    pub source_chat: ChatRecord,
    pub destination_chat: ChatRecord,
    pub destination_state_root: PathBuf,
    pub imported_at_ms: i64,
    pub destination_grant_id: local_ai_core::WorkspaceGrantId,
    pub mode: String,
}
impl DeviceRelocation {
    pub(crate) fn authorizes_host_alias(
        &self,
        current_host: &str,
        historical_host: &str,
        conversation: local_ai_core::ConversationId,
    ) -> bool {
        self.destination_chat.host_id == current_host
            && self.source_chat.host_id == historical_host
            && self.destination_chat.conversation_id == conversation
            && self.source_chat.conversation_id == conversation
    }
    pub(crate) fn source_chat_root(&self) -> PathBuf {
        self.source_state_root
            .join("tool-runtime/chats")
            .join(self.source_chat.conversation_id.to_string())
    }

    pub(crate) fn publish(&mut self, chat_root: &Path) -> Result<()> {
        self.authentication = authentication(self)?;
        write_new(&chat_root.join(RELOCATION_FILE), &serde_json::to_vec(self)?)
    }
}
fn authentication(record: &DeviceRelocation) -> Result<local_ai_core::Sha256Digest> {
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;
    if !local_ai_host::private_fs::is_owner_private(&record.owner_key)? {
        return Err("Destination owner credential is not private".into());
    }
    let metadata = fs::symlink_metadata(&record.owner_key)?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() < 32
        || metadata.len() > 4096
    {
        return Err("Invalid destination owner credential".into());
    }
    let mut unsigned = record.clone();
    unsigned.authentication = local_ai_core::Sha256Digest::from_bytes([0; 32]);
    let mut mac =
        Hmac::<Sha256>::new_from_slice(&fs::read(&record.owner_key)?).map_err(io::Error::other)?;
    mac.update(b"local-ai.owner-selected-device-import.v1\0");
    mac.update(&serde_json::to_vec(&unsigned)?);
    Ok(local_ai_core::Sha256Digest::from_bytes(
        mac.finalize().into_bytes().into(),
    ))
}
pub(crate) fn read_device_relocation(
    chat_root: &Path,
    state_root: &Path,
) -> io::Result<Option<DeviceRelocation>> {
    let path = chat_root.join(RELOCATION_FILE);
    if !path.try_exists()? {
        return Ok(None);
    }
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > 1024 * 1024
        || !private_fs::is_owner_private(&path)?
    {
        return Err(io::Error::other("Invalid imported chat custody"));
    }
    let record: DeviceRelocation = serde_json::from_slice(&fs::read(path)?)?;
    if record.version != 1
        || record.owner_key != state_root.join("device-import-authority.key")
        || record.destination_state_root != state_root
        || chat_root
            != state_root
                .join("tool-runtime/chats")
                .join(record.destination_chat.conversation_id.to_string())
        || record.authentication
            != authentication(&record).map_err(|e| io::Error::other(e.to_string()))?
    {
        return Err(io::Error::other(
            "Imported chat authorization does not match this destination",
        ));
    }
    Ok(Some(record))
}
fn safe_relative(value: &str) -> Result<PathBuf> {
    if value.is_empty() || value.contains('\\') || value.contains(':') || value.contains('\0') {
        return Err("Invalid selected bundle path".into());
    }
    let path = Path::new(value);
    if path
        .components()
        .any(|p| !matches!(p, Component::Normal(_)))
    {
        return Err("Invalid selected bundle path".into());
    }
    Ok(path.into())
}
fn ensure_directory(path: &Path) -> Result<()> {
    if path.exists() {
        if fs::symlink_metadata(path)?.file_type().is_symlink() || !path.is_dir() {
            return Err("Destination directory changed".into());
        }
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        ensure_directory(parent)?;
    }
    private_fs::create_directory(path)?;
    Ok(())
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_directory(parent)?;
    }
    let mut file = private_fs::create_file(path, false)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
impl OwnerApi {
    pub(in crate::service) fn device_import_relocation(
        &self,
        manifest: &PortableBundleManifest,
        stage: &Path,
        destination: &Path,
    ) -> Result<Value> {
        // Validate every collision and file mapping before creating anything.
        if manifest.version != 1 || !destination.is_absolute() {
            return Err("Choose an unused absolute destination folder".into());
        }
        let destination_path = destination
            .parent()
            .ok_or("Choose a destination inside an existing folder")?
            .canonicalize()?
            .join(
                destination
                    .file_name()
                    .ok_or("Choose a named destination folder")?,
            );
        let destination = destination_path.as_path();
        let manifest_sha256 = local_ai_core::Sha256Digest::hash(&serde_json::to_vec(manifest)?);
        let progress_path =
            import_progress::ImportProgress::path(&self.control_root, &manifest.id)?;
        let resuming = progress_path.try_exists()?;
        if destination.exists() && !resuming {
            return Err(
                "Destination already exists and is not owned by this exact transfer".into(),
            );
        }
        let mut registry = self
            .registry
            .lock()
            .map_err(|_| io::Error::other("Owner metadata unavailable"))?;
        if let Some(project) = &manifest.project {
            if let Ok(existing) = registry.project(&project.id) {
                if !resuming
                    || existing.host_id != self.host_id
                    || existing.root != destination
                    || existing.source_project_id != project.source_project_id
                {
                    return Err("This project identity already exists on the destination".into());
                }
            }
        }
        let mut roots = BTreeMap::new();
        for portable in &manifest.chats {
            let chat = &portable.record;
            if let Ok(existing) = registry.chat(&chat.id) {
                if !resuming
                    || existing.host_id != self.host_id
                    || existing.agent_id != chat.agent_id
                    || existing.conversation_id != chat.conversation_id
                    || existing.target.root() != destination
                {
                    return Err("This chat identity already exists on the destination".into());
                }
            }
            let root = self
                .platform_root
                .join("tool-runtime/chats")
                .join(chat.conversation_id.to_string());
            if root.exists() && !resuming {
                return Err(
                    "Retained destination chat data already exists; it was not overwritten".into(),
                );
            }
            roots.insert(chat.id.clone(), root);
            if let ChatTarget::Project { project_id, .. } = &chat.target {
                if manifest
                    .project
                    .as_ref()
                    .is_none_or(|p| &p.id != project_id)
                {
                    return Err(
                        "Include the selected chat project when relocating its execution state"
                            .into(),
                    );
                }
            }
        }
        let owner_key = self.platform_root.join("device-import-authority.key");
        if !owner_key.try_exists()? {
            let mut bytes = Vec::with_capacity(32);
            bytes.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
            bytes.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
            write_new(&owner_key, &bytes)?;
        }
        let progress = import_progress::ImportProgress::open(
            &self.control_root,
            &manifest.id,
            &json!({"version":1,"transfer":manifest.id,"manifest_sha256":manifest_sha256,"destination":destination,"host":self.host_id,"state_root":self.platform_root}),
            &owner_key,
        )?;
        if let Some(result) = progress.result()? {
            return Ok(result);
        }
        let mut plan = Vec::new();
        let mut targets = std::collections::BTreeSet::new();
        for file in &manifest.files {
            safe_relative(&file.path)?;
            let target = if let Some(path) = file.path.strip_prefix("project/") {
                if manifest.project.is_none() {
                    return Err("Project file has no selected project".into());
                }
                destination.join(safe_relative(path)?)
            } else if let Some(path) = file.path.strip_prefix("chats/") {
                let (chat, path) = path.split_once('/').ok_or("Invalid selected chat file")?;
                roots
                    .get(chat)
                    .ok_or("File names an unselected chat")?
                    .join(safe_relative(path)?)
            } else {
                return Err("Unknown selected bundle file category".into());
            };
            if !targets.insert(target.clone()) {
                return Err("Duplicate selected destination file".into());
            }
            let source = payload_path(stage, file);
            let metadata = fs::symlink_metadata(&source)?;
            if !metadata.is_file()
                || metadata.file_type().is_symlink()
                || metadata.len() != file.bytes
            {
                return Err("Selected payload is incomplete".into());
            }
            plan.push((file, source, target));
        }
        ensure_directory(destination)?;
        for root in roots.values() {
            ensure_directory(root)?;
        }
        for (file, source, target) in plan {
            progress.copy(file, &source, &target)?;
        }
        let project = manifest
            .project
            .as_ref()
            .map(|p| {
                registry.create_project(NewProject {
                    id: p.id.clone(),
                    host_id: self.host_id.clone(),
                    name: p.name.clone(),
                    root: destination.into(),
                    source_project_id: Some(p.source_project_id),
                })
            })
            .transpose()?;
        let mut imported = Vec::new();
        for portable in &manifest.chats {
            let source = &portable.record;
            let target = match &source.target {
                ChatTarget::Project { .. } => SelectTarget::Project(
                    project
                        .as_ref()
                        .ok_or("Missing selected project")?
                        .id
                        .clone(),
                ),
                ChatTarget::General { index_id, .. } => SelectTarget::ExistingGeneral {
                    working_directory: destination.into(),
                    index_id: *index_id,
                },
            };
            let mut chat = registry.create_chat(NewChat {
                id: source.id.clone(),
                name: source.name.clone(),
                host_id: self.host_id.clone(),
                agent_id: source.agent_id.clone(),
                target,
                conversation_id: Some(source.conversation_id),
                model: source.model.clone(),
                created_ms: source.created_ms,
            })?;
            if let Some(binding) = &source.core_binding {
                if chat.core_binding.is_none() {
                    chat = registry.bind_existing_core(&chat.id, chat.revision, binding.clone())?;
                } else if chat.core_binding.as_ref() != Some(binding) {
                    return Err("Destination Core changed after partial import; retained work was preserved".into());
                }
            }
            if source.preferences.is_some() && chat.preferences != source.preferences {
                if chat.preferences.is_some() {
                    return Err("Destination owner choices changed after partial import; they were preserved".into());
                }
                chat = registry.set_chat_preferences(
                    &chat.id,
                    chat.revision,
                    source.preferences.clone(),
                )?;
            }
            let root = roots.get(&source.id).ok_or("Missing selected chat root")?;
            let existing_relocation = read_device_relocation(root, &self.platform_root)?;
            if existing_relocation.as_ref().is_some_and(|r| {
                r.transfer_id != manifest.id
                    || r.manifest_sha256 != manifest_sha256
                    || r.source_chat != *source
            }) {
                return Err(
                    "Imported chat relocation belongs to a different exact selection".into(),
                );
            }
            let mut relocation = DeviceRelocation {
                version: 1,
                destination_grant_id: local_ai_core::WorkspaceGrantId::new(),
                source_state_root: manifest.source_state_root.clone(),
                owner_key: owner_key.clone(),
                authentication: local_ai_core::Sha256Digest::from_bytes([0; 32]),
                transfer_id: manifest.id.clone(),
                manifest_sha256: manifest_sha256,
                source_chat: source.clone(),
                destination_chat: chat.clone(),
                destination_state_root: self.platform_root.clone(),
                imported_at_ms: crate::native_activity::observed_now_ms(),
                mode: serde_json::to_value(manifest.mode)?
                    .as_str()
                    .unwrap_or("copy")
                    .into(),
            };
            if existing_relocation.is_none() {
                relocation.publish(root)?;
            }
            let projection_path = root.join("device-source-projection.json");
            let projection = serde_json::to_vec(&portable.projection)?;
            if projection_path.try_exists()? {
                if fs::read(&projection_path)? != projection {
                    return Err("Retained source projection changed; it was preserved".into());
                }
            } else {
                write_new(&projection_path, &projection)?;
            }
            imported.push(json!({"chat":chat,"paused":true,"model_started":false,"effects_replayed":false,"execution_rebind":"authorized_on_explicit_resume"}));
        }
        let result = json!({"project":project,"chats":imported,"destination":destination,"files_copied":manifest.files.len(),"model_started":false,"effects_replayed":false});
        progress.finish(&result)?;
        Ok(result)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selected_paths_cannot_escape_destination() {
        for path in ["../x", "x/../y", "C:/x", "/x", "x\\y", ""] {
            assert!(safe_relative(path).is_err(), "{path}");
        }
        assert_eq!(
            safe_relative("core/evidence/object").unwrap(),
            PathBuf::from("core/evidence/object")
        );
    }
    #[test]
    fn interrupted_selected_import_resumes_same_destination_without_recopying_owner_changes() {
        use super::super::devices::bundle::{PortableFile, TransferMode, TransferSelection};
        use crate::owner_ui_registry::{OwnerUiRegistry, ProjectRecord, RecordState};
        use local_ai_core::{ProjectId, Sha256Digest};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let app = root.join("app");
        let control = root.join("control");
        let metadata = root.join("metadata");
        let stage = root.join("stage");
        for path in [&app, &control, &metadata, &stage] {
            private_fs::create_directory(path).unwrap();
        }
        private_fs::create_directory(&stage.join("payload")).unwrap();
        let owner = OwnerApi::new(
            OwnerUiRegistry::open(&metadata, &app, "destination").unwrap(),
            "destination".into(),
            app.clone(),
            control.clone(),
        );
        let destination = root.join("selected-project");
        let key = app.join("device-import-authority.key");
        write_new(&key, &[9; 32]).unwrap();
        let first = PortableFile {
            blob_id: uuid::Uuid::now_v7().to_string(),
            path: "project/scene.cs".into(),
            bytes: 5,
            sha256: Sha256Digest::hash(b"scene"),
        };
        let second = PortableFile {
            blob_id: uuid::Uuid::now_v7().to_string(),
            path: "project/texture.bin".into(),
            bytes: 4,
            sha256: Sha256Digest::hash(&[1, 2, 3, 4]),
        };
        fs::write(payload_path(&stage, &first), b"scene").unwrap();
        fs::write(payload_path(&stage, &second), [1, 2, 3, 4]).unwrap();
        let manifest = PortableBundleManifest {
            version: 1,
            id: uuid::Uuid::now_v7().to_string(),
            source_host: "source".into(),
            source_state_root: root.join("source-app"),
            mode: TransferMode::Copy,
            selection: TransferSelection {
                project_id: Some("selected-project".into()),
                chat_ids: Vec::new(),
                goals: false,
                attachments: false,
                memory: Vec::new(),
            },
            project: Some(ProjectRecord {
                id: "selected-project".into(),
                short_id: "P1".into(),
                host_id: "source".into(),
                name: "Selected project".into(),
                root: root.join("source-project"),
                source_project_id: ProjectId::new(),
                revision: 1,
                state: RecordState::Active,
            }),
            chats: Vec::new(),
            files: vec![first, second],
            memory: Vec::new(),
            excluded: Vec::new(),
        };
        let binding = json!({"version":1,"transfer":manifest.id,"manifest_sha256":Sha256Digest::hash(&serde_json::to_vec(&manifest).unwrap()),"destination":destination,"host":"destination","state_root":app});
        let progress =
            import_progress::ImportProgress::open(&control, &manifest.id, &binding, &key).unwrap();
        private_fs::create_directory(&destination).unwrap();
        progress
            .copy(
                &manifest.files[0],
                &payload_path(&stage, &manifest.files[0]),
                &destination.join("scene.cs"),
            )
            .unwrap();
        drop(progress);
        let result = owner
            .device_import_relocation(&manifest, &stage, &destination)
            .unwrap();
        assert_eq!(result["model_started"], false);
        assert_eq!(
            fs::read(destination.join("texture.bin")).unwrap(),
            [1, 2, 3, 4]
        );
        fs::write(
            destination.join("scene.cs"),
            b"owner edits after completed import",
        )
        .unwrap();
        assert_eq!(
            owner
                .device_import_relocation(&manifest, &stage, &destination)
                .unwrap(),
            result
        );
        assert_eq!(
            fs::read(destination.join("scene.cs")).unwrap(),
            b"owner edits after completed import"
        );
        assert!(
            owner
                .device_import_relocation(&manifest, &stage, &root.join("different-destination"))
                .is_err()
        );
    }
}
