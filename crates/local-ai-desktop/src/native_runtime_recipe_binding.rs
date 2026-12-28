//! Trusted startup-only runtime generation rebinding. Profile/model, prompt,
//! KV/cache, speculation, sampling and adapter settings remain byte-equivalent.
use crate::{
    native_inference_recipe::NativeInferenceRecipe,
    native_runtime_profile::NativeSupportingEvidence,
};
use local_ai_core::Sha256Digest;
use local_ai_host::{
    filesystem::{Root, file_state},
    private_fs,
};
use local_ai_store::EvidenceStore;
use serde::{Deserialize, Serialize};
use std::{
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

#[derive(Clone)]
pub(crate) struct BindingScope {
    pub host_id: String,
    pub agent_id: String,
    pub agent_sha256: Sha256Digest,
    pub original: NativeSupportingEvidence,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u16,
    host_id: String,
    agent_id: String,
    agent_sha256: Sha256Digest,
    original_sha256: Sha256Digest,
    revision: u64,
    derived: Option<NativeSupportingEvidence>,
}
pub(crate) struct BindingStore {
    root: PathBuf,
    evidence_root: PathBuf,
}
fn invalid(message: &str) -> io::Error {
    io::Error::other(message)
}
fn equal_pin(a: &NativeSupportingEvidence, b: &NativeSupportingEvidence) -> bool {
    a.path == b.path && a.sha256 == b.sha256
}
fn bytes(path: &Path, maximum: u64, private: bool) -> io::Result<Vec<u8>> {
    if !path.is_absolute() {
        return Err(invalid(
            "Runtime binding requires an absolute retained path",
        ));
    }
    let root = Root::open(
        path.parent()
            .ok_or_else(|| invalid("Missing runtime artifact parent"))?,
    )?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| invalid("Invalid runtime artifact name"))?;
    let (mut file, before) = match root.open_read(name) {
        Ok(value) => value,
        Err(local_ai_host::filesystem::OpenError::Io(error)) => return Err(error),
        Err(error) => return Err(io::Error::other(error)),
    };
    if before.links != 1
        || before.size < 0
        || before.size as u64 > maximum
        || private && !private_fs::is_owner_private(path)?
    {
        return Err(invalid("Runtime binding artifact custody changed"));
    }
    let mut value = vec![];
    Read::by_ref(&mut file)
        .take(maximum + 1)
        .read_to_end(&mut value)?;
    if value.len() as u64 > maximum || file_state(&file)? != before {
        return Err(invalid("Runtime binding artifact changed while reading"));
    }
    Ok(value)
}
fn pinned(pin: &NativeSupportingEvidence, private: bool) -> io::Result<Vec<u8>> {
    let value = bytes(&pin.path, 16 * 1024 * 1024, private)?;
    if Sha256Digest::hash(&value) != pin.sha256 {
        return Err(invalid("Runtime binding artifact identity changed"));
    }
    Ok(value)
}
pub(crate) fn verify_derived(
    original: &NativeSupportingEvidence,
    derived: &NativeSupportingEvidence,
) -> io::Result<()> {
    let original: NativeInferenceRecipe = serde_json::from_slice(&pinned(original, false)?)?;
    let mut candidate: NativeInferenceRecipe = serde_json::from_slice(&pinned(derived, true)?)?;
    if candidate.version != 1
        || candidate.attachment.version != 1
        || candidate.attachment.identity != original.attachment.identity
        || candidate.attachment.context_size != original.attachment.context_size
        || candidate.attachment.system_fingerprint != original.attachment.system_fingerprint
        || candidate.attachment.runtime_generation.is_empty()
        || candidate.attachment.runtime_generation.len() > 4096
        || candidate
            .attachment
            .runtime_generation
            .chars()
            .any(char::is_control)
        || candidate.readiness_source.sha256 != candidate.attachment.readiness_evidence_sha256
        || candidate.runtime_source.sha256 != candidate.attachment.runtime_evidence_sha256
    {
        return Err(invalid(
            "Runtime rebind changed the retained model/context/fingerprint or readiness identity",
        ));
    }
    let readiness=pinned(&candidate.readiness_source, true)?;
    pinned(&candidate.runtime_source, true)?;
    if candidate.connector_address!=original.connector_address||candidate.adapter.llama_cpp_slot!=original.adapter.llama_cpp_slot {
        let readiness:serde_json::Value=serde_json::from_slice(&readiness)?;
        if readiness["address"]!=serde_json::json!(candidate.connector_address)||readiness["model_alias"]!=candidate.profile.model_alias {
            return Err(invalid("Runtime reconnect coordinates do not match the retained model readiness"));
        }
    }
    candidate.connector_address=original.connector_address;
    candidate.adapter.llama_cpp_slot=original.adapter.llama_cpp_slot;
    candidate.attachment = original.attachment.clone();
    candidate.readiness_source = original.readiness_source.clone();
    candidate.runtime_source = original.runtime_source.clone();
    if serde_json::to_value(candidate)? != serde_json::to_value(original)? {
        return Err(invalid(
            "Runtime rebind changed accepted settings beyond generation/readiness evidence",
        ));
    }
    Ok(())
}
impl BindingStore {
    pub(crate) fn new(root: PathBuf, evidence_root: PathBuf) -> Self {
        Self {
            root,
            evidence_root,
        }
    }
    fn directory(&self, create: bool) -> io::Result<Option<Root>> {
        match std::fs::symlink_metadata(&self.root) {
            Ok(_) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound && !create => return Ok(None),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                match private_fs::create_directory(&self.root) {
                    Ok(()) => (),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
                    Err(e) => return Err(e),
                };
            }
            Err(e) => return Err(e),
        }
        let root = Root::open(&self.root)?;
        if !local_ai_host::is_canonical_path(root.path())?
            || !private_fs::is_owner_private(root.path())?
        {
            return Err(invalid(
                "Runtime recipe bindings require private retained custody",
            ));
        }
        Ok(Some(root))
    }
    fn name(scope: &BindingScope) -> io::Result<String> {
        crate::owner_ui_registry::validate_agent_id(&scope.agent_id)
            .map_err(|_| invalid("Invalid configured runtime agent"))?;
        if scope.host_id.is_empty()
            || scope.host_id.len() > 128
            || scope.host_id.chars().any(char::is_control)
        {
            return Err(invalid("Invalid runtime execution host"));
        }
        let scope_sha=Sha256Digest::hash(&serde_json::to_vec(&("native-runtime-binding-scope-v2",&scope.host_id,&scope.agent_id,scope.agent_sha256,scope.original.sha256))?);
        Ok(format!("{}-{scope_sha}.json", scope.agent_id))
    }
    fn read(&self, root: &Root, scope: &BindingScope) -> io::Result<Option<Record>> {
        let path = root.path().join(Self::name(scope)?);
        let (value,legacy) = match bytes(&path, 32 * 1024, true) {
            Ok(value) => (value,false),
            Err(e) if e.kind() == io::ErrorKind::NotFound => match bytes(&root.path().join(format!("{}.json",scope.agent_id)),32*1024,true) {
                Ok(value)=>(value,true),
                Err(e)if e.kind()==io::ErrorKind::NotFound=>return Ok(None),
                Err(e)=>return Err(e),
            },
            Err(e) => return Err(e),
        };
        let record: Record = serde_json::from_slice(&value)?;
        if record.version != 1
            || record.revision == 0
            || record.host_id != scope.host_id
            || record.agent_id != scope.agent_id
        {
            return Err(invalid(
                "Runtime binding belongs to another accepted agent/profile selection",
            ));
        }
        if record.agent_sha256!=scope.agent_sha256||record.original_sha256!=scope.original.sha256 {
            // Old per-agent pointers belong only to their exact original
            // scope. They remain evidence, not a veto on another profile.
            if legacy {return Ok(None);}
            return Err(invalid("Scoped runtime binding belongs to another accepted agent/profile selection"));
        }
        Ok(Some(record))
    }
    fn lock(root: &Root) -> io::Result<std::fs::File> {
        match root.create_private_child(".lock", false) {
            Ok(file) => {
                file.sync_all()?;
                root.sync().map_err(io::Error::other)?;
            }
            Err(local_ai_host::filesystem::OpenError::Io(e))
                if e.kind() == io::ErrorKind::AlreadyExists =>
            {
                ()
            }
            Err(e) => return Err(io::Error::other(e)),
        }
        let (file, state) = root.open_read(".lock").map_err(io::Error::other)?;
        if state.links != 1 || !private_fs::is_owner_private(&root.path().join(".lock"))? {
            return Err(invalid("Runtime recipe binding lock identity changed"));
        }
        file.lock()?;
        Ok(file)
    }
    fn save(&self, root: &Root, scope: &BindingScope, record: &Record) -> io::Result<()> {
        let value = serde_json::to_vec_pretty(record)?;
        // Every pointer generation, including removal tombstones, remains in
        // evidence. Replacing a pointer never erases an earlier runtime proof.
        EvidenceStore::open(&self.evidence_root)
            .map_err(io::Error::other)?
            .put_bytes(&value)
            .map_err(io::Error::other)?;
        let name = Self::name(scope)?;
        let stage = format!(".binding-{}.pending", uuid::Uuid::now_v7());
        let mut file = root
            .create_private_child(&stage, false)
            .map_err(io::Error::other)?;
        file.write_all(&value)?;
        file.sync_all()?;
        drop(file);
        #[cfg(windows)]
        match root.open_read(&name) {
            Ok(_) => root
                .replace_child(&stage, &name)
                .map_err(io::Error::other)?,
            Err(local_ai_host::filesystem::OpenError::Io(error))
                if error.kind() == io::ErrorKind::NotFound =>
            {
                root.rename_child_no_replace(&stage, &name)
                    .map_err(io::Error::other)?
            }
            Err(error) => return Err(io::Error::other(error)),
        }
        #[cfg(unix)]
        std::fs::rename(root.path().join(&stage), root.path().join(&name))?;
        root.sync().map_err(io::Error::other)
    }
    pub(crate) fn effective(
        &self,
        scope: &BindingScope,
    ) -> io::Result<Option<NativeSupportingEvidence>> {
        Self::name(scope)?;
        let Some(root) = self.directory(false)? else {
            return Ok(None);
        };
        let Some(record) = self.read(&root, scope)? else {
            return Ok(None);
        };
        if let Some(derived) = record.derived {
            verify_derived(&scope.original, &derived)?;
            Ok(Some(derived))
        } else {
            Ok(None)
        }
    }
    pub(crate) fn install(
        &self,
        scope: &BindingScope,
        derived: &NativeSupportingEvidence,
    ) -> io::Result<()> {
        Self::name(scope)?;
        verify_derived(&scope.original, derived)?;
        let root = self.directory(true)?.expect("created binding directory");
        let _lock = Self::lock(&root)?;
        let old = self.read(&root, scope)?;
        if let Some(current) = old.as_ref().and_then(|r| r.derived.as_ref()) {
            if equal_pin(current, derived) {
                return Ok(());
            }
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "A different verified runtime binding is still current",
            ));
        }
        let revision = old
            .map(|r| r.revision)
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| invalid("Runtime binding revision exhausted"))?;
        self.save(
            &root,
            scope,
            &Record {
                version: 1,
                host_id: scope.host_id.clone(),
                agent_id: scope.agent_id.clone(),
                agent_sha256: scope.agent_sha256,
                original_sha256: scope.original.sha256,
                revision,
                derived: Some(derived.clone()),
            },
        )
    }
    pub(crate) fn remove_if_current(
        &self,
        scope: &BindingScope,
        derived: &NativeSupportingEvidence,
    ) -> io::Result<bool> {
        Self::name(scope)?;
        let Some(root) = self.directory(false)? else {
            return Ok(false);
        };
        let _lock = Self::lock(&root)?;
        let Some(mut current) = self.read(&root, scope)? else {
            return Ok(false);
        };
        if !current
            .derived
            .as_ref()
            .is_some_and(|pin| equal_pin(pin, derived))
        {
            return Ok(false);
        }
        current.revision = current
            .revision
            .checked_add(1)
            .ok_or_else(|| invalid("Runtime binding revision exhausted"))?;
        current.derived = None;
        self.save(&root, scope, &current)?;
        Ok(true)
    }
}

impl super::StartupFactory {
    pub(super) fn runtime_binding_scope(
        &self,
        agent_id: &str,
        original: Sha256Digest,
    ) -> io::Result<BindingScope> {
        let variants=self.binding_variants()?;
        let mut candidates=variants.iter().filter_map(|variant|variant.agent().ok())
            .filter(|agent|!matches!(agent.launch_authority,Some(crate::native_launch_authority::NativeLaunchSelection::Qualification{..})))
            .filter(|agent|agent.agent_id==agent_id&&agent.inference_recipe.sha256==original);
        let agent=candidates.next().ok_or_else(||invalid("Runtime binding differs from every accepted catalog recipe"))?;
        let identity=Sha256Digest::hash(&serde_json::to_vec(agent)?);
        let inference_identity = runtime_agent_identity(agent)?;
        for other in candidates {if runtime_agent_identity(other)?!=inference_identity {
            return Err(invalid("Runtime binding catalog source is ambiguous"));
        }}
        Ok(BindingScope {
            host_id: self.manifest.execution_host_id.clone(),
            agent_id: agent_id.into(),
            agent_sha256: identity,
            original: agent.inference_recipe.clone(),
        })
    }
    pub(super) fn runtime_binding_store(&self) -> BindingStore {
        BindingStore::new(
            self.root.join("native-runtime-bindings"),
            self.evidence_root.clone(),
        )
    }
}

// Host resources (for example a repaired Desktop Use worker) are installed
// independently of inference. Keep the historical full identity for binding
// storage, but do not treat a host-resource revision as another model recipe.
fn runtime_agent_identity(agent: &super::NativeChatStartupAgent) -> io::Result<Sha256Digest> {
    let mut value = serde_json::to_value(agent)?;
    value.as_object_mut().ok_or_else(|| invalid("Invalid runtime agent"))?.remove("resources");
    Ok(Sha256Digest::hash(&serde_json::to_vec(&value)?))
}

#[cfg(test)]
mod host_resource_revision_tests {
    use super::*;
    #[test]
    fn host_worker_changes_are_not_inference_conflicts_but_context_and_recipe_changes_are() {
        let (_temp, manifest, _chat) = super::super::tests::fixture();
        let agent = &manifest.agents[0];
        let mut updated = agent.clone();
        updated.resources.desktop = super::super::NativeStartupDesktop::Selected {
            executable: PathBuf::from(r"C:\host-desktop-revision.exe"),
            sha256: Sha256Digest::hash(b"new desktop worker"), operation_timeout_ms: 60_000,
        };
        assert_ne!(serde_json::to_vec(agent).unwrap(), serde_json::to_vec(&updated).unwrap());
        assert_eq!(runtime_agent_identity(agent).unwrap(), runtime_agent_identity(&updated).unwrap());
        updated.model.context_tokens += 4096;
        assert_ne!(runtime_agent_identity(agent).unwrap(), runtime_agent_identity(&updated).unwrap());
        updated.model = agent.model.clone();
        updated.inference_recipe.sha256 = Sha256Digest::hash(b"different inference recipe");
        assert_ne!(runtime_agent_identity(agent).unwrap(), runtime_agent_identity(&updated).unwrap());
    }
}
