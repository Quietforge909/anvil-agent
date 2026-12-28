//! Desktop-owned common tool revisions, independent of saved inference selection.
//!
//! A checked private pointer is sampled once per preparation. Availability only
//! validates in memory; preparation retains immutable lineage/support copies.
use crate::native_runtime_profile::{
    NativeRuntimeManifest, NativeSupportingEvidence, RetainedNativeRuntimeManifest,
};
use local_ai_core::Sha256Digest;
use local_ai_host::{
    filesystem::{Root, file_state},
    private_fs,
};
use local_ai_store::EvidenceStore;
use serde::{Deserialize, Serialize};
use std::os::windows::fs::MetadataExt;
use std::{
    io::{self, Read},
    path::{Path, PathBuf},
};

const MAXIMUM: u64 = 16 * 1024 * 1024;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DesktopToolRevision {
    pub version: u16,
    pub execution_host_id: String,
    pub execution_os: String,
    pub template: NativeSupportingEvidence,
}
struct RevisionBytes {
    pointer: Vec<u8>,
    template: Vec<u8>,
    common: Vec<Vec<u8>>,
}
pub(crate) struct EffectiveRuntime {
    pub runtime: RetainedNativeRuntimeManifest,
    base: NativeSupportingEvidence,
    base_bytes: Vec<u8>,
    revision: Option<RevisionBytes>,
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn error(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}

/// Bound, no-follow checked read; a revision pointer is private, while accepted
/// artifacts may be in ordinary readonly source directories. No links/reparse.
fn reject_reparse(path: &Path) -> io::Result<()> {
    for component in path.ancestors() {
        if std::fs::symlink_metadata(component)?.file_attributes() & 0x400 != 0 {
            return Err(invalid(
                "Desktop tool artifacts cannot traverse a reparse point",
            ));
        }
    }
    Ok(())
}
fn read(path: &Path, private: bool) -> io::Result<Vec<u8>> {
    if !path.is_absolute() {
        return Err(invalid(
            "Desktop tool revision requires absolute artifact paths",
        ));
    }
    reject_reparse(path)?;
    let root = Root::open(
        path.parent()
            .ok_or_else(|| invalid("Artifact parent absent"))?,
    )?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| invalid("Artifact filename invalid"))?;
    let (file, before) = root.open_read(name).map_err(error)?;
    if before.links != 1
        || before.size < 0
        || before.size as u64 > MAXIMUM
        || (private && !private_fs::is_owner_private(path)?)
    {
        return Err(invalid(
            "Desktop tool artifact must be bounded, single-link and owner-held",
        ));
    }
    let mut bytes = Vec::new();
    (&file).take(MAXIMUM + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAXIMUM || before != file_state(&file)? {
        return Err(invalid("Desktop tool artifact changed while reading"));
    }
    Ok(bytes)
}
fn pinned(pin: &NativeSupportingEvidence) -> io::Result<Vec<u8>> {
    let bytes = read(&pin.path, false)?;
    if Sha256Digest::hash(&bytes) != pin.sha256 {
        return Err(invalid("Desktop tool artifact hash changed"));
    }
    Ok(bytes)
}
fn private_revision_root(platform: &Path) -> io::Result<Option<PathBuf>> {
    reject_reparse(platform)?;
    let platform = Root::open(platform)?;
    let candidate = platform.path().join("native-desktop-tools");
    // symlink_metadata distinguishes an absent optional revision from a broken
    // link or a malicious reparse point (which must not mean legacy fallback).
    match std::fs::symlink_metadata(&candidate) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
        Ok(_) => {}
    }
    reject_reparse(&candidate)?;
    let root = Root::open(&candidate)?;
    if !private_fs::is_owner_private(root.path())? {
        return Err(invalid(
            "Desktop tool revision directory is not owner-private",
        ));
    }
    Ok(Some(root.path().to_path_buf()))
}

pub(crate) fn frozen(
    host: &str,
    base: &NativeSupportingEvidence,
    evidence: &EvidenceStore,
) -> io::Result<EffectiveRuntime> {
    let base_bytes = pinned(base)?;
    let runtime =
        NativeRuntimeManifest::retain_verified_bytes(&base_bytes, evidence).map_err(error)?;
    if runtime.manifest().execution_host_id != host {
        return Err(invalid(
            "Saved tool manifest belongs to another execution host",
        ));
    }
    Ok(EffectiveRuntime {
        runtime,
        base: base.clone(),
        base_bytes,
        revision: None,
    })
}
pub(crate) fn resolve(
    platform: &Path,
    host: &str,
    base: &NativeSupportingEvidence,
    evidence: &EvidenceStore,
) -> io::Result<EffectiveRuntime> {
    let base_bytes = pinned(base)?;
    let original: NativeRuntimeManifest = serde_json::from_slice(&base_bytes)?;
    if original.version != 1
        || original.execution_host_id != host
        || original.execution_os != std::env::consts::OS
    {
        return Err(invalid(
            "Saved tool manifest belongs to another execution host or OS",
        ));
    }
    let revision_root = private_revision_root(platform)?;
    let pointer = revision_root.as_ref().map(|root| root.join("current.json"));
    let raw = match pointer {
        Some(path) => match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
            Ok(_) => Some(read(&path, true)?),
        },
        None => None,
    };
    let Some(pointer) = raw else {
        let runtime =
            NativeRuntimeManifest::retain_verified_bytes(&base_bytes, evidence).map_err(error)?;
        return Ok(EffectiveRuntime {
            runtime,
            base: base.clone(),
            base_bytes,
            revision: None,
        });
    };
    let revision: DesktopToolRevision = serde_json::from_slice(&pointer)?;
    if revision.version != 1
        || revision.execution_host_id != host
        || revision.execution_os != std::env::consts::OS
    {
        return Err(invalid(
            "Desktop tool revision belongs to another execution host, OS or version",
        ));
    }
    let template = pinned(&revision.template)?;
    let mut derived: NativeRuntimeManifest = serde_json::from_slice(&template)?;
    if derived.execution_host_id != host || derived.execution_os != std::env::consts::OS {
        return Err(invalid(
            "Desktop tool template belongs to another execution host or OS",
        ));
    }
    // The template is common desktop software, never a model selection. Keep
    // every model/behavior-dependent field; all scoped resources live outside
    // this manifest and are deliberately absent from this API.
    derived.selected_profile = original.selected_profile;
    derived.behavior_profile = original.behavior_profile;
    derived.schema_mode = original.schema_mode;
    derived.tools.schema_limits = original.tools.schema_limits;
    derived.research.model_identity = original.research.model_identity;
    derived.research.model_config = original.research.model_config;
    for selected in [&derived.selected_profile, &derived.behavior_profile] {
        pinned(&NativeSupportingEvidence {
            path: selected.manifest_path.clone(),
            sha256: selected.manifest_sha256,
        })?;
    }
    let mut total = 0_u64;
    let mut common = Vec::new();
    for proof in &derived.supporting_evidence {
        let bytes = crate::native_runtime_profile::supporting_evidence_bytes(proof,evidence).map_err(error)?;
        total = total
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| invalid("Desktop support bound exceeded"))?;
        if total > 64 * 1024 * 1024 {
            return Err(invalid("Desktop support bound exceeded"));
        }
        common.push(bytes);
    }
    if common.len() > 253 {
        return Err(invalid(
            "Desktop tool template leaves no room for immutable lineage evidence",
        ));
    }
    let bytes = serde_json::to_vec(&derived)?;
    let runtime = NativeRuntimeManifest::retain_verified_bytes(&bytes, evidence).map_err(error)?;
    Ok(EffectiveRuntime {
        runtime,
        base: base.clone(),
        base_bytes,
        revision: Some(RevisionBytes {
            pointer,
            template,
            common,
        }),
    })
}
fn publish(root: &Root, kind: &str, bytes: &[u8]) -> io::Result<NativeSupportingEvidence> {
    let sha256 = Sha256Digest::hash(bytes);
    let name = format!("{kind}-{sha256}.json");
    match crate::private_state::atomic_new(root, &name, bytes) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let pin = NativeSupportingEvidence {
        path: root.path().join(name),
        sha256,
    };
    if read(&pin.path, true)? != bytes {
        return Err(invalid("Immutable desktop tool evidence changed"));
    }
    Ok(pin)
}
impl EffectiveRuntime {
    /// Called only at a trusted preparation/qualification boundary, never from
    /// model/catalog availability checks. Existing saved selections are intact.
    pub(crate) fn materialize(
        self,
        platform: &Path,
        evidence: &EvidenceStore,
    ) -> io::Result<NativeSupportingEvidence> {
        // Even an installation without a common-tool overlay must freeze its
        // historical source/test artifacts before a new chat imports them.
        // Otherwise a fresh Core store would have to reopen a mutable checkout.
        if private_revision_root(platform)?.is_none(){private_fs::create_directory(&platform.join("native-desktop-tools"))?;}
        let directory = private_revision_root(platform)?.ok_or_else(|| invalid("Desktop revision directory disappeared during preparation"))?;
        let root = Root::open(&directory)?;
        if self.revision.is_none()&&self.runtime.manifest().supporting_evidence.iter().all(|proof|{
            proof.path.parent()==Some(root.path())&&proof.path.file_name().and_then(|n|n.to_str()).is_some_and(|name|name.ends_with(&format!("-{}.json",proof.sha256)))
        }){
            // Already-published trial snapshots keep their exact immutable
            // manifest. Do not rename source/template lineage to support-*.
            for proof in &self.runtime.manifest().supporting_evidence{pinned(proof)?;}
            return Ok(self.base);
        }
        let mut manifest = self.runtime.manifest().clone();
        manifest.supporting_evidence.clear();
        if let Some(revision)=self.revision {
            for bytes in &revision.common {manifest.supporting_evidence.push(publish(&root,"support",bytes)?);}
            manifest.supporting_evidence.push(publish(&root,"source",&self.base_bytes)?);
            manifest.supporting_evidence.push(publish(&root,"template",&revision.template)?);
            manifest.supporting_evidence.push(publish(&root,"revision",&revision.pointer)?);
        }else{
            for proof in &self.runtime.manifest().supporting_evidence{
                let bytes=crate::native_runtime_profile::supporting_evidence_bytes(proof,evidence).map_err(error)?;
                manifest.supporting_evidence.push(publish(&root,"support",&bytes)?);
            }
        }
        let bytes = serde_json::to_vec(&manifest)?;
        if bytes==self.base_bytes{return Ok(self.base);}
        // Same complete validator as an ordinary manifest load. It validates
        // preserved model profiles and all immutable effective common pins.
        NativeRuntimeManifest::retain_verified_bytes(&bytes, evidence).map_err(error)?;
        publish(&root, "runtime", &bytes)
    }
}

#[cfg(test)]
#[path = "native_desktop_tools_tests.rs"]
pub(crate) mod tests;
