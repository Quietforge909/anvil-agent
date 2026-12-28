//! Model metadata for an explicitly paired inference client. No model payload,
//! owner credential, source tools, project data or memory is exported here.
use super::*;
use crate::{
    native_inference_recipe::NativeInferenceRecipe,
    native_runtime_profile::NativeSupportingEvidence,
};
use base64::Engine;

#[derive(Clone, Deserialize, Serialize)]
pub(in crate::service) struct SourceDocument {
    pub sha256: Sha256Digest,
    pub bytes_base64: String,
}
#[derive(Clone, Deserialize, Serialize)]
pub(in crate::service) struct PairedModelDescriptor {
    pub agent_id: String,
    pub model: crate::owner_ui_registry::ModelProfileReference,
    pub recipe: NativeInferenceRecipe,
    pub profile_document: SourceDocument,
    pub readiness_document: SourceDocument,
    pub runtime_document: SourceDocument,
}
fn document(pin: &NativeSupportingEvidence) -> Result<SourceDocument> {
    let bytes = crate::native_inference_recipe::read_pin(&pin.path,pin.sha256)?;
    if bytes.len() > 2 * 1024 * 1024 {
        return Err("Model metadata exceeds its transfer bound; model payloads are never exported by this route".into());
    }
    Ok(SourceDocument {
        sha256: pin.sha256,
        bytes_base64: base64::engine::general_purpose::STANDARD.encode(bytes),
    })
}
fn descriptor(agent_id:&str,model:&crate::owner_ui_registry::ModelProfileReference,pin:&NativeSupportingEvidence)->Result<PairedModelDescriptor> {
    let mut recipe:NativeInferenceRecipe=serde_json::from_slice(&crate::native_inference_recipe::read_pin(&pin.path,pin.sha256)?)?;
    if recipe.selected_profile.id!=model.profile_id || recipe.profile.context_size!=model.context_tokens {
        return Err("Selected inference metadata changed".into());
    }
    let profile=document(&NativeSupportingEvidence{path:recipe.selected_profile.manifest_path.clone(),sha256:recipe.selected_profile.manifest_sha256})?;
    let readiness=document(&recipe.readiness_source)?;let runtime=document(&recipe.runtime_source)?;
    // Credentials stay on the model host; the destination uses only its scoped
    // pair transport. Public metadata retains the normal pinned loader contract.
    recipe.profile.bearer_token_file=None;
    Ok(PairedModelDescriptor{agent_id:agent_id.into(),model:model.clone(),recipe,profile_document:profile,readiness_document:readiness,runtime_document:runtime})
}
impl OwnerApi {
    pub(in crate::service) fn paired_device_models(&self, peer_id: &str) -> Result<Value> {
        let store = DeviceStore::open(&self.control_root)?;
        let peer = store.peer(peer_id)?;
        transport::call(&peer, "models", &json!({}))
    }
    pub(super) fn device_model_export(&self, authorization: &DeviceAuthorization) -> Result<Value> {
        if !authorization.permissions.remote_inference {
            return Err("This peer has not been granted model access".into());
        }
        let ingress = self
            .chat_ingress()
            .ok_or("This device has no selected inference connector")?;
        let mut descriptors = Vec::new();
        let mut unavailable = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for agent in ingress.coordinator.logical_agents()? {
            if !seen.insert(agent.agent_id.clone()) {
                continue;
            }
            let result = (|| -> Result<PairedModelDescriptor> {
                let selection = agent
                    .launch_authority
                    .clone()
                    .ok_or("Inference slot is not enabled")?;
                if !matches!(
                    selection,
                    crate::native_launch_authority::NativeLaunchSelection::Registered { .. }
                ) {
                    return Err("needs_registered_slot: This legacy default keeps its normal local chat behavior. Add a saved source agent in Connections before sharing its model; no qualification trial is required".into());
                }
                let connection = agent
                    .connection_id
                    .clone()
                    .unwrap_or_else(|| ingress.connection_id.clone());
                let authority = crate::native_launch_authority::NativeLaunchAuthority::select(
                    selection,
                    self.host_id.clone(),
                    agent.agent_id.clone(),
                    connection,
                    agent.model.clone(),
                )?;
                if !authority.inspect()?.enabled() {
                    return Err("Inference slot is disabled".into());
                }
                let pin = ingress
                    .coordinator
                    .effective_runtime_recipe(&agent.agent_id, agent.inference_recipe.sha256)?
                    .unwrap_or(agent.inference_recipe.clone());
                descriptor(&agent.agent_id,&agent.model,&pin)
            })();
            match result {
                Ok(value) => descriptors.push(value),
                Err(error) => {
                    unavailable.push(json!({"agent_id":agent.agent_id,"reason":error.to_string()}))
                }
            }
        }
        Ok(
            json!({"source_host":self.host_id,"models":descriptors,"unavailable":unavailable,"model_payloads_exported":false,"models_started":false}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    #[test]
    fn private_recipe_exports_public_pinned_model_metadata_without_opening_credential_file() {
        let temp=tempfile::tempdir().unwrap();let root=temp.path().canonicalize().unwrap();
        let mut recipe=crate::native_inference_recipe::synthetic_fixture_recipe(&root);
        let profile=NativeSupportingEvidence{path:recipe.selected_profile.manifest_path.clone(),sha256:recipe.selected_profile.manifest_sha256};
        assert!(!private_fs::is_owner_private(&profile.path).unwrap(),"ordinary public profile metadata is not a private admission receipt");
        assert!(crate::native_model_admission::pinned(&profile).is_err(),"private receipt checks remain unchanged");
        let missing=root.join("must-not-open-source-credential.key");recipe.profile.bearer_token_file=Some(missing.clone());
        let bytes=serde_json::to_vec(&recipe).unwrap();let path=root.join("private-recipe.json");private_fs::create_file(&path,false).unwrap().write_all(&bytes).unwrap();
        assert!(private_fs::is_owner_private(&path).unwrap());
        let pin=NativeSupportingEvidence{path,sha256:Sha256Digest::hash(&bytes)};
        let model=crate::owner_ui_registry::ModelProfileReference{profile_id:recipe.selected_profile.id.clone(),context_tokens:recipe.profile.context_size,manifest_sha256:Some(recipe.selected_profile.manifest_sha256)};
        let result=descriptor("M1",&model,&pin).unwrap();assert!(result.recipe.profile.bearer_token_file.is_none());assert!(!missing.exists());
        assert_eq!(result.profile_document.sha256,profile.sha256);assert_eq!(base64::engine::general_purpose::STANDARD.decode(result.profile_document.bytes_base64).unwrap(),std::fs::read(&profile.path).unwrap());
        std::fs::write(&profile.path,b"changed metadata").unwrap();assert!(descriptor("M1",&model,&pin).is_err());
    }
    #[test]
    fn metadata_export_rejects_changed_hash_and_transfer_bound_without_reading_models() {
        let temp=tempfile::tempdir().unwrap();let path=temp.path().canonicalize().unwrap().join("public.json");let bytes=vec![b' ';2*1024*1024+1];std::fs::write(&path,&bytes).unwrap();
        let mut pin=NativeSupportingEvidence{path,sha256:Sha256Digest::hash(&bytes)};assert!(document(&pin).err().unwrap().to_string().contains("transfer bound"));
        pin.sha256=Sha256Digest::hash(b"wrong metadata");assert!(document(&pin).is_err());
    }
}
