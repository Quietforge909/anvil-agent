//! Paired inference uses the destination's complete installed tool template.
//! Setup copies only small source model metadata and never starts/installs it.
use super::*;
use super::{
    connector_relay::RelaySpec,
    model_export::{PairedModelDescriptor, SourceDocument},
};
use crate::{
    native_chat_startup::{NativeChatStartupManifest, NativeModelVariant},
    native_inference_recipe::NativeInferenceRecipe,
    native_runtime_profile::{NativeRuntimeManifest, NativeSupportingEvidence},
};
use base64::Engine;
#[cfg(not(windows))]
use std::io::Write;
fn directory(path: &Path) -> Result<PathBuf> {
    if !path.exists() {
        private_fs::create_directory(path)?;
    }
    let path = path.canonicalize()?;
    if !private_fs::is_owner_private(&path)? {
        return Err("Paired configuration storage must remain owner-private".into());
    }
    Ok(path)
}
fn pin_bytes(folder: &Path, bytes: &[u8]) -> Result<NativeSupportingEvidence> {
    let hash = Sha256Digest::hash(bytes);
    let name = format!("{hash}.json");
    let path = folder.join(&name);
    if path.exists() {
        if std::fs::read(&path)? != bytes {
            return Err("Retained paired metadata changed".into());
        }
    } else {
        let root = local_ai_host::filesystem::Root::open(folder)?;
        #[cfg(windows)]
        crate::private_state::atomic_new(&root, &name, bytes)?;
        #[cfg(not(windows))]
        {
            let mut file = root
                .create_private_child(&name, false)
                .map_err(|e| e.to_string())?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
    }
    Ok(NativeSupportingEvidence { path, sha256: hash })
}
fn pin_document(folder: &Path, document: &SourceDocument) -> Result<NativeSupportingEvidence> {
    let bytes = base64::engine::general_purpose::STANDARD.decode(&document.bytes_base64)?;
    if bytes.len() > 2 * 1024 * 1024 || Sha256Digest::hash(&bytes) != document.sha256 {
        return Err("Paired model metadata did not match its selected document".into());
    }
    pin_bytes(folder, &bytes)
}
fn paired_connection(owner: &OwnerApi, id: &str) -> Result<Option<Value>> {
    let (_, root) = owner
        .native_control_roots()
        .map_err(|(_, v)| v.to_string())?;
    Ok(crate::connectors::inspect_readonly(&root)
        .map_err(|e| e.to_string())?
        .as_ref()
        .and_then(|state| state["connections"].as_array())
        .and_then(|rows| {
            rows.iter()
                .find(|row| row["id"] == id && row["kind"] == "device")
        })
        .cloned())
}
impl OwnerApi {
    pub(in crate::service) fn paired_connection_control(
        &self,
        method: &str,
        route: &str,
        body: &[u8],
    ) -> Option<Reply> {
        if method != "POST" || !matches!(route, "/api/connections" | "/api/agents") {
            return None;
        }
        let value: Value = serde_json::from_slice(body).ok()?;
        let action = value["action"].as_str()?;
        let id = if route == "/api/agents" && action == "catalog" {
            value["connection_id"].as_str()?
        } else if route == "/api/connections"
            && matches!(
                action,
                "setup" | "resume_setup" | "probe" | "cancel_setup" | "remove"
            )
        {
            value["id"].as_str()?
        } else {
            return None;
        };
        if action == "cancel_setup" {
            match self.cancel_device_setup(id) {
                Ok(Some(value)) => return Some((200, value)),
                Ok(None) => {}
                Err(error) => return Some(response(Err(error))),
            }
        }
        let connection = match paired_connection(self, id) {
            Ok(Some(value)) => value,
            Ok(None) => return None,
            Err(error) => return Some(response(Err(error))),
        };
        if action == "cancel_setup" {
            return Some((
                200,
                json!({"cancelled":false,"message":"No active paired setup remains"}),
            ));
        }
        if action == "remove" {
            let _ = self.cancel_device_setup(id);
            return None;
        }
        if matches!(action, "setup" | "resume_setup") {
            return Some(response(self.start_device_setup(&connection)));
        }
        Some(response((|| -> Result<Value> {
            let peer_id = connection["configuration"]["peer_id"]
                .as_str()
                .ok_or("Select a paired device")?;
            let catalog = self.paired_device_models(peer_id)?;
            if action == "probe" {
                return Ok(catalog);
            }
            let source_id = connection["configuration"]["source_agent_id"]
                .as_str()
                .ok_or("Select a source slot")?;
            let descriptor: PairedModelDescriptor = serde_json::from_value(
                catalog["models"]
                    .as_array()
                    .and_then(|models| models.iter().find(|row| row["agent_id"] == source_id))
                    .ok_or("Source model slot is disabled or unavailable; check its connection")?
                    .clone(),
            )?;
            if action == "catalog" {
                return Ok(
                    json!({"connection_id":id,"kind":"device","gpus":[{"id":source_id,"name":format!("Paired model · {source_id}"),"profiles":[{"id":descriptor.model.profile_id,"name":descriptor.model.profile_id,"installed":true,"minimum_context":descriptor.model.context_tokens,"context_ceiling":descriptor.model.context_tokens,"default_context":descriptor.model.context_tokens,"manifest_sha256":descriptor.model.manifest_sha256,"context_editable":false}],"free_mib":null,"vram_mib":null,"telemetry_available":false}],"inference_started":false,"source":"paired_device_model_metadata","message":"Context belongs to the source model slot. Project tools and memory stay on this device."}),
                );
            }
            Err("Unsupported paired connection action".into())
        })()))
    }
    pub(super) fn setup_paired_connection(
        &self,
        connection: &Value,
        peer_id: &str,
        source: &PairedModelDescriptor,
        job_id: &str,
    ) -> Result<Value> {
        let _gate = self
            .ingress_gate
            .lock()
            .map_err(|_| "Owner lifecycle unavailable")?;
        if !self.device_setup_job_active(job_id)? {
            return Err("Paired setup was cancelled before publication".into());
        }
        let binding = self.chat_ingress().ok_or(
            "Install the complete native tool template before choosing an inference device",
        )?;
        let roster = self
            .runtime_roster()
            .ok_or("Installed native tool template is unavailable")?;
        let startup_pin = roster
            .startup_source
            .as_ref()
            .ok_or("Installed native startup metadata is unavailable")?;
        let mut startup: NativeChatStartupManifest =
            serde_json::from_slice(&crate::native_model_admission::pinned(startup_pin)?)?;
        let mut agent = startup
            .agents
            .iter()
            .find(|a| a.agent_id == startup.defaults.initial_agent_id)
            .cloned()
            .ok_or("Installed default tool template is unavailable")?;
        let (registry_root, _) = self
            .native_control_roots()
            .map_err(|(_, v)| v.to_string())?;
        let slots = crate::agents::inspect_readonly(&registry_root)
            .map_err(|e| e.to_string())?
            .unwrap_or(json!({"agents":[]}));
        let rows = slots["agents"]
            .as_array()
            .ok_or("Agent registry unavailable")?;
        let connection_id = connection["id"]
            .as_str()
            .ok_or("Connection identity is absent")?;
        let existing = rows
            .iter()
            .find(|row| row["connection_id"] == connection_id);
        if existing.is_some_and(|row| row["chat_id"].is_string()) {
            return Err("Pause the selected chat before reconfiguring its paired model".into());
        }
        let local_id = if let Some(row) = existing {
            row["id"]
                .as_str()
                .ok_or("Saved paired slot identity is absent")?
                .to_owned()
        } else {
            (1..100)
                .map(|n| format!("D{n}"))
                .find(|id| !rows.iter().any(|row| row["id"] == *id))
                .ok_or("No short device slot ID is available")?
        };
        let role = existing
            .and_then(|row| row["role"].as_str())
            .or_else(|| connection["role"].as_str())
            .unwrap_or("worker");
        let slot = json!({"id":local_id,"connection_id":connection_id,"gpu":source.agent_id,"profile":source.model.profile_id,"context_tokens":source.model.context_tokens,"role":role,"temporary":false});
        let config_hash =
            crate::agents::slot_configuration_identity(&slot).map_err(|e| e.to_string())?;
        if let Some(existing) = existing {
            if existing["config_hash"] != serde_json::to_value(config_hash)? {
                crate::agents::disable_if_current(
                    &registry_root,
                    &local_id,
                    existing["config_hash"]
                        .as_str()
                        .ok_or("Saved configuration hash is absent")?
                        .parse()?,
                )
                .map_err(|e| e.to_string())?;
                crate::agents::execute(
                    &registry_root,
                    &serde_json::to_vec(&json!({"action":"save","agent":slot}))?,
                )
                .map_err(|e| e.to_string())?;
            }
        } else {
            crate::agents::create_slot_if_absent(&registry_root, slot)
                .map_err(|e| e.to_string())?;
        }
        let folder = directory(&self.control_root.join("device-sharing"))?;
        let metadata = directory(&folder.join("model-metadata"))?;
        let relays = directory(&folder.join("relays"))?;
        let spec_path = relays.join(format!("{local_id}.json"));
        let address = if spec_path.exists() {
            let old: RelaySpec = serde_json::from_slice(&std::fs::read(&spec_path)?)?;
            if old.connection_id != connection_id {
                return Err("Saved paired relay belongs to a different selected device".into());
            }
            old.address
        } else {
            "127.0.0.1:0".parse()?
        };
        let mut spec = RelaySpec {
            connection_id: connection_id.into(),
            local_agent_id: local_id.clone(),
            registry_root: registry_root.clone(),
            config_hash,
            peer_id: peer_id.into(),
            source_agent_id: source.agent_id.clone(),
            address,
        };
        spec.address = self.device_relays.start(&spec)?;
        let root = local_ai_host::filesystem::Root::open(&relays)?;
        #[cfg(windows)]
        crate::private_state::atomic_pointer(
            &root,
            &format!("{local_id}.json"),
            &serde_json::to_vec(&spec)?,
        )?;
        #[cfg(not(windows))]
        {
            std::fs::write(&spec_path, serde_json::to_vec(&spec)?)?;
            private_fs::restrict(&spec_path)?;
        }

        let source_descriptor = pin_bytes(&metadata, &serde_json::to_vec(source)?)?;
        let profile = pin_document(&metadata, &source.profile_document)?;
        let readiness = pin_document(&metadata, &source.readiness_document)?;
        let runtime_evidence = pin_document(&metadata, &source.runtime_document)?;
        let (recipe, runtime) = compose(
            &agent,
            source,
            profile,
            readiness,
            runtime_evidence,
            spec.address,
        )?;
        agent.agent_id = local_id.clone();
        agent.connection_id = Some(connection_id.into());
        agent.model = source.model.clone();
        agent.selected_profile = recipe.selected_profile.clone();
        agent.inference_recipe = pin_bytes(&metadata, &serde_json::to_vec(&recipe)?)?;
        agent.runtime_manifest = pin_bytes(&metadata, &serde_json::to_vec(&runtime)?)?;
        agent.launch_authority = Some(
            crate::native_launch_authority::NativeLaunchSelection::Registered {
                registry_root: registry_root.clone(),
                agent_id: local_id.clone(),
                expected_config_hash: config_hash,
            },
        );
        startup.setup_only = false;
        startup.agents = vec![agent.clone()];
        startup.defaults.initial_agent_id = local_id.clone();
        startup.defaults.initial_model = agent.model.clone();
        startup.defaults.connection_id = connection_id.into();
        startup.agent_services.clear();
        startup.profile_catalog_sources.clear();
        let variant = NativeModelVariant {
            version: 1,
            source_sha256: startup_pin.sha256,
            startup,
            source_agent_id: local_id.clone(),
        };
        let identity = binding.coordinator.publish_owner_variant(&variant)?;
        // Setup is the owner's explicit choice of this exact paired slot;
        // source availability remains checked at each real request, not by a trial.
        crate::agents::execute(
            &registry_root,
            &serde_json::to_vec(&json!({"action":"enable","id":local_id,"enabled":true}))?,
        )
        .map_err(|e| e.to_string())?;
        let result = json!({"ready":true,"connection_id":connection_id,"agent_id":local_id,"variant_id":identity,"model":agent.model,"execution_host":self.host_id,"tools":"installed_local_full_platform","source_agent_id":source.agent_id,"source_model_descriptor":source_descriptor,"source_model_prepared":true,"tools_worker_started":false,"model_payloads_copied":false,"qualification_required":false});
        self.finish_device_setup(job_id, &source.model, &result)?;
        Ok(result)
    }
}
fn compose(
    local: &crate::native_chat_startup::NativeChatStartupAgent,
    source: &PairedModelDescriptor,
    profile: NativeSupportingEvidence,
    readiness: NativeSupportingEvidence,
    runtime_evidence: NativeSupportingEvidence,
    address: std::net::SocketAddr,
) -> Result<(NativeInferenceRecipe, NativeRuntimeManifest)> {
    let mut recipe: NativeInferenceRecipe = serde_json::from_slice(
        &crate::native_model_admission::pinned(&local.inference_recipe)?,
    )?;
    let mut runtime: NativeRuntimeManifest = serde_json::from_slice(
        &crate::native_model_admission::pinned(&local.runtime_manifest)?,
    )?;
    recipe.selected_profile = source.recipe.selected_profile.clone();
    recipe.selected_profile.manifest_path = profile.path;
    recipe.profile = source.recipe.profile.clone();
    // Inference is remote relative to the destination executor even when
    // that GPU is local to the source. Keep the original descriptor pinned
    // as physical provenance; only this explicit transport relation changes.
    recipe.profile.identity.locality = local_ai_core::Locality::Remote;
    recipe.profile.identity.egress_policy = local_ai_core::EgressPolicy::OwnerAuthorizedSession;
    recipe.profile.bearer_token_file = None;
    recipe.connector_address = address;
    recipe.attachment = source.recipe.attachment.clone();
    recipe.attachment.identity = recipe.profile.identity.clone();
    recipe.readiness_source = readiness;
    recipe.runtime_source = runtime_evidence;
    recipe.generation = source.recipe.generation.clone();
    recipe.adapter.protocol = source.recipe.adapter.protocol;
    recipe.adapter.llama_cpp_slot = source.recipe.adapter.llama_cpp_slot;
    recipe.adapter.image_input_enabled = source.recipe.adapter.image_input_enabled;
    // OS adapters, projection interpreter, complete tools, behavior/schema,
    // memory, notes, browser and local research services stay destination-local.
    runtime.selected_profile = recipe.selected_profile.clone();
    runtime.research.model_identity = recipe.profile.identity.clone();
    Ok((recipe, runtime))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    #[test]
    #[ignore = "Requires the exact retained Windows full-platform runtime fixture"]
    fn paired_linux_model_keeps_windows_tools_schema_notes_and_projection_local() {
        let (temp, mut startup, _) = crate::native_chat_startup::tests::fixture();
        let root = directory(&temp.path().join("paired-composition")).unwrap();
        let local_recipe = crate::native_inference_recipe::synthetic_fixture_recipe(&root);
        let runtime = crate::native_desktop_tools::tests::accepted();
        let mut local = startup.agents.remove(0);
        local.inference_recipe =
            pin_bytes(&root, &serde_json::to_vec(&local_recipe).unwrap()).unwrap();
        local.runtime_manifest = pin_bytes(&root, &serde_json::to_vec(&runtime).unwrap()).unwrap();
        let mut remote = local_recipe.clone();
        remote.profile.identity.runtime = "Linux CUDA source".into();
        remote.adapter.projection.python_executable = PathBuf::from("/source/linux/python");
        remote.schema_mode = local_ai_core::tool_presentation::SchemaMode::Requested;
        remote.profile.context_size = 74 * 1024;
        remote.attachment.context_size = 74 * 1024;
        let descriptor = PairedModelDescriptor {
            agent_id: "W1".into(),
            model: crate::owner_ui_registry::ModelProfileReference {
                profile_id: remote.selected_profile.id.clone(),
                context_tokens: remote.profile.context_size,
                manifest_sha256: Some(remote.selected_profile.manifest_sha256),
            },
            recipe: remote,
            profile_document: SourceDocument {
                sha256: local_recipe.selected_profile.manifest_sha256,
                bytes_base64: String::new(),
            },
            readiness_document: SourceDocument {
                sha256: local_recipe.readiness_source.sha256,
                bytes_base64: String::new(),
            },
            runtime_document: SourceDocument {
                sha256: local_recipe.runtime_source.sha256,
                bytes_base64: String::new(),
            },
        };
        let profile = NativeSupportingEvidence {
            path: root.join("paired-model.json"),
            sha256: descriptor.recipe.selected_profile.manifest_sha256,
        };
        let (recipe, result) = compose(
            &local,
            &descriptor,
            profile,
            local_recipe.readiness_source.clone(),
            local_recipe.runtime_source.clone(),
            "127.0.0.1:4321".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(
            descriptor.recipe.profile.identity.locality,
            local_ai_core::Locality::SameMachine,
            "Exact original source identity is preserved as provenance"
        );
        assert_eq!(
            recipe.profile.identity.locality,
            local_ai_core::Locality::Remote
        );
        assert_eq!(
            recipe.profile.identity.egress_policy,
            local_ai_core::EgressPolicy::OwnerAuthorizedSession
        );
        assert_eq!(recipe.attachment.identity, recipe.profile.identity);
        assert_eq!(result.execution_os, runtime.execution_os);
        assert_eq!(result.execution_host_id, runtime.execution_host_id);
        assert_eq!(
            serde_json::to_value(&result.tools).unwrap(),
            serde_json::to_value(&runtime.tools).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&result.behavior_profile).unwrap(),
            serde_json::to_value(&runtime.behavior_profile).unwrap()
        );
        assert_eq!(result.schema_mode, runtime.schema_mode);
        assert_eq!(
            serde_json::to_value(&recipe.adapter.projection).unwrap(),
            serde_json::to_value(&local_recipe.adapter.projection).unwrap()
        );
        assert_eq!(
            recipe.adapter.stable_platform_prefix,
            local_recipe.adapter.stable_platform_prefix
        );
        assert_eq!(
            recipe.adapter.exact_token_cache_enabled,
            local_recipe.adapter.exact_token_cache_enabled
        );
        assert_eq!(recipe.behavior_profile.id, local_recipe.behavior_profile.id);
        assert_eq!(recipe.schema_mode, local_recipe.schema_mode);
        assert_eq!(recipe.profile.context_size, 74 * 1024);
        assert_eq!(result.research.model_identity.runtime, "Linux CUDA source");
        let mut expected = serde_json::to_value(&runtime).unwrap();
        expected["selected_profile"] = serde_json::to_value(&result.selected_profile).unwrap();
        expected["research"]["model_identity"] =
            serde_json::to_value(&result.research.model_identity).unwrap();
        assert_eq!(
            serde_json::to_value(&result).unwrap(),
            expected,
            "Only model selection and main model identity may change; every local tool/research input is retained"
        );
    }
}
