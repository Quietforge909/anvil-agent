//! Production activation binding over the exact native startup factory.
//! Transport generation may change; accepted model/cache/turn settings may not.
use super::super::super::OwnerApi;
use super::*;
use crate::{native_chat_dispatch::ThreadState, native_inference_recipe::NativeInferenceRecipe};
use std::sync::Weak;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecipeBinding {
    original_sha256: Sha256Digest,
    derived: NativeSupportingEvidence,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingRecord {
    version: u16,
    phase: String,
    process_sha256: Sha256Digest,
    receipt: NativeServiceBindingReceipt,
    recipes: BTreeMap<String, RecipeBinding>,
}
pub(in crate::service) struct NativeOwnerActivationHost {
    owner: Weak<OwnerApi>,
    root: PathBuf,
}
impl NativeOwnerActivationHost {
    pub(in crate::service) fn new(owner: &Arc<OwnerApi>, root: &Path) -> io::Result<Arc<Self>> {
        if owner.runtime_roster().is_none_or(|roster|roster.startup_source.is_none()) {
            return Err(fail("Production activation requires the verified native startup source"));
        }
        Ok(Arc::new(Self {
            owner: Arc::downgrade(owner),
            root: directory(root)?,
        }))
    }
    fn owner(&self) -> io::Result<Arc<OwnerApi>> {
        self.owner
            .upgrade()
            .ok_or_else(|| fail("Native owner has closed"))
    }
    fn record(&self, id: &str) -> io::Result<Option<BindingRecord>> {
        if !valid_id(id) {
            return Err(fail("Invalid binding service identity"));
        }
        let path = self.root.join(format!("binding-{id}.json"));
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind()==io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
            Ok(_) => (),
        }
        Ok(Some(serde_json::from_slice(&read(&path,MAX_JSON,true)?)?))
    }
    fn save(&self, id: &str, record: &BindingRecord) -> io::Result<()> {
        let name=format!("binding-{id}.json");
        let new=!self.root.join(&name).try_exists()?;
        publish(&self.root,&name,record,new)
    }
    fn immutable(
        &self,
        name: &str,
        value: &impl Serialize,
    ) -> io::Result<NativeSupportingEvidence> {
        let bytes = serde_json::to_vec(value)?;
        let pin = NativeSupportingEvidence {
            path: self.root.join(name),
            sha256: Sha256Digest::hash(&bytes),
        };
        if pin.path.try_exists()? {
            if pinned(&pin, true, MAX_JSON)? != bytes {
                return Err(fail("Retained runtime generation bytes changed"));
            }
        } else {
            publish(&self.root, name, value, true)?;
        }
        Ok(pin)
    }
    fn live(&self, owner: &OwnerApi, service: &NativeAgentServiceDescriptor) -> io::Result<bool> {
        let ingress = owner
            .chat_ingress()
            .ok_or_else(|| fail("Native runtime is not attached"))?;
        for state in ingress.coordinator.active() {
            if !state.preparing&&!state.thread.as_ref().is_some_and(|t|matches!(t.thread_state,ThreadState::Starting|ThreadState::Running)){continue;}
            if service.members.iter().any(|m|m.agent_id==state.binding.agent_id||state.selection.as_ref().is_some_and(|s|s.inference_recipe_sha256==m.inference_recipe_sha256)){return Ok(true);}
            let chat=owner.registry.lock().map_err(|_|fail("Owner registry unavailable"))?.chat(&state.binding.chat_id).map_err(fail)?;
            let selection=ingress.coordinator.chat_model_selection(&chat)?;
            if service.members.iter().any(|m|m.agent_id==selection.variant.source_agent_id){return Ok(true);}
        }
        Ok(false)
    }
    fn effective(&self, owner: &OwnerApi, record: &BindingRecord) -> io::Result<bool> {
        let ingress = owner
            .chat_ingress()
            .ok_or_else(|| fail("Native runtime is not attached"))?;
        for (agent, binding) in &record.recipes {
            let Some(actual) = ingress
                .coordinator
                .effective_runtime_recipe(agent, binding.original_sha256)?
            else {
                return Ok(false);
            };
            if actual.path != binding.derived.path || actual.sha256 != binding.derived.sha256 {
                return Ok(false);
            }
            pinned(&actual, true, MAX_JSON)?;
        }
        Ok(!record.recipes.is_empty())
    }
    fn verify_request(&self, request: &NativeServiceBindingRequest) -> io::Result<()> {
        self.verify(&request.service)?;
        let process = digest(&request.process)?;
        if request.process.version != 1 || request.process.process_id==0 || !uuid(&request.process.operation_id)
            || request.process.start_identity.is_empty() || request.process.start_identity.len()>1024
            || request.process.start_identity.chars().any(char::is_control)
            || request.readiness.version != 1
            || request.readiness.descriptor_sha256 != request.descriptor_sha256
            || request.readiness.process_sha256 != process
            || digest(&request.readiness)? != request.readiness_sha256
            || request.readiness.address != request.service.readiness.address
            || request.readiness.model_alias != request.service.readiness.model_alias
            || request.process.service_id != request.service.service_id
            || request.process.engine_identity_sha256 != request.service.engine_identity_sha256
        {
            return Err(fail(
                "Native binding does not retain this exact process/readiness observation",
            ));
        }
        let owner = self.owner()?;
        let pin=owner.selected_native_service(&request.service.service_id)?;
        if pin.sha256 != request.descriptor_sha256 {
            return Err(fail("Service descriptor selection changed"));
        }
        if request.process.descriptor_sha256 != request.descriptor_sha256 {
            let process = request
                .service
                .retained_process
                .as_ref()
                .ok_or_else(|| fail("Process belongs to an unselected older service"))?;
            let provenance = request
                .service
                .retained_process_source
                .as_ref()
                .ok_or_else(|| fail("Borrowed process provenance is absent"))?;
            if process != &request.process || provenance.sha256 != process.descriptor_sha256 {
                return Err(fail("Borrowed process identity changed"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn first_binding_intent_reopens_without_inventing_runtime_effects_and_immutable_bytes_stay_fixed() {
        let temp=tempfile::tempdir().unwrap();
        let path=temp.path().canonicalize().unwrap().join("bindings");
        let host=NativeOwnerActivationHost{owner:Weak::new(),root:directory(&path).unwrap()};
        assert!(host.record("service-1").unwrap().is_none());
        assert_eq!(std::fs::read_dir(&path).unwrap().count(),0);
        let receipt=NativeServiceBindingReceipt{version:1,descriptor_sha256:Sha256Digest::hash(b"descriptor"),process_sha256:Sha256Digest::hash(b"synthetic-process"),readiness_sha256:Sha256Digest::hash(b"readiness"),runtime_bindings:BTreeMap::new()};
        let mut record=BindingRecord{version:1,phase:"binding".into(),process_sha256:receipt.process_sha256,receipt,recipes:BTreeMap::new()};
        host.save("service-1",&record).unwrap();
        let reopened=NativeOwnerActivationHost{owner:Weak::new(),root:directory(&path).unwrap()};
        assert_eq!(reopened.record("service-1").unwrap().unwrap().phase,"binding");
        assert!(reopened.owner().is_err(),"a retained intent is not a live factory or successful attachment");
        record.phase="unbound".into();reopened.save("service-1",&record).unwrap();
        assert_eq!(host.record("service-1").unwrap().unwrap().phase,"unbound");
        let pin=host.immutable("proof.json",&json!({"generation":"one"})).unwrap();
        assert!(private_fs::is_owner_private(&pin.path).unwrap());
        assert_eq!(host.immutable("proof.json",&json!({"generation":"one"})).unwrap().sha256,pin.sha256);
        assert!(host.immutable("proof.json",&json!({"generation":"two"})).is_err());
        assert_eq!(pinned(&pin,true,MAX_JSON).unwrap(),serde_json::to_vec(&json!({"generation":"one"})).unwrap());
    }
}
impl NativeAgentActivationHost for NativeOwnerActivationHost {
    fn prepare_transport(&self,service:&NativeAgentServiceDescriptor)->io::Result<()> {
        #[cfg(windows)]
        if service.adapter.executable.path.file_name().is_some_and(|n|n.to_string_lossy().eq_ignore_ascii_case("wsl.exe")) {
            let args=&service.adapter.arguments;
            let distro=args.windows(2).find(|p|p[0]=="--distribution").map(|p|p[1].as_str()).ok_or_else(||fail("Local WSL distribution absent"))?;
            self.owner()?.retain_wsl_session(distro)?;
        }
        Ok(())
    }
    fn stop_work_for_removal(&self,ids:&[String],connections:&[String])->io::Result<bool> {
        let owner=self.owner()?;let ingress=owner.chat_ingress().ok_or_else(||fail("Native owner control unavailable"))?;
        let chats=owner.registry.lock().map_err(|_|fail("Saved owner chats unavailable"))?.chats(false).map_err(fail)?;
        let mut settled=true;
        for chat in chats {
            let snapshot=ingress.coordinator.snapshot(&chat)?;
            let active=snapshot.as_ref().is_some_and(|s|s.preparing||s.thread.as_ref().is_some_and(|t|matches!(t.thread_state,ThreadState::Starting|ThreadState::Running)));
            let retained_slot=ingress.coordinator.execution_slot(&chat)?;
            let lease=snapshot.as_ref().and_then(|s|s.worker.as_ref()).and_then(|worker|worker.agent_lease.as_ref());
            let matches=match ingress.coordinator.chat_model_selection(&chat) {
                Ok(selection)=>{let a=selection.variant.agent()?;ids.contains(&a.agent_id)||connections.iter().any(|c|a.connection_id.as_ref().unwrap_or(&selection.variant.startup.defaults.connection_id)==c)},
                Err(_)if !active=>continue,
                Err(_)if retained_slot.as_ref().is_some_and(|slot|ids.contains(slot))||lease.is_some_and(|lease|ids.contains(&lease.agent_id)||connections.contains(&lease.connection_id))=>true,
                Err(error)=>return Err(fail(format!("Active execution selection needs reconciliation before stop: {error}"))),
            };
            if !matches {continue;}
            let(code,value)=owner.chat_control("POST","/api/stop",&serde_json::to_vec(&json!({"chat_id":chat.id}))?);
            if code!=200{return Err(fail(format!("Owner Stop was not accepted ({code}): {value}")));}
            if ingress.coordinator.snapshot(&chat)?.is_some_and(|s|s.preparing||s.thread.is_some_and(|t|matches!(t.thread_state,ThreadState::Starting|ThreadState::Running))){settled=false;}
        }Ok(settled)
    }
    fn cancel_jobs_for_removal(&self,connections:&[String])->io::Result<bool> {
        let owner=self.owner()?;
        #[cfg(windows)]
        if let Some(jobs)=owner.connector_job_service(){return jobs.cancel_for_removal(connections);}
        Ok(true)
    }
    fn remove_metadata(&self,record:&crate::native_owner_retirement::Record)->io::Result<()> {
        let owner=self.owner()?;let(agent_root,connector_root)=owner.native_control_roots().map_err(|(_,v)|fail(v))?;
        let state=agents::inspect_readonly(&agent_root).map_err(fail)?.unwrap_or_else(||json!({"agents":[]}));
        for slot in &record.requested_slots {if state["agents"].as_array().and_then(|rows|rows.iter().find(|r|r["id"]==slot.id)).is_some_and(|r|r["config_hash"]!=json!(slot.config_hash)){return Err(fail("Owner changed a requested slot; stale removal cannot delete its replacement"));}}
        if let Some(expected)=&record.connection {
            let state=crate::connectors::execute(&connector_root,&serde_json::to_vec(&json!({"action":"list"}))?).map_err(fail)?;
            if let Some(current)=state["connections"].as_array().and_then(|rows|rows.iter().find(|r|r["id"]==expected.id)) {if crate::connectors::configuration_identity(current).map_err(fail)?!=expected.config_hash{return Err(fail("Owner replaced this connection after removal was requested"));}}
        }
        #[cfg(windows)]
        if let Some(jobs)=owner.connector_job_service(){jobs.withdraw_for_removal(&record.affected_connections,&record.id)?;}
        agents::invalidate_configurations(&agent_root,&record.affected_slots.iter().map(|s|(s.id.clone(),s.config_hash)).collect::<Vec<_>>(),"owner removed shared allocation metadata").map_err(fail)?;
        for slot in &record.requested_slots {agents::execute(&agent_root,&serde_json::to_vec(&json!({"action":"remove","id":slot.id}))?).map_err(fail)?;}
        if let Some(connection)=&record.connection {crate::connectors::execute(&connector_root,&serde_json::to_vec(&json!({"action":"remove","id":connection.id}))?).map_err(fail)?;}
        Ok(())
    }
    fn verify(&self, service: &NativeAgentServiceDescriptor) -> io::Result<()> {
        let owner = self.owner()?;
        service.validate(&owner.host_id,&service.service_id)?;
        let ingress = owner
            .chat_ingress()
            .ok_or_else(|| fail("Native runtime is not attached"))?;
        let roster = owner
            .runtime_roster()
            .ok_or_else(|| fail("Native startup roster is unavailable"))?;
        let selected = owner.selected_native_service(&service.service_id)?;
        let retained: NativeAgentServiceDescriptor =
            serde_json::from_slice(&pinned(&selected, true, MAX_JSON)?)?;
        if serde_json::to_value(retained)? != serde_json::to_value(service)?
            || service.execution_host_id != owner.host_id
        {
            return Err(fail("Trusted native service selection changed"));
        }
        if let Some(process) = &service.retained_process {
            let source = service
                .retained_process_source
                .as_ref()
                .ok_or_else(|| fail("Borrowed engine provenance is absent"))?;
            let old: NativeAgentServiceDescriptor =
                serde_json::from_slice(&pinned(source, true, MAX_JSON)?)?;
            if source.sha256 != process.descriptor_sha256
                || old.service_id != service.service_id
                || old.execution_host_id != service.execution_host_id
                || old.engine_identity_sha256 != service.engine_identity_sha256
                || old.readiness.address != service.readiness.address
                || old.readiness.model_alias != service.readiness.model_alias
                || serde_json::to_value(old.members)? != serde_json::to_value(&service.members)?
            {
                return Err(fail(
                    "Borrowed engine does not prove this exact retained topology and profile",
                ));
            }
        }
        for member in &service.members {
            let agent=owner.selected_native_service_agent(&service.service_id,&member.agent_id)?;
            if agent.model != member.model
                || agent
                    .connection_id
                    .as_ref()
                    .unwrap_or(&ingress.connection_id)
                    != &member.connection_id
                || agent.runtime_manifest.sha256 != member.runtime_manifest_sha256
                || agent.inference_recipe.sha256 != member.inference_recipe_sha256
                || agent.behavior_profile.manifest_sha256 != member.behavior_profile_sha256
            {
                return Err(fail(
                    "Service member differs from the retained complete native profile",
                ));
            }
            let Some(crate::native_launch_authority::NativeLaunchSelection::Registered {
                expected_config_hash,
                ..
            }) = &agent.launch_authority
            else {
                return Err(fail(
                    "Native service activation requires its explicit registered-slot authority",
                ));
            };
            if *expected_config_hash != member.config_hash {
                return Err(fail("Service member configuration changed"));
            }
            pinned(&agent.runtime_manifest, false, 16 * 1024 * 1024)?;
            let recipe: NativeInferenceRecipe =
                serde_json::from_slice(&pinned(&agent.inference_recipe, false, 16 * 1024 * 1024)?)?;
            if recipe.connector_address != service.readiness.address
                || recipe.profile.model_alias != service.readiness.model_alias
                || digest(&recipe.profile.identity)? != service.engine_identity_sha256
            {
                return Err(fail(
                    "Service transport or engine identity differs from its native factory",
                ));
            }
        }
        Ok(())
    }
    fn idle(&self, service: &NativeAgentServiceDescriptor) -> io::Result<bool> {
        self.verify(service)?;
        let owner = self.owner()?;
        Ok(!self.live(&owner, service)?)
    }
    fn agent_idle(&self, service: &NativeAgentServiceDescriptor, agent: &str) -> io::Result<bool> {
        self.verify(service)?;
        if !service
            .members
            .iter()
            .any(|member| member.agent_id == agent)
        {
            return Err(fail("Agent is outside this service"));
        }
        let owner = self.owner()?;
        let ingress = owner
            .chat_ingress()
            .ok_or_else(|| fail("Native runtime unavailable"))?;
        for state in ingress.coordinator.active() {
            if !state.preparing&&!state.thread.as_ref().is_some_and(|t|matches!(t.thread_state,ThreadState::Starting|ThreadState::Running)){continue;}
            if state.binding.agent_id==agent{return Ok(false);}
            let chat=owner.registry.lock().map_err(|_|fail("Owner registry unavailable"))?.chat(&state.binding.chat_id).map_err(fail)?;
            if ingress.coordinator.chat_model_selection(&chat)?.variant.source_agent_id==agent{return Ok(false);}
        }
        Ok(true)
    }
    fn observe_binding(
        &self,
        request: &NativeServiceBindingRequest,
    ) -> io::Result<Option<NativeServiceBindingReceipt>> {
        self.verify_request(request)?;
        let owner = self.owner()?;
        let Some(record) = self.record(&request.service.service_id)? else {
            return Ok(None);
        };
        if record.version != 1
            || record.phase != "bound"
            || record.process_sha256 != digest(&request.process)?
            || !self.effective(&owner, &record)?
        {
            return Ok(None);
        }
        // Fresh health bytes can differ without changing this exact process generation.
        let mut receipt = record.receipt;
        receipt.readiness_sha256 = request.readiness_sha256;
        Ok(Some(receipt))
    }
    fn bind(
        &self,
        request: &NativeServiceBindingRequest,
    ) -> io::Result<NativeServiceBindingReceipt> {
        let owner = self.owner()?;
        let _gate = owner
            .ingress_gate
            .lock()
            .map_err(|_| fail("Owner lifecycle unavailable"))?;
        self.verify_request(request)?;
        if let Some(receipt) = self.observe_binding(request)? {
            return Ok(receipt);
        }
        if self.live(&owner, &request.service)? {
            return Err(fail(
                "Wait for the selected service's actual workers to stop before changing its runtime generation",
            ));
        }
        if let Some(mut record) = self.record(&request.service.service_id)? {
            if matches!(record.phase.as_str(), "binding" | "bound")
                && record.process_sha256 == digest(&request.process)?
                && record.receipt.descriptor_sha256 == request.descriptor_sha256
            {
                let ingress = owner
                    .chat_ingress()
                    .ok_or_else(|| fail("Native runtime unavailable"))?;
                for (agent, binding) in &record.recipes {
                    ingress.coordinator.install_runtime_recipe(
                        agent,
                        binding.original_sha256,
                        &binding.derived,
                    )?;
                }
                record.phase = "bound".into();
                record.receipt.readiness_sha256 = request.readiness_sha256;
                self.save(&request.service.service_id, &record)?;
                return Ok(record.receipt);
            }
        }
        let roster = owner
            .runtime_roster()
            .ok_or_else(|| fail("Native roster unavailable"))?;
        let process_sha = digest(&request.process)?;
        let generation = format!("native-activation-{process_sha}");
        let ready = self.immutable(
            &format!("ready-{process_sha}-{}.json", request.readiness_sha256),
            &request.readiness,
        )?;
        let runtime=self.immutable(&format!("runtime-{process_sha}-{}.json",request.readiness_sha256),&json!({"schema":"local-ai.native-activated-runtime.v1","process":request.process,"engine_identity_sha256":request.service.engine_identity_sha256,"readiness_sha256":request.readiness_sha256,"generation":generation,"mapped_objects":null}))?;
        let mut recipes = BTreeMap::new();
        let mut runtime_bindings = BTreeMap::new();
        for member in &request.service.members {
            let agent=owner.selected_native_service_agent(&request.service.service_id,&member.agent_id)?;
            let mut recipe: NativeInferenceRecipe =
                serde_json::from_slice(&pinned(&agent.inference_recipe, false, 16 * 1024 * 1024)?)?;
            recipe.attachment.runtime_generation = generation.clone();
            recipe.attachment.readiness_evidence_sha256 = ready.sha256;
            recipe.attachment.runtime_evidence_sha256 = runtime.sha256;
            // A lifecycle adapter process ID is not assumed to be an inference-host PID.
            recipe.attachment.inference_host_process_id = None;
            recipe.readiness_source = ready.clone();
            recipe.runtime_source = runtime.clone();
            let derived = self.immutable(
                &format!(
                    "recipe-{}-{process_sha}-{}.json",
                    member.agent_id, request.readiness_sha256
                ),
                &recipe,
            )?;
            recipes.insert(
                member.agent_id.clone(),
                RecipeBinding {
                    original_sha256: agent.inference_recipe.sha256,
                    derived,
                },
            );
            runtime_bindings.insert(member.agent_id.clone(), agent.runtime_manifest.sha256);
        }
        let receipt = NativeServiceBindingReceipt {
            version: 1,
            descriptor_sha256: request.descriptor_sha256,
            process_sha256: process_sha,
            readiness_sha256: request.readiness_sha256,
            runtime_bindings,
        };
        let mut record = BindingRecord {
            version: 1,
            phase: "binding".into(),
            process_sha256: process_sha,
            receipt: receipt.clone(),
            recipes,
        };
        self.save(&request.service.service_id, &record)?;
        let ingress = owner
            .chat_ingress()
            .ok_or_else(|| fail("Native runtime unavailable"))?;
        for (agent, binding) in &record.recipes {
            ingress.coordinator.install_runtime_recipe(
                agent,
                binding.original_sha256,
                &binding.derived,
            )?;
        }
        record.phase = "bound".into();
        self.save(&request.service.service_id, &record)?;
        Ok(receipt)
    }
    fn unbind(
        &self,
        request: &NativeServiceBindingRequest,
        receipt: &NativeServiceBindingReceipt,
    ) -> io::Result<()> {
        let owner = self.owner()?;
        let _gate = owner
            .ingress_gate
            .lock()
            .map_err(|_| fail("Owner lifecycle unavailable"))?;
        self.verify_request(request)?;
        let Some(mut record) = self.record(&request.service.service_id)? else {
            return Ok(());
        };
        if record.phase == "unbound" {
            return Ok(());
        }
        if record.process_sha256 != receipt.process_sha256
            || record.receipt.descriptor_sha256 != receipt.descriptor_sha256
        {
            // Compare-and-swap cleanup: the requested old binding is already
            // absent. Preserve the newer generation and all of its recipes.
            // Callers independently reconcile/stop only their exact process.
            return Ok(());
        }
        if self.live(&owner, &request.service)? {
            return Err(fail(
                "Actual workers still use this native runtime generation",
            ));
        }
        let ingress = owner
            .chat_ingress()
            .ok_or_else(|| fail("Native runtime unavailable"))?;
        for (agent, binding) in &record.recipes {
            ingress.coordinator.remove_runtime_recipe_if_current(
                agent,
                binding.original_sha256,
                &binding.derived,
            )?;
        }
        record.phase = "unbound".into();
        self.save(&request.service.service_id, &record)
    }
}
