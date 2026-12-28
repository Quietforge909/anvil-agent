//! Native capacity choices originate only in independently verified full-platform jobs.
//! An allocation bound is not a measurement, and a measurement never starts a task.
use super::*;
#[path = "native_capacity_campaign.rs"]
mod campaign;
use std::collections::BTreeMap;

fn draft_estimate(drafts:&[Value],reserve_mib:u64,catalogs:&[Value],costs:&[Value])->Result<Value,String> {
    if drafts.is_empty() || drafts.len()>64 || !(512..=16384).contains(&reserve_mib) || drafts.iter().filter_map(|a|a["id"].as_str()).collect::<BTreeSet<_>>().len()!=drafts.len() {
        return Err("Choose 1–64 distinct draft agents and a 512–16,384 MiB planning reserve".into());
    }
    let mut groups=BTreeMap::<(String,String,String),Vec<&Value>>::new();
    let mut devices=Vec::new();let mut ram_by_host=BTreeMap::new();let mut missing=Vec::new();
    for draft in drafts {
        crate::agents::validate_slot_configuration(draft)?;
        let connection=draft["connection_id"].as_str().unwrap();let gpu=draft["gpu"].as_str().unwrap();let profile=draft["profile"].as_str().unwrap();
        groups.entry((connection.into(),gpu.into(),profile.into())).or_default().push(draft);
    }
    let mut summary=Vec::new();
    for ((connection,gpu,profile),members) in &groups {
        summary.push(json!({"connection_id":connection,"gpu":gpu,"profile":profile,"agents":members.iter().map(|a|&a["id"]).collect::<Vec<_>>(),"context_tokens":members.iter().map(|a|a["context_tokens"].as_u64().unwrap()).sum::<u64>(),"shared_model_instances":1}));
        if !costs.iter().any(|cost|cost["profile"]==*profile) {missing.push(format!("Memory geometry for {profile}"));}
        let cap=catalogs.iter().find(|c|c["connection_id"]==*connection);
        let device=cap.and_then(|c|c["gpus"].as_array()).and_then(|gpus|gpus.iter().find(|g|g["id"]==*gpu));
        if let Some(total)=device.and_then(|d|d["vram_mib"].as_u64()).filter(|n|*n>0) {
            if !devices.iter().any(|d:&Value|d["connection_id"]==*connection&&d["gpu"]==*gpu) {
                // Total capacity is a planning budget, not a claim of free VRAM.
                devices.push(json!({"connection_id":connection,"gpu":gpu,"total_mib":total,"available_mib":total,"host_key":connection}));
            }
        } else {missing.push(format!("GPU memory capacity for {connection}/{gpu}"));}
        if let Some(ram)=cap.and_then(|c|c["ram_free_mib"].as_u64().or_else(||c["ram_mib"].as_u64())).filter(|n|*n>0) {ram_by_host.insert(connection.clone(),ram);}else{missing.push(format!("Host RAM capacity for {connection}"));}
    }
    missing.sort();missing.dedup();
    let mut result=if missing.is_empty(){
        crate::agents::estimate_draft_configuration(&json!({"agents":drafts,"devices":devices,"costs":costs,"ram_available_mib":ram_by_host.values().copied().min().unwrap_or(0),"ram_by_host":ram_by_host,"reserve_mib":reserve_mib}))?
    } else {json!({"status":"estimate_incomplete","advisory":true,"estimate_complete":false,"devices":[],"groups":summary,"missing_inputs":missing,"inference_started":false,"registration_changed":false})};
    result["reserve_mib"]=json!(reserve_mib);
    result["draft_agents"]=json!(drafts.len());
    result["total_context_tokens"]=json!(drafts.iter().map(|a|a["context_tokens"].as_u64().unwrap()).sum::<u64>());
    result["assumptions"]=json!(["Weights are shared once per host/GPU/profile group; context and per-sequence buffers are counted separately.","Capacity uses retained calibration and total VRAM, not a live free-memory measurement. Observed fixed buffers can include other GPU applications or loaded profiles; their changing use can reduce headroom.","An estimate never enables agents or requires qualification. Optional benchmark results remain separate."]);
    if missing.is_empty() && groups.len()==1 {
        let profile=drafts[0]["profile"].as_str().unwrap();
        if let Some(cost)=costs.iter().find(|c|c["profile"]==profile) {
            let registered=catalogs.iter().flat_map(|c|c["gpus"].as_array().into_iter().flatten()).flat_map(|g|g["profiles"].as_array().into_iter().flatten()).filter(|p|p["id"]==profile).filter_map(|p|p["context_ceiling"].as_u64()).min().unwrap_or(262144);
            let ceiling=cost["max_context"].as_u64().unwrap_or(262144).min(registered).min(262144) as u32;
            let workers=75776_u32;
            let fixed=drafts.iter().filter(|a|a["role"]=="manager").cloned().collect::<Vec<_>>();
            let estimate=|agents:&[Value]|crate::agents::estimate_draft_configuration(&json!({"agents":agents,"devices":devices,"costs":costs,"ram_available_mib":ram_by_host.values().copied().min().unwrap_or(0),"ram_by_host":ram_by_host,"reserve_mib":reserve_mib})).is_ok_and(|v|v["status"]=="estimated_fit");
            let mut max_agents=None;
            if ceiling>=workers {
                for count in fixed.len().max(1)..=cost["max_sequences"].as_u64().unwrap_or(64).min(64) as usize {
                    let mut candidates=fixed.clone();let mut next=1;
                    while candidates.len()<count {
                        let mut worker=drafts[0].clone();
                        while candidates.iter().any(|a|a["id"]==format!("R{next}")){next+=1;}
                        worker["id"]=json!(format!("R{next}"));worker["role"]=json!("worker");worker["context_tokens"]=json!(workers);next+=1;candidates.push(worker);
                    }
                    if estimate(&candidates){max_agents=Some(count);}
                }
            }
            let mut low=32_u32;let mut high=ceiling/1024;let mut max_worker_context=None;
            if drafts.iter().any(|a|a["role"]!="manager") {
                while low<=high {
                    let mid=low+(high-low)/2;let mut candidates=drafts.to_vec();
                    for a in &mut candidates {if a["role"]!="manager"{a["context_tokens"]=json!(mid*1024);}}
                    if estimate(&candidates){max_worker_context=Some(mid*1024);low=mid+1;}else{if mid==0{break;}high=mid-1;}
                }
            }
            result["recommendation"]=json!({"status":"estimated","max_agents_at_worker_context":max_agents,
                "worker_context_tokens":workers,"preserved_managers":fixed.iter().map(|a|json!({"id":a["id"],"context_tokens":a["context_tokens"]})).collect::<Vec<_>>(),
                "max_worker_context_for_selected_count":max_worker_context,"not_hardware_maximum":true,
                "manual_override_allowed":true,"note":"Bounded arithmetic only. New sequence counts can have uncalibrated compute-buffer peaks; this is not a measured capacity limit."});
        }
    }
    Ok(result)
}

fn save_reserve_budget(root:&Path,ids:&[String],amount:u64)->io::Result<Value> {
    if ids.is_empty()||ids.len()>64||!(512..=16384).contains(&amount){return Err(error("Choose saved agents and a 512–16,384 MiB reserve"));}
    let slots=crate::agents::inspect_readonly(root).map_err(error)?.ok_or_else(||error("Saved slots absent"))?;
    let path=root.join("resource-budgets.json");
    let mut budgets:Value=if path.is_file(){if std::fs::metadata(&path)?.len()>65536{return Err(error("Resource budget file exceeds its metadata limit"));}serde_json::from_slice(&std::fs::read(&path)?)?}else{json!({})};
    if !budgets.is_object(){return Err(error("Resource budget metadata must be an object"));}
    for id in ids {
        let agent=slots["agents"].as_array().and_then(|a|a.iter().find(|a|a["id"]==*id)).ok_or_else(||error("Selected slot removed before Apply"))?;
        let connection=agent["connection_id"].as_str().ok_or_else(||error("Slot connection absent"))?;let gpu=agent["gpu"].as_str().ok_or_else(||error("Slot GPU absent"))?;
        if budgets.get(connection).is_none(){budgets[connection]=json!({});}budgets[connection][gpu]=json!(amount);
    }
    let directory=local_ai_host::filesystem::Root::open(root)?;
    crate::private_state::atomic_pointer(&directory,"resource-budgets.json",&serde_json::to_vec(&budgets)?)?;
    Ok(json!({"reserve_mib":amount,"ids":ids,"saved":true,"inference_started":false,"meaning":"Owner headroom target for setup/fit; this does not claim actual free VRAM or stop active work."}))
}

fn calibration_from_observation(record:&Value,profile:&str)->Option<Value> {
    if record["version"]!=1 || record["profile"]!=profile {return None;}
    let identity=&record["identity"];let gpu=&record["gpu"];
    let argv=identity["argv"].as_array()?;
    let total=gpu["total_mib"].as_u64()?;let free=gpu["free_mib"].as_u64()?;
    let kv=record["kv_cache_mib"].as_f64().filter(|v|v.is_finite()&&*v>0.)?;
    let tokens=identity["engine_kv_tokens"].as_u64().filter(|n|*n>0)?;
    let weights=identity["gpu_model_budget_mib"].as_u64().or_else(||
        (identity["model_weight_placement"]=="gpu").then(||identity["model_bytes"].as_u64().map(|v|v.div_ceil(1024*1024))).flatten())?;
    if free>total || weights>total || kv>total as f64 {return None;}
    let used=total-free;let kv_mib=kv.ceil() as u64;
    if used<weights+kv_mib {return None;}
    let source=identity["model_sha256"].as_str()?;
    let runtime=identity["runtime_revision"].as_str()?;
    let total_weights=identity["model_bytes"].as_u64()?.div_ceil(1024*1024);
    let host_weights=if identity["cpu_expert_offload"]==true {total_weights.saturating_sub(weights)}else{0};
    let host_cache=identity["host_prompt_cache_mib"].as_u64().unwrap_or(0);
    Some(json!({"profile":profile,"weights_mib":weights,"fixed_mib":used-weights-kv_mib,
        "kv_bytes_per_token":((kv*1024.*1024.)/tokens as f64).ceil() as u64,
        "per_sequence_mib":0,"host_cache_mib":host_weights+host_cache,
        "uniform_context":!argv.iter().any(|v|v=="--kv-unified"),
        "max_context":262144,"max_sequences":64,"identity":format!("{source}:{runtime}"),
        "resident_mib":0,"reference_sequences":0,"token_capacity":0}))
}

fn choice(proof: &Value, slots: &Value, reserve: u64) -> io::Result<Value> {
    if !matches!(proof["version"].as_u64(), Some(1 | 2)) || proof["scope"] != "production" {
        return Err(error("Capacity requires a Production foreground proof"));
    }
    let trials = proof["trials"]
        .as_array()
        .filter(|a| !a.is_empty() && a.len() <= 64)
        .ok_or_else(|| error("Capacity proof has no actual successful turns"))?;
    let variants = proof["admitted_variants"]
        .as_array()
        .ok_or_else(|| error("Capacity exact variants absent"))?;
    let free = proof["minimum_free_mib"]
        .as_u64()
        .filter(|f| *f >= reserve)
        .ok_or_else(|| error("Capacity result does not preserve the current owner reserve"))?;
    if variants.len() != trials.len() {
        return Err(error("Capacity cohort/turn count mismatch"));
    }
    let rows = slots["agents"]
        .as_array()
        .ok_or_else(|| error("Current saved slots absent"))?;
    let mut ids = vec![];
    let mut contexts = vec![];
    let mut hashes = BTreeMap::new();
    let mut cohort = None;
    for v in variants {
        let variant: crate::native_chat_startup::NativeModelVariant =
            serde_json::from_value(v.clone())?;
        let agent = variant.agent()?;
        let Some(crate::native_launch_authority::NativeLaunchSelection::Registered {
            agent_id,
            expected_config_hash,
            ..
        }) = &agent.launch_authority
        else {
            return Err(error("Measured member has no registered authority"));
        };
        if agent_id != &agent.agent_id
            || hashes
                .insert(agent_id.clone(), *expected_config_hash)
                .is_some()
        {
            return Err(error("Ambiguous measured member"));
        }
        if !trials.iter().any(|t| {
            t["agent_id"] == *agent_id
                && t["config_hash"] == json!(expected_config_hash)
                && t["model_turn_id"].is_string()
                && t["checkpoint_sha256"].is_string()
                && t["output"].is_object()
        }) {
            return Err(error("Measured member lacks its actual trial lineage"));
        }
        let row = rows
            .iter()
            .find(|r| r["id"] == *agent_id && r["config_hash"] == json!(expected_config_hash))
            .ok_or_else(|| error("Measured configuration changed or was removed"))?;
        let group = (
            row["connection_id"].clone(),
            row["gpu"].clone(),
            row["profile"].clone(),
        );
        if cohort.as_ref().is_some_and(|old| old != &group) {
            return Err(error("Select one measured shared-engine cohort"));
        }
        cohort = Some(group);
        ids.push(agent_id.clone());
        contexts.push(agent.model.context_tokens);
    }
    ids.sort();
    let minimum = *contexts.iter().min().unwrap();
    let maximum = *contexts.iter().max().unwrap();
    let (connection, gpu, profile) = cohort.unwrap();
    Ok(
        json!({"agents":ids.len(),"ids":ids,"contexts":contexts,"context_each":if minimum==maximum{Some(minimum)}else{None},"uniform_context":minimum==maximum,"minimum_context":minimum,"maximum_context":maximum,"min_free_mib":free,"reserve_mib":reserve,"connection_id":connection,"gpu":gpu,"profile":profile,"status":"measured_fit","proof_id":digest(&hashes)?,"configuration_hashes":hashes,"inference_started":false}),
    )
}
pub(in crate::service) fn reserve(root: &Path, slots: &Value) -> io::Result<u64> {
    let path = root.join("resource-budgets.json");
    let budgets = if path.try_exists()? {
        let pin = NativeSupportingEvidence {
            sha256: Sha256Digest::hash(&std::fs::read(&path)?),
            path,
        };
        serde_json::from_slice::<Value>(&read(&pin)?)?
    } else {
        json!({})
    };
    slots["agents"]
        .as_array()
        .ok_or_else(|| error("Saved slots absent"))?
        .iter()
        .map(|r| {
            let amount = budgets
                .get(
                    r["connection_id"]
                        .as_str()
                        .ok_or_else(|| error("Slot connection absent"))?,
                )
                .and_then(|b| b.get(r["gpu"].as_str().unwrap_or("")));
            let n = match amount {
                None => 1024,
                Some(v) => v.as_u64().ok_or_else(|| error("Invalid owner reserve"))?,
            };
            if !(512..=16384).contains(&n) {
                return Err(error("Invalid owner reserve"));
            }
            Ok(n)
        })
        .collect::<io::Result<Vec<_>>>()
        .map(|v| v.into_iter().max().unwrap_or(1024))
}
impl NativeConnectorJobService {
    pub(in crate::service) fn save_capacity_reserve(&self,ids:&[String],amount:u64)->io::Result<Value> {save_reserve_budget(&self.agent_root,ids,amount)}
    /// Read-only draft planning from retained calibration and catalog geometry.
    /// No installer/source qualification, model probe, registry write or launch.
    pub(in crate::service) fn estimate_capacity(
        &self, drafts:&[Value], reserve_mib:u64, catalogs:&[Value],
    ) -> io::Result<Value> {
        if drafts.is_empty() || drafts.len()>64 || !(512..=16384).contains(&reserve_mib) {
            return Err(error("Choose 1–64 agents and a 512–16,384 MiB VRAM reserve"));
        }
        for draft in drafts {crate::agents::validate_slot_configuration(draft).map_err(error)?;}
        let mut costs=Vec::new();
        let mut allowed_calibrations=BTreeMap::<String,String>::new();
        let mut catalogs=catalogs.to_vec();
        // Normal Setup already observed these buffers. Reuse that small receipt
        // rather than reading model payloads or launching a new benchmark.
        let mut observations=Vec::new();
        if self.root.is_dir(){for entry in std::fs::read_dir(&self.root)? {
            let path=entry?.path().join("memory-observation.json");
            if path.is_file()&&std::fs::metadata(&path)?.len()<=1024*1024 {
                if let Ok(value)=serde_json::from_slice::<Value>(&std::fs::read(path)?){observations.push(value);}
            }
        }}
        observations.sort_by_key(|r|std::cmp::Reverse(r["observed_at_ms"].as_i64().unwrap_or(0)));
        for draft in drafts {
            let connection_id=draft["connection_id"].as_str().unwrap();let profile=draft["profile"].as_str().unwrap();
            let (mut connection,_)=self.connection(connection_id)?;connection["configuration"]["profile"]=json!(profile);
            let canonical_gpu=self.host.validate_slot_draft(&connection,profile,draft["gpu"].as_str().unwrap(),draft["context_tokens"].as_u64().unwrap() as u32).ok().flatten().unwrap_or_else(||draft["gpu"].as_str().unwrap().to_owned());
            let expected=self.host.source(&connection,&NativeQualificationPurpose::Setup,&[]).ok();
            let Some(expected)=expected else{continue;};
            if let Ok(bytes)=read(&expected.model_registration) {
                if let Ok(registration)=serde_json::from_slice::<Value>(&bytes) {
                    if let (Some(model),Some(runtime))=(registration["model"]["model_sha256"].as_str(),registration["model"]["runtime_revision"].as_str()) {
                        allowed_calibrations.insert(profile.into(),format!("{model}:{runtime}"));
                    }
                }
            }
            let record=observations.iter().find(|r|r["connection_id"]==connection_id&&r["profile"]==profile
                &&r["source_identity_sha256"]==json!(expected.source_identity_sha256)
                &&r["configuration"]["gpu"].as_u64().map(|g|g.to_string()).as_deref()==Some(canonical_gpu.as_str()));
            if let Some(record)=record {
                if let Some(cost)=calibration_from_observation(record,profile) {
                    if !costs.iter().any(|old:&Value|old["profile"]==profile){costs.push(cost);}
                }
                if let Some(cap)=catalogs.iter_mut().find(|c|c["connection_id"]==connection_id) {
                    if let Some(device)=cap["gpus"].as_array_mut().and_then(|a|a.iter_mut().find(|g|g["id"]==draft["gpu"])) {
                        if device["vram_mib"].is_null(){device["vram_mib"]=record["gpu"]["total_mib"].clone();}
                    }
                    if cap["ram_mib"].is_null(){cap["ram_mib"]=record["ram_mib"].clone();}
                }
            }
        }
        for profile in drafts.iter().filter_map(|a|a["profile"].as_str()).collect::<BTreeSet<_>>() {
            let path=self.agent_root.join("calibrations").join(format!("{profile}.json"));
            if path.is_file() && std::fs::metadata(&path)?.len()<=1024*1024 {
                let value:Value=serde_json::from_slice(&std::fs::read(path)?)?;
                if value["cost"]["profile"]==profile && allowed_calibrations.get(profile).is_some_and(|identity|value["cost"]["identity"]==*identity) && !costs.iter().any(|old|old["profile"]==profile) {costs.push(value["cost"].clone());}
            }
            for catalog in &catalogs {
                for cost in catalog["costs"].as_array().into_iter().flatten() {
                    if cost["profile"]==profile && !costs.iter().any(|old|old["profile"]==profile) {costs.push(cost.clone());}
                }
            }
        }
        let mut result=draft_estimate(drafts,reserve_mib,&catalogs,&costs).map_err(error)?;
        result["geometry_source"]=json!("retained normal-setup observations or saved calibration; no model reads or benchmark");
        Ok(result)
    }
    fn measured_capacity(&self, id: &str) -> io::Result<Value> {
        let (intent, pin, progress) = self.retained(id)?;
        if !matches!(intent.purpose, NativeQualificationPurpose::Capacity)
            || progress.cancel_requested
        {
            return Err(error(
                "Select a completed non-cancelled native capacity job",
            ));
        }
        let job = registry(&self.connector_root, json!({"action":"job_get","id":id}))?;
        if job["phase"] != "ready" || job["detail"]["full_platform_verified"] != true {
            return Err(error(
                "Capacity job has not completed full-platform measurement",
            ));
        }
        let proof_pin: NativeSupportingEvidence =
            serde_json::from_value(job["detail"]["verification"].clone())?;
        let proof: Value = serde_json::from_slice(&read(&proof_pin)?)?;
        self.host.verify_qualification(&intent, &pin, &proof_pin)?;
        let slots = crate::agents::inspect_readonly(&self.agent_root)
            .map_err(error)?
            .ok_or_else(|| error("Current capacity slots absent"))?;
        let selected = proof["trials"]
            .as_array()
            .ok_or_else(|| error("Actual capacity trials absent"))?
            .iter()
            .filter_map(|t| t["agent_id"].as_str())
            .collect::<BTreeSet<_>>();
        let current = json!({"agents":slots["agents"].as_array().unwrap().iter().filter(|s|selected.contains(s["id"].as_str().unwrap_or(""))).cloned().collect::<Vec<_>>()});
        let mut option = choice(&proof, &current, reserve(&self.agent_root, &current)?)?;
        option["verification"] = json!(proof_pin);
        option["job_id"] = json!(id);
        Ok(option)
    }
    pub(in crate::service) fn capacity_jobs(&self) -> io::Result<Vec<Value>> {
        let snapshot = registry(&self.connector_root, json!({"action":"list"}))?;
        let mut jobs = vec![];
        for job in snapshot["jobs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|j| j["detail"]["qualification_purpose"] == "capacity")
        {
            let Some(id) = job["id"].as_str() else {
                continue;
            };
            if !self.contains_job(id) {
                continue;
            }
            let mut row = json!({"id":id,"kind":"capacity","ids":[],"status":job["phase"],"message":"Measuring the exact selected cohort with full-platform turns; no automatic count sweep claimed","result":{"choices":[]},"automatic_count_sweep":false});
            if let Ok((intent, _, _)) = self.retained(id) {
                if intent.capacity_campaign.is_some() {
                    continue;
                }
                row["ids"] = json!(
                    intent
                        .selected_slots
                        .iter()
                        .map(|s| s.id.clone())
                        .collect::<Vec<_>>()
                );
            }
            if job["phase"] == "ready" {
                match self.measured_capacity(id) {
                    Ok(option) => {
                        row["status"] = json!("complete");
                        row["message"] = json!(
                            "Measured choice ready; selecting it does not enable agents or start tasks"
                        );
                        row["result"]["choices"] = json!([option]);
                    }
                    Err(e) => {
                        row["status"] = json!("stale");
                        row["message"] = json!(e.to_string());
                    }
                }
            }
            jobs.push(row);
        }
        jobs.extend(self.capacity_campaign_snapshot()?);
        Ok(jobs)
    }
    pub(in crate::service) fn assess_capacity(&self, ids: &[String]) -> io::Result<Value> {
        if ids.is_empty()
            || ids.len() > 64
            || ids.iter().collect::<BTreeSet<_>>().len() != ids.len()
        {
            return Err(error("Select distinct saved slots to assess"));
        }
        let slots = crate::agents::inspect_readonly(&self.agent_root)
            .map_err(error)?
            .ok_or_else(|| error("Saved slots absent"))?;
        let mut selected = vec![];
        for id in ids {
            let row = slots["agents"]
                .as_array()
                .and_then(|r| r.iter().find(|r| r["id"] == *id))
                .ok_or_else(|| error("Selected slot removed"))?;
            let (connection, _) = self.connection(
                row["connection_id"]
                    .as_str()
                    .ok_or_else(|| error("Slot connection absent"))?,
            )?;
            let gpu = self.validate_slot_draft(
                &connection,
                row["profile"]
                    .as_str()
                    .ok_or_else(|| error("Slot profile absent"))?,
                row["gpu"]
                    .as_str()
                    .ok_or_else(|| error("Slot GPU absent"))?,
                row["context_tokens"]
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| error("Slot context absent"))?,
            )?;
            if gpu.is_none() {
                return Err(error(
                    "Selected tuple is outside trusted profile/device bounds",
                ));
            }
            selected.push(row.clone());
        }
        let wanted = ids.iter().collect::<BTreeSet<_>>();
        let jobs = self.capacity_jobs()?;
        let measured = jobs
            .iter()
            .filter_map(|j| j["result"]["choices"].as_array().and_then(|c| c.first()))
            .find(|c| {
                c["ids"].as_array().is_some_and(|r| {
                    r.len() == ids.len()
                        && r.iter().all(|id| {
                            id.as_str()
                                .is_some_and(|id| wanted.iter().any(|w| w.as_str() == id))
                        })
                })
            });
        match measured {
            Some(c) => Ok(
                json!({"status":"measured_fit","devices":[{"gpu":c["gpu"],"estimated_used_mib":null,"estimated_free_mib":c["min_free_mib"],"measured_free_mib":c["min_free_mib"],"reserve_mib":c["reserve_mib"],"measurement":"retained_full_platform_minimum"}],"choice":c,"inference_started":false,"current_free_mib":null}),
            ),
            None => Ok(
                json!({"status":"needs_measurement","devices":[],"trusted_bounds_validated":true,"selected":selected,"reason":"No current full-platform capacity measurement matches this exact cohort; run Capacity to measure it","inference_started":false}),
            ),
        }
    }
    pub(in crate::service) fn use_capacity(&self, id: &str, count: u32) -> io::Result<Value> {
        let option = self.measured_capacity(id)?;
        if option["agents"].as_u64() != Some(u64::from(count)) {
            return Err(error(
                "Select the exact measured cohort count; subsets were not measured",
            ));
        }
        self.prepare_capacity_owner_choice(id)?;
        let ids = option["ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        let (intent, pin, _) = self.retained(id)?;
        let proof_pin: NativeSupportingEvidence =
            serde_json::from_value(option["verification"].clone())?;
        self.host.admit_capacity_choice(&intent, &pin, &proof_pin)?;
        let result = crate::agents::execute(
            &self.agent_root,
            &serde_json::to_vec(
                &json!({"action":"prefer","ids":ids,"proof_id":option["proof_id"]}),
            )?,
        )
        .map_err(error)?;
        self.commit_capacity_owner_choice(id)?;
        Ok(
            json!({"selected":true,"choice":option,"preference":result,"activation_changed":false,"inference_started":false,"message":"Measured capacity preference selected; no enable or task-start request was sent"}),
        )
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn draft(id:&str,context:u32)->Value {json!({"id":id,"connection_id":"pod","gpu":"0","profile":"qwen","context_tokens":context,"role":"worker"})}
    #[test]
    fn draft_planning_is_honest_about_missing_geometry_and_uses_retained_setup_buffers() {
        let record=json!({"version":1,"profile":"qwen","gpu":{"total_mib":24576,"free_mib":2048},"kv_cache_mib":5000,
            "identity":{"engine_kv_tokens":200000,"gpu_model_budget_mib":16000,"model_bytes":36000000000_u64,
                "model_sha256":"model","runtime_revision":"runtime","cpu_expert_offload":true,"host_prompt_cache_mib":2000,"argv":["--kv-unified"]}});
        let cost=calibration_from_observation(&record,"qwen").unwrap();
        assert_eq!(cost["weights_mib"],16000);assert_eq!(cost["fixed_mib"],1528);
        assert_eq!(cost["kv_bytes_per_token"],26215);assert_eq!(cost["uniform_context"],false);
        assert!(calibration_from_observation(&record,"different-model").is_none());
        let drafts=[draft("M1",98304),draft("W1",75776)];
        let missing=draft_estimate(&drafts,1024,&[],&[]).unwrap();
        assert_eq!(missing["status"],"estimate_incomplete");assert_eq!(missing["total_context_tokens"],174080);
        assert_eq!(missing["groups"][0]["shared_model_instances"],1);
        assert_eq!(missing["inference_started"],false);assert_eq!(missing["registration_changed"],false);
        let catalogs=[json!({"connection_id":"pod","ram_mib":64000,"gpus":[{"id":"0","vram_mib":24576}]})];
        let result=draft_estimate(&drafts,1536,&catalogs,&[cost]).unwrap();
        assert_eq!(result["status"],"estimated_fit");assert_eq!(result["reserve_mib"],1536);
        assert_eq!(result["verified"],false);assert_eq!(result["groups"][0]["engine_kv_tokens"],174080);
        assert_eq!(result["registration_changed"],false);
        assert_eq!(result["recommendation"]["status"],"estimated");
        assert_eq!(result["recommendation"]["max_agents_at_worker_context"],2);
        assert_eq!(result["recommendation"]["manual_override_allowed"],true);
    }
    #[test]
    fn estimated_recommendation_preserves_manager_and_registered_context_ceiling() {
        let mut manager=draft("M1",98304);manager["role"]=json!("manager");
        let cost=json!({"profile":"qwen","weights_mib":16000,"fixed_mib":1528,"kv_bytes_per_token":26215,"per_sequence_mib":0,"host_cache_mib":2000,"uniform_context":false,"max_context":262144,"max_sequences":64,"identity":"retained"});
        let caps=[json!({"connection_id":"pod","ram_mib":64000,"gpus":[{"id":"0","vram_mib":24576,"profiles":[{"id":"qwen","context_ceiling":131072}]}]})];
        let result=draft_estimate(&[manager,draft("W1",75776)],1536,&caps,&[cost]).unwrap();
        assert_eq!(result["recommendation"]["preserved_managers"][0]["context_tokens"],98304);
        assert_eq!(result["recommendation"]["worker_context_tokens"],75776);
        assert!(result["recommendation"]["max_worker_context_for_selected_count"].as_u64().unwrap()<=131072);
        assert_eq!(result["recommendation"]["not_hardware_maximum"],true);
    }
    #[test]
    fn explicit_apply_saves_headroom_budget_but_draft_estimates_have_no_effects() {
        let root=tempfile::tempdir().unwrap();let root=root.path().canonicalize().unwrap();
        crate::agents::execute(&root,&serde_json::to_vec(&json!({"action":"save","agent":draft("M1",98304)})).unwrap()).unwrap();
        let path=root.join("resource-budgets.json");assert!(!path.exists());
        draft_estimate(&[draft("M1",98304)],2048,&[],&[]).unwrap();assert!(!path.exists());
        assert!(save_reserve_budget(&root,&["X1".into()],2048).is_err());assert!(!path.exists());
        let receipt=save_reserve_budget(&root,&["M1".into()],2048).unwrap();
        assert_eq!(receipt["inference_started"],false);
        assert_eq!(reserve(&root,&json!({"agents":[draft("M1",98304)]})).unwrap(),2048);
    }
    // Metadata validation only. The actual service wrapper additionally invokes the real qualifier verifier.
    #[test]
    fn choices_need_real_foreground_lineage_not_profile_presence() {
        assert!(choice(&json!({"version":2,"scope":"production","trials":[],"admitted_variants":[],"minimum_free_mib":4096}),&json!({"agents":[]}),1024).is_err());
        assert!(
            choice(
                &json!({"version":2,"scope":"component_only"}),
                &json!({"agents":[]}),
                1024
            )
            .is_err()
        );
    }
    #[test]
    fn current_owner_reserve_is_enforced_without_inference() {
        let root = tempfile::tempdir().unwrap();
        let slots = json!({"agents":[{"connection_id":"C1","gpu":"0"}]});
        assert_eq!(reserve(root.path(), &slots).unwrap(), 1024);
        let p = root.path().join("resource-budgets.json");
        private_fs::create_file(&p, false)
            .unwrap()
            .write_all(br#"{"C1":{"0":1536}}"#)
            .unwrap();
        assert_eq!(reserve(root.path(), &slots).unwrap(), 1536);
    }
    #[test]
    fn exact_measured_choice_rejects_changed_config_or_reserve_and_preserves_contexts() {
        // Typed metadata fixture only; service production path additionally verifies the genuine saved trial/output.
        let (_temp, mut startup, _chat) = crate::native_chat_startup::tests::fixture();
        startup.scope = crate::native_chat_startup::NativeStartupScope::Production;
        let agent = &mut startup.agents[0];
        agent.agent_id = "C1".into();
        agent.connection_id = Some("cpu-fixture".into());
        let hash = digest(&json!([
            "C1",
            "cpu-fixture",
            "0",
            agent.model.profile_id,
            agent.model.context_tokens
        ]))
        .unwrap();
        agent.launch_authority = Some(
            crate::native_launch_authority::NativeLaunchSelection::Registered {
                registry_root: std::env::temp_dir().join("component-only-registry"),
                agent_id: "C1".into(),
                expected_config_hash: hash,
            },
        );
        let context = agent.model.context_tokens;
        let profile = agent.model.profile_id.clone();
        let variant = crate::native_chat_startup::NativeModelVariant {
            version: 1,
            source_sha256: Sha256Digest::hash(b"component metadata"),
            startup,
            source_agent_id: "C1".into(),
        };
        let proof = json!({"version":2,"scope":"production","minimum_free_mib":1536,"trials":[{"agent_id":"C1","config_hash":hash,"model_turn_id":"component-no-model-turn","checkpoint_sha256":Sha256Digest::hash(b"component-checkpoint"),"output":{"path":"component-no-file-read"}}],"admitted_variants":[variant]});
        let slots = json!({"agents":[{"id":"C1","config_hash":hash,"profile":profile,"connection_id":"cpu-fixture","gpu":"0"}]});
        let measured = choice(&proof, &slots, 1024).unwrap();
        assert_eq!(measured["agents"], 1);
        assert_eq!(measured["context_each"], context);
        assert_eq!(measured["status"], "measured_fit");
        assert_eq!(measured["min_free_mib"], 1536);
        assert!(choice(&proof, &slots, 2048).is_err());
        let mut changed = slots;
        changed["agents"][0]["config_hash"] =
            json!(Sha256Digest::hash(b"owner changed allocation"));
        assert!(choice(&proof, &changed, 1024).is_err());
    }
}
