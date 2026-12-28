//! Owner removal continuations inside the existing activation actor.
use super::*;
use crate::native_owner_retirement::{self as retained,Record,Phase as RemovalPhase,SlotSelection,ConnectionSelection,RetiredMember};
impl NativeAgentActivationService {
 fn platform_root(&self)->io::Result<&Path>{self.root.parent().ok_or_else(||fail("Activation platform root absent"))}
 pub(in crate::service) fn pending_removal(&self,id:&str)->io::Result<bool>{Ok(retained::records(self.platform_root()?,&self.host_id)?.iter().any(|r|r.phase!=RemovalPhase::Complete&&r.affected_ids.iter().any(|a|a==id)))}
 pub(in crate::service) fn connection_removal(&self,id:&str)->io::Result<Option<Value>> {Ok(retained::records(self.platform_root()?,&self.host_id)?.iter().filter(|r|r.connection.as_ref().is_some_and(|c|c.id==id)).max_by_key(|r|r.revision).map(public))}
 pub(in crate::service) fn connection_removal_pending(&self,id:&str)->io::Result<bool>{Ok(retained::records(self.platform_root()?,&self.host_id)?.iter().any(|r|r.phase!=RemovalPhase::Complete&&r.connection.as_ref().is_some_and(|c|c.id==id)))}
 pub(in crate::service) fn contains_removal(&self,id:&str)->bool{retained::records(self.platform_root().unwrap_or(&self.root),&self.host_id).is_ok_and(|rows|rows.iter().any(|r|r.id==id))}
 pub(in crate::service) fn request_removal(&self,requested_ids:Vec<String>,connection:Option<ConnectionSelection>)->io::Result<Value>{
  let _gate=self.gate.lock().map_err(|_|fail("Activation journal unavailable"))?;
  for id in &requested_ids {crate::owner_ui_registry::validate_agent_id(id).map_err(fail)?;}
  let state=agents::inspect_readonly(&self.registry).map_err(fail)?.unwrap_or_else(||json!({"agents":[]}));
  for old in retained::records(self.platform_root()?,&self.host_id)? {
   if old.requested_ids==requested_ids&&old.connection.as_ref().map(|c|&c.id)==connection.as_ref().map(|c|&c.id) {
    let still_present=state["agents"].as_array().is_some_and(|rows|rows.iter().any(|a|requested_ids.iter().any(|id|a["id"]==*id)));
    if old.phase!=RemovalPhase::Complete||(!still_present&&connection.as_ref().map(|c|c.config_hash)==old.connection.as_ref().map(|c|c.config_hash)) {return Ok(public(&old));}
   }
  }
  let mut ids=requested_ids.iter().cloned().collect::<BTreeSet<_>>();let mut connections=connection.iter().map(|c|c.id.clone()).collect::<BTreeSet<_>>();
  if let Some(c)=&connection {for a in state["agents"].as_array().into_iter().flatten().filter(|a|a["connection_id"]==c.id){if let Some(id)=a["id"].as_str(){ids.insert(id.into());}}}
  let mut groups=BTreeMap::new();let mut retired_members=Vec::new();
  for selected in self.services.lock().map_err(|_|fail("Native service catalog unavailable"))?.values() {
   if selected.descriptor.members.iter().any(|m|ids.contains(&m.agent_id)||connection.as_ref().is_some_and(|c|c.id==m.connection_id)) {
    groups.insert(selected.descriptor.service_id.clone(),selected.pin.clone());
    for member in &selected.descriptor.members {ids.insert(member.agent_id.clone());connections.insert(member.connection_id.clone());retired_members.push(RetiredMember{id:member.agent_id.clone(),inference_recipe_sha256:member.inference_recipe_sha256});}
   }
  }
  for admission in crate::native_model_admission::records(self.platform_root()?,&self.host_id)? {for pin in admission.variants {
   let variant:crate::native_chat_startup::NativeModelVariant=serde_json::from_slice(&crate::native_model_admission::pinned(&pin)?)?;let a=variant.agent()?;
   if ids.contains(&a.agent_id){retired_members.push(RetiredMember{id:a.agent_id.clone(),inference_recipe_sha256:a.inference_recipe.sha256});}
  }}
  let mut affected_slots=Vec::new();let mut requested_slots=Vec::new();
  for row in state["agents"].as_array().into_iter().flatten(){let Some(id)=row["id"].as_str()else{continue};if !ids.contains(id){continue;}
   let hash=serde_json::from_value(row["config_hash"].clone())?;let slot=SlotSelection{id:id.into(),config_hash:hash};
   if requested_ids.iter().any(|a|a==id)||connection.as_ref().is_some_and(|c|row["connection_id"]==c.id){requested_slots.push(slot.clone());}
   affected_slots.push(slot);if let Some(c)=row["connection_id"].as_str(){connections.insert(c.into());}
  }
  let record=Record{version:1,id:uuid::Uuid::new_v4().to_string(),host_id:self.host_id.clone(),phase:RemovalPhase::StopWork,requested_ids,connection,requested_slots,affected_slots,affected_ids:ids.into_iter().collect(),affected_connections:connections.into_iter().collect(),groups,retired_members,cleanup_unconfirmed:vec![],metadata_removed:false,message:"Removal accepted; saved chats, prompts, project files and model payloads are preserved".into(),revision:1};
  retained::save(self.platform_root()?,&record,true)?;
  self.retiring_services.lock().map_err(|_|fail("Removal fence unavailable"))?.extend(record.groups.keys().cloned());Ok(public(&record))
 }
 pub(in crate::service) fn resume_removal(&self,id:&str)->io::Result<Value>{retained::records(self.platform_root()?,&self.host_id)?.iter().find(|r|r.id==id).map(public).ok_or_else(||fail("Retained removal intent absent"))}
 pub(in crate::service) fn removal_snapshot(&self)->io::Result<Vec<Value>>{Ok(retained::records(self.platform_root()?,&self.host_id)?.iter().map(public).collect())}
 pub(super) fn tick_removals(&self)->io::Result<()> {
  for mut record in retained::records(self.platform_root()?,&self.host_id)? {
   if record.phase==RemovalPhase::Complete {continue;}
   self.retiring_services.lock().map_err(|_|fail("Removal fence unavailable"))?.extend(record.groups.keys().cloned());
   let result=self.advance_removal(&mut record);
   if let Err(error)=result {record.message=format!("Removal needs reconciliation: {error}");}
   record.revision+=1;retained::save(self.platform_root()?,&record,false)?;
  }Ok(())
 }
 fn advance_removal(&self,record:&mut Record)->io::Result<()> {
  match record.phase {
   RemovalPhase::StopWork=>{
    if !self.host.stop_work_for_removal(&record.affected_ids,&record.affected_connections)? {record.message="Waiting for exact affected worker threads to settle; their queued prompts remain saved".into();return Ok(());}
    match self.host.cancel_jobs_for_removal(&record.affected_connections){Ok(true)=>{},Ok(false)=>{record.message="Cancelling retained setup/capacity work before removal".into();return Ok(());},Err(error)=>record.cleanup_unconfirmed.push(format!("Retained job cleanup unconfirmed: {error}"))}
    record.phase=RemovalPhase::Disable;
   }
   RemovalPhase::Disable=>{
    let _gate=self.gate.lock().map_err(|_|fail("Activation journal unavailable"))?;
    let state=agents::inspect_readonly(&self.registry).map_err(fail)?.unwrap_or_else(||json!({"agents":[]}));
    for slot in &record.affected_slots {if let Some(row)=state["agents"].as_array().and_then(|r|r.iter().find(|r|r["id"]==slot.id)) {
     if row["config_hash"]!=json!(slot.config_hash){return Err(fail("Affected slot changed after the retained removal intent; no replacement will be removed"));}
     agents::disable_if_current(&self.registry,&slot.id,slot.config_hash).map_err(fail)?;
    }}
    for mut job in self.jobs()?.into_iter().filter(|j|record.groups.contains_key(&j.service_id)) {
     for waiter in &mut job.pending_owner_starts {if !matches!(waiter.state,owner_waiters::NativeOwnerStartState::Complete){waiter.state=owner_waiters::NativeOwnerStartState::Cancelled;waiter.claim_token=None;}}
     if !job.cleanup_confirmed {job.cancel_requested=true;job.phase=Phase::Cancelling;job.message="Owner removal: exact cohort cleanup pending, all saved prompts preserved".into();}
     job.revision+=1;self.save(&job,false)?;
    }
    record.phase=RemovalPhase::WaitCleanup;
   }
   RemovalPhase::WaitCleanup=>{
    let jobs=self.jobs()?;let relevant=jobs.iter().filter(|j|record.groups.contains_key(&j.service_id)).collect::<Vec<_>>();
    if relevant.iter().any(|j|!j.phase.terminal()&&!matches!(j.phase,Phase::NeedsAttention)) {record.message="Waiting for exact owned model/relay and activation cleanup".into();return Ok(());}
    for job in relevant {if !job.cleanup_confirmed {record.cleanup_unconfirmed.push(format!("Service {} operation {} exit unconfirmed; no unrelated process was stopped",job.service_id,job.operation_id));}}
    record.phase=RemovalPhase::Detach;
   }
   RemovalPhase::Detach=>{
    for job in self.jobs()?.iter().filter(|j|record.groups.contains_key(&j.service_id)) {
     if job.owns_binding&&job.binding_requested&&job.process.is_some()&&job.readiness.is_some(){
      let selected=self.services.lock().map_err(|_|fail("Native service catalog unavailable"))?.get(&job.service_id).cloned().ok_or_else(||fail("Retained removal service descriptor unavailable"))?;
      let request=binding_request(&selected,job)?;
      let detached=(||{if let Some(binding)=self.host.observe_binding(&request)?.or(job.binding.clone()){verify_binding(&request,&binding)?;self.host.unbind(&request,&binding)?;}Ok::<_,io::Error>(())})();
      if let Err(error)=detached {record.cleanup_unconfirmed.push(format!("Exact historical binding {} cleanup unconfirmed: {error}",job.id));}
     }
    }
    record.phase=RemovalPhase::Metadata;
   }
   RemovalPhase::Metadata=>{
    self.host.remove_metadata(record)?;
    // Removed ownership remains evidence, never an automatic cleanup/restart job.
    for mut job in self.jobs()?.into_iter().filter(|j|record.groups.contains_key(&j.service_id)&&!j.phase.terminal()) {job.phase=Phase::Failed;job.failure=true;job.message="Owner removed this service metadata; retained exact cleanup evidence is not a launch authority".into();job.revision+=1;self.save(&job,false)?;}
    let mut services=self.services.lock().map_err(|_|fail("Native service catalog unavailable"))?;for id in record.groups.keys(){services.remove(id);}
    record.phase=RemovalPhase::Complete;record.metadata_removed=true;
    record.message=if record.cleanup_unconfirmed.is_empty(){"Removed selected metadata and exact owned effects; chats/files/model payloads preserved".into()}else{"Metadata removed; some external cleanup remains unconfirmed (retained evidence preserved)".into()};
   }
   RemovalPhase::Complete=>{},
  }Ok(())
 }
}
fn public(record:&Record)->Value{json!({"id":record.id,"kind":"remove","ids":record.requested_ids,"affected_agents":record.affected_ids,"affected_connections":record.affected_connections,"status":if record.phase==RemovalPhase::Complete {if record.cleanup_unconfirmed.is_empty(){"complete"}else{"cleanup_unconfirmed"}}else{"removing"},"phase":record.phase,"message":record.message,"metadata_removed":record.metadata_removed,"cleanup_unconfirmed":record.cleanup_unconfirmed,"saved_chats_preserved":true,"project_files_preserved":true,"model_payloads_preserved":true,"inference_started":false,"revision":record.revision})}
