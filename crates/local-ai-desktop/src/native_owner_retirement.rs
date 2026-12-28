//! Durable owner removal metadata, shared by the existing activation actor and
//! model catalog. Historical evidence is retained; no payload or chat is deleted.
use crate::{native_chat_startup::NativeModelVariant,native_runtime_profile::NativeSupportingEvidence,native_launch_authority::NativeLaunchSelection};
use local_ai_core::Sha256Digest;
use local_ai_host::{filesystem::{Root,file_state},private_fs};
use serde::{Serialize,Deserialize};
use std::{io::{self,Read},path::Path,collections::BTreeMap};
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(rename_all="snake_case")]
pub(crate) enum Phase {StopWork,Disable,WaitCleanup,Detach,Metadata,Complete}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SlotSelection {pub id:String,pub config_hash:Sha256Digest}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConnectionSelection {pub id:String,pub config_hash:Sha256Digest}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RetiredMember {pub id:String,pub inference_recipe_sha256:Sha256Digest}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
 pub version:u16,pub id:String,pub host_id:String,pub phase:Phase,pub requested_ids:Vec<String>,pub connection:Option<ConnectionSelection>,
 pub requested_slots:Vec<SlotSelection>,pub affected_slots:Vec<SlotSelection>,pub affected_ids:Vec<String>,pub affected_connections:Vec<String>,pub groups:BTreeMap<String,NativeSupportingEvidence>,pub retired_members:Vec<RetiredMember>,
 pub cleanup_unconfirmed:Vec<String>,pub metadata_removed:bool,pub message:String,pub revision:u64,
}
fn fail(message:impl std::fmt::Display)->io::Error{io::Error::other(message.to_string())}
fn directory(platform:&Path,create:bool)->io::Result<Option<Root>> {
 let parent=platform.join("agent-activations");let path=parent.join("removals");
 if !path.try_exists()? {if !create{return Ok(None)};if !parent.exists(){private_fs::create_directory(&parent)?;}private_fs::create_directory(&path)?;}
 let root=Root::open(&path)?;if !private_fs::is_owner_private(root.path())?{return Err(fail("Removal journal requires private owner custody"));}Ok(Some(root))
}
fn read(root:&Root,name:&str)->io::Result<Record>{
 let(mut file,before)=root.open_read(name).map_err(fail)?;if before.links!=1||before.size<1||before.size>4*1024*1024{return Err(fail("Removal journal custody/bound changed"));}
 let mut bytes=Vec::new();Read::by_ref(&mut file).take(4*1024*1024+1).read_to_end(&mut bytes)?;if file_state(&file)?!=before{return Err(fail("Removal journal changed during observation"));}Ok(serde_json::from_slice(&bytes)?)
}
pub(crate) fn records(platform:&Path,host:&str)->io::Result<Vec<Record>> {
 let Some(root)=directory(platform,false)?else{return Ok(vec![])};let mut result=Vec::new();
 for entry in std::fs::read_dir(root.path())? {let path=entry?.path();let Some(name)=path.file_name().and_then(|n|n.to_str())else{continue};if !name.ends_with(".json"){continue;}
 let record=read(&root,name)?;if record.version!=1||record.host_id!=host||record.id.parse::<uuid::Uuid>().is_err()||name!=format!("{}.json",record.id)||record.revision==0{return Err(fail("Removal journal belongs to another exact owner intent"));}result.push(record);}
 Ok(result)
}
pub(crate) fn save(platform:&Path,record:&Record,new:bool)->io::Result<()> {
 let root=directory(platform,true)?.unwrap();let name=format!("{}.json",record.id);let bytes=serde_json::to_vec(record)?;
 if new{crate::private_state::atomic_new(&root,&name,&bytes)?;}else{
  let old=read(&root,&name)?;
  if record.revision!=old.revision.checked_add(1).ok_or_else(||fail("Removal revision exhausted"))? || record.id!=old.id || record.host_id!=old.host_id || record.requested_ids!=old.requested_ids || record.affected_ids!=old.affected_ids || record.affected_connections!=old.affected_connections || serde_json::to_value(&record.requested_slots)?!=serde_json::to_value(&old.requested_slots)? || serde_json::to_value(&record.connection)?!=serde_json::to_value(&old.connection)? || serde_json::to_value(&record.affected_slots)?!=serde_json::to_value(&old.affected_slots)? || serde_json::to_value(&record.groups)?!=serde_json::to_value(&old.groups)? || serde_json::to_value(&record.retired_members)?!=serde_json::to_value(&old.retired_members)? {return Err(fail("Removal intent/revision changed before retained update"));}
  if old.phase==Phase::Complete {return Err(fail("Completed removal evidence cannot be rewritten"));}
  crate::private_state::atomic_pointer(&root,&name,&bytes)?;
 }Ok(())
}
pub(crate) fn variant_retired(platform:&Path,host:&str,variant:&NativeModelVariant)->io::Result<bool> {
 let agent=variant.agent()?;
 agent_retired(platform,host,agent,&variant.startup.defaults.connection_id)
}
pub(crate) fn agent_retired(platform:&Path,host:&str,agent:&crate::native_chat_startup::NativeChatStartupAgent,default_connection:&str)->io::Result<bool> {
 for record in records(platform,host)? {
  match &agent.launch_authority {
   Some(NativeLaunchSelection::Qualification{..})=>{},
   Some(NativeLaunchSelection::Registered{..})=>if record.retired_members.iter().any(|m|m.id==agent.agent_id&&m.inference_recipe_sha256==agent.inference_recipe.sha256){return Ok(true);},
   _=>if record.affected_ids.contains(&agent.agent_id)||record.connection.as_ref().is_some_and(|c|agent.connection_id.as_deref().unwrap_or(default_connection)==c.id){return Ok(true);},
  }
 }
 Ok(false)
}
pub(crate) fn agent_bootstrap_retired(platform:&Path,host:&str,id:&str)->io::Result<bool>{Ok(records(platform,host)?.iter().any(|r|r.affected_ids.iter().any(|a|a==id)))}

pub(crate) fn descriptor_removed(platform:&Path,host:&str,pin:&NativeSupportingEvidence)->io::Result<bool>{Ok(records(platform,host)?.iter().any(|r|r.phase==Phase::Complete&&r.groups.values().any(|p|p.path==pin.path&&p.sha256==pin.sha256)))}
pub(crate) fn pending_groups(platform:&Path,host:&str)->io::Result<std::collections::BTreeSet<String>> {Ok(records(platform,host)?.into_iter().filter(|r|r.phase!=Phase::Complete).flat_map(|r|r.groups.into_keys()).collect())}

#[cfg(test)]
mod tests {
 use super::*;
 fn record(host:&str)->Record {Record{version:1,id:uuid::Uuid::new_v4().to_string(),host_id:host.into(),phase:Phase::StopWork,requested_ids:vec!["D1".into()],connection:None,requested_slots:vec![],affected_slots:vec![],affected_ids:vec!["D1".into()],affected_connections:vec!["local".into()],groups:BTreeMap::from([("owned-group".into(),NativeSupportingEvidence{path:std::path::PathBuf::from("descriptor-retained-evidence"),sha256:Sha256Digest::hash(b"descriptor")})]),retired_members:vec![RetiredMember{id:"D1".into(),inference_recipe_sha256:Sha256Digest::hash(b"old recipe")}],cleanup_unconfirmed:vec![],metadata_removed:false,message:"accepted".into(),revision:1}}
 #[test]
 fn removal_journal_reopens_fences_before_worker_tick_and_rejects_changed_intent_or_stale_revision() {
  let t=tempfile::tempdir().unwrap();let root=t.path().canonicalize().unwrap();private_fs::restrict(&root).unwrap();
  assert!(records(&root,"H1").unwrap().is_empty());assert!(!root.join("agent-activations").exists());
  let mut r=record("H1");save(&root,&r,true).unwrap();assert!(pending_groups(&root,"H1").unwrap().contains("owned-group"));
  assert!(agent_bootstrap_retired(&root,"H1","D1").unwrap());
  let mut changed=r.clone();changed.affected_slots.push(SlotSelection{id:"D2".into(),config_hash:Sha256Digest::hash(b"other")});changed.revision+=1;assert!(save(&root,&changed,false).is_err());
  r.revision+=1;r.phase=Phase::Metadata;save(&root,&r,false).unwrap();assert!(save(&root,&r,false).is_err());
  r.revision+=1;r.phase=Phase::Complete;r.metadata_removed=true;save(&root,&r,false).unwrap();assert!(pending_groups(&root,"H1").unwrap().is_empty());assert!(descriptor_removed(&root,"H1",r.groups.values().next().unwrap()).unwrap());
  assert!(records(&root,"H2").is_err());
 }
}
