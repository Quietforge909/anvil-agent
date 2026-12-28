//! Retained publication boundary for genuine local qualification evidence.
//! This is a journal of existing catalog/registry effects, not another profile store.
use crate::{native_chat_startup::NativeModelVariant,native_runtime_profile::NativeSupportingEvidence};
use local_ai_core::Sha256Digest;
use local_ai_host::{filesystem::{Root,file_state},private_fs};
use serde::{Deserialize,Serialize};
use std::{io::{self,Read},path::Path};

#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub(crate) enum Phase {Prepared,Applying,Committed}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Admission {
    pub version:u16,pub phase:Phase,pub execution_host_id:String,
    pub intent:NativeSupportingEvidence,pub proof:NativeSupportingEvidence,
    pub descriptor:NativeSupportingEvidence,pub variants:Vec<NativeSupportingEvidence>,
    pub retirement:NativeSupportingEvidence,
    #[serde(default,skip_serializing_if="Vec::is_empty")]
    pub supersedes:Vec<Sha256Digest>,
}
fn invalid(message:&str)->io::Error {io::Error::other(message)}
pub(crate) fn pinned(pin:&NativeSupportingEvidence)->io::Result<Vec<u8>> {
    if !pin.path.is_absolute()||!private_fs::is_owner_private(&pin.path)? {return Err(invalid("Local admission evidence requires exact private custody"));}
    let root=Root::open(pin.path.parent().ok_or_else(||invalid("Admission evidence parent absent"))?)?;
    let name=pin.path.file_name().and_then(|n|n.to_str()).ok_or_else(||invalid("Admission evidence filename invalid"))?;
    let(mut file,before)=root.open_read(name).map_err(io::Error::other)?;
    if before.links!=1||before.size<1||before.size>16*1024*1024 {return Err(invalid("Admission evidence custody/bound changed"));}
    let mut bytes=vec![];Read::by_ref(&mut file).take(16*1024*1024+1).read_to_end(&mut bytes)?;
    if file_state(&file)?!=before||Sha256Digest::hash(&bytes)!=pin.sha256 {return Err(invalid("Admission evidence bytes changed"));}
    Ok(bytes)
}
impl Admission {
    pub(crate) fn verify(&self,host:&str)->io::Result<()> {
        if self.version!=1||self.execution_host_id!=host||self.variants.is_empty()||self.variants.len()>64 {return Err(invalid("Local admission belongs to another host or exceeds its bound"));}
        if self.supersedes.len()>256||self.supersedes.contains(&self.proof.sha256)||self.supersedes.iter().collect::<std::collections::BTreeSet<_>>().len()!=self.supersedes.len() {return Err(invalid("Invalid admission supersession lineage"));}
        let proof:serde_json::Value=serde_json::from_slice(&pinned(&self.proof)?)?;
        let intent:serde_json::Value=serde_json::from_slice(&pinned(&self.intent)?)?;
        let retirement:serde_json::Value=serde_json::from_slice(&pinned(&self.retirement)?)?;
        if proof["version"]!=2||proof["scope"]!="production"||proof["intent"]!=serde_json::to_value(&self.intent)?||proof["job_id"]!=intent["job_id"]||intent["version"]!=2||intent["source"]["version"]!=2||!intent["source"]["local_transport"].is_object()
            ||retirement["version"]!=1||retirement["operation_id"]!=intent["operation_id"]||retirement["process_sha256"]!=serde_json::to_value(Sha256Digest::hash(&serde_json::to_vec(&proof["process"])?))?
            ||retirement["observation"]["stopped"]!=true||retirement["observation"]["service_live"]!=false||retirement["observation"]["spawn_unresolved"]!=false {
            return Err(invalid("Local admission lacks exact full qualification and confirmed owned-generation retirement"));
        }
        let descriptor:serde_json::Value=serde_json::from_slice(&pinned(&self.descriptor)?)?;
        let members=descriptor["members"].as_array().ok_or_else(||invalid("Admission descriptor members absent"))?;
        if descriptor["version"]!=1||descriptor["execution_host_id"]!=host
            ||descriptor["service_id"]!=format!("local-{}",&self.proof.sha256.to_string()[..24])
            ||members.len()!=self.variants.len()||!descriptor["retained_process"].is_null()||!descriptor["retained_process_source"].is_null() {
            return Err(invalid("Admission descriptor must identify exactly the retired qualification group"));
        }
        let mut ids=std::collections::BTreeSet::new();
        for pin in &self.variants {
            let variant:NativeModelVariant=serde_json::from_slice(&pinned(pin)?)?;
            if variant.startup.scope!=crate::native_chat_startup::NativeStartupScope::Production
                ||!proof["admitted_variants"].as_array().is_some_and(|rows|rows.iter().any(|row|serde_json::from_value::<NativeModelVariant>(row.clone()).is_ok_and(|v|v.identity().ok()==variant.identity().ok()))) {
                return Err(invalid("Local admission variant is not in the exact full-platform trial proof"));
            }
            let agent=variant.agent()?;
            let Some(crate::native_launch_authority::NativeLaunchSelection::Registered{agent_id,expected_config_hash,..})=&agent.launch_authority else{return Err(invalid("Admission member lacks genuine registered authority"));};
            if !ids.insert(agent_id.clone())||!members.iter().any(|m|m["agent_id"]==*agent_id
                &&m["connection_id"]==intent["connection"]["id"]&&m["config_hash"]==serde_json::to_value(expected_config_hash).unwrap()
                &&m["model"]==serde_json::to_value(&agent.model).unwrap()
                &&m["runtime_manifest_sha256"]==serde_json::to_value(agent.runtime_manifest.sha256).unwrap()
                &&m["inference_recipe_sha256"]==serde_json::to_value(agent.inference_recipe.sha256).unwrap()
                &&m["behavior_profile_sha256"]==serde_json::to_value(agent.behavior_profile.manifest_sha256).unwrap()) {
                return Err(invalid("Admission descriptor member differs from the genuine qualified selection"));
            }
        }
        Ok(())
    }
}
impl Admission {
    /// Owner changes make retained qualification unavailable, never an excuse
    /// to recreate a deleted slot or rewrite its preferences during startup.
    pub(crate) fn registry_matches(&self)->io::Result<bool> {
        let intent:serde_json::Value=serde_json::from_slice(&pinned(&self.intent)?)?;
        let path=std::path::PathBuf::from(intent["agent_registry_root"].as_str().ok_or_else(||invalid("Admission registry root absent"))?);
        let Some(state)=crate::agents::inspect_readonly(&path).map_err(io::Error::other)? else{return Ok(false)};
        for pin in &self.variants {
            let variant:NativeModelVariant=serde_json::from_slice(&pinned(pin)?)?;let agent=variant.agent()?;
            let Some(crate::native_launch_authority::NativeLaunchSelection::Registered{registry_root,agent_id,expected_config_hash})=&agent.launch_authority else{return Ok(false)};
            if registry_root!=&path||!state["agents"].as_array().is_some_and(|rows|rows.iter().any(|r|r["id"]==*agent_id&&r["config_hash"]==serde_json::to_value(expected_config_hash).unwrap())) {return Ok(false);}
        }
        Ok(true)
    }
}
pub(crate) fn effective_records(platform:&Path,host:&str)->io::Result<Vec<Admission>> {
    let all=records(platform,host)?;
    select_effective(all,|r|Ok(r.registry_matches()? && !crate::native_owner_retirement::descriptor_removed(platform,host,&r.descriptor)?))
}
fn select_effective(all:Vec<Admission>,mut current:impl FnMut(&Admission)->io::Result<bool>)->io::Result<Vec<Admission>> {
    let superseded=all.iter().filter(|r|r.phase!=Phase::Prepared).flat_map(|r|r.supersedes.iter().copied()).collect::<std::collections::BTreeSet<_>>();
    all.into_iter().filter(|r|r.phase==Phase::Committed&&!superseded.contains(&r.proof.sha256)).filter_map(|r|match current(&r){Ok(true)=>Some(Ok(r)),Ok(false)=>None,Err(e)=>Some(Err(e))}).collect()
}
pub(crate) fn records(platform:&Path,host:&str)->io::Result<Vec<Admission>> {
    let path=platform.join("native-model-admissions");
    if !path.try_exists()? {return Ok(vec![]);}
    if !private_fs::is_owner_private(&path)? {return Err(invalid("Local admission journal custody changed"));}
    let root=Root::open(&path)?;let mut result=vec![];
    for entry in std::fs::read_dir(root.path())? {
        let path=entry?.path();let Some(name)=path.file_name().and_then(|n|n.to_str()) else{continue};
        let Some(id)=name.strip_prefix("admission-").and_then(|n|n.strip_suffix(".json")) else{continue};
        if result.len()>=256 {return Err(invalid("Local admission journal exceeds its retained bound"));}
        let bytes=std::fs::read(&path)?;let admission:Admission=serde_json::from_slice(&pinned(&NativeSupportingEvidence{path:path.clone(),sha256:Sha256Digest::hash(&bytes)})?)?;
        if admission.proof.sha256.to_string()!=id {return Err(invalid("Local admission filename identity changed"));}
        admission.verify(host)?;result.push(admission);
    }
    Ok(result)
}
pub(crate) fn save(platform:&Path,record:&Admission)->io::Result<()> {
    record.verify(&record.execution_host_id)?;
    let path=platform.join("native-model-admissions");if !path.exists(){private_fs::create_directory(&path)?;}
    let root=Root::open(&path)?;
    let name=format!("admission-{}.json",record.proof.sha256);
    if root.path().join(&name).try_exists()? {
        let mut old:Admission=serde_json::from_slice(&std::fs::read(root.path().join(&name))?)?;
        validate_transition(&mut old,record)?;
        crate::private_state::atomic_pointer(&root,&name,&serde_json::to_vec(record)?)?;
    }else {crate::private_state::atomic_new(&root,&name,&serde_json::to_vec(record)?)?;}
    Ok(())
}
fn validate_transition(old:&mut Admission,record:&Admission)->io::Result<()> {
    if matches!((old.phase,record.phase),(Phase::Committed,Phase::Prepared|Phase::Applying)|(Phase::Applying,Phase::Prepared)) {
        return Err(invalid("Local admission phase cannot move backwards by replay"));
    }
    old.phase=record.phase;
    if serde_json::to_value(old)?!=serde_json::to_value(record)? {return Err(invalid("Local admission retry changed its exact evidence"));}
    Ok(())
}
pub(crate) fn variant_visible(platform:&Path,host:&str,id:Sha256Digest)->io::Result<bool> {
    let all=records(platform,host)?;
    let effective=effective_records(platform,host)?;
    for admission in all {
        for pin in &admission.variants {
            let variant:NativeModelVariant=serde_json::from_slice(&pinned(pin)?)?;
            if variant.identity()?==id {return Ok(effective.iter().any(|r|r.proof.sha256==admission.proof.sha256));}
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    // These are journal/custody checks only, not qualification or GPU evidence.
    fn metadata(phase:Phase)->Admission {
        let pin=NativeSupportingEvidence{path:std::env::temp_dir().join("synthetic-admission-evidence"),sha256:Sha256Digest::hash(b"metadata-only")};
        Admission{version:1,phase,execution_host_id:"H1".into(),intent:pin.clone(),proof:pin.clone(),descriptor:pin.clone(),variants:vec![pin.clone()],retirement:pin,supersedes:vec![]}
    }
    #[test]
    fn journal_transition_is_monotonic_and_retry_cannot_change_evidence() {
        let mut old=metadata(Phase::Prepared);let next=metadata(Phase::Applying);
        validate_transition(&mut old,&next).unwrap();validate_transition(&mut old,&next).unwrap();
        assert!(validate_transition(&mut old,&metadata(Phase::Prepared)).is_err());
        let committed=metadata(Phase::Committed);validate_transition(&mut old,&committed).unwrap();
        assert!(validate_transition(&mut old,&next).is_err());
        let mut changed=committed.clone();changed.descriptor.sha256=Sha256Digest::hash(b"different");
        assert!(validate_transition(&mut old,&changed).is_err());
    }
    #[test]
    fn empty_restore_is_read_only_and_cannot_create_authority() {
        let temp=tempfile::tempdir().unwrap();let absent=temp.path().join("absent-platform");
        assert!(records(&absent,"H1").unwrap().is_empty());assert!(!absent.exists());
        assert!(metadata(Phase::Committed).verify("other-host").is_err());
    }
    #[test]
    fn restore_supersession_and_stale_owner_selection_never_revive_old_groups() {
        let old=metadata(Phase::Committed);let mut next=metadata(Phase::Applying);
        next.proof.sha256=Sha256Digest::hash(b"next explicit qualification");next.supersedes=vec![old.proof.sha256];
        // A crash after staging has no visible new variant and cannot expose
        // the old group whose actor is being replaced. Recovery retries next.
        assert!(select_effective(vec![old.clone(),next.clone()],|_|Ok(true)).unwrap().is_empty());
        next.phase=Phase::Committed;
        let restored=select_effective(vec![old.clone(),next.clone()],|_|Ok(true)).unwrap();
        assert_eq!(restored.len(),1);assert_eq!(restored[0].proof.sha256,next.proof.sha256);
        // Owner removal/reconfiguration is unavailable, not a startup error.
        assert!(select_effective(vec![old,next],|_|Ok(false)).unwrap().is_empty());
    }
    #[test]
    fn pinned_evidence_checks_custody_and_actual_bytes() {
        let temp=tempfile::tempdir().unwrap();let path=temp.path().canonicalize().unwrap().join("proof.json");
        use std::io::Write;
        private_fs::create_file(&path,false).unwrap().write_all(b"actual private bytes").unwrap();
        let pin=NativeSupportingEvidence{path:path.clone(),sha256:Sha256Digest::hash(b"actual private bytes")};
        assert_eq!(pinned(&pin).unwrap(),b"actual private bytes");
        std::fs::write(path,b"modified").unwrap();assert!(pinned(&pin).is_err());
    }
}
