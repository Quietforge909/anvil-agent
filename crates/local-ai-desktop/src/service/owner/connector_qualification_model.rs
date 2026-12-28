//! Exact model-host observation checks for the ordinary foreground trial.
//! These receipts establish a process/allocation observation, not a successful
//! task, model quality, catalog admission, or permission to enable a slot.
use crate::native_runtime_profile::NativeSupportingEvidence;
use local_ai_core::Sha256Digest;
use serde::{Deserialize,Serialize};
use serde_json::Value;
use std::io;
use base64::Engine;

fn error(value:impl std::fmt::Display)->io::Error{io::Error::other(value.to_string())}
fn digest(value:&impl Serialize)->io::Result<Sha256Digest>{Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))}

pub(super) fn artifact_receipt_bytes(result:&Value,operation:&str,registration:&NativeSupportingEvidence,profile:&Value)->io::Result<(Vec<u8>,Sha256Digest)>{
    if result["status"]!="verified_artifacts" && result["status"]!="selected_artifacts" {return Err(error("Selected model files are unavailable"));}
    let encoded=result["receipt_base64"].as_str().filter(|s|s.len()<=2*1024*1024).ok_or_else(||error("Exact artifact receipt bytes are absent or exceed their bound"))?;
    let bytes=base64::engine::general_purpose::STANDARD.decode(encoded).map_err(error)?;
    if bytes.is_empty()||bytes.len()>1024*1024{return Err(error("Artifact receipt exceeds its retained source bound"));}
    let sha=Sha256Digest::hash(&bytes);
    if result["artifact_receipt_sha256"]!=serde_json::to_value(sha)?{return Err(error("Artifact receipt bytes differ from their measured SHA"));}
    let receipt:Value=serde_json::from_slice(&bytes)?;
    if receipt!=result["receipt"]||receipt["version"]!=1||receipt["operation_id"]!=operation||receipt["profile_sha256"]!=serde_json::to_value(registration.sha256)?{return Err(error("Artifact receipt belongs to a different verifier operation or model registration"));}
    let expected=profile["artifacts"].as_object().filter(|a|!a.is_empty()).ok_or_else(||error("Accepted model artifacts are absent"))?;
    let actual=receipt["artifacts"].as_object().ok_or_else(||error("Measured artifact identities are absent"))?;
    if actual.len()!=expected.len(){return Err(error("Artifact verification omitted or added model payloads"));}
    for(name,artifact)in expected{
        let measured=actual.get(name).ok_or_else(||error("Selected artifact is missing from verification"))?;
        if measured["path"]!=artifact["path"]||measured["sha256"]!=artifact["sha256"]||measured["file_identity"]["bytes"]!=artifact["bytes"]||measured["file_identity"]["links"]!=1 {
            return Err(error("Measured artifact differs from its accepted path, hash or size"));
        }
    }
    Ok((bytes,sha))
}

pub(super) struct NativeVerifiedModelLoad {bytes:Vec<u8>,sha256:Sha256Digest,current_sha256:Sha256Digest}
impl NativeVerifiedModelLoad {
    pub(super) fn bytes(&self)->&[u8]{&self.bytes}
    pub(super) fn sha256(&self)->Sha256Digest{self.sha256}
    pub(super) fn current_sha256(&self)->Sha256Digest{self.current_sha256}
}
pub(super) fn verified_load_receipt(observed:&Value,current_operation:&str,registration:&NativeSupportingEvidence,profile:&Value,current_sha:Sha256Digest)->io::Result<NativeVerifiedModelLoad>{
    let proof=&observed["artifact_load_proof"];
    let (_,measured_sha)=artifact_receipt_bytes(&proof["current"],current_operation,registration,profile)?;
    if measured_sha!=current_sha{return Err(error("Model observation used another current artifact verification"));}
    let loaded_operation=proof["loaded"]["receipt"]["operation_id"].as_str().filter(|s|uuid::Uuid::parse_str(s).is_ok_and(|id|id.to_string()==*s)).ok_or_else(||error("Original load verifier operation is absent"))?;
    let loaded=artifact_receipt_bytes(&proof["loaded"],loaded_operation,registration,profile)?;
    if proof["current"]["receipt"]["artifacts"]!=proof["loaded"]["receipt"]["artifacts"]
        ||observed["identity"]["artifact_receipt_sha256"]!=serde_json::to_value(loaded.1)? {
        return Err(error("The current files and original model load do not share exact measured identities"));
    }
    Ok(NativeVerifiedModelLoad{bytes:loaded.0,sha256:loaded.1,current_sha256:current_sha})
}

#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NativeModelProcessObservation {
    pub version:u16,
    pub process_id:u32,
    pub boot_id:String,
    pub start_ticks:String,
    /// Original service launch operation, which can predate the owner job.
    pub launch_operation_id:String,
    pub service_port:u16,
    pub configuration:Value,
    pub identity_sha256:Sha256Digest,
    pub artifact_receipt_sha256:Sha256Digest,
    pub free_mib:u64,
    pub total_mib:u64,
}

pub(super) fn allocation(source:&Value,contexts:&[u32],gpu:Option<u32>,ceiling:u32)->io::Result<Value>{
    let original=source["configuration"].as_object().ok_or_else(||error("Accepted source allocation is absent"))?;
    if contexts.is_empty()||contexts.len()>64||contexts.iter().any(|n|*n<32768||*n>ceiling||n%1024!=0){return Err(error("Selected slot contexts exceed the accepted model-host geometry"));}
    let mut cfg=original.clone();
    let selected_gpu=gpu.map(u64::from).or_else(||original.get("gpu").and_then(Value::as_u64)).filter(|n|*n<64).ok_or_else(||error("Accepted CUDA device selection is absent"))?;
    let maximum=*contexts.iter().max().unwrap();
    cfg.insert("gpu".into(),selected_gpu.into());cfg.insert("context".into(),maximum.into());cfg.insert("sequences".into(),contexts.len().into());
    cfg.insert("contexts".into(),serde_json::to_value(contexts)?);
    // No adapter fallback supplies a different checkpoint retention policy.
    // Resolve an omitted legacy spelling from its measured accepted source.
    if !cfg.contains_key("checkpoints") {
        let count=source["kv_checkpoint_max_count"].as_u64().filter(|n|*n>0).ok_or_else(||error("Accepted checkpoint allocation is absent"))?;
        cfg.insert("checkpoints".into(),count.into());
    }
    if cfg.get("vision_placement").and_then(Value::as_str).is_none(){
        let vision=source["vision_placement"].as_str().filter(|v|matches!(*v,"cpu"|"gpu")).ok_or_else(||error("Accepted vision placement is absent"))?;
        cfg.insert("vision_placement".into(),vision.into());
    }
    Ok(Value::Object(cfg))
}

pub(super) fn pool_id(source:Sha256Digest,configuration:&Value)->io::Result<String>{
    Ok(digest(&("local-ai.connector.model-pool.v1",source,configuration))?.to_string()[..16].into())
}

pub(super) fn verify_observation(source:&Value,registration:&Value,configuration:&Value,artifact:&NativeVerifiedModelLoad,observed:&Value)->io::Result<NativeModelProcessObservation>{
    if observed["service_live"]!=true||observed["healthy"]!=true{return Err(error("The exact model process is not live and ready"));}
    let identity=&observed["identity"];
    if identity["configuration"]!=*configuration||identity["profile_registration"]!=*registration
        ||identity["artifact_receipt_sha256"]!=serde_json::to_value(artifact.sha256)? {
        return Err(error("Model process differs from its selected allocation or measured artifact load proof"));
    }
    // Context, device, slot count and vision placement are explicit owner
    // choices. Everything else stays the inherited accepted engine policy.
    for field in ["model_id","model_revision","model_quantization","model_architecture","runtime_revision","model_sha256","alias","fingerprint",
        "runtime_binary_sha256","chat_template_sha256","main_kv","draft_kv","spec_type","spec_draft_n_max","batch","microbatch",
        "host_prompt_cache_mib","kv_checkpoint_min_step","kv_checkpoint_max_count","kv_checkpoint_storage","match_retention",
        "history_capsule_policy","vision_enabled","model_weight_placement","active_kv_placement","cpu_expert_offload"] {
        if source.get(field).is_none()||identity.get(field)!=source.get(field){return Err(error(format!("Model-host accepted policy changed: {field}")));}
    }
    let owner=&observed["service_owner"];
    let pid=owner["pid"].as_u64().and_then(|n|u32::try_from(n).ok()).filter(|n|*n>0).ok_or_else(||error("Actual model process ID is absent"))?;
    let ticks=owner["start_ticks"].as_str().filter(|s|!s.is_empty()&&s.bytes().all(|b|b.is_ascii_digit())).ok_or_else(||error("Actual model process birth identity is absent"))?;
    let operation=owner["operation_id"].as_str().filter(|s|uuid::Uuid::parse_str(s).is_ok_and(|id|id.to_string()==*s)).ok_or_else(||error("Original model launch operation is absent"))?;
    let boot=observed["boot_id"].as_str().filter(|s|uuid::Uuid::parse_str(s).is_ok_and(|id|id.to_string()==*s)).ok_or_else(||error("Observed model-host boot identity is absent"))?;
    if identity["owner_start_operation_id"]!=operation{return Err(error("Model identity and process ownership describe different launches"));}
    let port=identity["owner_service_port"].as_u64().and_then(|n|u16::try_from(n).ok()).filter(|n|*n>0).ok_or_else(||error("Observed model service port is absent"))?;
    let free=observed["gpu"]["free_mib"].as_u64().ok_or_else(||error("Observed GPU free memory is absent"))?;
    let total=observed["gpu"]["total_mib"].as_u64().filter(|n|*n>0&&*n>=free).ok_or_else(||error("Observed GPU memory geometry is invalid"))?;
    Ok(NativeModelProcessObservation{version:1,process_id:pid,boot_id:boot.into(),start_ticks:ticks.into(),launch_operation_id:operation.into(),service_port:port,configuration:configuration.clone(),identity_sha256:digest(identity)?,artifact_receipt_sha256:artifact.sha256,free_mib:free,total_mib:total})
}

#[cfg(test)]
mod tests {
    use super::*;use serde_json::json;
    #[test]
    fn remote_receipt_key_order_is_preserved_and_wrong_job_or_payload_is_rejected(){
        let operation=uuid::Uuid::new_v4().to_string();let registration=NativeSupportingEvidence{path:"component-registration".into(),sha256:Sha256Digest::hash(b"registration")};
        let profile=json!({"artifacts":{"weights":{"path":"/models/component.gguf","bytes":32,"sha256":"component"}}});
        let receipt=json!({"version":1,"operation_id":operation,"profile_sha256":registration.sha256,"artifacts":{"weights":{"path":"/models/component.gguf","sha256":"component","file_identity":{"bytes":32,"links":1}}}});
        // Pretty JSON deliberately differs from serde's compact encoding.
        let raw=serde_json::to_vec_pretty(&receipt).unwrap();let sha=Sha256Digest::hash(&raw);
        let result=json!({"status":"verified_artifacts","artifact_receipt_sha256":sha,"receipt":receipt,"receipt_base64":base64::engine::general_purpose::STANDARD.encode(&raw)});
        assert_eq!(artifact_receipt_bytes(&result,&operation,&registration,&profile).unwrap().0,raw);
        assert!(artifact_receipt_bytes(&result,&uuid::Uuid::new_v4().to_string(),&registration,&profile).is_err());
        let mut changed=result.clone();changed["receipt_base64"]=json!(base64::engine::general_purpose::STANDARD.encode(b"{}"));assert!(artifact_receipt_bytes(&changed,&operation,&registration,&profile).is_err());
        let mut changed=profile.clone();changed["artifacts"]["weights"]["bytes"]=json!(33);assert!(artifact_receipt_bytes(&result,&operation,&registration,&changed).is_err());
        let mut old_receipt=receipt.clone();old_receipt["operation_id"]=json!(uuid::Uuid::new_v4().to_string());let old_raw=serde_json::to_vec_pretty(&old_receipt).unwrap();let old_sha=Sha256Digest::hash(&old_raw);
        let old_result=json!({"status":"verified_artifacts","artifact_receipt_sha256":old_sha,"receipt":old_receipt,"receipt_base64":base64::engine::general_purpose::STANDARD.encode(&old_raw)});
        let mut observation=json!({"artifact_load_proof":{"current":result,"loaded":old_result},"identity":{"artifact_receipt_sha256":old_sha}});
        assert_ne!(sha,old_sha);let loaded=verified_load_receipt(&observation,&operation,&registration,&profile,sha).unwrap();assert_eq!(loaded.bytes(),old_raw);assert_eq!(loaded.sha256(),old_sha);assert_eq!(loaded.current_sha256(),sha);
        observation["identity"]["artifact_receipt_sha256"]=json!(sha);assert!(verified_load_receipt(&observation,&operation,&registration,&profile,sha).is_err());
    }
    #[test]
    fn allocation_preserves_inherited_settings_and_selects_only_owner_geometry(){
        let source=json!({"configuration":{"gpu":0,"context":65536,"sequences":1,"custom_inherited_option":"preserved"},"vision_placement":"cpu","kv_checkpoint_max_count":29});
        let cfg=allocation(&source,&[108544,75776,75776],None,131072).unwrap();
        assert_eq!(cfg["custom_inherited_option"],"preserved");assert_eq!(cfg["checkpoints"],29);assert_eq!(cfg["vision_placement"],"cpu");assert_eq!(cfg["context"],108544);assert_eq!(cfg["sequences"],3);
        assert!(allocation(&source,&[131073],None,131072).is_err());assert!(allocation(&json!({"configuration":{"gpu":0}}),&[65536],None,131072).is_err());
        let id=pool_id(Sha256Digest::hash(b"source"),&cfg).unwrap();assert_eq!(id.len(),16);assert_eq!(id,pool_id(Sha256Digest::hash(b"source"),&cfg).unwrap());
        assert_ne!(id,pool_id(Sha256Digest::hash(b"other-source"),&cfg).unwrap());
    }
    #[test]
    fn model_observation_requires_exact_policy_artifacts_and_original_process_birth(){
        // Typed observation component; no process/model/quality claim.
        let mut source=json!({});
        for field in ["model_id","model_revision","model_quantization","model_architecture","runtime_revision","model_sha256","alias","fingerprint","runtime_binary_sha256","chat_template_sha256","main_kv","draft_kv","spec_type","spec_draft_n_max","batch","microbatch","host_prompt_cache_mib","kv_checkpoint_min_step","kv_checkpoint_max_count","kv_checkpoint_storage","match_retention","history_capsule_policy","vision_enabled","model_weight_placement","active_kv_placement","cpu_expert_offload"]{source[field]=json!(format!("component-{field}"));}
        let registration=json!({"component_only":true});let configuration=json!({"context":65536,"sequences":1});let artifact=NativeVerifiedModelLoad{bytes:vec![],sha256:Sha256Digest::hash(b"measured-receipt"),current_sha256:Sha256Digest::hash(b"current-measured-receipt")};
        let launch=uuid::Uuid::new_v4().to_string();let mut identity=source.clone();identity["profile_registration"]=registration.clone();identity["configuration"]=configuration.clone();identity["artifact_receipt_sha256"]=json!(artifact.sha256);identity["owner_start_operation_id"]=json!(launch);identity["owner_service_port"]=json!(23456);
        let observed=json!({"service_live":true,"healthy":true,"identity":identity,"service_owner":{"pid":42,"start_ticks":"8123","operation_id":launch},"boot_id":uuid::Uuid::new_v4().to_string(),"gpu":{"free_mib":1500,"total_mib":24576}});
        let receipt=verify_observation(&source,&registration,&configuration,&artifact,&observed).unwrap();assert_eq!(receipt.process_id,42);assert_eq!(receipt.launch_operation_id,launch);assert_eq!(receipt.free_mib,1500);
        for field in ["batch","host_prompt_cache_mib","match_retention","artifact_receipt_sha256"]{let mut wrong=observed.clone();wrong["identity"][field]=json!("different");assert!(verify_observation(&source,&registration,&configuration,&artifact,&wrong).is_err(),"{field}");}
        let mut wrong=observed.clone();wrong["service_owner"]["operation_id"]=json!(uuid::Uuid::new_v4().to_string());assert!(verify_observation(&source,&registration,&configuration,&artifact,&wrong).is_err());
        let mut wrong=observed.clone();wrong["service_owner"]["start_ticks"]=json!("unknown");assert!(verify_observation(&source,&registration,&configuration,&artifact,&wrong).is_err());
    }
}
