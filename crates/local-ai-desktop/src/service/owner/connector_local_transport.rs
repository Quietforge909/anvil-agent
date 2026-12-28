//! Explicit same-machine model-host transport; no SSH or tool execution authority.
use super::*;
use crate::native_runtime_profile::NativeSupportingEvidence;
use local_ai_core::Sha256Digest;
use serde::{Deserialize,Serialize};
use std::{io,net::SocketAddr,time::Duration};

#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::service) struct NativeLocalModelTransport {
    pub version:u16,
    pub distro:String,
    pub linux_user:String,
    pub wsl:NativeSupportingEvidence,
    pub python:String,
    pub python_sha256:Sha256Digest,
    pub adapter:NativeSupportingEvidence,
    pub adapter_linux_path:String,
    pub configuration:NativeSupportingEvidence,
    pub configuration_linux_path:String,
    pub backend:String,
    pub device_identity:String,
    pub windows_gpu_id:String,
    pub device_ordinal:u32,
    pub connector_address:SocketAddr,
}
fn invalid(message:&str)->io::Error {io::Error::other(message)}
impl NativeLocalModelTransport {
    fn arguments(&self)->Vec<String> {
        vec!["--distribution".into(),self.distro.clone(),"--user".into(),self.linux_user.clone(),"--exec".into(),self.python.clone(),"-I".into(),"-B".into(),self.adapter_linux_path.clone(),"--config".into(),self.configuration_linux_path.clone(),"--config-sha256".into(),self.configuration.sha256.to_string(),"--adapter-sha256".into(),self.adapter.sha256.to_string(),"--python-sha256".into(),self.python_sha256.to_string()]
    }
    fn environment(&self)->std::collections::BTreeMap<String,String> {
        ["SystemRoot","WINDIR","PATH","TEMP","TMP","USERPROFILE"].into_iter().filter_map(|name|std::env::var(name).ok().map(|value|(name.into(),value))).collect()
    }
    pub(in crate::service) fn lifecycle_adapter(&self,admission:&Value)->io::Result<super::activation::NativeServiceAdapter> {
        use base64::Engine;
        self.verify()?;
        let bytes=serde_json::to_vec(admission)?;if bytes.len()>16*1024{return Err(invalid("Lifecycle admission argument exceeds its Windows command-line bound"));}
        let mut arguments=self.arguments();arguments.extend(["--lifecycle-admission".into(),base64::engine::general_purpose::STANDARD.encode(bytes)]);
        Ok(super::activation::NativeServiceAdapter{executable:self.wsl.clone(),arguments,supporting_files:vec![self.adapter.clone(),self.configuration.clone()],environment:self.environment(),working_directory:self.configuration.path.parent().ok_or_else(||invalid("Local configuration parent absent"))?.to_owned(),operation_timeout_ms:20_000})
    }
    pub(in crate::service) fn identity(&self)->io::Result<Sha256Digest> {
        Ok(Sha256Digest::hash(&serde_json::to_vec(&("local-ai.native-local-model-transport.v1",serde_json::to_value(self)?))?))
    }
    pub(in crate::service) fn verify(&self)->io::Result<()> {
        let name=|s:&str|!s.is_empty()&&s.len()<=128&&s.bytes().all(|c|c.is_ascii_alphanumeric()||b"-_. ".contains(&c));
        let linux_path=|s:&str|s.starts_with('/')&&s.len()<=4096&&!s.chars().any(char::is_control)&&!s.split('/').any(|p|p==".."||p==".");
        if self.version!=1||!name(&self.distro)||!name(&self.linux_user)||!matches!(self.backend.as_str(),"rocm"|"cuda"|"cpu")
            ||self.device_identity.is_empty()||self.device_identity.len()>256||self.device_identity.chars().any(char::is_control)||self.device_ordinal>=64
            ||!self.windows_gpu_id.starts_with("windows-pnp-")||self.windows_gpu_id.len()!=28
            ||!self.connector_address.ip().is_loopback()||self.connector_address.port()==0
            ||![&self.python,&self.adapter_linux_path,&self.configuration_linux_path].iter().all(|s|linux_path(s)) {
            return Err(invalid("Local transport requires exact selected distro/device and bounded pinned paths"));
        }
        verify_system_executable(&self.wsl)?;
        for pin in [&self.adapter,&self.configuration] {
            if !local_ai_host::private_fs::is_owner_private(&pin.path)? {return Err(invalid("Local adapter/configuration requires owner-private custody"));}
            super::job_transport::pinned(pin).map_err(|(_,v)|io::Error::other(v.to_string()))?;
        }
        if !self.wsl.path.file_name().is_some_and(|name|name.to_string_lossy().eq_ignore_ascii_case("wsl.exe")) {
            return Err(invalid("Select the actual pinned Windows WSL launcher"));
        }
        Ok(())
    }
    pub(in crate::service) fn verify_connection(&self,connection:&Value)->io::Result<Sha256Digest> {
        self.verify()?;
        let configuration=&connection["configuration"];
        if connection["kind"]!="local"||configuration["distro"]!=self.distro
            ||configuration["device_identity"]!=self.device_identity||configuration["windows_gpu_id"]!=self.windows_gpu_id||configuration["gpu"].as_u64()!=Some(u64::from(self.device_ordinal)) {
            return Err(invalid("Local connector no longer selects this exact distro/device"));
        }
        self.identity()
    }
    pub(in crate::service) fn call(&self,kind:&str,request:&Value)->io::Result<Value> {
        self.verify()?;
        if !matches!(kind,"setup"|"artifacts"|"model"|"lifecycle") {return Err(invalid("Unknown local model-host operation"));}
        let spec=local_ai_isolation::BoundedCommandSpec {program:self.wsl.path.clone(),arguments:self.arguments().into_iter().map(Into::into).collect(),environment:self.environment().into_iter().map(|(k,v)|(k.into(),v.into())).collect(),current_directory:self.configuration.path.parent().ok_or_else(||invalid("Local configuration parent absent"))?.into(),timeout:Duration::from_secs(20),terminate_grace:Duration::from_secs(2),readiness_timeout:Duration::from_secs(1),readiness_prefix:None,max_stdout_bytes:4*1024*1024,max_stderr_bytes:16*1024};
        let mut child=local_ai_isolation::BoundedChild::spawn(&spec).map_err(io::Error::other)?;
        child.release(&serde_json::to_vec(&json!({"version":1,"kind":kind,"request":request,"transport_sha256":self.identity()?}))?).map_err(io::Error::other)?;
        let result=child.wait(&mut||false).map_err(io::Error::other)?;
        if !result.passed()||result.stdout.truncated {return Err(invalid("Pinned local model-host observation failed; no readiness or model success was inferred"));}
        serde_json::from_slice(&result.stdout.retained_bytes()).map_err(io::Error::other)
    }
}

/// OS-maintained executables can have legitimate hardlinks. Their exact
/// canonical path, opened identity and bytes remain pinned; writable adapter
/// and configuration custody keeps the separate single-link requirement.
fn verify_system_executable(pin:&NativeSupportingEvidence)->io::Result<()> {
    use local_ai_host::filesystem::{Root,file_state};use std::io::Read;
    if !pin.path.is_absolute()||!local_ai_host::is_canonical_path(&pin.path)? {return Err(invalid("System launcher requires its exact canonical path"));}
    let root=Root::open(pin.path.parent().ok_or_else(||invalid("System launcher parent absent"))?)?;
    let(mut file,before)=root.open_read(pin.path.file_name().and_then(|n|n.to_str()).ok_or_else(||invalid("System launcher name invalid"))?).map_err(io::Error::other)?;
    if before.links<1||before.size<1||before.size>256*1024*1024 {return Err(invalid("System launcher size or identity invalid"));}
    let mut bytes=vec![];Read::by_ref(&mut file).take(256*1024*1024+1).read_to_end(&mut bytes)?;
    if file_state(&file)?!=before||Sha256Digest::hash(&bytes)!=pin.sha256 {return Err(invalid("System launcher identity changed"));}Ok(())
}

pub(super) fn selected_windows_gpu(sample:&Value,id:&str)->io::Result<Value> {
    let rows=sample["gpus"].as_array().ok_or_else(||invalid("Native Windows GPU observations unavailable"))?;
    let matches=rows.iter().filter(|row|row["id"]==id).collect::<Vec<_>>();
    if matches.len()!=1 {return Err(invalid("Selected Windows GPU identity is absent or ambiguous"));}
    let row=matches[0];
    let total=row["vram_mib"].as_u64().filter(|n|*n>0).ok_or_else(||invalid("Selected Windows GPU capacity unavailable"))?;
    let free=row["free_mib"].as_u64().filter(|n|*n<=total).ok_or_else(||invalid("Selected Windows GPU free memory unavailable"))?;
    if row["memory_capacity_source"]!="dxgi_adapter_desc1_dedicated_video_memory"||row["memory_usage_source"]!="windows_gpu_adapter_memory_counter"||row["adapter_counter_identity"].as_str().is_none_or(str::is_empty) {
        return Err(invalid("Selected GPU memory lacks its native identity-matched observation"));
    }
    Ok(json!({"free_mib":free,"total_mib":total,"windows_gpu_id":id,"counter_identity":row["adapter_counter_identity"],"source":"native_windows_dxgi_and_global_adapter_counter","free_scope":row["free_scope"],"sampled_ms":sample["sampled_ms"]}))
}

/// The local startup wrapper is not a CUDA identity. Verify its nested source
/// pins, then normalize only allocation metadata around the inherited policy.
pub(super) fn normalize_runtime(wrapper:&Value,transport:&NativeLocalModelTransport)->io::Result<Value> {
    let runtime_pin:NativeSupportingEvidence=serde_json::from_value(wrapper["source_runtime"].clone())?;
    let policy_pin:NativeSupportingEvidence=serde_json::from_value(wrapper["source_policy"].clone())?;
    let read=|pin:&NativeSupportingEvidence|super::job_transport::pinned(pin).map_err(|(_,v)|io::Error::other(v.to_string()));
    let mut runtime:Value=serde_json::from_slice(&read(&runtime_pin)?)?;
    let policy:Value=serde_json::from_slice(&read(&policy_pin)?)?;
    let config:Value=serde_json::from_slice(&read(&transport.configuration)?)?;
    let mut argv=vec![policy["program"].clone()];
    argv.extend(policy["arguments"].as_array().ok_or_else(||invalid("Selected local policy arguments are absent"))?.iter().cloned());
    if runtime["argv"]!=json!(argv)||runtime["policy_sha256"]!=json!(policy_pin.sha256)
        ||config["source_runtime"]["sha256"]!=json!(runtime_pin.sha256)||config["source_policy"]["sha256"]!=json!(policy_pin.sha256)
        ||config["policy"]!=policy||runtime["locality"]!="same_machine"||runtime["egress_policy"]!="offline" {
        return Err(invalid("Local model source/policy/configuration no longer share exact inherited bytes"));
    }
    if transport.backend=="rocm"&&!policy["environment"].as_array().is_some_and(|rows|rows.iter().any(|row|row["name"]=="ROCR_VISIBLE_DEVICES"&&row["value"]==transport.device_identity)) {
        return Err(invalid("Local ROCm device differs from the selected retained environment"));
    }
    let context=runtime["context_capacity"].as_u64().and_then(|v|u32::try_from(v).ok()).ok_or_else(||invalid("Accepted local context geometry absent"))?;
    let contexts=runtime["agent_contexts"].as_object().ok_or_else(||invalid("Accepted local agent context geometry absent"))?.values().cloned().collect::<Vec<_>>();
    if contexts.is_empty()||contexts.iter().any(|v|v.as_u64().is_none())||runtime["max_concurrent_sequences"].as_u64()!=Some(contexts.len() as u64)
        ||!["main_kv","draft_kv","batch","microbatch","spec_type","spec_draft_n_max","host_prompt_cache_mib","kv_checkpoint_max_count","vision_placement","match_retention","history_capsule_policy"].iter().all(|field|runtime.get(field).is_some()) {
        return Err(invalid("Accepted local engine/cache fields are incomplete; no defaults were inferred"));
    }
    runtime["configuration"]=json!({"gpu":transport.device_ordinal,"context":context,"contexts":contexts,"sequences":contexts.len(),"checkpoints":runtime["kv_checkpoint_max_count"],"vision_placement":runtime["vision_placement"]});
    if config["runtime_identity"]!=runtime {return Err(invalid("Local lifecycle identity is not the exact normalized accepted runtime"));}
    Ok(runtime)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn os_hardlinks_keep_exact_system_pin_without_widening_writable_adapter_custody() {
        let temp=tempfile::tempdir().unwrap();let root=temp.path().canonicalize().unwrap();
        let exe=root.join("wsl.exe");std::fs::write(&exe,b"synthetic maintained OS executable").unwrap();
        std::fs::hard_link(&exe,root.join("maintained-hardlink.exe")).unwrap();
        let pin=NativeSupportingEvidence{path:exe.clone(),sha256:Sha256Digest::hash(b"synthetic maintained OS executable")};
        verify_system_executable(&pin).unwrap();
        assert!(super::super::job_transport::pinned(&pin).is_err(),"Writable helper/config rules remain single-link");
        std::fs::write(exe,b"changed executable").unwrap();assert!(verify_system_executable(&pin).is_err());
    }
    #[test]
    fn native_gpu_memory_uses_only_one_exact_selected_identity_and_measured_counters() {
        let id="windows-pnp-0123456789abcdef";
        let row=json!({"id":id,"vram_mib":20480,"free_mib":1800,"adapter_counter_identity":"luid_fixture_phys_0","memory_capacity_source":"dxgi_adapter_desc1_dedicated_video_memory","memory_usage_source":"windows_gpu_adapter_memory_counter","free_scope":"dedicated_capacity_minus_global_usage_not_allocation_guarantee"});
        let sample=json!({"sampled_ms":12,"gpus":[row.clone()]});
        assert_eq!(selected_windows_gpu(&sample,id).unwrap()["free_mib"],1800);
        assert!(selected_windows_gpu(&sample,"windows-pnp-fedcba9876543210").is_err());
        assert!(selected_windows_gpu(&json!({"gpus":[row.clone(),row.clone()]}),id).is_err());
        let mut missing=row.clone();missing["free_mib"]=Value::Null;assert!(selected_windows_gpu(&json!({"gpus":[missing]}),id).is_err());
        let mut guessed=row;guessed["memory_usage_source"]=json!("inferred-from-capacity");assert!(selected_windows_gpu(&json!({"gpus":[guessed]}),id).is_err());
    }
}
