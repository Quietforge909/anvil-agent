//! Non-secret local model-host choices from the already selected setup catalog.
//! Reads pinned metadata only: discovery never loads a model or scans its files.
use super::*;

pub(super) fn snapshot(host: &NativeOwnerConnectorJobHost) -> io::Result<Vec<Value>> {
    let mut choices = Vec::new();
    for source in &host.sources {
        let Some(transport) = &source.local_transport else { continue };
        if !host.metadata.contains_key(&source.source_identity_sha256){continue;}
        let result=(||->io::Result<Value>{
        let startup: Value = serde_json::from_slice(&pinned(&source.startup_source)?)?;
        if startup["scope"] != "production" {return Err(error("Local setup source is not production"));}
        let agent = startup["agents"].as_array()
            .and_then(|agents| agents.iter().find(|agent| agent["agent_id"] == source.source_agent_id))
            .ok_or_else(|| error("Selected local setup agent is absent"))?;
        let registration: Value = serde_json::from_slice(&pinned(&source.model_registration)?)?;
        choice(source.source_identity_sha256, transport, &agent["model"], &registration)
        })();
        match result{Ok(value)=>choices.push(value),Err(error)=>host.report_source_problem(&source.model_registration.path.display().to_string(),&error.to_string())}
    }
    Ok(choices)
}

fn choice(id: Sha256Digest, transport: &super::super::local_transport::NativeLocalModelTransport,
          model: &Value, registration: &Value) -> io::Result<Value> {
    let profile = model["profile_id"].as_str().filter(|id| !id.is_empty())
        .ok_or_else(|| error("Selected local model profile is absent"))?;
    let context = model["context_tokens"].as_u64()
        .ok_or_else(|| error("Selected local context is absent"))?;
    let ceiling = registration["profile"]["context_ceiling"].as_u64()
        .filter(|ceiling| *ceiling >= context && *ceiling <= u64::from(u32::MAX))
        .ok_or_else(|| error("Selected local context ceiling is absent"))?;
    if registration["profile"]["id"] != profile {
        return Err(error("Local setup metadata names a different profile"));
    }
    let name = registration["profile"]["name"].as_str().unwrap_or(profile);
    Ok(json!({
        "id": id, "name": name, "backend": transport.backend,
        "device_name": format!("{} · GPU {}", transport.backend.to_uppercase(), transport.device_ordinal),
        "configuration": {"profile":profile,"distro":transport.distro,
            "device_identity":transport.device_identity,"windows_gpu_id":transport.windows_gpu_id,
            "gpu":transport.device_ordinal},
        "default_context":context,"minimum_context":32768,"context_ceiling":ceiling,
        "manifest_sha256":model["manifest_sha256"],"inference_started":false
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    // Projection-only fixtures; no executable, provider or qualification authority.
    fn transport() -> super::super::super::local_transport::NativeLocalModelTransport {
        let pin=json!({"path":"C:/private-source.bin","sha256":Sha256Digest::hash(b"fixture")});
        serde_json::from_value(json!({"version":1,"distro":"Ubuntu-24.04","linux_user":"owner",
            "wsl":pin,"python":"/usr/bin/python3","python_sha256":Sha256Digest::hash(b"python"),
            "adapter":pin,"adapter_linux_path":"/private/adapter.py","configuration":pin,
            "configuration_linux_path":"/private/config.json","backend":"rocm",
            "device_identity":"GPU-selected","windows_gpu_id":"windows-pnp-0123456789abcdef",
            "device_ordinal":1,"connector_address":"127.0.0.1:45391"})).unwrap()
    }
    #[test]
    fn local_choice_carries_exact_host_device_profile_without_private_paths() {
        let model=json!({"profile_id":"accepted","context_tokens":86016,
            "manifest_sha256":Sha256Digest::hash(b"manifest")});
        let registration=json!({"profile":{"id":"accepted","name":"Accepted model","context_ceiling":131072}});
        let selected=choice(Sha256Digest::hash(b"source"),&transport(),&model,&registration).unwrap();
        assert_eq!(selected["configuration"],json!({"profile":"accepted","distro":"Ubuntu-24.04",
            "device_identity":"GPU-selected","windows_gpu_id":"windows-pnp-0123456789abcdef","gpu":1}));
        assert_eq!(selected["default_context"],86016);
        assert_eq!(selected["inference_started"],false);
        let public=serde_json::to_string(&selected).unwrap();
        assert!(!public.contains("private-source")&&!public.contains("adapter.py")&&!public.contains("config.json"));
    }
    #[test]
    fn local_choice_does_not_guess_another_profile_or_context_ceiling() {
        let model=json!({"profile_id":"accepted","context_tokens":86016});
        assert!(choice(Sha256Digest::hash(b"source"),&transport(),&model,
            &json!({"profile":{"id":"other","context_ceiling":131072}})).is_err());
        assert!(choice(Sha256Digest::hash(b"source"),&transport(),&model,
            &json!({"profile":{"id":"accepted"}})).is_err());
        assert!(choice(Sha256Digest::hash(b"source"),&transport(),&model,
            &json!({"profile":{"id":"accepted","context_ceiling":32768}})).is_err());
    }
}
