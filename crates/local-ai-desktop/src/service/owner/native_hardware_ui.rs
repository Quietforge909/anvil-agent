use super::*;
#[cfg(windows)]
#[test]
fn native_gpu_memory_uses_unique_pci_and_luid_counters_without_shared_ram_or_false_zeros() {
    let mib=1024*1024u64;
    let adapter=local_ai_host::windows_gpu::GpuAdapter{name:"Fixture real GPU".into(),vendor_id:0x1002,device_id:0x744c,subsystem_id:0x240c1458,revision:1,luid_high:0,luid_low:0x1234,dedicated_video_bytes:20*1024*mib,shared_system_bytes:16*1024*mib,software:false};
    let mut raw=sample();
    raw["gpus"]=json!([{"name":"Fixture GPU","pnp_id":"PCI\\VEN_1002&DEV_744C&SUBSYS_240C1458&REV_01\\one"}]);
    raw["gpu_memory"]=json!([{"name":"luid_0x00000000_0x00001234_phys_0","dedicated_bytes":4*1024*mib,"shared_bytes":2*1024*mib}]);
    raw["gpu_engines"]=json!([{"name":"luid_0x00000000_0x00001234_phys_0_eng_0","percent":40},{"name":"luid_0x00000000_0x00001234_phys_0_eng_1","percent":70},{"name":"luid_0x00000000_0x00001235_phys_0_eng_0","percent":99}]);
    let mut sample=normalize_windows(&raw,1).unwrap();
    let original_id=sample["gpus"][0]["id"].clone();
    enrich_windows_gpu(&mut sample,&raw,std::slice::from_ref(&adapter));
    let gpu=&sample["gpus"][0];
    assert_eq!(gpu["id"],original_id);assert_eq!(gpu["vram_mib"],20*1024);assert_eq!(gpu["used_mib"],4*1024);assert_eq!(gpu["free_mib"],16*1024);
    assert_eq!(gpu["shared_system_used_mib"],2*1024);assert_eq!(gpu["shared_system_capacity_mib"],16*1024);
    assert_eq!(gpu["usage_percent"],70.0);assert!(gpu["temperature_c"].is_null());assert_eq!(gpu["profile_binding_available"],false);
    let mut duplicate=normalize_windows(&raw,2).unwrap();
    enrich_windows_gpu(&mut duplicate,&raw,&[adapter.clone(),adapter.clone()]);
    assert!(duplicate["gpus"][0]["vram_mib"].is_null(),"identical adapters need explicit identity mapping");
    raw["gpu_memory"][0]["name"]=json!("unrelated-luid");
    let mut missing=normalize_windows(&raw,3).unwrap();enrich_windows_gpu(&mut missing,&raw,std::slice::from_ref(&adapter));
    assert_eq!(missing["gpus"][0]["vram_mib"],20*1024);assert!(missing["gpus"][0]["free_mib"].is_null());
    raw["gpu_memory"][0]["name"]=json!(adapter.counter_identity());raw["gpu_memory"][0]["dedicated_bytes"]=json!(21*1024*mib);
    raw["gpu_engines"]=json!([]);
    let mut invalid=normalize_windows(&raw,4).unwrap();enrich_windows_gpu(&mut invalid,&raw,&[adapter]);
    assert!(invalid["gpus"][0]["free_mib"].is_null());assert_eq!(invalid["gpus"][0]["telemetry_available"],false);
}
#[test]
fn information_matches_saved_generation_without_borrowing_new_launch() {
    use crate::native_runtime_profile::NativeSupportingEvidence;
    let original = NativeSupportingEvidence {
        path: "original.json".into(),
        sha256: Sha256Digest::hash(b"original"),
    };
    let effective = NativeSupportingEvidence {
        path: "derived.json".into(),
        sha256: Sha256Digest::hash(b"derived"),
    };
    assert_eq!(
        information_recipe(&original, Some(&effective), None)
            .unwrap()
            .sha256,
        effective.sha256
    );
    assert_eq!(
        information_recipe(&original, Some(&effective), Some(original.sha256))
            .unwrap()
            .sha256,
        original.sha256
    );
    assert_eq!(
        information_recipe(&original, Some(&effective), Some(effective.sha256))
            .unwrap()
            .sha256,
        effective.sha256
    );
    assert!(
        information_recipe(
            &original,
            Some(&effective),
            Some(Sha256Digest::hash(b"other generation"))
        )
        .is_none()
    );
}
#[cfg(windows)]
#[test]
fn terminal_capability_requires_current_pinned_process_and_shell_support() {
    let temp = tempfile::tempdir().unwrap();
    let exe = temp.path().join("fixture.exe");
    std::fs::write(&exe, b"fixture only, never executed").unwrap();
    let pin = json!({"name":"cmd","path":exe,"sha256":Sha256Digest::hash(b"fixture only, never executed")});
    let mut profile = json!({"version":1,"worker":pin,"supervisor":pin,"shells":[pin]});
    assert!(windows_process_supported(&profile));
    profile["shells"][0]["name"] = json!("unsupported");
    assert!(!windows_process_supported(&profile));
    profile["shells"][0]["name"] = json!("cmd");
    std::fs::write(&exe, b"changed").unwrap();
    assert!(!windows_process_supported(&profile));
    assert!(!windows_process_supported(&Value::Null));
}
fn sample() -> Value {
    json!({"cpu_name":"Fixture CPU","logical_cpus":16,"cpu_percent":23,
    "ram_total_kib":32*1024*1024_u64,"ram_available_kib":12*1024*1024_u64,
    "disk_bytes":100*1024*1024*1024_u64,"disk_free_bytes":40*1024*1024*1024_u64,
    "gpus":[{"pnp_id":"PCI\\VEN_FIXTURE","name":"Fixture GPU","architecture":"Fixture VideoProcessor","AdapterRAM":4294967295_u64}]})
}

#[test]
fn windows_measurements_keep_scope_and_do_not_invent_gpu_vram_or_wsl_samples() {
    let value = normalize_windows(&sample(), 12345).unwrap();
    assert_eq!(value["windows"]["ram_mib"], 32768);
    assert_eq!(value["windows"]["ram_available_mib"], 12288);
    assert_eq!(value["windows"]["disk_used_mib"], 61440);
    assert_eq!(value["windows"]["cpu_percent"], 23.);
    assert!(value["gpus"][0]["vram_mib"].is_null());
    assert!(value["gpus"][0]["usage_percent"].is_null());
    assert!(value["gpus"][0]["profiles"].as_array().unwrap().is_empty());
    assert!(value["wsl"]["cpu_percent"].is_null());
    assert_eq!(value["inference_started"], false);
    assert_eq!(value["measurement_scope"], "execution_desktop");
}

#[test]
fn malformed_and_missing_measurements_never_become_zero_utilization() {
    let mut raw = sample();
    raw["cpu_percent"] = json!(110);
    raw["ram_available_kib"] = json!(u64::MAX);
    assert!(normalize_windows(&raw, 1).is_err());
    raw["cpu_percent"] = json!(10);
    let value = normalize_windows(&raw, 1).unwrap();
    assert!(value["windows"]["ram_mib"].is_null());
    raw["gpus"] = json!([{"name":"unbound sensor"}]);
    assert_eq!(normalize_windows(&raw, 1).unwrap()["gpus"], json!([]));
}

#[test]
fn information_uri_is_bounded_and_never_treats_input_as_a_path() {
    assert_eq!(
        chat_query("/api/information?chat_id=saved%20chat").unwrap(),
        Some("saved chat".into())
    );
    for route in [
        "/api/information?chat_id=%ff",
        "/api/information?chat_id=%00",
        "/api/information?chat_id=x&chat_id=y",
        "/api/information?root=elsewhere",
    ] {
        assert_eq!(chat_query(route).unwrap_err().0, 422);
    }
}

#[test]
fn retained_information_sources_are_read_only_and_changed_pins_reject() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source.json");
    let bytes = br#"{"profile":{"name":"Exact selected profile"}}"#;
    std::fs::write(&source, bytes).unwrap();
    let pin = Sha256Digest::hash(bytes);
    assert_eq!(
        pinned_json(&source, pin).unwrap()["profile"]["name"],
        "Exact selected profile"
    );
    std::fs::write(&source, b"{}").unwrap();
    assert_eq!(pinned_json(&source, pin).unwrap_err().0, 503);
    assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 1);
}

#[test]
fn information_uses_exact_identity_and_effective_cache_flags_without_defaults() {
    let pin = Sha256Digest::hash(b"selected");
    let model = crate::owner_ui_registry::ModelProfileReference {
        profile_id: "exact-model".into(),
        context_tokens: 75776,
        manifest_sha256: Some(pin),
    };
    let recipe = json!({"selected_profile":{"manifest_sha256":pin},"profile":{"context_size":75776,"identity":{
        "model":"Exact Model","quantization":"Q4 retained","runtime_revision":"exact-build","hardware_profile":"inference-host-gpu",
        "artifact_sha256":Sha256Digest::hash(b"weights"),"locality":"remote","egress_policy":"owner_session"}}});
    let runtime = json!({"argv":["llama-server","--cache-type-k=q8_0","--cache-type-v","q4_0","--batch-size","512","--checkpoint-min-step","1024"]});
    let info = profile_information(
        "D1",
        &model,
        &json!({"profile":{"name":"Saved label"}}),
        &json!({"id":"stable-history-v1","environment":{"LOCAL_AI_LIVE_CACHE_LAYOUT":"combined"}}),
        &recipe,
        &runtime,
        "Saved",
    )
    .unwrap();
    assert_eq!(info["kv_k"], "q8_0");
    assert_eq!(info["kv_v"], "q4_0");
    assert_eq!(info["batch"], 512);
    assert_eq!(info["checkpoint_step"], 1024);
    assert_eq!(info["cache_layout"], "combined");
    assert_eq!(info["device"], "inference-host-gpu");
    assert!(info["context_actual"].is_null());
    assert!(info["microbatch"].is_null());
    assert!(info["speculation"].is_null());
    assert!(info["host_cache_mib"].is_null());
    let mut wrong = model.clone();
    wrong.context_tokens = 98304;
    assert!(
        profile_information(
            "D1",
            &wrong,
            &json!({}),
            &json!({}),
            &recipe,
            &runtime,
            "Saved"
        )
        .is_err()
    );
}

#[cfg(windows)]
#[test]
fn actual_windows_cim_observation_uses_native_host_and_creates_no_model_state() {
    let temp = tempfile::tempdir().unwrap();
    local_ai_host::private_fs::restrict(temp.path()).unwrap();
    let root = temp.path().canonicalize().unwrap();
    let platform = root.join("platform");
    local_ai_host::private_fs::create_directory(&platform).unwrap();
    local_ai_host::private_fs::create_directory(&root.join("owner")).unwrap();
    let registry = crate::owner_ui_registry::OwnerUiRegistry::open(
        &root.join("owner"),
        &platform,
        "windows-hardware-fixture",
    )
    .unwrap();
    let api = OwnerApi::new(
        registry,
        "windows-hardware-fixture".into(),
        platform.clone(),
        root.join("control"),
    );
    let before = std::fs::read_dir(&platform).unwrap().count();
    let sample = api.hardware_sample().unwrap();
    assert_eq!(sample["execution_os"], "windows");
    assert!(sample["windows"]["ram_mib"].as_u64().is_some_and(|n| n > 0));
    assert!(sample["windows"]["ram_available_mib"].as_u64().is_some());
    assert!(sample["observer_sha256"].is_string());
    assert_eq!(sample["inference_started"], false);
    let adapters=local_ai_host::windows_gpu::adapters().unwrap();
    for gpu in sample["gpus"].as_array().unwrap() {
        if let Some(identity)=gpu["adapter_counter_identity"].as_str() {
            let adapter=adapters.iter().find(|a|a.counter_identity()==identity).unwrap();
            assert_eq!(gpu["vram_mib"],adapter.dedicated_video_bytes/(1024*1024));
            if let(Some(used),Some(free),Some(total))=(gpu["used_mib"].as_u64(),gpu["free_mib"].as_u64(),gpu["vram_mib"].as_u64()) {
                assert!(used<=total && free<=total && used+free<=total);
            }
        }
    }
    println!("Native hardware readback: {}",serde_json::to_string(&sample).unwrap());
    assert_eq!(std::fs::read_dir(&platform).unwrap().count(), before);
    assert!(!root.join("control").exists());
}
