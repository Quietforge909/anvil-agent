//! Native, bounded observation and allowlisted retained-profile information.
//! Status reads never start a watcher, model, connector, or evidence store.
use super::OwnerApi;
use local_ai_core::Sha256Digest;
use serde_json::{Value, json};
use std::{io::Read, path::Path};
type Reply = Result<Value, (u16, Value)>;
const MAX_PIN: u64 = 16 * 1024 * 1024;
const WINDOWS_CIM: &str = r#"$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';[Console]::OutputEncoding=New-Object Text.UTF8Encoding($false)
$os=Get-CimInstance Win32_OperatingSystem
$cpus=@(Get-CimInstance Win32_Processor)
$processor=Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" -ErrorAction SilentlyContinue
$gpus=@(Get-CimInstance Win32_VideoController | ForEach-Object { @{name=$_.Name;pnp_id=$_.PNPDeviceID;driver_version=$_.DriverVersion;video_processor=$_.VideoProcessor} })
$gpuMemory=@(Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUAdapterMemory -ErrorAction SilentlyContinue | ForEach-Object { @{name=$_.Name;dedicated_bytes=$_.DedicatedUsage;shared_bytes=$_.SharedUsage} })
$engineTotals=@{};Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine -ErrorAction SilentlyContinue | ForEach-Object { if($_.Name -match '^pid_[0-9]+_(luid_0x[0-9a-fA-F]{8}_0x[0-9a-fA-F]{8}_phys_[0-9]+_eng_[0-9]+)_engtype_'){ $key=$Matches[1].ToLowerInvariant();$value=[double]$_.UtilizationPercentage;if($value -ge 0 -and $value -le 100){$engineTotals[$key]=[Math]::Min(100,([double]$engineTotals[$key]+$value))} } };$gpuEngines=@($engineTotals.GetEnumerator() | ForEach-Object { @{name=$_.Key;percent=$_.Value} })
$drive=[IO.Path]::GetPathRoot($env:LOCAL_AI_HARDWARE_DISK_ROOT).TrimEnd('\')
$disk=Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$drive'" -ErrorAction SilentlyContinue
@{cpu_name=(($cpus | Select-Object -ExpandProperty Name -Unique)-join '; ');logical_cpus=($cpus|Measure-Object NumberOfLogicalProcessors -Sum).Sum;cpu_percent=$processor.PercentProcessorTime;ram_total_kib=$os.TotalVisibleMemorySize;ram_available_kib=$os.FreePhysicalMemory;disk_bytes=$disk.Size;disk_free_bytes=$disk.FreeSpace;gpus=$gpus;gpu_memory=$gpuMemory;gpu_engines=$gpuEngines}|ConvertTo-Json -Compress -Depth 5
"#;
fn unavailable(message: &str) -> (u16, Value) {
    (503, json!({"error":message}))
}
#[cfg(any(
    windows,
    all(target_os = "linux", feature = "native-attached-inference")
))]
fn information_recipe<'a>(
    original: &'a crate::native_runtime_profile::NativeSupportingEvidence,
    effective: Option<&'a crate::native_runtime_profile::NativeSupportingEvidence>,
    saved: Option<Sha256Digest>,
) -> Option<&'a crate::native_runtime_profile::NativeSupportingEvidence> {
    match saved {
        Some(pin) => effective
            .filter(|recipe| recipe.sha256 == pin)
            .or_else(|| (original.sha256 == pin).then_some(original)),
        None => Some(effective.unwrap_or(original)),
    }
}
#[cfg(windows)]
fn windows_process_supported(value: &Value) -> bool {
    fn executable(value: &Value) -> bool {
        let Some(path) = value["path"]
            .as_str()
            .map(Path::new)
            .filter(|path| path.is_absolute())
        else {
            return false;
        };
        let Ok(pin) = serde_json::from_value::<Sha256Digest>(value["sha256"].clone()) else {
            return false;
        };
        let Ok(mut file) = std::fs::File::open(path) else {
            return false;
        };
        let Ok(before) = local_ai_host::filesystem::file_state(&file) else {
            return false;
        };
        if before.size < 1 || before.size > 128 * 1024 * 1024 {
            return false;
        }
        let mut bytes = Vec::new();
        if Read::by_ref(&mut file)
            .take(128 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .is_err()
        {
            return false;
        }
        local_ai_host::filesystem::file_state(&file).is_ok_and(|after| after == before)
            && Sha256Digest::hash(&bytes) == pin
    }
    if value["version"] != 1 || !executable(&value["worker"]) || !executable(&value["supervisor"]) {
        return false;
    }
    let empty = Vec::new();
    let shells = match value.get("shells") {
        None => &empty, // Native process profiles resolve the installed shells by default.
        Some(shells) => match shells.as_array() {
            Some(shells) => shells,
            None => return false,
        },
    };
    if shells.is_empty() {
        return local_ai_host::windows_text::system_directory().is_ok_and(|root| {
            root.join("cmd.exe").is_file()
                || root.join("WindowsPowerShell/v1.0/powershell.exe").is_file()
        });
    }
    shells.iter().any(|shell| {
        matches!(shell["name"].as_str(), Some("cmd" | "powershell")) && executable(shell)
    })
}
fn safe_text(value: &Value) -> Value {
    value
        .as_str()
        .filter(|v| !v.is_empty() && v.len() <= 4096 && !v.chars().any(char::is_control))
        .map_or(Value::Null, |v| json!(v))
}
fn bounded_number(value: &Value, maximum: f64) -> Value {
    value
        .as_f64()
        .filter(|n| n.is_finite() && *n >= 0. && *n <= maximum)
        .map_or(Value::Null, |n| json!(n))
}
fn paired_mib(total: &Value, free: &Value, divisor: u64) -> (Value, Value) {
    match (total.as_u64(), free.as_u64()) {
        (Some(total), Some(free)) if total > 0 && free <= total => {
            (json!(total / divisor), json!(free / divisor))
        }
        _ => (Value::Null, Value::Null),
    }
}
fn normalize_windows(raw: &Value, sampled_ms: i64) -> Reply {
    if !raw.is_object() {
        return Err(unavailable("The native hardware sample is malformed"));
    }
    let (ram, available) = paired_mib(&raw["ram_total_kib"], &raw["ram_available_kib"], 1024);
    let (disk, disk_free) = paired_mib(&raw["disk_bytes"], &raw["disk_free_bytes"], 1024 * 1024);
    let mut gpus = vec![];
    let rows = raw["gpus"]
        .as_array()
        .ok_or_else(|| unavailable("The native GPU inventory is malformed"))?;
    if rows.len() > 64 {
        return Err(unavailable("The native GPU inventory exceeds its bound"));
    }
    for gpu in rows {
        let Some(pnp) = gpu["pnp_id"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 4096)
        else {
            continue;
        };
        let name = safe_text(&gpu["name"]);
        if name.is_null() {
            continue;
        }
        let id = format!(
            "windows-pnp-{}",
            &Sha256Digest::hash(pnp.as_bytes()).to_string()[..16]
        );
        gpus.push(json!({"id":id,"name":name,"architecture":null,"video_processor":safe_text(&gpu["video_processor"]),
            "driver_version":safe_text(&gpu["driver_version"]),"identity_source":"windows_cim_pnp",
            "vram_mib":null,"free_mib":null,"usage_percent":null,"temperature_c":null,"hotspot_c":null,
            "memory_temperature_c":null,"power_w":null,"core_clock_mhz":null,"memory_clock_mhz":null,"fan_percent":null,
            "profiles":[],"telemetry_available":false,"profile_binding_available":false}));
    }
    let cpu = bounded_number(&raw["cpu_percent"], 100.);
    if ram.is_null() && cpu.is_null() {
        return Err(unavailable(
            "Windows did not provide a usable CPU or memory observation",
        ));
    }
    Ok(
        json!({"sampled_ms":sampled_ms,"execution_os":"windows","measurement_scope":"execution_desktop",
        "cpu_name":safe_text(&raw["cpu_name"]),"logical_cpus":bounded_number(&raw["logical_cpus"],4096.),
        "ram_mib":ram,"ram_free_mib":available,"ram_scope":"windows","gpus":gpus,
        "windows":{"cpu_percent":cpu,"ram_mib":ram,"ram_available_mib":available,"disk_mib":disk,
            "disk_used_mib":match(disk.as_u64(),disk_free.as_u64()){(Some(t),Some(f))=>json!(t-f),_=>Value::Null},
            "disk_available_mib":disk_free,"logical_cpus":bounded_number(&raw["logical_cpus"],4096.)},
        "wsl":{"cpu_percent":null,"threads":[],"logical_cpus":null,"swap_mib":null,"swap_free_mib":null,"disk_mib":null,"disk_used_mib":null},
        "observer_sha256":raw["observer_sha256"],"observation_source":"bounded_windows_cim",
        "gpu_sensor_status":"native_sensor_transport_unavailable","inference_started":false}),
    )
}

#[cfg(windows)]
fn pci_identity(value:&Value)->Option<(u32,u32,u32)> {
    let pnp=value["pnp_id"].as_str()?.to_ascii_uppercase();
    let field=|prefix:&str,length:usize|pnp.split(['\\','&']).find_map(|part|part.strip_prefix(prefix).filter(|v|v.len()==length).and_then(|v|u32::from_str_radix(v,16).ok()));
    Some((field("VEN_",4)?,field("DEV_",4)?,field("SUBSYS_",8)?))
}
#[cfg(windows)]
fn enrich_windows_gpu(sample:&mut Value,raw:&Value,adapters:&[local_ai_host::windows_gpu::GpuAdapter]) {
    let Some(source)=raw["gpus"].as_array() else{return};
    let Some(gpus)=sample["gpus"].as_array_mut() else{return};
    let memory=raw["gpu_memory"].as_array().filter(|rows|rows.len()<=64);
    let mut mapped=0;
    for gpu in gpus {
        let matches=source.iter().filter(|row|row["pnp_id"].as_str().is_some_and(|pnp|gpu["id"]==format!("windows-pnp-{}",&Sha256Digest::hash(pnp.as_bytes()).to_string()[..16]))).collect::<Vec<_>>();
        if matches.len()!=1{continue;}
        let Some(pci)=pci_identity(matches[0]) else{continue};
        if source.iter().filter(|row|pci_identity(row)==Some(pci)).count()!=1{continue;}
        let matches=adapters.iter().filter(|a|!a.software && (a.vendor_id,a.device_id,a.subsystem_id)==pci).collect::<Vec<_>>();
        if matches.len()!=1{continue;}
        let adapter=matches[0];
        let total=adapter.dedicated_video_bytes;
        if total==0 || total>2*1024u64.pow(4){continue;}
        mapped+=1;
        gpu["adapter_counter_identity"]=json!(adapter.counter_identity());
        gpu["vram_mib"]=json!(total/(1024*1024));
        gpu["memory_capacity_source"]=json!("dxgi_adapter_desc1_dedicated_video_memory");
        gpu["shared_system_capacity_mib"]=json!(adapter.shared_system_bytes/(1024*1024));
        let engine_prefix=format!("{}_eng_",adapter.counter_identity());
        if let Some(rows)=raw["gpu_engines"].as_array().filter(|rows|rows.len()<=4096) {
            let busiest=rows.iter().filter(|row|row["name"].as_str().is_some_and(|name|name.to_ascii_lowercase().strip_prefix(&engine_prefix).is_some_and(|engine|!engine.is_empty() && engine.bytes().all(|b|b.is_ascii_digit())))).filter_map(|row|bounded_number(&row["percent"],100.).as_f64()).reduce(f64::max);
            if let Some(percent)=busiest {
                gpu["usage_percent"]=json!(percent);gpu["usage_source"]=json!("windows_gpu_engine_counters_busiest_engine");gpu["telemetry_available"]=json!(true);
            }
        }
        let records=memory.into_iter().flatten().filter(|row|row["name"].as_str().is_some_and(|name|name.eq_ignore_ascii_case(&adapter.counter_identity()))).collect::<Vec<_>>();
        if records.len()==1 {
            if let Some(used)=records[0]["dedicated_bytes"].as_u64().filter(|n|*n<=total) {
                gpu["used_mib"]=json!(used/(1024*1024));
                gpu["free_mib"]=json!((total-used)/(1024*1024));
                gpu["free_scope"]=json!("dedicated_capacity_minus_global_usage_not_allocation_guarantee");
                gpu["memory_usage_source"]=json!("windows_gpu_adapter_memory_counter");
                gpu["telemetry_available"]=json!(true);
            }
            if let Some(shared)=records[0]["shared_bytes"].as_u64().filter(|n|*n<=adapter.shared_system_bytes) {
                gpu["shared_system_used_mib"]=json!(shared/(1024*1024));
            }
        }
    }
    sample["gpu_sensor_status"]=json!(if mapped>0{"native_memory_observed_optional_sensors_unavailable"}else{"native_gpu_identity_mapping_unavailable"});
}

fn pinned_json(path: &Path, sha: Sha256Digest) -> Reply {
    if !path.is_absolute() {
        return Err(unavailable("Retained information source must be absolute"));
    }
    let parent = local_ai_host::filesystem::Root::open(
        path.parent()
            .ok_or_else(|| unavailable("Retained information source has no parent"))?,
    )
    .map_err(|_| unavailable("Retained information source parent is unsafe"))?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| unavailable("Retained information source name is invalid"))?;
    let (mut file, before) = parent
        .open_read(name)
        .map_err(|_| unavailable("Retained information source is unavailable"))?;
    let mut bytes = vec![];
    (&mut file)
        .take(MAX_PIN + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| unavailable("Retained information source could not be read"))?;
    let (_, after) = parent
        .open_read(name)
        .map_err(|_| unavailable("Retained information source changed"))?;
    if bytes.len() as u64 > MAX_PIN
        || before != after
        || local_ai_host::filesystem::file_state(&file).ok() != Some(before)
        || Sha256Digest::hash(&bytes) != sha
    {
        return Err(unavailable(
            "Retained information source changed or exceeded its bound",
        ));
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| unavailable("Retained information source is invalid JSON"))
}
fn argument(manifest: &Value, flag: &str) -> Value {
    let Some(args) = manifest["argv"].as_array() else {
        return Value::Null;
    };
    let mut found = Value::Null;
    for (i, arg) in args.iter().enumerate() {
        if arg == flag {
            found = args
                .get(i + 1)
                .cloned()
                .filter(Value::is_string)
                .unwrap_or(Value::Null);
        } else if let Some(value) = arg
            .as_str()
            .and_then(|v| v.strip_prefix(&format!("{flag}=")))
        {
            found = json!(value);
        }
    }
    safe_text(&found)
}
fn number_argument(manifest: &Value, flag: &str) -> Value {
    argument(manifest, flag)
        .as_str()
        .and_then(|s| s.parse::<u64>().ok())
        .map_or(Value::Null, |n| json!(n))
}
fn first(values: impl IntoIterator<Item = Value>) -> Value {
    values
        .into_iter()
        .find(|v| !v.is_null())
        .unwrap_or(Value::Null)
}
fn empty_profile(scope: &str) -> Value {
    let mut profile = json!({"scope":scope,"identity_status":"unavailable"});
    for key in [
        "name",
        "model",
        "quantization",
        "runtime",
        "device",
        "context_target",
        "context_actual",
        "batch",
        "microbatch",
        "checkpoint_step",
        "kv_k",
        "kv_v",
        "draft_k",
        "draft_v",
        "speculation",
        "draft_depth",
        "host_cache_mib",
        "vram_reserve_mib",
    ] {
        profile[key] = Value::Null;
    }
    profile
}
fn profile_information(
    agent_id: &str,
    model: &crate::owner_ui_registry::ModelProfileReference,
    selected: &Value,
    behavior: &Value,
    recipe: &Value,
    runtime: &Value,
    scope: &str,
) -> Reply {
    let identity = &recipe["profile"]["identity"];
    if recipe["selected_profile"]["manifest_sha256"] != json!(model.manifest_sha256)
        || recipe["profile"]["context_size"] != model.context_tokens
        || !identity.is_object()
    {
        return Err(unavailable(
            "The retained Information profile differs from the saved model selection",
        ));
    }
    let mut profile = empty_profile(scope);
    profile["name"] = first([
        safe_text(&selected["profile"]["name"]),
        json!(model.profile_id),
    ]);
    profile["model"] = safe_text(&identity["model"]);
    profile["quantization"] = safe_text(&identity["quantization"]);
    profile["runtime"] = first([
        safe_text(&identity["runtime_revision"]),
        safe_text(&identity["runtime"]),
    ]);
    profile["device"] = safe_text(&identity["hardware_profile"]);
    profile["context_target"] = json!(model.context_tokens);
    for (key, flags, fallback) in [
        (
            "batch",
            vec!["--batch-size", "--max-num-batched-tokens"],
            "batch",
        ),
        ("microbatch", vec!["--ubatch-size"], "microbatch"),
        (
            "checkpoint_step",
            vec!["--checkpoint-prefix-step", "--checkpoint-min-step"],
            "kv_checkpoint_min_step",
        ),
        (
            "draft_depth",
            vec!["--spec-draft-n-max"],
            "spec_draft_n_max",
        ),
        (
            "host_cache_mib",
            vec!["--cache-ram"],
            "host_prompt_cache_mib",
        ),
        ("vram_reserve_mib", vec!["--fit-target"], "vram_reserve_mib"),
    ] {
        profile[key] = first(
            flags
                .into_iter()
                .map(|flag| number_argument(runtime, flag))
                .chain(std::iter::once(
                    runtime[fallback].as_u64().map_or(Value::Null, |n| json!(n)),
                )),
        );
    }
    for (key, flags, fallback) in [
        ("kv_k", vec!["--cache-type-k"], "main_kv"),
        ("kv_v", vec!["--cache-type-v"], "main_kv"),
        ("draft_k", vec!["--spec-draft-type-k", "-ctkd"], "draft_kv"),
        ("draft_v", vec!["--spec-draft-type-v", "-ctvd"], "draft_kv"),
        ("speculation", vec!["--spec-type"], "spec_type"),
    ] {
        profile[key] = first(
            flags
                .into_iter()
                .map(|flag| argument(runtime, flag))
                .chain(std::iter::once(safe_text(&runtime[fallback]))),
        );
    }
    profile["agent_id"] = json!(agent_id);
    profile["identity_status"] = json!("retained_profile_verified");
    profile["model_sha256"] = identity["artifact_sha256"].clone();
    profile["model_revision"] = identity["model_revision"].clone();
    profile["locality"] = identity["locality"].clone();
    profile["egress_policy"] = identity["egress_policy"].clone();
    profile["model_manifest_sha256"] = json!(model.manifest_sha256);
    profile["cache_policy_id"] = safe_text(&behavior["id"]);
    profile["cache_layout"] = safe_text(&behavior["environment"]["LOCAL_AI_LIVE_CACHE_LAYOUT"]);
    profile["context_measurement_status"] = json!("not_observed");
    Ok(profile)
}
fn chat_query(route: &str) -> Result<Option<String>, (u16, Value)> {
    let Some((_, query)) = route.split_once('?') else {
        return Ok(None);
    };
    if query.is_empty() {
        return Ok(None);
    }
    let Some(encoded) = query
        .strip_prefix("chat_id=")
        .filter(|s| !s.is_empty() && s.len() <= 1024 && !s.contains('&'))
    else {
        return Err((
            422,
            json!({"error":"Use one saved chat identity for Information"}),
        ));
    };
    let mut bytes = vec![];
    let input = encoded.as_bytes();
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%' {
            if i + 2 >= input.len() {
                return Err((422, json!({"error":"Invalid Information chat encoding"})));
            }
            let pair = std::str::from_utf8(&input[i + 1..i + 3])
                .ok()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
                .ok_or_else(|| (422, json!({"error":"Invalid Information chat encoding"})))?;
            bytes.push(pair);
            i += 3;
        } else {
            bytes.push(if input[i] == b'+' { b' ' } else { input[i] });
            i += 1;
        }
    }
    let id = String::from_utf8(bytes)
        .map_err(|_| (422, json!({"error":"Invalid Information chat encoding"})))?;
    if id.is_empty() || id.len() > 256 || id.chars().any(char::is_control) {
        return Err((422, json!({"error":"Invalid Information chat identity"})));
    }
    Ok(Some(id))
}
impl OwnerApi {
    #[cfg(windows)]
    pub(in crate::service) fn windows_terminal_available(&self, agent_id: Option<&str>) -> bool {
        let Some(roster) = self.runtime_roster() else {
            return false;
        };
        let Some(agent) = roster
            .agents
            .get(agent_id.unwrap_or(&roster.default_agent_id))
        else {
            return false;
        };
        let Ok(runtime) = pinned_json(&agent.runtime_manifest.path, agent.runtime_manifest.sha256)
        else {
            return false;
        };
        if runtime["execution_os"] != "windows"
            || runtime["execution_host_id"] != self.host_id
            || runtime["selected_profile"]["manifest_sha256"]
                != json!(agent.selected_profile.manifest_sha256)
            || runtime["behavior_profile"]["manifest_sha256"]
                != json!(agent.behavior_profile.manifest_sha256)
        {
            return false;
        }
        windows_process_supported(&runtime["tools"]["process_immediate"])
            && windows_process_supported(&runtime["tools"]["process_durable"])
    }
    pub(in crate::service) fn hardware_sample(&self) -> Reply {
        #[cfg(windows)]
        {
            let raw = self.windows_hardware_observation(WINDOWS_CIM)?;
            let mut sample=normalize_windows(&raw,jiff::Timestamp::now().as_millisecond())?;
            match local_ai_host::windows_gpu::adapters() {
                Ok(adapters)=>enrich_windows_gpu(&mut sample,&raw,&adapters),
                Err(_)=>sample["gpu_sensor_status"]=json!("native_dxgi_inventory_unavailable"),
            }
            Ok(sample)
        }
        #[cfg(target_os = "linux")]
        {
            self.linux_hardware_sample()
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            Err(unavailable(
                "Native hardware observation is not attached for this execution OS",
            ))
        }
    }
    pub(in crate::service) fn hardware_control(&self, method: &str, route: &str) -> (u16, Value) {
        if method != "GET" {
            return (
                405,
                json!({"error":"Use GET for hardware and Information reads"}),
            );
        }
        let path = route.split('?').next().unwrap_or(route);
        let result = match path {
            "/api/hardware" | "/api/hardware/live" => self.hardware_sample().map(|mut value| {
                value["execution_host_id"] = json!(self.host_id);
                value
            }),
            "/api/information" => {
                chat_query(route).and_then(|chat| self.hardware_information(chat.as_deref()))
            }
            _ => Err((404, json!({"error":"Unknown hardware route"}))),
        };
        result.map_or_else(|e| e, |v| (200, v))
    }
    fn hardware_information(&self, chat_id: Option<&str>) -> Reply {
        let saved_chat = chat_id
            .map(|id| self.selected_chat(id).map(|(chat, _)| chat))
            .transpose()?;
        let sample = self.hardware_sample().ok();
        let observed = sample.as_ref();
        let devices = json!({"scope":"execution_desktop","execution_host_id":self.host_id,"execution_os":std::env::consts::OS,
            "cpu":observed.map(|v|v["cpu_name"].clone()),"logical_cpus":observed.map(|v|v["logical_cpus"].clone()),
            "windows_ram_mib":observed.map(|v|v["windows"]["ram_mib"].clone()),"wsl_ram_mib":null,"wsl_disk_mib":null,
            "windows_disk_mib":observed.map(|v|v["windows"]["disk_mib"].clone()),
            "gpus":observed.and_then(|v|v["gpus"].as_array()).cloned().unwrap_or_default(),
            "observation_status":if observed.is_some(){"observed"}else{"unavailable"}});
        let mut profile = empty_profile(if chat_id.is_some() {
            "This chat's saved model; runtime launch evidence unavailable"
        } else {
            "Native default for new chats"
        });
        if let Some(model) = saved_chat.as_ref().and_then(|chat| chat.model.as_ref()) {
            profile["name"] = json!(model.profile_id);
            profile["context_target"] = json!(model.context_tokens);
            profile["model_manifest_sha256"] = json!(model.manifest_sha256);
        }
        #[cfg(any(
            windows,
            all(target_os = "linux", feature = "native-attached-inference")
        ))]
        if let Some(roster) = self.runtime_roster() {
            let ingress = self.chat_ingress().ok_or_else(||unavailable("Native runtime selection unavailable"))?;
            let chosen = (|| -> std::io::Result<Option<(String,crate::native_chat_startup::NativeChatStartupAgent)>> {
                if let Some(chat)=&saved_chat {
                    let selection=ingress.coordinator.chat_model_selection(chat)?;
                    return Ok(Some((chat.agent_id.clone(),selection.variant.agent()?.clone())));
                }
                let Some(default)=ingress.coordinator.model_defaults()? else{return Ok(None)};
                let variant=ingress.coordinator.model_variant(default.variant_id)?;
                Ok(Some((default.logical_agent_id,variant.agent()?.clone())))
            })();
            let chosen=match chosen {
                Ok(value)=>value,
                Err(error) if error.kind()==std::io::ErrorKind::Unsupported && roster.startup_source.is_none()=>{
                    let id=saved_chat.as_ref().map(|chat|chat.agent_id.as_str()).unwrap_or(&roster.default_agent_id);
                    roster.agents.get(id).filter(|agent|saved_chat.as_ref().is_none_or(|chat|chat.model.as_ref()==Some(&agent.model))).cloned().map(|agent|(id.to_owned(),agent))
                },
                Err(_)=>{profile["selection_status"]=json!("saved_selection_unavailable");None},
            };
            if let Some((agent_id,agent))=chosen {
                profile["name"]=json!(agent.model.profile_id);
                profile["context_target"]=json!(agent.model.context_tokens);
                profile["model_manifest_sha256"]=json!(agent.model.manifest_sha256);
                let saved_selection = saved_chat.as_ref().and_then(|chat|ingress.coordinator.snapshot(chat).ok().flatten())
                    .and_then(|snapshot|snapshot.selection)
                    .filter(|selection|selection.model.as_ref()==Some(&agent.model)
                        &&selection.selected_profile.manifest_sha256==agent.selected_profile.manifest_sha256
                        &&selection.behavior_profile.manifest_sha256==agent.behavior_profile.manifest_sha256
                        &&selection.runtime_manifest_sha256==agent.runtime_manifest.sha256);
                let effective = if matches!(agent.launch_authority,Some(crate::native_launch_authority::NativeLaunchSelection::Qualification{..})){None}else{match ingress
                    .coordinator
                    .effective_runtime_recipe(&agent.agent_id, agent.inference_recipe.sha256)
                {
                    Ok(value) => value,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::Unsupported
                            && roster.startup_source.is_none() =>
                    {
                        None
                    }
                    Err(_) => {
                        return Err(unavailable(
                            "The effective native runtime selection could not be verified",
                        ));
                    }
                }};
                let saved_recipe = saved_selection
                    .as_ref()
                    .map(|selection| selection.inference_recipe_sha256);
                let selected_recipe =
                    information_recipe(&agent.inference_recipe, effective.as_ref(), saved_recipe);
                // Unknown saved generations remain unknown: never borrow the current model launch.
                if let Some(selected_recipe) = selected_recipe {
                    let selected = pinned_json(
                        &agent.selected_profile.manifest_path,
                        agent.selected_profile.manifest_sha256,
                    )?;
                    let behavior = pinned_json(
                        &agent.behavior_profile.manifest_path,
                        agent.behavior_profile.manifest_sha256,
                    )?;
                    let recipe = pinned_json(&selected_recipe.path, selected_recipe.sha256)?;
                    let runtime =
                        pinned_json(&agent.runtime_manifest.path, agent.runtime_manifest.sha256)?;
                    if recipe["selected_profile"]["manifest_sha256"]
                        != json!(agent.selected_profile.manifest_sha256)
                        || recipe["behavior_profile"]["manifest_sha256"]
                            != json!(agent.behavior_profile.manifest_sha256)
                        || runtime["selected_profile"]["manifest_sha256"]
                            != json!(agent.selected_profile.manifest_sha256)
                    {
                        return Err(unavailable(
                            "The native Information runtime selection changed",
                        ));
                    }
                    let runtime_source_path = recipe["runtime_source"]["path"]
                        .as_str()
                        .ok_or_else(|| unavailable("The retained runtime source is missing"))?;
                    let runtime_source_sha: Sha256Digest =
                        serde_json::from_value(recipe["runtime_source"]["sha256"].clone())
                            .map_err(|_| {
                                unavailable("The retained runtime source identity is invalid")
                            })?;
                    let source = pinned_json(Path::new(runtime_source_path), runtime_source_sha)?;
                    let scope = if saved_chat.is_some() {
                        if saved_selection.is_some(){"This chat's verified retained launch profile"}else{"This chat's configured pinned model"}
                    } else {
                        "Native default for new chats"
                    };
                    profile = profile_information(
                        &agent_id,
                        &agent.model,
                        &selected,
                        &behavior,
                        &recipe,
                        &source,
                        scope,
                    )?;
                    profile["runtime_manifest_sha256"] = json!(agent.runtime_manifest.sha256);
                    profile["inference_recipe_sha256"] = json!(selected_recipe.sha256);
                    profile["source_inference_recipe_sha256"] =
                        json!(agent.inference_recipe.sha256);
                    profile["effective_inference_recipe_sha256"] =
                        json!(effective.as_ref().unwrap_or(&agent.inference_recipe).sha256);
                    profile["retained_runtime_generation"] =
                        safe_text(&recipe["attachment"]["runtime_generation"]);
                    profile["runtime_generation_status"] = json!(if saved_chat.is_some()&&saved_selection.is_none(){"configured_not_launched"}else{"retained_evidence_only"});
                    profile["execution_agent_id"]=json!(agent.agent_id);
                    profile["runtime_source_sha256"] = json!(runtime_source_sha);
                    profile["cache_policy_sha256"] = json!(agent.behavior_profile.manifest_sha256);
                }
            }
        }
        Ok(
            json!({"platform":{"milestone":null,"version":env!("CARGO_PKG_VERSION"),"desktop_revision":null,"runner_revision":null,"chat_revision":null,
            "revision_status":"not_embedded_in_binary","execution_host_id":self.host_id,"execution_os":std::env::consts::OS,"platform_ready":false},
            "profile":profile,"devices":devices,"inference_started":false}),
        )
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_meminfo(content: &str) -> (Option<u64>, Option<u64>) {
    let mut total_kib = None;
    let mut avail_kib = None;
    let mut free_kib = None;
    for line in content.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let val = rest
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<u64>().ok());
        match key.trim() {
            "MemTotal" => total_kib = val,
            "MemAvailable" => avail_kib = val,
            "MemFree" => free_kib = val,
            _ => {}
        }
    }
    let total_mib = total_kib.map(|k| k / 1024);
    let free_mib = avail_kib.or(free_kib).map(|k| k / 1024);
    (total_mib, free_mib)
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_cpuinfo(content: &str) -> (Option<String>, Option<u64>) {
    let mut cpu_name: Option<String> = None;
    let mut count: u64 = 0;
    for line in content.lines() {
        if let Some((key, val)) = line.split_once(':') {
            let k = key.trim();
            if k == "processor" {
                count = count.saturating_add(1);
            } else if (k == "model name" || k == "Model" || k == "Hardware") && cpu_name.is_none() {
                let trimmed = val.trim();
                if !trimmed.is_empty() && !trimmed.chars().any(char::is_control) {
                    cpu_name = Some(trimmed.to_owned());
                }
            }
        }
    }
    (cpu_name, (count > 0).then_some(count))
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_df_mib(output: &str) -> (Option<u64>, Option<u64>) {
    let Some(line) = output.lines().nth(1) else {
        return (None, None);
    };
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 4 {
        return (None, None);
    }
    let total = cols[1].parse::<u64>().ok();
    let avail = cols[3].parse::<u64>().ok();
    (total, avail)
}

#[cfg(any(target_os = "linux", test))]
fn parse_nvidia_smi_csv(csv: &str) -> Vec<Value> {
    let mut gpus = Vec::new();
    for line in csv.lines().take(64) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split(',').map(str::trim).collect();
        if cols.len() < 6 {
            continue;
        }
        let idx = cols[0].parse::<u64>().unwrap_or(gpus.len() as u64);
        let name = cols[1];
        if name.is_empty() || name.chars().any(char::is_control) {
            continue;
        }
        let driver = (!cols[2].is_empty() && cols[2] != "[N/A]").then_some(cols[2]);
        let total_mib = cols[3].parse::<f64>().ok().map(|v| v.max(0.0).round() as u64);
        let used_mib = cols[4].parse::<f64>().ok().map(|v| v.max(0.0).round() as u64);
        let free_mib = cols[5]
            .parse::<f64>()
            .ok()
            .map(|v| v.max(0.0).round() as u64)
            .or_else(|| match (total_mib, used_mib) {
                (Some(t), Some(u)) if u <= t => Some(t - u),
                _ => None,
            });
        let util = cols.get(6).and_then(|s| s.parse::<f64>().ok()).filter(|v| v.is_finite() && (0.0..=100.0).contains(v));
        let temp = cols.get(7).and_then(|s| s.parse::<f64>().ok()).filter(|v| v.is_finite());
        let power = cols.get(8).and_then(|s| s.parse::<f64>().ok()).filter(|v| v.is_finite());
        gpus.push(json!({
            "id": format!("linux-nvidia-{idx}"),
            "name": name,
            "architecture": null,
            "video_processor": "NVIDIA CUDA",
            "driver_version": driver,
            "identity_source": "linux_nvidia_smi",
            "vram_mib": total_mib,
            "used_mib": used_mib,
            "free_mib": free_mib,
            "usage_percent": util,
            "temperature_c": temp,
            "hotspot_c": null,
            "memory_temperature_c": null,
            "power_w": power,
            "core_clock_mhz": null,
            "memory_clock_mhz": null,
            "fan_percent": null,
            "profiles": [],
            "telemetry_available": total_mib.is_some() || util.is_some(),
            "profile_binding_available": false,
        }));
    }
    gpus
}

#[cfg(any(target_os = "linux", test))]
fn parse_rocm_smi_csv(csv: &str) -> Vec<Value> {
    let mut lines = csv.lines().map(str::trim).filter(|l| !l.is_empty());
    let Some(header_line) = lines.next() else {
        return Vec::new();
    };
    let headers: Vec<String> = header_line.split(',').map(|h| h.trim().to_ascii_lowercase()).collect();
    let find_col = |needles: &[&str]| -> Option<usize> {
        headers.iter().position(|h| needles.iter().any(|n| h.contains(n)))
    };
    let idx_col = find_col(&["device"]);
    let name_col = find_col(&["card series", "product name", "card model", "market name"]);
    let total_col = find_col(&["vram total memory"]);
    let used_col = find_col(&["vram total used memory"]);
    let use_col = find_col(&["gpu use"]);
    let temp_col = find_col(&["temperature"]);

    let mut gpus = Vec::new();
    for (row_i, line) in lines.take(64).enumerate() {
        let cols: Vec<&str> = line.split(',').map(str::trim).collect();
        let raw_name = name_col.and_then(|c| cols.get(c)).copied().unwrap_or("");
        let name = if raw_name.is_empty() { "AMD ROCm GPU" } else { raw_name };
        let dev_id = idx_col.and_then(|c| cols.get(c)).copied().unwrap_or("");
        let col_is_bytes = |col: Option<usize>| -> bool {
            col.and_then(|c| headers.get(c))
                .is_some_and(|h| !h.contains("(mb)") && !h.contains("(mib)"))
        };
        let total_mib = total_col
            .and_then(|c| cols.get(c))
            .and_then(|s| s.parse::<u64>().ok())
            .map(|v| if col_is_bytes(total_col) { v / (1024 * 1024) } else { v });
        let used_mib = used_col
            .and_then(|c| cols.get(c))
            .and_then(|s| s.parse::<u64>().ok())
            .map(|v| if col_is_bytes(used_col) { v / (1024 * 1024) } else { v });
        let free_mib = match (total_mib, used_mib) {
            (Some(t), Some(u)) if u <= t => Some(t - u),
            _ => None,
        };
        let util = use_col.and_then(|c| cols.get(c)).and_then(|s| s.parse::<f64>().ok());
        let temp = temp_col.and_then(|c| cols.get(c)).and_then(|s| s.parse::<f64>().ok());
        gpus.push(json!({
            "id": if dev_id.is_empty() { format!("linux-rocm-{row_i}") } else { format!("linux-rocm-{dev_id}") },
            "name": name,
            "architecture": null,
            "video_processor": "AMD ROCm",
            "driver_version": null,
            "identity_source": "linux_rocm_smi",
            "vram_mib": total_mib,
            "used_mib": used_mib,
            "free_mib": free_mib,
            "usage_percent": util,
            "temperature_c": temp,
            "hotspot_c": null,
            "memory_temperature_c": null,
            "power_w": null,
            "core_clock_mhz": null,
            "memory_clock_mhz": null,
            "fan_percent": null,
            "profiles": [],
            "telemetry_available": total_mib.is_some() || util.is_some(),
            "profile_binding_available": false,
        }));
    }
    gpus
}

#[cfg(any(target_os = "linux", test))]
fn build_linux_hardware_sample(
    sampled_ms: i64,
    cpu_name: Option<String>,
    logical_cpus: Option<u64>,
    ram_mib: Option<u64>,
    ram_free_mib: Option<u64>,
    disk_mib: Option<u64>,
    disk_free_mib: Option<u64>,
    gpus: Vec<Value>,
) -> Reply {
    if ram_mib.is_none() && logical_cpus.is_none() {
        return Err(unavailable(
            "Linux did not provide a usable CPU or memory observation",
        ));
    }
    let disk_used = match (disk_mib, disk_free_mib) {
        (Some(t), Some(f)) if f <= t => json!(t - f),
        _ => Value::Null,
    };
    let gpu_status = if gpus.is_empty() {
        "native_gpu_inventory_unavailable"
    } else {
        "native_linux_smi_observed"
    };
    Ok(json!({
        "sampled_ms": sampled_ms,
        "execution_os": "linux",
        "measurement_scope": "execution_desktop",
        "cpu_name": cpu_name,
        "logical_cpus": logical_cpus,
        "ram_mib": ram_mib,
        "ram_free_mib": ram_free_mib,
        "ram_scope": "linux",
        "gpus": gpus,
        "windows": {
            "cpu_percent": null,
            "ram_mib": ram_mib,
            "ram_available_mib": ram_free_mib,
            "disk_mib": disk_mib,
            "disk_used_mib": disk_used,
            "disk_available_mib": disk_free_mib,
            "logical_cpus": logical_cpus,
        },
        "wsl": {
            "cpu_percent": null,
            "threads": [],
            "logical_cpus": null,
            "swap_mib": null,
            "swap_free_mib": null,
            "disk_mib": null,
            "disk_used_mib": null,
        },
        "observer_sha256": null,
        "observation_source": "native_linux_proc_smi",
        "gpu_sensor_status": gpu_status,
        "inference_started": false,
    }))
}

#[cfg(target_os = "linux")]
impl OwnerApi {
    fn linux_hardware_sample(&self) -> Reply {
        let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
        let (ram_mib, ram_free_mib) = parse_linux_meminfo(&meminfo);
        let (cpu_name, parsed_cpus) = parse_linux_cpuinfo(&cpuinfo);
        let logical_cpus = parsed_cpus.or_else(|| {
            std::thread::available_parallelism()
                .ok()
                .map(|n| n.get() as u64)
        });
        let df_out = std::process::Command::new("df")
            .args(["-PB1M", "/"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        let (disk_mib, disk_free_mib) = parse_linux_df_mib(&df_out);

        let mut gpus = Vec::new();
        if let Ok(out) = std::process::Command::new("nvidia-smi")
            .args([
                "--query-gpu=index,name,driver_version,memory.total,memory.used,memory.free,utilization.gpu,temperature.gpu,power.draw",
                "--format=csv,noheader,nounits",
            ])
            .output()
            && out.status.success()
        {
            gpus.extend(parse_nvidia_smi_csv(&String::from_utf8_lossy(&out.stdout)));
        }
        if gpus.is_empty()
            && let Ok(out) = std::process::Command::new("rocm-smi")
                .args(["--showproductname", "--showmeminfo", "vram", "--showuse", "--showtemp", "--csv"])
                .output()
            && out.status.success()
        {
            gpus.extend(parse_rocm_smi_csv(&String::from_utf8_lossy(&out.stdout)));
        }

        build_linux_hardware_sample(
            jiff::Timestamp::now().as_millisecond(),
            cpu_name,
            logical_cpus,
            ram_mib,
            ram_free_mib,
            disk_mib,
            disk_free_mib,
            gpus,
        )
    }
}

#[cfg(test)]
#[path = "native_hardware_ui.rs"]
mod tests;

#[cfg(test)]
mod linux_tests {
    use super::*;

    #[test]
    fn parses_linux_proc_and_nvidia_smi_for_hardware_sample() {
        let meminfo = "MemTotal:       65536000 kB\nMemFree:        12345678 kB\nMemAvailable:   60490000 kB\n";
        let (ram, free) = parse_linux_meminfo(meminfo);
        assert_eq!(ram, Some(64000));
        assert_eq!(free, Some(59072));

        let cpuinfo = "processor\t: 0\nmodel name\t: AMD Ryzen 9 7950X\nprocessor\t: 1\nmodel name\t: AMD Ryzen 9 7950X\n";
        let (cpu_name, cpus) = parse_linux_cpuinfo(cpuinfo);
        assert_eq!(cpu_name.as_deref(), Some("AMD Ryzen 9 7950X"));
        assert_eq!(cpus, Some(2));

        let df = "Filesystem     1M-blocks  Used Available Use% Mounted on\noverlay            50000 10000     40000  20% /\n";
        assert_eq!(parse_linux_df_mib(df), (Some(50000), Some(40000)));

        let smi = "0, NVIDIA GeForce RTX 3090, 550.54.15, 24576, 513, 24063, 4, 38, 22.50\n";
        let gpus = parse_nvidia_smi_csv(smi);
        assert_eq!(gpus.len(), 1);
        assert_eq!(gpus[0]["name"], "NVIDIA GeForce RTX 3090");
        assert_eq!(gpus[0]["vram_mib"], 24576);
        assert_eq!(gpus[0]["free_mib"], 24063);
        assert_eq!(gpus[0]["telemetry_available"], true);

        let sample = build_linux_hardware_sample(
            1234,
            cpu_name,
            cpus,
            ram,
            free,
            Some(50000),
            Some(40000),
            gpus,
        )
        .unwrap();
        assert_eq!(sample["execution_os"], "linux");
        assert_eq!(sample["observation_source"], "native_linux_proc_smi");
        assert_eq!(sample["windows"]["ram_mib"], 64000);
        assert_eq!(sample["gpus"][0]["id"], "linux-nvidia-0");

        let rocm_csv = "device,Card series,VRAM Total Memory (B),VRAM Total Used Memory (B),GPU use (%),Temperature (Sensor junction) (C)\n\
                        card0,AMD Radeon RX 7900 XT,21474836480,1073741824,12,45\n";
        let rocm_gpus = parse_rocm_smi_csv(rocm_csv);
        assert_eq!(rocm_gpus.len(), 1);
        assert_eq!(rocm_gpus[0]["id"], "linux-rocm-card0");
        assert_eq!(rocm_gpus[0]["vram_mib"], 20480);
        assert_eq!(rocm_gpus[0]["free_mib"], 19456);
    }
}
