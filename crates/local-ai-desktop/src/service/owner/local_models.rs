//! Universal drop-in `models/` folder manager, Multi-GPU VRAM auto-fitter,
//! and managed `llama-server` launcher supporting Dense & MoE GGUF models,
//! CUDA (NVIDIA), ROCm/HIP (AMD), Vulkan, and CPU backends.

use super::gguf_inspect::{GgufModelInfo, estimate_kv_cache_mib, inspect_gguf};
use super::OwnerApi;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

const MAX_SCAN_FILES: usize = 256;
const MAX_SCAN_DEPTH: usize = 3;
const MAX_EXTRA_ARGS: usize = 64;
const HARDWARE_CACHE_TTL: Duration = Duration::from_secs(8);
const STDERR_LOG_FILE: &str = "llama-server-stderr.log";
const FORBIDDEN_EXTRA_FLAGS: &[&str] = &[
    "--host",
    "--port",
    "--model",
    "-m",
    "--model-url",
    "-mu",
    "--model-draft",
    "-md",
    "--mmproj",
    "--mmproj-url",
    "--hf-repo",
    "-hf",
    "--hf-file",
    "-hff",
    "--hf-token",
    "-hft",
    "--path",
    "--api-key",
    "--api-key-file",
    "--log-file",
    "--ssl-key-file",
    "--ssl-cert-file",
    "--webui",
];

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DetectedGpu {
    pub index: usize,
    pub id: String,
    pub name: String,
    pub vendor: String,
    pub recommended_backend: String,
    pub vram_mib: u64,
    pub free_mib: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct LocalModelConfig {
    pub model_path: String,
    #[serde(default = "default_backend")]
    pub backend: String,
    #[serde(default)]
    pub gpu_indices: Vec<usize>,
    #[serde(default = "default_split_mode")]
    pub split_mode: String,
    #[serde(default)]
    pub tensor_split: Option<String>,
    #[serde(default = "default_gpu_layers")]
    pub gpu_layers: String,
    #[serde(default)]
    pub n_cpu_moe: Option<u32>,
    #[serde(default = "default_ctx_size")]
    pub ctx_size: u32,
    #[serde(default = "default_kv_type")]
    pub cache_type_k: String,
    #[serde(default = "default_kv_type")]
    pub cache_type_v: String,
    #[serde(default = "default_true")]
    pub flash_attn: bool,
    #[serde(default = "default_checkpoints")]
    pub ctx_checkpoints: u32,
    #[serde(default = "default_one")]
    pub parallel: u32,
    #[serde(default = "default_batch")]
    pub batch_size: u32,
    #[serde(default = "default_ubatch")]
    pub ubatch_size: u32,
    #[serde(default)]
    pub mmproj_path: Option<String>,
    #[serde(default)]
    pub mmproj_offload_gpu: bool,
    #[serde(default)]
    pub draft_path: Option<String>,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub extra_args: Vec<String>,
    #[serde(default = "default_auto")]
    pub reasoning_format: String,
    #[serde(default = "default_thinking_mode")]
    pub thinking_mode: String,
    #[serde(default = "default_thinking_default")]
    pub thinking_default: String,
    #[serde(default = "default_budget_medium")]
    pub thinking_medium_pct: u8,
    #[serde(default = "default_budget_high")]
    pub thinking_high_pct: u8,
    #[serde(default = "default_budget_max")]
    pub thinking_max_pct: u8,
}

fn default_backend() -> String { "auto".to_owned() }
fn default_split_mode() -> String { "layer".to_owned() }
fn default_gpu_layers() -> String { "all".to_owned() }
fn default_ctx_size() -> u32 { 32_768 }
fn default_kv_type() -> String { "q8_0".to_owned() }
fn default_true() -> bool { true }
fn default_checkpoints() -> u32 { 4 }
fn default_one() -> u32 { 1 }
fn default_batch() -> u32 { 1024 }
fn default_ubatch() -> u32 { 512 }
fn default_port() -> u16 { 19_190 }
fn default_auto() -> String { "auto".to_owned() }
fn default_thinking_mode() -> String { "model_auto".to_owned() }
fn default_thinking_default() -> String { "high".to_owned() }
fn default_budget_medium() -> u8 { 20 }
fn default_budget_high() -> u8 { 30 }
fn default_budget_max() -> u8 { 50 }

impl Default for LocalModelConfig {
    fn default() -> Self {
        Self {
            model_path: String::new(),
            backend: default_backend(),
            gpu_indices: Vec::new(),
            split_mode: default_split_mode(),
            tensor_split: None,
            gpu_layers: default_gpu_layers(),
            n_cpu_moe: None,
            ctx_size: default_ctx_size(),
            cache_type_k: default_kv_type(),
            cache_type_v: default_kv_type(),
            flash_attn: true,
            ctx_checkpoints: 4,
            parallel: 1,
            batch_size: 1024,
            ubatch_size: 512,
            mmproj_path: None,
            mmproj_offload_gpu: false,
            draft_path: None,
            port: default_port(),
            extra_args: Vec::new(),
            reasoning_format: default_auto(),
            thinking_mode: default_thinking_mode(),
            thinking_default: default_thinking_default(),
            thinking_medium_pct: default_budget_medium(),
            thinking_high_pct: default_budget_high(),
            thinking_max_pct: default_budget_max(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ResolvedThinkingPlan {
    pub detected_mode: String,
    pub effective_mode: String,
    pub reasoning_format: String,
    pub default_effort: String,
    pub medium_pct: u8,
    pub high_pct: u8,
    pub max_pct: u8,
    pub supports_toggle_off: bool,
    pub supports_enable_thinking: bool,
    pub supports_preserve_thinking: bool,
    pub supports_reasoning_effort: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct LaunchPlan {
    pub model_kind: String,
    pub resolved_backend: String,
    pub selected_gpu_indices: Vec<usize>,
    pub weights_mib: u64,
    pub kv_cache_mib: u64,
    pub vision_mib: u64,
    pub overhead_mib: u64,
    pub estimated_vram_mib: u64,
    pub available_vram_mib: u64,
    pub fits_in_vram: bool,
    pub warnings: Vec<String>,
    pub effective_config: LocalModelConfig,
    pub env: BTreeMap<String, String>,
    pub arguments: Vec<String>,
    pub resolved_thinking: ResolvedThinkingPlan,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct PersistedSettings {
    #[serde(default)]
    models_dir: Option<String>,
    #[serde(default)]
    llama_server_path: Option<String>,
    #[serde(default)]
    selected_model_path: Option<String>,
    #[serde(default)]
    active_thinking: Option<ResolvedThinkingPlan>,
    #[serde(default)]
    saved_configs: BTreeMap<String, LocalModelConfig>,
}

pub(super) struct ManagedLlamaServer {
    child: Child,
    #[cfg(windows)]
    job: Option<local_ai_host::windows_job::WindowsJob>,
    pid: u32,
    port: u16,
    model_path: String,
    backend: String,
    started_ms: i64,
}

impl Drop for ManagedLlamaServer {
    fn drop(&mut self) {
        #[cfg(windows)]
        if let Some(job) = self.job.take() {
            let _ = job.terminate(Duration::from_secs(5));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct ActiveThinkingCache {
    loaded_from: Option<PathBuf>,
    value: Option<ResolvedThinkingPlan>,
}

impl ActiveThinkingCache {
    pub(super) fn set_override(&mut self, value: Option<ResolvedThinkingPlan>, control_root: &Path) {
        self.loaded_from = Some(settings_file(control_root));
        self.value = value;
    }
}

#[derive(Clone, Debug)]
pub(super) struct ScanCacheEntry {
    dir: PathBuf,
    signature: Vec<(PathBuf, Option<SystemTime>)>,
    items: Vec<GgufModelInfo>,
}

#[derive(Default)]
pub(super) struct LocalModelsState {
    settings: PersistedSettings,
    loaded_from: Option<PathBuf>,
    active: Option<ManagedLlamaServer>,
}

fn classify_gpu_vendor(name: &str) -> (&'static str, &'static str) {
    let lower = name.to_ascii_lowercase();
    if lower.contains("nvidia") || lower.contains("geforce") || lower.contains("rtx") || lower.contains("gtx") || lower.contains("quadro") || lower.contains("tesla") {
        ("nvidia", "cuda")
    } else if lower.contains("amd") || lower.contains("radeon") || lower.contains("instinct") {
        let has_rocm = std::env::var_os("HIP_PATH").is_some()
            || Path::new("/opt/rocm").is_dir()
            || Path::new(r"C:\Program Files\AMD\ROCm").is_dir();
        if has_rocm {
            ("amd", "rocm")
        } else {
            ("amd", "vulkan")
        }
    } else if lower.contains("intel") || lower.contains("arc") {
        ("intel", "vulkan")
    } else {
        ("unknown", "cpu")
    }
}

fn extract_detected_gpus(sample: Option<&Value>) -> Vec<DetectedGpu> {
    let Some(arr) = sample.and_then(|s| s["gpus"].as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .enumerate()
        .map(|(index, g)| {
            let name = g["name"].as_str().unwrap_or("GPU").to_owned();
            let id = g["id"].as_str().map_or_else(|| format!("gpu-{index}"), str::to_owned);
            let (vendor, rec) = classify_gpu_vendor(&name);
            let vram_mib = g["vram_mib"].as_u64().or_else(|| g["vram_mib"].as_f64().map(|v| v.max(0.0) as u64)).unwrap_or(0);
            let free_mib = g["free_mib"].as_u64().or_else(|| g["free_mib"].as_f64().map(|v| v.max(0.0) as u64)).unwrap_or(vram_mib);
            DetectedGpu {
                index,
                id,
                name,
                vendor: vendor.to_owned(),
                recommended_backend: rec.to_owned(),
                vram_mib,
                free_mib,
            }
        })
        .collect()
}

fn valid_kv_type(s: &str) -> bool {
    matches!(s, "f32" | "f16" | "bf16" | "q8_0" | "q4_0" | "q4_1" | "iq4_nl")
}

fn valid_extra_arg(arg: &str) -> bool {
    validate_extra_arg(arg).is_ok()
}

fn validate_extra_arg(arg: &str) -> Result<(), String> {
    if arg.is_empty() || arg.len() > 256 {
        return Err("Extra argument must be between 1 and 256 characters".to_owned());
    }
    if arg
        .chars()
        .any(|c| c.is_control() || matches!(c, '&' | '|' | ';' | '`' | '$'))
    {
        return Err(format!("Extra argument contains forbidden character: {arg}"));
    }
    let flag_name = arg.split('=').next().unwrap_or(arg).to_ascii_lowercase();
    if FORBIDDEN_EXTRA_FLAGS.iter().any(|f| *f == flag_name)
        || (flag_name.starts_with("-m") && !flag_name.starts_with("--") && flag_name.len() > 2)
        || (flag_name.starts_with("-hf") && !flag_name.starts_with("--") && flag_name.len() > 3)
    {
        return Err(format!("Override flag is not permitted in extra_args: {flag_name}"));
    }
    Ok(())
}

fn validate_extra_args(args: &[String]) -> Result<(), String> {
    if args.len() > MAX_EXTRA_ARGS {
        return Err(format!("At most {MAX_EXTRA_ARGS} extra_args are permitted"));
    }
    for arg in args {
        validate_extra_arg(arg)?;
    }
    Ok(())
}

fn validate_thinking_budgets(cfg: &LocalModelConfig) -> Result<(), String> {
    let med = cfg.thinking_medium_pct;
    let high = cfg.thinking_high_pct;
    let max = cfg.thinking_max_pct;
    if !(1..=90).contains(&med) || !(1..=90).contains(&high) || !(1..=90).contains(&max) {
        return Err("Thinking budgets must each be between 1 and 90 percent".to_owned());
    }
    if !(med <= high && high <= max) {
        return Err("Thinking budgets must satisfy medium <= high <= max".to_owned());
    }
    Ok(())
}

fn resolve_executable_path(bin: &str) -> Option<PathBuf> {
    let trimmed = bin.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = Path::new(trimmed);
    if p.is_absolute() || trimmed.contains('/') || trimmed.contains('\\') {
        return p.is_file().then(|| p.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    #[cfg(windows)]
    let exts: Vec<String> = if p.extension().is_some() {
        vec![String::new()]
    } else {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".EXE;.CMD;.BAT;.COM".to_owned())
            .split(';')
            .filter(|e| !e.is_empty())
            .map(|e| e.to_owned())
            .collect()
    };
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(trimmed);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(windows)]
        for ext in &exts {
            let with_ext = dir.join(format!("{trimmed}{ext}"));
            if with_ext.is_file() {
                return Some(with_ext);
            }
        }
    }
    None
}

fn probe_llama_health(port: u16, timeout: Duration) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, timeout) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    if stream
        .write_all(b"GET /health HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut buf = [0u8; 64];
    let Ok(n) = stream.read(&mut buf) else {
        return false;
    };
    let first_line = std::str::from_utf8(&buf[..n])
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("");
    first_line.contains(" 200 ") || first_line.ends_with(" 200")
}

fn read_stderr_tail(path: &Path, max_bytes: usize) -> String {
    let Ok(bytes) = std::fs::read(path) else {
        return String::new();
    };
    let start = bytes.len().saturating_sub(max_bytes);
    String::from_utf8_lossy(&bytes[start..]).trim().to_owned()
}

fn format_tensor_split(vrams: &[u64]) -> Option<String> {
    if vrams.len() < 2 {
        return None;
    }
    let total: f64 = vrams.iter().map(|&v| v.max(1) as f64).sum();
    if total <= 0.0 {
        return None;
    }
    let parts: Vec<String> = vrams
        .iter()
        .map(|&v| format!("{:.2}", (v.max(1) as f64) / total))
        .collect();
    Some(parts.join(","))
}

fn resolve_thinking_plan(
    cap: &super::gguf_inspect::ThinkingCapability,
    cfg: &mut LocalModelConfig,
) -> ResolvedThinkingPlan {
    let med = cfg.thinking_medium_pct.clamp(1, 90);
    let high = cfg.thinking_high_pct.clamp(med, 90);
    let max = cfg.thinking_max_pct.clamp(high, 90);
    cfg.thinking_medium_pct = med;
    cfg.thinking_high_pct = high;
    cfg.thinking_max_pct = max;

    let req_fmt = cfg.reasoning_format.to_ascii_lowercase();
    let explicit_override = matches!(req_fmt.as_str(), "deepseek");
    let detected_mode = if cap.mode.is_empty() {
        "none".to_owned()
    } else {
        cap.mode.clone()
    };

    if (detected_mode == "none" && !explicit_override) || req_fmt == "none" {
        return ResolvedThinkingPlan {
            detected_mode,
            effective_mode: "none".to_owned(),
            reasoning_format: "none".to_owned(),
            default_effort: "off".to_owned(),
            medium_pct: med,
            high_pct: high,
            max_pct: max,
            supports_toggle_off: cap.supports_enable_thinking || cap.supports_budget,
            supports_enable_thinking: cap.supports_enable_thinking,
            supports_preserve_thinking: cap.supports_preserve_thinking,
            supports_reasoning_effort: cap.supports_reasoning_effort,
        };
    }

    let reasoning_format = match req_fmt.as_str() {
        "deepseek" | "none" => req_fmt,
        _ => cap.recommended_reasoning_format.clone(),
    };
    let effective_mode = match cfg.thinking_mode.to_ascii_lowercase().as_str() {
        "off" => "off".to_owned(),
        "fixed" => "fixed".to_owned(),
        _ => "model_auto".to_owned(),
    };
    let default_effort = if effective_mode == "off" {
        "off".to_owned()
    } else {
        match cfg.thinking_default.to_ascii_lowercase().as_str() {
            "medium" => "medium".to_owned(),
            "max" | "xhigh" => "max".to_owned(),
            _ => "high".to_owned(),
        }
    };

    ResolvedThinkingPlan {
        detected_mode,
        effective_mode,
        reasoning_format,
        default_effort,
        medium_pct: med,
        high_pct: high,
        max_pct: max,
        supports_toggle_off: cap.supports_enable_thinking || cap.supports_budget,
        supports_enable_thinking: cap.supports_enable_thinking,
        supports_preserve_thinking: cap.supports_preserve_thinking,
        supports_reasoning_effort: cap.supports_reasoning_effort,
    }
}

pub fn compute_launch_plan(
    info: &GgufModelInfo,
    gpus: &[DetectedGpu],
    _system_ram_mib: Option<u64>,
    input: &LocalModelConfig,
    auto_fit: bool,
) -> LaunchPlan {
    let mut cfg = input.clone();
    let mut warnings = Vec::new();
    let is_moe = info.model_kind == "moe";

    if !valid_kv_type(&cfg.cache_type_k) {
        cfg.cache_type_k = "q8_0".to_owned();
    }
    if !valid_kv_type(&cfg.cache_type_v) {
        cfg.cache_type_v = "q8_0".to_owned();
    }
    cfg.parallel = cfg.parallel.clamp(1, 16);
    cfg.ctx_size = cfg.ctx_size.clamp(512, 1_048_576);
    if auto_fit && let Some(native_ctx) = info.context_length && cfg.ctx_size > native_ctx {
        cfg.ctx_size = native_ctx;
    }

    // Resolve backend
    let requested_backend = cfg.backend.to_ascii_lowercase();
    let resolved_backend = match requested_backend.as_str() {
        "cuda" | "rocm" | "vulkan" | "cpu" => requested_backend,
        _ => {
            if let Some(best) = gpus
                .iter()
                .filter(|g| g.recommended_backend != "cpu")
                .max_by_key(|g| g.vram_mib)
            {
                best.recommended_backend.clone()
            } else {
                "cpu".to_owned()
            }
        }
    };

    // llama.cpp rejects quantized V cache unless Flash Attention is enabled.
    let v_is_quantized = matches!(
        cfg.cache_type_v.as_str(),
        "q8_0" | "q4_0" | "q4_1" | "iq4_nl"
    );
    if !cfg.flash_attn && v_is_quantized {
        if auto_fit && resolved_backend != "cpu" {
            cfg.flash_attn = true;
            warnings.push(
                "Auto-Fit enabled Flash Attention because llama.cpp requires it for quantized V cache."
                    .to_owned(),
            );
        } else {
            let old_v = cfg.cache_type_v.clone();
            cfg.cache_type_v = "f16".to_owned();
            warnings.push(format!(
                "Switched V cache from {old_v} to f16 because llama.cpp requires Flash Attention for quantized V cache."
            ));
        }
    }

    // Select GPUs (prefer discrete GPUs >= 2048 MiB over tiny iGPUs when auto-selecting)
    let has_discrete = gpus.iter().any(|g| g.vram_mib >= 2048);
    let selected_indices: Vec<usize> = if resolved_backend == "cpu" || gpus.is_empty() {
        Vec::new()
    } else if !cfg.gpu_indices.is_empty() {
        cfg.gpu_indices
            .iter()
            .copied()
            .filter(|&idx| gpus.iter().any(|g| g.index == idx))
            .collect()
    } else {
        let preferred_vendor = match resolved_backend.as_str() {
            "cuda" => Some("nvidia"),
            "rocm" => Some("amd"),
            _ => None,
        };
        let matching: Vec<usize> = gpus
            .iter()
            .filter(|g| {
                preferred_vendor.is_none_or(|v| g.vendor == v)
                    && g.vram_mib > 0
                    && (!has_discrete || g.vram_mib >= 2048)
            })
            .map(|g| g.index)
            .collect();
        if matching.is_empty() {
            gpus.iter()
                .max_by_key(|g| g.vram_mib)
                .map(|g| vec![g.index])
                .unwrap_or_default()
        } else if auto_fit {
            matching
        } else {
            vec![matching[0]]
        }
    };

    let selected_gpus: Vec<&DetectedGpu> = selected_indices
        .iter()
        .filter_map(|idx| gpus.iter().find(|g| g.index == *idx))
        .collect();

    // Check mixed vendors
    if selected_gpus.len() > 1 {
        let first_vendor = selected_gpus[0].vendor.as_str();
        if selected_gpus.iter().any(|g| g.vendor != first_vendor) && resolved_backend != "vulkan" {
            warnings.push(
                "Mixed GPU vendors selected. Use Vulkan backend or select GPUs from the same vendor for CUDA/ROCm."
                    .to_owned(),
            );
        }
    }

    let available_vram_mib: u64 = selected_gpus
        .iter()
        .map(|g| if g.free_mib > 0 { g.free_mib } else { g.vram_mib })
        .sum();
    let weights_mib = info.file_size_bytes.div_ceil(1024 * 1024);
    let mut kv_cache_mib = estimate_kv_cache_mib(
        info,
        cfg.ctx_size,
        cfg.parallel,
        &cfg.cache_type_k,
        &cfg.cache_type_v,
    );
    let vision_mib: u64 = if cfg.mmproj_path.is_some() && cfg.mmproj_offload_gpu {
        1200
    } else {
        0
    };
    let overhead_mib: u64 = if resolved_backend == "cpu" { 0 } else { 1024 };

    if auto_fit && selected_gpus.len() > 1 && cfg.tensor_split.is_none() {
        let vrams: Vec<u64> = selected_gpus
            .iter()
            .map(|g| if g.free_mib > 0 { g.free_mib } else { g.vram_mib })
            .collect();
        cfg.tensor_split = format_tensor_split(&vrams);
        if cfg.split_mode == "none" {
            cfg.split_mode = "layer".to_owned();
        }
    }

    let mut total_needed = weights_mib + kv_cache_mib + vision_mib + overhead_mib;

    if auto_fit && resolved_backend != "cpu" && available_vram_mib > 0 && total_needed > available_vram_mib {
        // First try shrinking KV cache from f16/bf16 to q8_0 if requested
        if matches!(cfg.cache_type_k.as_str(), "f16" | "bf16" | "f32")
            || matches!(cfg.cache_type_v.as_str(), "f16" | "bf16" | "f32")
        {
            cfg.cache_type_k = "q8_0".to_owned();
            cfg.cache_type_v = "q8_0".to_owned();
            kv_cache_mib = estimate_kv_cache_mib(info, cfg.ctx_size, cfg.parallel, &cfg.cache_type_k, &cfg.cache_type_v);
            total_needed = weights_mib + kv_cache_mib + vision_mib + overhead_mib;
            warnings.push("Auto-Fit switched KV cache to q8_0 to save VRAM.".to_owned());
        }
    }

    let block_count = info.block_count.unwrap_or(32).max(1);
    if auto_fit && resolved_backend != "cpu" && available_vram_mib > 0 && total_needed > available_vram_mib {
        let usable_for_weights = available_vram_mib.saturating_sub(kv_cache_mib + vision_mib + overhead_mib);
        let overflow = weights_mib.saturating_sub(usable_for_weights);
        if is_moe {
            let ratio = (overflow as f64 / weights_mib.max(1) as f64).clamp(0.0, 1.0);
            let cpu_moe_layers = ((block_count as f64) * ratio).ceil() as u32;
            cfg.n_cpu_moe = Some(cpu_moe_layers.clamp(1, block_count));
            cfg.gpu_layers = "all".to_owned();
            warnings.push(format!(
                "MoE model exceeds GPU VRAM: Auto-Fit offloads {cpu_moe_layers}/{block_count} expert layers to CPU RAM (--n-cpu-moe)."
            ));
        } else {
            let ratio = (usable_for_weights as f64 / weights_mib.max(1) as f64).clamp(0.0, 1.0);
            let gpu_layers = ((block_count as f64) * ratio).floor() as u32;
            cfg.gpu_layers = gpu_layers.to_string();
            warnings.push(format!(
                "Dense model exceeds GPU VRAM: Auto-Fit sets partial offload to {gpu_layers}/{block_count} layers."
            ));
        }
    }

    let effective_weights_on_gpu = if resolved_backend == "cpu" {
        0
    } else if let Some(cpu_moe) = cfg.n_cpu_moe.filter(|_| is_moe) {
        let kept_frac = 1.0 - (cpu_moe.min(block_count) as f64 / block_count as f64) * 0.78;
        ((weights_mib as f64) * kept_frac).ceil() as u64
    } else if cfg.gpu_layers == "all" {
        weights_mib
    } else if let Ok(n) = cfg.gpu_layers.parse::<u32>() {
        ((weights_mib as f64) * (n.min(block_count) as f64 / block_count as f64)).ceil() as u64
    } else {
        weights_mib
    };

    let estimated_vram_mib = if resolved_backend == "cpu" {
        0
    } else {
        effective_weights_on_gpu + kv_cache_mib + vision_mib + overhead_mib
    };
    let fits_in_vram = resolved_backend == "cpu" || available_vram_mib == 0 || estimated_vram_mib <= available_vram_mib;

    if !fits_in_vram {
        warnings.push(format!(
            "Estimated VRAM ({estimated_vram_mib} MiB) exceeds available GPU VRAM ({available_vram_mib} MiB)."
        ));
    }

    // Build environment variables
    let mut env = BTreeMap::new();
    if !selected_indices.is_empty() {
        let list = selected_indices
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(",");
        match resolved_backend.as_str() {
            "cuda" => { env.insert("CUDA_VISIBLE_DEVICES".to_owned(), list); }
            "rocm" => { env.insert("HIP_VISIBLE_DEVICES".to_owned(), list); }
            _ => {}
        }
    }

    // Build llama-server CLI arguments
    let mut arguments = vec![
        "--model".to_owned(), cfg.model_path.clone(),
        "--host".to_owned(), "127.0.0.1".to_owned(),
        "--port".to_owned(), cfg.port.to_string(),
        "--ctx-size".to_owned(), cfg.ctx_size.to_string(),
        "--parallel".to_owned(), cfg.parallel.to_string(),
        "--batch-size".to_owned(), cfg.batch_size.to_string(),
        "--ubatch-size".to_owned(), cfg.ubatch_size.to_string(),
        "--cache-type-k".to_owned(), cfg.cache_type_k.clone(),
        "--cache-type-v".to_owned(), cfg.cache_type_v.clone(),
        "--ctx-checkpoints".to_owned(), cfg.ctx_checkpoints.to_string(),
        "--flash-attn".to_owned(), if cfg.flash_attn { "on" } else { "off" }.to_owned(),
        "--jinja".to_owned(),
        "--metrics".to_owned(),
    ];

    if resolved_backend == "cpu" {
        arguments.extend(["--gpu-layers".to_owned(), "0".to_owned()]);
    } else {
        arguments.extend(["--gpu-layers".to_owned(), cfg.gpu_layers.clone()]);
        if selected_indices.len() > 1 {
            arguments.extend(["--split-mode".to_owned(), cfg.split_mode.clone()]);
            if let Some(ts) = &cfg.tensor_split && !ts.trim().is_empty() {
                arguments.extend(["--tensor-split".to_owned(), ts.trim().to_owned()]);
            }
        }
        if is_moe && let Some(n) = cfg.n_cpu_moe && n > 0 {
            arguments.extend(["--n-cpu-moe".to_owned(), n.to_string()]);
        }
    }

    let resolved_thinking = resolve_thinking_plan(&info.thinking, &mut cfg);
    if resolved_thinking.effective_mode != "none"
        && matches!(resolved_thinking.reasoning_format.as_str(), "deepseek" | "auto")
    {
        arguments.extend([
            "--reasoning-format".to_owned(),
            resolved_thinking.reasoning_format.clone(),
        ]);
    }
    if resolved_thinking.effective_mode == "off" {
        arguments.extend(["--reasoning-budget".to_owned(), "0".to_owned()]);
    }

    if let Some(mmproj) = cfg.mmproj_path.as_deref().filter(|s| !s.trim().is_empty()) {
        arguments.extend(["--mmproj".to_owned(), mmproj.to_owned()]);
        if !cfg.mmproj_offload_gpu {
            arguments.push("--no-mmproj-offload".to_owned());
        }
    }
    if let Some(draft) = cfg.draft_path.as_deref().filter(|s| !s.trim().is_empty()) {
        arguments.extend(["--model-draft".to_owned(), draft.to_owned()]);
    }
    for extra in cfg.extra_args.iter().take(MAX_EXTRA_ARGS) {
        if valid_extra_arg(extra) {
            arguments.push(extra.clone());
        }
    }

    cfg.backend = resolved_backend.clone();
    cfg.gpu_indices = selected_indices.clone();

    LaunchPlan {
        model_kind: info.model_kind.clone(),
        resolved_backend,
        selected_gpu_indices: selected_indices,
        weights_mib,
        kv_cache_mib,
        vision_mib,
        overhead_mib,
        estimated_vram_mib,
        available_vram_mib,
        fits_in_vram,
        warnings,
        effective_config: cfg,
        env,
        arguments,
        resolved_thinking,
    }
}

fn should_skip_scan_dir(name: &str) -> bool {
    name.eq_ignore_ascii_case("runtimes")
        || name.eq_ignore_ascii_case("localstate")
        || name.eq_ignore_ascii_case(".git")
        || name.eq_ignore_ascii_case("node_modules")
}

fn should_skip_scan_file(name: &str) -> bool {
    name.to_ascii_lowercase().starts_with("ggml-vocab-")
}

/// Parses split shard filenames like `Model-00001-of-00002.gguf`.
/// Returns `(base_stem, part_1based, total_parts)`.
fn parse_split_filename(file_name: &str) -> Option<(String, u32, u32)> {
    let stem = file_name
        .strip_suffix(".gguf")
        .or_else(|| file_name.strip_suffix(".GGUF"))?;
    let (prefix_and_no, total_str) = stem.rsplit_once("-of-")?;
    if total_str.is_empty() || !total_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (base, no_str) = prefix_and_no.rsplit_once('-')?;
    if base.is_empty() || no_str.is_empty() || !no_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let part: u32 = no_str.parse().ok()?;
    let total: u32 = total_str.parse().ok()?;
    if total < 2 || part < 1 || part > total {
        return None;
    }
    Some((base.to_owned(), part, total))
}

/// Merges split-GGUF shards so only shard 0 (`split.no == 0`) / `00001` is
/// listed with `file_size_bytes` summed across all matching shards.
fn merge_split_ggufs(items: Vec<GgufModelInfo>) -> Vec<GgufModelInfo> {
    #[derive(Default)]
    struct ShardGroup {
        primary: Option<GgufModelInfo>,
        total_bytes: u64,
        shard_count: u32,
    }
    let mut singles = Vec::new();
    let mut groups: BTreeMap<(String, String), ShardGroup> = BTreeMap::new();

    for item in items {
        let parsed = parse_split_filename(&item.file_name);
        let header_split = item.split_count.is_some_and(|c| c > 1);
        if parsed.is_none() && !header_split {
            singles.push(item);
            continue;
        }
        let parent_key = Path::new(&item.path)
            .parent()
            .map(|p| p.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let (base_key, is_primary, expected_count) = if let Some((base, part, total)) = parsed {
            (
                base.to_ascii_lowercase(),
                part == 1 || item.split_no == Some(0),
                item.split_count.unwrap_or(total),
            )
        } else {
            let base = item
                .file_name
                .strip_suffix(".gguf")
                .or_else(|| item.file_name.strip_suffix(".GGUF"))
                .unwrap_or(&item.file_name)
                .to_ascii_lowercase();
            (
                base,
                item.split_no.unwrap_or(0) == 0,
                item.split_count.unwrap_or(2),
            )
        };
        let entry = groups.entry((parent_key, base_key)).or_default();
        entry.total_bytes = entry.total_bytes.saturating_add(item.file_size_bytes);
        entry.shard_count = entry.shard_count.max(expected_count);
        if is_primary {
            entry.primary = Some(item);
        }
    }

    for (_k, group) in groups {
        if let Some(mut primary) = group.primary {
            primary.file_size_bytes = group.total_bytes;
            primary.split_no = Some(0);
            primary.split_count = Some(group.shard_count);
            singles.push(primary);
        }
    }
    singles.sort_by(|a, b| a.file_name.to_lowercase().cmp(&b.file_name.to_lowercase()));
    singles
}

/// Inspects a single GGUF file and, when it belongs to a split GGUF set
/// (`split.count > 1` or `-NNNNN-of-MMMMM.gguf`), sums `file_size_bytes` across
/// matching sibling shards in the same parent directory so VRAM planning and
/// Auto-Fit reflect the full model weight size.
pub(super) fn inspect_gguf_with_splits(path: &Path) -> std::io::Result<GgufModelInfo> {
    let mut info = inspect_gguf(path)?;
    let parsed = parse_split_filename(&info.file_name);
    let header_split = info.split_count.is_some_and(|c| c > 1);
    if parsed.is_none() && !header_split {
        return Ok(info);
    }
    let Some(parent) = path.parent() else {
        return Ok(info);
    };
    let target_base = parsed
        .as_ref()
        .map(|(b, _, _)| b.to_ascii_lowercase())
        .or_else(|| {
            info.file_name
                .strip_suffix(".gguf")
                .or_else(|| info.file_name.strip_suffix(".GGUF"))
                .map(|s| s.to_ascii_lowercase())
        });
    let Some(target_base) = target_base else {
        return Ok(info);
    };
    let Ok(entries) = std::fs::read_dir(parent) else {
        return Ok(info);
    };
    let mut total_bytes: u64 = 0;
    let mut matched_count: u32 = 0;
    for entry in entries.flatten() {
        let ep = entry.path();
        if !ep.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.to_ascii_lowercase().ends_with(".gguf") {
            continue;
        }
        if let Some((base, _part, total)) = parse_split_filename(&name) {
            if base.to_ascii_lowercase() == target_base {
                if let Ok(meta) = entry.metadata() {
                    total_bytes = total_bytes.saturating_add(meta.len());
                    matched_count = matched_count.max(1).saturating_add(0);
                    info.split_count = Some(info.split_count.unwrap_or(total).max(total));
                }
            }
        }
    }
    if matched_count > 0 && total_bytes > 0 {
        info.file_size_bytes = total_bytes;
    }
    Ok(info)
}

fn dir_signature(root: &Path) -> Vec<(PathBuf, Option<SystemTime>)> {
    fn walk(dir: &Path, depth: usize, out: &mut Vec<(PathBuf, Option<SystemTime>)>) {
        if depth > MAX_SCAN_DEPTH || out.len() >= 128 {
            return;
        }
        let mtime = std::fs::metadata(dir).ok().and_then(|m| m.modified().ok());
        out.push((dir.to_path_buf(), mtime));
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !should_skip_scan_dir(&name) {
                    walk(&path, depth + 1, out);
                }
            }
        }
    }
    let mut sig = Vec::new();
    walk(root, 0, &mut sig);
    sig.sort_by(|a, b| a.0.cmp(&b.0));
    sig
}

fn scan_gguf_dir(root: &Path) -> Vec<GgufModelInfo> {
    fn walk(dir: &Path, depth: usize, out: &mut Vec<GgufModelInfo>) {
        if depth > MAX_SCAN_DEPTH || out.len() >= MAX_SCAN_FILES {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            if out.len() >= MAX_SCAN_FILES {
                break;
            }
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if path.is_dir() {
                if !should_skip_scan_dir(&name) {
                    walk(&path, depth + 1, out);
                }
            } else if !should_skip_scan_file(&name)
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("gguf"))
                && let Ok(info) = inspect_gguf(&path)
            {
                out.push(info);
            }
        }
    }
    let mut found = Vec::new();
    walk(root, 0, &mut found);
    merge_split_ggufs(found)
}

fn partition_scanned_ggufs(
    scanned: &[GgufModelInfo],
) -> (
    Vec<&GgufModelInfo>,
    Vec<&GgufModelInfo>,
    Vec<&GgufModelInfo>,
    Vec<&GgufModelInfo>,
    Vec<&GgufModelInfo>,
) {
    let models = scanned
        .iter()
        .filter(|m| !m.is_mmproj && !m.is_draft && !m.is_adapter && !m.is_embedding)
        .collect();
    let mmprojs = scanned.iter().filter(|m| m.is_mmproj).collect();
    let drafts = scanned.iter().filter(|m| m.is_draft).collect();
    let adapters = scanned.iter().filter(|m| m.is_adapter).collect();
    let embeddings = scanned.iter().filter(|m| m.is_embedding).collect();
    (models, mmprojs, drafts, adapters, embeddings)
}

fn default_models_dir(control_root: &Path) -> PathBuf {
    let cwd_models = std::env::current_dir().ok().map(|d| d.join("models"));
    if let Some(p) = cwd_models.filter(|p| p.is_dir()) {
        return p;
    }
    control_root.join("models")
}

fn default_llama_server_path() -> String {
    let exe_name = if cfg!(windows) { "llama-server.exe" } else { "llama-server" };
    if let Ok(cwd) = std::env::current_dir() {
        let local = cwd.join("runtime").join("llama-server").join(exe_name);
        if local.is_file() {
            return local.to_string_lossy().into_owned();
        }
    }
    exe_name.to_owned()
}

fn settings_file(control_root: &Path) -> PathBuf {
    control_root.join("local-models-config.json")
}

fn load_settings_if_needed(state: &mut LocalModelsState, control_root: &Path) {
    let path = settings_file(control_root);
    if state.loaded_from.as_deref() == Some(path.as_path()) {
        return;
    }
    if let Ok(raw) = std::fs::read_to_string(&path)
        && let Ok(parsed) = serde_json::from_str::<PersistedSettings>(&raw)
    {
        state.settings = parsed;
    }
    state.loaded_from = Some(path);
}

fn save_settings(state: &LocalModelsState, control_root: &Path) {
    let path = settings_file(control_root);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(raw) = serde_json::to_string_pretty(&state.settings) {
        let _ = std::fs::write(path, raw);
    }
}

fn active_to_json(active: Option<&ManagedLlamaServer>, ready: Option<bool>) -> Value {
    let Some(a) = active else {
        return Value::Null;
    };
    let mut obj = json!({
        "pid": a.pid,
        "port": a.port,
        "endpoint": format!("http://127.0.0.1:{}", a.port),
        "model_path": a.model_path,
        "backend": a.backend,
        "started_ms": a.started_ms,
    });
    if let Some(is_ready) = ready {
        obj["ready"] = json!(is_ready);
    }
    obj
}

fn snapshot_active_json(a: &ManagedLlamaServer, ready: Option<bool>) -> Value {
    active_to_json(Some(a), ready)
}

fn build_llama_server_path_env(exe: &Path, backend: &str) -> Option<std::ffi::OsString> {
    #[cfg(windows)]
    {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Some(parent) = exe.parent()
            && parent.is_dir()
        {
            candidates.push(parent.to_path_buf());
        }
        if matches!(backend, "rocm" | "auto") {
            if let Some(hip_path) = std::env::var_os("HIP_PATH") {
                let hip_bin = PathBuf::from(hip_path).join("bin");
                if hip_bin.is_dir() {
                    candidates.push(hip_bin);
                }
            }
            let rocm_root = Path::new(r"C:\Program Files\AMD\ROCm");
            if let Ok(entries) = std::fs::read_dir(rocm_root) {
                let mut versions: Vec<(String, PathBuf)> = entries
                    .flatten()
                    .filter_map(|e| {
                        let p = e.path();
                        let bin = p.join("bin");
                        if p.is_dir() && bin.is_dir() {
                            Some((e.file_name().to_string_lossy().into_owned(), bin))
                        } else {
                            None
                        }
                    })
                    .collect();
                versions.sort_by(|a, b| b.0.cmp(&a.0));
                if let Some((_, latest_bin)) = versions.into_iter().next() {
                    candidates.push(latest_bin);
                }
            }
        }
        if candidates.is_empty() {
            return None;
        }
        let existing_os = std::env::var_os("PATH").unwrap_or_default();
        let existing: Vec<PathBuf> = std::env::split_paths(&existing_os).collect();
        let mut seen: Vec<String> = existing
            .iter()
            .map(|p| p.to_string_lossy().to_ascii_lowercase())
            .collect();
        let mut merged: Vec<PathBuf> = Vec::new();
        for dir in candidates {
            let key = dir.to_string_lossy().to_ascii_lowercase();
            if !seen.contains(&key) {
                seen.push(key);
                merged.push(dir);
            }
        }
        merged.extend(existing);
        std::env::join_paths(merged).ok()
    }
    #[cfg(not(windows))]
    {
        let _ = (exe, backend);
        None
    }
}

fn resolve_runtime_visible_devices(
    list_devices_output: &str,
    backend: &str,
    selected_gpu_names: &[String],
) -> Option<String> {
    let prefix = match backend {
        "rocm" => "ROCm",
        "cuda" => "CUDA",
        _ => return None,
    };
    if selected_gpu_names.is_empty() {
        return None;
    }

    let mut devices: Vec<(String, String)> = Vec::new();
    for line in list_devices_output.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix(prefix) else {
            continue;
        };
        let Some((idx_part, desc_part)) = rest.split_once(':') else {
            continue;
        };
        let idx = idx_part.trim();
        if idx.is_empty() || !idx.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let name = desc_part
            .split(" (")
            .next()
            .unwrap_or(desc_part)
            .trim()
            .to_ascii_lowercase();
        if !name.is_empty() {
            devices.push((idx.to_owned(), name));
        }
    }
    if devices.is_empty() {
        return None;
    }

    let mut mapped: Vec<String> = Vec::new();
    for sel in selected_gpu_names {
        let target = sel.trim().to_ascii_lowercase();
        if target.is_empty() {
            return None;
        }
        let found = devices
            .iter()
            .find(|(_, d)| d == &target)
            .or_else(|| {
                devices
                    .iter()
                    .find(|(_, d)| d.starts_with(&target) || target.starts_with(d.as_str()))
            })
            .or_else(|| {
                devices
                    .iter()
                    .find(|(_, d)| d.contains(&target) || target.contains(d.as_str()))
            })?;
        if !mapped.contains(&found.0) {
            mapped.push(found.0.clone());
        }
    }

    if mapped.is_empty() {
        None
    } else {
        Some(mapped.join(","))
    }
}

fn probe_runtime_visible_devices(
    exe: &Path,
    backend: &str,
    path_env: Option<&std::ffi::OsString>,
    selected_gpu_names: &[String],
) -> Option<String> {
    if !matches!(backend, "rocm" | "cuda") || selected_gpu_names.is_empty() {
        return None;
    }
    let mut cmd = Command::new(exe);
    cmd.arg("--list-devices").stdin(Stdio::null());
    if let Some(path) = path_env {
        cmd.env("PATH", path);
    }
    let output = cmd.output().ok()?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    resolve_runtime_visible_devices(&combined, backend, selected_gpu_names)
}

fn spawn_managed_llama_server(
    exe: &Path,
    plan: &LaunchPlan,
    model_path: &str,
    control_root: &Path,
    selected_gpu_names: &[String],
) -> Result<ManagedLlamaServer, (u16, Value)> {
    let _ = std::fs::create_dir_all(control_root);
    let stderr_path = control_root.join(STDERR_LOG_FILE);
    let stderr_stdio = File::create(&stderr_path)
        .map(Stdio::from)
        .unwrap_or_else(|_| Stdio::null());

    let path_env = build_llama_server_path_env(exe, &plan.resolved_backend);
    let mut cmd = Command::new(exe);
    cmd.args(&plan.arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr_stdio);
    if let Some(ref p) = path_env {
        cmd.env("PATH", p);
    }
    for (k, v) in &plan.env {
        cmd.env(k, v);
    }
    if let Some(mapped) = probe_runtime_visible_devices(
        exe,
        &plan.resolved_backend,
        path_env.as_ref(),
        selected_gpu_names,
    ) {
        let env_key = if plan.resolved_backend == "rocm" {
            "HIP_VISIBLE_DEVICES"
        } else {
            "CUDA_VISIBLE_DEVICES"
        };
        cmd.env(env_key, mapped);
    }

    #[cfg(windows)]
    let (child, job) = match local_ai_host::windows_job::WindowsJob::spawn(&mut cmd) {
        Ok((child, job)) => (child, Some(job)),
        Err(e) => {
            return Err((
                503,
                json!({
                    "error": format!("Failed to start llama-server ({}): {e}. Run setup/windows/setup-runtime.ps1 or set llama-server path.", exe.display()),
                    "plan": plan,
                }),
            ));
        }
    };
    #[cfg(not(windows))]
    let child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            return Err((
                503,
                json!({
                    "error": format!("Failed to start llama-server ({}): {e}.", exe.display()),
                    "plan": plan,
                }),
            ));
        }
    };

    let pid = child.id();
    let started_ms = jiff::Timestamp::now().as_millisecond();
    Ok(ManagedLlamaServer {
        child,
        #[cfg(windows)]
        job,
        pid,
        port: plan.effective_config.port,
        model_path: model_path.to_owned(),
        backend: plan.resolved_backend.clone(),
        started_ms,
    })
}

impl OwnerApi {
    pub(in crate::service) fn active_model_thinking(&self) -> Option<ResolvedThinkingPlan> {
        let path = settings_file(&self.control_root);
        let mut cache = self.local_models_thinking.lock().ok()?;
        if cache.loaded_from.as_deref() != Some(path.as_path()) {
            let loaded = std::fs::read_to_string(&path)
                .ok()
                .and_then(|raw| serde_json::from_str::<PersistedSettings>(&raw).ok())
                .and_then(|s| s.active_thinking);
            cache.loaded_from = Some(path);
            cache.value = loaded;
        }
        cache.value.clone()
    }

    fn set_active_model_thinking(&self, value: Option<ResolvedThinkingPlan>) {
        if let Ok(mut cache) = self.local_models_thinking.lock() {
            cache.loaded_from = Some(settings_file(&self.control_root));
            cache.value = value;
        }
    }

    fn cached_hardware_sample(&self) -> Option<Value> {
        if let Ok(cache) = self.hardware_cache.lock()
            && let Some((ts, val)) = cache.as_ref()
            && ts.elapsed() < HARDWARE_CACHE_TTL
        {
            return Some(val.clone());
        }
        let fresh = self.hardware_sample().ok()?;
        if let Ok(mut cache) = self.hardware_cache.lock() {
            *cache = Some((Instant::now(), fresh.clone()));
        }
        Some(fresh)
    }

    fn scan_models_cached(&self, models_dir: &Path, force_refresh: bool) -> Vec<GgufModelInfo> {
        let sig = dir_signature(models_dir);
        if !force_refresh
            && let Ok(cache) = self.local_models_scan_cache.lock()
            && let Some(entry) = cache.as_ref()
            && entry.dir == models_dir
            && entry.signature == sig
        {
            return entry.items.clone();
        }
        let items = scan_gguf_dir(models_dir);
        if let Ok(mut cache) = self.local_models_scan_cache.lock() {
            *cache = Some(ScanCacheEntry {
                dir: models_dir.to_path_buf(),
                signature: sig,
                items: items.clone(),
            });
        }
        items
    }

    fn sync_host_thinking_budget(&self, plan: &ResolvedThinkingPlan) {
        let shares = local_ai_core::tool_interface::ThinkingShares {
            medium: plan.medium_pct,
            high: plan.high_pct,
            max: plan.max_pct,
        };
        if shares.valid() {
            let _ = crate::native_thinking_policy::save_host_budget(
                &self.platform_root,
                &self.host_id,
                shares,
            );
        }
    }

    fn load_settings_snapshot(&self) -> PersistedSettings {
        let Ok(mut state) = self.local_models.lock() else {
            return PersistedSettings::default();
        };
        load_settings_if_needed(&mut state, &self.control_root);
        state.settings.clone()
    }

    fn reap_and_snapshot_active(&self) -> Option<(u16, Value)> {
        let exited = {
            let Ok(mut state) = self.local_models.lock() else {
                return None;
            };
            if let Some(active) = state.active.as_mut()
                && matches!(active.child.try_wait(), Ok(Some(_)))
            {
                state.active.take()
            } else {
                let Some(a) = state.active.as_ref() else {
                    return None;
                };
                return Some((a.port, snapshot_active_json(a, None)));
            }
        };
        if exited.is_some() && !self.local_chat_bridge.endpoint_owned_by_pod() {
            self.local_chat_bridge.set_endpoint(None);
        }
        drop(exited);
        None
    }

    pub(in crate::service) fn local_models_control(
        &self,
        method: &str,
        route: &str,
        body: &[u8],
    ) -> (u16, Value) {
        let path = route.split('?').next().unwrap_or(route);
        match (method, path) {
            ("GET", "/api/local-models") => {
                let sample = self.cached_hardware_sample();
                let gpus = extract_detected_gpus(sample.as_ref());
                let sys_ram_mib = sample
                    .as_ref()
                    .and_then(|s| s["windows"]["ram_mib"].as_u64().or_else(|| s["ram_mib"].as_u64()));
                let settings = self.load_settings_snapshot();
                let active_info = self.reap_and_snapshot_active();
                let active_json = if let Some((port, mut obj)) = active_info {
                    obj["ready"] = json!(probe_llama_health(port, Duration::from_millis(50)));
                    obj
                } else {
                    Value::Null
                };
                let models_dir = settings
                    .models_dir
                    .clone()
                    .unwrap_or_else(|| default_models_dir(&self.control_root).to_string_lossy().into_owned());
                let llama_server_path = settings
                    .llama_server_path
                    .clone()
                    .unwrap_or_else(default_llama_server_path);
                let scanned = if Path::new(&models_dir).is_dir() {
                    self.scan_models_cached(Path::new(&models_dir), false)
                } else {
                    Vec::new()
                };
                let (models, mmprojs, drafts, adapters, embeddings) = partition_scanned_ggufs(&scanned);
                (200, json!({
                    "models_dir": models_dir,
                    "llama_server_path": llama_server_path,
                    "gpus": gpus,
                    "system_ram_mib": sys_ram_mib,
                    "models": models,
                    "mmprojs": mmprojs,
                    "drafts": drafts,
                    "adapters": adapters,
                    "embeddings": embeddings,
                    "saved_configs": settings.saved_configs,
                    "selected_model_path": settings.selected_model_path,
                    "active_thinking": settings.active_thinking,
                    "active": active_json,
                }))
            }
            ("POST", "/api/local-models/scan") => {
                let req: Value = serde_json::from_slice(body).unwrap_or_else(|_| json!({}));
                let requested_dir = req["models_dir"].as_str().map(str::trim).filter(|s| !s.is_empty());
                let requested_bin = req["llama_server_path"].as_str().map(str::trim).filter(|s| !s.is_empty());
                let current_settings = self.load_settings_snapshot();
                let models_dir = requested_dir
                    .map(str::to_owned)
                    .or(current_settings.models_dir)
                    .unwrap_or_else(|| default_models_dir(&self.control_root).to_string_lossy().into_owned());
                if !Path::new(&models_dir).is_dir() {
                    return (400, json!({
                        "error": format!("Models directory does not exist: {models_dir}")
                    }));
                }
                let llama_server_path = requested_bin
                    .map(str::to_owned)
                    .or(current_settings.llama_server_path)
                    .unwrap_or_else(default_llama_server_path);
                let sample = self.cached_hardware_sample();
                let gpus = extract_detected_gpus(sample.as_ref());
                let scanned = self.scan_models_cached(Path::new(&models_dir), true);
                let (saved_configs, selected_model_path, active_thinking) = {
                    let Ok(mut state) = self.local_models.lock() else {
                        return (503, json!({"error": "Local model manager busy"}));
                    };
                    load_settings_if_needed(&mut state, &self.control_root);
                    if requested_dir.is_some() {
                        state.settings.models_dir = Some(models_dir.clone());
                    }
                    if requested_bin.is_some() {
                        state.settings.llama_server_path = Some(llama_server_path.clone());
                    }
                    save_settings(&state, &self.control_root);
                    (
                        state.settings.saved_configs.clone(),
                        state.settings.selected_model_path.clone(),
                        state.settings.active_thinking.clone(),
                    )
                };
                let active_json = self
                    .reap_and_snapshot_active()
                    .map(|(port, mut obj)| {
                        obj["ready"] = json!(probe_llama_health(port, Duration::from_millis(50)));
                        obj
                    })
                    .unwrap_or(Value::Null);
                let (models, mmprojs, drafts, adapters, embeddings) = partition_scanned_ggufs(&scanned);
                (200, json!({
                    "models_dir": models_dir,
                    "llama_server_path": llama_server_path,
                    "gpus": gpus,
                    "models": models,
                    "mmprojs": mmprojs,
                    "drafts": drafts,
                    "adapters": adapters,
                    "embeddings": embeddings,
                    "saved_configs": saved_configs,
                    "selected_model_path": selected_model_path,
                    "active_thinking": active_thinking,
                    "active": active_json,
                }))
            }
            ("POST", "/api/local-models/save-thinking") => {
                let Ok(req) = serde_json::from_slice::<Value>(body) else {
                    return (400, json!({"error": "Invalid JSON body"}));
                };
                let Ok(config) = serde_json::from_value::<LocalModelConfig>(req["config"].clone()) else {
                    return (400, json!({"error": "Invalid model config"}));
                };
                if config.port < 1024 {
                    return (422, json!({"error": "Server port must be between 1024 and 65535"}));
                }
                if let Err(msg) = validate_thinking_budgets(&config) {
                    return (422, json!({"error": msg}));
                }
                if let Err(msg) = validate_extra_args(&config.extra_args) {
                    return (422, json!({"error": msg}));
                }
                if !Path::new(&config.model_path).is_file() {
                    return (404, json!({"error": "Model GGUF file not found"}));
                }
                let Ok(info) = inspect_gguf_with_splits(Path::new(&config.model_path)) else {
                    return (404, json!({"error": "Could not inspect GGUF file"}));
                };
                let sample = self.cached_hardware_sample();
                let gpus = extract_detected_gpus(sample.as_ref());
                let sys_ram_mib = sample
                    .as_ref()
                    .and_then(|s| s["windows"]["ram_mib"].as_u64().or_else(|| s["ram_mib"].as_u64()));
                let plan = compute_launch_plan(&info, &gpus, sys_ram_mib, &config, false);
                {
                    let Ok(mut state) = self.local_models.lock() else {
                        return (503, json!({"error": "Local model manager busy"}));
                    };
                    load_settings_if_needed(&mut state, &self.control_root);
                    state.settings.selected_model_path = Some(config.model_path.clone());
                    state.settings.active_thinking = Some(plan.resolved_thinking.clone());
                    state.settings.saved_configs.insert(config.model_path.clone(), plan.effective_config.clone());
                    save_settings(&state, &self.control_root);
                }
                self.set_active_model_thinking(Some(plan.resolved_thinking.clone()));
                self.local_chat_bridge.update_thinking(
                    &config.model_path,
                    info.thinking.clone(),
                    plan.resolved_thinking.clone(),
                );
                self.sync_host_thinking_budget(&plan.resolved_thinking);
                (200, json!({"plan": plan, "active_thinking": plan.resolved_thinking}))
            }
            ("POST", "/api/local-models/plan") => {
                let Ok(req) = serde_json::from_slice::<Value>(body) else {
                    return (400, json!({"error": "Invalid JSON body"}));
                };
                let auto_fit = req["auto_fit"].as_bool().unwrap_or(false);
                let Ok(config) = serde_json::from_value::<LocalModelConfig>(req["config"].clone()) else {
                    return (400, json!({"error": "Invalid model config"}));
                };
                if config.port < 1024 {
                    return (422, json!({"error": "Server port must be between 1024 and 65535"}));
                }
                if let Err(msg) = validate_extra_args(&config.extra_args) {
                    return (422, json!({"error": msg}));
                }
                let Ok(info) = inspect_gguf_with_splits(Path::new(&config.model_path)) else {
                    return (404, json!({"error": "Could not inspect GGUF file"}));
                };
                let sample = self.cached_hardware_sample();
                let gpus = extract_detected_gpus(sample.as_ref());
                let sys_ram_mib = sample
                    .as_ref()
                    .and_then(|s| s["windows"]["ram_mib"].as_u64().or_else(|| s["ram_mib"].as_u64()));
                let plan = compute_launch_plan(&info, &gpus, sys_ram_mib, &config, auto_fit);
                (200, json!({"info": info, "plan": plan}))
            }
            ("POST", "/api/local-models/start") => {
                let Ok(req) = serde_json::from_slice::<Value>(body) else {
                    return (400, json!({"error": "Invalid JSON body"}));
                };
                let auto_fit = req["auto_fit"].as_bool().unwrap_or(false);
                let Ok(config) = serde_json::from_value::<LocalModelConfig>(req["config"].clone()) else {
                    return (400, json!({"error": "Invalid model config"}));
                };
                if config.port < 1024 {
                    return (422, json!({"error": "Server port must be between 1024 and 65535"}));
                }
                if let Err(msg) = validate_thinking_budgets(&config) {
                    return (422, json!({"error": msg}));
                }
                if let Err(msg) = validate_extra_args(&config.extra_args) {
                    return (422, json!({"error": msg}));
                }
                if !Path::new(&config.model_path).is_file() {
                    return (422, json!({"error": format!("Model GGUF file does not exist: {}", config.model_path)}));
                }
                let requested_bin = req["llama_server_path"].as_str().map(str::trim).filter(|s| !s.is_empty());
                let current_settings = self.load_settings_snapshot();
                let exe_str = requested_bin
                    .map(str::to_owned)
                    .or(current_settings.llama_server_path)
                    .unwrap_or_else(default_llama_server_path);
                let Some(resolved_exe) = resolve_executable_path(&exe_str) else {
                    return (422, json!({
                        "error": format!("llama-server executable not found: {exe_str}. Run setup/windows/setup-runtime.ps1 or set llama-server path.")
                    }));
                };
                let Ok(info) = inspect_gguf_with_splits(Path::new(&config.model_path)) else {
                    return (422, json!({"error": "Could not inspect GGUF file"}));
                };
                let sample = self.cached_hardware_sample();
                let gpus = extract_detected_gpus(sample.as_ref());
                let sys_ram_mib = sample
                    .as_ref()
                    .and_then(|s| s["windows"]["ram_mib"].as_u64().or_else(|| s["ram_mib"].as_u64()));
                let plan = compute_launch_plan(&info, &gpus, sys_ram_mib, &config, auto_fit);

                // Serialize lifecycle transitions without blocking reads or /api/thinking-budget
                let Ok(_op) = self.local_models_op.lock() else {
                    return (503, json!({"error": "Local model manager busy"}));
                };
                // Take and drop any previously active managed server OUTSIDE self.local_models lock
                let previous = self
                    .local_models
                    .lock()
                    .ok()
                    .and_then(|mut s| s.active.take());
                let had_previous = previous.is_some();
                drop(previous);
                if had_previous && !self.local_chat_bridge.endpoint_owned_by_pod() {
                    self.local_chat_bridge.set_endpoint(None);
                }

                let selected_gpu_names: Vec<String> = plan
                    .selected_gpu_indices
                    .iter()
                    .filter_map(|idx| gpus.iter().find(|g| g.index == *idx).map(|g| g.name.clone()))
                    .collect();

                let mut server = match spawn_managed_llama_server(
                    &resolved_exe,
                    &plan,
                    &config.model_path,
                    &self.control_root,
                    &selected_gpu_names,
                ) {
                    Ok(srv) => srv,
                    Err(err_resp) => return err_resp,
                };

                // Bounded /health readiness poll outside all locks
                let port = server.port;
                let deadline = Instant::now() + Duration::from_millis(1500);
                let mut ready = false;
                while Instant::now() < deadline {
                    if let Ok(Some(status)) = server.child.try_wait() {
                        let tail = read_stderr_tail(&self.control_root.join(STDERR_LOG_FILE), 1024);
                        let detail = if tail.is_empty() {
                            format!("exit status {status}")
                        } else {
                            format!("exit status {status}: {tail}")
                        };
                        return (503, json!({
                            "error": format!("llama-server exited immediately ({detail})"),
                            "plan": plan,
                        }));
                    }
                    if probe_llama_health(port, Duration::from_millis(100)) {
                        ready = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }

                let active_json = snapshot_active_json(&server, Some(ready));
                {
                    let Ok(mut state) = self.local_models.lock() else {
                        drop(server);
                        return (503, json!({"error": "Local model manager busy"}));
                    };
                    load_settings_if_needed(&mut state, &self.control_root);
                    if requested_bin.is_some() {
                        state.settings.llama_server_path = Some(exe_str);
                    }
                    state.settings.selected_model_path = Some(config.model_path.clone());
                    state.settings.active_thinking = Some(plan.resolved_thinking.clone());
                    state.settings.saved_configs.insert(config.model_path.clone(), plan.effective_config.clone());
                    save_settings(&state, &self.control_root);
                    state.active = Some(server);
                }
                self.set_active_model_thinking(Some(plan.resolved_thinking.clone()));
                self.local_chat_bridge
                    .set_endpoint(Some(super::local_chat_bridge::LocalManagedEndpoint {
                        port,
                        model_path: config.model_path.clone(),
                        model_name: info.name.clone().unwrap_or_else(|| info.file_name.clone()),
                        quantization: info.quantization.clone(),
                        architecture: info.architecture.clone(),
                        backend: plan.resolved_backend.clone(),
                        ctx_size: plan.effective_config.ctx_size,
                        thinking: info.thinking.clone(),
                        resolved_thinking: plan.resolved_thinking.clone(),
                        observed_model_alias: None,
                        observed_fingerprint: None,
                    }));
                self.sync_host_thinking_budget(&plan.resolved_thinking);
                self.disconnect_active_pod();
                (200, json!({
                    "active": active_json,
                    "ready": ready,
                    "plan": plan,
                }))
            }
            ("POST", "/api/local-models/stop") => {
                let Ok(_op) = self.local_models_op.lock() else {
                    return (503, json!({"error": "Local model manager busy"}));
                };
                let previous = self
                    .local_models
                    .lock()
                    .ok()
                    .and_then(|mut s| s.active.take());
                if !self.local_chat_bridge.endpoint_owned_by_pod() {
                    self.local_chat_bridge.set_endpoint(None);
                }
                let stopped = previous.is_some();
                drop(previous);
                (200, json!({"stopped": stopped, "active": Value::Null}))
            }
            _ => (404, json!({"error": "Unknown local-models route"})),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_gpu(index: usize, name: &str, vendor: &str, backend: &str, vram_mib: u64) -> DetectedGpu {
        DetectedGpu {
            index,
            id: format!("gpu-{index}"),
            name: name.to_owned(),
            vendor: vendor.to_owned(),
            recommended_backend: backend.to_owned(),
            vram_mib,
            free_mib: vram_mib,
        }
    }

    fn sample_info(kind: &str, size_mib: u64, experts: Option<(u32, u32)>) -> GgufModelInfo {
        GgufModelInfo {
            path: "/models/test.gguf".to_owned(),
            file_name: "test.gguf".to_owned(),
            file_size_bytes: size_mib * 1024 * 1024,
            model_kind: kind.to_owned(),
            block_count: Some(32),
            context_length: Some(65_536),
            embedding_length: Some(4096),
            head_count: Some(32),
            head_count_kv: Some(8),
            expert_count: experts.map(|e| e.0),
            expert_used_count: experts.map(|e| e.1),
            thinking: super::super::gguf_inspect::detect_thinking_capability(None, "", None),
            ..Default::default()
        }
    }

    #[test]
    fn multi_gpu_cuda_and_rocm_compute_vram_weighted_tensor_split() {
        let nvidia = vec![
            sample_gpu(0, "NVIDIA RTX 4090", "nvidia", "cuda", 24_000),
            sample_gpu(1, "NVIDIA RTX 3090", "nvidia", "cuda", 16_000),
        ];
        let info = sample_info("dense", 28_000, None);
        let cfg = LocalModelConfig {
            model_path: info.path.clone(),
            backend: "auto".to_owned(),
            ctx_size: 16_384,
            ..Default::default()
        };
        let plan = compute_launch_plan(&info, &nvidia, None, &cfg, true);
        assert_eq!(plan.resolved_backend, "cuda");
        assert_eq!(plan.env.get("CUDA_VISIBLE_DEVICES").map(String::as_str), Some("0,1"));
        assert!(plan.arguments.contains(&"--tensor-split".to_owned()));
        assert!(plan.arguments.contains(&"0.60,0.40".to_owned()));
        assert!(plan.fits_in_vram);

        let amd = vec![
            sample_gpu(0, "AMD RX 7900 XT", "amd", "rocm", 20_000),
            sample_gpu(1, "AMD RX 7900 XT", "amd", "rocm", 20_000),
        ];
        let plan_amd = compute_launch_plan(&info, &amd, None, &cfg, true);
        assert_eq!(plan_amd.resolved_backend, "rocm");
        assert_eq!(plan_amd.env.get("HIP_VISIBLE_DEVICES").map(String::as_str), Some("0,1"));
        assert!(plan_amd.arguments.contains(&"0.50,0.50".to_owned()));
    }

    #[test]
    fn moe_overflow_offloads_cpu_experts_while_dense_overflow_uses_partial_layers() {
        let single_gpu = vec![sample_gpu(0, "NVIDIA RTX 3090", "nvidia", "cuda", 20_000)];
        let moe = sample_info("moe", 26_000, Some((128, 8)));
        let cfg = LocalModelConfig {
            model_path: moe.path.clone(),
            ctx_size: 16_384,
            cache_type_k: "f16".to_owned(),
            cache_type_v: "f16".to_owned(),
            ..Default::default()
        };
        let moe_plan = compute_launch_plan(&moe, &single_gpu, Some(65_536), &cfg, true);
        assert_eq!(moe_plan.effective_config.cache_type_k, "q8_0");
        assert!(moe_plan.effective_config.n_cpu_moe.is_some());
        assert!(moe_plan.arguments.contains(&"--n-cpu-moe".to_owned()));
        assert_eq!(moe_plan.effective_config.gpu_layers, "all");

        let dense = sample_info("dense", 26_000, None);
        let dense_plan = compute_launch_plan(&dense, &single_gpu, Some(65_536), &cfg, true);
        assert!(dense_plan.effective_config.n_cpu_moe.is_none());
        let ngl: u32 = dense_plan.effective_config.gpu_layers.parse().unwrap();
        assert!(ngl > 0 && ngl < 32);
    }

    #[test]
    fn mixed_vendors_emit_warning_for_cuda_or_rocm() {
        let gpus = vec![
            sample_gpu(0, "NVIDIA RTX 4090", "nvidia", "cuda", 24_000),
            sample_gpu(1, "AMD RX 7900 XT", "amd", "rocm", 20_000),
        ];
        let info = sample_info("dense", 20_000, None);
        let cfg = LocalModelConfig {
            model_path: info.path.clone(),
            backend: "cuda".to_owned(),
            gpu_indices: vec![0, 1],
            ..Default::default()
        };
        let plan = compute_launch_plan(&info, &gpus, None, &cfg, false);
        assert!(plan.warnings.iter().any(|w| w.contains("Mixed GPU vendors")));
    }

    #[test]
    fn thinking_flags_and_discrete_gpu_filtering_work_together() {
        let gpus = vec![
            sample_gpu(0, "AMD Radeon RX 7900 XT", "amd", "rocm", 20_400),
            sample_gpu(1, "AMD Radeon(TM) Graphics", "amd", "rocm", 512),
        ];
        let mut thinking_info = sample_info("dense", 14_000, None);
        thinking_info.thinking = super::super::gguf_inspect::detect_thinking_capability(
            Some("{% if enable_thinking %}<think>{% endif %}"),
            "qwen3",
            Some("Qwen3-30B"),
        );
        let cfg = LocalModelConfig {
            model_path: thinking_info.path.clone(),
            ..Default::default()
        };
        let plan = compute_launch_plan(&thinking_info, &gpus, None, &cfg, true);
        assert_eq!(plan.selected_gpu_indices, vec![0]);
        assert_eq!(plan.env.get("HIP_VISIBLE_DEVICES").map(String::as_str), Some("0"));
        assert!(plan.arguments.windows(2).any(|w| w == ["--reasoning-format", "deepseek"]));
        assert_eq!(plan.resolved_thinking.effective_mode, "model_auto");

        let mut off_cfg = cfg.clone();
        off_cfg.thinking_mode = "off".to_owned();
        let off_plan = compute_launch_plan(&thinking_info, &gpus, None, &off_cfg, false);
        assert!(off_plan.arguments.windows(2).any(|w| w == ["--reasoning-budget", "0"]));
        assert_eq!(off_plan.resolved_thinking.effective_mode, "off");

        let plain_info = sample_info("dense", 8_000, None);
        let plain_plan = compute_launch_plan(&plain_info, &gpus, None, &cfg, false);
        assert!(!plain_plan.arguments.contains(&"--reasoning-format".to_owned()));
        assert_eq!(plain_plan.resolved_thinking.effective_mode, "none");
    }

    #[test]
    fn validates_thinking_budgets_and_extra_args_strictly() {
        let mut cfg = LocalModelConfig::default();
        assert!(validate_thinking_budgets(&cfg).is_ok());
        cfg.thinking_medium_pct = 0;
        assert!(validate_thinking_budgets(&cfg).is_err());
        cfg.thinking_medium_pct = 60;
        cfg.thinking_high_pct = 50;
        cfg.thinking_max_pct = 70;
        assert!(validate_thinking_budgets(&cfg).is_err());
        cfg.thinking_medium_pct = 20;
        cfg.thinking_high_pct = 30;
        cfg.thinking_max_pct = 91;
        assert!(validate_thinking_budgets(&cfg).is_err());

        for bad in [
            "--host",
            "--host=0.0.0.0",
            "--port",
            "--port=8080",
            "--model",
            "-m",
            "--path=/etc/passwd",
            "--api-key",
            "--ssl-key-file",
            "--ssl-cert-file",
            "--webui",
            "foo;bar",
            "foo&bar",
            "foo|bar",
            "foo`bar`",
            "$HOME",
            "bad\narg",
        ] {
            assert!(
                validate_extra_args(&[bad.to_owned()]).is_err(),
                "expected rejection for extra_arg {bad:?}"
            );
        }
        assert!(validate_extra_args(&["--threads".to_owned(), "8".to_owned()]).is_ok());
        assert!(validate_extra_args(&["--no-mmap".to_owned()]).is_ok());
    }

    #[test]
    fn merges_split_gguf_shards_and_skips_vocab_and_runtime_dirs() {
        let s1 = GgufModelInfo {
            path: "/models/Shard-00001-of-00002.gguf".to_owned(),
            file_name: "Shard-00001-of-00002.gguf".to_owned(),
            file_size_bytes: 19_000,
            architecture: "qwen4exp".to_owned(),
            split_no: Some(0),
            split_count: Some(2),
            ..Default::default()
        };
        let s2 = GgufModelInfo {
            path: "/models/Shard-00002-of-00002.gguf".to_owned(),
            file_name: "Shard-00002-of-00002.gguf".to_owned(),
            file_size_bytes: 11_000,
            architecture: "unknown".to_owned(),
            ..Default::default()
        };
        let single = GgufModelInfo {
            path: "/models/Dense-Q4_K_M.gguf".to_owned(),
            file_name: "Dense-Q4_K_M.gguf".to_owned(),
            file_size_bytes: 8_000,
            architecture: "llama".to_owned(),
            ..Default::default()
        };
        let merged = merge_split_ggufs(vec![s2, s1, single]);
        assert_eq!(merged.len(), 2);
        let shard = merged.iter().find(|m| m.file_name.starts_with("Shard")).unwrap();
        assert_eq!(shard.file_name, "Shard-00001-of-00002.gguf");
        assert_eq!(shard.file_size_bytes, 30_000);
        assert_eq!(shard.split_no, Some(0));
        assert_eq!(shard.split_count, Some(2));

        assert!(should_skip_scan_dir("Runtimes"));
        assert!(should_skip_scan_dir("runtimes"));
        assert!(should_skip_scan_dir("LocalState"));
        assert!(should_skip_scan_dir(".git"));
        assert!(should_skip_scan_dir("node_modules"));
        assert!(!should_skip_scan_dir("loras"));
        assert!(should_skip_scan_file("ggml-vocab-qwen2.gguf"));
        assert!(!should_skip_scan_file("Qwen3-30B-Q4_K_M.gguf"));
    }

    #[test]
    fn partition_excludes_adapters_embeddings_mmprojs_and_drafts() {
        let items = vec![
            GgufModelInfo { file_name: "chat.gguf".to_owned(), ..Default::default() },
            GgufModelInfo { file_name: "mmproj.gguf".to_owned(), is_mmproj: true, ..Default::default() },
            GgufModelInfo { file_name: "draft.gguf".to_owned(), is_draft: true, ..Default::default() },
            GgufModelInfo { file_name: "lora.gguf".to_owned(), is_adapter: true, ..Default::default() },
            GgufModelInfo { file_name: "embed.gguf".to_owned(), is_embedding: true, ..Default::default() },
        ];
        let (models, mmprojs, drafts, adapters, embeddings) = partition_scanned_ggufs(&items);
        assert_eq!(models.len(), 1);
        assert_eq!(models[0].file_name, "chat.gguf");
        assert_eq!(mmprojs.len(), 1);
        assert_eq!(drafts.len(), 1);
        assert_eq!(adapters.len(), 1);
        assert_eq!(embeddings.len(), 1);
    }

    #[test]
    fn resolve_executable_finds_real_file_and_rejects_missing() {
        let dir = tempfile::tempdir().unwrap();
        let fake_exe = dir.path().join("llama-server.exe");
        std::fs::write(&fake_exe, b"stub").unwrap();
        assert_eq!(
            resolve_executable_path(&fake_exe.to_string_lossy()),
            Some(fake_exe)
        );
        assert!(resolve_executable_path(&dir.path().join("missing.exe").to_string_lossy()).is_none());
        assert!(resolve_executable_path("").is_none());
    }

    #[test]
    fn flash_attn_off_with_quantized_v_cache_is_guarded() {
        let gpus = vec![sample_gpu(0, "AMD RX 7900 XT", "amd", "rocm", 20_000)];
        let info = sample_info("dense", 10_000, None);

        // Manual mode (auto_fit = false): switches V cache to f16 with warning
        let manual_cfg = LocalModelConfig {
            model_path: info.path.clone(),
            flash_attn: false,
            cache_type_k: "q8_0".to_owned(),
            cache_type_v: "q8_0".to_owned(),
            ..Default::default()
        };
        let manual_plan = compute_launch_plan(&info, &gpus, None, &manual_cfg, false);
        assert!(!manual_plan.effective_config.flash_attn);
        assert_eq!(manual_plan.effective_config.cache_type_v, "f16");
        assert!(manual_plan.warnings.iter().any(|w| w.contains("Flash Attention")));

        // Auto-Fit mode on GPU: enables flash_attn so quantized V cache stays valid
        let auto_plan = compute_launch_plan(&info, &gpus, None, &manual_cfg, true);
        assert!(auto_plan.effective_config.flash_attn);
        assert_eq!(auto_plan.effective_config.cache_type_v, "q8_0");
        assert!(auto_plan.warnings.iter().any(|w| w.contains("Flash Attention")));

        // CPU auto_fit: switches V cache to f16 rather than forcing flash_attn
        let cpu_cfg = LocalModelConfig {
            backend: "cpu".to_owned(),
            ..manual_cfg
        };
        let cpu_plan = compute_launch_plan(&info, &gpus, None, &cpu_cfg, true);
        assert!(!cpu_plan.effective_config.flash_attn);
        assert_eq!(cpu_plan.effective_config.cache_type_v, "f16");
    }

    #[test]
    fn inspect_gguf_with_splits_sums_sibling_shards_for_planning() {
        let dir = tempfile::tempdir().unwrap();
        let write_shard = |name: &str, arch: &str, split_no: u32, split_count: u32, pad: usize| {
            let mut buf = Vec::new();
            buf.extend_from_slice(b"GGUF");
            buf.extend_from_slice(&3u32.to_le_bytes());
            buf.extend_from_slice(&1u64.to_le_bytes());
            buf.extend_from_slice(&3u64.to_le_bytes());
            let write_s = |b: &mut Vec<u8>, s: &str| {
                b.extend_from_slice(&(s.len() as u64).to_le_bytes());
                b.extend_from_slice(s.as_bytes());
            };
            write_s(&mut buf, "general.architecture");
            buf.extend_from_slice(&8u32.to_le_bytes());
            write_s(&mut buf, arch);
            write_s(&mut buf, "split.no");
            buf.extend_from_slice(&4u32.to_le_bytes());
            buf.extend_from_slice(&split_no.to_le_bytes());
            write_s(&mut buf, "split.count");
            buf.extend_from_slice(&4u32.to_le_bytes());
            buf.extend_from_slice(&split_count.to_le_bytes());
            buf.resize(buf.len() + pad, 0);
            let p = dir.path().join(name);
            std::fs::write(&p, buf).unwrap();
            p
        };
        let s1 = write_shard("Shard-00001-of-00002.gguf", "qwen4exp", 0, 2, 200_000);
        let s2 = write_shard("Shard-00002-of-00002.gguf", "unknown", 1, 2, 100_000);
        let expected_total = std::fs::metadata(&s1).unwrap().len() + std::fs::metadata(&s2).unwrap().len();

        let single = inspect_gguf(&s1).unwrap();
        assert!(single.file_size_bytes < expected_total);

        let merged = inspect_gguf_with_splits(&s1).unwrap();
        assert_eq!(merged.file_size_bytes, expected_total);
        assert_eq!(merged.split_count, Some(2));
        assert_eq!(merged.architecture, "qwen4exp");
    }

    #[test]
    fn save_thinking_preserves_cached_gpu_info_and_env() {
        let dir = tempfile::tempdir().unwrap();
        let control = dir.path().join("control");
        let platform = dir.path().join("platform");
        let meta = dir.path().join("meta");
        for d in [&control, &platform, &meta] {
            local_ai_host::private_fs::create_directory(d).unwrap();
        }
        let model = dir.path().join("test-Q4_K_M.gguf");
        let mut buf = Vec::new();
        buf.extend_from_slice(b"GGUF");
        buf.extend_from_slice(&3u32.to_le_bytes());
        buf.extend_from_slice(&1u64.to_le_bytes());
        buf.extend_from_slice(&2u64.to_le_bytes());
        let write_s = |b: &mut Vec<u8>, s: &str| {
            b.extend_from_slice(&(s.len() as u64).to_le_bytes());
            b.extend_from_slice(s.as_bytes());
        };
        write_s(&mut buf, "general.architecture");
        buf.extend_from_slice(&8u32.to_le_bytes());
        write_s(&mut buf, "qwen3");
        write_s(&mut buf, "tokenizer.chat_template");
        buf.extend_from_slice(&8u32.to_le_bytes());
        write_s(&mut buf, "{% if enable_thinking %}<think>{% endif %}");
        std::fs::write(&model, buf).unwrap();

        let registry = crate::owner_ui_registry::OwnerUiRegistry::open(
            &meta.canonicalize().unwrap(),
            &platform.canonicalize().unwrap(),
            "H1",
        )
        .unwrap();
        let api = OwnerApi::new(
            registry,
            "H1".to_owned(),
            platform.canonicalize().unwrap(),
            control.canonicalize().unwrap(),
        );
        // Prime hardware_cache as /api/local-models does
        *api.hardware_cache.lock().unwrap() = Some((
            Instant::now(),
            json!({
                "gpus": [
                    { "index": 0, "id": "gpu-0", "name": "AMD Radeon RX 7900 XT", "vram_mib": 20_400, "free_mib": 20_400 }
                ],
                "ram_mib": 65_536
            }),
        ));
        let req = json!({
            "config": {
                "model_path": model.to_string_lossy(),
                "thinking_medium_pct": 15,
                "thinking_high_pct": 35,
                "thinking_max_pct": 55
            }
        });
        let (code, resp) = api.local_models_control(
            "POST",
            "/api/local-models/save-thinking",
            &serde_json::to_vec(&req).unwrap(),
        );
        assert_eq!(code, 200);
        assert_eq!(resp["plan"]["available_vram_mib"], 20_400);
        assert_eq!(resp["plan"]["selected_gpu_indices"], json!([0]));
        assert_eq!(resp["active_thinking"]["medium_pct"], 15);
    }

    #[test]
    fn resolve_runtime_visible_devices_maps_discrete_amd_past_igpu() {
        let out = "Available devices:\n  ROCm0: AMD Radeon(TM) Graphics (12459 MiB, 12176 MiB free)\n  ROCm1: AMD Radeon RX 7900 XT (20464 MiB, 20314 MiB free)\n";
        let mapped = resolve_runtime_visible_devices(
            out,
            "rocm",
            &["AMD Radeon RX 7900 XT".to_owned()],
        );
        assert_eq!(mapped.as_deref(), Some("1"));
    }

    #[test]
    fn resolve_runtime_visible_devices_maps_cuda_indices() {
        let out = "Available devices:\n  CUDA0: NVIDIA GeForce RTX 3090 (24576 MiB, 24000 MiB free)\n  CUDA1: NVIDIA GeForce RTX 4090 (24576 MiB, 24100 MiB free)\n";
        let mapped = resolve_runtime_visible_devices(
            out,
            "cuda",
            &[
                "NVIDIA GeForce RTX 4090".to_owned(),
                "NVIDIA GeForce RTX 3090".to_owned(),
            ],
        );
        assert_eq!(mapped.as_deref(), Some("1,0"));
    }
}
