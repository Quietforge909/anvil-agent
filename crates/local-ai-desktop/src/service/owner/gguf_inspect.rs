//! Pure-Rust GGUF v2/v3 header inspector.
//!
//! Reads only the metadata header of a `.gguf` file (seeking past large arrays
//! such as tokenizer vocabularies) so inspecting multi-gigabyte models takes <2ms
//! and minimal memory. Detects Dense vs MoE architecture, layer counts, KV heads,
//! native context length, quantization type, and companion vision/draft models.

use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, BufReader, Read, Seek};
use std::path::Path;

const GGUF_MAGIC: &[u8; 4] = b"GGUF";
const MAX_METADATA_ENTRIES: u64 = 16_384;
const MAX_STRING_BYTES: u64 = 1024 * 1024;
const MAX_ARRAY_SKIP_COUNT: u64 = 16_777_216;

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ThinkingCapability {
    /// `"none"` | `"toggleable_think"` | `"always_think"` | `"reasoning_effort"`
    pub mode: String,
    /// `"none"` | `"deepseek"` | `"auto"`
    pub recommended_reasoning_format: String,
    pub supports_enable_thinking: bool,
    pub supports_preserve_thinking: bool,
    pub supports_reasoning_effort: bool,
    pub supports_budget: bool,
    pub detected_signals: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct GgufModelInfo {
    pub path: String,
    pub file_name: String,
    pub file_size_bytes: u64,
    pub gguf_version: u32,
    pub tensor_count: u64,
    pub architecture: String,
    pub name: Option<String>,
    pub quantization: String,
    /// `"moe"` when `expert_count > 1` or architecture names MoE/Mixtral, else `"dense"`.
    pub model_kind: String,
    pub block_count: Option<u32>,
    pub context_length: Option<u32>,
    pub embedding_length: Option<u32>,
    pub head_count: Option<u32>,
    pub head_count_kv: Option<u32>,
    pub key_length: Option<u32>,
    pub value_length: Option<u32>,
    pub expert_count: Option<u32>,
    pub expert_used_count: Option<u32>,
    pub is_mmproj: bool,
    pub is_draft: bool,
    #[serde(default)]
    pub is_adapter: bool,
    #[serde(default)]
    pub is_embedding: bool,
    #[serde(default)]
    pub general_type: Option<String>,
    #[serde(default)]
    pub adapter_type: Option<String>,
    #[serde(default)]
    pub split_no: Option<u32>,
    #[serde(default)]
    pub split_count: Option<u32>,
    #[serde(default)]
    pub pooling_type: Option<u32>,
    #[serde(default)]
    pub thinking: ThinkingCapability,
}

#[derive(Clone, Debug)]
enum MetaValue {
    String(String),
    U32(u32),
    Ignored,
}

fn read_u8<R: Read>(r: &mut R) -> io::Result<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    Ok(b[0])
}

fn read_u32<R: Read>(r: &mut R) -> io::Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64<R: Read>(r: &mut R) -> io::Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

fn read_gguf_string<R: Read>(r: &mut R) -> io::Result<String> {
    let len = read_u64(r)?;
    if len > MAX_STRING_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "GGUF metadata string exceeds bound",
        ));
    }
    let mut buf = vec![0u8; len as usize];
    r.read_exact(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn skip_gguf_string<R: Read + Seek>(r: &mut BufReader<R>) -> io::Result<()> {
    let len = read_u64(r)?;
    if len > MAX_STRING_BYTES * 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "GGUF string length exceeds skip bound",
        ));
    }
    let offset = i64::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "GGUF string length overflow"))?;
    r.seek_relative(offset)?;
    Ok(())
}

fn fixed_scalar_bytes(vtype: u32) -> Option<u64> {
    match vtype {
        0 | 1 | 7 => Some(1), // u8, i8, bool
        2 | 3 => Some(2),     // u16, i16
        4 | 5 | 6 => Some(4), // u32, i32, f32
        10 | 11 | 12 => Some(8), // u64, i64, f64
        _ => None,
    }
}

fn skip_gguf_value<R: Read + Seek>(r: &mut BufReader<R>, vtype: u32, depth: u32) -> io::Result<()> {
    if depth > 8 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "GGUF nested array depth exceeded",
        ));
    }
    if let Some(sz) = fixed_scalar_bytes(vtype) {
        r.seek_relative(sz as i64)?;
        return Ok(());
    }
    match vtype {
        8 => skip_gguf_string(r),
        9 => {
            let elem_type = read_u32(r)?;
            let count = read_u64(r)?;
            if count > MAX_ARRAY_SKIP_COUNT {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "GGUF array length exceeds bound",
                ));
            }
            if let Some(sz) = fixed_scalar_bytes(elem_type) {
                let bytes = sz.checked_mul(count).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "GGUF array byte overflow")
                })?;
                r.seek_relative(i64::try_from(bytes).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "GGUF array seek overflow")
                })?)?;
            } else {
                for _ in 0..count {
                    skip_gguf_value(r, elem_type, depth + 1)?;
                }
            }
            Ok(())
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Unsupported GGUF metadata type {vtype}"),
        )),
    }
}

fn read_meta_value<R: Read + Seek>(r: &mut BufReader<R>, vtype: u32, want: bool) -> io::Result<MetaValue> {
    if !want {
        skip_gguf_value(r, vtype, 0)?;
        return Ok(MetaValue::Ignored);
    }
    match vtype {
        8 => Ok(MetaValue::String(read_gguf_string(r)?)),
        4 => Ok(MetaValue::U32(read_u32(r)?)),
        5 => {
            let v = read_u32(r)? as i32;
            Ok(MetaValue::U32(u32::try_from(v.max(0)).unwrap_or(0)))
        }
        10 => {
            let v = read_u64(r)?;
            Ok(MetaValue::U32(u32::try_from(v.min(u32::MAX as u64)).unwrap_or(u32::MAX)))
        }
        11 => {
            let v = read_u64(r)? as i64;
            Ok(MetaValue::U32(u32::try_from(v.max(0).min(u32::MAX as i64)).unwrap_or(0)))
        }
        0 => Ok(MetaValue::U32(u32::from(read_u8(r)?))),
        2 => {
            let mut b = [0u8; 2];
            r.read_exact(&mut b)?;
            Ok(MetaValue::U32(u32::from(u16::from_le_bytes(b))))
        }
        _ => {
            skip_gguf_value(r, vtype, 0)?;
            Ok(MetaValue::Ignored)
        }
    }
}

fn is_interesting_key(key: &str) -> bool {
    matches!(
        key,
        "general.architecture"
            | "general.name"
            | "general.file_type"
            | "general.type"
            | "adapter.type"
            | "split.no"
            | "split.count"
            | "tokenizer.chat_template"
    ) || key.ends_with(".block_count")
        || key.ends_with(".context_length")
        || key.ends_with(".embedding_length")
        || key.ends_with(".attention.head_count")
        || key.ends_with(".attention.head_count_kv")
        || key.ends_with(".attention.key_length")
        || key.ends_with(".attention.value_length")
        || key.ends_with(".expert_count")
        || key.ends_with(".expert_used_count")
        || key.ends_with(".pooling_type")
}

fn map_file_type(ft: u32) -> Option<&'static str> {
    Some(match ft {
        0 => "F32",
        1 => "F16",
        2 => "Q4_0",
        3 => "Q4_1",
        7 => "Q8_0",
        8 => "Q5_0",
        9 => "Q5_1",
        10 => "Q2_K",
        11 => "Q3_K_S",
        12 => "Q3_K_M",
        13 => "Q3_K_L",
        14 => "Q4_K_S",
        15 => "Q4_K_M",
        16 => "Q5_K_S",
        17 => "Q5_K_M",
        18 => "Q6_K",
        19 => "IQ2_XXS",
        20 => "IQ2_XS",
        21 => "Q2_K_S",
        22 => "IQ3_XS",
        23 => "IQ3_XXS",
        24 => "IQ1_S",
        25 => "IQ4_NL",
        26 => "IQ3_S",
        27 => "IQ3_M",
        28 => "IQ2_S",
        29 => "IQ2_M",
        30 => "IQ4_XS",
        31 => "IQ1_M",
        32 => "BF16",
        103 => "ROCMFP4",
        _ => return None,
    })
}

fn infer_quant_from_filename(name: &str) -> String {
    let upper = name.to_ascii_uppercase();
    for q in [
        "Q4_K_M", "Q4_K_S", "Q5_K_M", "Q5_K_S", "Q6_K", "Q3_K_L", "Q3_K_M", "Q3_K_S", "Q2_K_S",
        "Q2_K", "IQ4_XS", "IQ4_NL", "IQ3_XXS", "IQ3_XS", "IQ3_M", "IQ3_S", "IQ2_XXS", "IQ2_XS",
        "IQ2_M", "IQ2_S", "IQ1_M", "IQ1_S", "Q8_0", "Q5_1", "Q5_0", "Q4_1", "Q4_0", "BF16", "F16",
        "F32", "ROCMFP4", "MXFP4", "NVFP4", "FP4",
    ] {
        if upper.contains(q) {
            return q.to_owned();
        }
    }
    "unknown".to_owned()
}

pub fn detect_thinking_capability(
    chat_template: Option<&str>,
    arch: &str,
    name: Option<&str>,
) -> ThinkingCapability {
    let tpl = chat_template.unwrap_or("");
    let tpl_lower = tpl.to_ascii_lowercase();
    let supports_enable_thinking = tpl_lower.contains("enable_thinking");
    let supports_preserve_thinking = tpl_lower.contains("preserve_thinking");
    let supports_reasoning_effort = tpl_lower.contains("reasoning_effort");
    let has_channel_analysis = tpl_lower.contains("<|channel|>analysis");
    let has_think_tags = tpl_lower.contains("<think>")
        || tpl_lower.contains("</think>")
        || tpl_lower.contains("<|thought|>")
        || tpl_lower.contains("<thought>")
        || has_channel_analysis;

    let mut signals = Vec::new();
    if supports_enable_thinking {
        signals.push("enable_thinking".to_owned());
    }
    if supports_preserve_thinking {
        signals.push("preserve_thinking".to_owned());
    }
    if supports_reasoning_effort {
        signals.push("reasoning_effort".to_owned());
    }
    if tpl_lower.contains("<think>") || tpl_lower.contains("</think>") {
        signals.push("<think>".to_owned());
    } else if tpl_lower.contains("<|thought|>") || tpl_lower.contains("<thought>") {
        signals.push("<thought>".to_owned());
    }
    if has_channel_analysis {
        signals.push("<|channel|>analysis".to_owned());
    }

    if supports_enable_thinking {
        return ThinkingCapability {
            mode: "toggleable_think".to_owned(),
            recommended_reasoning_format: if has_channel_analysis { "auto" } else { "deepseek" }.to_owned(),
            supports_enable_thinking: true,
            supports_preserve_thinking,
            supports_reasoning_effort,
            supports_budget: true,
            detected_signals: signals,
        };
    }

    if supports_reasoning_effort {
        return ThinkingCapability {
            mode: "reasoning_effort".to_owned(),
            recommended_reasoning_format: "auto".to_owned(),
            supports_enable_thinking: false,
            supports_preserve_thinking,
            supports_reasoning_effort: true,
            supports_budget: false,
            detected_signals: signals,
        };
    }

    if has_think_tags {
        return ThinkingCapability {
            mode: "always_think".to_owned(),
            recommended_reasoning_format: "deepseek".to_owned(),
            supports_enable_thinking: false,
            supports_preserve_thinking,
            supports_reasoning_effort: false,
            supports_budget: true,
            detected_signals: signals,
        };
    }

    let name_lower = name.unwrap_or("").to_ascii_lowercase();
    let arch_lower = arch.to_ascii_lowercase();
    if name_lower.contains("r1")
        || name_lower.contains("qwq")
        || name_lower.contains("thinking")
        || name_lower.contains("reasoning")
        || arch_lower.contains("thinking")
    {
        signals.push("name_heuristic".to_owned());
        return ThinkingCapability {
            mode: "always_think".to_owned(),
            recommended_reasoning_format: "deepseek".to_owned(),
            supports_enable_thinking: false,
            supports_preserve_thinking: false,
            supports_reasoning_effort: false,
            supports_budget: true,
            detected_signals: signals,
        };
    }

    ThinkingCapability {
        mode: "none".to_owned(),
        recommended_reasoning_format: "none".to_owned(),
        supports_enable_thinking: false,
        supports_preserve_thinking: false,
        supports_reasoning_effort: false,
        supports_budget: false,
        detected_signals: signals,
    }
}

pub fn inspect_gguf(path: &Path) -> io::Result<GgufModelInfo> {
    let meta = std::fs::metadata(path)?;
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let lower_name = file_name.to_ascii_lowercase();
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);

    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic)?;
    if &magic != GGUF_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Not a GGUF file (bad magic)",
        ));
    }
    let version = read_u32(&mut reader)?;
    if !matches!(version, 2 | 3) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Unsupported GGUF version {version}"),
        ));
    }
    let tensor_count = read_u64(&mut reader)?;
    let kv_count = read_u64(&mut reader)?;
    if kv_count > MAX_METADATA_ENTRIES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "GGUF metadata count exceeds safety limit",
        ));
    }

    let mut info = GgufModelInfo {
        path: path.to_string_lossy().into_owned(),
        file_name: file_name.clone(),
        file_size_bytes: meta.len(),
        gguf_version: version,
        tensor_count,
        architecture: "unknown".to_owned(),
        quantization: "unknown".to_owned(),
        model_kind: "dense".to_owned(),
        ..Default::default()
    };
    let mut file_type: Option<u32> = None;
    let mut chat_template: Option<String> = None;
    let mut kv_map: Vec<(String, MetaValue)> = Vec::new();

    for _ in 0..kv_count {
        let key = read_gguf_string(&mut reader)?;
        let vtype = read_u32(&mut reader)?;
        let want = is_interesting_key(&key);
        let value = read_meta_value(&mut reader, vtype, want)?;
        if want {
            kv_map.push((key, value));
        }
    }

    for (key, value) in &kv_map {
        match (key.as_str(), value) {
            ("general.architecture", MetaValue::String(s)) => info.architecture = s.clone(),
            ("general.name", MetaValue::String(s)) => info.name = Some(s.clone()),
            ("general.file_type", MetaValue::U32(ft)) => file_type = Some(*ft),
            ("general.type", MetaValue::String(s)) => info.general_type = Some(s.clone()),
            ("adapter.type", MetaValue::String(s)) => info.adapter_type = Some(s.clone()),
            ("split.no", MetaValue::U32(n)) => info.split_no = Some(*n),
            ("split.count", MetaValue::U32(n)) => info.split_count = Some(*n),
            ("tokenizer.chat_template", MetaValue::String(s)) => chat_template = Some(s.clone()),
            _ => {}
        }
    }

    let arch_prefix = if info.architecture != "unknown" {
        format!("{}.", info.architecture)
    } else {
        String::new()
    };

    for (key, value) in kv_map {
        let MetaValue::U32(v) = value else { continue };
        let matches_arch = !arch_prefix.is_empty() && key.starts_with(&arch_prefix);
        if !matches_arch && !arch_prefix.is_empty() {
            continue;
        }
        if key.ends_with(".block_count") {
            info.block_count = Some(v);
        } else if key.ends_with(".context_length") {
            info.context_length = Some(v);
        } else if key.ends_with(".embedding_length") {
            info.embedding_length = Some(v);
        } else if key.ends_with(".attention.head_count") {
            info.head_count = Some(v);
        } else if key.ends_with(".attention.head_count_kv") {
            info.head_count_kv = Some(v);
        } else if key.ends_with(".attention.key_length") {
            info.key_length = Some(v);
        } else if key.ends_with(".attention.value_length") {
            info.value_length = Some(v);
        } else if key.ends_with(".expert_count") {
            info.expert_count = Some(v);
        } else if key.ends_with(".expert_used_count") {
            info.expert_used_count = Some(v);
        } else if key.ends_with(".pooling_type") {
            info.pooling_type = Some(v);
        }
    }

    info.quantization = file_type
        .and_then(map_file_type)
        .map(str::to_owned)
        .unwrap_or_else(|| infer_quant_from_filename(&file_name));

    let arch_lower = info.architecture.to_ascii_lowercase();
    info.is_mmproj = arch_lower == "clip" || arch_lower.contains("mmproj") || lower_name.contains("mmproj");
    info.is_adapter = !info.is_mmproj
        && (info
            .general_type
            .as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case("adapter"))
            || info
                .adapter_type
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case("lora"))
            || lower_name.contains("lora"));
    info.is_embedding = !info.is_mmproj
        && !info.is_adapter
        && (info.pooling_type.is_some()
            || lower_name.contains("embedding")
            || lower_name.contains("embed-"));
    info.is_draft = !info.is_mmproj
        && !info.is_adapter
        && !info.is_embedding
        && (lower_name.contains("draft")
            || lower_name.contains("dflash")
            || arch_lower == "dflash"
            || lower_name.contains("eagle")
            || lower_name.starts_with("mtp-")
            || lower_name.contains("mtp-draft"));

    let is_moe = info.expert_count.unwrap_or(0) > 1
        || arch_lower.contains("moe")
        || arch_lower.contains("mixtral")
        || arch_lower.contains("deepseek2")
        || arch_lower.contains("qwen3moe")
        || arch_lower.contains("qwen2moe");
    info.model_kind = if is_moe { "moe" } else { "dense" }.to_owned();
    if !info.is_mmproj && !info.is_draft && !info.is_adapter && !info.is_embedding {
        info.thinking = detect_thinking_capability(
            chat_template.as_deref(),
            &info.architecture,
            info.name.as_deref().or(Some(&file_name)),
        );
    } else {
        info.thinking = detect_thinking_capability(None, "", None);
    }

    Ok(info)
}

fn bytes_per_kv_elem(cache_type: &str) -> f64 {
    match cache_type.to_ascii_lowercase().as_str() {
        "f32" => 4.0,
        "f16" | "bf16" => 2.0,
        "q8_0" => 1.0625,
        "q4_0" | "q4_1" | "iq4_nl" => 0.5625,
        _ => 2.0,
    }
}

/// Estimates KV-cache VRAM in MiB for the given context size, parallel slots,
/// and K/V quantization types.
pub fn estimate_kv_cache_mib(
    info: &GgufModelInfo,
    ctx_size: u32,
    parallel: u32,
    cache_k: &str,
    cache_v: &str,
) -> u64 {
    let layers = u64::from(info.block_count.unwrap_or(32).max(1));
    let head_count = info.head_count.unwrap_or(32).max(1);
    let n_kv_heads = u64::from(info.head_count_kv.unwrap_or(head_count).max(1));
    let embd = info.embedding_length.unwrap_or(4096).max(64);
    let default_head_dim = (embd / head_count).max(16);
    let k_dim = u64::from(info.key_length.unwrap_or(default_head_dim).max(16));
    let v_dim = u64::from(info.value_length.unwrap_or(default_head_dim).max(16));
    let tokens = u64::from(ctx_size.max(512)).saturating_mul(u64::from(parallel.max(1)));
    let bpk = bytes_per_kv_elem(cache_k);
    let bpv = bytes_per_kv_elem(cache_v);
    let bytes = (tokens as f64)
        * (layers as f64)
        * (n_kv_heads as f64)
        * ((k_dim as f64) * bpk + (v_dim as f64) * bpv);
    (bytes / (1024.0 * 1024.0)).ceil() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write_gguf_str(buf: &mut Vec<u8>, s: &str) {
        buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
        buf.extend_from_slice(s.as_bytes());
    }

    fn write_kv_str(buf: &mut Vec<u8>, k: &str, v: &str) {
        write_gguf_str(buf, k);
        buf.extend_from_slice(&8u32.to_le_bytes());
        write_gguf_str(buf, v);
    }

    fn write_kv_u32(buf: &mut Vec<u8>, k: &str, v: u32) {
        write_gguf_str(buf, k);
        buf.extend_from_slice(&4u32.to_le_bytes());
        buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_kv_str_array(buf: &mut Vec<u8>, k: &str, vals: &[&str]) {
        write_gguf_str(buf, k);
        buf.extend_from_slice(&9u32.to_le_bytes()); // array
        buf.extend_from_slice(&8u32.to_le_bytes()); // string elems
        buf.extend_from_slice(&(vals.len() as u64).to_le_bytes());
        for s in vals {
            write_gguf_str(buf, s);
        }
    }

    fn build_synthetic_gguf(path: &Path, arch: &str, file_type: u32, extra_experts: Option<(u32, u32)>) {
        let mut buf = Vec::new();
        buf.extend_from_slice(GGUF_MAGIC);
        buf.extend_from_slice(&3u32.to_le_bytes()); // v3
        buf.extend_from_slice(&200u64.to_le_bytes()); // tensor_count
        let mut kv_count: u64 = 9;
        if extra_experts.is_some() {
            kv_count += 2;
        }
        buf.extend_from_slice(&kv_count.to_le_bytes());
        write_kv_str(&mut buf, "general.architecture", arch);
        write_kv_str(&mut buf, "general.name", "Synthetic Test Model");
        write_kv_u32(&mut buf, "general.file_type", file_type);
        write_kv_str_array(&mut buf, "tokenizer.ggml.tokens", &["<a>", "<b>", "<c>"]);
        write_kv_u32(&mut buf, &format!("{arch}.block_count"), 32);
        write_kv_u32(&mut buf, &format!("{arch}.context_length"), 131_072);
        write_kv_u32(&mut buf, &format!("{arch}.embedding_length"), 4096);
        write_kv_u32(&mut buf, &format!("{arch}.attention.head_count"), 32);
        write_kv_u32(&mut buf, &format!("{arch}.attention.head_count_kv"), 8);
        if let Some((total, used)) = extra_experts {
            write_kv_u32(&mut buf, &format!("{arch}.expert_count"), total);
            write_kv_u32(&mut buf, &format!("{arch}.expert_used_count"), used);
        }
        let mut f = File::create(path).unwrap();
        f.write_all(&buf).unwrap();
    }

    #[test]
    fn parses_dense_and_moe_gguf_v3_and_skips_tokenizer_arrays() {
        let dir = tempfile::tempdir().unwrap();
        let dense_p = dir.path().join("dense-model-Q4_K_M.gguf");
        build_synthetic_gguf(&dense_p, "llama", 15, None);
        let dense = inspect_gguf(&dense_p).unwrap();
        assert_eq!(dense.model_kind, "dense");
        assert_eq!(dense.architecture, "llama");
        assert_eq!(dense.quantization, "Q4_K_M");
        assert_eq!(dense.block_count, Some(32));
        assert_eq!(dense.context_length, Some(131_072));
        assert_eq!(dense.head_count_kv, Some(8));
        assert_eq!(dense.expert_count, None);

        let moe_p = dir.path().join("moe-model-Q4_K_S.gguf");
        build_synthetic_gguf(&moe_p, "qwen3moe", 14, Some((128, 8)));
        let moe = inspect_gguf(&moe_p).unwrap();
        assert_eq!(moe.model_kind, "moe");
        assert_eq!(moe.quantization, "Q4_K_S");
        assert_eq!(moe.expert_count, Some(128));
        assert_eq!(moe.expert_used_count, Some(8));
        assert!(!moe.is_mmproj && !moe.is_draft);
    }

    #[test]
    fn kv_cache_estimate_scales_with_quant_and_context() {
        let info = GgufModelInfo {
            block_count: Some(32),
            embedding_length: Some(4096),
            head_count: Some(32),
            head_count_kv: Some(8),
            ..Default::default()
        };
        let f16 = estimate_kv_cache_mib(&info, 32_768, 1, "f16", "f16");
        let q8 = estimate_kv_cache_mib(&info, 32_768, 1, "q8_0", "q8_0");
        let q4 = estimate_kv_cache_mib(&info, 32_768, 1, "q4_0", "q4_0");
        assert!(q8 < f16 && q4 < q8, "expected q4 ({q4}) < q8 ({q8}) < f16 ({f16})");
        assert_eq!(f16, 4096); // 32768 * 32 * 8 * (128*2 + 128*2) / 1MiB == 4096
    }

    #[test]
    fn detects_all_four_thinking_modes_from_chat_template() {
        let toggle = detect_thinking_capability(
            Some("{% if enable_thinking is defined and enable_thinking %}<think>{% endif %}{% if preserve_thinking %}keep{% endif %}"),
            "qwen3",
            Some("Qwen3-30B"),
        );
        assert_eq!(toggle.mode, "toggleable_think");
        assert_eq!(toggle.recommended_reasoning_format, "deepseek");
        assert!(toggle.supports_enable_thinking);
        assert!(toggle.supports_preserve_thinking);
        assert!(toggle.supports_budget);

        let always = detect_thinking_capability(
            Some("{{ bos_token }}{% for m in messages %}<think>\n{% endfor %}"),
            "qwen2",
            Some("DeepSeek-R1-Distill"),
        );
        assert_eq!(always.mode, "always_think");
        assert_eq!(always.recommended_reasoning_format, "deepseek");
        assert!(!always.supports_enable_thinking);
        assert!(always.supports_budget);

        let effort = detect_thinking_capability(
            Some("{% set reasoning_effort = reasoning_effort | default('medium') %}{{ reasoning_effort }}"),
            "gptoss",
            Some("GPT-OSS-20B"),
        );
        assert_eq!(effort.mode, "reasoning_effort");
        assert_eq!(effort.recommended_reasoning_format, "auto");
        assert!(effort.supports_reasoning_effort);
        assert!(!effort.supports_budget);

        let plain = detect_thinking_capability(
            Some("<|begin_of_text|><|start_header_id|>user<|end_header_id|>"),
            "llama",
            Some("Llama-3.1-8B-Instruct"),
        );
        assert_eq!(plain.mode, "none");
        assert_eq!(plain.recommended_reasoning_format, "none");
        assert!(!plain.supports_budget);
    }

    #[test]
    fn classifies_adapters_embeddings_mtp_drafts_dflash_and_rocmfp4() {
        let dir = tempfile::tempdir().unwrap();

        // LoRA adapter via metadata
        let lora_p = dir.path().join("adapter-v2.gguf");
        {
            let mut buf = Vec::new();
            buf.extend_from_slice(GGUF_MAGIC);
            buf.extend_from_slice(&3u32.to_le_bytes());
            buf.extend_from_slice(&10u64.to_le_bytes());
            buf.extend_from_slice(&3u64.to_le_bytes());
            write_kv_str(&mut buf, "general.architecture", "qwen3");
            write_kv_str(&mut buf, "general.type", "adapter");
            write_kv_str(&mut buf, "adapter.type", "lora");
            std::fs::write(&lora_p, buf).unwrap();
        }
        let lora = inspect_gguf(&lora_p).unwrap();
        assert!(lora.is_adapter);
        assert!(!lora.is_embedding && !lora.is_draft);

        // Embedding model via pooling_type even if chat_template mentions <think>
        let embed_p = dir.path().join("custom-search-Q8_0.gguf");
        {
            let mut buf = Vec::new();
            buf.extend_from_slice(GGUF_MAGIC);
            buf.extend_from_slice(&3u32.to_le_bytes());
            buf.extend_from_slice(&10u64.to_le_bytes());
            buf.extend_from_slice(&3u64.to_le_bytes());
            write_kv_str(&mut buf, "general.architecture", "qwen3");
            write_kv_u32(&mut buf, "qwen3.pooling_type", 3);
            write_kv_str(&mut buf, "tokenizer.chat_template", "{% if enable_thinking %}<think>{% endif %}");
            std::fs::write(&embed_p, buf).unwrap();
        }
        let embed = inspect_gguf(&embed_p).unwrap();
        assert!(embed.is_embedding);
        assert_eq!(embed.pooling_type, Some(3));
        assert_eq!(embed.thinking.mode, "none");

        // MTP draft (starts with mtp-) vs full model containing -MTP-
        let mtp_draft_p = dir.path().join("mtp-Example-35B-A3B-Q8_0.gguf");
        build_synthetic_gguf(&mtp_draft_p, "qwen4exp", 7, None);
        assert!(inspect_gguf(&mtp_draft_p).unwrap().is_draft);

        let full_mtp_p = dir.path().join("Example-27B-v2-MTP-IQ4_NL.gguf");
        build_synthetic_gguf(&full_mtp_p, "qwen35", 25, None);
        let full_mtp = inspect_gguf(&full_mtp_p).unwrap();
        assert!(!full_mtp.is_draft && !full_mtp.is_adapter && !full_mtp.is_embedding);

        // dflash architecture flagged as draft even without dflash in filename
        let dflash_p = dir.path().join("helper-Q8_0.gguf");
        build_synthetic_gguf(&dflash_p, "dflash", 7, None);
        assert!(inspect_gguf(&dflash_p).unwrap().is_draft);

        // ROCmFP4 file_type 103 and filename fallback
        let rocm_p = dir.path().join("Example-27B-ROCmFP4-FAST.gguf");
        build_synthetic_gguf(&rocm_p, "qwen35", 103, None);
        assert_eq!(inspect_gguf(&rocm_p).unwrap().quantization, "ROCMFP4");
        let rocm_fallback_p = dir.path().join("Model-ROCmFP4-FAST.gguf");
        build_synthetic_gguf(&rocm_fallback_p, "qwen35", 999, None);
        assert_eq!(inspect_gguf(&rocm_fallback_p).unwrap().quantization, "ROCMFP4");
    }

    #[test]
    fn fast_seek_relative_skips_large_string_array_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("big-vocab-Q4_K_M.gguf");
        let mut buf = Vec::new();
        buf.extend_from_slice(GGUF_MAGIC);
        buf.extend_from_slice(&3u32.to_le_bytes());
        buf.extend_from_slice(&1u64.to_le_bytes());
        buf.extend_from_slice(&3u64.to_le_bytes());
        write_kv_str(&mut buf, "general.architecture", "llama");
        let tokens: Vec<String> = (0..25_000).map(|i| format!("tok_{i}")).collect();
        let refs: Vec<&str> = tokens.iter().map(String::as_str).collect();
        write_kv_str_array(&mut buf, "tokenizer.ggml.tokens", &refs);
        write_kv_u32(&mut buf, "llama.block_count", 48);
        std::fs::write(&p, buf).unwrap();

        let info = inspect_gguf(&p).unwrap();
        assert_eq!(info.architecture, "llama");
        assert_eq!(info.block_count, Some(48));
    }
}
