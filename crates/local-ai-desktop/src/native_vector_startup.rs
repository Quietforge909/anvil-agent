//! Explicit desktop-lifetime vector service and genuine owned CPU-provider join.
//! No model chat, GPU allocation or legacy-resource migration is implicit here.
use crate::native_runtime_profile::NativeSupportingEvidence;
use base64::Engine;
use local_ai_core::Sha256Digest;
use local_ai_host::{
    filesystem::{Root, file_state},
    private_fs,
};
use local_ai_tools::native_vector_index::{
    CpuEmbeddingLoadReceipt, CpuEmbeddingTransport as ProviderEmbeddingTransport,
    EmbeddingTransportReply, EvidencePin, IndexLimits, NativeVectorService,
    ProviderGenerationAuthority, ProviderSelection, ServiceConfig,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{self, Read},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock, Weak},
    time::{Duration, Instant},
};

const RUNTIME_SHA: &str = "97148cf3b633da3bf263596af951947c97d4d66b83708637bafa87c3a4998428";
const ALIAS: &str = "r196-cpu-source-embedding";
#[cfg(windows)]
#[path="native_vector_windows.rs"]
mod windows;
fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CpuEmbeddingWslTransport {
    pub version: u16,
    pub distro: String,
    pub linux_user: String,
    pub wsl: NativeSupportingEvidence,
    pub python: String,
    pub python_sha256: Sha256Digest,
    pub adapter: NativeSupportingEvidence,
    pub adapter_linux_path: String,
    pub configuration: NativeSupportingEvidence,
    pub configuration_linux_path: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CpuEmbeddingTransport {
    Wsl(CpuEmbeddingWslTransport),
    #[cfg(windows)]
    Windows(windows::WindowsCpuTransport),
}
impl CpuEmbeddingTransport {
    fn expected_endpoint(&self)->SocketAddr {match self {Self::Wsl(_)=>"127.0.0.1:18999".parse().unwrap(),#[cfg(windows)] Self::Windows(t)=>t.endpoint()}}
    fn validate(&self)->io::Result<()> {match self {Self::Wsl(t)=>t.validate(),#[cfg(windows)] Self::Windows(t)=>t.validate()}}
    fn call(&self,action:&str)->io::Result<Value> {match self {Self::Wsl(t)=>t.call(action),#[cfg(windows)] Self::Windows(t)=>t.call_request(&json!({"action":action}))}}
    fn call_request(&self,request:&Value,inference:bool)->io::Result<Value> {match self {Self::Wsl(t)=>t.call_request(request,inference),#[cfg(windows)] Self::Windows(t)=>t.call_request(request)}}
    fn configuration_sha256(&self)->io::Result<Sha256Digest> {match self {Self::Wsl(t)=>Ok(t.configuration.sha256),#[cfg(windows)] Self::Windows(t)=>t.identity()}}
    fn runtime_sha256(&self)->io::Result<Sha256Digest> {match self {Self::Wsl(_)=>RUNTIME_SHA.parse().map_err(invalid),#[cfg(windows)] Self::Windows(t)=>Ok(t.runtime.sha256)}}
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeVectorStartupConfig {
    pub version: u16,
    pub index_root: PathBuf,
    pub address: SocketAddr,
    pub credential: NativeSupportingEvidence,
    pub transport: CpuEmbeddingTransport,
    pub start_if_absent: bool,
    pub startup_wait_ms: u64,
}
pub(crate) struct NativeVectorOwner {
    _service: NativeVectorService,
}
type Owners = BTreeMap<(PathBuf, Sha256Digest), Weak<NativeVectorOwner>>;
static OWNERS: OnceLock<Mutex<Owners>> = OnceLock::new();

fn shared_owner(
    key: (PathBuf, Sha256Digest),
    create: impl FnOnce() -> io::Result<NativeVectorOwner>,
) -> io::Result<Arc<NativeVectorOwner>> {
    let mut owners = OWNERS
        .get_or_init(|| Mutex::new(BTreeMap::new()))
        .lock()
        .map_err(|_| invalid("Native vector owner registry unavailable"))?;
    owners.retain(|_, owner| owner.strong_count() > 0);
    if owners
        .keys()
        .any(|existing| existing.0 == key.0 && existing.1 != key.1)
    {
        return Err(invalid(
            "Derived vector root already belongs to a different live configuration",
        ));
    }
    if let Some(owner) = owners.get(&key).and_then(Weak::upgrade) {
        return Ok(owner);
    }
    if owners.len() >= 64 {
        return Err(invalid("Native vector lifetime registry capacity"));
    }
    let owner = Arc::new(create()?);
    owners.insert(key, Arc::downgrade(&owner));
    Ok(owner)
}

fn pinned(pin: &NativeSupportingEvidence, private: bool, max: u64) -> io::Result<Vec<u8>> {
    if !pin.path.is_absolute() || !local_ai_host::is_canonical_path(&pin.path)? {
        return Err(invalid(
            "Native vector input requires canonical pinned custody",
        ));
    }
    let root = Root::open(
        pin.path
            .parent()
            .ok_or_else(|| invalid("Missing vector pin parent"))?,
    )?;
    let (mut file, before) = root
        .open_read(
            pin.path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| invalid("Invalid vector pin name"))?,
        )
        .map_err(invalid)?;
    if before.links < 1
        || (private && before.links != 1)
        || before.size <= 0
        || before.size as u64 > max
        || (private && !private_fs::is_owner_private(&pin.path)?)
    {
        return Err(invalid("Native vector input custody/bound changed"));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(max + 1)
        .read_to_end(&mut bytes)?;
    if file_state(&file)? != before || Sha256Digest::hash(&bytes) != pin.sha256 {
        return Err(invalid("Native vector input changed"));
    }
    Ok(bytes)
}
impl CpuEmbeddingWslTransport {
    fn validate(&self) -> io::Result<()> {
        let name = |s: &str| {
            !s.is_empty()
                && s.len() <= 128
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_. ".contains(&c))
        };
        let path = |s: &str| {
            s.starts_with('/')
                && s.len() <= 4096
                && !s.chars().any(char::is_control)
                && !s.split('/').any(|part| matches!(part, "." | ".."))
        };
        if self.version != 1
            || !name(&self.distro)
            || !name(&self.linux_user)
            || ![
                &self.python,
                &self.adapter_linux_path,
                &self.configuration_linux_path,
            ]
            .iter()
            .all(|s| path(s))
            || !self
                .wsl
                .path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case("wsl.exe"))
        {
            return Err(invalid("Select exact CPU embedding WSL transport"));
        }
        pinned(&self.wsl, false, 256 * 1024 * 1024)?;
        pinned(&self.adapter, true, 1024 * 1024)?;
        let config: Value =
            serde_json::from_slice(&pinned(&self.configuration, true, 1024 * 1024)?)?;
        if config["version"] != 1
            || config["kind"] != "cpu_embedding"
            || config["artifact"]["sha256"] != local_ai_tools::source_discovery::EMBEDDING_SHA256
            || config["runtime"]["sha256"] != RUNTIME_SHA
        {
            return Err(invalid("Retained accepted CPU embedding profile required"));
        }
        Ok(())
    }
    fn arguments(&self) -> Vec<String> {
        vec![
            "--distribution".into(),
            self.distro.clone(),
            "--user".into(),
            self.linux_user.clone(),
            "--exec".into(),
            self.python.clone(),
            "-I".into(),
            "-B".into(),
            self.adapter_linux_path.clone(),
            "--config".into(),
            self.configuration_linux_path.clone(),
            "--config-sha256".into(),
            self.configuration.sha256.to_string(),
            "--adapter-sha256".into(),
            self.adapter.sha256.to_string(),
            "--python-sha256".into(),
            self.python_sha256.to_string(),
            "--cpu-embedding".into(),
        ]
    }
    fn call(&self, action: &str) -> io::Result<Value> {
        if !matches!(action, "observe" | "start") {
            return Err(invalid("Unknown CPU embedding operation"));
        }
        self.call_request(
            &json!({"version":1,"action":action,"operation_id":uuid::Uuid::now_v7().to_string()}),
            false,
        )
    }
    fn call_request(&self, request: &Value, inference: bool) -> io::Result<Value> {
        self.validate()?;
        let payload = serde_json::to_vec(request)?;
        if payload.len() > 16 * 1024 * 1024 {
            return Err(invalid("CPU embedding transport input bound"));
        }
        let environment = ["SystemRoot", "WINDIR", "PATH", "TEMP", "TMP", "USERPROFILE"]
            .into_iter()
            .filter_map(|name| {
                std::env::var(name)
                    .ok()
                    .map(|value| (name.into(), value.into()))
            })
            .collect();
        let spec = local_ai_isolation::BoundedCommandSpec {
            program: self.wsl.path.clone(),
            arguments: self.arguments().into_iter().map(Into::into).collect(),
            environment,
            current_directory: self
                .configuration
                .path
                .parent()
                .ok_or_else(|| invalid("Missing CPU profile parent"))?
                .into(),
            timeout: Duration::from_secs(if inference { 95 } else { 20 }),
            terminate_grace: Duration::from_secs(2),
            readiness_timeout: Duration::from_secs(1),
            readiness_prefix: None,
            max_stdout_bytes: if inference {
                4 * 1024 * 1024
            } else {
                1024 * 1024
            },
            max_stderr_bytes: 16 * 1024,
        };
        let mut child = local_ai_isolation::BoundedChild::spawn(&spec).map_err(invalid)?;
        child.release(&payload).map_err(invalid)?;
        let result = child.wait(&mut || false).map_err(invalid)?;
        if !result.passed() || result.stdout.truncated {
            return Err(invalid(
                "CPU embedding ownership observation failed; no healthy-port adoption",
            ));
        }
        serde_json::from_slice(&result.stdout.retained_bytes()).map_err(invalid)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmbeddingReply {
    state: String,
    request_sha256: Sha256Digest,
    generation: CpuEmbeddingLoadReceipt,
    status: u16,
    body_base64: String,
}
impl ProviderEmbeddingTransport for CpuEmbeddingTransport {
    fn exchange(
        &self,
        expected: &CpuEmbeddingLoadReceipt,
        request: &[u8],
    ) -> Result<EmbeddingTransportReply, String> {
        if request.len() > 8 * 1024 * 1024 {
            return Err("CPU embedding input byte bound".into());
        }
        let response=self.call_request(&json!({"version":1,"action":"embeddings","operation_id":uuid::Uuid::now_v7().to_string(),"expected":expected,"request_sha256":Sha256Digest::hash(request),"payload_base64":base64::engine::general_purpose::STANDARD.encode(request)}),true).map_err(|error|error.to_string())?;
        let response: EmbeddingReply =
            serde_json::from_value(response).map_err(|error| error.to_string())?;
        if response.state != "embedding_response" || response.body_base64.len() > 3 * 1024 * 1024 {
            return Err("CPU embedding transport response bound/type".into());
        }
        let body = base64::engine::general_purpose::STANDARD
            .decode(response.body_base64)
            .map_err(|error| error.to_string())?;
        if body.len() > 2 * 1024 * 1024 {
            return Err("CPU embedding response bound".into());
        }
        Ok(EmbeddingTransportReply {
            request_sha256: response.request_sha256,
            generation: response.generation,
            status: response.status,
            body,
        })
    }
}

#[derive(Clone)]
struct GenerationAuthority {
    transport: CpuEmbeddingTransport,
}
impl ProviderGenerationAuthority for GenerationAuthority {
    fn verify_current(&self, expected: &CpuEmbeddingLoadReceipt) -> Result<(), String> {
        let observed = self
            .transport
            .call("observe")
            .map_err(|error| error.to_string())?;
        let actual =
            verified_generation(&observed, &self.transport).map_err(|error| error.to_string())?;
        if &actual != expected {
            return Err(
                "CPU embedding provider generation changed; re-open selected native service".into(),
            );
        }
        Ok(())
    }
}
fn verified_generation(
    observed: &Value,
    transport: &CpuEmbeddingTransport,
) -> io::Result<CpuEmbeddingLoadReceipt> {
    if observed["state"] != "running"
        || observed["generation"]["version"] != 1
        || observed["generation"]["configuration_sha256"] != json!(transport.configuration_sha256()?)
    {
        return Err(invalid("CPU embedding has no current owned load proof"));
    }
    let receipt: CpuEmbeddingLoadReceipt =
        serde_json::from_value(observed["generation"]["receipt"].clone())?;
    if receipt.version != 1
        || receipt.locality != "local_cpu"
        || receipt.artifact_sha256.to_string() != local_ai_tools::source_discovery::EMBEDDING_SHA256
        || receipt.runtime_sha256 != transport.runtime_sha256()?
        || receipt.endpoint != transport.expected_endpoint()
        || receipt.dimensions != 1024
        || receipt.pooling != "last"
        || receipt.gpu_layers != 0
        || receipt.process_id == 0
        || receipt.process_start_identity.is_empty()
        || receipt.model_alias != ALIAS
    {
        return Err(invalid(
            "CPU embedding current proof differs from accepted profile",
        ));
    }
    Ok(receipt)
}
fn retained_field(root: &Root, observed: &Value, key: &str) -> io::Result<EvidencePin> {
    let encoded = observed["raw_evidence"][key]
        .as_str()
        .ok_or_else(|| invalid("Original adapter-issued CPU evidence absent"))?;
    if encoded.len() > 512 * 1024 {
        return Err(invalid("CPU evidence size bound"));
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(invalid)?;
    if serde_json::from_slice::<Value>(&bytes)? != observed["generation"][key] {
        return Err(invalid(
            "Original CPU evidence bytes disagree with observed fields",
        ));
    }
    let sha256 = Sha256Digest::hash(&bytes);
    let name = format!("{key}-{sha256}.json");
    let path = root.path().join(&name);
    if path.exists() {
        pinned(
            &NativeSupportingEvidence {
                path: path.clone(),
                sha256,
            },
            true,
            1024 * 1024,
        )?;
    } else {
        crate::private_state::atomic_new(root, &name, &bytes)?;
    }
    Ok(EvidencePin { path, sha256 })
}

pub(crate) fn prepare(
    pin: &NativeSupportingEvidence,
    endpoint: &local_ai_tools::vector_connector::VectorEndpoint,
    credential_path: Option<&Path>,
    platform_root: &Path,
) -> io::Result<Arc<NativeVectorOwner>> {
    let mut config: NativeVectorStartupConfig =
        serde_json::from_slice(&pinned(pin, true, 1024 * 1024)?)?;
    // Embedding execution is a UI-host choice shared by every chat/model.
    // Keep the same index, credential and retrieval contracts across profiles.
    #[cfg(windows)]
    {
        let host_provider=platform_root.join("native-vector-provider/windows.json");
        if host_provider.try_exists()? {
            let raw=std::fs::read(&host_provider)?;
            if raw.len()>65536{return Err(invalid("Windows CPU provider configuration is too large"));}
            let selected:windows::WindowsCpuTransport=serde_json::from_slice(&raw)?;
            config.index_root=config.index_root.join(format!("windows-{}",&selected.runtime.sha256.to_string()[..16]));
            config.transport=CpuEmbeddingTransport::Windows(selected);
        }
    }
    if config.version != 1
        || !config.address.ip().is_loopback()
        || config.address.port() == 0
        || config.startup_wait_ms == 0
        || config.startup_wait_ms > 120_000
        || !config.index_root.is_absolute()
        || !config.index_root.starts_with(platform_root)
        || endpoint
            != &(local_ai_tools::vector_connector::VectorEndpoint::LoopbackHttp {
                address: config.address,
            })
        || credential_path != Some(config.credential.path.as_path())
    {
        return Err(invalid(
            "Native vector config must match explicitly selected desktop resources",
        ));
    }
    let parent = config
        .index_root
        .parent()
        .ok_or_else(|| invalid("Missing derived vector parent"))?;
    if !local_ai_host::is_canonical_path(parent)?
        || parent.join(
            config
                .index_root
                .file_name()
                .ok_or_else(|| invalid("Missing derived vector name"))?,
        ) != config.index_root
    {
        return Err(invalid(
            "Derived vector root must use canonical host custody",
        ));
    }
    let credential = String::from_utf8(pinned(&config.credential, true, 4096)?).map_err(invalid)?;
    config.transport.validate()?;
    // Multiple coordinator factories/comparisons in this desktop share one
    // service; other backend processes retain the index's OS lock boundary.
    let owner_key = (config.index_root.clone(), Sha256Digest::hash(&serde_json::to_vec(&config)?));
    shared_owner(owner_key, move || {
        let mut observed = config.transport.call("observe")?;
        if config.start_if_absent
            && observed["definitive"] == true
            && matches!(observed["state"].as_str(), Some("absent" | "failed"))
        {
            observed = config.transport.call("start")?;
        }
        let deadline = Instant::now() + Duration::from_millis(config.startup_wait_ms);
        while observed["state"] == "starting" && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(250));
            observed = config.transport.call("observe")?;
        }
        let expected = verified_generation(&observed, &config.transport)?;
        let evidence_path = platform_root.join("native-vector-provider-evidence");
        if !evidence_path.exists() {
            private_fs::create_directory(&evidence_path)?;
        }
        if !private_fs::is_owner_private(&evidence_path)? {
            return Err(invalid("CPU provider evidence custody changed"));
        }
        let evidence = Root::open(&evidence_path)?;
        let raw = serde_json::to_vec(&observed)?;
        let sha = Sha256Digest::hash(&raw);
        let name = format!("observation-{sha}.json");
        if !evidence.path().join(&name).exists() {
            crate::private_state::atomic_new(&evidence, &name, &raw)?;
        }
        let provider = ProviderSelection {
            version: 1,
            artifact_registration: retained_field(&evidence, &observed, "artifact_registration")?,
            runtime_registration: retained_field(&evidence, &observed, "runtime_registration")?,
            load_receipt: retained_field(&evidence, &observed, "receipt")?,
            expected,
        };
        let transport = Arc::new(config.transport.clone());
        let authority = Arc::new(GenerationAuthority {
            transport: config.transport,
        });
        authority
            .verify_current(&provider.expected)
            .map_err(invalid)?;
        let service = NativeVectorService::start(ServiceConfig {
            root: config.index_root,
            address: config.address,
            credential: credential.into(),
            provider,
            authority,
            transport,
            limits: IndexLimits::default(),
        })
        .map_err(invalid)?;
        Ok(NativeVectorOwner { _service: service })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    struct NoInferenceInComponent;
    impl ProviderGenerationAuthority for NoInferenceInComponent {
        fn verify_current(&self, _: &CpuEmbeddingLoadReceipt) -> Result<(), String> {
            Err("Component fixture never permits inference".into())
        }
    }
    impl ProviderEmbeddingTransport for NoInferenceInComponent {
        fn exchange(
            &self,
            _: &CpuEmbeddingLoadReceipt,
            _: &[u8],
        ) -> Result<EmbeddingTransportReply, String> {
            Err("Component fixture forbids embedding transport".into())
        }
    }
    fn private_root(parent: &Path) -> PathBuf {
        let path = parent.join("private");
        private_fs::create_directory(&path).unwrap();
        path.canonicalize().unwrap()
    }
    #[cfg(windows)]
    #[test]
    fn windows_provider_proof_uses_explicit_loopback_endpoint_and_preserves_legacy_default() {
        let raw=json!({"version":1,"kind":"windows_cpu_embedding","runtime":{"path":"C:/runtime.exe","sha256":RUNTIME_SHA},"model":"C:/embedding.gguf","model_bytes":639150592,"model_sha256":local_ai_tools::source_discovery::EMBEDDING_SHA256,"log":"C:/provider.log"});
        let original:windows::WindowsCpuTransport=serde_json::from_value(raw.clone()).unwrap();
        assert_eq!(original.endpoint(),"127.0.0.1:18999".parse().unwrap());
        assert!(serde_json::to_value(&original).unwrap().get("endpoint").is_none());
        let mut custom=raw;custom["endpoint"]=json!("127.0.0.1:19199");
        let selected=CpuEmbeddingTransport::Windows(serde_json::from_value(custom).unwrap());
        let receipt=CpuEmbeddingLoadReceipt{version:1,locality:"local_cpu".into(),artifact_sha256:local_ai_tools::source_discovery::EMBEDDING_SHA256.parse().unwrap(),runtime_sha256:RUNTIME_SHA.parse().unwrap(),endpoint:"127.0.0.1:19199".parse().unwrap(),dimensions:1024,pooling:"last".into(),gpu_layers:0,process_id:123,process_start_identity:"synthetic-proof-no-service".into(),model_alias:ALIAS.into()};
        let mut observed=json!({"state":"running","generation":{"version":1,"configuration_sha256":selected.configuration_sha256().unwrap(),"receipt":receipt}});
        assert!(verified_generation(&observed,&selected).is_ok());
        observed["generation"]["receipt"]["endpoint"]=json!("127.0.0.1:18999");
        assert!(verified_generation(&observed,&selected).is_err());
    }
    fn fixture_provider(root: &Path) -> ProviderSelection {
        let expected = CpuEmbeddingLoadReceipt {
            version: 1,
            locality: "local_cpu".into(),
            artifact_sha256: local_ai_tools::source_discovery::EMBEDDING_SHA256
                .parse()
                .unwrap(),
            runtime_sha256: RUNTIME_SHA.parse().unwrap(),
            endpoint: "127.0.0.1:18999".parse().unwrap(),
            dimensions: 1024,
            pooling: "last".into(),
            gpu_layers: 0,
            process_id: 123,
            process_start_identity: "component-only-not-a-real-process".into(),
            model_alias: ALIAS.into(),
        };
        let pin = |name: &str, value: Value| {
            let bytes = serde_json::to_vec(&value).unwrap();
            let directory = Root::open(root).unwrap();
            crate::private_state::atomic_new(&directory, name, &bytes).unwrap();
            EvidencePin {
                path: root.join(name),
                sha256: Sha256Digest::hash(&bytes),
            }
        };
        ProviderSelection {
            version: 1,
            artifact_registration: pin(
                "artifact.json",
                json!({"artifact_sha256":expected.artifact_sha256}),
            ),
            runtime_registration: pin(
                "runtime.json",
                json!({"program_sha256":expected.runtime_sha256}),
            ),
            load_receipt: pin("load.json", json!(expected)),
            expected,
        }
    }
    #[test]
    fn repeated_factory_preparations_share_one_service_and_final_drop_reopens_store() {
        let temp = tempfile::tempdir().unwrap();
        let root = private_root(temp.path());
        let provider = fixture_provider(&root);
        let index = root.join("index");
        let key = (
            index.clone(),
            Sha256Digest::hash(b"component stable startup profile"),
        );
        let create = || {
            Ok(NativeVectorOwner {
                _service: NativeVectorService::start(ServiceConfig {
                    root: index.clone(),
                    address: "127.0.0.1:0".parse().unwrap(),
                    credential: "component-token".to_owned().into(),
                    provider: provider.clone(),
                    authority: Arc::new(NoInferenceInComponent),
                    transport: Arc::new(NoInferenceInComponent),
                    limits: IndexLimits::default(),
                })
                .map_err(invalid)?,
            })
        };
        let first = shared_owner(key.clone(), create).unwrap();
        let second = shared_owner(key.clone(), || {
            panic!("Second factory must not bind/index/start CPU again")
        })
        .unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        let different = (index.clone(), Sha256Digest::hash(b"different profile"));
        assert!(
            shared_owner(different, || panic!(
                "Different live config must fail before effects"
            ))
            .is_err()
        );
        let weak = Arc::downgrade(&first);
        drop(first);
        assert!(weak.upgrade().is_some());
        drop(second);
        assert!(weak.upgrade().is_none());
        let reopened = shared_owner(key, create).unwrap();
        drop(reopened);
    }
    #[test]
    fn adapter_original_evidence_bytes_are_retained_and_mismatched_fields_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let root = private_root(temp.path());
        let directory = Root::open(&root).unwrap();
        let bytes = b"{ \"artifact_sha256\" : \"component-only\" }\n";
        let observed = json!({"generation":{"artifact_registration":{"artifact_sha256":"component-only"}},"raw_evidence":{"artifact_registration":base64::engine::general_purpose::STANDARD.encode(bytes)}});
        let retained = retained_field(&directory, &observed, "artifact_registration").unwrap();
        assert_eq!(std::fs::read(retained.path).unwrap(), bytes);
        let mut wrong = observed;
        wrong["generation"]["artifact_registration"]["artifact_sha256"] = json!("changed");
        assert!(retained_field(&directory, &wrong, "artifact_registration").is_err());
    }
}
