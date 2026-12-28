use super::OwnerApi;
use local_ai_core::{CredentialId, Sha256Digest};
use local_ai_vault::{
    CredentialMaterial, CredentialStatus, CredentialVault, SecretValue,
    SystemKeyringMasterKeyProvider,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Read;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

const PROVIDER: &str = "openrouter";
const VAULT_FILE: &str = "provider-keys.sqlite3";
static VAULT_ACCESS: Mutex<()> = Mutex::new(());
const TEST_MODELS: [&str; 3] = [
    "openai/gpt-6.2-sol",
    "anthropic/claude-sonnet-5",
    "deepseek/deepseek-v4.1-flash-1017",
];

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Add { name: String, key: String },
    Remove { id: CredentialId },
    Check { id: CredentialId, concurrent: bool },
}

impl OwnerApi {
    pub(in crate::service) fn provider_keys(&self, method: &str, body: &[u8]) -> (u16, Value) {
        if method == "GET" {
            return self.provider_key_list().map_or_else(vault_unavailable, |list| (200, list));
        }
        if method != "POST" {
            return (405, json!({"error":"Use GET or POST"}));
        }
        let Ok(action) = serde_json::from_slice::<Request>(body) else {
            return (422, json!({"error":"Choose an API key action"}));
        };
        let now = crate::native_activity::observed_now_ms();
        match action {
            Request::Check { id, concurrent } => {
                let material = (|| -> Result<SecretValue, Box<dyn std::error::Error>> {
                    let mut vault = self.open_provider_key_vault()?;
                    let handle = vault.issue_handle(id, PROVIDER, "connection_check", now, now + 60_000, 1)?;
                    Ok(vault.resolve_field(handle.handle_id, PROVIDER, "connection_check", "api_key", now)?)
                })();
                let Ok(material) = material else {
                    return (404, json!({"error":"The saved OpenRouter key is unavailable"}));
                };
                let Ok(key) = std::str::from_utf8(material.expose()) else {
                    return (422, json!({"error":"Invalid OpenRouter credential"}));
                };
                let results = if concurrent {
                    thread::scope(|scope| {
                        let handles = TEST_MODELS.map(|model| scope.spawn(move || check_model(model, key)));
                        handles.into_iter().zip(TEST_MODELS).map(|(handle, model)| {
                            handle.join().unwrap_or_else(|_| json!({"model":model,"passed":false}))
                        }).collect::<Vec<_>>()
                    })
                } else {
                    TEST_MODELS.into_iter().map(|model| check_model(model, key)).collect()
                };
                return (200, json!({"results":results}));
            }
            Request::Add { name, key } => {
                let secret = SecretValue::new(key.into_bytes());
                let name = name.trim();
                let Ok(secret) = secret else {
                    return (422, json!({"error":"Enter an OpenRouter API key"}));
                };
                if name.is_empty() || name.len() > 80 || name.chars().any(char::is_control)
                    || !secret.expose().starts_with(b"sk-or-")
                    || secret.expose().iter().any(|byte| !byte.is_ascii_graphic())
                {
                    return (422, json!({"error":"Enter a name and a valid OpenRouter API key"}));
                }
                let saved = (|| -> Result<(), Box<dyn std::error::Error>> {
                    let material = CredentialMaterial::new(BTreeMap::from([("api_key".into(), secret)]))?;
                    self.open_provider_key_vault()?.put(PROVIDER, name, &material, now)?;
                    Ok(())
                })();
                if let Err(error) = saved {
                    return vault_unavailable(error);
                }
            }
            Request::Remove { id } => {
                if !self.control_root.join(VAULT_FILE).exists() {
                    return (404, json!({"error":"API key is no longer saved"}));
                }
                let mut vault = match self.open_provider_key_vault() {
                    Ok(vault) => vault,
                    Err(error) => return vault_unavailable(error),
                };
                let records = match vault.list() {
                    Ok(records) => records,
                    Err(error) => return vault_unavailable(error),
                };
                let Some(record) = records.iter().find(|record| record.credential_id == id
                    && record.service == PROVIDER && record.status == CredentialStatus::Active)
                else {
                    return (404, json!({"error":"API key is no longer saved"}));
                };
                if let Err(error) = vault.revoke(id, record.version, now) {
                    return vault_unavailable(error);
                }
            }
        }
        self.provider_key_list().map_or_else(vault_unavailable, |list| (200, list))
    }

    fn provider_key_list(&self) -> Result<Value, Box<dyn std::error::Error>> {
        if !self.control_root.join(VAULT_FILE).exists() {
            return Ok(json!({"keys":[]}));
        }
        let keys: Vec<_> = self.open_provider_key_vault()?.list()?.into_iter()
            .filter(|record| record.service == PROVIDER && record.status == CredentialStatus::Active)
            .map(|record| json!({"id":record.credential_id,"name":record.purpose,"provider":record.service}))
            .collect();
        Ok(json!({"keys":keys}))
    }

    fn open_provider_key_vault(&self) -> Result<CredentialVault, Box<dyn std::error::Error>> {
        let _guard = VAULT_ACCESS.lock().map_err(|_| "API key vault lock unavailable")?;
        let path = self.control_root.join(VAULT_FILE);
        let exists = path.try_exists()?;
        let identity = Sha256Digest::hash(format!("local-ai-provider-keys:{}", path.display()).as_bytes());
        let resolution = SystemKeyringMasterKeyProvider::load_or_initialize(identity, exists)?;
        Ok(if exists {
            CredentialVault::open_with_key(path, resolution.key)?
        } else {
            CredentialVault::create_with_key(path, resolution.key)?
        })
    }
}

fn vault_unavailable(_error: impl std::fmt::Display) -> (u16, Value) {
    (503, json!({"error":"Could not access the Windows API key vault"}))
}

fn check_model(model: &str, key: &str) -> Value {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(35)))
        .build()
        .into();
    let body = json!({
        "model": model,
        "messages":[{"role":"user","content":"Reply with the single word READY."}],
        "max_tokens": 64,
    });
    let started = std::time::Instant::now();
    let reply = agent.post("https://openrouter.ai/api/v1/chat/completions")
        .header("Authorization", format!("Bearer {key}"))
        .header("Content-Type", "application/json")
        .send(body.to_string().as_bytes());
    let latency_ms = started.elapsed().as_millis() as u64;
    let mut response = match reply {
        Ok(response) => response,
        Err(ureq::Error::StatusCode(status)) => {
            return json!({"model":model,"passed":false,"http_status":status,"latency_ms":latency_ms});
        }
        Err(_) => return json!({"model":model,"passed":false,"latency_ms":latency_ms}),
    };
    let mut bytes = Vec::new();
    let parsed = response.body_mut().as_reader().take(1_048_576).read_to_end(&mut bytes).ok()
        .and_then(|_| serde_json::from_slice::<Value>(&bytes).ok());
    let Some(data) = parsed else {
        return json!({"model":model,"passed":false,"latency_ms":latency_ms});
    };
    let passed = data["choices"][0]["message"]["content"].as_str()
        .is_some_and(|content| content.trim().trim_end_matches('.').eq_ignore_ascii_case("READY"));
    json!({"model":model,"passed":passed,"latency_ms":latency_ms,
        "cost_usd":data["usage"]["cost"].as_f64()})
}
