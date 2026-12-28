//! Explicit owner-default device reservation check, matching legacy guard_legacy.
//! This is neither registered-slot admission nor model qualification; it never
//! enables an agent, acquires a lease, starts inference or initializes registries.
use crate::{
    agents, connectors,
    owner_ui_registry::{ChatRecord, ChatTarget, ModelProfileReference, RecordState},
};
use local_ai_core::Sha256Digest;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::PathBuf;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum NativeInferenceDevice {
    Local {
        gpu: Option<String>,
    },
    Remote {
        host: String,
        port: u16,
        gpu: String,
    },
    Api {
        connection_id: String,
    },
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeOwnerDefaultSelection {
    pub agent_registry_root: PathBuf,
    pub connector_registry_root: PathBuf,
    pub target: NativeInferenceDevice,
    pub execution_host_id: String,
    pub agent_id: String,
    pub connection_id: String,
    pub model: ModelProfileReference,
}
#[derive(Debug, thiserror::Error)]
pub enum OwnerDefaultAuthorityError {
    #[error("The selected owner-default connector is not ready: {0}")]
    NotReady(String),
    #[error("The owner-default chat, model, host or selected inference device changed")]
    Binding,
    #[error("Owner-default API inference is not admitted by the retained legacy device guard")]
    UnsupportedApi,
    #[error("The owner requested this worker to stop")]
    StopRequested,
    #[error(
        "This inference device is reserved by enabled agent {0}; choose that slot or disable it in Connectors"
    )]
    Reserved(String),
    #[error("Owner-default registry observation failed: {0}")]
    Registry(String),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}
type Result<T> = std::result::Result<T, OwnerDefaultAuthorityError>;
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeOwnerDefaultReceipt {
    pub schema: String,
    pub execution_host_id: String,
    pub agent_id: String,
    pub connection_id: String,
    pub target: NativeInferenceDevice,
    pub model: ModelProfileReference,
    pub chat_id: Option<String>,
    pub conversation_id: Option<local_ai_core::ConversationId>,
    pub chat_target: Option<ChatTarget>,
    /// None is an absent agent registry, allowed only for explicit OwnerDefault.
    pub agent_registry_snapshot_sha256: Option<Sha256Digest>,
    pub connector_registry_snapshot_sha256: Sha256Digest,
}
#[derive(Clone)]
pub struct NativeOwnerDefaultAuthority {
    selection: NativeOwnerDefaultSelection,
}
fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OwnerDefaultAuthorityError::NotReady(format!("Missing connector {key}")))
}
fn connector<'a>(snapshot: &'a Value, id: &str) -> Result<&'a Value> {
    snapshot["connections"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["id"] == id))
        .ok_or_else(|| OwnerDefaultAuthorityError::NotReady(id.into()))
}
fn device(connection: &Value, gpu: Option<&str>) -> Result<NativeInferenceDevice> {
    Ok(match text(connection, "kind")? {
        "local" => NativeInferenceDevice::Local {
            gpu: gpu.map(str::to_owned),
        },
        "ssh" => {
            let cfg = &connection["configuration"];
            // Existing legacy connector convention: omitted SSH port is 22 and
            // omitted selected SSH GPU is "0". Enabled slots supply their GPU.
            let port = match cfg.get("port") {
                None => 22,
                Some(p) => p
                    .as_u64()
                    .or_else(|| p.as_str().and_then(|p| p.parse().ok()))
                    .ok_or_else(|| {
                        OwnerDefaultAuthorityError::NotReady("Invalid connector port".into())
                    })?,
            };
            let port = u16::try_from(port)
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| {
                    OwnerDefaultAuthorityError::NotReady("Invalid connector port".into())
                })?;
            let selected_gpu = match gpu {
                Some(gpu) => gpu.into(),
                None => match cfg.get("gpu") {
                    None => "0".into(),
                    Some(Value::String(gpu)) => gpu.clone(),
                    Some(Value::Number(gpu)) => gpu.to_string(),
                    _ => {
                        return Err(OwnerDefaultAuthorityError::NotReady(
                            "Invalid connector GPU".into(),
                        ));
                    }
                },
            };
            NativeInferenceDevice::Remote {
                host: text(cfg, "host")?.into(),
                port,
                gpu: selected_gpu,
            }
        }
        "api" => NativeInferenceDevice::Api {
            connection_id: text(connection, "id")?.into(),
        },
        _ => {
            return Err(OwnerDefaultAuthorityError::NotReady(
                "Unknown connector kind".into(),
            ));
        }
    })
}
fn conflicts(selected: &NativeInferenceDevice, candidate: &NativeInferenceDevice) -> bool {
    match (selected, candidate) {
        (NativeInferenceDevice::Local { gpu }, NativeInferenceDevice::Local { gpu: other }) => {
            gpu.as_deref().is_none_or(|s| s == "default") || gpu == other
        }
        (NativeInferenceDevice::Remote { .. }, NativeInferenceDevice::Remote { .. }) => {
            selected == candidate
        }
        // API routing is not a GPU reservation. Legacy default API routes do
        // not match local/remote enabled-device reservations.
        _ => false,
    }
}
impl NativeOwnerDefaultAuthority {
    pub fn select(selection: NativeOwnerDefaultSelection) -> Result<Self> {
        if !selection.agent_registry_root.is_absolute()
            || !selection.connector_registry_root.is_absolute()
            || selection.execution_host_id.is_empty()
            || selection.agent_id.is_empty()
            || selection.agent_id.len() > 8
            || selection.connection_id.is_empty()
            || selection.model.profile_id.is_empty()
            || selection.model.context_tokens == 0
            || selection
                .model
                .manifest_sha256
                .is_none_or(|h| h == Sha256Digest::from_bytes([0; 32]))
        {
            return Err(OwnerDefaultAuthorityError::Binding);
        }
        match &selection.target {
            NativeInferenceDevice::Local { gpu: Some(gpu) } if gpu.is_empty() => {
                return Err(OwnerDefaultAuthorityError::Binding);
            }
            NativeInferenceDevice::Remote { host, port, gpu }
                if host.is_empty() || *port == 0 || gpu.is_empty() =>
            {
                return Err(OwnerDefaultAuthorityError::Binding);
            }
            NativeInferenceDevice::Api { .. } => {
                return Err(OwnerDefaultAuthorityError::UnsupportedApi);
            }
            _ => {}
        }
        let authority = Self { selection };
        authority.snapshot_receipt()?;
        Ok(authority)
    }
    pub fn check_chat(
        &self,
        chat: &ChatRecord,
        pending_stop: bool,
    ) -> Result<NativeOwnerDefaultReceipt> {
        if pending_stop {
            return Err(OwnerDefaultAuthorityError::StopRequested);
        }
        if chat.state != RecordState::Active
            || chat.host_id != self.selection.execution_host_id
            || chat.agent_id != self.selection.agent_id
            || chat.model.as_ref() != Some(&self.selection.model)
        {
            return Err(OwnerDefaultAuthorityError::Binding);
        }
        let mut receipt = self.snapshot_receipt()?;
        receipt.chat_id = Some(chat.id.clone());
        receipt.conversation_id = Some(chat.conversation_id);
        receipt.chat_target = Some(chat.target.clone());
        Ok(receipt)
    }
    pub fn selection(&self) -> &NativeOwnerDefaultSelection {
        &self.selection
    }
    pub fn recheck(
        &self,
        chat: &ChatRecord,
        pending_stop: bool,
    ) -> Result<NativeOwnerDefaultReceipt> {
        self.check_chat(chat, pending_stop)
    }
    pub fn snapshot_receipt(&self) -> Result<NativeOwnerDefaultReceipt> {
        let connections = connectors::inspect_readonly(&self.selection.connector_registry_root)
            .map_err(OwnerDefaultAuthorityError::Registry)?
            .ok_or_else(|| {
                OwnerDefaultAuthorityError::NotReady(self.selection.connection_id.clone())
            })?;
        let selected = connector(&connections, &self.selection.connection_id)?;
        let selected_gpu = match &self.selection.target {
            NativeInferenceDevice::Local { gpu } => gpu.as_deref(),
            _ => None,
        };
        if device(selected, selected_gpu)? != self.selection.target {
            return Err(OwnerDefaultAuthorityError::Binding);
        }
        let agents = agents::inspect_readonly(&self.selection.agent_registry_root)
            .map_err(OwnerDefaultAuthorityError::Registry)?;
        if let Some(snapshot) = &agents {
            let rows = snapshot["agents"]
                .as_array()
                .ok_or_else(|| OwnerDefaultAuthorityError::Registry("Missing agents".into()))?;
            for row in rows {
                // Stale/missing verification does not cancel an owner's enabled
                // reservation: guard_legacy checks enabled, not verified.
                if row["enabled"] != true {
                    continue;
                }
                let target = device(
                    connector(&connections, text(row, "connection_id")?)?,
                    Some(text(row, "gpu")?),
                )?;
                if conflicts(&self.selection.target, &target) {
                    return Err(OwnerDefaultAuthorityError::Reserved(
                        text(row, "id")?.into(),
                    ));
                }
            }
        }
        Ok(NativeOwnerDefaultReceipt {
            schema: "local-ai.owner-default-device-reservation-observation.v1".into(),
            execution_host_id: self.selection.execution_host_id.clone(),
            agent_id: self.selection.agent_id.clone(),
            connection_id: self.selection.connection_id.clone(),
            target: self.selection.target.clone(),
            model: self.selection.model.clone(),
            chat_id: None,
            conversation_id: None,
            chat_target: None,
            agent_registry_snapshot_sha256: agents
                .as_ref()
                .map(serde_json::to_vec)
                .transpose()?
                .map(|b| Sha256Digest::hash(&b)),
            connector_registry_snapshot_sha256: Sha256Digest::hash(&serde_json::to_vec(
                &connections,
            )?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::owner_ui_registry::{NewChat, OwnerUiRegistry, SelectTarget};
    use local_ai_host::private_fs;
    use serde_json::json;
    use std::path::Path;
    struct Fixture {
        temp: tempfile::TempDir,
        selection: NativeOwnerDefaultSelection,
        chat: ChatRecord,
    }
    fn connector_save(root: &Path, id: &str, kind: &str, configuration: Value) {
        connectors::execute(
            root,
            &serde_json::to_vec(&json!({"action":"save","connector":{
            "id":id,"name":id,"kind":kind,"role":"unassigned","configuration":configuration}}))
            .unwrap(),
        )
        .unwrap();
    }
    fn local(root: &Path, id: &str) {
        connector_save(root, id, "local", json!({}));
    }
    fn remote(root: &Path, id: &str, host: &str, port: u16, gpu: &str) {
        connectors::execute(root,&serde_json::to_vec(&json!({"action":"key_save","id":"synthetic-key","name":"Synthetic nonsecret test key",
            "public_key":"ssh-ed25519 synthetic-fixture","fingerprint":"SHA256:synthetic-fixture","credential_id":"synthetic-credential-reference"})).unwrap()).unwrap();
        connector_save(
            root,
            id,
            "ssh",
            json!({"user":"root","host":host,"port":port,"gpu":gpu,"key_id":"synthetic-key"}),
        );
    }
    fn agent(f: &Fixture, id: &str, connection: &str, gpu: &str, on: bool) {
        agents::execute(&f.selection.agent_registry_root,&serde_json::to_vec(&json!({"action":"save","agent":{
            "id":id,"connection_id":connection,"gpu":gpu,"profile":"fixture-model","context_tokens":75776,"role":"worker","temporary":false}})).unwrap()).unwrap();
        // Deliberately enabled with NO fit proof: original guard_legacy must
        // honor enabled reservations even when verification has become stale.
        let db =
            rusqlite::Connection::open(f.selection.agent_registry_root.join("agents.db")).unwrap();
        db.execute(
            "UPDATE agents SET enabled=? WHERE id=?",
            rusqlite::params![on, id],
        )
        .unwrap();
    }
    fn fixture() -> Fixture {
        let temp = tempfile::tempdir().unwrap();
        for n in ["connectors", "metadata", "app", "project"] {
            private_fs::create_directory(&temp.path().join(n)).unwrap();
        }
        let connector_root = temp.path().join("connectors").canonicalize().unwrap();
        local(&connector_root, "local");
        let model = ModelProfileReference {
            profile_id: "fixture-model".into(),
            context_tokens: 75776,
            manifest_sha256: Some(Sha256Digest::hash(b"synthetic-profile")),
        };
        let mut registry = OwnerUiRegistry::open(
            &temp.path().join("metadata").canonicalize().unwrap(),
            &temp.path().join("app").canonicalize().unwrap(),
            "H1",
        )
        .unwrap();
        let chat = registry
            .create_chat(NewChat {
                id: uuid::Uuid::new_v4().to_string(),
                name: "Synthetic explicit default".into(),
                host_id: "H1".into(),
                agent_id: "D1".into(),
                target: SelectTarget::General(temp.path().join("project").canonicalize().unwrap()),
                conversation_id: None,
                model: Some(model.clone()),
                created_ms: 1_800_000_000_000,
            })
            .unwrap();
        Fixture {
            selection: NativeOwnerDefaultSelection {
                agent_registry_root: temp.path().canonicalize().unwrap().join("absent-agents"),
                connector_registry_root: connector_root,
                target: NativeInferenceDevice::Local {
                    gpu: Some("GPU0".into()),
                },
                execution_host_id: "H1".into(),
                agent_id: "D1".into(),
                connection_id: "local".into(),
                model,
            },
            temp,
            chat,
        }
    }
    #[test]
    fn explicit_default_missing_agents_is_readonly_not_verified_or_leased() {
        let f = fixture();
        let before =
            std::fs::read(f.selection.connector_registry_root.join("registry.db")).unwrap();
        let paths = std::fs::read_dir(&f.selection.connector_registry_root)
            .unwrap()
            .map(|p| p.unwrap().file_name())
            .collect::<std::collections::BTreeSet<_>>();
        let authority = NativeOwnerDefaultAuthority::select(f.selection.clone()).unwrap();
        let receipt = authority.check_chat(&f.chat, false).unwrap();
        assert!(receipt.agent_registry_snapshot_sha256.is_none());
        assert_eq!(
            receipt.schema,
            "local-ai.owner-default-device-reservation-observation.v1"
        );
        assert!(!f.selection.agent_registry_root.exists());
        assert_eq!(
            before,
            std::fs::read(f.selection.connector_registry_root.join("registry.db")).unwrap()
        );
        assert_eq!(
            paths,
            std::fs::read_dir(&f.selection.connector_registry_root)
                .unwrap()
                .map(|p| p.unwrap().file_name())
                .collect()
        );
        let mut wrong = f.chat.clone();
        wrong.host_id = "H2".into();
        assert!(matches!(
            authority.recheck(&wrong, false),
            Err(OwnerDefaultAuthorityError::Binding)
        ));
        let mut wrong = f.chat.clone();
        wrong.agent_id = "D2".into();
        assert!(matches!(
            authority.recheck(&wrong, false),
            Err(OwnerDefaultAuthorityError::Binding)
        ));
        let mut wrong = f.chat.clone();
        wrong.model.as_mut().unwrap().context_tokens += 1;
        assert!(matches!(
            authority.recheck(&wrong, false),
            Err(OwnerDefaultAuthorityError::Binding)
        ));
        let mut wrong = f.chat.clone();
        wrong.state = RecordState::Archived;
        assert!(matches!(
            authority.recheck(&wrong, false),
            Err(OwnerDefaultAuthorityError::Binding)
        ));
        assert!(matches!(
            authority.recheck(&f.chat, true),
            Err(OwnerDefaultAuthorityError::StopRequested)
        ));
    }
    #[test]
    fn enabled_stale_slots_reserve_only_exact_local_device_or_unspecified_default() {
        let f = fixture();
        agent(&f, "W1", "local", "GPU1", true);
        let authority = NativeOwnerDefaultAuthority::select(f.selection.clone()).unwrap();
        authority.recheck(&f.chat, false).unwrap();
        for gpu in [None, Some("default".into()), Some("GPU1".into())] {
            let mut selection = f.selection.clone();
            selection.target = NativeInferenceDevice::Local { gpu };
            assert!(
                matches!(NativeOwnerDefaultAuthority::select(selection),Err(OwnerDefaultAuthorityError::Reserved(id)) if id=="W1")
            );
        }
        let db =
            rusqlite::Connection::open(f.selection.agent_registry_root.join("agents.db")).unwrap();
        db.execute("UPDATE agents SET enabled=0", []).unwrap();
        drop(db);
        let mut selection = f.selection.clone();
        selection.target = NativeInferenceDevice::Local { gpu: None };
        NativeOwnerDefaultAuthority::select(selection).unwrap();
        let snapshot = agents::inspect_readonly(&f.selection.agent_registry_root)
            .unwrap()
            .unwrap();
        assert_eq!(snapshot["agents"][0]["verified"], false);
        assert!(snapshot["agents"][0]["chat_id"].is_null());
    }
    #[test]
    fn remote_reservations_match_host_port_gpu_and_never_execution_desktop() {
        let f = fixture();
        remote(
            &f.selection.connector_registry_root,
            "pod",
            "n1.example.test",
            2199,
            "0",
        );
        agent(&f, "W1", "pod", "1", true);
        let mut selection = f.selection.clone();
        selection.connection_id = "pod".into();
        selection.target = NativeInferenceDevice::Remote {
            host: "n1.example.test".into(),
            port: 2199,
            gpu: "0".into(),
        };
        let authority = NativeOwnerDefaultAuthority::select(selection.clone()).unwrap();
        authority.recheck(&f.chat, false).unwrap();
        // Same physical device through another connector ID must conflict.
        agent(&f, "W2", "pod", "0", true);
        assert!(
            matches!(authority.recheck(&f.chat,false),Err(OwnerDefaultAuthorityError::Reserved(id)) if id=="W2")
        );
        remote(
            &f.selection.connector_registry_root,
            "pod",
            "n1.example.test",
            2200,
            "0",
        );
        assert!(matches!(
            authority.recheck(&f.chat, false),
            Err(OwnerDefaultAuthorityError::Binding)
        ));
        remote(
            &f.selection.connector_registry_root,
            "pod",
            "n2.example.test",
            2199,
            "0",
        );
        assert!(matches!(
            authority.recheck(&f.chat, false),
            Err(OwnerDefaultAuthorityError::Binding)
        ));
    }
    #[test]
    fn boundary_rechecks_off_on_and_selected_connector_without_initialization() {
        let f = fixture();
        agent(&f, "W1", "local", "GPU0", false);
        let authority = NativeOwnerDefaultAuthority::select(f.selection.clone()).unwrap();
        let db =
            rusqlite::Connection::open(f.selection.agent_registry_root.join("agents.db")).unwrap();
        db.execute("UPDATE agents SET enabled=1 WHERE id='W1'", [])
            .unwrap();
        drop(db);
        assert!(matches!(
            authority.recheck(&f.chat, false),
            Err(OwnerDefaultAuthorityError::Reserved(_))
        ));
        let db =
            rusqlite::Connection::open(f.selection.agent_registry_root.join("agents.db")).unwrap();
        db.execute("UPDATE agents SET enabled=0", []).unwrap();
        drop(db);
        connectors::execute(
            &f.selection.connector_registry_root,
            &serde_json::to_vec(&json!({"action":"role","id":"local","role":"manager"})).unwrap(),
        )
        .unwrap();
        authority.recheck(&f.chat, false).unwrap(); // Role changes are not device changes.
        connectors::execute(
            &f.selection.connector_registry_root,
            &serde_json::to_vec(&json!({"action":"remove","id":"local"})).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            authority.recheck(&f.chat, false),
            Err(OwnerDefaultAuthorityError::NotReady(_))
        ));
        let mut absent = f.selection.clone();
        absent.connector_registry_root = f.temp.path().join("never-create-connectors");
        assert!(matches!(
            NativeOwnerDefaultAuthority::select(absent.clone()),
            Err(OwnerDefaultAuthorityError::NotReady(_))
        ));
        assert!(!absent.connector_registry_root.exists());
        let mut api = f.selection.clone();
        api.target = NativeInferenceDevice::Api {
            connection_id: "local".into(),
        };
        assert!(matches!(
            NativeOwnerDefaultAuthority::select(api),
            Err(OwnerDefaultAuthorityError::UnsupportedApi)
        ));
    }
    #[test]
    fn connector_reader_preserves_closed_database_and_existing_live_wal() {
        let f = fixture();
        let root = &f.selection.connector_registry_root;
        let live = rusqlite::Connection::open(root.join("registry.db")).unwrap();
        live.execute_batch("PRAGMA journal_mode=WAL").unwrap();
        local(root, "second");
        let db = std::fs::read(root.join("registry.db")).unwrap();
        let wal = std::fs::read(root.join("registry.db-wal")).unwrap();
        let result = connectors::inspect_readonly(root).unwrap().unwrap();
        assert_eq!(result["connections"].as_array().unwrap().len(), 2);
        assert_eq!(db, std::fs::read(root.join("registry.db")).unwrap());
        assert_eq!(wal, std::fs::read(root.join("registry.db-wal")).unwrap());
        drop(live);
        let malformed = f.temp.path().join("malformed");
        private_fs::create_directory(&malformed).unwrap();
        let mut file = private_fs::create_file(&malformed.join("registry.db"), false).unwrap();
        use std::io::Write;
        file.write_all(b"not-sqlite").unwrap();
        drop(file);
        assert!(connectors::inspect_readonly(&malformed.canonicalize().unwrap()).is_err());
        assert!(!malformed.join("registry.db-wal").exists());
        assert!(!malformed.join("registry.db-shm").exists());
    }
}
