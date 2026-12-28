//! Owner-configured agent authorization over the original registry and leases.
//! This module never enables slots, creates fit proofs, or starts inference.
use crate::{
    agents,
    owner_ui_registry::{ChatRecord, ChatTarget, ModelProfileReference, RecordState},
};
use local_ai_core::Sha256Digest;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::PathBuf;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum NativeAgentSelection {
    Registered {
        registry_root: PathBuf,
        agent_id: String,
        expected_config_hash: Sha256Digest,
    },
    /// Must be wired to the exact legacy default-device reservation guard by
    /// desktop startup. It is explicitly unsupported here, never a bypass.
    OwnerDefault,
}
#[derive(Debug, thiserror::Error)]
pub enum AgentAuthorityError {
    #[error("Default-agent authority needs its explicit legacy connection/GPU reservation binding")]
    OwnerDefaultUnsupported,
    #[error("The owner agent registry or selected slot is absent")]
    Absent,
    #[error("The selected chat, host, model or owner agent configuration changed")]
    Binding,
    #[error("This agent is off; no inference was authorized")]
    Disabled,
    #[error("This exact owner agent configuration has no current verification proof")]
    Unverified,
    #[error("The owner requested this worker to stop")]
    StopRequested,
    #[error("The selected agent lease belongs to another chat")]
    ForeignLease,
    #[error("The retained agent lease is absent; reconcile this worker before continuing")]
    MissingLease,
    #[error("Agent registry operation failed: {0}")]
    Registry(String),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}
type Result<T> = std::result::Result<T, AgentAuthorityError>;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeAgentInspection {
    pub id: String,
    pub connection_id: String,
    pub gpu: String,
    pub profile: String,
    pub context_tokens: u32,
    pub role: String,
    pub temporary: bool,
    pub enabled: bool,
    pub verified: bool,
    pub config_hash: Sha256Digest,
    pub chat_id: Option<String>,
    #[serde(default)]
    pub lease_epoch: u64,
}

#[derive(Clone)]
pub struct NativeAgentAuthority {
    registry_root: PathBuf,
    agent_id: String,
    config_hash: Sha256Digest,
    execution_host_id: String,
    connection_id: String,
    model: ModelProfileReference,
}
impl NativeAgentAuthority {
    pub fn select(
        selection: NativeAgentSelection,
        execution_host_id: String,
        connection_id: String,
        model: ModelProfileReference,
    ) -> Result<Self> {
        let NativeAgentSelection::Registered {
            registry_root,
            agent_id,
            expected_config_hash,
        } = selection
        else {
            return Err(AgentAuthorityError::OwnerDefaultUnsupported);
        };
        if expected_config_hash == Sha256Digest::from_bytes([0; 32])
            || execution_host_id.is_empty()
            || connection_id.is_empty()
            || model
                .manifest_sha256
                .is_none_or(|s| s == Sha256Digest::from_bytes([0; 32]))
        {
            return Err(AgentAuthorityError::Binding);
        }
        let authority = Self {
            registry_root,
            agent_id,
            config_hash: expected_config_hash,
            execution_host_id,
            connection_id,
            model,
        };
        authority.inspect()?;
        Ok(authority)
    }
    pub(crate) fn agent_id(&self)->&str {&self.agent_id}
    fn snapshot(&self) -> Result<(NativeAgentInspection, Value)> {
        let value = agents::inspect_readonly(&self.registry_root)
            .map_err(AgentAuthorityError::Registry)?
            .ok_or(AgentAuthorityError::Absent)?;
        let row = value["agents"]
            .as_array()
            .and_then(|rows| rows.iter().find(|r| r["id"] == self.agent_id))
            .ok_or(AgentAuthorityError::Absent)?;
        let row: NativeAgentInspection = serde_json::from_value(row.clone())?;
        if row.config_hash != self.config_hash
            || row.connection_id != self.connection_id
            || row.profile != self.model.profile_id
            || row.context_tokens != self.model.context_tokens
        {
            return Err(AgentAuthorityError::Binding);
        }
        Ok((row, value))
    }
    /// Read-only and never a claim that a disabled/unverified slot may run.
    pub fn inspect(&self) -> Result<NativeAgentInspection> {
        Ok(self.snapshot()?.0)
    }
    /// Owner-side preparation only; canonical admission still rechecks in its
    /// transaction when the actual worker acquires the reservation.
    pub fn inspect_for_chat(&self, chat: &ChatRecord, pending_stop: bool) -> Result<NativeAgentInspection> {
        self.check_chat(chat, pending_stop)?;
        let row = self.inspect()?;
        Self::enabled(&row)?;
        if row.chat_id.as_ref().is_some_and(|id| id != &chat.id) {
            return Err(AgentAuthorityError::ForeignLease);
        }
        Ok(row)
    }
    fn check_chat(&self, chat: &ChatRecord, pending_stop: bool) -> Result<()> {
        if pending_stop {
            return Err(AgentAuthorityError::StopRequested);
        }
        self.check_chat_identity(chat)?;
        if chat.state != RecordState::Active || chat.model.as_ref() != Some(&self.model) {
            return Err(AgentAuthorityError::Binding);
        }
        Ok(())
    }
    fn check_chat_identity(&self, chat: &ChatRecord) -> Result<()> {
        if !uuid::Uuid::parse_str(&chat.id)
            .is_ok_and(|id| id.get_version_num() == 4 && id.to_string() == chat.id)
            || chat.host_id != self.execution_host_id
            || chat.agent_id != self.agent_id
        {
            return Err(AgentAuthorityError::Binding);
        }
        Ok(())
    }
    fn enabled(row: &NativeAgentInspection) -> Result<()> {
        if !row.enabled {
            return Err(AgentAuthorityError::Disabled);
        }
        Ok(())
    }
    /// Called only by the coordinator after the previous actor and retained
    /// inference have been proved settled. The registry transaction still
    /// compares the exact previous assignment/configuration/epoch.
    pub(crate) fn reassign_settled(&self, previous: &ChatRecord, next: &ChatRecord, epoch:u64) -> Result<()> {
        // A stopped or deleted chat can still hold a settled lease across
        // requalification. Only the successor needs current launch eligibility.
        self.check_chat_identity(previous)?;
        self.check_chat(next,false)?;
        agents::reassign_native_lease(&self.registry_root,&self.agent_id,&previous.id,epoch,&next.id,&self.config_hash.to_string())
            .map_err(AgentAuthorityError::Registry)?;
        Ok(())
    }
    pub fn acquire(&self, chat: &ChatRecord, pending_stop: bool) -> Result<NativeAgentLease> {
        self.check_chat(chat, pending_stop)?;
        let (row, snapshot) = self.snapshot()?;
        Self::enabled(&row)?;
        if row.chat_id.as_ref().is_some_and(|id| id != &chat.id) {
            return Err(AgentAuthorityError::ForeignLease);
        }
        let epoch=if row.chat_id.is_some(){row.lease_epoch}else{row.lease_epoch.checked_add(1).ok_or(AgentAuthorityError::Binding)?};
        let request = json!({"kind":"native_epoch_lease","id":self.agent_id,"chat_id":chat.id,"expected_config_hash":self.config_hash,"epoch":epoch});
        let request_bytes = serde_json::to_vec(&request)?;
        let snapshot_bytes = serde_json::to_vec(&snapshot)?;
        let lease = NativeAgentLease {
            authority: self.clone(),
            receipt: NativeAgentLeaseReceipt {
                version: 1,
                agent_id: self.agent_id.clone(),
                chat_id: chat.id.clone(),
                execution_host_id: self.execution_host_id.clone(),
                connection_id: self.connection_id.clone(),
                gpu: row.gpu,
                config_hash: self.config_hash,
                model: self.model.clone(),
                target: chat.target.clone(),
                admission_request_sha256: Sha256Digest::hash(&request_bytes),
                registry_snapshot_sha256: Sha256Digest::hash(&snapshot_bytes),
                lease_epoch: Some(epoch),
            },
        };
        // The canonical transaction rechecks enabled state, proof, configuration
        // and competing leases. Once it commits, return ownership without any
        // fallible inspection/serialization that could strand the acquired lease.
        // The coordinator retains this token before its mandatory launch recheck.
        agents::acquire_native_lease(&self.registry_root,&self.agent_id,&chat.id,&self.config_hash.to_string(),row.lease_epoch,epoch)
            .map_err(AgentAuthorityError::Registry)?;
        Ok(lease)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeAgentLeaseReceipt {
    pub version: u16,
    pub agent_id: String,
    pub chat_id: String,
    pub execution_host_id: String,
    pub connection_id: String,
    pub gpu: String,
    pub config_hash: Sha256Digest,
    pub model: ModelProfileReference,
    pub target: ChatTarget,
    pub admission_request_sha256: Sha256Digest,
    /// Exact pre-admission observation, not a post-admission liveness claim.
    pub registry_snapshot_sha256: Sha256Digest,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub lease_epoch: Option<u64>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeAgentReleaseReceipt {
    pub agent_id: String,
    pub chat_id: String,
    pub boundary: String,
    pub released: bool,
}
/// Intentionally not Clone and has NO releasing Drop. The original lease has
/// persisted epoch; only the coordinator owning the settled worker lifecycle can say
/// when this exact chat is terminal or explicitly handed off at safe idle.
pub struct NativeAgentLease {
    authority: NativeAgentAuthority,
    receipt: NativeAgentLeaseReceipt,
}
impl NativeAgentLease {
    pub fn receipt(&self) -> &NativeAgentLeaseReceipt {
        &self.receipt
    }
    pub fn recheck(&self, chat: &ChatRecord, pending_stop: bool) -> Result<()> {
        self.authority.check_chat(chat, pending_stop)?;
        if chat.id != self.receipt.chat_id || chat.target != self.receipt.target {
            return Err(AgentAuthorityError::Binding);
        }
        let row = self.authority.inspect()?;
        NativeAgentAuthority::enabled(&row)?;
        match row.chat_id.as_deref() {
            Some(id) if id == self.receipt.chat_id && row.lease_epoch==self.receipt.lease_epoch.unwrap_or(0) => Ok(()),
            Some(_) => Err(AgentAuthorityError::ForeignLease),
            None => Err(AgentAuthorityError::MissingLease),
        }
    }
    pub fn release_on_terminal(self) -> Result<NativeAgentReleaseReceipt> {
        self.release("worker_terminal")
    }
    pub fn release_safe_idle(self) -> Result<NativeAgentReleaseReceipt> {
        self.release("explicit_safe_idle_handoff")
    }
    fn release(self, boundary: &str) -> Result<NativeAgentReleaseReceipt> {
        let snapshot = agents::inspect_readonly(&self.authority.registry_root)
            .map_err(AgentAuthorityError::Registry)?
            .ok_or(AgentAuthorityError::Absent)?;
        let row = snapshot["agents"]
            .as_array()
            .and_then(|rows| rows.iter().find(|r| r["id"] == self.receipt.agent_id))
            .ok_or(AgentAuthorityError::Absent)?;
        let held = row["chat_id"].as_str();
        if held.is_some_and(|id| id != self.receipt.chat_id) {
            return Err(AgentAuthorityError::ForeignLease);
        }
        let released=agents::release_native_lease(&self.authority.registry_root,&self.receipt.agent_id,&self.receipt.chat_id,self.receipt.lease_epoch.unwrap_or(0)).map_err(AgentAuthorityError::Registry)?;
        Ok(NativeAgentReleaseReceipt {
            agent_id: self.receipt.agent_id,
            chat_id: self.receipt.chat_id,
            boundary: boundary.into(),
            released,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::owner_ui_registry::{NewChat, OwnerUiRegistry, SelectTarget};
    use local_ai_host::private_fs;
    use std::path::Path;

    struct Fixture {
        root: PathBuf,
        chat: ChatRecord,
        model: ModelProfileReference,
        _temporary: tempfile::TempDir,
    }
    fn call(root: &Path, request: Value) -> Value {
        agents::execute(root, &serde_json::to_vec(&request).unwrap()).unwrap()
    }
    fn save(root: &Path, context: u32) {
        call(
            root,
            json!({"action":"save","agent":{"id":"D1","connection_id":"model-connection","gpu":"GPU-fixture","profile":"daisy-fixture","context_tokens":context,"role":"worker","temporary":false}}),
        );
    }
    fn verify_fixture(root: &Path) {
        let path = root.join("SYNTHETIC-owner-proof-not-a-model-qualification.json");
        std::fs::write(&path,b"{\"scope\":\"Synthetic owner proof fixture only; no model fit or full-platform task qualification claimed\"}").unwrap();
        call(
            root,
            json!({"action":"verify","ids":["D1"],"evidence":path,"min_free_mib":1024,"successful_turns":1,"source_commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","runtime_fingerprints":["SYNTHETIC-authority-unit-fixture-no-model"]}),
        );
    }
    fn fixture() -> Fixture {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("agents");
        let metadata = temporary.path().join("metadata");
        let platform = temporary.path().join("desktop");
        let source = temporary.path().join("project");
        for p in [&root, &metadata, &platform, &source] {
            private_fs::create_directory(p).unwrap();
        }
        let model = ModelProfileReference {
            profile_id: "daisy-fixture".into(),
            context_tokens: 75776,
            manifest_sha256: Some(Sha256Digest::hash(b"synthetic-retained-profile-reference")),
        };
        let mut registry = OwnerUiRegistry::open(
            &metadata.canonicalize().unwrap(),
            &platform.canonicalize().unwrap(),
            "H1",
        )
        .unwrap();
        let chat = registry
            .create_chat(NewChat {
                id: uuid::Uuid::new_v4().to_string(),
                name: "Synthetic authority chat".into(),
                host_id: "H1".into(),
                agent_id: "D1".into(),
                target: SelectTarget::General(source.canonicalize().unwrap()),
                conversation_id: None,
                model: Some(model.clone()),
                created_ms: 1_800_000_000_000,
            })
            .unwrap();
        save(&root, 75776);
        Fixture {
            root: root.canonicalize().unwrap(),
            chat,
            model,
            _temporary: temporary,
        }
    }
    fn select(f: &Fixture) -> NativeAgentAuthority {
        let view = agents::inspect_readonly(&f.root).unwrap().unwrap();
        NativeAgentAuthority::select(
            NativeAgentSelection::Registered {
                registry_root: f.root.clone(),
                agent_id: "D1".into(),
                expected_config_hash: serde_json::from_value(
                    view["agents"][0]["config_hash"].clone(),
                )
                .unwrap(),
            },
            "H1".into(),
            "model-connection".into(),
            f.model.clone(),
        )
        .unwrap()
    }
    fn enable(f: &Fixture) {
        verify_fixture(&f.root);
        call(&f.root, json!({"action":"enable","id":"D1","enabled":true}));
    }

    #[test]
    fn readonly_selection_never_initializes_absent_or_closed_wal_storage() {
        let temporary = tempfile::tempdir().unwrap();
        let missing = temporary.path().join("absent");
        assert!(agents::inspect_readonly(&missing).unwrap().is_none());
        assert!(!missing.exists());
        let f = fixture();
        let before = std::fs::read(f.root.join("agents.db")).unwrap();
        let entries = std::fs::read_dir(&f.root)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect::<std::collections::BTreeSet<_>>();
        let authority = select(&f);
        assert!(!authority.inspect().unwrap().enabled);
        let after = std::fs::read_dir(&f.root)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(entries, after);
        assert_eq!(before, std::fs::read(f.root.join("agents.db")).unwrap());
        assert!(!f.root.join("agents.db-wal").exists());
        assert!(!f.root.join("agents.db-shm").exists());
        let bad = temporary.path().join("malformed");
        private_fs::create_directory(&bad).unwrap();
        let mut file = private_fs::create_file(&bad.join("agents.db"), false).unwrap();
        use std::io::Write as _;
        file.write_all(b"not SQLite").unwrap();
        drop(file);
        assert!(agents::inspect_readonly(&bad.canonicalize().unwrap()).is_err());
    }

    #[test]
    fn readonly_inspection_reads_current_existing_wal_without_checkpoint_or_new_sidecars() {
        let f = fixture();
        let live = rusqlite::Connection::open(f.root.join("agents.db")).unwrap();
        live.execute_batch("PRAGMA journal_mode=WAL").unwrap();
        enable(&f);
        let wal = f.root.join("agents.db-wal");
        let shm = f.root.join("agents.db-shm");
        assert!(wal.exists() && shm.exists());
        let db_before = std::fs::read(f.root.join("agents.db")).unwrap();
        let wal_before = std::fs::read(&wal).unwrap();
        let view = agents::inspect_readonly(&f.root).unwrap().unwrap();
        assert_eq!(view["agents"][0]["enabled"], true);
        assert_eq!(view["agents"][0]["verified"], true);
        assert_eq!(db_before, std::fs::read(f.root.join("agents.db")).unwrap());
        assert_eq!(wal_before, std::fs::read(&wal).unwrap());
        drop(live);
    }

    #[test]
    fn owner_enabled_slot_runs_without_claiming_historical_proof_is_verified() {
        let f = fixture();
        let db = rusqlite::Connection::open(f.root.join("agents.db")).unwrap();
        db.execute(
            "INSERT INTO proofs VALUES(?,?,?)",
            rusqlite::params![
                "historical-incomplete",
                json!({"agents":{"D1":"retained-old-identity"}}).to_string(),
                1_i64
            ],
        )
        .unwrap();
        db.execute("UPDATE agents SET enabled=1 WHERE id='D1'", [])
            .unwrap();
        drop(db);
        let authority = select(&f);
        assert!(!authority.inspect().unwrap().verified);
        let lease=authority.acquire(&f.chat,false).unwrap();
        lease.recheck(&f.chat,false).unwrap();
        assert!(!authority.inspect().unwrap().verified);
        assert!(lease.release_on_terminal().unwrap().released);
    }

    #[test]
    fn off_current_proof_profile_host_and_pending_stop_are_rechecked() {
        let f = fixture();
        let authority = select(&f);
        assert!(matches!(
            authority.acquire(&f.chat, false),
            Err(AgentAuthorityError::Disabled)
        ));
        enable(&f);
        assert!(matches!(
            authority.acquire(&f.chat, true),
            Err(AgentAuthorityError::StopRequested)
        ));
        let mut changed = f.chat.clone();
        changed.host_id = "H2".into();
        assert!(matches!(
            authority.acquire(&changed, false),
            Err(AgentAuthorityError::Binding)
        ));
        let lease = authority.acquire(&f.chat, false).unwrap();
        lease.recheck(&f.chat, false).unwrap();
        assert!(matches!(
            lease.recheck(&f.chat, true),
            Err(AgentAuthorityError::StopRequested)
        ));
        call(
            &f.root,
            json!({"action":"enable","id":"D1","enabled":false}),
        );
        assert!(matches!(
            lease.recheck(&f.chat, false),
            Err(AgentAuthorityError::Disabled)
        ));
        save(&f.root, 131072);
        assert!(matches!(
            lease.recheck(&f.chat, false),
            Err(AgentAuthorityError::Binding)
        ));
        assert!(lease.release_on_terminal().unwrap().released);
        let view = agents::inspect_readonly(&f.root).unwrap().unwrap();
        assert_eq!(view["agents"][0]["verified"], false);
    }

    #[test]
    fn lease_collision_same_chat_restart_and_matching_release_preserve_foreign_work() {
        let f = fixture();
        enable(&f);
        let authority = select(&f);
        let first = authority.acquire(&f.chat, false).unwrap();
        let mut other = f.chat.clone();
        other.id = uuid::Uuid::new_v4().to_string();
        assert!(matches!(
            authority.acquire(&other, false),
            Err(AgentAuthorityError::ForeignLease)
        ));
        let receipt = first.receipt().clone();
        drop(first); // No releasing Drop.
        assert_eq!(
            authority.inspect().unwrap().chat_id.as_deref(),
            Some(f.chat.id.as_str())
        );
        let restored = authority.acquire(&f.chat, false).unwrap();
        // The first pre-admission snapshot has no lease; restoration observes
        // the existing lease. Admission identity remains the same, while these
        // truthful observations must not be forced into an identical hash.
        assert_ne!(restored.receipt().registry_snapshot_sha256, receipt.registry_snapshot_sha256);
        let mut restored_identity = restored.receipt().clone();
        restored_identity.registry_snapshot_sha256 = receipt.registry_snapshot_sha256;
        assert_eq!(restored_identity, receipt);
        // The canonical legacy release is exact-match and does not clear a
        // different chat. It never asserts that foreign work was canceled.
        call(
            &f.root,
            json!({"action":"release","id":"D1","chat_id":other.id}),
        );
        restored.recheck(&f.chat, false).unwrap();
        assert!(restored.release_safe_idle().unwrap().released);
        assert!(authority.inspect().unwrap().chat_id.is_none());
        let owner = authority.acquire(&other, false).unwrap();
        let stale = NativeAgentLease {
            authority: authority.clone(),
            receipt,
        };
        assert!(matches!(
            stale.release_on_terminal(),
            Err(AgentAuthorityError::ForeignLease)
        ));
        owner.recheck(&other, false).unwrap();
        owner.release_on_terminal().unwrap();
    }

    #[test]
    fn changed_hash_is_rejected_inside_actual_lease_transaction_and_default_is_not_a_bypass() {
        let f = fixture();
        enable(&f);
        let original = select(&f);
        call(
            &f.root,
            json!({"action":"enable","id":"D1","enabled":false}),
        );
        save(&f.root, 131072);
        verify_fixture(&f.root);
        call(&f.root, json!({"action":"enable","id":"D1","enabled":true}));
        assert!(agents::execute(&f.root,&serde_json::to_vec(&json!({"action":"lease","id":"D1","chat_id":f.chat.id,"expected_config_hash":original.config_hash})).unwrap()).is_err());
        assert!(
            agents::inspect_readonly(&f.root).unwrap().unwrap()["agents"][0]["chat_id"].is_null()
        );
        assert!(matches!(
            NativeAgentAuthority::select(
                NativeAgentSelection::OwnerDefault,
                "H1".into(),
                "model-connection".into(),
                f.model
            ),
            Err(AgentAuthorityError::OwnerDefaultUnsupported)
        ));
    }
    #[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
    #[test]
    fn actual_worker_rechecks_off_after_selection_before_any_bootstrap_effect() {
        use crate::{
            catalog_ranking_binding::CatalogRankingBinding,
            communication::CommunicationBinding,
            native_chat_dispatch::{NativeChatDispatcher, ThreadState},
            native_chat_session::NativeFirstOwnerMessage,
            native_chat_worker::{NativeChatWorkerConfig, NativeWorkerMemory, NativeWorkerPhase,
                NativeWorkerResources, NativeWorkerSkills, start_native_chat_worker},
            native_runtime_profile::{NativeSelectedProfile, NativeSupportingEvidence},
            native_session_policy::NativeSessionPolicy,
            native_thinking_policy::NativeThinkingPolicy,
            owner_intent::DesktopOwnerIntent,
            owner_ui_registry::OwnerAccessMode,
        };
        use local_ai_core::{ControllerConfig, OperationConfig, PlatformConfig, ProfileId, StateConfig};
        use local_ai_tools::source_discovery::SourceDiscoveryBinding;
        use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
        use std::time::{Duration, Instant};

        let f = fixture();
        enable(&f);
        let authority = select(&f);
        assert!(authority.inspect().unwrap().enabled);
        // Selection was valid. The owner turns the slot Off before the actual
        // dispatcher thread starts; no setup-time snapshot may authorize it.
        call(&f.root, json!({"action":"enable","id":"D1","enabled":false}));
        let platform = f._temporary.path().join("desktop").canonicalize().unwrap();
        let entries = || std::fs::read_dir(&platform).unwrap()
            .map(|entry| entry.unwrap().file_name()).collect::<std::collections::BTreeSet<_>>();
        let before = entries();
        let registry_before = std::fs::read(f.root.join("agents.db")).unwrap();
        let vault_calls = Arc::new(AtomicUsize::new(0));
        let counter = vault_calls.clone();
        let missing = NativeSupportingEvidence {
            path: platform.join("absent-runtime-pin-must-not-be-read.json"),
            sha256: Sha256Digest::hash(b"synthetic-absent-admission-sentinel"),
        };
        let config = NativeChatWorkerConfig {
            desktop_state_root: platform.clone(), chat: f.chat.clone(), execution_chat:None,
            launch_authority: Some(authority.into()),
            platform_config: PlatformConfig {
                format_version: 1,
                operation: OperationConfig { offline_by_default: true, automatic_cloud_fallback: false },
                state: StateConfig { directory: platform.clone() },
                controller: ControllerConfig { sqlite_busy_timeout_ms: 5000,
                    max_event_json_bytes: 1024 * 1024, max_evidence_bytes: 1024 * 1024 },
            },
            logical_profile_id: ProfileId::new(),
            selected_profile: NativeSelectedProfile { id: f.model.profile_id.clone(),
                manifest_path: platform.join("absent-model-profile.json"),
                manifest_sha256: f.model.manifest_sha256.unwrap() },
            behavior_profile: NativeSelectedProfile { id: "synthetic-behavior".into(),
                manifest_path: platform.join("absent-behavior-profile.json"),
                manifest_sha256: Sha256Digest::hash(b"synthetic-behavior") },
            owner_access: OwnerAccessMode::Full, owner_intent: DesktopOwnerIntent::Ordinary,
            first_message: Some(NativeFirstOwnerMessage {
                request_id: "admission-must-precede-queue-claim".into(),
                text: "Synthetic admission regression; never execute this prompt.".into(),
                received_at_ms: 1_800_000_000_000, owner_iana_zone: "America/Phoenix".into(),
                durable_authorized: false,
            }),
            initial_client_request_id: Some("admission-must-precede-queue-claim".into()),
            queue_database: platform.join("absent-owner-prompts.sqlite"),
            runtime_manifest: missing.clone(), inference_recipe: missing,
            approved_capabilities: vec!["file.read".into()], owner_iana_zone: "America/Phoenix".into(),
            project_observed_at: "2026-12-02T00:00:00Z".into(), remaining_attempts: 1,
            resources: NativeWorkerResources {
                memory: NativeWorkerMemory::Disabled, skills: NativeWorkerSkills::Disabled,
                communication: CommunicationBinding::Disabled, catalog_ranking: CatalogRankingBinding::Disabled,
                source_discovery: SourceDiscoveryBinding::Disabled,
                session_policy: NativeSessionPolicy::accepted(), thinking_policy: NativeThinkingPolicy::inherited(),
            },
            vault: Arc::new(move |_: bool| -> std::result::Result<crate::platform::CumulativeCredentialVaultOpening, String> {
                counter.fetch_add(1, Ordering::SeqCst);
                Err("vault must not be reached by disabled worker".into())
            }),
            idle_poll_interval: Duration::from_millis(10), takeover_reconciliation: vec![],
        };
        let dispatcher = NativeChatDispatcher::new("H1").unwrap();
        let worker = start_native_chat_worker(&dispatcher, config).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while matches!(worker.control.snapshot().thread_state, ThreadState::Starting | ThreadState::Running) {
            assert!(Instant::now() < deadline, "disabled worker did not settle");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(worker.control.snapshot().thread_state, ThreadState::ReportedFailure);
        let status = worker.snapshot();
        assert_eq!(status.phase, NativeWorkerPhase::RecoverableFailure);
        assert!(status.error.as_deref().unwrap().contains("This agent is off"));
        assert!(status.task_id.is_none() && status.core_binding.is_none() && status.agent_lease.is_none());
        assert!(status.last_model_turn.is_none() && status.session_evidence_sha256.is_none());
        assert_eq!(vault_calls.load(Ordering::SeqCst), 0);
        assert_eq!(before, entries(), "disabled admission created runtime/Core/queue evidence");
        assert_eq!(registry_before, std::fs::read(f.root.join("agents.db")).unwrap());
        assert!(agents::inspect_readonly(&f.root).unwrap().unwrap()["agents"][0]["chat_id"].is_null());
    }

    #[test]
    fn native_assignment_epoch_cas_fences_old_release_and_same_chat_return() {
        let f=fixture();enable(&f);let authority=select(&f);
        let old=authority.acquire(&f.chat,false).unwrap();let epoch=old.receipt().lease_epoch.unwrap();
        let mut next=f.chat.clone();next.id=uuid::Uuid::new_v4().to_string();next.conversation_id=local_ai_core::ConversationId::new();
        let assigned=agents::reassign_native_lease(&f.root,"D1",&f.chat.id,epoch,&next.id,&authority.config_hash.to_string()).unwrap();
        assert_eq!(assigned,epoch+1);assert!(old.recheck(&f.chat,false).is_err());assert!(old.release_on_terminal().is_err());
        assert_eq!(authority.inspect().unwrap().chat_id.as_deref(),Some(next.id.as_str()));
        let held=authority.acquire(&next,false).unwrap();assert_eq!(held.receipt().lease_epoch,Some(assigned));
        assert!(agents::reassign_native_lease(&f.root,"D1",&f.chat.id,epoch,&next.id,&authority.config_hash.to_string()).is_err());
        held.release_on_terminal().unwrap();let resumed=authority.acquire(&f.chat,false).unwrap();
        assert!(resumed.receipt().lease_epoch.unwrap()>assigned);
        assert!(agents::release_native_lease(&f.root,"D1",&f.chat.id,epoch).is_err());
        resumed.recheck(&f.chat,false).unwrap();resumed.release_on_terminal().unwrap();
    }
    #[test]
    fn settled_assignment_can_move_after_context_changes() {
        let f = fixture();
        enable(&f);
        let authority = select(&f);
        let lease = authority.acquire(&f.chat, false).unwrap();
        let epoch = lease.receipt().lease_epoch.unwrap();
        let mut previous = f.chat.clone();
        previous.model.as_mut().unwrap().context_tokens += 1024;
        previous.state = RecordState::Deleted;
        let mut next = f.chat.clone();
        next.id = uuid::Uuid::new_v4().to_string();
        next.conversation_id = local_ai_core::ConversationId::new();
        let mut wrong_slot = previous.clone();
        wrong_slot.agent_id = "D2".into();
        assert!(authority.reassign_settled(&wrong_slot, &next, epoch).is_err());
        assert!(authority.inspect_for_chat(&previous, false).is_err());
        authority.reassign_settled(&previous, &next, epoch).unwrap();
        assert!(lease.release_on_terminal().is_err());
        let next_lease = authority.acquire(&next, false).unwrap();
        assert_eq!(next_lease.receipt().lease_epoch, Some(epoch + 1));
    }

    #[test]
    fn native_assignment_config_and_concurrent_epoch_changes_do_not_steal() {
        let f=fixture();enable(&f);let authority=select(&f);let old=authority.acquire(&f.chat,false).unwrap();
        let epoch=old.receipt().lease_epoch.unwrap();let first=uuid::Uuid::new_v4().to_string();let second=uuid::Uuid::new_v4().to_string();
        assert!(agents::reassign_native_lease(&f.root,"D1",&f.chat.id,epoch,&first,&Sha256Digest::hash(b"wrong configuration").to_string()).is_err());
        let a=f.root.clone();let b=f.root.clone();let old_a=f.chat.id.clone();let old_b=old_a.clone();let hash=authority.config_hash.to_string();let hash_b=hash.clone();
        let one=std::thread::spawn(move||agents::reassign_native_lease(&a,"D1",&old_a,epoch,&first,&hash));
        let two=std::thread::spawn(move||agents::reassign_native_lease(&b,"D1",&old_b,epoch,&second,&hash_b));
        let first_result=one.join().unwrap();let second_result=two.join().unwrap();
        let successes=usize::from(first_result.is_ok())+usize::from(second_result.is_ok());
        assert_eq!(successes,1,"concurrent reassignment results: first={first_result:?}; second={second_result:?}");assert_eq!(authority.inspect().unwrap().lease_epoch,epoch+1);
        assert!(old.release_on_terminal().is_err());
    }

}
