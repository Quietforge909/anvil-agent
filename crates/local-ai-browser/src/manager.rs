use crate::{
    BrowserActionReceipt, BrowserCommand, BrowserDownloadReceipt, BrowserEngine,
    BrowserEngineFailure, BrowserInput, BrowserInterruptionRecoveryDisposition,
    BrowserInterruptionRecoveryReceipt, BrowserManagerProfile, BrowserNetworkScope,
    BrowserSemanticSnapshot, BrowserSessionCloseReceipt, BrowserSessionReceipt,
    BrowserSnapshotReceipt, BrowserSnapshotTrust, BrowserUrlEvidence, RawBrowserDownload,
    RawBrowserSnapshot,
};
use local_ai_core::{BrowserSessionId, CredentialHandleId, Sha256Digest};
use local_ai_store::{EvidenceError, EvidenceStore};
use local_ai_vault::{CredentialVault, SecretValue, VaultError};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use thiserror::Error;
use url::Url;

const PROFILE_VERSION: u32 = 1;
const RECEIPT_VERSION: u32 = 1;
const MAX_TEXT_BYTES: usize = 1024 * 1024;
const MAX_REDIRECTS: usize = 32;
const MAX_BLOCKED_ORIGINS: usize = 256;
const MAX_DOWNLOADS_PER_ACTION: usize = 32;
const MAX_DIALOGS_PER_ACTION: usize = 16;

struct ActiveSession {
    headless: bool,
    engine_handle: String,
    network_scope: BrowserNetworkScope,
    sequence: u64,
    current_snapshot_sha256: Sha256Digest,
    current_snapshot: BrowserSnapshotReceipt,
    requires_reconciliation: bool,
    observation_recovery_allowed: bool,
    refresh_requested: bool,
    has_element_refs: bool,
    state_binding: Option<StateBinding>,
    persisted_state: Option<PersistedState>,
    upload_artifacts: BTreeMap<String, crate::BrowserUploadReceipt>,
}

impl ActiveSession {
    fn blocks_unreconciled_action(&self, command: &BrowserCommand) -> bool {
        self.requires_reconciliation
            && !matches!(command, BrowserCommand::ReadText { .. })
            && !(self.observation_recovery_allowed && matches!(command, BrowserCommand::Observe))
    }
}

#[derive(Clone)]
struct StateBinding {
    handle_id: CredentialHandleId,
    field: String,
}

#[derive(Clone, Copy)]
struct PersistedState {
    version: u64,
    ciphertext_sha256: Sha256Digest,
}

struct RetainedAction {
    elapsed_ms: u64,
    redirect_chain: Vec<BrowserUrlEvidence>,
    blocked_origins: Vec<String>,
    dialogs: Vec<crate::BrowserDialog>,
    snapshot: BrowserSnapshotReceipt,
    has_element_refs: bool,
    downloads: Vec<BrowserDownloadReceipt>,
    command_sha256: Sha256Digest,
}

#[derive(Serialize)]
struct SnapshotIdentity<'a> {
    sequence: u64,
    page_id: &'a str,
    url: &'a str,
    title: &'a str,
    aria_snapshot_sha256: Sha256Digest,
    screenshot_sha256: Option<Sha256Digest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    access: Option<&'a local_ai_core::web_access::WebAccess>,
}

pub struct BrowserSessionManager<'a, E> {
    engine: E,
    evidence: &'a EvidenceStore,
    profile: BrowserManagerProfile,
    profile_sha256: Sha256Digest,
    sessions: BTreeMap<BrowserSessionId, ActiveSession>,
}

/// Read-only resource state; inspecting it neither observes the page nor retries an action.
pub struct BrowserSessionAvailability {
    pub headless: bool,
    pub visible_mode_configured: Option<bool>,
    pub browser_session_id: BrowserSessionId,
    pub requires_reconciliation: bool,
    pub observation_recovery_allowed: bool,
    /// A rejected argument needs a fresh observation; no action was issued.
    pub refresh_requested: bool,
    pub has_element_refs: bool,
    pub current_snapshot_sha256: Sha256Digest,
    pub current_url: String,
    pub page_id: String,
    pub access: Option<local_ai_core::web_access::WebAccess>,
}

impl<'a, E: BrowserEngine> BrowserSessionManager<'a, E> {
    #[must_use]
    pub fn visible_browsing_configured(&self) -> Option<bool> {
        self.engine.visible_browsing_configured()
    }
    /// Public identities of sessions currently owned by this manager.
    #[must_use]
    pub fn active_session_ids(&self) -> Vec<BrowserSessionId> {
        self.sessions.keys().copied().collect()
    }

    #[must_use]
    pub fn session_availability(&self) -> Vec<BrowserSessionAvailability> {
        self.sessions.iter().map(|(id, session)| BrowserSessionAvailability {
            headless: session.headless,
            visible_mode_configured: self.visible_browsing_configured(),
            browser_session_id: *id,
            requires_reconciliation: session.requires_reconciliation,
            observation_recovery_allowed: session.observation_recovery_allowed,
            refresh_requested: session.refresh_requested,
            has_element_refs: session.has_element_refs,
            current_snapshot_sha256: session.current_snapshot_sha256,
            current_url: session.current_snapshot.url.display_url.clone(),
            page_id: session.current_snapshot.page_id.clone(),
            access: session.current_snapshot.access.clone(),
        }).collect()
    }

    /// Construct a session manager after binding an exact engine and staging
    /// root to its profile.
    ///
    /// # Errors
    ///
    /// Returns [`BrowserSessionManagerError`] for an invalid profile, runtime
    /// identity mismatch, unsafe staging directory, or profile serialization
    /// failure.
    pub fn new(
        engine: E,
        evidence: &'a EvidenceStore,
        mut profile: BrowserManagerProfile,
    ) -> Result<Self, BrowserSessionManagerError> {
        validate_profile(&mut profile)?;
        if engine.identity() != &profile.engine {
            return Err(BrowserSessionManagerError::EngineIdentityMismatch);
        }
        let profile_sha256 = Sha256Digest::hash(&serde_json::to_vec(&profile)?);
        Ok(Self {
            engine,
            evidence,
            profile,
            profile_sha256,
            sessions: BTreeMap::new(),
        })
    }

    #[must_use]
    pub const fn profile(&self) -> &BrowserManagerProfile {
        &self.profile
    }

    #[must_use]
    pub const fn profile_sha256(&self) -> Sha256Digest {
        self.profile_sha256
    }

    #[must_use]
    pub fn active_sessions(&self) -> usize {
        self.sessions.len()
    }

    /// Quarantine one session after an interrupted non-idempotent action.
    ///
    /// A confirmed context close removes only the affected session. If the
    /// shared adapter is unavailable or cannot confirm closure, the manager
    /// terminates it and forgets every context so no uncertain page can keep
    /// acting or receive a repeated command.
    pub fn quarantine_interrupted_session(
        &mut self,
        browser_session_id: BrowserSessionId,
    ) -> BrowserInterruptionRecoveryReceipt {
        let engine_was_live = self.engine.is_live();
        let mut disposition = BrowserInterruptionRecoveryDisposition::SessionNotPresent;
        let mut quarantined_session_count = 0_u64;

        if self.engine.is_deferred() && self.sessions.is_empty() {
            // A fresh deferred adapter has no uncertain effects to terminate.
            // Leave it available for a later explicit browser.start call.
        } else if !engine_was_live {
            disposition = if self.engine.terminate() {
                BrowserInterruptionRecoveryDisposition::EngineTerminated
            } else {
                BrowserInterruptionRecoveryDisposition::EngineCleanupUnconfirmed
            };
            quarantined_session_count = u64::try_from(self.sessions.len()).unwrap_or(u64::MAX);
            self.sessions.clear();
        } else if let Some(engine_handle) = self
            .sessions
            .get(&browser_session_id)
            .map(|session| session.engine_handle.clone())
        {
            if self
                .engine
                .close(&engine_handle, self.profile.maximum_timeout_ms)
                .is_ok()
            {
                disposition = BrowserInterruptionRecoveryDisposition::ContextClosed;
                self.sessions.remove(&browser_session_id);
                quarantined_session_count = 1;
            } else {
                disposition = if self.engine.terminate() {
                    BrowserInterruptionRecoveryDisposition::EngineTerminated
                } else {
                    BrowserInterruptionRecoveryDisposition::EngineCleanupUnconfirmed
                };
                quarantined_session_count = u64::try_from(self.sessions.len()).unwrap_or(u64::MAX);
                self.sessions.clear();
            }
        }

        BrowserInterruptionRecoveryReceipt {
            version: RECEIPT_VERSION,
            browser_session_id,
            disposition,
            engine_was_live,
            quarantined_session_count,
            remaining_active_sessions: u64::try_from(self.sessions.len()).unwrap_or(u64::MAX),
        }
    }

    /// Open one exact action-browser session.
    ///
    /// # Errors
    ///
    /// Returns [`BrowserSessionManagerError`] when the request is invalid,
    /// capacity is exhausted, the identity already exists, engine startup
    /// fails, or the initial snapshot cannot be retained.
    pub fn start(
        &mut self,
        request: &crate::BrowserSessionRequest,
        opened_at_ms: i64,
    ) -> Result<BrowserSessionReceipt, BrowserSessionManagerError> {
        self.start_internal(request, opened_at_ms, None)
    }

    pub fn start_with_vault(
        &mut self,
        request: &crate::BrowserSessionRequest,
        vault: &mut CredentialVault,
        opened_at_ms: i64,
    ) -> Result<BrowserSessionReceipt, BrowserSessionManagerError> {
        self.start_internal(request, opened_at_ms, Some(vault))
    }

    fn start_internal(
        &mut self,
        request: &crate::BrowserSessionRequest,
        opened_at_ms: i64,
        vault: Option<&mut CredentialVault>,
    ) -> Result<BrowserSessionReceipt, BrowserSessionManagerError> {
        validate_session_request(request)?;
        validate_network_scope_ceiling(
            &request.network_scope,
            &self.profile.authorized_network_scope,
        )?;
        if opened_at_ms <= 0 {
            return Err(BrowserSessionManagerError::InvalidTimestamp);
        }
        if self.sessions.contains_key(&request.browser_session_id) {
            return Err(BrowserSessionManagerError::SessionExists {
                session_id: request.browser_session_id,
            });
        }
        if self.sessions.len() >= self.profile.maximum_sessions {
            return Err(BrowserSessionManagerError::SessionCapacity);
        }
        let restored_state = resolve_session_state(
            &self.profile,
            &request.state_mode,
            vault.map(|vault| (vault, opened_at_ms)),
        )?;
        let raw = match self.engine.start(
            request,
            restored_state.as_ref(),
            self.profile.maximum_timeout_ms,
        ) {
            Ok(raw) => raw,
            Err(error) => {
                if !self.engine.is_live() {
                    self.sessions.clear();
                }
                return Err(error.into());
            }
        };
        let engine_handle = raw.engine_session_handle.clone();
        let has_element_refs = contains_element_ref(&raw.initial_snapshot.aria_snapshot);
        let initial_result = (|| {
            validate_engine_handle(&raw.engine_session_handle)?;
            validate_snapshot_scope(&raw.initial_snapshot, &request.network_scope)?;
            retain_snapshot(self.evidence, &self.profile, 0, raw.initial_snapshot)
        })();
        let initial_snapshot = match initial_result {
            Ok(snapshot) => snapshot,
            Err(error) => {
                let _ = self
                    .engine
                    .close(&engine_handle, self.profile.maximum_timeout_ms);
                return Err(error);
            }
        };
        self.sessions.insert(
            request.browser_session_id,
            ActiveSession {
                upload_artifacts: BTreeMap::new(),
                headless: request.headless,
                engine_handle: raw.engine_session_handle,
                network_scope: request.network_scope.clone(),
                sequence: 0,
                current_snapshot_sha256: initial_snapshot.snapshot_sha256,
                current_snapshot: initial_snapshot.clone(),
                requires_reconciliation: false,
                observation_recovery_allowed: false,
                refresh_requested: false,
                has_element_refs,
                state_binding: state_binding(&request.state_mode),
                persisted_state: None,
            },
        );
        Ok(BrowserSessionReceipt {
            version: RECEIPT_VERSION,
            browser_session_id: request.browser_session_id,
            engine: self.profile.engine.clone(),
            network_scope: request.network_scope.clone(),
            state_mode: request.state_mode.clone(),
            headless: request.headless,
            viewport_width: request.viewport_width,
            viewport_height: request.viewport_height,
            opened_at_ms,
            initial_snapshot,
        })
    }

    /// Execute one browser-only command and retain the resulting semantic page
    /// snapshot, screenshot, downloads, redirects, and dialogs.
    ///
    /// # Errors
    ///
    /// Returns [`BrowserSessionManagerError`] when the session or command is
    /// invalid, an element reference is stale, the engine fails, or returned
    /// evidence violates the configured bounds.
    pub fn execute(
        &mut self,
        browser_session_id: BrowserSessionId,
        command: &BrowserCommand,
    ) -> Result<BrowserActionReceipt, BrowserSessionManagerError> {
        self.execute_internal(browser_session_id, command, None)
    }

    /// Execute one browser command while allowing an exact scoped credential
    /// handle to be resolved after session/snapshot preflight.
    ///
    /// # Errors
    ///
    /// Returns [`BrowserSessionManagerError`] for the ordinary browser action
    /// failures, credential scope/version/expiry failures, or a missing named
    /// field in the resolved credential.
    pub fn execute_with_vault(
        &mut self,
        browser_session_id: BrowserSessionId,
        command: &BrowserCommand,
        vault: &mut CredentialVault,
        now_ms: i64,
    ) -> Result<BrowserActionReceipt, BrowserSessionManagerError> {
        if now_ms <= 0 {
            return Err(BrowserSessionManagerError::InvalidTimestamp);
        }
        self.execute_internal(browser_session_id, command, Some((vault, now_ms)))
    }

    fn execute_internal(
        &mut self,
        browser_session_id: BrowserSessionId,
        command: &BrowserCommand,
        credential_resolution: Option<(&mut CredentialVault, i64)>,
    ) -> Result<BrowserActionReceipt, BrowserSessionManagerError> {
        if let Err(error) = validate_command(command) {
            if matches!(error, BrowserSessionManagerError::InvalidElementReference)
                && let Some(session) = self.sessions.get_mut(&browser_session_id)
            {
                session.refresh_requested = true;
            }
            return Err(error);
        }
        let session = self.sessions.get(&browser_session_id).ok_or(
            BrowserSessionManagerError::UnknownSession {
                session_id: browser_session_id,
            },
        )?;
        if session.sequence >= self.profile.maximum_actions_per_session {
            return Err(BrowserSessionManagerError::ActionCapacity);
        }
        if session.blocks_unreconciled_action(command) {
            return Err(BrowserSessionManagerError::SessionRequiresReconciliation {
                session_id: browser_session_id,
            });
        }
        validate_command_scope(command, &session.network_scope)?;
        if let Some(expected) = command.expected_snapshot_sha256()
            && expected != session.current_snapshot_sha256
        {
            let current = session.current_snapshot_sha256;
            self.sessions.get_mut(&browser_session_id).expect("known session").refresh_requested = true;
            return Err(BrowserSessionManagerError::StaleSnapshot {
                expected,
                current,
            });
        }
        if let BrowserCommand::ReadText {
            offset_bytes,
            query,
            ..
        } = command
        {
            return self.read_retained_text(
                browser_session_id,
                session,
                command,
                *offset_bytes,
                query.as_deref(),
            );
        }
        let mut uploads = Vec::new();
        if let BrowserCommand::Upload { artifact_handles, .. } = command {
            let mut total = 0usize;
            for handle in artifact_handles {
                let artifact = session.upload_artifacts.get(&handle.to_string())
                    .ok_or(BrowserSessionManagerError::InvalidCommand)?;
                let bytes = self.evidence.read_verified(artifact.sha256, artifact.bytes, 262144)?;
                total = total.checked_add(bytes.len()).ok_or(BrowserSessionManagerError::InvalidCommand)?;
                if total > 262144 { return Err(BrowserSessionManagerError::InvalidCommand); }
                uploads.push(crate::ResolvedBrowserUpload {file_name:artifact.file_name.clone(), bytes});
            }
        }
        if matches!(command, BrowserCommand::PrepareUpload { .. }) && session.upload_artifacts.len() >= 64 {
            return Err(BrowserSessionManagerError::ActionCapacity);
        }
        let prepared_upload = if let BrowserCommand::PrepareUpload { file_name, text } = command {
            let retained = self.evidence.put_bytes(text.as_bytes())?;
            Some(crate::BrowserUploadReceipt {
                handle: local_ai_core::ResourceId::parse(format!("browser-upload:{browser_session_id}-{}", session.sequence + 1))
                    .map_err(|_| BrowserSessionManagerError::InvalidCommand)?,
                file_name:file_name.clone(), bytes:retained.bytes, sha256:retained.sha256,
            })
        } else {None};
        let resolved_secret =
            resolve_command_credential(&self.profile, command, credential_resolution)?;
        let prior_snapshot_sha256 = Some(session.current_snapshot_sha256);
        let engine_handle = session.engine_handle.clone();
        let network_scope = session.network_scope.clone();
        let sequence = session
            .sequence
            .checked_add(1)
            .ok_or(BrowserSessionManagerError::ActionCapacity)?;
        let action_result = (|| {
            let raw = self.engine.execute_with_uploads(
                &engine_handle,
                if prepared_upload.is_some() { &BrowserCommand::Observe } else { command },
                resolved_secret.as_ref(),
                &uploads,
                self.profile.maximum_timeout_ms,
            )?;
            retain_raw_action(
                self.evidence,
                &self.profile,
                &network_scope,
                sequence,
                command,
                raw,
            )
        })();
        let retained = match action_result {
            Ok(action) => action,
            Err(error) => {
                if self.engine.is_live() {
                    if let Some(session) = self.sessions.get_mut(&browser_session_id) {
                        session.requires_reconciliation = true;
                        session.observation_recovery_allowed =
                            matches!(error, BrowserSessionManagerError::Engine(_));
                    }
                } else {
                    self.sessions.clear();
                }
                return Err(error);
            }
        };
        let session = self.sessions.get_mut(&browser_session_id).ok_or(
            BrowserSessionManagerError::UnknownSession {
                session_id: browser_session_id,
            },
        )?;
        session.sequence = sequence;
        session.current_snapshot_sha256 = retained.snapshot.snapshot_sha256;
        session.current_snapshot = retained.snapshot.clone();
        session.requires_reconciliation = false;
        session.observation_recovery_allowed = false;
        session.refresh_requested = false;
        session.has_element_refs = retained.has_element_refs;
        let mut upload_artifacts = Vec::new();
        if let Some(artifact) = prepared_upload {
            session.upload_artifacts.insert(artifact.handle.to_string(), artifact.clone());
            upload_artifacts.push(artifact);
        }
        for download in &retained.downloads {
            if download.bytes <= 262144 && session.upload_artifacts.len() < 64 {
                let artifact = crate::BrowserUploadReceipt {
                    handle:local_ai_core::ResourceId::parse(format!("browser-upload:{browser_session_id}-{}",download.sha256))
                        .map_err(|_| BrowserSessionManagerError::InvalidCommand)?,
                    file_name:download.suggested_filename.clone(), bytes:download.bytes, sha256:download.sha256,
                };
                session.upload_artifacts.insert(artifact.handle.to_string(),artifact.clone());
                upload_artifacts.push(artifact);
            }
        }
        Ok(BrowserActionReceipt {
            upload_artifacts,
            version: RECEIPT_VERSION,
            browser_session_id,
            sequence,
            command_sha256: retained.command_sha256,
            prior_snapshot_sha256,
            snapshot: retained.snapshot,
            redirect_chain: retained.redirect_chain,
            blocked_origins: retained.blocked_origins,
            downloads: retained.downloads,
            dialogs: retained.dialogs,
            elapsed_ms: retained.elapsed_ms,
        })
    }

    fn read_retained_text(
        &self,
        browser_session_id: BrowserSessionId,
        session: &ActiveSession,
        command: &BrowserCommand,
        offset: u64,
        query: Option<&str>,
    ) -> Result<BrowserActionReceipt, BrowserSessionManagerError> {
        let mut snapshot = session.current_snapshot.clone();
        let bytes = self.evidence.read_verified(
            snapshot.aria_snapshot_evidence_sha256,
            snapshot.aria_snapshot_bytes,
            self.profile.maximum_snapshot_bytes as u64,
        )?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| BrowserSessionManagerError::InvalidEngineOutput)?;
        snapshot.semantic_snapshot = retained_text_window(
            text,
            offset,
            query,
            self.profile.maximum_model_snapshot_bytes,
        )?;
        Ok(BrowserActionReceipt {
            version: RECEIPT_VERSION,
            browser_session_id,
            sequence: session.sequence,
            command_sha256: Sha256Digest::hash(&serde_json::to_vec(command)?),
            prior_snapshot_sha256: Some(session.current_snapshot_sha256),
            snapshot,
            redirect_chain: Vec::new(),
            blocked_origins: Vec::new(),
            downloads: Vec::new(),
            dialogs: Vec::new(),
            upload_artifacts: Vec::new(),
            elapsed_ms: 0,
        })
    }

    /// Close a live browser session and forget its engine handle.
    ///
    /// # Errors
    ///
    /// Returns [`BrowserSessionManagerError`] when the timestamp/session is
    /// invalid or the engine cannot confirm closure. A failed close keeps the
    /// session available for explicit reconciliation.
    pub fn close(
        &mut self,
        browser_session_id: BrowserSessionId,
        closed_at_ms: i64,
    ) -> Result<BrowserSessionCloseReceipt, BrowserSessionManagerError> {
        self.close_internal(browser_session_id, closed_at_ms, None)
    }

    pub fn close_with_vault(
        &mut self,
        browser_session_id: BrowserSessionId,
        vault: &mut CredentialVault,
        closed_at_ms: i64,
    ) -> Result<BrowserSessionCloseReceipt, BrowserSessionManagerError> {
        self.close_internal(browser_session_id, closed_at_ms, Some(vault))
    }

    fn close_internal(
        &mut self,
        browser_session_id: BrowserSessionId,
        closed_at_ms: i64,
        vault: Option<&mut CredentialVault>,
    ) -> Result<BrowserSessionCloseReceipt, BrowserSessionManagerError> {
        if closed_at_ms <= 0 {
            return Err(BrowserSessionManagerError::InvalidTimestamp);
        }
        let session = self.sessions.get(&browser_session_id).ok_or(
            BrowserSessionManagerError::UnknownSession {
                session_id: browser_session_id,
            },
        )?;
        let engine_handle = session.engine_handle.clone();
        let state_binding = session.state_binding.clone();
        let already_persisted = session.persisted_state;
        if let Some(binding) = state_binding
            && already_persisted.is_none()
        {
            let vault = vault.ok_or(BrowserSessionManagerError::CredentialResolutionRequired)?;
            let exported = match self
                .engine
                .export_state(&engine_handle, self.profile.maximum_timeout_ms)
            {
                Ok(exported) => exported,
                Err(error) => {
                    if self.engine.is_live() {
                        if let Some(session) = self.sessions.get_mut(&browser_session_id) {
                            session.requires_reconciliation = true;
                        }
                    } else {
                        self.sessions.clear();
                    }
                    return Err(error.into());
                }
            };
            validate_storage_state(&exported, self.profile.maximum_state_bytes)?;
            let record = vault.replace_field(
                binding.handle_id,
                &self.profile.engine.adapter_name,
                "browser.state",
                &binding.field,
                exported,
                closed_at_ms,
            )?;
            let persisted = PersistedState {
                version: record.version,
                ciphertext_sha256: record.ciphertext_sha256,
            };
            let session = self.sessions.get_mut(&browser_session_id).ok_or(
                BrowserSessionManagerError::UnknownSession {
                    session_id: browser_session_id,
                },
            )?;
            session.persisted_state = Some(persisted);
        }
        if let Err(error) = self
            .engine
            .close(&engine_handle, self.profile.maximum_timeout_ms)
        {
            if self.engine.is_live() {
                if let Some(session) = self.sessions.get_mut(&browser_session_id) {
                    session.requires_reconciliation = true;
                }
            } else {
                self.sessions.clear();
            }
            return Err(error.into());
        }
        let session = self.sessions.remove(&browser_session_id).ok_or(
            BrowserSessionManagerError::UnknownSession {
                session_id: browser_session_id,
            },
        )?;
        Ok(BrowserSessionCloseReceipt {
            version: RECEIPT_VERSION,
            browser_session_id,
            actions_completed: session.sequence,
            final_snapshot_sha256: session.current_snapshot_sha256,
            persisted_state_version: session.persisted_state.map(|state| state.version),
            persisted_state_ciphertext_sha256: session
                .persisted_state
                .map(|state| state.ciphertext_sha256),
            closed_at_ms,
        })
    }
}

impl BrowserSessionManager<'_, crate::PlaywrightProcessEngine> {
    /// Return the exact supervised adapter process attached to this manager.
    ///
    /// This read-only identity is exposed for controller supervision and
    /// process-loss qualification; browser commands still remain exclusively
    /// available through the manager.
    #[must_use]
    pub fn supervised_process_id(&self) -> Option<u32> {
        self.engine.process_id()
    }

    /// Reap and report the current supervised adapter state without issuing a
    /// browser command. A false result leaves cleanup to the manager's normal
    /// interruption-quarantine path.
    pub fn supervised_process_is_live(&mut self) -> bool {
        self.engine.is_live()
    }
}

fn validate_profile(profile: &mut BrowserManagerProfile) -> Result<(), BrowserSessionManagerError> {
    if profile.version != PROFILE_VERSION
        || profile.maximum_sessions == 0
        || profile.maximum_sessions > 64
        || profile.maximum_actions_per_session == 0
        || profile.maximum_actions_per_session > 1_000_000
        || profile.maximum_timeout_ms == 0
        || profile.maximum_timeout_ms > 60 * 60 * 1_000
        || profile.maximum_snapshot_bytes == 0
        || profile.maximum_snapshot_bytes > 64 * 1024 * 1024
        || profile.maximum_model_snapshot_bytes == 0
        || profile.maximum_model_snapshot_bytes > 256 * 1024
        || profile.maximum_model_snapshot_bytes > profile.maximum_snapshot_bytes
        || profile.maximum_screenshot_bytes == 0
        || profile.maximum_screenshot_bytes > 64 * 1024 * 1024
        || profile.maximum_download_bytes == 0
        || profile.maximum_state_bytes == 0
        || profile.maximum_state_bytes > 1024 * 1024
    {
        return Err(BrowserSessionManagerError::InvalidProfile);
    }
    validate_engine_identity(&profile.engine)?;
    validate_profile_network_scope(&profile.authorized_network_scope)?;
    profile.download_staging_root = canonical_directory(&profile.download_staging_root)?;
    Ok(())
}

fn validate_engine_identity(
    identity: &crate::BrowserEngineIdentity,
) -> Result<(), BrowserSessionManagerError> {
    for value in [
        &identity.adapter_name,
        &identity.adapter_version,
        &identity.runtime_name,
        &identity.runtime_version,
    ] {
        if value.trim().is_empty() || value.len() > 256 || value.bytes().any(|byte| byte == 0) {
            return Err(BrowserSessionManagerError::InvalidProfile);
        }
    }
    Ok(())
}

fn validate_session_request(
    request: &crate::BrowserSessionRequest,
) -> Result<(), BrowserSessionManagerError> {
    if !request.browser_session_id.is_v7()
        || !(320..=16_384).contains(&request.viewport_width)
        || !(240..=16_384).contains(&request.viewport_height)
    {
        return Err(BrowserSessionManagerError::InvalidSessionRequest);
    }
    if let BrowserNetworkScope::ExactOrigins { origins } = &request.network_scope {
        if origins.is_empty() || origins.len() > 256 {
            return Err(BrowserSessionManagerError::InvalidSessionRequest);
        }
        for origin in origins {
            let parsed = validate_http_url(origin)?;
            if parsed.path() != "/" || parsed.query().is_some() || parsed.fragment().is_some() {
                return Err(BrowserSessionManagerError::InvalidSessionRequest);
            }
        }
    }
    if let crate::BrowserStateMode::Persistent {
        state_handle_id,
        field,
    } = &request.state_mode
        && (!state_handle_id.is_v7() || !valid_credential_field(field))
    {
        return Err(BrowserSessionManagerError::InvalidSessionRequest);
    }
    Ok(())
}

fn validate_profile_network_scope(
    scope: &BrowserNetworkScope,
) -> Result<(), BrowserSessionManagerError> {
    if let BrowserNetworkScope::ExactOrigins { origins } = scope {
        if origins.is_empty() || origins.len() > 256 {
            return Err(BrowserSessionManagerError::InvalidProfile);
        }
        for origin in origins {
            let parsed = validate_http_url(origin)
                .map_err(|_| BrowserSessionManagerError::InvalidProfile)?;
            if parsed.path() != "/" || parsed.query().is_some() || parsed.fragment().is_some() {
                return Err(BrowserSessionManagerError::InvalidProfile);
            }
        }
    }
    Ok(())
}

fn validate_network_scope_ceiling(
    requested: &BrowserNetworkScope,
    authorized: &BrowserNetworkScope,
) -> Result<(), BrowserSessionManagerError> {
    let allowed = match (requested, authorized) {
        (_, BrowserNetworkScope::PublicInternet) => true,
        (
            BrowserNetworkScope::ExactOrigins { origins: requested },
            BrowserNetworkScope::ExactOrigins {
                origins: authorized,
            },
        ) => requested.iter().all(|requested| {
            validate_http_url(requested).is_ok_and(|requested| {
                let requested = requested.origin().ascii_serialization();
                authorized.iter().any(|authorized| {
                    validate_http_url(authorized).is_ok_and(|authorized| {
                        authorized.origin().ascii_serialization() == requested
                    })
                })
            })
        }),
        (BrowserNetworkScope::PublicInternet, BrowserNetworkScope::ExactOrigins { .. }) => false,
    };
    if allowed {
        Ok(())
    } else {
        Err(BrowserSessionManagerError::NetworkScopeEscalation)
    }
}

fn validate_command(command: &BrowserCommand) -> Result<(), BrowserSessionManagerError> {
    match command {
        BrowserCommand::ReadText { query, .. } => {
            if let Some(query) = query {
                validate_text(query, 256)?;
            }
        }
        BrowserCommand::Navigate { url, .. } | BrowserCommand::NewPage { url: Some(url) } => {
            validate_http_url(url)?;
        }
        BrowserCommand::Click {
            element_ref,
            click_count,
            ..
        } => {
            validate_element_ref(element_ref)?;
            if !(1..=3).contains(click_count) {
                return Err(BrowserSessionManagerError::InvalidCommand);
            }
        }
        BrowserCommand::Fill {
            element_ref, input, ..
        } => {
            validate_element_ref(element_ref)?;
            validate_input(input)?;
        }
        BrowserCommand::Press {
            element_ref, key, ..
        } => {
            if let Some(element_ref) = element_ref {
                validate_element_ref(element_ref)?;
            }
            validate_text(key, 256)?;
        }
        BrowserCommand::Select {
            element_ref,
            values,
            ..
        } => {
            validate_element_ref(element_ref)?;
            if values.is_empty() || values.len() > 256 {
                return Err(BrowserSessionManagerError::InvalidCommand);
            }
            for value in values {
                validate_text(value, 4_096)?;
            }
        }
        BrowserCommand::PrepareUpload { file_name, text } => {
            validate_filename(file_name)?;
            if text.len() > 262144 { return Err(BrowserSessionManagerError::InvalidCommand); }
        }
        BrowserCommand::Hover { element_ref, .. } => validate_element_ref(element_ref)?,
        BrowserCommand::Drag { element_ref, target_ref, .. } => {
            validate_element_ref(element_ref)?; validate_element_ref(target_ref)?;
        }
        BrowserCommand::Scroll { delta_x, delta_y, .. } => {
            if delta_x.unsigned_abs() > 10000 || delta_y.unsigned_abs() > 10000 {
                return Err(BrowserSessionManagerError::InvalidCommand);
            }
        }
        BrowserCommand::SetDialogHandler { dialog_type, message, prompt_text, .. } => {
            if !matches!(dialog_type.as_str(), "alert"|"confirm"|"prompt"|"beforeunload") {
                return Err(BrowserSessionManagerError::InvalidCommand);
            }
            validate_text(message,2048)?;
            if let Some(text)=prompt_text { validate_text(text,4096)?; }
        }
        BrowserCommand::Upload {
            element_ref,
            artifact_handles,
            ..
        } => {
            validate_element_ref(element_ref)?;
            if artifact_handles.is_empty() || artifact_handles.len() > 64 {
                return Err(BrowserSessionManagerError::InvalidCommand);
            }
        }
        BrowserCommand::SwitchPage { page_id } | BrowserCommand::ClosePage { page_id } => {
            validate_text(page_id, 512)?;
        }
        BrowserCommand::HandleDialog { prompt_text, .. } => {
            if let Some(prompt_text) = prompt_text {
                validate_input(prompt_text)?;
            }
        }
        BrowserCommand::Observe
        | BrowserCommand::Capture { .. }
        | BrowserCommand::Back { .. }
        | BrowserCommand::Forward { .. }
        | BrowserCommand::NewPage { url: None } => {}
    }
    Ok(())
}

fn validate_input(input: &BrowserInput) -> Result<(), BrowserSessionManagerError> {
    match input {
        BrowserInput::Literal { value } => validate_text(value, MAX_TEXT_BYTES)?,
        BrowserInput::SecretHandle { handle_id, field } => {
            if !handle_id.is_v7() || !valid_credential_field(field) {
                return Err(BrowserSessionManagerError::InvalidCommand);
            }
        }
    }
    Ok(())
}

fn valid_credential_field(field: &str) -> bool {
    !field.is_empty()
        && field.len() <= 128
        && field.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-' | b'_')
        })
}

fn state_binding(state_mode: &crate::BrowserStateMode) -> Option<StateBinding> {
    match state_mode {
        crate::BrowserStateMode::Disposable => None,
        crate::BrowserStateMode::Persistent {
            state_handle_id,
            field,
        } => Some(StateBinding {
            handle_id: *state_handle_id,
            field: field.clone(),
        }),
    }
}

fn resolve_session_state(
    profile: &BrowserManagerProfile,
    state_mode: &crate::BrowserStateMode,
    credential_resolution: Option<(&mut CredentialVault, i64)>,
) -> Result<Option<SecretValue>, BrowserSessionManagerError> {
    let crate::BrowserStateMode::Persistent {
        state_handle_id,
        field,
    } = state_mode
    else {
        return Ok(None);
    };
    let (vault, now_ms) =
        credential_resolution.ok_or(BrowserSessionManagerError::CredentialResolutionRequired)?;
    let state = vault.resolve_field(
        *state_handle_id,
        &profile.engine.adapter_name,
        "browser.state",
        field,
        now_ms,
    )?;
    validate_storage_state(&state, profile.maximum_state_bytes)?;
    Ok(Some(state))
}

fn validate_storage_state(
    state: &SecretValue,
    maximum_bytes: usize,
) -> Result<(), BrowserSessionManagerError> {
    if state.expose().is_empty() || state.expose().len() > maximum_bytes {
        return Err(BrowserSessionManagerError::InvalidStorageState);
    }
    let value: serde_json::Value = serde_json::from_slice(state.expose())
        .map_err(|_| BrowserSessionManagerError::InvalidStorageState)?;
    let object = value
        .as_object()
        .ok_or(BrowserSessionManagerError::InvalidStorageState)?;
    if !object
        .get("cookies")
        .is_some_and(serde_json::Value::is_array)
        || !object
            .get("origins")
            .is_some_and(serde_json::Value::is_array)
    {
        return Err(BrowserSessionManagerError::InvalidStorageState);
    }
    Ok(())
}

fn credential_reference(
    command: &BrowserCommand,
) -> Result<
    Option<(local_ai_core::CredentialHandleId, &str, &'static str)>,
    BrowserSessionManagerError,
> {
    match command {
        BrowserCommand::Fill {
            input: BrowserInput::SecretHandle { handle_id, field },
            ..
        } => Ok(Some((*handle_id, field, "browser.fill"))),
        BrowserCommand::HandleDialog {
            prompt_text: Some(BrowserInput::SecretHandle { .. }),
            ..
        } => Err(BrowserSessionManagerError::UnsupportedCredentialTarget),
        BrowserCommand::Observe
        | BrowserCommand::ReadText { .. }
        | BrowserCommand::Capture { .. }
        | BrowserCommand::Navigate { .. }
        | BrowserCommand::Click { .. }
        | BrowserCommand::Fill {
            input: BrowserInput::Literal { .. },
            ..
        }
        | BrowserCommand::Press { .. }
        | BrowserCommand::Select { .. }
        | BrowserCommand::Upload { .. }
        | BrowserCommand::Back { .. }
        | BrowserCommand::Forward { .. }
        | BrowserCommand::NewPage { .. }
        | BrowserCommand::SwitchPage { .. }
        | BrowserCommand::ClosePage { .. }
        | BrowserCommand::PrepareUpload { .. }
        | BrowserCommand::Hover { .. }
        | BrowserCommand::Drag { .. }
        | BrowserCommand::Scroll { .. }
        | BrowserCommand::SetDialogHandler { .. }
        | BrowserCommand::HandleDialog { .. } => Ok(None),
    }
}

fn resolve_command_credential(
    profile: &BrowserManagerProfile,
    command: &BrowserCommand,
    credential_resolution: Option<(&mut CredentialVault, i64)>,
) -> Result<Option<SecretValue>, BrowserSessionManagerError> {
    let Some((handle_id, field, operation)) = credential_reference(command)? else {
        return Ok(None);
    };
    let (vault, now_ms) =
        credential_resolution.ok_or(BrowserSessionManagerError::CredentialResolutionRequired)?;
    vault
        .resolve_field(
            handle_id,
            &profile.engine.adapter_name,
            operation,
            field,
            now_ms,
        )
        .map(Some)
        .map_err(|error| match error {
            VaultError::CredentialFieldNotFound => {
                BrowserSessionManagerError::CredentialFieldMissing
            }
            other => BrowserSessionManagerError::Credential(other),
        })
}

fn validate_element_ref(value: &str) -> Result<(), BrowserSessionManagerError> {
    if value.is_empty()
        || value.len() > 256
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':'))
    {
        return Err(BrowserSessionManagerError::InvalidElementReference);
    }
    Ok(())
}

fn contains_element_ref(text: &str) -> bool {
    text.split("[ref=").skip(1).any(|tail| {
        tail.split_once(']').is_some_and(|(reference, _)| validate_element_ref(reference).is_ok())
    })
}

fn retain_raw_action(
    evidence: &EvidenceStore,
    profile: &BrowserManagerProfile,
    network_scope: &BrowserNetworkScope,
    sequence: u64,
    command: &BrowserCommand,
    raw: crate::RawBrowserAction,
) -> Result<RetainedAction, BrowserSessionManagerError> {
    validate_raw_action(&raw, network_scope)?;
    if matches!(command, BrowserCommand::Capture { .. }) && raw.snapshot.screenshot_png.is_none() {
        return Err(BrowserSessionManagerError::CaptureUnavailable);
    }
    let crate::RawBrowserAction {
        elapsed_ms,
        snapshot,
        redirect_chain,
        blocked_origins,
        downloads,
        dialogs,
    } = raw;
    let has_element_refs = contains_element_ref(&snapshot.aria_snapshot);
    let snapshot = retain_snapshot(evidence, profile, sequence, snapshot)?;
    let redirect_chain = redirect_chain
        .iter()
        .map(|url| url_evidence(url))
        .collect::<Result<Vec<_>, _>>()?;
    let mut retained_downloads = Vec::with_capacity(downloads.len());
    for download in downloads {
        retained_downloads.push(retain_download(evidence, profile, download)?);
    }
    Ok(RetainedAction {
        elapsed_ms,
        redirect_chain,
        blocked_origins,
        dialogs,
        snapshot,
        has_element_refs,
        downloads: retained_downloads,
        command_sha256: Sha256Digest::hash(&serde_json::to_vec(command)?),
    })
}

fn validate_raw_action(
    raw: &crate::RawBrowserAction,
    scope: &BrowserNetworkScope,
) -> Result<(), BrowserSessionManagerError> {
    if raw.redirect_chain.len() > MAX_REDIRECTS
        || raw.blocked_origins.len() > MAX_BLOCKED_ORIGINS
        || raw.downloads.len() > MAX_DOWNLOADS_PER_ACTION
        || raw.dialogs.len() > MAX_DIALOGS_PER_ACTION
    {
        return Err(BrowserSessionManagerError::InvalidEngineOutput);
    }
    for url in &raw.redirect_chain {
        validate_url_scope(url, scope)?;
    }
    let mut blocked_origins = BTreeSet::new();
    for origin in &raw.blocked_origins {
        let parsed = validate_http_url(origin)?;
        let actual_origin = parsed.origin().ascii_serialization();
        let incorrectly_reported_as_blocked = match scope {
            BrowserNetworkScope::PublicInternet => true,
            BrowserNetworkScope::ExactOrigins { origins } => origins.iter().any(|allowed| {
                validate_http_url(allowed)
                    .is_ok_and(|allowed| allowed.origin().ascii_serialization() == actual_origin)
            }),
        };
        if parsed.path() != "/"
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || incorrectly_reported_as_blocked
            || !blocked_origins.insert(actual_origin)
        {
            return Err(BrowserSessionManagerError::InvalidEngineOutput);
        }
    }
    validate_snapshot_scope(&raw.snapshot, scope)?;
    for download in &raw.downloads {
        validate_download_url_scope(&download.url, scope)?;
    }
    for dialog in &raw.dialogs {
        validate_text(&dialog.dialog_type, 128)?;
        validate_text(&dialog.message, MAX_TEXT_BYTES)?;
    }
    Ok(())
}

fn validate_command_scope(
    command: &BrowserCommand,
    scope: &BrowserNetworkScope,
) -> Result<(), BrowserSessionManagerError> {
    match command {
        BrowserCommand::Navigate { url, .. } | BrowserCommand::NewPage { url: Some(url) } => {
            validate_url_scope(url, scope)
        }
        BrowserCommand::Observe
        | BrowserCommand::ReadText { .. }
        | BrowserCommand::Capture { .. }
        | BrowserCommand::Click { .. }
        | BrowserCommand::Fill { .. }
        | BrowserCommand::Press { .. }
        | BrowserCommand::Select { .. }
        | BrowserCommand::Upload { .. }
        | BrowserCommand::Back { .. }
        | BrowserCommand::Forward { .. }
        | BrowserCommand::NewPage { url: None }
        | BrowserCommand::SwitchPage { .. }
        | BrowserCommand::ClosePage { .. }
        | BrowserCommand::PrepareUpload { .. }
        | BrowserCommand::Hover { .. }
        | BrowserCommand::Drag { .. }
        | BrowserCommand::Scroll { .. }
        | BrowserCommand::SetDialogHandler { .. }
        | BrowserCommand::HandleDialog { .. } => Ok(()),
    }
}

fn validate_snapshot_scope(
    snapshot: &RawBrowserSnapshot,
    scope: &BrowserNetworkScope,
) -> Result<(), BrowserSessionManagerError> {
    if snapshot.url == "about:blank" {
        return Ok(());
    }
    validate_url_scope(&snapshot.url, scope)
}

fn validate_url_scope(
    value: &str,
    scope: &BrowserNetworkScope,
) -> Result<(), BrowserSessionManagerError> {
    let parsed = validate_http_url(value)?;
    if let BrowserNetworkScope::ExactOrigins { origins } = scope {
        let actual = parsed.origin().ascii_serialization();
        let allowed = origins.iter().any(|origin| {
            validate_http_url(origin)
                .is_ok_and(|allowed| allowed.origin().ascii_serialization() == actual)
        });
        if !allowed {
            return Err(BrowserSessionManagerError::NetworkScopeViolation {
                url: url_evidence(value)?.display_url,
            });
        }
    }
    Ok(())
}

fn validate_download_url_scope(
    value: &str,
    scope: &BrowserNetworkScope,
) -> Result<(), BrowserSessionManagerError> {
    if validate_http_url(value).is_ok() {
        return validate_url_scope(value, scope);
    }
    let embedded = validate_blob_http_url(value)?;
    if let BrowserNetworkScope::ExactOrigins { origins } = scope {
        let actual = embedded.origin().ascii_serialization();
        let allowed = origins.iter().any(|origin| {
            validate_http_url(origin)
                .is_ok_and(|allowed| allowed.origin().ascii_serialization() == actual)
        });
        if !allowed {
            return Err(BrowserSessionManagerError::NetworkScopeViolation {
                url: download_url_evidence(value)?.display_url,
            });
        }
    }
    Ok(())
}

fn retain_snapshot(
    evidence: &EvidenceStore,
    profile: &BrowserManagerProfile,
    sequence: u64,
    raw: RawBrowserSnapshot,
) -> Result<BrowserSnapshotReceipt, BrowserSessionManagerError> {
    validate_text(&raw.page_id, 512)?;
    if raw.page_response.as_ref().is_some_and(|response| !(100..=599).contains(&response.http_status)) {
        return Err(BrowserSessionManagerError::InvalidEngineOutput);
    }
    let access = raw.page_response.as_ref().map(|response|
        local_ai_core::web_access::WebAccess::from_response(response.http_status, response.challenge));
    validate_snapshot_url(&raw.url)?;
    let url = url_evidence(&raw.url)?;
    validate_text_allow_empty(&raw.title, 16 * 1024)?;
    let aria_snapshot = redact_aria_url_parameters(&raw.aria_snapshot);
    if aria_snapshot.is_empty() || aria_snapshot.len() > profile.maximum_snapshot_bytes {
        return Err(BrowserSessionManagerError::InvalidEngineOutput);
    }
    let semantic_snapshot =
        bounded_semantic_snapshot(&aria_snapshot, profile.maximum_model_snapshot_bytes);
    let aria = evidence.put_bytes(aria_snapshot.as_bytes())?;
    let (screenshot_bytes, screenshot_sha256, screenshot_evidence_sha256) =
        if let Some(screenshot) = raw.screenshot_png {
            if !screenshot.starts_with(b"\x89PNG\r\n\x1a\n")
                || screenshot.len() > profile.maximum_screenshot_bytes
            {
                return Err(BrowserSessionManagerError::InvalidEngineOutput);
            }
            let retained = evidence.put_bytes(&screenshot)?;
            (
                Some(retained.bytes),
                Some(retained.sha256),
                Some(retained.sha256),
            )
        } else {
            (None, None, None)
        };
    let snapshot_sha256 = Sha256Digest::hash(&serde_json::to_vec(&SnapshotIdentity {
        sequence,
        page_id: &raw.page_id,
        url: &raw.url,
        title: &raw.title,
        aria_snapshot_sha256: aria.sha256,
        screenshot_sha256,
        access: access.as_ref(),
    })?);
    Ok(BrowserSnapshotReceipt {
        sequence,
        page_id: raw.page_id,
        url,
        title: raw.title,
        aria_snapshot_bytes: aria.bytes,
        aria_snapshot_sha256: aria.sha256,
        aria_snapshot_evidence_sha256: aria.sha256,
        semantic_snapshot,
        screenshot_bytes,
        screenshot_sha256,
        screenshot_evidence_sha256,
        snapshot_sha256,
        access,
    })
}

fn bounded_semantic_snapshot(text: &str, maximum_bytes: usize) -> BrowserSemanticSnapshot {
    let end = if text.len() <= maximum_bytes {
        text.len()
    } else {
        let mut boundary = maximum_bytes;
        while !text.is_char_boundary(boundary) {
            boundary -= 1;
        }
        boundary
    };
    BrowserSemanticSnapshot {
        trust: BrowserSnapshotTrust::UntrustedWebContent,
        text: text[..end].to_owned(),
        returned_bytes: u64::try_from(end).unwrap_or(u64::MAX),
        truncated: end != text.len(),
        text_window: None,
    }
}

fn retained_text_window(
    text: &str,
    offset: u64,
    query: Option<&str>,
    maximum_bytes: usize,
) -> Result<BrowserSemanticSnapshot, BrowserSessionManagerError> {
    if let Some(query) = query {
        validate_text(query, maximum_bytes.min(256))?;
    }
    let mut start = usize::try_from(offset)
        .ok()
        .filter(|offset| *offset <= text.len())
        .ok_or(BrowserSessionManagerError::InvalidCommand)?;
    while !text.is_char_boundary(start) {
        start -= 1;
    }
    let query_matched = query.map(|query| {
        let found = text.as_bytes()[start..]
            .windows(query.len())
            .position(|candidate| candidate.eq_ignore_ascii_case(query.as_bytes()));
        if let Some(index) = found {
            start = (start + index).saturating_sub((maximum_bytes / 4).min(512));
            while !text.is_char_boundary(start) {
                start -= 1;
            }
        }
        found.is_some()
    });
    let mut end = start.saturating_add(maximum_bytes).min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    if end == start && start < text.len() {
        return Err(BrowserSessionManagerError::InvalidCommand);
    }
    Ok(BrowserSemanticSnapshot {
        trust: BrowserSnapshotTrust::UntrustedWebContent,
        text: text[start..end].to_owned(),
        returned_bytes: (end - start) as u64,
        truncated: start > 0 || end < text.len(),
        text_window: Some(crate::BrowserTextWindow {
            offset_bytes: start as u64,
            next_offset_bytes: (end < text.len()).then_some(end as u64),
            total_bytes: text.len() as u64,
            query_matched,
        }),
    })
}

fn redact_aria_url_parameters(text: &str) -> String {
    let trailing_newline = text.ends_with('\n');
    let mut redacted = text
        .lines()
        .map(|line| {
            let Some((indent, url)) = line.split_once("- /url: ") else {
                return line.to_owned();
            };
            if !indent.trim().is_empty() {
                return line.to_owned();
            }
            let display_url = if url.starts_with("http://") || url.starts_with("https://") {
                url_evidence(url)
                    .map_or_else(|_| "[INVALID URL]".into(), |evidence| evidence.display_url)
            } else {
                let end = url.find(['?', '#']).unwrap_or(url.len());
                url[..end].to_owned()
            };
            format!("{indent}- /url: {display_url}")
        })
        .collect::<Vec<_>>()
        .join("\n");
    if trailing_newline {
        redacted.push('\n');
    }
    redacted
}

fn retain_download(
    evidence: &EvidenceStore,
    profile: &BrowserManagerProfile,
    raw: RawBrowserDownload,
) -> Result<BrowserDownloadReceipt, BrowserSessionManagerError> {
    validate_download_url_scope(&raw.url, &profile.authorized_network_scope)?;
    let url = download_url_evidence(&raw.url)?;
    validate_filename(&raw.suggested_filename)?;
    if let Some(media_type) = &raw.media_type {
        validate_text(media_type, 256)?;
    }
    let metadata = fs::symlink_metadata(&raw.staged_path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() > profile.maximum_download_bytes
    {
        return Err(BrowserSessionManagerError::InvalidDownload);
    }
    let canonical = raw.staged_path.canonicalize()?;
    if !local_ai_host::is_canonical_path(&raw.staged_path)?
        || !canonical.starts_with(profile.download_staging_root.canonicalize()?) {
        return Err(BrowserSessionManagerError::InvalidDownload);
    }
    let retained = evidence.put_reader(File::open(&raw.staged_path)?)?;
    if retained.bytes != metadata.len() {
        return Err(BrowserSessionManagerError::InvalidDownload);
    }
    fs::remove_file(&raw.staged_path)?;
    Ok(BrowserDownloadReceipt {
        url,
        suggested_filename: raw.suggested_filename,
        media_type: raw.media_type,
        bytes: retained.bytes,
        sha256: retained.sha256,
        evidence_sha256: retained.sha256,
    })
}

fn validate_engine_handle(value: &str) -> Result<(), BrowserSessionManagerError> {
    validate_text(value, 4_096)
}

fn validate_filename(value: &str) -> Result<(), BrowserSessionManagerError> {
    if value.is_empty()
        || value.len() > 512
        || value.contains(['/', '\\', '\0'])
        || value.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(BrowserSessionManagerError::InvalidDownload);
    }
    Ok(())
}

fn validate_snapshot_url(value: &str) -> Result<(), BrowserSessionManagerError> {
    if value == "about:blank" {
        return Ok(());
    }
    validate_http_url(value).map(|_| ())
}

fn validate_http_url(value: &str) -> Result<Url, BrowserSessionManagerError> {
    if value.len() > 16 * 1024 || value.bytes().any(|byte| byte == 0) {
        return Err(BrowserSessionManagerError::InvalidUrl);
    }
    let url = Url::parse(value).map_err(|_| BrowserSessionManagerError::InvalidUrl)?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(BrowserSessionManagerError::InvalidUrl);
    }
    Ok(url)
}

fn validate_blob_http_url(value: &str) -> Result<Url, BrowserSessionManagerError> {
    if value.len() > 16 * 1024 || value.bytes().any(|byte| byte == 0) {
        return Err(BrowserSessionManagerError::InvalidUrl);
    }
    let outer = Url::parse(value).map_err(|_| BrowserSessionManagerError::InvalidUrl)?;
    if outer.scheme() != "blob" || outer.host_str().is_some() {
        return Err(BrowserSessionManagerError::InvalidUrl);
    }
    let embedded_text = value
        .strip_prefix("blob:")
        .ok_or(BrowserSessionManagerError::InvalidUrl)?;
    let embedded = validate_http_url(embedded_text)?;
    if embedded.query().is_some() {
        return Err(BrowserSessionManagerError::InvalidUrl);
    }
    let object_id = embedded
        .path()
        .strip_prefix('/')
        .filter(|value| !value.contains('/'))
        .ok_or(BrowserSessionManagerError::InvalidUrl)?;
    if !is_uuid(object_id) {
        return Err(BrowserSessionManagerError::InvalidUrl);
    }
    Ok(embedded)
}

fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

fn url_evidence(value: &str) -> Result<BrowserUrlEvidence, BrowserSessionManagerError> {
    if value == "about:blank" {
        return Ok(BrowserUrlEvidence {
            display_url: value.into(),
            full_url_sha256: Sha256Digest::hash(value.as_bytes()),
            query_redacted: false,
            fragment_redacted: false,
        });
    }
    let mut parsed = validate_http_url(value)?;
    let query_redacted = parsed.query().is_some();
    let fragment_redacted = parsed.fragment().is_some();
    parsed.set_query(None);
    parsed.set_fragment(None);
    Ok(BrowserUrlEvidence {
        display_url: parsed.to_string(),
        full_url_sha256: Sha256Digest::hash(value.as_bytes()),
        query_redacted,
        fragment_redacted,
    })
}

fn download_url_evidence(value: &str) -> Result<BrowserUrlEvidence, BrowserSessionManagerError> {
    if validate_http_url(value).is_ok() {
        return url_evidence(value);
    }
    let embedded = validate_blob_http_url(value)?;
    Ok(BrowserUrlEvidence {
        display_url: format!("blob:{}/", embedded.origin().ascii_serialization()),
        full_url_sha256: Sha256Digest::hash(value.as_bytes()),
        query_redacted: false,
        fragment_redacted: embedded.fragment().is_some(),
    })
}

fn validate_text(value: &str, maximum: usize) -> Result<(), BrowserSessionManagerError> {
    if value.is_empty() || value.len() > maximum || value.bytes().any(|byte| byte == 0) {
        return Err(BrowserSessionManagerError::InvalidCommand);
    }
    Ok(())
}

fn validate_text_allow_empty(
    value: &str,
    maximum: usize,
) -> Result<(), BrowserSessionManagerError> {
    if value.len() > maximum || value.bytes().any(|byte| byte == 0) {
        return Err(BrowserSessionManagerError::InvalidEngineOutput);
    }
    Ok(())
}

fn canonical_directory(path: &Path) -> Result<PathBuf, BrowserSessionManagerError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() || !local_ai_host::is_canonical_path(path)? {
        return Err(BrowserSessionManagerError::InvalidProfile);
    }
    Ok(path.canonicalize()?)
}

#[derive(Debug, Error)]
pub enum BrowserSessionManagerError {
    #[error("browser manager profile is invalid")]
    InvalidProfile,
    #[error("browser engine identity does not match its manager profile")]
    EngineIdentityMismatch,
    #[error("browser session request is invalid")]
    InvalidSessionRequest,
    #[error("browser command is invalid")]
    InvalidCommand,
    #[error("element_ref must be the bare reference inside [ref=e2], for example e2; omit the ref= prefix and brackets. No browser action was issued")]
    InvalidElementReference,
    #[error("browser URL is invalid or uses an unsupported scheme")]
    InvalidUrl,
    #[error("browser URL is outside the session's owner-selected network scope: {url}")]
    NetworkScopeViolation { url: String },
    #[error("browser session requested a network scope broader than its authorized profile")]
    NetworkScopeEscalation,
    #[error("browser engine output violates the bounded contract")]
    InvalidEngineOutput,
    #[error(
        "browser capture did not produce a screenshot; use the semantic snapshot or retry capture"
    )]
    CaptureUnavailable,
    #[error("browser download is unsafe, escaped staging, or exceeds its bound")]
    InvalidDownload,
    #[error("browser timestamp must be positive")]
    InvalidTimestamp,
    #[error("browser session capacity is exhausted")]
    SessionCapacity,
    #[error("browser action capacity is exhausted")]
    ActionCapacity,
    #[error("browser session {session_id} already exists")]
    SessionExists { session_id: BrowserSessionId },
    #[error("browser session {session_id} is unknown")]
    UnknownSession { session_id: BrowserSessionId },
    #[error("browser session {session_id} requires reconciliation after an unobserved action")]
    SessionRequiresReconciliation { session_id: BrowserSessionId },
    #[error("browser action referenced stale snapshot {expected}; current is {current}")]
    StaleSnapshot {
        expected: Sha256Digest,
        current: Sha256Digest,
    },
    #[error("browser command requires a scoped credential resolver")]
    CredentialResolutionRequired,
    #[error("resolved credential does not contain the requested field")]
    CredentialFieldMissing,
    #[error("credential-backed input is not supported for this browser command")]
    UnsupportedCredentialTarget,
    #[error("browser storage state is invalid or exceeds its configured bound")]
    InvalidStorageState,
    #[error("browser credential resolution failed: {0}")]
    Credential(#[from] VaultError),
    #[error(transparent)]
    Engine(#[from] BrowserEngineFailure),
    #[error("browser evidence failed: {0}")]
    Evidence(#[from] EvidenceError),
    #[error("browser I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("browser JSON failed: {0}")]
    Json(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::{
        BrowserSessionManager, BrowserSessionManagerError, bounded_semantic_snapshot,
        download_url_evidence, redact_aria_url_parameters, retained_text_window,
        validate_download_url_scope,
    };
    use crate::{
        BrowserButton, BrowserCommand, BrowserEngine, BrowserEngineFailure, BrowserEngineIdentity,
        BrowserInput, BrowserInterruptionRecoveryDisposition, BrowserManagerProfile,
        BrowserNetworkScope, BrowserSessionRequest, BrowserSnapshotTrust, BrowserStateMode,
        BrowserWaitUntil, RawBrowserAction, RawBrowserDownload, RawBrowserSession,
        RawBrowserSnapshot,
    };
    use local_ai_core::{BrowserSessionId, Sha256Digest};
    use local_ai_store::EvidenceStore;
    use local_ai_vault::{
        CredentialMaterial, CredentialVault, SecretValue, VaultError, VaultMasterKey,
    };
    use std::cell::RefCell;
    use std::collections::{BTreeMap, VecDeque};
    use std::path::Path;
    use std::rc::Rc;

    struct FakeEngine {
        identity: BrowserEngineIdentity,
        state: Rc<RefCell<FakeState>>,
    }

    #[derive(Clone, Copy)]
    enum FakeTerminationOutcome {
        Confirmed,
        Unconfirmed,
    }

    struct FakeState {
        actions: VecDeque<Result<RawBrowserAction, BrowserEngineFailure>>,
        start_calls: usize,
        execute_calls: usize,
        close_calls: usize,
        terminate_calls: usize,
        termination_outcome: FakeTerminationOutcome,
        close_fails: bool,
        die_on_execute: bool,
        live: bool,
        resolved_secrets: Vec<Option<Vec<u8>>>,
        restored_states: Vec<Option<Vec<u8>>>,
        exported_state: Vec<u8>,
    }

    impl Default for FakeState {
        fn default() -> Self {
            Self {
                actions: VecDeque::new(),
                start_calls: 0,
                execute_calls: 0,
                close_calls: 0,
                terminate_calls: 0,
                termination_outcome: FakeTerminationOutcome::Confirmed,
                close_fails: false,
                die_on_execute: false,
                live: true,
                resolved_secrets: Vec::new(),
                restored_states: Vec::new(),
                exported_state: Vec::new(),
            }
        }
    }

    impl BrowserEngine for FakeEngine {
        fn identity(&self) -> &BrowserEngineIdentity {
            &self.identity
        }

        fn start(
            &mut self,
            _request: &BrowserSessionRequest,
            restored_state: Option<&SecretValue>,
            _timeout_ms: u64,
        ) -> Result<RawBrowserSession, BrowserEngineFailure> {
            let mut state = self.state.borrow_mut();
            state.start_calls += 1;
            state
                .restored_states
                .push(restored_state.map(|value| value.expose().to_vec()));
            Ok(RawBrowserSession {
                engine_session_handle: "fixture-browser-session".into(),
                initial_snapshot: snapshot("about:blank", "Blank", "- document"),
            })
        }

        fn execute(
            &mut self,
            _engine_session_handle: &str,
            _command: &BrowserCommand,
            resolved_secret: Option<&SecretValue>,
            _timeout_ms: u64,
        ) -> Result<RawBrowserAction, BrowserEngineFailure> {
            let mut state = self.state.borrow_mut();
            state.execute_calls += 1;
            state
                .resolved_secrets
                .push(resolved_secret.map(|secret| secret.expose().to_vec()));
            if state.die_on_execute {
                state.live = false;
            }
            state.actions.pop_front().expect("queued fake action")
        }

        fn close(
            &mut self,
            _engine_session_handle: &str,
            _timeout_ms: u64,
        ) -> Result<(), BrowserEngineFailure> {
            let mut state = self.state.borrow_mut();
            state.close_calls += 1;
            if state.close_fails {
                state.live = false;
                Err(BrowserEngineFailure {
                    code: "fixture_close_failed".into(),
                    message: "fixture engine could not confirm closure".into(),
                    recoverable: false,
                })
            } else {
                Ok(())
            }
        }

        fn export_state(
            &mut self,
            _engine_session_handle: &str,
            _timeout_ms: u64,
        ) -> Result<SecretValue, BrowserEngineFailure> {
            SecretValue::new(self.state.borrow().exported_state.clone()).map_err(|error| {
                BrowserEngineFailure {
                    code: "fixture_state".into(),
                    message: error.to_string(),
                    recoverable: false,
                }
            })
        }

        fn is_live(&mut self) -> bool {
            self.state.borrow().live
        }

        fn terminate(&mut self) -> bool {
            let mut state = self.state.borrow_mut();
            state.terminate_calls += 1;
            let terminated = matches!(state.termination_outcome, FakeTerminationOutcome::Confirmed);
            if terminated {
                state.live = false;
            }
            terminated
        }
    }

    fn identity() -> BrowserEngineIdentity {
        BrowserEngineIdentity {
            adapter_name: "fixture-playwright-adapter".into(),
            adapter_version: "1.62.0".into(),
            adapter_sha256: Sha256Digest::hash(b"adapter"),
            runtime_name: "fixture-chrome".into(),
            runtime_version: "149".into(),
            runtime_sha256: Sha256Digest::hash(b"chrome"),
        }
    }

    fn profile(downloads: &Path) -> BrowserManagerProfile {
        BrowserManagerProfile {
            version: 1,
            engine: identity(),
            download_staging_root: downloads.to_owned(),
            authorized_network_scope: BrowserNetworkScope::PublicInternet,
            maximum_sessions: 2,
            maximum_actions_per_session: 100,
            maximum_timeout_ms: 30_000,
            maximum_snapshot_bytes: 1024 * 1024,
            maximum_model_snapshot_bytes: 32 * 1024,
            maximum_screenshot_bytes: 1024 * 1024,
            maximum_download_bytes: 1024 * 1024,
            maximum_state_bytes: 1024 * 1024,
        }
    }

    fn request(session_id: BrowserSessionId) -> BrowserSessionRequest {
        BrowserSessionRequest {
            browser_session_id: session_id,
            network_scope: BrowserNetworkScope::PublicInternet,
            state_mode: BrowserStateMode::Disposable,
            headless: true,
            viewport_width: 1280,
            viewport_height: 720,
        }
    }

    fn snapshot(url: &str, title: &str, aria: &str) -> RawBrowserSnapshot {
        RawBrowserSnapshot {
            page_response: None,
            page_id: "page-1".into(),
            url: url.into(),
            title: title.into(),
            aria_snapshot: aria.into(),
            screenshot_png: Some(b"\x89PNG\r\n\x1a\nfixture".to_vec()),
        }
    }

    fn action(snapshot: RawBrowserSnapshot) -> RawBrowserAction {
        RawBrowserAction {
            elapsed_ms: 25,
            snapshot,
            redirect_chain: Vec::new(),
            blocked_origins: Vec::new(),
            downloads: Vec::new(),
            dialogs: Vec::new(),
        }
    }

    #[test]
    fn retained_text_windows_page_utf8_and_find_late_facts() {
        let text = "é😀 heading\n".repeat(100) + "Cash and equivalents: 557 million\n";
        let mut offset = 0;
        let mut rebuilt = String::new();
        loop {
            let page = retained_text_window(&text, offset, None, 79).expect("window");
            assert!(page.text.len() <= 79);
            rebuilt.push_str(&page.text);
            let Some(next) = page.text_window.unwrap().next_offset_bytes else {
                break;
            };
            assert!(next > offset);
            offset = next;
        }
        assert_eq!(rebuilt, text);
        let found = retained_text_window(&text, 0, Some("cash and equivalents"), 128).unwrap();
        assert!(found.text.contains("557 million"));
        assert_eq!(found.text_window.unwrap().query_matched, Some(true));
        let missing = retained_text_window(&text, 0, Some("not in the page"), 128).unwrap();
        assert_eq!(missing.text_window.unwrap().query_matched, Some(false));
        assert!(retained_text_window(&text, u64::MAX, None, 128).is_err());
    }

    #[test]
    fn retained_browser_read_fetches_no_page_and_checks_identity_and_evidence() {
        let directory = tempfile::tempdir().unwrap();
        let downloads = directory.path().join("downloads");
        std::fs::create_dir(&downloads).unwrap();
        let evidence = EvidenceStore::open(directory.path().join("evidence")).unwrap();
        let state = Rc::new(RefCell::new(FakeState::default()));
        let text =
            "- paragraph: unrelated opening\n".repeat(2000) + "- paragraph: Cash 557 million\n";
        state.borrow_mut().actions.push_back(Ok(action(snapshot(
            "https://example.com/",
            "Report",
            &text,
        ))));
        let engine = FakeEngine {
            identity: identity(),
            state: Rc::clone(&state),
        };
        let mut manager =
            BrowserSessionManager::new(engine, &evidence, profile(&downloads)).unwrap();
        let id = BrowserSessionId::new();
        manager.start(&request(id), 10).unwrap();
        let initial = manager.execute(id, &BrowserCommand::Observe).unwrap();
        assert!(initial.snapshot.semantic_snapshot.truncated);
        assert!(!initial.snapshot.semantic_snapshot.text.contains("Cash 557"));
        let read = BrowserCommand::ReadText {
            expected_snapshot_sha256: initial.snapshot.snapshot_sha256,
            offset_bytes: 0,
            query: Some("Cash 557".into()),
        };
        let result = manager.execute(id, &read).unwrap();
        assert!(result.snapshot.semantic_snapshot.text.contains("Cash 557"));
        assert_eq!(
            result.snapshot.snapshot_sha256,
            initial.snapshot.snapshot_sha256
        );
        assert_eq!(
            result.snapshot.aria_snapshot_sha256,
            initial.snapshot.aria_snapshot_sha256
        );
        assert_eq!(state.borrow().execute_calls, 1);
        let stale = BrowserCommand::ReadText {
            expected_snapshot_sha256: Sha256Digest::hash(b"stale"),
            offset_bytes: 0,
            query: None,
        };
        assert!(matches!(
            manager.execute(id, &stale),
            Err(BrowserSessionManagerError::StaleSnapshot { .. })
        ));
        let mut corrupt = text.into_bytes();
        corrupt[0] = b'!';
        std::fs::write(
            evidence.object_path(initial.snapshot.aria_snapshot_evidence_sha256),
            corrupt,
        )
        .unwrap();
        assert!(matches!(
            manager.execute(id, &read),
            Err(BrowserSessionManagerError::Evidence(_))
        ));
        assert_eq!(state.borrow().execute_calls, 1);
    }

    #[test]
    fn model_semantic_snapshot_is_bounded_on_a_utf8_boundary_and_marked_untrusted() {
        let bounded = bounded_semantic_snapshot("abc😀def", 5);
        assert_eq!(bounded.trust, BrowserSnapshotTrust::UntrustedWebContent);
        assert_eq!(bounded.text, "abc");
        assert_eq!(bounded.returned_bytes, 3);
        assert!(bounded.truncated);

        let complete = bounded_semantic_snapshot("- button [ref=e1]", 64);
        assert!(
            serde_json::to_value(&complete)
                .unwrap()
                .get("text_window")
                .is_none()
        );
        assert_eq!(complete.text, "- button [ref=e1]");
        assert_eq!(complete.returned_bytes, 17);
        assert!(!complete.truncated);
    }

    #[test]
    fn aria_url_parameters_are_removed_before_evidence_retention() {
        let snapshot = concat!(
            "- document:\n",
            "  - link \"Continue\" [ref=e1]:\n",
            "    - /url: https://accounts.example/step?code=secret#fragment\n",
            "  - link \"Relative\" [ref=e2]:\n",
            "    - /url: /next?state=secret\n",
        );
        let redacted = redact_aria_url_parameters(snapshot);
        assert_eq!(
            redacted,
            concat!(
                "- document:\n",
                "  - link \"Continue\" [ref=e1]:\n",
                "    - /url: https://accounts.example/step\n",
                "  - link \"Relative\" [ref=e2]:\n",
                "    - /url: /next\n",
            )
        );
        assert!(!redacted.contains("secret"));
        assert!(!redacted.contains("fragment"));
    }

    #[test]
    fn explicit_capture_requires_image_but_observe_can_return_only_text() {
        let directory = tempfile::tempdir().expect("directory");
        let downloads = directory.path().join("downloads");
        std::fs::create_dir(&downloads).expect("downloads");
        let evidence = EvidenceStore::open(directory.path().join("evidence")).expect("evidence");
        let state = Rc::new(RefCell::new(FakeState::default()));
        let mut text_only = snapshot("https://example.com/", "UI", "- document: UI");
        text_only.screenshot_png = None;
        state
            .borrow_mut()
            .actions
            .push_back(Ok(action(text_only.clone())));
        state.borrow_mut().actions.push_back(Ok(action(snapshot(
            "https://example.com/",
            "UI",
            "- document: UI",
        ))));
        state.borrow_mut().actions.push_back(Ok(action(text_only)));
        let engine = FakeEngine {
            identity: identity(),
            state: Rc::clone(&state),
        };
        let mut manager =
            BrowserSessionManager::new(engine, &evidence, profile(&downloads)).expect("manager");
        let session_id = BrowserSessionId::new();
        manager.start(&request(session_id), 10).expect("start");
        let observed = manager
            .execute(session_id, &BrowserCommand::Observe)
            .expect("text observation");
        assert!(observed.snapshot.screenshot_evidence_sha256.is_none());
        let captured = manager
            .execute(session_id, &BrowserCommand::Capture { full_page: true })
            .expect("capture");
        let digest = captured
            .snapshot
            .screenshot_evidence_sha256
            .expect("PNG evidence");
        evidence.verify(digest).expect("retained image");
        assert!(matches!(
            manager.execute(session_id, &BrowserCommand::Capture { full_page: false }),
            Err(BrowserSessionManagerError::CaptureUnavailable)
        ));
    }

    #[test]
    fn session_preserves_semantic_snapshot_identity_and_quarantines_download() {
        let directory = tempfile::tempdir().expect("directory");
        let downloads = directory.path().join("downloads");
        std::fs::create_dir(&downloads).expect("downloads");
        let download_path = downloads.join("report.bin");
        std::fs::write(&download_path, b"downloaded evidence").expect("download fixture");
        let evidence = EvidenceStore::open(directory.path().join("evidence")).expect("evidence");
        let state = Rc::new(RefCell::new(FakeState::default()));
        let mut navigation = action(snapshot(
            "https://example.com/report?TL=transient-secret#private-fragment",
            "Report",
            "- document:\n  - link \"Download\" [ref=e7]",
        ));
        navigation.redirect_chain = vec![
            "https://example.com/?dsh=redirect-secret".into(),
            "https://example.com/report?TL=transient-secret".into(),
        ];
        navigation.downloads.push(RawBrowserDownload {
            url: "https://example.com/report.bin?signature=download-secret".into(),
            suggested_filename: "report.bin".into(),
            media_type: Some("application/octet-stream".into()),
            staged_path: download_path,
        });
        state.borrow_mut().actions.push_back(Ok(navigation));
        state.borrow_mut().actions.push_back(Ok(action(snapshot(
            "https://example.com/next",
            "Next",
            "- document: next",
        ))));
        let engine = FakeEngine {
            identity: identity(),
            state: Rc::clone(&state),
        };
        let mut manager =
            BrowserSessionManager::new(engine, &evidence, profile(&downloads)).expect("manager");
        let session_id = BrowserSessionId::new();
        let opened = manager
            .start(&request(session_id), 10)
            .expect("open browser session");
        assert_eq!(opened.initial_snapshot.url.display_url, "about:blank");
        assert!(matches!(
            manager.execute(
                session_id,
                &BrowserCommand::Click {
                    expected_snapshot_sha256: Sha256Digest::hash(b"stale"),
                    element_ref: "e7".into(),
                    button: BrowserButton::Left,
                    click_count: 1,
                    expect_download: false,
                }
            ),
            Err(BrowserSessionManagerError::StaleSnapshot { .. })
        ));
        assert_eq!(state.borrow().execute_calls, 0);

        let navigated = manager
            .execute(
                session_id,
                &BrowserCommand::Navigate {
                    url: "https://example.com/report".into(),
                    wait_until: BrowserWaitUntil::Load,
                },
            )
            .expect("navigate");
        assert_eq!(navigated.sequence, 1);
        assert_eq!(navigated.downloads.len(), 1);
        assert_eq!(navigated.downloads[0].bytes, 19);
        assert_sensitive_url_evidence_redacted(&navigated);
        evidence
            .verify(navigated.snapshot.aria_snapshot_evidence_sha256)
            .expect("ARIA evidence");
        evidence
            .verify(navigated.downloads[0].evidence_sha256)
            .expect("download evidence");

        let clicked = manager
            .execute(
                session_id,
                &BrowserCommand::Click {
                    expected_snapshot_sha256: navigated.snapshot.snapshot_sha256,
                    element_ref: "e7".into(),
                    button: BrowserButton::Left,
                    click_count: 1,
                    expect_download: false,
                },
            )
            .expect("click current semantic reference");
        assert_eq!(clicked.sequence, 2);
        assert_eq!(
            clicked.prior_snapshot_sha256,
            Some(navigated.snapshot.snapshot_sha256)
        );
        let closed = manager.close(session_id, 20).expect("close session");
        assert_eq!(closed.actions_completed, 2);
        assert_eq!(state.borrow().close_calls, 1);
        assert_eq!(manager.active_sessions(), 0);
    }

    fn assert_sensitive_url_evidence_redacted(receipt: &crate::BrowserActionReceipt) {
        assert_eq!(
            receipt.snapshot.url.display_url,
            "https://example.com/report"
        );
        assert!(receipt.snapshot.url.query_redacted);
        assert!(receipt.snapshot.url.fragment_redacted);
        assert_eq!(
            receipt.redirect_chain[0].display_url,
            "https://example.com/"
        );
        assert!(receipt.redirect_chain[0].query_redacted);
        assert_eq!(
            receipt.downloads[0].url.display_url,
            "https://example.com/report.bin"
        );
        assert!(receipt.downloads[0].url.query_redacted);
        let serialized = serde_json::to_vec(receipt).expect("action receipt JSON");
        for secret in [
            b"transient-secret".as_slice(),
            b"private-fragment".as_slice(),
            b"redirect-secret".as_slice(),
            b"download-secret".as_slice(),
        ] {
            assert!(
                !serialized
                    .windows(secret.len())
                    .any(|window| window == secret)
            );
        }
    }

    #[test]
    fn denied_page_is_retained_as_an_access_fact_without_replaying_navigation() {
        let directory = tempfile::tempdir().unwrap();let downloads=directory.path().join("downloads");std::fs::create_dir(&downloads).unwrap();
        let evidence=EvidenceStore::open(directory.path().join("evidence")).unwrap();
        let state=Rc::new(RefCell::new(FakeState::default()));
        let mut denied=snapshot("https://example.com/blocked","403 Forbidden","- heading \"403 Forbidden\"");
        denied.page_response=Some(crate::BrowserPageResponse {http_status:403,challenge:false});
        state.borrow_mut().actions.push_back(Ok(action(denied)));
        let mut manager=BrowserSessionManager::new(FakeEngine {identity:identity(),state:Rc::clone(&state)},&evidence,profile(&downloads)).unwrap();
        let id=BrowserSessionId::new();let opened=manager.start(&request(id),10).unwrap();
        assert!(opened.initial_snapshot.access.is_none());
        let receipt=manager.execute(id,&BrowserCommand::Navigate {url:"https://example.com/blocked".into(),wait_until:BrowserWaitUntil::DomContentLoaded}).unwrap();
        let access=receipt.snapshot.access.as_ref().unwrap();
        assert_eq!(access.state,local_ai_core::web_access::WebAccessState::AccessDenied);
        assert_eq!(access.http_status,403);
        assert_eq!(state.borrow().execute_calls,1);
        assert!(!manager.session_availability()[0].requires_reconciliation);
        let mut legacy=serde_json::to_value(receipt.snapshot).unwrap();legacy.as_object_mut().unwrap().remove("access");
        assert!(serde_json::from_value::<crate::BrowserSnapshotReceipt>(legacy).unwrap().access.is_none());
    }

    #[test]
    fn rejected_reference_and_snapshot_offer_refresh_without_replaying_an_action() {
        let directory = tempfile::tempdir().unwrap();
        let downloads = directory.path().join("downloads");
        std::fs::create_dir(&downloads).unwrap();
        let evidence = EvidenceStore::open(directory.path().join("evidence")).unwrap();
        let state = Rc::new(RefCell::new(FakeState::default()));
        let text = format!("- document:\n{}\n  - button \"Next\" [ref=e2]", "  - paragraph: bounded preview\n".repeat(20));
        let page = snapshot("https://example.com/", "Page", &text);
        state.borrow_mut().actions.push_back(Ok(action(page.clone())));
        state.borrow_mut().actions.push_back(Ok(action(page)));
        let mut limits = profile(&downloads);
        limits.maximum_model_snapshot_bytes = 64;
        let mut manager = BrowserSessionManager::new(FakeEngine { identity:identity(), state:Rc::clone(&state) }, &evidence, limits).unwrap();
        let id = BrowserSessionId::new();
        let opened = manager.start(&request(id),10).unwrap();
        assert!(!manager.session_availability()[0].has_element_refs);
        let click = |hash, reference:&str| BrowserCommand::Click { expected_snapshot_sha256:hash,element_ref:reference.into(),button:BrowserButton::Left,click_count:1,expect_download:false };
        assert!(matches!(manager.execute(id,&click(opened.initial_snapshot.snapshot_sha256,"ref=e2")), Err(BrowserSessionManagerError::InvalidElementReference)));
        assert!(manager.session_availability()[0].refresh_requested);
        assert!(!manager.session_availability()[0].requires_reconciliation);
        assert_eq!(state.borrow().execute_calls,0);
        // A preflight rejection does not make an already-known browser unsafe to navigate.
        let page = manager.execute(id,&BrowserCommand::Navigate {url:"https://example.com/".into(),wait_until:BrowserWaitUntil::DomContentLoaded}).unwrap();
        assert!(page.snapshot.semantic_snapshot.truncated);
        assert!(!page.snapshot.semantic_snapshot.text.contains("[ref=e2]"));
        assert!(manager.session_availability()[0].has_element_refs);
        assert!(!manager.session_availability()[0].refresh_requested);
        assert!(matches!(manager.execute(id,&click(opened.initial_snapshot.snapshot_sha256,"e2")), Err(BrowserSessionManagerError::StaleSnapshot { .. })));
        assert_eq!(state.borrow().execute_calls,1);
        assert!(manager.session_availability()[0].refresh_requested);
        assert_eq!(manager.session_availability()[0].current_snapshot_sha256,page.snapshot.snapshot_sha256);
        manager.execute(id,&BrowserCommand::Observe).unwrap();
        assert!(!manager.session_availability()[0].refresh_requested);
        assert_eq!(state.borrow().execute_calls,2);
    }

    #[test]
    fn standard_blob_download_urls_are_origin_bound_and_redacted() {
        let exact = BrowserNetworkScope::ExactOrigins {
            origins: vec!["https://example.com/".into()],
        };
        let valid = "blob:https://example.com/550e8400-e29b-41d4-a716-446655440000#private";
        validate_download_url_scope(valid, &exact).expect("same-origin blob download");
        let evidence = download_url_evidence(valid).expect("blob URL evidence");
        assert_eq!(evidence.display_url, "blob:https://example.com/");
        assert_eq!(
            evidence.full_url_sha256,
            Sha256Digest::hash(valid.as_bytes())
        );
        assert!(!evidence.query_redacted);
        assert!(evidence.fragment_redacted);

        assert!(matches!(
            validate_download_url_scope(
                "blob:https://other.example/550e8400-e29b-41d4-a716-446655440000",
                &exact,
            ),
            Err(BrowserSessionManagerError::NetworkScopeViolation { .. })
        ));
        for invalid in [
            "blob:null/550e8400-e29b-41d4-a716-446655440000",
            "blob:file:///550e8400-e29b-41d4-a716-446655440000",
            "blob:https://user:password@example.com/550e8400-e29b-41d4-a716-446655440000",
            "blob:https://example.com/not-a-uuid",
            "blob:https://example.com/550e8400-e29b-41d4-a716-446655440000/extra",
            "data:application/octet-stream,bytes",
        ] {
            assert!(
                validate_download_url_scope(invalid, &BrowserNetworkScope::PublicInternet).is_err(),
                "unexpectedly accepted {invalid}"
            );
        }
    }

    #[test]
    fn unobserved_engine_failure_requires_explicit_session_reconciliation() {
        let directory = tempfile::tempdir().expect("directory");
        let downloads = directory.path().join("downloads");
        std::fs::create_dir(&downloads).expect("downloads");
        let evidence = EvidenceStore::open(directory.path().join("evidence")).expect("evidence");
        let state = Rc::new(RefCell::new(FakeState::default()));
        state
            .borrow_mut()
            .actions
            .push_back(Err(BrowserEngineFailure {
                code: "timeout".into(),
                message: "click result is unknown".into(),
                recoverable: false,
            }));
        let engine = FakeEngine {
            identity: identity(),
            state: Rc::clone(&state),
        };
        let mut manager =
            BrowserSessionManager::new(engine, &evidence, profile(&downloads)).expect("manager");
        let session_id = BrowserSessionId::new();
        let started = manager.start(&request(session_id), 10).expect("start");
        let click = BrowserCommand::Click {
            expected_snapshot_sha256: started.initial_snapshot.snapshot_sha256,
            element_ref: "e1".into(),
            button: BrowserButton::Left,
            click_count: 1,
            expect_download: false,
        };
        assert!(matches!(
            manager.execute(session_id, &click),
            Err(BrowserSessionManagerError::Engine(_))
        ));
        assert!(matches!(
            manager.execute(session_id, &click),
            Err(BrowserSessionManagerError::SessionRequiresReconciliation { .. })
        ));
        assert_eq!(state.borrow().execute_calls, 1);
        let availability = manager.session_availability();
        assert_eq!(availability.len(), 1);
        assert!(availability[0].requires_reconciliation);
        assert!(availability[0].observation_recovery_allowed);
        state.borrow_mut().actions.push_back(Ok(action(snapshot(
            "https://example.com/",
            "After",
            "- paragraph: observed current state",
        ))));
        let observed = manager
            .execute(session_id, &BrowserCommand::Observe)
            .expect("read-only recovery");
        assert_ne!(
            observed.snapshot.snapshot_sha256,
            started.initial_snapshot.snapshot_sha256
        );
        assert_eq!(state.borrow().execute_calls, 2);
        assert!(!manager.session_availability()[0].requires_reconciliation);
        manager
            .close(session_id, 20)
            .expect("explicitly close uncertain session");
    }

    #[test]
    fn interrupted_session_quarantine_preserves_other_context_after_confirmed_close() {
        let directory = tempfile::tempdir().expect("directory");
        let downloads = directory.path().join("downloads");
        std::fs::create_dir(&downloads).expect("downloads");
        let evidence = EvidenceStore::open(directory.path().join("evidence")).expect("evidence");
        let state = Rc::new(RefCell::new(FakeState::default()));
        let engine = FakeEngine {
            identity: identity(),
            state: Rc::clone(&state),
        };
        let mut manager =
            BrowserSessionManager::new(engine, &evidence, profile(&downloads)).expect("manager");
        let interrupted = BrowserSessionId::new();
        let unaffected = BrowserSessionId::new();
        manager
            .start(&request(interrupted), 10)
            .expect("first start");
        manager
            .start(&request(unaffected), 11)
            .expect("second start");

        let recovery = manager.quarantine_interrupted_session(interrupted);
        assert_eq!(
            recovery.disposition,
            BrowserInterruptionRecoveryDisposition::ContextClosed
        );
        assert!(recovery.engine_was_live);
        assert_eq!(recovery.quarantined_session_count, 1);
        assert_eq!(recovery.remaining_active_sessions, 1);
        assert_eq!(manager.active_sessions(), 1);
        assert_eq!(state.borrow().terminate_calls, 0);

        manager.close(unaffected, 20).expect("unaffected close");
    }

    #[test]
    fn failed_interruption_close_terminates_engine_and_quarantines_every_context() {
        let directory = tempfile::tempdir().expect("directory");
        let downloads = directory.path().join("downloads");
        std::fs::create_dir(&downloads).expect("downloads");
        let evidence = EvidenceStore::open(directory.path().join("evidence")).expect("evidence");
        let state = Rc::new(RefCell::new(FakeState::default()));
        let engine = FakeEngine {
            identity: identity(),
            state: Rc::clone(&state),
        };
        let mut manager =
            BrowserSessionManager::new(engine, &evidence, profile(&downloads)).expect("manager");
        let interrupted = BrowserSessionId::new();
        let collateral = BrowserSessionId::new();
        manager
            .start(&request(interrupted), 10)
            .expect("first start");
        manager
            .start(&request(collateral), 11)
            .expect("second start");
        state.borrow_mut().close_fails = true;

        let recovery = manager.quarantine_interrupted_session(interrupted);
        assert_eq!(
            recovery.disposition,
            BrowserInterruptionRecoveryDisposition::EngineTerminated
        );
        assert!(recovery.engine_was_live);
        assert_eq!(recovery.quarantined_session_count, 2);
        assert_eq!(recovery.remaining_active_sessions, 0);
        assert_eq!(manager.active_sessions(), 0);
        assert_eq!(state.borrow().terminate_calls, 1);
    }

    #[test]
    fn interrupted_session_reports_unconfirmed_cleanup_when_termination_cannot_be_proven() {
        let directory = tempfile::tempdir().expect("directory");
        let downloads = directory.path().join("downloads");
        std::fs::create_dir(&downloads).expect("downloads");
        let evidence = EvidenceStore::open(directory.path().join("evidence")).expect("evidence");
        let state = Rc::new(RefCell::new(FakeState::default()));
        let engine = FakeEngine {
            identity: identity(),
            state: Rc::clone(&state),
        };
        let mut manager =
            BrowserSessionManager::new(engine, &evidence, profile(&downloads)).expect("manager");
        let interrupted = BrowserSessionId::new();
        manager
            .start(&request(interrupted), 10)
            .expect("start interrupted session");
        {
            let mut fake = state.borrow_mut();
            fake.close_fails = true;
            fake.termination_outcome = FakeTerminationOutcome::Unconfirmed;
        }

        let recovery = manager.quarantine_interrupted_session(interrupted);
        assert_eq!(
            recovery.disposition,
            BrowserInterruptionRecoveryDisposition::EngineCleanupUnconfirmed
        );
        assert!(recovery.engine_was_live);
        assert_eq!(recovery.quarantined_session_count, 1);
        assert_eq!(recovery.remaining_active_sessions, 0);
        assert_eq!(state.borrow().terminate_calls, 1);
    }

    #[test]
    fn fatal_engine_loss_revokes_every_in_memory_browser_session() {
        let directory = tempfile::tempdir().expect("directory");
        let downloads = directory.path().join("downloads");
        std::fs::create_dir(&downloads).expect("downloads");
        let evidence = EvidenceStore::open(directory.path().join("evidence")).expect("evidence");
        let state = Rc::new(RefCell::new(FakeState::default()));
        state
            .borrow_mut()
            .actions
            .push_back(Err(BrowserEngineFailure {
                code: "adapter_eof".into(),
                message: "shared adapter exited".into(),
                recoverable: false,
            }));
        state.borrow_mut().die_on_execute = true;
        let engine = FakeEngine {
            identity: identity(),
            state: Rc::clone(&state),
        };
        let mut manager =
            BrowserSessionManager::new(engine, &evidence, profile(&downloads)).expect("manager");
        let first = BrowserSessionId::new();
        let second = BrowserSessionId::new();
        manager.start(&request(first), 10).expect("first start");
        manager.start(&request(second), 11).expect("second start");

        assert!(matches!(
            manager.execute(first, &BrowserCommand::Observe),
            Err(BrowserSessionManagerError::Engine(_))
        ));
        assert_eq!(manager.active_sessions(), 0);
        assert!(!state.borrow().live);
        assert_eq!(state.borrow().execute_calls, 1);
    }

    #[test]
    fn owner_network_ceiling_rejects_scope_escalation_before_engine_start() {
        let directory = tempfile::tempdir().expect("directory");
        let downloads = directory.path().join("downloads");
        std::fs::create_dir(&downloads).expect("downloads");
        let evidence = EvidenceStore::open(directory.path().join("evidence")).expect("evidence");
        let state = Rc::new(RefCell::new(FakeState::default()));
        let engine = FakeEngine {
            identity: identity(),
            state: Rc::clone(&state),
        };
        let mut exact_profile = profile(&downloads);
        exact_profile.authorized_network_scope = BrowserNetworkScope::ExactOrigins {
            origins: vec!["https://example.com/".into()],
        };
        let mut manager =
            BrowserSessionManager::new(engine, &evidence, exact_profile).expect("manager");

        assert!(matches!(
            manager.start(&request(BrowserSessionId::new()), 10),
            Err(BrowserSessionManagerError::NetworkScopeEscalation)
        ));
        let mut superset = request(BrowserSessionId::new());
        superset.network_scope = BrowserNetworkScope::ExactOrigins {
            origins: vec![
                "https://example.com/".into(),
                "https://other.example/".into(),
            ],
        };
        assert!(matches!(
            manager.start(&superset, 11),
            Err(BrowserSessionManagerError::NetworkScopeEscalation)
        ));
        assert_eq!(state.borrow().start_calls, 0);

        let mut exact = request(BrowserSessionId::new());
        exact.network_scope = BrowserNetworkScope::ExactOrigins {
            origins: vec!["https://example.com/".into()],
        };
        manager.start(&exact, 12).expect("authorized subset");
        assert_eq!(state.borrow().start_calls, 1);
    }

    #[test]
    fn exact_origin_scope_is_enforced_before_and_after_engine_execution() {
        let directory = tempfile::tempdir().expect("directory");
        let downloads = directory.path().join("downloads");
        std::fs::create_dir(&downloads).expect("downloads");
        let evidence = EvidenceStore::open(directory.path().join("evidence")).expect("evidence");
        let state = Rc::new(RefCell::new(FakeState::default()));
        state.borrow_mut().actions.push_back(Ok(action(snapshot(
            "https://identity.example.net/redirected",
            "Unexpected origin",
            "- document",
        ))));
        let engine = FakeEngine {
            identity: identity(),
            state: Rc::clone(&state),
        };
        let mut manager =
            BrowserSessionManager::new(engine, &evidence, profile(&downloads)).expect("manager");
        let session_id = BrowserSessionId::new();
        let mut exact_request = request(session_id);
        exact_request.network_scope = BrowserNetworkScope::ExactOrigins {
            origins: vec!["https://example.com/".into()],
        };
        manager.start(&exact_request, 10).expect("start");

        assert!(matches!(
            manager.execute(
                session_id,
                &BrowserCommand::Navigate {
                    url: "https://outside.example.org/".into(),
                    wait_until: BrowserWaitUntil::Load,
                }
            ),
            Err(BrowserSessionManagerError::NetworkScopeViolation { .. })
        ));
        assert_eq!(state.borrow().execute_calls, 0);

        assert!(matches!(
            manager.execute(
                session_id,
                &BrowserCommand::Navigate {
                    url: "https://example.com/login".into(),
                    wait_until: BrowserWaitUntil::Load,
                }
            ),
            Err(BrowserSessionManagerError::NetworkScopeViolation { .. })
        ));
        assert_eq!(state.borrow().execute_calls, 1);
        assert!(matches!(
            manager.execute(session_id, &BrowserCommand::Observe),
            Err(BrowserSessionManagerError::SessionRequiresReconciliation { .. })
        ));
        manager.close(session_id, 20).expect("close");
    }

    #[test]
    fn exact_origin_action_retains_only_origin_level_blocked_dependencies() {
        let directory = tempfile::tempdir().expect("directory");
        let downloads = directory.path().join("downloads");
        std::fs::create_dir(&downloads).expect("downloads");
        let evidence = EvidenceStore::open(directory.path().join("evidence")).expect("evidence");
        let state = Rc::new(RefCell::new(FakeState::default()));
        let mut returned = action(snapshot("https://example.com/login", "Login", "- document"));
        returned.blocked_origins = vec!["https://cdn.example.net".into()];
        state.borrow_mut().actions.push_back(Ok(returned));
        let engine = FakeEngine {
            identity: identity(),
            state: Rc::clone(&state),
        };
        let mut manager =
            BrowserSessionManager::new(engine, &evidence, profile(&downloads)).expect("manager");
        let session_id = BrowserSessionId::new();
        let mut exact_request = request(session_id);
        exact_request.network_scope = BrowserNetworkScope::ExactOrigins {
            origins: vec!["https://example.com/".into()],
        };
        manager.start(&exact_request, 10).expect("start");
        let receipt = manager
            .execute(session_id, &BrowserCommand::Observe)
            .expect("retain blocked dependency origin");
        assert_eq!(receipt.blocked_origins, ["https://cdn.example.net"]);
        manager.close(session_id, 20).expect("close");
    }

    #[test]
    fn credential_handle_resolves_only_after_browser_preflight_and_plaintext_is_not_retained() {
        let directory = tempfile::tempdir().expect("directory");
        let downloads = directory.path().join("downloads");
        std::fs::create_dir(&downloads).expect("downloads");
        let evidence = EvidenceStore::open(directory.path().join("evidence")).expect("evidence");
        let state = Rc::new(RefCell::new(FakeState::default()));
        state.borrow_mut().actions.push_back(Ok(action(snapshot(
            "https://example.com/login",
            "Filled",
            "- document:\n  - textbox \"Password\" [ref=password]",
        ))));
        let engine = FakeEngine {
            identity: identity(),
            state: Rc::clone(&state),
        };
        let mut manager =
            BrowserSessionManager::new(engine, &evidence, profile(&downloads)).expect("manager");
        let session_id = BrowserSessionId::new();
        let opened = manager.start(&request(session_id), 10).expect("start");

        let mut vault = CredentialVault::create_with_key(
            directory.path().join("credentials.sqlite3"),
            VaultMasterKey::from_bytes([0x91; 32]),
        )
        .expect("vault");
        let material = CredentialMaterial::new(BTreeMap::from([(
            "password".into(),
            SecretValue::new(b"fixture-browser-secret".to_vec()).expect("secret"),
        )]))
        .expect("material");
        let record = vault
            .put("example.com", "browser login", &material, 100)
            .expect("credential");
        let handle = vault
            .issue_handle(
                record.credential_id,
                "fixture-playwright-adapter",
                "browser.fill",
                200,
                1_000,
                1,
            )
            .expect("handle");
        let command = BrowserCommand::Fill {
            expected_snapshot_sha256: opened.initial_snapshot.snapshot_sha256,
            element_ref: "password".into(),
            input: BrowserInput::SecretHandle {
                handle_id: handle.handle_id,
                field: "password".into(),
            },
        };

        assert!(matches!(
            manager.execute(session_id, &command),
            Err(BrowserSessionManagerError::CredentialResolutionRequired)
        ));
        assert_eq!(state.borrow().execute_calls, 0);

        let mut stale_command = command.clone();
        if let BrowserCommand::Fill {
            expected_snapshot_sha256,
            ..
        } = &mut stale_command
        {
            *expected_snapshot_sha256 = Sha256Digest::hash(b"stale");
        }
        assert!(matches!(
            manager.execute_with_vault(session_id, &stale_command, &mut vault, 300),
            Err(BrowserSessionManagerError::StaleSnapshot { .. })
        ));
        assert_eq!(state.borrow().execute_calls, 0);

        let receipt = manager
            .execute_with_vault(session_id, &command, &mut vault, 301)
            .expect("credential-backed fill");
        assert_eq!(state.borrow().execute_calls, 1);
        assert_eq!(
            state.borrow().resolved_secrets,
            vec![Some(b"fixture-browser-secret".to_vec())]
        );
        assert!(
            !serde_json::to_vec(&command)
                .expect("command JSON")
                .windows(b"fixture-browser-secret".len())
                .any(|window| window == b"fixture-browser-secret")
        );
        assert!(
            !serde_json::to_vec(&receipt)
                .expect("receipt JSON")
                .windows(b"fixture-browser-secret".len())
                .any(|window| window == b"fixture-browser-secret")
        );
        assert!(matches!(
            vault.resolve(
                handle.handle_id,
                "fixture-playwright-adapter",
                "browser.fill",
                302
            ),
            Err(VaultError::HandleExhausted)
        ));
    }

    #[test]
    fn persistent_state_restores_and_rotates_through_one_scoped_handle() {
        let directory = tempfile::tempdir().expect("directory");
        let downloads = directory.path().join("downloads");
        std::fs::create_dir(&downloads).expect("downloads");
        let evidence = EvidenceStore::open(directory.path().join("evidence")).expect("evidence");
        let exported_state = br#"{"cookies":[{"name":"session","value":"fixture-cookie-secret","domain":"example.com","path":"/","expires":-1,"httpOnly":true,"secure":true,"sameSite":"Lax"}],"origins":[]}"#.to_vec();
        let state = Rc::new(RefCell::new(FakeState {
            exported_state: exported_state.clone(),
            ..FakeState::default()
        }));
        let engine = FakeEngine {
            identity: identity(),
            state: Rc::clone(&state),
        };
        let mut manager =
            BrowserSessionManager::new(engine, &evidence, profile(&downloads)).expect("manager");
        let mut vault = CredentialVault::create_with_key(
            directory.path().join("credentials.sqlite3"),
            VaultMasterKey::from_bytes([0x92; 32]),
        )
        .expect("vault");
        let blank_state = br#"{"cookies":[],"origins":[]}"#;
        let material = CredentialMaterial::new(BTreeMap::from([(
            "storage_state_json".into(),
            SecretValue::new(blank_state.to_vec()).expect("blank state"),
        )]))
        .expect("material");
        let record = vault
            .put("example.com", "persistent browser state", &material, 100)
            .expect("credential");
        let handle = vault
            .issue_handle(
                record.credential_id,
                "fixture-playwright-adapter",
                "browser.state",
                200,
                2_000,
                2,
            )
            .expect("state handle");
        let session_id = BrowserSessionId::new();
        let mut persistent_request = request(session_id);
        persistent_request.state_mode = crate::BrowserStateMode::Persistent {
            state_handle_id: handle.handle_id,
            field: "storage_state_json".into(),
        };

        assert!(matches!(
            manager.start(&persistent_request, 250),
            Err(BrowserSessionManagerError::CredentialResolutionRequired)
        ));
        assert_eq!(state.borrow().start_calls, 0);
        let opened = manager
            .start_with_vault(&persistent_request, &mut vault, 251)
            .expect("restore persistent state");
        assert_eq!(opened.initial_snapshot.url.display_url, "about:blank");
        assert_eq!(
            state.borrow().restored_states,
            vec![Some(blank_state.to_vec())]
        );
        assert!(matches!(
            manager.close(session_id, 300),
            Err(BrowserSessionManagerError::CredentialResolutionRequired)
        ));
        assert_eq!(state.borrow().close_calls, 0);

        let closed = manager
            .close_with_vault(session_id, &mut vault, 301)
            .expect("persist and close");
        assert_eq!(closed.persisted_state_version, Some(2));
        assert!(closed.persisted_state_ciphertext_sha256.is_some());
        assert_eq!(state.borrow().close_calls, 1);
        assert!(
            !serde_json::to_vec(&closed)
                .expect("close receipt")
                .windows(b"fixture-cookie-secret".len())
                .any(|window| window == b"fixture-cookie-secret")
        );

        let new_handle = vault
            .issue_handle(
                record.credential_id,
                "fixture-playwright-adapter",
                "browser.state",
                400,
                2_000,
                1,
            )
            .expect("new state handle");
        assert_eq!(
            vault
                .resolve_field(
                    new_handle.handle_id,
                    "fixture-playwright-adapter",
                    "browser.state",
                    "storage_state_json",
                    450
                )
                .expect("rotated state")
                .expose(),
            exported_state
        );
    }
}
