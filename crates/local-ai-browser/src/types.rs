use local_ai_core::{BrowserSessionId, CredentialHandleId, ResourceId, Sha256Digest};
use local_ai_vault::SecretValue;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum BrowserNetworkScope {
    PublicInternet,
    ExactOrigins { origins: Vec<String> },
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum BrowserStateMode {
    Disposable,
    Persistent {
        state_handle_id: CredentialHandleId,
        field: String,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserSessionRequest {
    pub browser_session_id: BrowserSessionId,
    pub network_scope: BrowserNetworkScope,
    pub state_mode: BrowserStateMode,
    pub headless: bool,
    pub viewport_width: u32,
    pub viewport_height: u32,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserWaitUntil {
    Commit,
    DomContentLoaded,
    Load,
    NetworkIdle,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserButton {
    Left,
    Middle,
    Right,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum BrowserInput {
    Literal {
        value: String,
    },
    SecretHandle {
        handle_id: CredentialHandleId,
        field: String,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BrowserCommand {
    Observe,
    /// Read retained page text without navigating or executing a page action.
    ReadText {
        expected_snapshot_sha256: Sha256Digest,
        #[serde(default)]
        offset_bytes: u64,
        #[serde(default)]
        query: Option<String>,
    },
    Capture {
        #[serde(default)]
        full_page: bool,
    },
    Navigate {
        /// HTTP(S) URL. Workspace paths and file:// URLs are unsupported.
        url: String,
        /// Omit to wait for DOM content. Other explicit wait modes remain supported.
        #[serde(default = "default_navigation_wait")]
        wait_until: BrowserWaitUntil,
    },
    Click {
        expected_snapshot_sha256: Sha256Digest,
        element_ref: String,
        button: BrowserButton,
        click_count: u8,
        expect_download: bool,
    },
    Fill {
        expected_snapshot_sha256: Sha256Digest,
        element_ref: String,
        input: BrowserInput,
    },
    Press {
        expected_snapshot_sha256: Sha256Digest,
        element_ref: Option<String>,
        key: String,
    },
    Select {
        expected_snapshot_sha256: Sha256Digest,
        element_ref: String,
        values: Vec<String>,
    },
    Upload {
        expected_snapshot_sha256: Sha256Digest,
        element_ref: String,
        artifact_handles: Vec<ResourceId>,
    },
    /// Stage explicit text as a session-scoped upload artifact. No filesystem paths.
    PrepareUpload { file_name: String, text: String },
    Hover { expected_snapshot_sha256: Sha256Digest, element_ref: String },
    Drag { expected_snapshot_sha256: Sha256Digest, element_ref: String, target_ref: String },
    Scroll { expected_snapshot_sha256: Sha256Digest, delta_x: i32, delta_y: i32 },
    /// Arm one exact dialog decision before the action that triggers it.
    SetDialogHandler { expected_snapshot_sha256: Sha256Digest, dialog_type: String,
        message: String, accept: bool, prompt_text: Option<String> },
    Back {
        wait_until: BrowserWaitUntil,
    },
    Forward {
        wait_until: BrowserWaitUntil,
    },
    NewPage {
        url: Option<String>,
    },
    SwitchPage {
        page_id: String,
    },
    ClosePage {
        page_id: String,
    },
    HandleDialog {
        accept: bool,
        prompt_text: Option<BrowserInput>,
    },
}

fn default_navigation_wait() -> BrowserWaitUntil {
    BrowserWaitUntil::DomContentLoaded
}

impl BrowserCommand {
    #[must_use]
    pub const fn expected_snapshot_sha256(&self) -> Option<Sha256Digest> {
        match self {
            Self::Click {
                expected_snapshot_sha256,
                ..
            }
            | Self::ReadText {
                expected_snapshot_sha256,
                ..
            }
            | Self::Fill {
                expected_snapshot_sha256,
                ..
            }
            | Self::Press {
                expected_snapshot_sha256,
                ..
            }
            | Self::Select {
                expected_snapshot_sha256,
                ..
            }
            | Self::Upload {
                expected_snapshot_sha256,
                ..
            }
            | Self::Hover { expected_snapshot_sha256, .. }
            | Self::Drag { expected_snapshot_sha256, .. }
            | Self::Scroll { expected_snapshot_sha256, .. }
            | Self::SetDialogHandler { expected_snapshot_sha256, .. } => Some(*expected_snapshot_sha256),
            Self::PrepareUpload { .. }
            | Self::Observe
            | Self::Capture { .. }
            | Self::Navigate { .. }
            | Self::Back { .. }
            | Self::Forward { .. }
            | Self::NewPage { .. }
            | Self::SwitchPage { .. }
            | Self::ClosePage { .. }
            | Self::HandleDialog { .. } => None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserEngineIdentity {
    pub adapter_name: String,
    pub adapter_version: String,
    pub adapter_sha256: Sha256Digest,
    pub runtime_name: String,
    pub runtime_version: String,
    pub runtime_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserManagerProfile {
    pub version: u32,
    pub engine: BrowserEngineIdentity,
    pub download_staging_root: PathBuf,
    pub authorized_network_scope: BrowserNetworkScope,
    pub maximum_sessions: usize,
    pub maximum_actions_per_session: u64,
    pub maximum_timeout_ms: u64,
    pub maximum_snapshot_bytes: usize,
    pub maximum_model_snapshot_bytes: usize,
    pub maximum_screenshot_bytes: usize,
    pub maximum_download_bytes: u64,
    pub maximum_state_bytes: usize,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserSnapshotTrust {
    UntrustedWebContent,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserSemanticSnapshot {
    pub trust: BrowserSnapshotTrust,
    pub text: String,
    pub returned_bytes: u64,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_window: Option<BrowserTextWindow>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserTextWindow {
    pub offset_bytes: u64,
    pub next_offset_bytes: Option<u64>,
    pub total_bytes: u64,
    pub query_matched: Option<bool>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawBrowserSession {
    pub engine_session_handle: String,
    pub initial_snapshot: RawBrowserSnapshot,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawBrowserSnapshot {
    pub page_id: String,
    pub url: String,
    pub title: String,
    pub aria_snapshot: String,
    pub screenshot_png: Option<Vec<u8>>,
    pub page_response: Option<BrowserPageResponse>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserPageResponse {
    pub http_status: u16,
    pub challenge: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RawBrowserDownload {
    pub url: String,
    pub suggested_filename: String,
    pub media_type: Option<String>,
    pub staged_path: PathBuf,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawBrowserAction {
    pub elapsed_ms: u64,
    pub snapshot: RawBrowserSnapshot,
    pub redirect_chain: Vec<String>,
    pub blocked_origins: Vec<String>,
    pub downloads: Vec<RawBrowserDownload>,
    pub dialogs: Vec<BrowserDialog>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserDialog {
    pub dialog_type: String,
    pub message: String,
    pub default_value_present: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserUrlEvidence {
    pub display_url: String,
    pub full_url_sha256: Sha256Digest,
    pub query_redacted: bool,
    pub fragment_redacted: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserSnapshotReceipt {
    pub sequence: u64,
    pub page_id: String,
    pub url: BrowserUrlEvidence,
    pub title: String,
    pub aria_snapshot_bytes: u64,
    pub aria_snapshot_sha256: Sha256Digest,
    pub aria_snapshot_evidence_sha256: Sha256Digest,
    pub semantic_snapshot: BrowserSemanticSnapshot,
    pub screenshot_bytes: Option<u64>,
    pub screenshot_sha256: Option<Sha256Digest>,
    pub screenshot_evidence_sha256: Option<Sha256Digest>,
    pub snapshot_sha256: Sha256Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<local_ai_core::web_access::WebAccess>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserDownloadReceipt {
    pub url: BrowserUrlEvidence,
    pub suggested_filename: String,
    pub media_type: Option<String>,
    pub bytes: u64,
    pub sha256: Sha256Digest,
    pub evidence_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserSessionReceipt {
    pub version: u32,
    pub browser_session_id: BrowserSessionId,
    pub engine: BrowserEngineIdentity,
    pub network_scope: BrowserNetworkScope,
    pub state_mode: BrowserStateMode,
    pub headless: bool,
    pub viewport_width: u32,
    pub viewport_height: u32,
    pub opened_at_ms: i64,
    pub initial_snapshot: BrowserSnapshotReceipt,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserUploadReceipt {
    pub handle: ResourceId, pub file_name: String, pub bytes: u64, pub sha256: Sha256Digest,
}
#[derive(Clone, Debug, Serialize)]
pub struct ResolvedBrowserUpload { pub file_name: String, pub bytes: Vec<u8> }

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserActionReceipt {
    pub version: u32,
    pub browser_session_id: BrowserSessionId,
    pub sequence: u64,
    pub command_sha256: Sha256Digest,
    pub prior_snapshot_sha256: Option<Sha256Digest>,
    pub snapshot: BrowserSnapshotReceipt,
    pub redirect_chain: Vec<BrowserUrlEvidence>,
    pub blocked_origins: Vec<String>,
    pub downloads: Vec<BrowserDownloadReceipt>,
    pub dialogs: Vec<BrowserDialog>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upload_artifacts: Vec<BrowserUploadReceipt>,
    pub elapsed_ms: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserSessionCloseReceipt {
    pub version: u32,
    pub browser_session_id: BrowserSessionId,
    pub actions_completed: u64,
    pub final_snapshot_sha256: Sha256Digest,
    pub persisted_state_version: Option<u64>,
    pub persisted_state_ciphertext_sha256: Option<Sha256Digest>,
    pub closed_at_ms: i64,
}

/// Result of quarantining one browser session whose last effect cannot be
/// proven after a controller interruption. A confirmed context close preserves
/// unrelated sessions; an unavailable or uncloseable shared engine quarantines
/// every session before the platform continues.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserInterruptionRecoveryDisposition {
    SessionNotPresent,
    ContextClosed,
    EngineTerminated,
    EngineCleanupUnconfirmed,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserInterruptionRecoveryReceipt {
    pub version: u32,
    pub browser_session_id: BrowserSessionId,
    pub disposition: BrowserInterruptionRecoveryDisposition,
    pub engine_was_live: bool,
    pub quarantined_session_count: u64,
    pub remaining_active_sessions: u64,
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
#[error("browser engine failure {code}: {message}")]
pub struct BrowserEngineFailure {
    pub code: String,
    pub message: String,
    pub recoverable: bool,
}

pub trait BrowserEngine {
    fn identity(&self) -> &BrowserEngineIdentity;

    /// No adapter was launched and no browser contexts are owned yet.
    /// This is deliberately distinct from a live process or failed transport.
    fn is_deferred(&self) -> bool { false }

    /// Configuration fact only; it does not promise that a site will grant access.
    fn visible_browsing_configured(&self) -> Option<bool> { None }

    fn start(
        &mut self,
        request: &BrowserSessionRequest,
        restored_state: Option<&SecretValue>,
        timeout_ms: u64,
    ) -> Result<RawBrowserSession, BrowserEngineFailure>;

    fn execute(
        &mut self,
        engine_session_handle: &str,
        command: &BrowserCommand,
        resolved_secret: Option<&SecretValue>,
        timeout_ms: u64,
    ) -> Result<RawBrowserAction, BrowserEngineFailure>;

    fn execute_with_uploads(&mut self, handle: &str, command: &BrowserCommand,
        secret: Option<&SecretValue>, uploads: &[ResolvedBrowserUpload], timeout_ms: u64)
        -> Result<RawBrowserAction, BrowserEngineFailure> {
        if !uploads.is_empty() { return Err(BrowserEngineFailure {code:"uploads_unsupported".into(),
            message:"engine does not support resolved uploads".into(),recoverable:true}); }
        self.execute(handle, command, secret, timeout_ms)
    }

    fn close(
        &mut self,
        engine_session_handle: &str,
        timeout_ms: u64,
    ) -> Result<(), BrowserEngineFailure>;

    fn export_state(
        &mut self,
        _engine_session_handle: &str,
        _timeout_ms: u64,
    ) -> Result<SecretValue, BrowserEngineFailure> {
        Err(BrowserEngineFailure {
            code: "state_export_unsupported".into(),
            message: "browser engine does not support state export".into(),
            recoverable: false,
        })
    }

    /// Report whether the shared adapter process can still accept requests.
    /// In-process engines may keep the default; process-backed engines must
    /// report terminal transport loss.
    fn is_live(&mut self) -> bool {
        true
    }

    /// Terminate and reap the shared adapter and every browser context it owns.
    /// Returns true only when process-backed cleanup is confirmed.
    fn terminate(&mut self) -> bool {
        false
    }
}

use thiserror::Error;
