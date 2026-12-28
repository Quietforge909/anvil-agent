//! Provider-neutral action-browser sessions with Rust-owned state and evidence.

// Isolated Python ignores PYTHONIOENCODING/PYTHONUTF8 environment variables.
// These JSON-line adapters require UTF-8 stdin/stdout/stderr on every host.
pub(crate) const ISOLATED_JSON_PYTHON_FLAGS: [&str; 4] = ["-I", "-u", "-X", "utf8"];
#[cfg(all(test, windows))]
mod python_utf8_tests;

mod manager;
mod playwright_process;
mod qa;
mod types;

pub use manager::{BrowserSessionAvailability, BrowserSessionManager, BrowserSessionManagerError};
pub use playwright_process::{
    PlaywrightProcessConfig, PlaywrightProcessEngine, PlaywrightProcessEngineError,
    playwright_adapter_bundle_sha256,
};
pub use qa::{
    BrowserQaAction, BrowserQaActionResult, BrowserQaError, BrowserQaNetworkPolicy,
    BrowserQaProcessConfig, BrowserQaReceipt, BrowserQaReport, BrowserQaRequest, BrowserQaRole,
    BrowserQaRunner, BrowserQaScreenshotReceipt, BrowserQaUrlEvidence, BrowserQaViewport,
    BrowserQaViewportResult, browser_qa_python_environment_sha256,
    playwright_qa_adapter_bundle_sha256,
};
pub use types::{
    BrowserUploadReceipt, ResolvedBrowserUpload, BrowserActionReceipt, BrowserButton, BrowserCommand, BrowserDialog, BrowserDownloadReceipt,
    BrowserEngine, BrowserEngineFailure, BrowserEngineIdentity, BrowserInput,
    BrowserInterruptionRecoveryDisposition, BrowserInterruptionRecoveryReceipt,
    BrowserManagerProfile, BrowserNetworkScope, BrowserSemanticSnapshot, BrowserPageResponse,
    BrowserSessionCloseReceipt, BrowserSessionReceipt, BrowserSessionRequest,
    BrowserSnapshotReceipt, BrowserSnapshotTrust, BrowserStateMode, BrowserTextWindow,
    BrowserUrlEvidence, BrowserWaitUntil, RawBrowserAction, RawBrowserDownload, RawBrowserSession,
    RawBrowserSnapshot,
};
