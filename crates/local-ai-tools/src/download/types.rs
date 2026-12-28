use local_ai_core::{ActionId, Sha256Digest};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use thiserror::Error;

pub const DOWNLOAD_PROFILE_VERSION: u32 = 1;
pub const DOWNLOAD_RECEIPT_VERSION: u32 = 1;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DownloadProfile {
    pub version: u32,
    pub quarantine_root: PathBuf,
    pub allowed_domains: Vec<String>,
    pub maximum_artifact_bytes: u64,
    pub maximum_redirects: u8,
    pub maximum_header_bytes: usize,
    pub dns_timeout_ms: u64,
    pub connect_timeout_ms: u64,
    pub response_timeout_ms: u64,
    pub body_timeout_ms: u64,
    pub total_timeout_ms: u64,
    pub checkpoint_interval_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DownloadRequest {
    pub url: String,
    pub purpose: String,
    pub max_bytes: u64,
    pub expected_bytes: Option<u64>,
    pub expected_sha256: Option<Sha256Digest>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DownloadRedirect {
    pub status: u16,
    pub from_url: String,
    pub to_url: String,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DownloadReceipt {
    pub version: u32,
    pub action_id: ActionId,
    pub requested_url: String,
    pub final_url: String,
    pub redirects: Vec<DownloadRedirect>,
    pub purpose: String,
    pub declared_bytes: Option<u64>,
    pub observed_bytes: u64,
    pub sha256: Sha256Digest,
    pub expected_sha256_matched: Option<bool>,
    pub media_type: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub quarantine_path: PathBuf,
    pub resumed_from_bytes: u64,
    pub retrieved_at_ms: i64,
    pub download_profile_sha256: Sha256Digest,
    pub transport_identity: String,
}

#[derive(Debug, Error)]
pub enum DownloadError {
    #[error("invalid download profile: {0}")]
    InvalidProfile(&'static str),
    #[error("invalid download request: {0}")]
    InvalidRequest(&'static str),
    #[error("download URL was rejected: {0}")]
    Url(#[from] local_ai_research::UrlPolicyError),
    #[error("download DNS resolution failed: {0}")]
    Resolve(#[from] local_ai_research::FetchError),
    #[error("download DNS returned an invalid address set")]
    InvalidAddresses,
    #[error("download DNS returned a non-public address: {0}")]
    NonPublicAddress(std::net::IpAddr),
    #[error("download transport failed: {0}")]
    Transport(String),
    #[error("download response headers are invalid: {0}")]
    InvalidHeaders(&'static str),
    #[error("download redirect lacks one unambiguous Location header")]
    MissingLocation,
    #[error("download redirect limit was exceeded")]
    TooManyRedirects,
    #[error("download redirect cycle reached {0}")]
    RedirectCycle(String),
    #[error("download exceeded its shared total deadline")]
    TotalTimeout,
    #[error("download HTTP status is not usable: {0}")]
    HttpStatus(u16),
    #[error("download range response does not match the retained checkpoint")]
    RangeMismatch,
    #[error("download representation validator changed during resume")]
    ValidatorMismatch,
    #[error(
        "download declared or observed at least {observed_at_least} bytes; maximum is {maximum}"
    )]
    TooLarge {
        maximum: u64,
        observed_at_least: u64,
    },
    #[error("download ended at {actual} bytes; expected {expected}")]
    LengthMismatch { expected: u64, actual: u64 },
    #[error("download SHA-256 differs from the requested digest")]
    DigestMismatch,
    #[error("download was interrupted after {observed_bytes} durable bytes: {detail}")]
    Interrupted { observed_bytes: u64, detail: String },
    #[error("download checkpoint is missing, malformed, or belongs to another request")]
    InvalidCheckpoint,
    #[error("download quarantine object conflicts with the completed stream")]
    QuarantineConflict,
    #[error("download receipt JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("download I/O failed: {0}")]
    Io(#[from] std::io::Error),
}
