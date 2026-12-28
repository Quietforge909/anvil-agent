use crate::fetch::FetchResponse;
use local_ai_core::Sha256Digest;
use local_ai_store::{EvidenceError, EvidenceStore};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Retained representation type after strict Content-Type parsing.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ContentKind {
    Html,
    PlainText,
    Json,
    Xml,
    Pdf,
}

impl ContentKind {
    pub(crate) fn detect(media_type: &str) -> Option<Self> {
        match media_type {
            "text/html" | "application/xhtml+xml" => Some(Self::Html),
            "text/plain" | "text/markdown" => Some(Self::PlainText),
            "application/json" | "application/ld+json" => Some(Self::Json),
            "application/xml" | "text/xml" => Some(Self::Xml),
            "application/pdf" => Some(Self::Pdf),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RedirectHop {
    pub status: u16,
    pub from_url: String,
    pub to_url: String,
}

/// Immutable metadata for one retained original-source response body.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceSnapshot {
    /// None in historical records that did not retain the response status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    pub source_id: String,
    pub original_url: String,
    pub final_url: String,
    pub redirects: Vec<RedirectHop>,
    pub content_kind: ContentKind,
    pub media_type: String,
    pub snapshot_sha256: Sha256Digest,
    pub snapshot_bytes: u64,
    pub retrieved_at_unix_ms: u64,
    pub published_date: Option<String>,
    pub applicable_date: Option<String>,
    pub valid_until_unix_ms: Option<u64>,
    pub invalidated: bool,
}

/// Store the exact response bytes before extraction or model use.
pub fn retain_snapshot(
    store: &EvidenceStore,
    response: FetchResponse,
    retrieved_at_unix_ms: u64,
    published_date: Option<String>,
    applicable_date: Option<String>,
    valid_until_unix_ms: Option<u64>,
) -> Result<SourceSnapshot, SnapshotError> {
    if response.body.is_empty() {
        return Err(SnapshotError::EmptyBody);
    }
    if valid_until_unix_ms.is_some_and(|deadline| deadline < retrieved_at_unix_ms) {
        return Err(SnapshotError::FreshnessBeforeRetrieval);
    }
    let receipt = store.put_bytes(&response.body)?;
    let source_id = format!("source:sha256:{}", receipt.sha256);
    Ok(SourceSnapshot {
        http_status: Some(response.http_status),
        source_id,
        original_url: response.original_url,
        final_url: response.final_url,
        redirects: response.redirects,
        content_kind: response.content_kind,
        media_type: response.media_type,
        snapshot_sha256: receipt.sha256,
        snapshot_bytes: receipt.bytes,
        retrieved_at_unix_ms,
        published_date,
        applicable_date,
        valid_until_unix_ms,
        invalidated: false,
    })
}

#[derive(Debug, Error)]
pub enum SnapshotError {
    #[error("source response body is empty")]
    EmptyBody,
    #[error("source validity deadline precedes retrieval")]
    FreshnessBeforeRetrieval,
    #[error("content-addressed evidence storage failed: {0}")]
    Store(#[from] EvidenceError),
}

#[cfg(test)]
mod tests {
    use super::{ContentKind, retain_snapshot};
    use crate::fetch::FetchResponse;
    use local_ai_store::EvidenceStore;
    use tempfile::tempdir;

    #[test]
    fn exact_source_bytes_are_content_addressed_and_deduplicated() {
        let directory = tempdir().expect("temporary directory");
        let store = EvidenceStore::open(directory.path()).expect("evidence store");
        let response = || FetchResponse {
            http_status: 200,
            original_url: "https://example.com/a".into(),
            final_url: "https://example.com/a".into(),
            redirects: Vec::new(),
            content_kind: ContentKind::PlainText,
            media_type: "text/plain".into(),
            body: b"same exact source".to_vec(),
        };
        let first = retain_snapshot(&store, response(), 100, None, None, None).expect("snapshot");
        let second = retain_snapshot(&store, response(), 101, None, None, None).expect("snapshot");
        assert_eq!(first.source_id, second.source_id);
        assert_eq!(
            store.verify(first.snapshot_sha256).expect("verify").bytes,
            17
        );
    }
}
