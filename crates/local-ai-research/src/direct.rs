//! Direct public discovery and retained text, without research-model calls.
use crate::{AdapterFailure, DocumentReadReport, SearchCandidate, SearchCategory, SearchTimeRange};
use local_ai_core::Sha256Digest;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum DirectWebRequest {
    SearchWeb {
        #[schemars(length(min = 1, max = 2048))]
        query: String,
        #[serde(default)]
        preferred_domains: Vec<String>,
        #[serde(default = "default_limit")]
        #[schemars(range(min = 1, max = 50))]
        limit: u16,
        #[serde(default = "general")]
        category: SearchCategory,
        #[serde(default)]
        time_range: Option<SearchTimeRange>,
    },
    /// Retain readable page text with its actual HTTP status, including error pages.
    OpenWeb {
        url: String,
        #[serde(default = "default_preview")]
        #[schemars(range(min = 32, max = 32768))]
        max_bytes: u32,
    },
}

const fn default_limit() -> u16 {
    8
}
const fn default_preview() -> u32 {
    4096
}
const fn general() -> SearchCategory {
    SearchCategory::General
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebSearchHit {
    pub candidate: SearchCandidate,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 8))]
    pub engines: Vec<String>,
    pub title_truncated: bool,
    pub snippet_truncated: bool,
}

impl WebSearchHit {
    pub(crate) fn preview(mut candidate: SearchCandidate) -> Self {
        fn trim(text: &mut String, maximum: usize) -> bool {
            if text.len() <= maximum {
                return false;
            }
            let mut end = maximum;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            text.truncate(end);
            true
        }
        let title_truncated = trim(&mut candidate.title, 256);
        let snippet_truncated = trim(&mut candidate.snippet, 512);
        Self {
            candidate,
            engines: Vec::new(),
            title_truncated,
            snippet_truncated,
        }
    }
}

/// Search snippets are discovery metadata, never read or verified source text.
#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum DirectWebReport {
    SearchWeb {
        session_id: String,
        query: crate::SearchQuery,
        retrieved_at_unix_ms: u64,
        candidates: Vec<WebSearchHit>,
        diagnostics: Vec<AdapterFailure>,
        /// Complete original discovery metadata, retained before previewing.
        search_evidence_sha256: Sha256Digest,
    },
    OpenWeb {
        session_id: String,
        read: Box<DocumentReadReport>,
    },
}
