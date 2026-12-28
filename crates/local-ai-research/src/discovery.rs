//! Retain successful discovery responses without treating snippets as read sources.
use crate::{SearchBatch, SearchQuery};
use local_ai_core::Sha256Digest;
use local_ai_store::{EvidenceError, EvidenceStore};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// The bounded provider response before filtering, deduplication or previewing.
/// Request URLs and bodies remain private evidence, not repeated model context.
#[derive(Clone)]
pub struct SearchResponseCapture {
    pub provider: String,
    pub request_url: String,
    pub status_code: u16,
    pub content_type: String,
    pub body: Vec<u8>,
    pub result_engines: BTreeMap<String, Vec<String>>,
}

impl std::fmt::Debug for SearchResponseCapture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SearchResponseCapture")
            .field("provider", &self.provider)
            .field("status_code", &self.status_code)
            .field("body_bytes", &self.body.len())
            .field("body_sha256", &Sha256Digest::hash(&self.body))
            .finish_non_exhaustive()
    }
}

pub(crate) fn retain_discovery(
    store: &EvidenceStore,
    query: &SearchQuery,
    batch: &SearchBatch,
    retrieved_at_unix_ms: Option<u64>,
) -> Result<Sha256Digest, EvidenceError> {
    let responses = batch
        .responses
        .iter()
        .map(|capture| {
            // An observation failure is evidence too; it does not turn useful
            // candidates into an automatic rejection or add another network call.
            let retained = match store.put_bytes(&capture.body) {
                Ok(receipt) => json!({"sha256":receipt.sha256,"bytes":receipt.bytes}),
                Err(error) => json!({"retention_error":error.to_string(),
                "observed_bytes":capture.body.len(),
                "observed_sha256":Sha256Digest::hash(&capture.body)}),
            };
            json!({"provider":capture.provider,"request_url":capture.request_url,
            "status_code":capture.status_code,"content_type":capture.content_type,
            "raw_response":retained,"result_engines":capture.result_engines})
        })
        .collect::<Vec<_>>();
    let metadata = json!({"schema":"local-ai.web-search-discovery.v2","query":query,
        "candidates":batch.candidates,"diagnostics":batch.diagnostics,
        "retrieved_at_unix_ms":retrieved_at_unix_ms,"provider_responses":responses});
    // JSON contains only known serializable data, never raw byte arrays.
    let bytes = serde_json::to_vec(&metadata).expect("serializable discovery metadata");
    Ok(store.put_bytes(&bytes)?.sha256)
}

/// Attribution describes which engines supplied metadata, not its truth.
pub(crate) fn candidate_engines(batch: &SearchBatch) -> BTreeMap<String, Vec<String>> {
    let mut engines: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for capture in &batch.responses {
        for (url, names) in &capture.result_engines {
            let Ok(url) = crate::UrlPolicy::default().parse(url) else {
                continue;
            };
            let set = engines.entry(url.canonical().to_owned()).or_default();
            for name in names {
                let name = name.trim();
                if !name.is_empty() && !name.chars().any(char::is_control) {
                    set.insert(name.chars().take(64).collect());
                }
            }
        }
    }
    engines
        .into_iter()
        .map(|(url, names)| (url, names.into_iter().take(8).collect()))
        .collect()
}

pub(crate) fn result_engines(value: &Value) -> Vec<String> {
    value
        .get("engines")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .chain(value.get("engine").and_then(Value::as_str))
        .filter(|name| !name.trim().is_empty() && !name.chars().any(char::is_control))
        .map(|name| name.trim().chars().take(64).collect::<String>())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(8)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SearchCategory, SearchPurpose, SourceQuality};

    fn query() -> SearchQuery {
        SearchQuery {
            query: "profit sales".into(),
            preferred_domains: Vec::new(),
            max_results: 1,
            purpose: SearchPurpose::Direct,
            category: SearchCategory::General,
            time_range: None,
        }
    }

    fn capture(body: &[u8]) -> SearchResponseCapture {
        SearchResponseCapture {
            provider: "fixture".into(),
            request_url: "http://127.0.0.1:1/search?q=profit+sales".into(),
            status_code: 200,
            content_type: "application/json".into(),
            body: body.to_vec(),
            result_engines: BTreeMap::new(),
        }
    }

    fn read_json(store: &EvidenceStore, sha: Sha256Digest) -> Value {
        let receipt = store.verify(sha).unwrap();
        serde_json::from_slice(
            &store
                .read_verified(sha, receipt.bytes, receipt.bytes)
                .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn discovery_retains_exact_unpreviewed_responses_and_engine_failures() {
        let temp = tempfile::tempdir().unwrap();
        let store = EvidenceStore::open(temp.path()).unwrap();
        let body=br#"{"results":[{"title":"First"},{"title":"Unreturned later result"}],"unresponsive_engines":[["google","CAPTCHA"]]}"#;
        let batch = SearchBatch {
            diagnostics: vec![crate::AdapterFailure::new("engine", "google: CAPTCHA")],
            responses: vec![capture(body), capture(br#"{"results":[]}"#)],
            ..SearchBatch::default()
        };
        let sha = retain_discovery(&store, &query(), &batch, Some(123)).unwrap();
        let metadata = read_json(&store, sha);
        assert_eq!(metadata["provider_responses"].as_array().unwrap().len(), 2);
        assert_eq!(metadata["retrieved_at_unix_ms"], 123);
        let response = &metadata["provider_responses"][0];
        let raw: Sha256Digest =
            serde_json::from_value(response["raw_response"]["sha256"].clone()).unwrap();
        assert_eq!(raw, Sha256Digest::hash(body));
        assert_eq!(
            store
                .read_verified(raw, body.len() as u64, body.len() as u64)
                .unwrap(),
            body
        );
        assert!(response.get("body").is_none());
        assert_eq!(metadata["diagnostics"][0]["message"], "google: CAPTCHA");
    }

    #[test]
    fn oversized_capture_reports_its_retention_failure_without_rejecting_discovery() {
        let temp = tempfile::tempdir().unwrap();
        let store = EvidenceStore::open_with_limit(temp.path(), 2048).unwrap();
        let batch = SearchBatch {
            responses: vec![capture(&vec![b'x'; 4096])],
            ..SearchBatch::default()
        };
        let sha = retain_discovery(&store, &query(), &batch, None).unwrap();
        let metadata = read_json(&store, sha);
        let raw = &metadata["provider_responses"][0]["raw_response"];
        assert!(raw["retention_error"].is_string());
        assert_eq!(raw["observed_bytes"], 4096);
        assert!(raw.get("sha256").is_none());
    }

    #[test]
    fn engine_attribution_is_canonical_bounded_and_distinct_from_source_verification() {
        let mut first = capture(b"{}");
        first.result_engines.insert(
            "https://EXAMPLE.com/article".into(),
            vec![
                "bing".into(),
                "duckduckgo".into(),
                "bing".into(),
                "bad\nname".into(),
            ],
        );
        let mut second = capture(b"{}");
        second
            .result_engines
            .insert("https://example.com/article".into(), vec!["google".into()]);
        second
            .result_engines
            .insert("http://127.0.0.1/private".into(), vec!["private".into()]);
        let batch = SearchBatch {
            responses: vec![first, second],
            ..SearchBatch::default()
        };
        let names = candidate_engines(&batch);
        assert_eq!(names.len(), 1);
        assert_eq!(
            names["https://example.com/article"],
            vec!["bing", "duckduckgo", "google"]
        );
        let candidate = crate::SearchCandidate {
            url: "https://example.com/article".into(),
            title: "Title".into(),
            snippet: "Snippet".into(),
            published_date: None,
            provider: "fixture".into(),
            source_quality: SourceQuality::Unknown,
        };
        let mut hit = crate::WebSearchHit::preview(candidate);
        hit.engines = names["https://example.com/article"].clone();
        assert_eq!(hit.candidate.source_quality, SourceQuality::Unknown);
        let mut old = serde_json::to_value(&hit).unwrap();
        old.as_object_mut().unwrap().remove("engines");
        let recovered: crate::WebSearchHit = serde_json::from_value(old).unwrap();
        assert!(recovered.engines.is_empty());
        let malformed = json!({"engines":["bing",null,"bad\nname","bing"],"engine":"google"});
        assert_eq!(result_engines(&malformed), vec!["bing", "google"]);
    }
}
