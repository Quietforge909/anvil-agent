use crate::contract::{
    SearchCandidate, SearchCategory, SearchQuery, SearchTimeRange, SourceQuality,
};
use crate::runtime::{ResearchRuntimeReceiptError, digest_json, zero_digest};
use crate::service::{AdapterFailure, SearchBatch, SearchProvider};
use local_ai_core::Sha256Digest;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::time::Duration;
use thiserror::Error;
use ureq::config::Config;
use url::{Host, Url};

const DEFAULT_MAX_RESPONSE_BYTES: u64 = 2 * 1024 * 1024;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);
pub const SEARXNG_RUNTIME_RECEIPT_VERSION: u16 = 2;
const LEGACY_SEARXNG_CLIENT_CONTRACT_REVISION: &str =
    "searxng-json-get-ureq-3.4.0-loopback-no-proxy-no-redirect-domain-scope-v3";
const PREVIOUS_SEARXNG_CLIENT_CONTRACT_REVISION: &str =
    "searxng-json-get-ureq-3.4.0-loopback-no-proxy-no-redirect-domain-scope-engine-diagnostics-v4";
const SEARXNG_CLIENT_CONTRACT_REVISION: &str =
    "searxng-json-get-ureq-3.4.0-loopback-no-proxy-no-redirect-domain-scope-engine-provenance-v5";
const SEARXNG_USER_AGENT: &str = "LocalAI-SearXNG/0.1";

/// Exact fixed-loopback search client held by a production research service.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
pub struct SearxngRuntimeReceipt {
    pub version: u16,
    pub endpoint: String,
    pub max_response_bytes: u64,
    pub timeout_ms: u64,
    pub client_contract_revision: String,
    pub client_contract_sha256: Sha256Digest,
    pub user_agent: String,
    pub loopback_only: bool,
    pub get_only: bool,
    pub json_only: bool,
    pub proxy_disabled: bool,
    pub redirects_disabled: bool,
    pub configuration_sha256: Sha256Digest,
    pub isolation_profile_sha256: Sha256Digest,
    pub integrity_sha256: Sha256Digest,
}

impl SearxngRuntimeReceipt {
    pub fn verify(&self) -> Result<(), ResearchRuntimeReceiptError> {
        if self.version != SEARXNG_RUNTIME_RECEIPT_VERSION
            || self.max_response_bytes == 0
            || self.timeout_ms == 0
            || !matches!(self.client_contract_revision.as_str(),
                SEARXNG_CLIENT_CONTRACT_REVISION | PREVIOUS_SEARXNG_CLIENT_CONTRACT_REVISION
                    | LEGACY_SEARXNG_CLIENT_CONTRACT_REVISION)
            || self.client_contract_sha256
                != Sha256Digest::hash(self.client_contract_revision.as_bytes())
            || self.user_agent != SEARXNG_USER_AGENT
            || !self.loopback_only
            || !self.get_only
            || !self.json_only
            || !self.proxy_disabled
            || !self.redirects_disabled
        {
            return Err(ResearchRuntimeReceiptError::Invalid(
                "SearXNG runtime profile",
            ));
        }
        let timeout = Duration::from_millis(self.timeout_ms);
        SearxngConfig::loopback(&self.endpoint)
            .and_then(|config| {
                config
                    .with_limits(self.max_response_bytes, timeout)
                    .validate()
            })
            .map_err(|_| ResearchRuntimeReceiptError::Invalid("SearXNG endpoint or limits"))?;
        if self.configuration_sha256 != searxng_configuration_digest(self)?
            || self.isolation_profile_sha256 != searxng_isolation_digest(self)?
        {
            return Err(ResearchRuntimeReceiptError::Invalid(
                "SearXNG runtime aggregate",
            ));
        }
        let mut unsigned = self.clone();
        unsigned.integrity_sha256 = zero_digest();
        if self.integrity_sha256 == zero_digest()
            || self.integrity_sha256 != digest_json(&unsigned)?
        {
            return Err(ResearchRuntimeReceiptError::Invalid(
                "SearXNG runtime integrity",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SearxngConfig {
    endpoint: Url,
    max_response_bytes: u64,
    timeout: Duration,
}

impl SearxngConfig {
    /// Admit a fixed loopback-only `SearXNG` endpoint. Result URLs still pass the
    /// independent public retrieval gate.
    pub fn loopback(endpoint: &str) -> Result<Self, SearxngConfigError> {
        let endpoint = Url::parse(endpoint)?;
        if endpoint.scheme() != "http"
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
        {
            return Err(SearxngConfigError::InvalidEndpoint);
        }
        match endpoint.host().ok_or(SearxngConfigError::InvalidEndpoint)? {
            Host::Ipv4(address) if address.is_loopback() => {}
            Host::Ipv6(address) if address.is_loopback() => {}
            _ => return Err(SearxngConfigError::NotLoopback),
        }
        if endpoint.port().is_none() {
            return Err(SearxngConfigError::MissingPort);
        }
        Ok(Self {
            endpoint,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            timeout: DEFAULT_TIMEOUT,
        })
    }

    #[must_use]
    pub fn with_limits(mut self, max_response_bytes: u64, timeout: Duration) -> Self {
        self.max_response_bytes = max_response_bytes;
        self.timeout = timeout;
        self
    }

    fn validate(&self) -> Result<(), SearxngConfigError> {
        if self.max_response_bytes == 0 || self.timeout.is_zero() {
            return Err(SearxngConfigError::InvalidLimits);
        }
        Ok(())
    }

    pub fn runtime_receipt(&self) -> Result<SearxngRuntimeReceipt, ResearchRuntimeReceiptError> {
        self.validate()
            .map_err(|_| ResearchRuntimeReceiptError::Invalid("SearXNG limits"))?;
        let timeout_ms = u64::try_from(self.timeout.as_millis())
            .map_err(|_| ResearchRuntimeReceiptError::Invalid("SearXNG timeout"))?;
        let mut receipt = SearxngRuntimeReceipt {
            version: SEARXNG_RUNTIME_RECEIPT_VERSION,
            endpoint: self.endpoint.as_str().to_owned(),
            max_response_bytes: self.max_response_bytes,
            timeout_ms,
            client_contract_revision: SEARXNG_CLIENT_CONTRACT_REVISION.into(),
            client_contract_sha256: Sha256Digest::hash(SEARXNG_CLIENT_CONTRACT_REVISION.as_bytes()),
            user_agent: SEARXNG_USER_AGENT.into(),
            loopback_only: true,
            get_only: true,
            json_only: true,
            proxy_disabled: true,
            redirects_disabled: true,
            configuration_sha256: zero_digest(),
            isolation_profile_sha256: zero_digest(),
            integrity_sha256: zero_digest(),
        };
        receipt.configuration_sha256 = searxng_configuration_digest(&receipt)?;
        receipt.isolation_profile_sha256 = searxng_isolation_digest(&receipt)?;
        receipt.integrity_sha256 = digest_json(&receipt)?;
        receipt.verify()?;
        Ok(receipt)
    }
}

#[derive(Clone, Debug)]
pub struct SearxngSearchProvider {
    config: SearxngConfig,
    agent: ureq::Agent,
}

impl SearxngSearchProvider {
    pub fn new(config: SearxngConfig) -> Result<Self, SearxngConfigError> {
        config.validate()?;
        let http = Config::builder()
            .http_status_as_error(false)
            .proxy(None)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .max_response_header_size(64 * 1024)
            .timeout_global(Some(config.timeout))
            .timeout_connect(Some(config.timeout.min(Duration::from_secs(5))))
            .timeout_recv_response(Some(config.timeout))
            .timeout_recv_body(Some(config.timeout))
            .user_agent(SEARXNG_USER_AGENT)
            .accept("application/json")
            .build();
        Ok(Self {
            config,
            agent: http.into(),
        })
    }

    pub fn runtime_receipt(&self) -> Result<SearxngRuntimeReceipt, ResearchRuntimeReceiptError> {
        self.config.runtime_receipt()
    }

    fn search_inner(&self, query: &SearchQuery) -> Result<SearchBatch, SearxngError> {
        let mut scoped = query.clone();
        scoped.query = domain_scoped_query(query);
        let results = self.search_once(&scoped, "local-searxng", "local-searxng-general")?;
        if !results.candidates.is_empty() {
            return Ok(results);
        }

        let relaxed_text = if scoped.query == query.query {
            relaxed_site_query(&query.query)
        } else {
            Some(query.query.clone())
        };
        let Some(relaxed_text) = relaxed_text else {
            return Ok(results);
        };
        let mut relaxed = query.clone();
        relaxed.query = relaxed_text;
        let mut retried = self.search_once(
            &relaxed,
            "local-searxng-site-relaxed",
            "local-searxng-general-site-relaxed",
        )?;
        for diagnostic in results.diagnostics {
            if !retried.diagnostics.contains(&diagnostic) { retried.diagnostics.push(diagnostic); }
        }
        let mut responses = results.responses;
        responses.append(&mut retried.responses);
        retried.responses = responses;
        Ok(retried)
    }

    fn search_once(
        &self,
        query: &SearchQuery,
        specialized_provider: &str,
        general_provider: &str,
    ) -> Result<SearchBatch, SearxngError> {
        if query.category == SearchCategory::General {
            return self.search_category(query, category(query.category), specialized_provider);
        }
        let specialized = self.search_category(query, category(query.category), specialized_provider);
        let general = self.search_category(query, category(SearchCategory::General), general_provider);
        let failed_category = |name: &str, error: SearxngError| SearchBatch {
            diagnostics: vec![AdapterFailure::new("searxng_category",format!("{name}: {error}"))],
            ..SearchBatch::default()
        };
        let (specialized,general)=match (specialized,general) {
            (Ok(first),Ok(second)) => (first,second),
            (Ok(first),Err(error)) => (first,failed_category("general",error)),
            (Err(error),Ok(second)) => (failed_category(category(query.category),error),second),
            (Err(first),Err(second)) => return Err(SearxngError::Categories {
                specialized:Box::new(first),general:Box::new(second),
            }),
        };
        let mut diagnostics = specialized.diagnostics;
        for diagnostic in general.diagnostics {
            if !diagnostics.contains(&diagnostic) { diagnostics.push(diagnostic); }
        }
        let mut responses = specialized.responses;
        responses.extend(general.responses);
        Ok(SearchBatch { candidates: merge_specialized_and_general(
            specialized.candidates, general.candidates, usize::from(query.max_results),
        ), diagnostics, responses })
    }

    fn search_category(
        &self,
        query: &SearchQuery,
        category: &str,
        provider: &str,
    ) -> Result<SearchBatch, SearxngError> {
        let mut url = self
            .config
            .endpoint
            .join("search")
            .map_err(SearxngError::Url)?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs
                .append_pair("q", &query.query)
                .append_pair("format", "json")
                .append_pair("categories", category)
                .append_pair("safesearch", "0");
            if let Some(time_range) = query.time_range {
                pairs.append_pair("time_range", time_range_value(time_range));
            }
        }
        let mut response = self
            .agent
            .get(url.as_str())
            .call()
            .map_err(SearxngError::Http)?;
        if response.status().as_u16() != 200 {
            return Err(SearxngError::Status(response.status().as_u16()));
        }
        let media_type = response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(str::trim);
        if media_type != Some("application/json") {
            return Err(SearxngError::ContentType(
                media_type.unwrap_or("missing").to_owned(),
            ));
        }
        let limit = self
            .config
            .max_response_bytes
            .checked_add(1)
            .ok_or(SearxngError::InvalidLimit)?;
        let bytes = response
            .body_mut()
            .with_config()
            .limit(limit)
            .read_to_vec()
            .map_err(SearxngError::Http)?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > self.config.max_response_bytes {
            return Err(SearxngError::TooLarge);
        }
        parse_results(&bytes, query.max_results, provider, url.as_str())
    }
}

/// Apply the planner's validated preferred domains to the provider request,
/// rather than using them only to rank whatever an unconstrained engine
/// happened to return. An explicit `site:` operator remains authoritative.
/// Multiple domains use the ordinary search-engine OR syntax and the existing
/// empty-result retry visibly falls back to the original query.
fn domain_scoped_query(query: &SearchQuery) -> String {
    if query.preferred_domains.is_empty() || has_valid_site_operator(&query.query) {
        return query.query.clone();
    }
    if let [domain] = query.preferred_domains.as_slice() {
        return format!("{} site:{domain}", query.query);
    }
    let sites = query
        .preferred_domains
        .iter()
        .map(|domain| format!("site:{domain}"))
        .collect::<Vec<_>>()
        .join(" OR ");
    format!("{} ({sites})", query.query)
}

fn has_valid_site_operator(query: &str) -> bool {
    query.split_ascii_whitespace().any(|token| {
        let candidate = token.trim_matches(['"', '\'', '(', ')', ',', ';']);
        candidate
            .split_once(':')
            .is_some_and(|(operator, operand)| {
                operator.eq_ignore_ascii_case("site") && valid_site_operand(operand)
            })
    })
}

/// Remove only a syntactically valid, whitespace-delimited `site:` operator.
/// This is a bounded recovery for metasearch engines that temporarily suspend
/// the providers which implement search-operator syntax. The original query
/// remains in the research plan and candidate evidence makes the retry visible
/// through its distinct provider tag.
fn relaxed_site_query(query: &str) -> Option<String> {
    let mut removed = false;
    let retained = query
        .split_ascii_whitespace()
        .filter(|token| {
            let candidate = token.trim_matches(['"', '\'', '(', ')', ',', ';']);
            let Some((operator, operand)) = candidate.split_once(':') else {
                return true;
            };
            if operator.eq_ignore_ascii_case("site") && valid_site_operand(operand) {
                removed = true;
                false
            } else {
                true
            }
        })
        .collect::<Vec<_>>();
    let relaxed = retained.join(" ");
    (removed && !relaxed.is_empty() && relaxed != query).then_some(relaxed)
}

fn valid_site_operand(operand: &str) -> bool {
    let operand = operand.trim_matches(['"', '\'', '(', ')', ',', ';']);
    !operand.is_empty()
        && operand.contains('.')
        && !operand.starts_with('.')
        && !operand.ends_with('.')
        && operand
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
}

fn searxng_configuration_digest(
    receipt: &SearxngRuntimeReceipt,
) -> Result<Sha256Digest, ResearchRuntimeReceiptError> {
    digest_json(&(
        "searxng-client-configuration-v1",
        &receipt.endpoint,
        receipt.max_response_bytes,
        receipt.timeout_ms,
        &receipt.client_contract_revision,
        receipt.client_contract_sha256,
        &receipt.user_agent,
    ))
}

fn searxng_isolation_digest(
    receipt: &SearxngRuntimeReceipt,
) -> Result<Sha256Digest, ResearchRuntimeReceiptError> {
    digest_json(&(
        "searxng-client-isolation-v1",
        &receipt.endpoint,
        receipt.loopback_only,
        receipt.get_only,
        receipt.json_only,
        receipt.proxy_disabled,
        receipt.redirects_disabled,
        receipt.timeout_ms,
        receipt.client_contract_sha256,
    ))
}

fn merge_specialized_and_general(
    specialized: Vec<SearchCandidate>,
    general: Vec<SearchCandidate>,
    maximum: usize,
) -> Vec<SearchCandidate> {
    let mut merged = Vec::with_capacity(maximum);
    let mut seen = BTreeSet::new();
    let mut specialized = specialized.into_iter();
    let mut general = general.into_iter();
    loop {
        let mut advanced = false;
        for candidate in [general.next(), specialized.next()].into_iter().flatten() {
            advanced = true;
            if seen.insert(candidate.url.clone()) {
                merged.push(candidate);
                if merged.len() == maximum {
                    return merged;
                }
            }
        }
        if !advanced {
            return merged;
        }
    }
}

impl SearchProvider for SearxngSearchProvider {
    fn search(&self, query: &SearchQuery) -> Result<Vec<SearchCandidate>, AdapterFailure> {
        let batch = self.search_with_diagnostics(query)?;
        if batch.candidates.is_empty() && !batch.diagnostics.is_empty() {
            return Err(AdapterFailure::new("searxng_engines_unavailable",
                batch.diagnostics.iter().map(|error|error.message.as_str()).collect::<Vec<_>>().join("; ").chars().take(900).collect::<String>()));
        }
        Ok(batch.candidates)
    }

    fn search_with_diagnostics(&self, query: &SearchQuery) -> Result<SearchBatch, AdapterFailure> {
        self.search_inner(query)
            .map_err(|error| AdapterFailure::new("searxng", error.to_string()))
    }
}

fn parse_results(
    bytes: &[u8],
    maximum: u16,
    provider: &str,
    request_url: &str,
) -> Result<SearchBatch, SearxngError> {
    let value: Value = serde_json::from_slice(bytes).map_err(SearxngError::Json)?;
    let results = value
        .get("results")
        .and_then(Value::as_array)
        .ok_or(SearxngError::MissingResults)?;
    let mut candidates = Vec::new();
    let mut result_engines = std::collections::BTreeMap::<String,Vec<String>>::new();
    for result in results.iter().take(usize::from(maximum)) {
        let Some(url) = text_field(result, "url") else {
            continue;
        };
        let Some(title) = text_field(result, "title") else {
            continue;
        };
        let snippet = text_field(result, "content").unwrap_or_default();
        let published_date = text_field(result, "publishedDate")
            .or_else(|| text_field(result, "published_date"))
            .and_then(|date| normalize_date(&date));
        let candidate = SearchCandidate {
            url,
            title,
            snippet,
            published_date,
            provider: provider.into(),
            source_quality: SourceQuality::Unknown,
        };
        if candidate.validate().is_ok() {
            result_engines.entry(candidate.url.clone()).or_default()
                .extend(crate::discovery::result_engines(result));
            candidates.push(candidate);
        }
    }
    let diagnostics = value.get("unresponsive_engines").and_then(Value::as_array)
        .into_iter().flatten().take(16).filter_map(|entry| {
            let parts=entry.as_array()?;
            let engine=parts.first()?.as_str()?.chars().take(64).collect::<String>();
            let detail=parts.get(1)?.as_str()?.chars().take(128).collect::<String>();
            Some(AdapterFailure::new("searxng_engine", format!("{engine}: {detail}")))
        }).collect();
    Ok(SearchBatch { candidates, diagnostics, responses:vec![crate::SearchResponseCapture {
        provider:provider.into(),request_url:request_url.into(),status_code:200,
        content_type:"application/json".into(),body:bytes.to_vec(),result_engines,
    }] })
}

fn text_field(value: &Value, field: &str) -> Option<String> {
    value
        .get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn normalize_date(value: &str) -> Option<String> {
    let date = value.get(..10)?;
    (date.as_bytes().get(4) == Some(&b'-') && date.as_bytes().get(7) == Some(&b'-'))
        .then(|| date.to_owned())
}

const fn category(category: SearchCategory) -> &'static str {
    match category {
        SearchCategory::General => "general",
        SearchCategory::News => "news",
        SearchCategory::Science => "science",
        SearchCategory::InformationTechnology => "it",
    }
}

const fn time_range_value(time_range: SearchTimeRange) -> &'static str {
    match time_range {
        SearchTimeRange::Day => "day",
        SearchTimeRange::Month => "month",
        SearchTimeRange::Year => "year",
    }
}

#[derive(Debug, Error)]
pub enum SearxngConfigError {
    #[error("SearXNG endpoint URL is invalid: {0}")]
    Url(#[from] url::ParseError),
    #[error("SearXNG endpoint must be plain HTTP without credentials, query, or fragment")]
    InvalidEndpoint,
    #[error("SearXNG endpoint must resolve syntactically to loopback")]
    NotLoopback,
    #[error("SearXNG loopback endpoint must use an explicit port")]
    MissingPort,
    #[error("SearXNG response limit and timeout must be nonzero")]
    InvalidLimits,
}

#[derive(Debug, Error)]
enum SearxngError {
    #[error("both specialized ({specialized}) and general ({general}) searches failed")]
    Categories { specialized: Box<Self>, general: Box<Self> },
    #[error("search URL construction failed: {0}")]
    Url(url::ParseError),
    #[error("search HTTP request failed: {0}")]
    Http(ureq::Error),
    #[error("search returned HTTP status {0}")]
    Status(u16),
    #[error("search returned non-JSON Content-Type {0}")]
    ContentType(String),
    #[error("search response limit is invalid")]
    InvalidLimit,
    #[error("search response exceeded its byte limit")]
    TooLarge,
    #[error("search JSON is invalid: {0}")]
    Json(serde_json::Error),
    #[error("search JSON lacks a results array")]
    MissingResults,
}

#[cfg(test)]
mod tests {
    use super::{SearxngConfig, SearxngSearchProvider};
    use crate::contract::{SearchCategory, SearchQuery, SearchTimeRange};
    use crate::service::SearchProvider;
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn runtime_receipt_is_derived_from_fixed_loopback_client() {
        let config = SearxngConfig::loopback("http://127.0.0.1:18888")
            .expect("loopback config")
            .with_limits(512 * 1024, Duration::from_secs(9));
        let expected = config.runtime_receipt().expect("runtime receipt");
        expected.verify().expect("verify runtime receipt");
        assert_eq!(expected.endpoint, "http://127.0.0.1:18888/");
        assert_eq!(expected.timeout_ms, 9_000);
        let provider = SearxngSearchProvider::new(config).expect("provider");
        assert_eq!(
            provider.runtime_receipt().expect("provider receipt"),
            expected
        );

        let mut changed = expected;
        changed.endpoint = "http://127.0.0.1:18889/".into();
        assert!(changed.verify().is_err());
    }

    #[test]
    fn endpoint_is_fixed_to_loopback() {
        assert!(SearxngConfig::loopback("http://127.0.0.1:8080/").is_ok());
        assert!(SearxngConfig::loopback("http://[::1]:8080/").is_ok());
        assert!(SearxngConfig::loopback("https://example.com/").is_err());
        assert!(SearxngConfig::loopback("http://127.0.0.1/").is_err());
    }

    #[test]
    fn bounded_loopback_json_becomes_provider_neutral_candidates() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("fixture listener");
        let address = listener.local_addr().expect("fixture address");
        let server = thread::spawn(move || {
            for (expected_category, body) in [
                (
                    "categories=news",
                    br#"{"results":[{"url":"https://example.com/report","title":"Report","content":"Measured result","publishedDate":"2026-08-19T10:00:00Z"}]}"#.as_slice(),
                ),
                ("categories=general", br#"{"results":[]}"#.as_slice()),
            ] {
                let (mut stream, _) = listener.accept().expect("fixture request");
                let mut request = [0_u8; 4096];
                let read = stream.read(&mut request).expect("request bytes");
                let request = String::from_utf8_lossy(&request[..read]);
                assert!(request.starts_with("GET /search?"));
                assert!(request.contains("format=json"));
                assert!(request.contains(expected_category));
                assert!(request.contains("time_range=day"));
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .expect("response headers");
                stream.write_all(body).expect("response body");
            }
        });
        let provider = SearxngSearchProvider::new(
            SearxngConfig::loopback(&format!("http://{address}/")).expect("config"),
        )
        .expect("provider");
        let batch = provider
            .search_with_diagnostics(&SearchQuery {
                query: "current report".into(),
                preferred_domains: Vec::new(),
                max_results: 5,
                purpose: crate::SearchPurpose::Direct,
                category: SearchCategory::News,
                time_range: Some(SearchTimeRange::Day),
            })
            .expect("search results");
        server.join().expect("fixture server");
        assert_eq!(batch.responses.len(),2);
        assert!(batch.responses[0].request_url.contains("categories=news"));
        assert!(batch.responses[1].request_url.contains("categories=general"));
        assert_eq!(batch.responses[1].body,br#"{"results":[]}"#);
        let results=batch.candidates;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].published_date.as_deref(), Some("2026-08-19"));
        assert_eq!(results[0].provider, "local-searxng");
    }

    #[test]
    fn specialized_category_is_interleaved_with_general_results() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("fixture listener");
        let address = listener.local_addr().expect("fixture address");
        let server = thread::spawn(move || {
            for (expected_category, body) in [
                (
                    "categories=it",
                    br#"{"results":[{"url":"https://developer.example/download","title":"Download API","content":"Specialized but less relevant"}]}"#.as_slice(),
                ),
                (
                    "categories=general",
                    br#"{"results":[{"url":"https://official.example/firmware","title":"Firmware","content":"Official source"}]}"#.as_slice(),
                ),
            ] {
                let (mut stream, _) = listener.accept().expect("fixture request");
                let mut request = [0_u8; 4096];
                let read = stream.read(&mut request).expect("request bytes");
                let request = String::from_utf8_lossy(&request[..read]);
                assert!(request.contains(expected_category));
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .expect("response headers");
                stream.write_all(body).expect("response body");
            }
        });
        let provider = SearxngSearchProvider::new(
            SearxngConfig::loopback(&format!("http://{address}/")).expect("config"),
        )
        .expect("provider");
        let results = provider
            .search(&SearchQuery {
                query: "firmware".into(),
                preferred_domains: Vec::new(),
                max_results: 5,
                purpose: crate::SearchPurpose::OfficialPrimary,
                category: SearchCategory::InformationTechnology,
                time_range: None,
            })
            .expect("merged search results");
        server.join().expect("fixture server");
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].provider, "local-searxng-general");
        assert_eq!(results[0].url, "https://official.example/firmware");
        assert_eq!(results[1].provider, "local-searxng");
    }

    #[test]
    fn empty_site_operator_search_retries_once_without_the_operator() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("fixture listener");
        let address = listener.local_addr().expect("fixture address");
        let server = thread::spawn(move || {
            for (site_operator_expected, body) in [
                (true, br#"{"results":[]}"#.as_slice()),
                (
                    false,
                    br#"{"results":[{"url":"https://doc.rust-lang.org/cargo/commands/cargo-build.html","title":"cargo build","content":"Compile the current package"}]}"#.as_slice(),
                ),
            ] {
                let (mut stream, _) = listener.accept().expect("fixture request");
                let mut request = [0_u8; 4096];
                let read = stream.read(&mut request).expect("request bytes");
                let request = String::from_utf8_lossy(&request[..read]);
                assert!(request.contains("cargo+command+compile+build"));
                assert_eq!(request.contains("site%3Adoc.rust-lang.org"), site_operator_expected);
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .expect("response headers");
                stream.write_all(body).expect("response body");
            }
        });
        let provider = SearxngSearchProvider::new(
            SearxngConfig::loopback(&format!("http://{address}/")).expect("config"),
        )
        .expect("provider");
        let results = provider
            .search(&SearchQuery {
                query: "site:doc.rust-lang.org cargo command compile build".into(),
                preferred_domains: vec!["doc.rust-lang.org".into()],
                max_results: 5,
                purpose: crate::SearchPurpose::OfficialPrimary,
                category: SearchCategory::General,
                time_range: None,
            })
            .expect("relaxed search results");
        server.join().expect("fixture server");
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].provider, "local-searxng-site-relaxed");
        assert_eq!(
            results[0].url,
            "https://doc.rust-lang.org/cargo/commands/cargo-build.html"
        );
    }

    #[test]
    fn preferred_domain_scopes_provider_query_and_empty_results_relax_once() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("fixture listener");
        let address = listener.local_addr().expect("fixture address");
        let server = thread::spawn(move || {
            for (site_expected, body) in [
                (true, br#"{"results":[]}"#.as_slice()),
                (
                    false,
                    br#"{"results":[{"url":"https://docs.python.org/3/library/tarfile.html","title":"tarfile","content":"Archive extraction filters"}]}"#.as_slice(),
                ),
            ] {
                let (mut stream, _) = listener.accept().expect("fixture request");
                let mut request = [0_u8; 4096];
                let read = stream.read(&mut request).expect("request bytes");
                let request = String::from_utf8_lossy(&request[..read]);
                assert!(request.contains("q=tarfile+safe+archive"));
                assert_eq!(request.contains("site%3Adocs.python.org"), site_expected);
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .expect("response headers");
                stream.write_all(body).expect("response body");
            }
        });
        let provider = SearxngSearchProvider::new(
            SearxngConfig::loopback(&format!("http://{address}/")).expect("config"),
        )
        .expect("provider");
        let results = provider
            .search(&SearchQuery {
                query: "tarfile safe archive".into(),
                preferred_domains: vec!["docs.python.org".into()],
                max_results: 5,
                purpose: crate::SearchPurpose::OfficialPrimary,
                category: SearchCategory::General,
                time_range: None,
            })
            .expect("relaxed preferred-domain search results");
        server.join().expect("fixture server");
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].provider, "local-searxng-site-relaxed");
    }

    #[test]
    fn domain_scope_preserves_explicit_site_and_supports_multiple_preferences() {
        let explicit = SearchQuery {
            query: "site:docs.rs tar unpack".into(),
            preferred_domains: vec!["docs.python.org".into()],
            max_results: 5,
            purpose: crate::SearchPurpose::OfficialPrimary,
            category: SearchCategory::General,
            time_range: None,
        };
        assert_eq!(super::domain_scoped_query(&explicit), explicit.query);

        let multiple = SearchQuery {
            query: "safe archive".into(),
            preferred_domains: vec!["docs.python.org".into(), "docs.rs".into()],
            ..explicit
        };
        assert_eq!(
            super::domain_scoped_query(&multiple),
            "safe archive (site:docs.python.org OR site:docs.rs)"
        );
    }

    #[test]
    fn site_relaxation_is_narrow_and_never_produces_an_empty_query() {
        assert_eq!(
            super::relaxed_site_query("site:doc.rust-lang.org cargo build").as_deref(),
            Some("cargo build")
        );
        assert_eq!(super::relaxed_site_query("site:doc.rust-lang.org"), None);
        assert_eq!(
            super::relaxed_site_query("website:doc.rust-lang.org cargo"),
            None
        );
        assert_eq!(super::relaxed_site_query("site:localhost cargo"), None);
        assert_eq!(super::relaxed_site_query("cargo build"), None);
    }

    #[test]
    fn merged_categories_deduplicate_exact_urls_and_honor_limit() {
        let candidate = |url: &str, provider: &str| crate::SearchCandidate {
            url: url.into(),
            title: "Result".into(),
            snippet: String::new(),
            published_date: None,
            provider: provider.into(),
            source_quality: crate::SourceQuality::Unknown,
        };
        let results = super::merge_specialized_and_general(
            vec![candidate("https://example.com/same", "specialized")],
            vec![
                candidate("https://example.com/same", "general"),
                candidate("https://example.com/other", "general"),
            ],
            2,
        );
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].provider, "general");
        assert_eq!(results[1].url, "https://example.com/other");
    }
    #[test]
    fn partial_engine_outage_keeps_sources_and_diagnostics() {
        let body=br#"{"results":[{"url":"https://example.com/report","title":"Report","content":"Public evidence"}],"unresponsive_engines":[["google","access denied"],["duckduckgo","CAPTCHA"]]}"#;
        let batch=super::parse_results(body,5,"fixture","http://127.0.0.1:1/search?q=fixture").expect("valid reply");
        assert_eq!(batch.candidates.len(),1);
        assert_eq!(batch.candidates[0].url,"https://example.com/report");
        assert_eq!(batch.diagnostics.len(),2);
        assert!(batch.diagnostics[0].message.contains("access denied"));
    }

    #[test]
    fn no_matches_and_engine_failure_are_distinct() {
        let empty=super::parse_results(br#"{"results":[],"unresponsive_engines":[]}"#,5,"fixture","http://127.0.0.1:1/search?q=fixture").expect("reply");
        assert!(empty.candidates.is_empty() && empty.diagnostics.is_empty());
        let failed=super::parse_results(br#"{"results":[],"unresponsive_engines":[["google","access denied"]]}"#,5,"fixture","http://127.0.0.1:1/search?q=fixture").expect("reply");
        assert!(failed.candidates.is_empty()); assert_eq!(failed.diagnostics.len(),1);
    }

    #[test]
    fn legacy_client_receipt_remains_verifiable() {
        for revision in [super::LEGACY_SEARXNG_CLIENT_CONTRACT_REVISION,
            super::PREVIOUS_SEARXNG_CLIENT_CONTRACT_REVISION] {
        let mut old=SearxngConfig::loopback("http://127.0.0.1:18888/").expect("config").runtime_receipt().expect("receipt");
        old.client_contract_revision=revision.into();
        old.client_contract_sha256=local_ai_core::Sha256Digest::hash(old.client_contract_revision.as_bytes());
        old.configuration_sha256=super::searxng_configuration_digest(&old).expect("digest");
        old.isolation_profile_sha256=super::searxng_isolation_digest(&old).expect("digest");
        old.integrity_sha256=super::zero_digest();old.integrity_sha256=super::digest_json(&old).expect("digest");
        old.verify().expect("original retained receipt");
        }
    }

    #[test]
    fn one_failed_category_does_not_discard_the_other_response() {
        for failed_first in [true,false] {
            let listener=TcpListener::bind("127.0.0.1:0").unwrap();let address=listener.local_addr().unwrap();
            let server=thread::spawn(move || {
                for index in 0..2 {
                    let (mut stream,_)=listener.accept().unwrap();let mut request=[0;4096];
                    stream.read(&mut request).unwrap();
                    let failed=(index==0)==failed_first;
                    let body=if failed {br#"{"error":"temporarily unavailable"}"#.as_slice()}
                        else {br#"{"results":[{"url":"https://example.com/result","title":"Useful","engines":["bing"]}]}"#.as_slice()};
                    let status=if failed {"503 Service Unavailable"} else {"200 OK"};
                    write!(stream,"HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).unwrap();
                    stream.write_all(body).unwrap();
                }
            });
            let provider=SearxngSearchProvider::new(SearxngConfig::loopback(&format!("http://{address}/")).unwrap()).unwrap();
            let batch=provider.search_with_diagnostics(&SearchQuery {query:"useful query".into(),
                preferred_domains:Vec::new(),max_results:5,purpose:crate::SearchPurpose::Direct,
                category:SearchCategory::Science,time_range:None}).unwrap();
            server.join().unwrap();assert_eq!(batch.candidates.len(),1);assert_eq!(batch.responses.len(),1);
            assert!(batch.diagnostics.iter().any(|error|error.code=="searxng_category" && error.message.contains("503")));
            assert_eq!(batch.responses[0].result_engines["https://example.com/result"],vec!["bing"]);
        }
    }

    #[test]
    #[ignore = "explicit replay of retained public search engine response"]
    fn retained_engine_outage_reply_preserves_useful_results() {
        let path=std::env::var("LOCAL_AI_RETAINED_SEARXNG_REPLY").expect("retained reply path");
        let bytes=std::fs::read(path).expect("retained bytes");
        let batch=super::parse_results(&bytes,5,"local-searxng","http://127.0.0.1:1/search?q=fixture").expect("retained JSON");
        assert_eq!(batch.candidates.len(),5);
        assert!(batch.diagnostics.iter().any(|failure| failure.message.contains("google") && failure.message.contains("access denied")));
        eprintln!("retained_search_candidates={} retained_engine_diagnostics={}",batch.candidates.len(),batch.diagnostics.len());
    }

}
