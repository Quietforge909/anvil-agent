use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Host;

const MAX_QUESTION_BYTES: usize = 16 * 1024;
const MAX_PREFERRED_DOMAINS: usize = 32;
const MAX_DOMAIN_BYTES: usize = 253;
const MIN_SOURCES: u16 = 1;
const MAX_SOURCES: u16 = 20;
const MAX_QUERIES: usize = 8;
const MAX_REFINEMENT_QUERIES: usize = 2;
const MAX_QUERY_BYTES: usize = 2 * 1024;
const MAX_SEARCH_RESULTS: u16 = 50;
const MAX_REFINEMENT_SEARCH_RESULTS: u16 = 8;
const MAX_TITLE_BYTES: usize = 4 * 1024;
const MAX_SNIPPET_BYTES: usize = 16 * 1024;

/// Date scope requested by the owner or planning model.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DateRequirement {
    Any,
    AsOf { date: String },
    PublishedOnOrAfter { date: String },
    FreshWithinDays { days: u16 },
}

/// The sole public model-facing Stage 3 request.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResearchWebRequest {
    pub question: String,
    /// Exact public URL seeds to read before metasearch. Existing source/domain caps apply.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 20))]
    pub source_urls: Vec<String>,
    #[serde(default)]
    pub preferred_domains: Vec<String>,
    pub date_requirement: DateRequirement,
    pub max_sources: u16,
}

impl ResearchWebRequest {
    /// Validate the bounded public contract before planning or network access.
    pub fn validate(&self) -> Result<(), ResearchContractError> {
        let question = self.question.replace(['\n', '\r', '\t'], " ");
        bounded_nonblank("question", &question, MAX_QUESTION_BYTES)?;
        if self.source_urls.len() > usize::from(self.max_sources.min(MAX_SOURCES)) {
            return Err(ResearchContractError::TooManySourceUrls {
                maximum: usize::from(self.max_sources.min(MAX_SOURCES)),
                actual: self.source_urls.len(),
            });
        }
        for source_url in &self.source_urls {
            crate::UrlPolicy::default().parse(source_url).map_err(|error| {
                ResearchContractError::InvalidSourceUrl(error.to_string())
            })?;
        }
        if self.preferred_domains.len() > MAX_PREFERRED_DOMAINS {
            return Err(ResearchContractError::TooManyPreferredDomains {
                maximum: MAX_PREFERRED_DOMAINS,
                actual: self.preferred_domains.len(),
            });
        }
        for domain in &self.preferred_domains {
            validate_domain(domain)?;
        }
        validate_date_requirement(&self.date_requirement)?;
        if !(MIN_SOURCES..=MAX_SOURCES).contains(&self.max_sources) {
            return Err(ResearchContractError::InvalidMaxSources {
                minimum: MIN_SOURCES,
                maximum: MAX_SOURCES,
                actual: self.max_sources,
            });
        }
        Ok(())
    }
}

/// One bounded query inside an internal, model-proposed search plan.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchQuery {
    #[schemars(length(min = 1, max = 2048))]
    pub query: String,
    #[serde(default)]
    #[schemars(length(max = 32))]
    pub preferred_domains: Vec<String>,
    #[schemars(range(min = 1, max = 50))]
    pub max_results: u16,
    pub purpose: SearchPurpose,
    pub category: SearchCategory,
    pub time_range: Option<SearchTimeRange>,
}

/// The evidence angle one query is intended to cover. This label is proposed
/// by the planner and used only for deterministic source diversification; it
/// never changes source authority or factual support.
#[derive(
    Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SearchPurpose {
    Direct,
    OfficialPrimary,
    Baseline,
    Alternative,
    Counterevidence,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SearchCategory {
    General,
    News,
    Science,
    InformationTechnology,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SearchTimeRange {
    Day,
    Month,
    Year,
}

/// Internal plan. It is dynamic model output, not a fixed research workflow.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchPlan {
    #[schemars(length(min = 1, max = 8))]
    pub queries: Vec<SearchQuery>,
}

impl SearchPlan {
    pub fn validate(&self) -> Result<(), ResearchContractError> {
        if self.queries.is_empty() || self.queries.len() > MAX_QUERIES {
            return Err(ResearchContractError::InvalidQueryCount {
                maximum: MAX_QUERIES,
                actual: self.queries.len(),
            });
        }
        for query in &self.queries {
            validate_search_query(query, MAX_SEARCH_RESULTS)?;
        }
        Ok(())
    }
}

/// One optional, tightly bounded search refinement proposed after the initial
/// retained evidence is observed. An empty query list is an explicit no-op.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchRefinementPlan {
    #[schemars(length(max = 2))]
    pub queries: Vec<SearchQuery>,
}

impl SearchRefinementPlan {
    pub fn validate_against(&self, initial: &SearchPlan) -> Result<(), ResearchContractError> {
        if self.queries.len() > MAX_REFINEMENT_QUERIES {
            return Err(ResearchContractError::InvalidRefinementQueryCount {
                maximum: MAX_REFINEMENT_QUERIES,
                actual: self.queries.len(),
            });
        }
        let mut seen = initial
            .queries
            .iter()
            .map(|query| normalized_query(&query.query))
            .collect::<std::collections::BTreeSet<_>>();
        for query in &self.queries {
            validate_search_query(query, MAX_REFINEMENT_SEARCH_RESULTS)?;
            let normalized = normalized_query(&query.query);
            if !seen.insert(normalized) {
                return Err(ResearchContractError::DuplicateSearchQuery(
                    query.query.clone(),
                ));
            }
        }
        Ok(())
    }
}

/// A provider-neutral search result. Retrieval still passes the public URL gate.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchCandidate {
    pub url: String,
    pub title: String,
    pub snippet: String,
    pub published_date: Option<String>,
    pub provider: String,
    pub source_quality: SourceQuality,
}

impl SearchCandidate {
    pub fn validate(&self) -> Result<(), ResearchContractError> {
        bounded_nonblank("candidate URL", &self.url, MAX_QUERY_BYTES)?;
        bounded_nonblank("candidate title", &self.title, MAX_TITLE_BYTES)?;
        if self.snippet.len() > MAX_SNIPPET_BYTES {
            return Err(ResearchContractError::FieldTooLarge {
                field: "candidate snippet",
                maximum: MAX_SNIPPET_BYTES,
                actual: self.snippet.len(),
            });
        }
        bounded_nonblank("search provider", &self.provider, 256)?;
        if let Some(date) = &self.published_date {
            validate_date(date)?;
        }
        Ok(())
    }
}

#[derive(
    Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SourceQuality {
    Unknown,
    Secondary,
    Primary,
    OfficialPrimary,
}

fn validate_search_query(
    query: &SearchQuery,
    maximum_results: u16,
) -> Result<(), ResearchContractError> {
    bounded_nonblank("search query", &query.query, MAX_QUERY_BYTES)?;
    if query.preferred_domains.len() > MAX_PREFERRED_DOMAINS {
        return Err(ResearchContractError::TooManyPreferredDomains {
            maximum: MAX_PREFERRED_DOMAINS,
            actual: query.preferred_domains.len(),
        });
    }
    for domain in &query.preferred_domains {
        validate_domain(domain)?;
    }
    if !(1..=maximum_results).contains(&query.max_results) {
        return Err(ResearchContractError::InvalidMaxSearchResults {
            maximum: maximum_results,
            actual: query.max_results,
        });
    }
    Ok(())
}

pub(crate) fn normalized_query(value: &str) -> String {
    value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn bounded_nonblank(
    field: &'static str,
    value: &str,
    maximum: usize,
) -> Result<(), ResearchContractError> {
    if value.trim().is_empty() {
        return Err(ResearchContractError::BlankField(field));
    }
    if value.len() > maximum {
        return Err(ResearchContractError::FieldTooLarge {
            field,
            maximum,
            actual: value.len(),
        });
    }
    if value.chars().any(char::is_control) {
        return Err(ResearchContractError::ControlCharacter(field));
    }
    Ok(())
}

fn validate_domain(domain: &str) -> Result<(), ResearchContractError> {
    bounded_nonblank("preferred domain", domain, MAX_DOMAIN_BYTES)?;
    if domain.contains(['/', ':', '@']) || domain.starts_with('.') || domain.ends_with('.') {
        return Err(ResearchContractError::InvalidPreferredDomain(
            domain.to_owned(),
        ));
    }
    let parsed = Host::parse(domain)
        .map_err(|_| ResearchContractError::InvalidPreferredDomain(domain.to_owned()))?;
    let Host::Domain(normalized) = parsed else {
        return Err(ResearchContractError::InvalidPreferredDomain(
            domain.to_owned(),
        ));
    };
    if !normalized.contains('.') {
        return Err(ResearchContractError::InvalidPreferredDomain(
            domain.to_owned(),
        ));
    }
    Ok(())
}

fn validate_date_requirement(requirement: &DateRequirement) -> Result<(), ResearchContractError> {
    match requirement {
        DateRequirement::Any => Ok(()),
        DateRequirement::AsOf { date } | DateRequirement::PublishedOnOrAfter { date } => {
            validate_date(date)
        }
        DateRequirement::FreshWithinDays { days } if *days > 0 && *days <= 3_650 => Ok(()),
        DateRequirement::FreshWithinDays { days } => {
            Err(ResearchContractError::InvalidFreshnessDays(*days))
        }
    }
}

fn validate_date(value: &str) -> Result<(), ResearchContractError> {
    let bytes = value.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return Err(ResearchContractError::InvalidDate(value.to_owned()));
    }
    let year =
        decimal(&bytes[0..4]).ok_or_else(|| ResearchContractError::InvalidDate(value.into()))?;
    let month =
        decimal(&bytes[5..7]).ok_or_else(|| ResearchContractError::InvalidDate(value.into()))?;
    let day =
        decimal(&bytes[8..10]).ok_or_else(|| ResearchContractError::InvalidDate(value.into()))?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let maximum_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    if year == 0 || day == 0 || day > maximum_day {
        return Err(ResearchContractError::InvalidDate(value.to_owned()));
    }
    Ok(())
}

fn decimal(bytes: &[u8]) -> Option<u16> {
    bytes.iter().try_fold(0_u16, |value, byte| {
        value
            .checked_mul(10)?
            .checked_add(u16::from(byte.checked_sub(b'0')?))
            .filter(|_| byte.is_ascii_digit())
    })
}

#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum ResearchContractError {
    #[error("received {actual} explicit source URLs; source budget allows {maximum}")]
    TooManySourceUrls { maximum: usize, actual: usize },
    #[error("invalid explicit public source URL: {0}")]
    InvalidSourceUrl(String),
    #[error("{0} must not be blank")]
    BlankField(&'static str),
    #[error("{field} is {actual} bytes; maximum is {maximum}")]
    FieldTooLarge {
        field: &'static str,
        maximum: usize,
        actual: usize,
    },
    #[error("{0} contains a control character")]
    ControlCharacter(&'static str),
    #[error("preferred domain is not a normalized public domain name: {0}")]
    InvalidPreferredDomain(String),
    #[error("received {actual} preferred domains; maximum is {maximum}")]
    TooManyPreferredDomains { maximum: usize, actual: usize },
    #[error("max_sources must be within {minimum}..={maximum}; got {actual}")]
    InvalidMaxSources {
        minimum: u16,
        maximum: u16,
        actual: u16,
    },
    #[error("search plan must contain 1..={maximum} queries; got {actual}")]
    InvalidQueryCount { maximum: usize, actual: usize },
    #[error("search refinement may contain at most {maximum} queries; got {actual}")]
    InvalidRefinementQueryCount { maximum: usize, actual: usize },
    #[error("max search results must be within 1..={maximum}; got {actual}")]
    InvalidMaxSearchResults { maximum: u16, actual: u16 },
    #[error("search refinement duplicated an existing query: {0}")]
    DuplicateSearchQuery(String),
    #[error("invalid Gregorian date: {0}")]
    InvalidDate(String),
    #[error("freshness days must be within 1..=3650; got {0}")]
    InvalidFreshnessDays(u16),
}

#[cfg(test)]
mod tests {
    use super::{
        DateRequirement, ResearchWebRequest, SearchPlan, SearchQuery, SearchRefinementPlan,
    };

    #[test]
    fn public_contract_accepts_a_bounded_dynamic_request() {
        let request = ResearchWebRequest {
            source_urls: Vec::new(),
            question: "What changed in the current Rust HTTP ecosystem?".into(),
            preferred_domains: vec!["docs.rs".into(), "github.com".into()],
            date_requirement: DateRequirement::PublishedOnOrAfter {
                date: "2026-01-01".into(),
            },
            max_sources: 8,
        };
        request.validate().expect("valid request");
    }

    #[test]
    fn explicit_source_urls_preserve_legacy_serialization_and_allow_prose_lines() {
        let legacy = serde_json::json!({
            "question":"Read a current report.\nSeparate the reporting period from its release date.",
            "preferred_domains":[], "date_requirement":{"kind":"any"}, "max_sources":2,
        });
        let request: ResearchWebRequest = serde_json::from_value(legacy.clone()).expect("legacy request");
        request.validate().expect("ordinary multiline prose is supported");
        assert!(request.source_urls.is_empty());
        assert_eq!(serde_json::to_value(request).expect("legacy serialization"), legacy);
    }

    #[test]
    fn explicit_source_urls_keep_public_network_and_source_budget_boundaries() {
        let mut request: ResearchWebRequest = serde_json::from_value(serde_json::json!({
            "question":"Read the exact public source.", "source_urls":[],
            "preferred_domains":[], "date_requirement":{"kind":"any"}, "max_sources":1,
        })).expect("request");
        for url in ["http://127.0.0.1/admin", "http://169.254.169.254/metadata", "file:///etc/passwd", "https://user:password@example.com/report"] {
            request.source_urls = vec![url.into()];
            assert!(request.validate().is_err(), "must reject {url}");
        }
        request.source_urls = vec!["https://example.com/a".into(), "https://example.com/b".into()];
        assert!(request.validate().is_err(), "explicit URLs cannot exceed the source budget");
        request.source_urls = vec!["https://example.com/report?period=2026Q2".into()];
        request.validate().expect("bounded public URL");
        request.question.push('\0');
        assert!(request.validate().is_err(), "prose support must not admit NUL");
    }

    #[test]
    fn malformed_dates_domains_and_unbounded_plans_are_rejected() {
        let request = ResearchWebRequest {
            source_urls: Vec::new(),
            question: "current status".into(),
            preferred_domains: vec!["https://example.com/path".into()],
            date_requirement: DateRequirement::AsOf {
                date: "2026-02-30".into(),
            },
            max_sources: 0,
        };
        assert!(request.validate().is_err());

        let plan = SearchPlan {
            queries: vec![SearchQuery {
                query: " ".into(),
                preferred_domains: Vec::new(),
                max_results: 1,
                purpose: super::SearchPurpose::Direct,
                category: super::SearchCategory::General,
                time_range: None,
            }],
        };
        assert!(plan.validate().is_err());
    }

    #[test]
    fn refinement_is_optional_small_and_cannot_repeat_initial_queries() {
        let initial = SearchPlan {
            queries: vec![SearchQuery {
                query: "Find the official project".into(),
                preferred_domains: Vec::new(),
                max_results: 8,
                purpose: super::SearchPurpose::OfficialPrimary,
                category: super::SearchCategory::General,
                time_range: None,
            }],
        };
        SearchRefinementPlan {
            queries: Vec::new(),
        }
        .validate_against(&initial)
        .expect("explicit no-op refinement");
        assert!(
            SearchRefinementPlan {
                queries: vec![SearchQuery {
                    query: "  FIND   THE official PROJECT ".into(),
                    preferred_domains: Vec::new(),
                    max_results: 8,
                    purpose: super::SearchPurpose::OfficialPrimary,
                    category: super::SearchCategory::General,
                    time_range: None,
                }],
            }
            .validate_against(&initial)
            .is_err()
        );
        assert!(
            SearchRefinementPlan {
                queries: vec![SearchQuery {
                    query: "A newly discovered primary source".into(),
                    preferred_domains: Vec::new(),
                    max_results: 9,
                    purpose: super::SearchPurpose::OfficialPrimary,
                    category: super::SearchCategory::General,
                    time_range: None,
                }],
            }
            .validate_against(&initial)
            .is_err()
        );
    }
}
