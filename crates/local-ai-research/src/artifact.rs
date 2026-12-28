use crate::{DocumentReport, PublicResearchReport, ResearchWebReport};
use local_ai_core::Sha256Digest;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

const RELEASE_RECEIPT_VERSION: u16 = 1;
const ALGORITHM_REVISION: &str = "accepted-claim-source-proposition-v2";
const MAX_MATCHED_SOURCES: usize = 64;
const MAX_CHECKED_LITERALS: usize = 256;
const MAX_UNSUPPORTED_PROPOSITIONS: usize = 64;

/// One source-scoped corpus derived only from citation-gated claims returned
/// by a retained `research.select` action. Raw snapshots are deliberately not
/// accepted here: a fact being somewhere in a fetched page is weaker than the
/// research pipeline having admitted that exact claim for model use.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResearchArtifactGroundingSource {
    pub report_evidence_sha256: Sha256Digest,
    pub source_id: String,
    pub urls: Vec<String>,
    pub accepted_claims: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResearchArtifactLiteralReceipt {
    pub json_pointer: String,
    pub literal: String,
    pub source_id: String,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResearchArtifactUnsupportedProposition {
    pub json_pointer: String,
    pub literal: String,
    pub source_id: String,
    pub source_url: String,
}

/// Content-bound proof that every version/date/security identifier in a JSON
/// object attributed to a retained source also occurred in an accepted claim
/// (or in that exact source URL). This deterministic layer complements, rather
/// than replaces, the semantic citation gate which admitted the claims.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResearchArtifactReleaseReceipt {
    pub version: u16,
    pub algorithm_revision: String,
    pub artifact_sha256: Sha256Digest,
    pub report_evidence_sha256: Vec<Sha256Digest>,
    pub matched_source_ids: Vec<String>,
    pub checked_literals: Vec<ResearchArtifactLiteralReceipt>,
    pub integrity_sha256: Sha256Digest,
}

impl ResearchArtifactReleaseReceipt {
    fn issue(
        artifact_sha256: Sha256Digest,
        report_evidence_sha256: BTreeSet<Sha256Digest>,
        matched_source_ids: BTreeSet<String>,
        checked_literals: Vec<ResearchArtifactLiteralReceipt>,
    ) -> Result<Self, ResearchArtifactReleaseError> {
        let mut receipt = Self {
            version: RELEASE_RECEIPT_VERSION,
            algorithm_revision: ALGORITHM_REVISION.into(),
            artifact_sha256,
            report_evidence_sha256: report_evidence_sha256.into_iter().collect(),
            matched_source_ids: matched_source_ids.into_iter().collect(),
            checked_literals,
            integrity_sha256: zero_digest(),
        };
        receipt.integrity_sha256 = digest_json(&receipt)?;
        receipt.verify()?;
        Ok(receipt)
    }

    pub fn verify(&self) -> Result<(), ResearchArtifactReleaseError> {
        if self.version != RELEASE_RECEIPT_VERSION
            || self.algorithm_revision != ALGORITHM_REVISION
            || self.matched_source_ids.is_empty()
            || self.matched_source_ids.len() > MAX_MATCHED_SOURCES
            || self.checked_literals.len() > MAX_CHECKED_LITERALS
            || self.report_evidence_sha256.is_empty()
            || self
                .report_evidence_sha256
                .iter()
                .any(|digest| *digest == zero_digest())
        {
            return Err(ResearchArtifactReleaseError::InvalidReceipt);
        }
        let mut unsigned = self.clone();
        unsigned.integrity_sha256 = zero_digest();
        if self.integrity_sha256 == zero_digest()
            || self.integrity_sha256 != digest_json(&unsigned)?
        {
            return Err(ResearchArtifactReleaseError::InvalidReceipt);
        }
        Ok(())
    }
}

/// Build the release corpus from already admitted reports. Claims are indexed
/// by the source identities that survived citation and semantic-support gates.
#[must_use]
pub fn research_artifact_grounding_sources(
    reports: &[(Sha256Digest, ResearchWebReport)],
) -> Vec<ResearchArtifactGroundingSource> {
    let mut sources = BTreeMap::<(Sha256Digest, String), ResearchArtifactGroundingSource>::new();
    for (report_evidence_sha256, report) in reports {
        let snapshots = report
            .sources
            .iter()
            .map(|source| (source.source_id.as_str(), source))
            .collect::<BTreeMap<_, _>>();
        for claim in &report.answer.claims {
            for source_id in &claim.source_ids {
                let Some(snapshot) = snapshots.get(source_id.as_str()) else {
                    continue;
                };
                let entry = sources
                    .entry((*report_evidence_sha256, source_id.clone()))
                    .or_insert_with(|| ResearchArtifactGroundingSource {
                        report_evidence_sha256: *report_evidence_sha256,
                        source_id: source_id.clone(),
                        urls: Vec::new(),
                        accepted_claims: Vec::new(),
                    });
                for url in [&snapshot.original_url, &snapshot.final_url] {
                    if !entry.urls.contains(url) {
                        entry.urls.push(url.clone());
                    }
                }
                if !entry.accepted_claims.contains(&claim.text) {
                    entry.accepted_claims.push(claim.text.clone());
                }
            }
        }
    }
    sources.into_values().collect()
}

/// Reconstruct the text actually returned to the model, including direct
/// previews and reads. A source-linked passage is observed evidence; its
/// presence here does not verify the model's interpretation or factual truth.
#[must_use]
pub fn research_output_grounding_sources(
    reports: Vec<(Sha256Digest, PublicResearchReport)>,
) -> Vec<ResearchArtifactGroundingSource> {
    let mut summaries = Vec::new();
    let mut direct = Vec::new();
    for (sha, report) in reports {
        let (document, texts) = match report {
            PublicResearchReport::Youtube(report) => match *report {
                crate::YoutubeReport::OpenYoutube {read:Some(read),..} =>
                    (read.document.document,vec![read.text]),
                _ => continue,
            },
            PublicResearchReport::Web(report) => match *report {
                crate::DirectWebReport::SearchWeb {..} => continue,
                crate::DirectWebReport::OpenWeb {read,..} =>
                    (read.document.document,vec![read.text]),
            },
            PublicResearchReport::Research(report) => {
                summaries.push((sha, *report));
                continue;
            }
            PublicResearchReport::Document(report) => match *report {
                DocumentReport::List(_) | DocumentReport::Outline(_) => continue,
                DocumentReport::Search(report) => (
                    report.document.document,
                    report.passages.into_iter().map(|passage| passage.preview).collect(),
                ),
                DocumentReport::Read(report) => (report.document.document, vec![report.text]),
            },
        };
        direct.push(ResearchArtifactGroundingSource {
            report_evidence_sha256: sha,
            source_id: document.source_id,
            urls: vec![document.url],
            accepted_claims: texts,
        });
    }
    let mut sources = research_artifact_grounding_sources(&summaries);
    sources.extend(direct);
    sources
}

/// Return `None` for non-JSON or non-research-derived content. Once a JSON
/// object attributes content to an exact URL from an accepted research claim,
/// fail closed on unsupported high-risk literals before publication.
pub fn verify_research_derived_json_artifact(
    artifact: &[u8],
    sources: &[ResearchArtifactGroundingSource],
) -> Result<Option<ResearchArtifactReleaseReceipt>, ResearchArtifactReleaseError> {
    let Ok(value) = serde_json::from_slice::<Value>(artifact) else {
        return Ok(None);
    };
    let mut matched_reports = BTreeSet::new();
    let mut matched_sources = BTreeSet::new();
    let mut checked_literals = Vec::new();
    let mut unsupported = Vec::new();
    inspect_value(
        &value,
        "",
        sources,
        &mut matched_reports,
        &mut matched_sources,
        &mut checked_literals,
        &mut unsupported,
    )?;
    if !unsupported.is_empty() {
        return Err(ResearchArtifactReleaseError::UnsupportedPropositions {
            violations: unsupported,
        });
    }
    if matched_sources.is_empty() {
        return Ok(None);
    }
    Ok(Some(ResearchArtifactReleaseReceipt::issue(
        Sha256Digest::hash(artifact),
        matched_reports,
        matched_sources,
        checked_literals,
    )?))
}

fn inspect_value(
    value: &Value,
    pointer: &str,
    sources: &[ResearchArtifactGroundingSource],
    matched_reports: &mut BTreeSet<Sha256Digest>,
    matched_sources: &mut BTreeSet<String>,
    checked_literals: &mut Vec<ResearchArtifactLiteralReceipt>,
    unsupported: &mut Vec<ResearchArtifactUnsupportedProposition>,
) -> Result<(), ResearchArtifactReleaseError> {
    match value {
        Value::Object(object) => {
            let directly_bound = sources
                .iter()
                .filter(|source| {
                    object
                        .values()
                        .filter_map(Value::as_str)
                        .any(|candidate| source.urls.iter().any(|url| url == candidate))
                })
                .collect::<Vec<_>>();
            if !directly_bound.is_empty() {
                for source in &directly_bound {
                    if matched_sources.len() >= MAX_MATCHED_SOURCES
                        && !matched_sources.contains(&source.source_id)
                    {
                        return Err(ResearchArtifactReleaseError::TooManyMatchedSources);
                    }
                    matched_reports.insert(source.report_evidence_sha256);
                    matched_sources.insert(source.source_id.clone());
                }
                inspect_bound_subtree(
                    value,
                    pointer,
                    &directly_bound,
                    checked_literals,
                    unsupported,
                )?;
                return Ok(());
            }
            for (key, child) in object {
                inspect_value(
                    child,
                    &child_pointer(pointer, key),
                    sources,
                    matched_reports,
                    matched_sources,
                    checked_literals,
                    unsupported,
                )?;
            }
        }
        Value::Array(values) => {
            for (index, child) in values.iter().enumerate() {
                inspect_value(
                    child,
                    &child_pointer(pointer, &index.to_string()),
                    sources,
                    matched_reports,
                    matched_sources,
                    checked_literals,
                    unsupported,
                )?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn inspect_bound_subtree(
    value: &Value,
    pointer: &str,
    sources: &[&ResearchArtifactGroundingSource],
    checked_literals: &mut Vec<ResearchArtifactLiteralReceipt>,
    unsupported: &mut Vec<ResearchArtifactUnsupportedProposition>,
) -> Result<(), ResearchArtifactReleaseError> {
    match value {
        Value::String(text) => {
            for literal in sensitive_literals(text) {
                let supporting_source = sources
                    .iter()
                    .find(|source| source_supports_literal_proposition(source, text, &literal));
                let Some(supporting_source) = supporting_source else {
                    if unsupported.len() >= MAX_UNSUPPORTED_PROPOSITIONS {
                        return Err(ResearchArtifactReleaseError::TooManyUnsupportedPropositions);
                    }
                    let source = sources
                        .first()
                        .expect("bound source collection cannot be empty");
                    unsupported.push(ResearchArtifactUnsupportedProposition {
                        json_pointer: pointer.to_owned(),
                        literal,
                        source_id: source.source_id.clone(),
                        source_url: source.urls.first().cloned().unwrap_or_default(),
                    });
                    continue;
                };
                if checked_literals.len() >= MAX_CHECKED_LITERALS {
                    return Err(ResearchArtifactReleaseError::TooManyCheckedLiterals);
                }
                checked_literals.push(ResearchArtifactLiteralReceipt {
                    json_pointer: pointer.to_owned(),
                    literal,
                    source_id: supporting_source.source_id.clone(),
                });
            }
        }
        Value::Object(object) => {
            for (key, child) in object {
                inspect_bound_subtree(
                    child,
                    &child_pointer(pointer, key),
                    sources,
                    checked_literals,
                    unsupported,
                )?;
            }
        }
        Value::Array(values) => {
            for (index, child) in values.iter().enumerate() {
                inspect_bound_subtree(
                    child,
                    &child_pointer(pointer, &index.to_string()),
                    sources,
                    checked_literals,
                    unsupported,
                )?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Require the proposition surrounding a high-risk literal to be supported
/// by one *individual* accepted claim for the attributed source. Merely
/// finding the same number somewhere else in that source is insufficient: a
/// model may otherwise swap, for example, the version that introduced a
/// feature with the later version that changed its default.
fn source_supports_literal_proposition(
    source: &ResearchArtifactGroundingSource,
    statement: &str,
    literal: &str,
) -> bool {
    let statement_terms = proposition_terms(statement, literal);
    source
        .accepted_claims
        .iter()
        .chain(source.urls.iter())
        .filter(|candidate| {
            sensitive_literals(candidate)
                .iter()
                .any(|value| value == literal)
        })
        .any(|candidate| {
            statement_terms.is_empty()
                || statement_terms.is_subset(&proposition_terms(candidate, literal))
        })
}

fn proposition_terms(text: &str, literal: &str) -> BTreeSet<String> {
    const STOP_WORDS: &[&str] = &[
        "a", "an", "and", "are", "as", "at", "be", "been", "being", "by", "for", "from", "in",
        "is", "of", "on", "or", "since", "starting", "that", "the", "this", "to", "was", "were",
        "with",
    ];
    text.split(|character: char| {
        !(character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_'))
    })
    .map(|token| token.trim_matches(['.', '-', '_']).to_ascii_lowercase())
    .filter(|token| {
        !token.is_empty()
            && token != literal
            && !STOP_WORDS.contains(&token.as_str())
            && !token.starts_with("http")
    })
    .map(|token| normalize_term(&token))
    .collect()
}

fn normalize_term(token: &str) -> String {
    for suffix in ["ing", "ed", "es", "s"] {
        if token.len() > suffix.len() + 3 && token.ends_with(suffix) {
            return token[..token.len() - suffix.len()].to_owned();
        }
    }
    token.to_owned()
}

fn sensitive_literals(text: &str) -> Vec<String> {
    text.split(|character: char| {
        !(character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_'))
    })
    .map(|token| token.trim_matches(['.', '-', '_']))
    .filter(|token| is_sensitive_literal(token))
    .map(str::to_ascii_lowercase)
    .collect()
}

fn is_sensitive_literal(token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    let upper = token.to_ascii_uppercase();
    if ["CVE-", "CWE-"].iter().any(|prefix| {
        upper
            .strip_prefix(prefix)
            .is_some_and(|suffix| suffix.chars().any(|character| character.is_ascii_digit()))
    }) {
        return true;
    }
    if upper.strip_prefix('B').is_some_and(|suffix| {
        suffix.len() >= 3 && suffix.chars().all(|value| value.is_ascii_digit())
    }) {
        return true;
    }
    let dotted = token.split('.').collect::<Vec<_>>();
    if dotted.len() >= 2
        && dotted
            .iter()
            .all(|part| !part.is_empty() && part.chars().all(|value| value.is_ascii_digit()))
    {
        return true;
    }
    let dated = token.split('-').collect::<Vec<_>>();
    dated.len() == 3
        && dated[0].len() == 4
        && dated
            .iter()
            .all(|part| !part.is_empty() && part.chars().all(|value| value.is_ascii_digit()))
}

fn child_pointer(parent: &str, component: &str) -> String {
    let escaped = component.replace('~', "~0").replace('/', "~1");
    format!("{parent}/{escaped}")
}

fn digest_json<T: Serialize>(value: &T) -> Result<Sha256Digest, ResearchArtifactReleaseError> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}

const fn zero_digest() -> Sha256Digest {
    Sha256Digest::from_bytes([0; 32])
}

#[derive(Debug, Error)]
pub enum ResearchArtifactReleaseError {
    #[error("research-derived artifact contains unsupported source propositions")]
    UnsupportedPropositions {
        violations: Vec<ResearchArtifactUnsupportedProposition>,
    },
    #[error("research-derived artifact matched too many retained sources")]
    TooManyMatchedSources,
    #[error("research-derived artifact contains too many checked literals")]
    TooManyCheckedLiterals,
    #[error("research-derived artifact contains too many unsupported source propositions")]
    TooManyUnsupportedPropositions,
    #[error("research-derived artifact release receipt is invalid")]
    InvalidReceipt,
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::{
        ResearchArtifactGroundingSource, ResearchArtifactReleaseError,
        verify_research_derived_json_artifact,
    };
    use local_ai_core::Sha256Digest;

    #[test]
    fn direct_source_read_is_not_misparsed_as_a_synthesis_or_unseen_full_document() {
        let report = crate::PublicResearchReport::Document(Box::new(crate::DocumentReport::Read(
            crate::DocumentReadReport {
                navigation: None,
                operation: "read_source".into(),
                document: crate::PublicDocumentReference {
                    document_sha256: Sha256Digest::hash(b"document record"),
                    document: crate::PublicDocument {
                        http_status: None,
                        version: 1,
                        source_id: "source:document".into(),
                        url: "https://example.com/report".into(),
                        snapshot_sha256: Sha256Digest::hash(b"raw"),
                        text_sha256: Sha256Digest::hash(b"whole source"),
                        text_bytes: 1024,
                        retrieved_at_unix_ms: 10,
                    },
                },
                byte_start: 0,
                byte_end: 25,
                requested_byte_end: 1024,
                start_line: 1,
                end_line: 1,
                text: "Only this observed quote.".into(),
                continuation: None,
                save_for_next_turn: None,
            },
        )));
        let bytes = serde_json::to_vec(&report).unwrap();
        let retained: crate::PublicResearchReport = serde_json::from_slice(&bytes).unwrap();
        let sources =
            super::research_output_grounding_sources(vec![(Sha256Digest::hash(&bytes), retained)]);
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].urls, vec!["https://example.com/report"]);
        assert_eq!(
            sources[0].accepted_claims,
            vec!["Only this observed quote."]
        );
        assert_eq!(
            sources[0].report_evidence_sha256,
            Sha256Digest::hash(&bytes)
        );
    }

    fn source() -> ResearchArtifactGroundingSource {
        ResearchArtifactGroundingSource {
            report_evidence_sha256: Sha256Digest::hash(b"report"),
            source_id: "source:cpython".into(),
            urls: vec!["https://docs.python.org/3/library/tarfile.html".into()],
            accepted_claims: vec![
                "Python 3.14 makes data the default extraction filter; support was added in 3.12."
                    .into(),
            ],
        }
    }

    #[test]
    fn accepted_source_literals_issue_content_bound_receipt() {
        let bytes = br#"{"sources":[{"url":"https://docs.python.org/3/library/tarfile.html","finding":"Python 3.14 makes data the default extraction filter."}]}"#;
        let receipt = verify_research_derived_json_artifact(bytes, &[source()])
            .unwrap()
            .expect("source URL activates release gate");
        assert_eq!(receipt.artifact_sha256, Sha256Digest::hash(bytes));
        assert_eq!(receipt.matched_source_ids, vec!["source:cpython"]);
        assert_eq!(receipt.checked_literals[0].literal, "3.14");
        receipt.verify().unwrap();
    }

    #[test]
    fn unsupported_version_is_rejected_before_publication() {
        let mut source = source();
        source.accepted_claims =
            vec!["Python 3.14 makes data the default extraction filter.".into()];
        let bytes = br#"{"sources":[{"url":"https://docs.python.org/3/library/tarfile.html","finding":"From Python 3.12 the data filter is the default."}]}"#;
        assert!(matches!(
            verify_research_derived_json_artifact(bytes, &[source]),
            Err(ResearchArtifactReleaseError::UnsupportedPropositions { violations })
                if violations.len() == 1
                    && violations[0].literal == "3.12"
                    && violations[0].json_pointer == "/sources/0/finding"
        ));
    }

    #[test]
    fn all_unsupported_propositions_are_returned_in_one_correction() {
        let mut source = source();
        source.accepted_claims =
            vec!["Python 3.14 makes data the default extraction filter.".into()];
        let bytes = br#"{"sources":[{"url":"https://docs.python.org/3/library/tarfile.html","revision":"Python 3.12 release","finding":"Python 3.11 makes data the default extraction filter."}]}"#;
        let error = verify_research_derived_json_artifact(bytes, &[source]).unwrap_err();
        let ResearchArtifactReleaseError::UnsupportedPropositions { violations } = error else {
            panic!("expected aggregated unsupported propositions");
        };
        assert_eq!(violations.len(), 2);
        assert_eq!(violations[0].json_pointer, "/sources/0/finding");
        assert_eq!(violations[1].json_pointer, "/sources/0/revision");
    }

    #[test]
    fn valid_literals_cannot_be_swapped_between_distinct_claims() {
        let mut source = source();
        source.accepted_claims = vec![
            "Filtering support was added in Python 3.12.".into(),
            "Python 3.14 makes data the default extraction filter.".into(),
        ];
        let bytes = br#"{"sources":[{"url":"https://docs.python.org/3/library/tarfile.html","finding":"From Python 3.12 the data filter is default."}]}"#;
        assert!(matches!(
            verify_research_derived_json_artifact(bytes, &[source]),
            Err(ResearchArtifactReleaseError::UnsupportedPropositions { violations })
                if violations.iter().any(|violation| violation.literal == "3.12")
        ));
    }

    #[test]
    fn repeated_source_url_combines_durable_reports_without_order_dependence() {
        let older = ResearchArtifactGroundingSource {
            report_evidence_sha256: Sha256Digest::hash(b"older report"),
            source_id: "source:older".into(),
            urls: source().urls,
            accepted_claims: vec!["Filtering support was added in Python 3.12.".into()],
        };
        let newer = ResearchArtifactGroundingSource {
            report_evidence_sha256: Sha256Digest::hash(b"newer report"),
            source_id: "source:newer".into(),
            urls: older.urls.clone(),
            accepted_claims: vec!["Python 3.14 makes data the default extraction filter.".into()],
        };
        let bytes = br#"{"sources":[{"url":"https://docs.python.org/3/library/tarfile.html","finding":"Python 3.14 makes data the default extraction filter."}]}"#;
        let receipt = verify_research_derived_json_artifact(bytes, &[older, newer])
            .unwrap()
            .expect("one URL may accumulate accepted claims across reports");
        assert_eq!(receipt.matched_source_ids.len(), 2);
        assert_eq!(receipt.report_evidence_sha256.len(), 2);
        assert_eq!(receipt.checked_literals[0].source_id, "source:newer");
    }

    #[test]
    fn unrelated_json_is_not_governed() {
        let bytes = br#"{"schema":"example.v1","version":"9.9"}"#;
        assert_eq!(
            verify_research_derived_json_artifact(bytes, &[source()]).unwrap(),
            None
        );
    }
}
