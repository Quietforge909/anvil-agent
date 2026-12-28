use super::types::{CatalogTool, EffectClass, QualificationState, ToolHealthState, ToolName};
use local_ai_core::{CapabilityName, Sha256Digest};
use rust_stemmers::{Algorithm, Stemmer};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ToolSearchRequest {
    pub query: String,
    #[serde(default)]
    pub required_capabilities: Vec<CapabilityName>,
    pub max_results: u16,
}

impl ToolSearchRequest {
    pub(crate) fn validate(&self) -> Result<(), ToolSearchError> {
        if self.query.trim().is_empty() || self.query.len() > 2_048 {
            return Err(ToolSearchError::InvalidQuery);
        }
        if !(1..=32).contains(&self.max_results) {
            return Err(ToolSearchError::InvalidLimit);
        }
        if self.required_capabilities.len() > 64 {
            return Err(ToolSearchError::TooManyCapabilities);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ToolSearchResult {
    pub tool: CatalogTool,
    pub relevance_score: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogSearchResult {
    pub catalog_revision: u64,
    pub matches: Vec<ToolSearchResult>,
}

#[cfg(test)]
fn search_tools<'a>(
    tools: impl Iterator<Item = &'a CatalogTool>,
    request: &ToolSearchRequest,
) -> Result<Vec<ToolSearchResult>, ToolSearchError> {
    let indexed = tools
        .map(|tool| (tool, ToolSearchIndex::new(tool)))
        .collect::<Vec<_>>();
    search_indexed_tools(indexed.iter().map(|(tool, index)| (*tool, index)), request)
}

#[derive(Clone, Copy, Default)]
struct SearchSignals(u16);

impl SearchSignals {
    const CAN_CREATE_TARGET: u16 = 1 << 0;
    const REQUIRES_EXISTING_TARGET: u16 = 1 << 1;
    const ACCEPTS_EXACT_PREIMAGE: u16 = 1 << 2;
    const ACCEPTS_CONTEXT_HUNKS: u16 = 1 << 3;
    const READ_ONLY: u16 = 1 << 4;
    const TARGET_MISSING: u16 = 1 << 5;
    const CREATE_TARGET: u16 = 1 << 6;
    const EXACT_PREIMAGE: u16 = 1 << 7;
    const CONTEXTUAL_CHANGE: u16 = 1 << 8;
    const INSPECT_ONLY: u16 = 1 << 9;

    fn set(&mut self, signal: u16, enabled: bool) {
        if enabled {
            self.0 |= signal;
        }
    }

    const fn has(self, signal: u16) -> bool {
        self.0 & signal != 0
    }
}

#[derive(Clone)]
pub(crate) struct ToolSearchIndex {
    name: String,
    name_terms: BTreeSet<String>,
    title: BTreeSet<String>,
    summary: BTreeSet<String>,
    keywords: BTreeSet<String>,
    capabilities: BTreeSet<String>,
    schema: BTreeSet<String>,
    signals: SearchSignals,
}

impl ToolSearchIndex {
    #[cfg(test)]
    pub(crate) fn new(tool: &CatalogTool) -> Self {
        Self::new_with_schema(tool, None)
    }

    /// Build a compact Tool-REX-style retrieval document from the catalog's
    /// authoritative descriptor and input contract. The schema itself remains
    /// deferred; only bounded property/description/enum terms participate in
    /// discovery, so provider-added tools gain useful retrieval metadata
    /// without growing the model-facing surface.
    pub(crate) fn new_with_schema(tool: &CatalogTool, input_schema: Option<&Value>) -> Self {
        let stemmer = Stemmer::create(Algorithm::English);
        let descriptor = &tool.descriptor;
        let name = descriptor.name.as_str().to_ascii_lowercase();
        let retrieval_document = format!(
            "{} {} {}",
            descriptor.title,
            descriptor.summary,
            descriptor.keywords.join(" ")
        )
        .to_ascii_lowercase();
        let mut schema_text = String::new();
        if let Some(input_schema) = input_schema {
            append_schema_search_text(input_schema, &mut schema_text, 0);
        }
        let mut signals = SearchSignals::default();
        signals.set(
            SearchSignals::CAN_CREATE_TARGET,
            contains_any(
                &retrieval_document,
                &[
                    "create ",
                    "create or ",
                    "new file",
                    "new project",
                    "missing parent",
                    "initialize",
                    "generate ",
                ],
            ),
        );
        signals.set(
            SearchSignals::REQUIRES_EXISTING_TARGET,
            contains_any(
                &retrieval_document,
                &[
                    "existing file",
                    "existing project",
                    "existing session",
                    "already-known",
                    "already known",
                    "must exist",
                ],
            ),
        );
        signals.set(
            SearchSignals::ACCEPTS_EXACT_PREIMAGE,
            contains_any(
                &retrieval_document,
                &[
                    "exact old",
                    "exact substring",
                    "exact text",
                    "old/new text",
                    "byte-for-byte preimage",
                ],
            ),
        );
        signals.set(
            SearchSignals::ACCEPTS_CONTEXT_HUNKS,
            contains_any(
                &retrieval_document,
                &["contextual", "context hunk", "hunk", "surrounding line"],
            ),
        );
        signals.set(
            SearchSignals::READ_ONLY,
            !descriptor.effects.is_empty()
                && descriptor
                    .effects
                    .iter()
                    .all(|effect| *effect == EffectClass::ReadOnly),
        );
        Self {
            name_terms: terms(&name, &stemmer),
            name,
            title: terms(&descriptor.title, &stemmer),
            summary: terms(&descriptor.summary, &stemmer),
            keywords: descriptor
                .keywords
                .iter()
                .flat_map(|keyword| terms(keyword, &stemmer))
                .collect(),
            capabilities: descriptor
                .required_capabilities
                .iter()
                .flat_map(|capability| terms(capability.as_str(), &stemmer))
                .collect(),
            schema: terms(&schema_text, &stemmer),
            signals,
        }
    }

    fn contains(&self, term: &str) -> bool {
        self.name_terms.contains(term)
            || self.title.contains(term)
            || self.summary.contains(term)
            || self.keywords.contains(term)
            || self.capabilities.contains(term)
            || self.schema.contains(term)
    }
}

#[derive(Default)]
struct QueryState {
    lower: String,
    signals: SearchSignals,
}

impl QueryState {
    fn from_query(query: &str) -> Self {
        let lower = query.to_ascii_lowercase();
        let inspection_language = contains_any(
            &lower,
            &[
                "read ",
                "inspect ",
                "show ",
                "view ",
                "without changing",
                "without mutation",
                "read-only",
            ],
        );
        let mutation_language = contains_any(
            &lower,
            &[
                "edit ", "change ", "update ", "patch ", "write ", "create ", "replace ", "fix ",
            ],
        );
        let mut signals = SearchSignals::default();
        signals.set(
            SearchSignals::TARGET_MISSING,
            contains_any(
                &lower,
                &[
                    "missing file",
                    "file is missing",
                    "missing target",
                    "does not exist",
                    "doesn't exist",
                    "nonexistent",
                    "not yet exist",
                    "no file",
                ],
            ),
        );
        signals.set(
            SearchSignals::CREATE_TARGET,
            contains_any(
                &lower,
                &[
                    "create ",
                    "new file",
                    "new project",
                    "initialize",
                    "generate ",
                    "write a new",
                ],
            ),
        );
        signals.set(
            SearchSignals::EXACT_PREIMAGE,
            contains_any(
                &lower,
                &[
                    "exact old",
                    "exact substring",
                    "known substring",
                    "old text",
                    "old/new",
                    "known text",
                ],
            ),
        );
        signals.set(
            SearchSignals::CONTEXTUAL_CHANGE,
            contains_any(
                &lower,
                &[
                    "context patch",
                    "contextual patch",
                    "hunk",
                    "surrounding line",
                ],
            ),
        );
        signals.set(
            SearchSignals::INSPECT_ONLY,
            inspection_language && !mutation_language,
        );
        Self { lower, signals }
    }

    fn rejects_name(&self, name: &str) -> bool {
        if !self.lower.contains(name) {
            return false;
        }
        if self.lower.match_indices(name).any(|(offset, _)| {
            let before = self.lower[..offset].trim_end();
            let after = self.lower[offset + name.len()..].trim_start_matches(|character: char| {
                character.is_ascii_whitespace() || matches!(character, ':' | ',' | ';' | '-')
            });
            before.ends_with("retry")
                || (matches!(before.split_whitespace().next_back(), Some("use" | "call"))
                    && after.starts_with("again"))
        }) {
            return false;
        }
        self.lower.match_indices(name).any(|(offset, _)| {
            let before = self.lower[..offset].trim_end();
            let after = self.lower[offset + name.len()..].trim_start_matches(|character: char| {
                character.is_ascii_whitespace() || matches!(character, ':' | ',' | ';' | '-')
            });
            [
                "failed",
                "has failed",
                "was rejected",
                "rejected",
                "cannot",
                "can't",
                "does not fit",
                "doesn't fit",
                "is unavailable",
                "unavailable",
                "did not work",
                "didn't work",
            ]
            .iter()
            .any(|phrase| after.starts_with(phrase))
                || contains_any(before, &["do not use", "don't use", "instead of", "not"])
                    && matches!(
                        before.split_whitespace().next_back(),
                        Some("use" | "of" | "not")
                    )
        })
    }
}

pub(crate) fn search_indexed_tools<'a>(
    tools: impl Iterator<Item = (&'a CatalogTool, &'a ToolSearchIndex)>,
    request: &ToolSearchRequest,
) -> Result<Vec<ToolSearchResult>, ToolSearchError> {
    search_indexed_tools_inner(tools, request, None)
}

pub(crate) fn search_indexed_distinct_tools<'a>(
    tools: impl Iterator<Item = (&'a CatalogTool, &'a ToolSearchIndex)>,
    request: &ToolSearchRequest,
    contract_keys: &BTreeMap<ToolName, Sha256Digest>,
) -> Result<Vec<ToolSearchResult>, ToolSearchError> {
    search_indexed_tools_inner(tools, request, Some(contract_keys))
}

fn search_indexed_tools_inner<'a>(
    tools: impl Iterator<Item = (&'a CatalogTool, &'a ToolSearchIndex)>,
    request: &ToolSearchRequest,
    contract_keys: Option<&BTreeMap<ToolName, Sha256Digest>>,
) -> Result<Vec<ToolSearchResult>, ToolSearchError> {
    request.validate()?;
    let stemmer = Stemmer::create(Algorithm::English);
    // Low-information connective words must not outrank the requested
    // operation. For example, "run python command in terminal to exercise
    // CLI" used to prefer a terminal continuation because its title happened
    // to contain "to", even though process.run matched run, Python, and
    // command. Descriptor terms remain complete; only the free-form query is
    // normalized as an information-retrieval query.
    let query_terms = terms(&request.query, &stemmer)
        .into_iter()
        .filter(|term| !is_query_stop_word(term))
        .collect::<BTreeSet<_>>();
    let query_state = QueryState::from_query(&request.query);
    let tools = tools
        .filter(|(tool, _)| {
            request.required_capabilities.iter().all(|required| {
                tool.descriptor
                    .required_capabilities
                    .iter()
                    .any(|available| available == required)
            })
        })
        .collect::<Vec<_>>();
    let document_frequency = query_terms
        .iter()
        .map(|term| {
            (
                term.clone(),
                tools
                    .iter()
                    .filter(|(_, index)| index.contains(term))
                    .count(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let total_documents = tools.len();
    let mut matches = tools
        .into_iter()
        .filter_map(|(tool, index)| {
            let score = relevance(
                tool,
                index,
                &query_terms,
                &query_state,
                &document_frequency,
                total_documents,
            );
            (score > 0).then(|| ToolSearchResult {
                tool: tool.clone(),
                relevance_score: score,
            })
        })
        .collect::<Vec<_>>();
    matches.sort_by(|left, right| {
        right
            .relevance_score
            .cmp(&left.relevance_score)
            .then_with(|| left.tool.descriptor.name.cmp(&right.tool.descriptor.name))
    });
    if let Some(keys) = contract_keys {
        let mut seen = BTreeSet::new();
        // Keep the highest-ranked ID for each identical descriptive contract,
        // before limiting the small-model shortlist. The complete catalog and
        // ordinary manual search still retain every exact ID.
        matches.retain(|matched| {
            keys.get(&matched.tool.descriptor.name)
                .is_none_or(|key| seen.insert(*key))
        });
    }
    matches.truncate(usize::from(request.max_results));
    Ok(matches)
}

fn is_query_stop_word(term: &str) -> bool {
    matches!(
        term,
        "a" | "an"
            | "and"
            | "as"
            | "at"
            | "by"
            | "for"
            | "from"
            | "in"
            | "into"
            | "of"
            | "on"
            | "or"
            | "the"
            | "to"
            | "with"
    )
}

fn relevance(
    tool: &CatalogTool,
    index: &ToolSearchIndex,
    query_terms: &BTreeSet<String>,
    query_state: &QueryState,
    document_frequency: &BTreeMap<String, usize>,
    total_documents: usize,
) -> u32 {
    let descriptor = &tool.descriptor;
    let rejected_name = query_state.rejects_name(&index.name);
    let mut lexical_score = 0_u32;
    if index.name_terms == *query_terms && !rejected_name {
        lexical_score = lexical_score.saturating_add(120);
    }
    for term in query_terms {
        let document_count = document_frequency.get(term).copied().unwrap_or_default();
        let rarity = inverse_document_frequency(total_documents, document_count);
        if index.name == *term && !rejected_name {
            lexical_score = lexical_score.saturating_add(100_u32.saturating_mul(rarity));
        // Match stemmed name components, not arbitrary substrings: source
        // "lines" must not prefer a "timeline" tool. This also uses the same
        // term predicate as the document-frequency calculation.
        } else if index.name_terms.contains(term) && !rejected_name {
            lexical_score = lexical_score.saturating_add(40_u32.saturating_mul(rarity));
        }
        if index.title.contains(term) {
            lexical_score = lexical_score.saturating_add(20_u32.saturating_mul(rarity));
        }
        if index.keywords.contains(term) {
            lexical_score = lexical_score.saturating_add(16_u32.saturating_mul(rarity));
        }
        if index.capabilities.contains(term) {
            lexical_score = lexical_score.saturating_add(12_u32.saturating_mul(rarity));
        }
        if index.summary.contains(term) {
            lexical_score = lexical_score.saturating_add(4_u32.saturating_mul(rarity));
        }
        if index.schema.contains(term) {
            lexical_score = lexical_score.saturating_add(6_u32.saturating_mul(rarity));
        }
    }
    // Hybrid rank signal: lexical relevance above identifies the requested
    // operation, while this independently derived contract signal checks the
    // state language in the query against tool preconditions. A failed exact
    // tool-name mention is evidence about what did not fit, not a command to
    // reactivate the same schema.
    let mut contract_score = 0_i64;
    if query_state.signals.has(SearchSignals::TARGET_MISSING) {
        if query_state.signals.has(SearchSignals::CREATE_TARGET)
            && index.signals.has(SearchSignals::CAN_CREATE_TARGET)
        {
            contract_score += 240;
        }
        if index.signals.has(SearchSignals::REQUIRES_EXISTING_TARGET) {
            contract_score -= if query_state.signals.has(SearchSignals::CREATE_TARGET) {
                320
            } else {
                120
            };
        }
    }
    if query_state.signals.has(SearchSignals::CREATE_TARGET)
        && index.signals.has(SearchSignals::CAN_CREATE_TARGET)
    {
        contract_score += 120;
    }
    if query_state.signals.has(SearchSignals::EXACT_PREIMAGE)
        && index.signals.has(SearchSignals::ACCEPTS_EXACT_PREIMAGE)
    {
        contract_score += 160;
    }
    if query_state.signals.has(SearchSignals::CONTEXTUAL_CHANGE)
        && index.signals.has(SearchSignals::ACCEPTS_CONTEXT_HUNKS)
    {
        contract_score += 180;
    }
    if query_state.signals.has(SearchSignals::INSPECT_ONLY) {
        contract_score += if index.signals.has(SearchSignals::READ_ONLY) {
            100
        } else {
            -80
        };
    }
    if rejected_name {
        contract_score -= 192;
    }
    let score = i64::from(lexical_score).saturating_add(contract_score);
    // Qualification and health describe whether an otherwise relevant tool is
    // safe to prefer; they are not evidence that the tool matches the query.
    // Giving every available qualified tool a positive baseline makes an
    // unrelated query return arbitrary catalog entries and lets activation
    // order, rather than intent, choose the model-facing schemas.
    if score <= 0 {
        return 0;
    }
    let mut score = u32::try_from(score).unwrap_or(u32::MAX);
    score = match descriptor.qualification {
        QualificationState::Qualified => score.saturating_add(8),
        QualificationState::Candidate => score.saturating_add(1),
        QualificationState::Failed => return 0,
    };
    match descriptor.health.state {
        ToolHealthState::Available => score.saturating_add(4),
        ToolHealthState::Degraded => score,
        ToolHealthState::Unavailable => score.saturating_sub(2),
    }
}

fn contains_any(text: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| text.contains(needle))
}

fn append_schema_search_text(value: &Value, output: &mut String, depth: u8) {
    const MAX_SCHEMA_SEARCH_BYTES: usize = 16 * 1024;
    const MAX_SCHEMA_SEARCH_DEPTH: u8 = 12;
    if depth > MAX_SCHEMA_SEARCH_DEPTH || output.len() >= MAX_SCHEMA_SEARCH_BYTES {
        return;
    }
    let Value::Object(object) = value else {
        return;
    };
    for key in ["title", "description"] {
        if let Some(text) = object.get(key).and_then(Value::as_str) {
            push_bounded_search_text(output, text, MAX_SCHEMA_SEARCH_BYTES);
        }
    }
    if let Some(properties) = object.get("properties").and_then(Value::as_object) {
        for (name, schema) in properties {
            push_bounded_search_text(output, name, MAX_SCHEMA_SEARCH_BYTES);
            append_schema_search_text(schema, output, depth.saturating_add(1));
        }
    }
    if let Some(values) = object.get("enum").and_then(Value::as_array) {
        for value in values.iter().filter_map(Value::as_str) {
            push_bounded_search_text(output, value, MAX_SCHEMA_SEARCH_BYTES);
        }
    }
    for key in ["items", "oneOf", "anyOf", "allOf", "$defs", "definitions"] {
        match object.get(key) {
            Some(Value::Object(children)) if matches!(key, "$defs" | "definitions") => {
                for child in children.values() {
                    append_schema_search_text(child, output, depth.saturating_add(1));
                }
            }
            Some(Value::Object(_)) => {
                append_schema_search_text(&object[key], output, depth.saturating_add(1));
            }
            Some(Value::Array(values)) => {
                for value in values {
                    append_schema_search_text(value, output, depth.saturating_add(1));
                }
            }
            _ => {}
        }
    }
}

fn push_bounded_search_text(output: &mut String, text: &str, maximum: usize) {
    if output.len() >= maximum {
        return;
    }
    output.push(' ');
    let remaining = maximum.saturating_sub(output.len());
    if text.len() <= remaining {
        output.push_str(text);
        return;
    }
    let end = text
        .char_indices()
        .map(|(index, _)| index)
        .take_while(|index| *index <= remaining)
        .last()
        .unwrap_or(0);
    output.push_str(&text[..end]);
}

fn inverse_document_frequency(total_documents: usize, document_count: usize) -> u32 {
    // The registry calls this with document frequency computed over the
    // admitted candidate set. The bounded integer weight is deterministic
    // across platforms and gives rare intent terms more influence without
    // allowing metadata size or floating-point drift to dominate ranking.
    let total = u32::try_from(total_documents.max(document_count)).unwrap_or(u32::MAX);
    let count = u32::try_from(document_count).unwrap_or(u32::MAX);
    let ratio = total.saturating_add(1) / count.saturating_add(1).max(1);
    1_u32.saturating_add(ratio.max(1).ilog2()).min(16)
}

fn terms(text: &str, stemmer: &Stemmer) -> BTreeSet<String> {
    text.split(|character: char| !character.is_ascii_alphanumeric())
        .filter(|term| !term.is_empty())
        .map(str::to_ascii_lowercase)
        .map(|term| stemmer.stem(&term).into_owned())
        .collect()
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum ToolSearchError {
    #[error("tool-search query must contain 1..=2048 bytes")]
    InvalidQuery,
    #[error("tool-search max_results must be between 1 and 32")]
    InvalidLimit,
    #[error("tool-search request has too many required capabilities")]
    TooManyCapabilities,
}

#[cfg(test)]
mod tests {
    use super::*;
    use local_ai_core::{EgressPolicy, Locality, Sha256Digest};
    use serde_json::json;

    fn tool(
        name: &str,
        title: &str,
        summary: &str,
        keywords: &[&str],
        capability: &str,
    ) -> CatalogTool {
        CatalogTool {
            descriptor: super::super::types::ToolDescriptor {
                name: super::super::types::ToolName::parse(name).expect("tool name"),
                version: super::super::types::ToolVersion::parse("1.0.0").expect("tool version"),
                title: title.into(),
                summary: summary.into(),
                keywords: keywords.iter().map(|value| (*value).into()).collect(),
                effects: Vec::new(),
                locality: Locality::SameMachine,
                egress_policy: EgressPolicy::Offline,
                required_capabilities: vec![CapabilityName::parse(capability).expect("capability")],
                resource_cost: super::super::types::ToolResourceCost::default(),
                adapter_revision: "test-adapter-v1".into(),
                adapter_sha256: Sha256Digest::hash(b"test adapter"),
                runtime_sha256: None,
                health: super::super::types::ToolHealth {
                    state: ToolHealthState::Available,
                    checked_at_ms: 1,
                    detail: "available".into(),
                },
                qualification: QualificationState::Qualified,
                qualification_evidence_sha256: Some(Sha256Digest::hash(b"qualified")),
            },
            input_schema_sha256: Sha256Digest::hash(
                serde_json::to_vec(&json!({"type": "object"}))
                    .expect("schema")
                    .as_slice(),
            ),
            output_schema_sha256: None,
        }
    }

    #[test]
    fn name_fragments_do_not_outweigh_source_read_intent() {
        let read = tool(
            "file.read",
            "Read one source file",
            "Read exact UTF-8 source contents before a patch.",
            &["file", "read", "source", "contents", "lines"],
            "file.read",
        );
        let timeline = tool(
            "timeline.compare",
            "Compare timeline records",
            "Compare records in a timeline.",
            &["timeline", "compare", "records"],
            "records.read",
        );
        let request = ToolSearchRequest {
            query: "Read source file lines before patching".into(),
            required_capabilities: Vec::new(),
            max_results: 8,
        };
        let matches = search_tools([&timeline, &read].into_iter(), &request).unwrap();
        assert_eq!(matches[0].tool.descriptor.name.as_str(), "file.read");
        let only_lines = ToolSearchRequest {
            query: "lines".into(),
            ..request
        };
        let matches = search_tools([&timeline, &read].into_iter(), &only_lines).unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].tool.descriptor.name.as_str(), "file.read");
    }

    #[test]
    fn short_cli_flags_do_not_hijack_command_tool_ranking() {
        let process = tool(
            "process.run",
            "Run isolated project process",
            "Run one pinned executable in the candidate workspace.",
            &["process", "terminal", "command", "test", "build"],
            "process.run",
        );
        let promote = tool(
            "workspace.candidate.promote",
            "Publish verified Git candidate reference",
            "Promote a verified candidate without changing the owner working tree.",
            &["workspace", "candidate", "promote", "verified", "reference"],
            "workspace.candidate.promote",
        );
        let request = ToolSearchRequest {
            query:
                "run a shell command in the isolated workspace to execute python -m lease_ledger"
                    .into(),
            required_capabilities: Vec::new(),
            max_results: 8,
        };

        let matches = search_tools([&promote, &process].into_iter(), &request).expect("search");

        assert_eq!(matches[0].tool.descriptor.name.as_str(), "process.run");
        assert!(matches[0].relevance_score > matches[1].relevance_score);
    }

    #[test]
    fn connective_words_do_not_prefer_terminal_continuation_over_process_run() {
        let process = tool(
            "process.run",
            "Run isolated project process",
            "Run one pinned executable from the program enum directly in the candidate workspace with an exact argument vector. Python source belongs to a Python executable.",
            &["process", "terminal", "command", "test", "build"],
            "process.run",
        );
        let terminal_write = tool(
            "terminal.session.write",
            "Write to restart-adoptable terminal",
            "Durably append one exact input command to the running terminal.",
            &["terminal", "input", "durable", "stdin", "submit"],
            "terminal.session.write",
        );
        let request = ToolSearchRequest {
            query: "run python command in terminal to exercise CLI".into(),
            required_capabilities: Vec::new(),
            max_results: 8,
        };

        let matches =
            search_tools([&terminal_write, &process].into_iter(), &request).expect("search");

        assert_eq!(matches[0].tool.descriptor.name.as_str(), "process.run");
        assert!(matches[0].relevance_score > matches[1].relevance_score);
    }

    #[test]
    fn failed_existing_file_edit_routes_missing_target_to_create_capable_tool() {
        let replace = tool(
            "file.replace",
            "Create or overwrite one complete small project file",
            "Atomically create one complete UTF-8 file, including missing parent directories.",
            &["file", "write", "whole-file", "create", "overwrite"],
            "file.write",
        );
        let edit = tool(
            "file.edit",
            "Replace exact old and new text in an existing project file",
            "Atomically edit an existing UTF-8 file using exact old/new text.",
            &["file", "edit", "repair", "exact", "old", "new"],
            "file.write",
        );
        let request = ToolSearchRequest {
            query: "file.edit failed because the target file is missing; create the new file"
                .into(),
            required_capabilities: Vec::new(),
            max_results: 8,
        };

        let matches = search_tools([&edit, &replace].into_iter(), &request).expect("search");

        assert_eq!(matches[0].tool.descriptor.name.as_str(), "file.replace");
    }

    #[test]
    fn known_exact_preimage_prefers_existing_file_edit() {
        let replace = tool(
            "file.replace",
            "Create or overwrite one complete small project file",
            "Create a new file or overwrite a complete file postimage.",
            &["file", "write", "whole-file", "create"],
            "file.write",
        );
        let edit = tool(
            "file.edit",
            "Replace exact old and new text in an existing project file",
            "Edit an existing file using exact old/new text and a known substring.",
            &["file", "edit", "repair", "exact", "targeted"],
            "file.write",
        );
        let request = ToolSearchRequest {
            query: "targeted edit of an existing file with known exact old text".into(),
            required_capabilities: Vec::new(),
            max_results: 8,
        };

        let matches = search_tools([&replace, &edit].into_iter(), &request).expect("search");

        assert_eq!(matches[0].tool.descriptor.name.as_str(), "file.edit");
    }

    #[test]
    fn explicit_retry_keeps_the_requested_tool_eligible() {
        let edit = tool(
            "file.edit",
            "Replace exact old and new text in an existing project file",
            "Edit an existing file using exact old/new text.",
            &["file", "edit", "repair", "exact"],
            "file.write",
        );
        let replace = tool(
            "file.replace",
            "Create or overwrite a complete file",
            "Create a new file from a complete postimage.",
            &["file", "write", "create"],
            "file.write",
        );
        let request = ToolSearchRequest {
            query: "retry file.edit after it failed using corrected exact old text".into(),
            required_capabilities: Vec::new(),
            max_results: 8,
        };

        let matches = search_tools([&replace, &edit].into_iter(), &request).expect("search");

        assert_eq!(matches[0].tool.descriptor.name.as_str(), "file.edit");
    }

    #[test]
    fn deferred_input_schema_descriptions_enrich_dynamic_tool_search() {
        let archive = tool(
            "archive.transform",
            "Transform an artifact",
            "Apply one bounded local artifact transformation.",
            &["artifact", "transform"],
            "artifact.read",
        );
        let inspect = tool(
            "artifact.inspect",
            "Inspect an artifact",
            "Inspect local artifact metadata.",
            &["artifact", "inspect"],
            "artifact.read",
        );
        let archive_schema = json!({
            "type": "object",
            "properties": {
                "source": {
                    "type": "string",
                    "description": "Compressed tarball to unpack into a bounded destination"
                }
            }
        });
        let inspect_schema = json!({
            "type": "object",
            "properties": {"path": {"type": "string"}}
        });
        let indexed = [
            (
                &archive,
                ToolSearchIndex::new_with_schema(&archive, Some(&archive_schema)),
            ),
            (
                &inspect,
                ToolSearchIndex::new_with_schema(&inspect, Some(&inspect_schema)),
            ),
        ];
        let request = ToolSearchRequest {
            query: "unpack compressed tarball".into(),
            required_capabilities: Vec::new(),
            max_results: 8,
        };

        let matches =
            search_indexed_tools(indexed.iter().map(|(tool, index)| (*tool, index)), &request)
                .expect("search");

        assert_eq!(
            matches[0].tool.descriptor.name.as_str(),
            "archive.transform"
        );
    }
}
