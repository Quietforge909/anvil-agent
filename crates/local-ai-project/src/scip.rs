use std::collections::{BTreeMap, BTreeSet};

use local_ai_core::Sha256Digest;
use prost::Message;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{ProjectCatalog, ProjectCatalogError};

const DEFINITION_ROLE: i32 = 1;
const FUNCTION_REFERENCE_SYNTAX_KIND: i32 = 17;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScipProviderState {
    Missing,
    Loaded,
    Stale,
    Rejected,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScipBundleReceipt {
    pub state: ScipProviderState,
    pub payload_sha256: Sha256Digest,
    pub normalized_sha256: Sha256Digest,
    pub workspace_revision: Sha256Digest,
    pub producer: String,
    pub producer_version: String,
    pub documents: usize,
    pub entities: usize,
    pub edges: usize,
    pub installed_at: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct NormalizedScipBundle {
    schema: String,
    payload_sha256: Sha256Digest,
    workspace_revision: Sha256Digest,
    producer: String,
    producer_version: String,
    documents: Vec<ScipDocument>,
    entities: Vec<ScipEntity>,
    edges: Vec<ScipEdge>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ScipDocument {
    path: String,
    source_sha256: Sha256Digest,
    language: String,
    position_encoding: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ScipEntity {
    symbol: String,
    display_name: String,
    path: String,
    start_line: u64,
    end_line: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
struct ScipEdge {
    kind: String,
    source_symbol: String,
    target_symbol: String,
    evidence_path: String,
    evidence_line: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ScipSearchHit {
    pub path: String,
    pub line: u64,
    pub score_millionths: i64,
    pub reason: String,
}

#[allow(clippy::too_many_lines)]
pub fn install_scip_bundle(
    catalog: &ProjectCatalog,
    expected_workspace_revision: Sha256Digest,
    expected_payload_sha256: Sha256Digest,
    payload: &[u8],
    installed_at: &str,
) -> Result<ScipBundleReceipt, ScipError> {
    if installed_at.is_empty() {
        return Err(ScipError::InvalidTimestamp);
    }
    let observed_size = u64::try_from(payload.len()).unwrap_or(u64::MAX);
    if observed_size > catalog.limits().max_scip_bytes {
        return Err(ScipError::TooLarge {
            maximum: catalog.limits().max_scip_bytes,
            observed: observed_size,
        });
    }
    let actual_payload_sha256 = Sha256Digest::hash(payload);
    if actual_payload_sha256 != expected_payload_sha256 {
        return Err(ScipError::PayloadDigestMismatch {
            expected: expected_payload_sha256,
            actual: actual_payload_sha256,
        });
    }
    let snapshot = catalog.require_snapshot(expected_workspace_revision)?;
    let index = ProtoIndex::decode(payload)?;
    if index.documents.is_empty() {
        return Err(ScipError::EmptyIndex);
    }
    let metadata = index.metadata.as_ref().ok_or(ScipError::MissingMetadata)?;
    if !matches!(metadata.text_document_encoding, 0 | 1) {
        return Err(ScipError::NonUtf8SourceEncoding(
            metadata.text_document_encoding,
        ));
    }
    let tool = metadata
        .tool_info
        .as_ref()
        .ok_or(ScipError::MissingToolInfo)?;
    let producer = tool.name.trim();
    let producer_version = tool.version.trim();
    if producer.is_empty() || producer_version.is_empty() {
        return Err(ScipError::MissingToolIdentity);
    }

    let files = snapshot
        .files
        .iter()
        .map(|file| (file.path.as_str(), file))
        .collect::<BTreeMap<_, _>>();
    let mut seen_paths = BTreeSet::new();
    let mut documents = Vec::new();
    let mut sources = BTreeMap::new();
    for document in &index.documents {
        let path = canonical_scip_path(&document.relative_path)?;
        if !seen_paths.insert(path.clone()) {
            return Err(ScipError::DuplicateDocument(path));
        }
        let file = files
            .get(path.as_str())
            .ok_or_else(|| ScipError::DocumentOutsideSnapshot(path.clone()))?;
        let source = catalog.read_verified_text(&path, file.content_sha256)?;
        let position_encoding = PositionEncoding::parse(document.position_encoding)?;
        for occurrence in &document.occurrences {
            if let Some(range) = occurrence.source_range()? {
                validate_range(&path, &source, range, position_encoding)?;
            }
            if let Some(range) = occurrence.enclosing_source_range()? {
                validate_range(&path, &source, range, position_encoding)?;
            }
        }
        documents.push(ScipDocument {
            path: path.clone(),
            source_sha256: file.content_sha256,
            language: document.language.clone(),
            position_encoding: position_encoding.label().into(),
        });
        sources.insert(path, source);
    }

    let mut information = BTreeMap::<String, ProtoSymbolInformation>::new();
    for document in &index.documents {
        for symbol in &document.symbols {
            if !symbol.symbol.is_empty() && !symbol.symbol.starts_with("local ") {
                information
                    .entry(symbol.symbol.clone())
                    .or_insert_with(|| symbol.clone());
            }
        }
    }
    let mut definitions = BTreeMap::<String, Definition>::new();
    for document in &index.documents {
        let path = canonical_scip_path(&document.relative_path)?;
        for occurrence in &document.occurrences {
            if occurrence.symbol_roles & DEFINITION_ROLE == 0
                || occurrence.symbol.is_empty()
                || occurrence.symbol.starts_with("local ")
            {
                continue;
            }
            let Some(identifier_range) = occurrence.source_range()? else {
                continue;
            };
            let definition_range = occurrence
                .enclosing_source_range()?
                .unwrap_or(identifier_range);
            let display_name = information
                .get(&occurrence.symbol)
                .map(|symbol| symbol.display_name.trim())
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| fallback_display_name(&occurrence.symbol));
            definitions
                .entry(occurrence.symbol.clone())
                .or_insert_with(|| Definition {
                    symbol: occurrence.symbol.clone(),
                    display_name: semantic_display_name(&occurrence.symbol, display_name),
                    path: path.clone(),
                    identifier_range,
                    body_range: definition_range,
                });
        }
    }

    let mut entities = definitions
        .values()
        .map(|definition| ScipEntity {
            symbol: definition.symbol.clone(),
            display_name: definition.display_name.clone(),
            path: definition.path.clone(),
            start_line: definition.identifier_range.start_line.saturating_add(1),
            end_line: definition.body_range.end_line.saturating_add(1),
        })
        .collect::<Vec<_>>();
    let mut entity_symbols = entities
        .iter()
        .map(|entity| entity.symbol.clone())
        .collect::<BTreeSet<_>>();
    let mut edges = Vec::new();
    for document in &index.documents {
        let path = canonical_scip_path(&document.relative_path)?;
        let definitions_in_document = definitions
            .values()
            .filter(|definition| definition.path == path)
            .collect::<Vec<_>>();
        for occurrence in &document.occurrences {
            if occurrence.symbol_roles & DEFINITION_ROLE != 0
                || !definitions.contains_key(&occurrence.symbol)
            {
                continue;
            }
            let Some(reference_range) = occurrence.source_range()? else {
                continue;
            };
            let source_symbol = definitions_in_document
                .iter()
                .filter(|definition| definition.body_range.contains(reference_range))
                .min_by_key(|definition| definition.body_range.area_hint())
                .map_or_else(
                    || document_symbol(&path),
                    |definition| definition.symbol.clone(),
                );
            if entity_symbols.insert(source_symbol.clone()) {
                let line_count = u64::try_from(sources[&path].split('\n').count())
                    .unwrap_or(u64::MAX)
                    .max(1);
                entities.push(ScipEntity {
                    symbol: source_symbol.clone(),
                    display_name: format!("document {path}"),
                    path: path.clone(),
                    start_line: 1,
                    end_line: line_count,
                });
            }
            edges.push(ScipEdge {
                kind: if occurrence.syntax_kind == FUNCTION_REFERENCE_SYNTAX_KIND {
                    "calls".into()
                } else {
                    "references".into()
                },
                source_symbol,
                target_symbol: occurrence.symbol.clone(),
                evidence_path: path.clone(),
                evidence_line: reference_range.start_line.saturating_add(1),
            });
        }
    }
    for (source_symbol, symbol) in &information {
        let Some(definition) = definitions.get(source_symbol) else {
            continue;
        };
        for relationship in &symbol.relationships {
            if !definitions.contains_key(&relationship.symbol) {
                continue;
            }
            let kind = if relationship.is_implementation {
                Some("implements")
            } else if relationship.is_type_definition {
                Some("inherits")
            } else if relationship.is_reference || relationship.is_definition {
                Some("references")
            } else {
                None
            };
            if let Some(kind) = kind {
                edges.push(ScipEdge {
                    kind: kind.into(),
                    source_symbol: source_symbol.clone(),
                    target_symbol: relationship.symbol.clone(),
                    evidence_path: definition.path.clone(),
                    evidence_line: definition.identifier_range.start_line.saturating_add(1),
                });
            }
        }
    }
    documents.sort_by(|left, right| left.path.cmp(&right.path));
    entities.sort_by(|left, right| left.symbol.cmp(&right.symbol));
    entities.dedup_by(|left, right| left.symbol == right.symbol);
    edges.sort();
    edges.dedup();
    let normalized = NormalizedScipBundle {
        schema: "local-ai-normalized-scip-v1".into(),
        payload_sha256: actual_payload_sha256,
        workspace_revision: expected_workspace_revision,
        producer: producer.into(),
        producer_version: producer_version.into(),
        documents,
        entities,
        edges,
    };
    let normalized_json = serde_json::to_string(&normalized)?;
    let normalized_sha256 = catalog.store_scip_bundle(
        actual_payload_sha256,
        expected_workspace_revision,
        producer,
        producer_version,
        &normalized_json,
        installed_at,
    )?;
    Ok(ScipBundleReceipt {
        state: ScipProviderState::Loaded,
        payload_sha256: actual_payload_sha256,
        normalized_sha256,
        workspace_revision: expected_workspace_revision,
        producer: producer.into(),
        producer_version: producer_version.into(),
        documents: normalized.documents.len(),
        entities: normalized.entities.len(),
        edges: normalized.edges.len(),
        installed_at: installed_at.into(),
    })
}

pub(crate) fn current_scip_state(
    catalog: &ProjectCatalog,
    workspace_revision: Sha256Digest,
) -> Result<ScipProviderState, ScipError> {
    if catalog.current_scip_bundle(workspace_revision)?.is_some() {
        Ok(ScipProviderState::Loaded)
    } else if catalog.has_stale_scip_bundle(workspace_revision)? {
        Ok(ScipProviderState::Stale)
    } else {
        Ok(ScipProviderState::Missing)
    }
}

pub(crate) fn search_scip_bundle(
    catalog: &ProjectCatalog,
    workspace_revision: Sha256Digest,
    query: &str,
    limit: usize,
) -> Result<Vec<ScipSearchHit>, ScipError> {
    let Some(stored) = catalog.current_scip_bundle(workspace_revision)? else {
        return Ok(Vec::new());
    };
    let bundle: NormalizedScipBundle = serde_json::from_str(&stored.normalized_json)?;
    if bundle.payload_sha256 != stored.payload_sha256
        || bundle.workspace_revision != workspace_revision
        || bundle.producer != stored.producer
        || bundle.producer_version != stored.producer_version
        || Sha256Digest::hash(stored.normalized_json.as_bytes()) != stored.normalized_sha256
    {
        return Err(ScipError::CorruptNormalizedBundle);
    }
    let terms = query
        .split(|character: char| !character.is_alphanumeric() && character != '_')
        .filter(|term| !term.is_empty())
        .take(32)
        .map(str::to_lowercase)
        .collect::<Vec<_>>();
    let mut hits = Vec::new();
    for entity in &bundle.entities {
        let value = format!("{} {}", entity.symbol, entity.display_name).to_lowercase();
        let matches = terms.iter().filter(|term| value.contains(*term)).count();
        if matches > 0 {
            hits.push(ScipSearchHit {
                path: entity.path.clone(),
                line: entity.start_line,
                score_millionths: i64::try_from(matches)
                    .unwrap_or(i64::MAX)
                    .saturating_mul(2_000_000),
                reason: format!(
                    "SCIP definition `{}` from {} {}",
                    entity.display_name, bundle.producer, bundle.producer_version
                ),
            });
        }
    }
    for edge in &bundle.edges {
        let value = format!("{} {}", edge.source_symbol, edge.target_symbol).to_lowercase();
        let matches = terms.iter().filter(|term| value.contains(*term)).count();
        if matches > 0 {
            hits.push(ScipSearchHit {
                path: edge.evidence_path.clone(),
                line: edge.evidence_line,
                score_millionths: i64::try_from(matches)
                    .unwrap_or(i64::MAX)
                    .saturating_mul(1_500_000),
                reason: format!(
                    "SCIP {} edge from {} {}",
                    edge.kind, bundle.producer, bundle.producer_version
                ),
            });
        }
    }
    hits.sort_by(|left, right| {
        right
            .score_millionths
            .cmp(&left.score_millionths)
            .then_with(|| left.path.cmp(&right.path))
            .then_with(|| left.line.cmp(&right.line))
    });
    hits.dedup_by(|left, right| left.path == right.path && left.line == right.line);
    hits.truncate(limit);
    Ok(hits)
}

#[derive(Clone)]
struct Definition {
    symbol: String,
    display_name: String,
    path: String,
    identifier_range: SourceRange,
    body_range: SourceRange,
}

#[derive(Clone, Copy)]
struct SourceRange {
    start_line: u64,
    start_character: u64,
    end_line: u64,
    end_character: u64,
}

impl SourceRange {
    fn contains(self, other: Self) -> bool {
        (self.start_line, self.start_character) <= (other.start_line, other.start_character)
            && (self.end_line, self.end_character) >= (other.end_line, other.end_character)
    }

    fn area_hint(self) -> u64 {
        self.end_line
            .saturating_sub(self.start_line)
            .saturating_mul(1_000_000)
            .saturating_add(self.end_character.saturating_sub(self.start_character))
    }
}

#[derive(Clone, Copy)]
enum PositionEncoding {
    Utf8,
    Utf16,
    Utf32,
}

impl PositionEncoding {
    fn parse(value: i32) -> Result<Self, ScipError> {
        match value {
            1 => Ok(Self::Utf8),
            2 => Ok(Self::Utf16),
            3 => Ok(Self::Utf32),
            other => Err(ScipError::AmbiguousPositionEncoding(other)),
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Utf8 => "utf8_byte_offset",
            Self::Utf16 => "utf16_code_unit_offset",
            Self::Utf32 => "utf32_code_unit_offset",
        }
    }
}

fn validate_range(
    path: &str,
    source: &str,
    range: SourceRange,
    encoding: PositionEncoding,
) -> Result<(), ScipError> {
    if (range.end_line, range.end_character) < (range.start_line, range.start_character) {
        return Err(ScipError::InvalidRange(path.into()));
    }
    let lines = source.split('\n').collect::<Vec<_>>();
    for (line_number, character) in [
        (range.start_line, range.start_character),
        (range.end_line, range.end_character),
    ] {
        let index =
            usize::try_from(line_number).map_err(|_| ScipError::InvalidRange(path.into()))?;
        let line = lines
            .get(index)
            .ok_or_else(|| ScipError::InvalidRange(path.into()))?;
        if !valid_character_offset(line, character, encoding) {
            return Err(ScipError::InvalidRange(path.into()));
        }
    }
    Ok(())
}

fn valid_character_offset(line: &str, offset: u64, encoding: PositionEncoding) -> bool {
    match encoding {
        PositionEncoding::Utf8 => usize::try_from(offset)
            .ok()
            .is_some_and(|offset| offset <= line.len() && line.is_char_boundary(offset)),
        PositionEncoding::Utf16 => {
            let target = usize::try_from(offset).ok();
            let mut current = 0_usize;
            if target == Some(0) {
                return true;
            }
            for character in line.chars() {
                current = current.saturating_add(character.len_utf16());
                if target == Some(current) {
                    return true;
                }
                if target.is_some_and(|target| current > target) {
                    return false;
                }
            }
            target == Some(current)
        }
        PositionEncoding::Utf32 => usize::try_from(offset)
            .ok()
            .is_some_and(|offset| offset <= line.chars().count()),
    }
}

fn canonical_scip_path(path: &str) -> Result<String, ScipError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.starts_with('\\')
        || path.contains('\\')
        || path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(ScipError::UnsafeDocumentPath(path.into()));
    }
    Ok(path.into())
}

fn document_symbol(path: &str) -> String {
    format!("local-ai-document {path}")
}

fn fallback_display_name(symbol: &str) -> &str {
    symbol
        .rsplit(['/', '#', '.', ':', '!', '(', ')'])
        .find(|part| !part.is_empty())
        .unwrap_or(symbol)
}

fn semantic_display_name(symbol: &str, display_name: &str) -> String {
    let descriptors = symbol.splitn(5, ' ').nth(4).unwrap_or(symbol);
    let owner = descriptors
        .split(['/', '#', '.', ':', '!', '(', ')', '[', ']'])
        .map(|part| part.trim_matches('`'))
        .rfind(|part| !part.is_empty() && *part != display_name);
    owner.map_or_else(
        || display_name.into(),
        |owner| format!("{owner} {display_name}"),
    )
}

#[derive(Clone, PartialEq, Message)]
struct ProtoIndex {
    #[prost(message, optional, tag = "1")]
    metadata: Option<ProtoMetadata>,
    #[prost(message, repeated, tag = "2")]
    documents: Vec<ProtoDocument>,
}

#[derive(Clone, PartialEq, Message)]
struct ProtoMetadata {
    #[prost(message, optional, tag = "2")]
    tool_info: Option<ProtoToolInfo>,
    #[prost(string, tag = "3")]
    project_root: String,
    #[prost(int32, tag = "4")]
    text_document_encoding: i32,
}

#[derive(Clone, PartialEq, Message)]
struct ProtoToolInfo {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(string, tag = "2")]
    version: String,
}

#[derive(Clone, PartialEq, Message)]
struct ProtoDocument {
    #[prost(string, tag = "1")]
    relative_path: String,
    #[prost(message, repeated, tag = "2")]
    occurrences: Vec<ProtoOccurrence>,
    #[prost(message, repeated, tag = "3")]
    symbols: Vec<ProtoSymbolInformation>,
    #[prost(string, tag = "4")]
    language: String,
    #[prost(int32, tag = "6")]
    position_encoding: i32,
}

#[derive(Clone, PartialEq, Message)]
struct ProtoSymbolInformation {
    #[prost(string, tag = "1")]
    symbol: String,
    #[prost(message, repeated, tag = "4")]
    relationships: Vec<ProtoRelationship>,
    #[prost(string, tag = "6")]
    display_name: String,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, PartialEq, Message)]
struct ProtoRelationship {
    #[prost(string, tag = "1")]
    symbol: String,
    #[prost(bool, tag = "2")]
    is_reference: bool,
    #[prost(bool, tag = "3")]
    is_implementation: bool,
    #[prost(bool, tag = "4")]
    is_type_definition: bool,
    #[prost(bool, tag = "5")]
    is_definition: bool,
}

#[derive(Clone, PartialEq, Message)]
struct ProtoOccurrence {
    #[prost(int32, repeated, packed = "true", tag = "1")]
    range: Vec<i32>,
    #[prost(string, tag = "2")]
    symbol: String,
    #[prost(int32, tag = "3")]
    symbol_roles: i32,
    #[prost(int32, tag = "5")]
    syntax_kind: i32,
    #[prost(int32, repeated, packed = "true", tag = "7")]
    enclosing_range: Vec<i32>,
    #[prost(oneof = "proto_occurrence::TypedRange", tags = "8, 9")]
    typed_range: Option<proto_occurrence::TypedRange>,
    #[prost(oneof = "proto_occurrence::TypedEnclosingRange", tags = "10, 11")]
    typed_enclosing_range: Option<proto_occurrence::TypedEnclosingRange>,
}

impl ProtoOccurrence {
    fn source_range(&self) -> Result<Option<SourceRange>, ScipError> {
        if let Some(range) = &self.typed_range {
            return match range {
                proto_occurrence::TypedRange::Single(range) => range.as_source_range().map(Some),
                proto_occurrence::TypedRange::Multi(range) => range.as_source_range().map(Some),
            };
        }
        deprecated_range(&self.range)
    }

    fn enclosing_source_range(&self) -> Result<Option<SourceRange>, ScipError> {
        if let Some(range) = &self.typed_enclosing_range {
            return match range {
                proto_occurrence::TypedEnclosingRange::Single(range) => {
                    range.as_source_range().map(Some)
                }
                proto_occurrence::TypedEnclosingRange::Multi(range) => {
                    range.as_source_range().map(Some)
                }
            };
        }
        deprecated_range(&self.enclosing_range)
    }
}

#[derive(Clone, Copy, PartialEq, Message)]
struct ProtoSingleLineRange {
    #[prost(int32, tag = "1")]
    line: i32,
    #[prost(int32, tag = "2")]
    start_character: i32,
    #[prost(int32, tag = "3")]
    end_character: i32,
}

impl ProtoSingleLineRange {
    fn as_source_range(self) -> Result<SourceRange, ScipError> {
        Ok(SourceRange {
            start_line: nonnegative(self.line)?,
            start_character: nonnegative(self.start_character)?,
            end_line: nonnegative(self.line)?,
            end_character: nonnegative(self.end_character)?,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Message)]
struct ProtoMultiLineRange {
    #[prost(int32, tag = "1")]
    start_line: i32,
    #[prost(int32, tag = "2")]
    start_character: i32,
    #[prost(int32, tag = "3")]
    end_line: i32,
    #[prost(int32, tag = "4")]
    end_character: i32,
}

impl ProtoMultiLineRange {
    fn as_source_range(self) -> Result<SourceRange, ScipError> {
        Ok(SourceRange {
            start_line: nonnegative(self.start_line)?,
            start_character: nonnegative(self.start_character)?,
            end_line: nonnegative(self.end_line)?,
            end_character: nonnegative(self.end_character)?,
        })
    }
}

mod proto_occurrence {
    #[derive(Clone, Copy, PartialEq, prost::Oneof)]
    pub enum TypedRange {
        #[prost(message, tag = "8")]
        Single(super::ProtoSingleLineRange),
        #[prost(message, tag = "9")]
        Multi(super::ProtoMultiLineRange),
    }

    #[derive(Clone, Copy, PartialEq, prost::Oneof)]
    pub enum TypedEnclosingRange {
        #[prost(message, tag = "10")]
        Single(super::ProtoSingleLineRange),
        #[prost(message, tag = "11")]
        Multi(super::ProtoMultiLineRange),
    }
}

fn deprecated_range(range: &[i32]) -> Result<Option<SourceRange>, ScipError> {
    match range {
        [] => Ok(None),
        [line, start_character, end_character] => Ok(Some(SourceRange {
            start_line: nonnegative(*line)?,
            start_character: nonnegative(*start_character)?,
            end_line: nonnegative(*line)?,
            end_character: nonnegative(*end_character)?,
        })),
        [start_line, start_character, end_line, end_character] => Ok(Some(SourceRange {
            start_line: nonnegative(*start_line)?,
            start_character: nonnegative(*start_character)?,
            end_line: nonnegative(*end_line)?,
            end_character: nonnegative(*end_character)?,
        })),
        _ => Err(ScipError::MalformedRange),
    }
}

fn nonnegative(value: i32) -> Result<u64, ScipError> {
    u64::try_from(value).map_err(|_| ScipError::MalformedRange)
}

#[derive(Debug, Error)]
pub enum ScipError {
    #[error(transparent)]
    Catalog(#[from] ProjectCatalogError),
    #[error(transparent)]
    Decode(#[from] prost::DecodeError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("SCIP install timestamp must not be empty")]
    InvalidTimestamp,
    #[error("SCIP payload is {observed} bytes; maximum is {maximum}")]
    TooLarge { maximum: u64, observed: u64 },
    #[error("SCIP payload digest mismatch: expected {expected}, actual {actual}")]
    PayloadDigestMismatch {
        expected: Sha256Digest,
        actual: Sha256Digest,
    },
    #[error("SCIP index has no documents")]
    EmptyIndex,
    #[error("SCIP index is missing metadata")]
    MissingMetadata,
    #[error("SCIP metadata is missing tool information")]
    MissingToolInfo,
    #[error("SCIP tool name and version must both be nonempty")]
    MissingToolIdentity,
    #[error("SCIP source encoding must be UTF-8, got enum value {0}")]
    NonUtf8SourceEncoding(i32),
    #[error("SCIP document position encoding is missing or unknown ({0})")]
    AmbiguousPositionEncoding(i32),
    #[error("unsafe or non-canonical SCIP document path: {0}")]
    UnsafeDocumentPath(String),
    #[error("SCIP document appears more than once: {0}")]
    DuplicateDocument(String),
    #[error("SCIP document is not in the exact indexed source set: {0}")]
    DocumentOutsideSnapshot(String),
    #[error("SCIP occurrence has a malformed source range")]
    MalformedRange,
    #[error("SCIP occurrence range is invalid for current UTF-8 source: {0}")]
    InvalidRange(String),
    #[error("normalized SCIP bundle failed its retained identity checks")]
    CorruptNormalizedBundle,
}

#[cfg(test)]
mod tests {
    use std::fs;

    use local_ai_core::ProjectId;
    use prost::Message as _;

    use super::*;
    use crate::{ProjectIndexLimits, ProjectRetriever, RetrievalLane};

    const TIME: &str = "2026-08-24T13:00:00-07:00";

    fn fixture() -> (
        tempfile::TempDir,
        tempfile::TempDir,
        ProjectCatalog,
        Sha256Digest,
    ) {
        let project = tempfile::tempdir().expect("project");
        let state = tempfile::tempdir().expect("state");
        fs::write(project.path().join("lib.rs"), "pub fn run() {}\n").expect("source");
        let mut catalog = ProjectCatalog::open(
            state.path().join("project.sqlite3"),
            ProjectId::new(),
            project.path(),
            ProjectIndexLimits::default(),
            TIME,
        )
        .expect("catalog");
        catalog.refresh(TIME).expect("refresh");
        let revision = catalog
            .current_snapshot()
            .unwrap()
            .unwrap()
            .workspace_revision;
        (project, state, catalog, revision)
    }

    fn payload(path: &str, position_encoding: i32, range: Vec<i32>) -> Vec<u8> {
        let symbol = "rust-analyzer cargo fixture 0.1.0 crate/run().";
        ProtoIndex {
            metadata: Some(ProtoMetadata {
                tool_info: Some(ProtoToolInfo {
                    name: "rust-analyzer".into(),
                    version: "2026-08-24".into(),
                }),
                project_root: "file:///qualified-source".into(),
                text_document_encoding: 1,
            }),
            documents: vec![ProtoDocument {
                relative_path: path.into(),
                occurrences: vec![ProtoOccurrence {
                    range,
                    symbol: symbol.into(),
                    symbol_roles: DEFINITION_ROLE,
                    enclosing_range: vec![0, 0, 0, 15],
                    ..ProtoOccurrence::default()
                }],
                symbols: vec![ProtoSymbolInformation {
                    symbol: symbol.into(),
                    display_name: "run".into(),
                    ..ProtoSymbolInformation::default()
                }],
                language: "rust".into(),
                position_encoding,
            }],
        }
        .encode_to_vec()
    }

    #[test]
    fn exact_revision_scip_adds_a_labelled_semantic_lane() {
        let (_project, _state, catalog, revision) = fixture();
        let bytes = payload("lib.rs", 1, vec![0, 7, 10]);
        let digest = Sha256Digest::hash(&bytes);
        let receipt =
            install_scip_bundle(&catalog, revision, digest, &bytes, TIME).expect("install SCIP");
        assert_eq!(receipt.state, ScipProviderState::Loaded);
        assert_eq!(receipt.documents, 1);
        assert_eq!(receipt.entities, 1);
        assert_eq!(
            current_scip_state(&catalog, revision).unwrap(),
            ScipProviderState::Loaded
        );
        let results = ProjectRetriever::new(&catalog)
            .retrieve("run", revision, 8)
            .expect("semantic retrieval");
        assert!(results.iter().any(|result| {
            result.path == "lib.rs"
                && result
                    .contributions
                    .iter()
                    .any(|item| item.lane == RetrievalLane::ScipSemantic)
        }));
    }

    #[test]
    fn scip_rejects_digest_path_encoding_and_range_failures() {
        let (_project, _state, catalog, revision) = fixture();
        let valid = payload("lib.rs", 1, vec![0, 7, 10]);
        assert!(matches!(
            install_scip_bundle(
                &catalog,
                revision,
                Sha256Digest::hash(b"different"),
                &valid,
                TIME,
            ),
            Err(ScipError::PayloadDigestMismatch { .. })
        ));
        for (bytes, expected) in [
            (payload("../lib.rs", 1, vec![0, 7, 10]), "unsafe path"),
            (payload("lib.rs", 0, vec![0, 7, 10]), "encoding"),
            (payload("lib.rs", 1, vec![0, 700, 900]), "range"),
        ] {
            let error =
                install_scip_bundle(&catalog, revision, Sha256Digest::hash(&bytes), &bytes, TIME)
                    .expect_err(expected);
            match expected {
                "unsafe path" => assert!(matches!(error, ScipError::UnsafeDocumentPath(_))),
                "encoding" => assert!(matches!(error, ScipError::AmbiguousPositionEncoding(0))),
                "range" => assert!(matches!(error, ScipError::InvalidRange(_))),
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn unicode_offsets_only_accept_declared_code_unit_boundaries() {
        let line = "🚀 Woo";
        assert!(valid_character_offset(line, 5, PositionEncoding::Utf8));
        assert!(!valid_character_offset(line, 1, PositionEncoding::Utf8));
        assert!(valid_character_offset(line, 3, PositionEncoding::Utf16));
        assert!(!valid_character_offset(line, 1, PositionEncoding::Utf16));
        assert!(valid_character_offset(line, 2, PositionEncoding::Utf32));
        assert!(!valid_character_offset(line, 20, PositionEncoding::Utf32));
    }

    #[test]
    fn previously_valid_scip_is_stale_after_workspace_refresh() {
        let (project, _state, mut catalog, revision) = fixture();
        let bytes = payload("lib.rs", 1, vec![0, 7, 10]);
        install_scip_bundle(&catalog, revision, Sha256Digest::hash(&bytes), &bytes, TIME)
            .expect("install SCIP");
        fs::write(project.path().join("lib.rs"), "pub fn changed() {}\n").expect("change source");
        catalog
            .refresh("2026-08-24T13:01:00-07:00")
            .expect("refresh");
        let current = catalog
            .current_snapshot()
            .unwrap()
            .unwrap()
            .workspace_revision;
        assert_ne!(current, revision);
        assert_eq!(
            current_scip_state(&catalog, current).unwrap(),
            ScipProviderState::Stale
        );
        assert!(
            search_scip_bundle(&catalog, current, "run", 8)
                .expect("stale fallback")
                .is_empty()
        );
    }
}
