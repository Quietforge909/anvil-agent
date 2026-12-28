//! Model-directed access to complete retained public text. Session-scoped
//! issuance prevents a public research call from reading arbitrary evidence.

use local_ai_core::{
    Sha256Digest,
    text_search::{ProximitySearch, ProximitySearchError, TextPassage, search_text},
};
use local_ai_store::{EvidenceError, EvidenceStore};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{DocumentSection, ExtractedSource, UrlPolicy, document_sections};

#[path="document/facade.rs"]
mod facade;
pub use facade::{DocumentToolRequest, DocumentNavigation, SourceNavigation};

const MAX_RECORD_BYTES: u64 = 64 * 1024;
const MAX_TEXT_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PublicDocument {
    /// Actual response status; absent for old records and non-HTTP adapters.
    /// Error-page text describes that response, not the requested resource.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    pub version: u16,
    pub source_id: String,
    pub url: String,
    pub snapshot_sha256: Sha256Digest,
    pub text_sha256: Sha256Digest,
    pub text_bytes: u64,
    pub retrieved_at_unix_ms: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PublicDocumentReference {
    pub document_sha256: Sha256Digest,
    pub document: PublicDocument,
}

impl PublicDocumentReference {
    pub fn retain(store: &EvidenceStore, source: &ExtractedSource) -> Result<Self, DocumentError> {
        let document = PublicDocument {
            http_status: source.snapshot.http_status,
            version: 1,
            source_id: source.snapshot.source_id.clone(),
            url: source.snapshot.final_url.clone(),
            snapshot_sha256: source.snapshot.snapshot_sha256,
            text_sha256: source.extracted_text_sha256,
            text_bytes: source.extracted_text_bytes,
            retrieved_at_unix_ms: source.snapshot.retrieved_at_unix_ms,
        };
        let receipt = store.put_bytes(&serde_json::to_vec(&document)?)?;
        Ok(Self {
            document_sha256: receipt.sha256,
            document,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum DocumentRequest {
    /// Recover exact handles for sources already retained in this conversation.
    ListSources {
        #[serde(default)]
        after_document_sha256: Option<Sha256Digest>,
        #[serde(default = "default_list_limit")]
        #[schemars(range(min = 1, max = 64))]
        limit: u16,
    },
    /// Page or search Markdown-style headings in the retained extracted text.
    /// An empty outline means no parsed headings; global search remains available.
    OutlineSource {
        document_sha256: Sha256Digest,
        /// Optional literal keywords in heading source text, excluding bodies.
        /// More distinct matching terms rank higher. Omit to page all headings.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        #[schemars(length(max = 16))]
        heading_terms: Vec<String>,
        /// Last returned section ID for this query, including ranked pages.
        #[serde(default)]
        after_section_id: Option<u32>,
        #[serde(default = "default_list_limit")]
        #[schemars(range(min = 1, max = 64))]
        limit: u16,
    },
    SearchSource {
        /// Copy `document_sha256` from a returned document reference.
        document_sha256: Sha256Digest,
        proximity: ProximitySearch,
        /// Optional IDs from `outline_source`. Empty or omitted searches all text,
        /// including unheaded text, footnotes and cross-section windows.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        #[schemars(length(max = 8))]
        section_ids: Vec<u32>,
        #[schemars(range(min = 1, max = 64))]
        limit: u16,
    },
    ReadSource {
        /// Copy `document_sha256` from a returned document reference.
        document_sha256: Sha256Digest,
        /// Exact UTF-8 byte offset from a preview or previous continuation.
        byte_start: u64,
        /// Exclusive requested endpoint. Omit to continue to the source end.
        byte_end: Option<u64>,
        /// Byte cap before complete platform token accounting and compaction.
        #[schemars(range(min = 32, max = 32768))]
        max_bytes: u32,
        /// true queues the unread requested tail after compaction; false
        /// cancels an earlier queued tail for this document. Omit to leave it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        save_for_next_turn: Option<bool>,
    },
}

const fn default_list_limit() -> u16 {
    16
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DocumentListReport {
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub navigation: Option<DocumentNavigation>,
    pub operation: String,
    pub documents: Vec<PublicDocumentReference>,
    pub continuation: Option<DocumentRequest>,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DocumentSearchReport {
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub navigation: Option<DocumentNavigation>,
    pub operation: String,
    pub document: PublicDocumentReference,
    pub passages: Vec<TextPassage>,
    /// Scope selected by the model; empty means the entire document.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sections: Vec<DocumentSection>,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DocumentOutlineReport {
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub navigation: Option<DocumentNavigation>,
    pub operation: String,
    pub document: PublicDocumentReference,
    /// Parsing mode, not validation of the source document's original format.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heading_parser: Option<String>,
    pub total_sections: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub heading_terms: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matching_sections: Option<usize>,
    pub sections: Vec<DocumentSection>,
    pub continuation: Option<DocumentRequest>,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DocumentReadReport {
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub navigation: Option<DocumentNavigation>,
    pub operation: String,
    pub document: PublicDocumentReference,
    pub byte_start: u64,
    pub byte_end: u64,
    pub requested_byte_end: u64,
    pub start_line: u64,
    pub end_line: u64,
    pub text: String,
    /// Durable continuation over the same immutable text. The model can
    /// continue, change the requested range, refine its terms, or stop.
    pub continuation: Option<DocumentRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub save_for_next_turn: Option<bool>,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum DocumentReport {
    List(DocumentListReport),
    Outline(DocumentOutlineReport),
    Search(DocumentSearchReport),
    Read(DocumentReadReport),
}

/// Successful public-research results include direct reads. Consumers must
/// preserve this distinction instead of interpreting a read as synthesis.
#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum PublicResearchReport {
    Document(Box<DocumentReport>),
    Web(Box<crate::DirectWebReport>),
    Youtube(Box<crate::YoutubeReport>),
    Research(Box<crate::ResearchWebReport>),
}

/// Explicit owner-library selection; presentation flags never supply a filesystem authority.
#[derive(Clone,Debug,Default)]
pub enum DocumentReferenceBinding {
    #[default]
    LegacyEnvironment,
    Disabled,
    Selected(std::path::PathBuf),
}
impl DocumentReferenceBinding {
    pub fn open<'a>(&self,store:&'a EvidenceStore,session:&str)->Result<PublicDocumentLibrary<'a>,DocumentError>{
        match self {
            Self::LegacyEnvironment=>PublicDocumentLibrary::open(store,session),
            Self::Disabled=>PublicDocumentLibrary::open_with_references(store,session,None),
            Self::Selected(root)=>PublicDocumentLibrary::open_with_references(store,session,
                local_ai_store::short_references::enabled("research-sources").then_some(root.as_path())),
        }
    }
}

pub struct PublicDocumentLibrary<'a> {
    store: &'a EvidenceStore,
    issued: EvidenceStore,
    references: Option<local_ai_store::short_references::References>,
    reference_scope: String,
}

impl<'a> PublicDocumentLibrary<'a> {
    /// Historical callers keep their environment selection. Native callers use explicit binding.
    pub fn open(store: &'a EvidenceStore, session_id: &str) -> Result<Self, DocumentError> {
        let root=if local_ai_store::short_references::enabled("research-sources") {
            Some(std::env::var_os("LOCAL_AI_PROJECT_MEMORY_ROOT")
                .ok_or(DocumentError::Invalid("owner reference library unavailable"))?)
        } else {None};
        Self::open_with_references(store,session_id,root.as_deref().map(std::path::Path::new))
    }
    pub fn open_with_references(store: &'a EvidenceStore, session_id: &str, reference_root: Option<&std::path::Path>) -> Result<Self, DocumentError> {
        if session_id.trim().is_empty() || session_id.len() > 256 {
            return Err(DocumentError::Invalid("session"));
        }
        let reference_scope = Sha256Digest::hash(session_id.as_bytes()).to_string();
        let root = store
            .root()
            .join("public-research-documents-v1")
            .join(&reference_scope);
        Ok(Self {
            store,
            issued: EvidenceStore::open_with_limit(root, MAX_RECORD_BYTES)?,
            references: reference_root.map(local_ai_store::short_references::References::open)
                .transpose().map_err(|e|DocumentError::Reference(e.to_string()))?,
            reference_scope,
        })
    }

    /// Called only for documents returned by the bound research service.
    /// Issuance is durable, scoped to this session and outside model workspaces.
    pub fn issue(&self, reference: &PublicDocumentReference) -> Result<(), DocumentError> {
        let bytes = serde_json::to_vec(&reference.document)?;
        if Sha256Digest::hash(&bytes) != reference.document_sha256 {
            return Err(DocumentError::Invalid("document identity"));
        }
        validate_document(&reference.document)?;
        self.store.verify(reference.document.text_sha256)?;
        self.issued.put_bytes(&bytes)?;
        Ok(())
    }

    /// Load only a document durably issued to this session. Background context
    /// delivery uses this same boundary rather than reading arbitrary objects.
    pub fn read_text(
        &self,
        digest: Sha256Digest,
    ) -> Result<(PublicDocumentReference, String), DocumentError> {
        let reference = self.read_reference(digest)?;
        let text = String::from_utf8(self.store.read_verified(
            reference.document.text_sha256,
            reference.document.text_bytes,
            MAX_TEXT_BYTES,
        )?)
        .map_err(|_| DocumentError::Invalid("UTF-8 source"))?;
        Ok((reference, text))
    }

    fn read_reference(
        &self,
        digest: Sha256Digest,
    ) -> Result<PublicDocumentReference, DocumentError> {
        // Deliberately read the session issuance store, never an arbitrary
        // object selected from the shared evidence store by the model.
        let receipt = self.issued.verify(digest).map_err(|error| match error {
            EvidenceError::Io(ref io) if io.kind() == std::io::ErrorKind::NotFound => {
                DocumentError::NotIssued(digest)
            }
            error => DocumentError::Evidence(error),
        })?;
        let bytes = self
            .issued
            .read_verified(digest, receipt.bytes, MAX_RECORD_BYTES)?;
        let document: PublicDocument = serde_json::from_slice(&bytes)?;
        validate_document(&document)?;
        let reference = PublicDocumentReference {
            document_sha256: digest,
            document,
        };
        Ok(reference)
    }

    fn list(
        &self,
        after: Option<Sha256Digest>,
        limit: u16,
    ) -> Result<DocumentReport, DocumentError> {
        if !(1..=64).contains(&limit) {
            return Err(DocumentError::Invalid("list limit"));
        }
        let mut ids = Vec::new();
        for bucket in
            std::fs::read_dir(self.issued.root().join("sha256")).map_err(EvidenceError::Io)?
        {
            let bucket = bucket.map_err(EvidenceError::Io)?;
            if !bucket.file_type().map_err(EvidenceError::Io)?.is_dir() {
                continue;
            }
            for entry in std::fs::read_dir(bucket.path()).map_err(EvidenceError::Io)? {
                let entry = entry.map_err(EvidenceError::Io)?;
                if !entry.file_type().map_err(EvidenceError::Io)?.is_file() {
                    continue;
                }
                if let Some(id) = entry
                    .file_name()
                    .to_str()
                    .filter(|id| id.parse::<Sha256Digest>().is_ok())
                {
                    ids.push(id.to_owned());
                }
            }
        }
        ids.sort_unstable();
        ids.dedup();
        if let Some(after) = after {
            let cursor = after.to_string();
            ids.retain(|id| id > &cursor);
        }
        let has_more = ids.len() > usize::from(limit);
        let documents = ids
            .into_iter()
            .take(usize::from(limit))
            .map(|id| {
                self.read_reference(
                    id.parse()
                        .map_err(|_| DocumentError::Invalid("issued document identity"))?,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let continuation = if has_more {
            documents
                .last()
                .map(|document| DocumentRequest::ListSources {
                    after_document_sha256: Some(document.document_sha256),
                    limit,
                })
        } else {
            None
        };
        Ok(DocumentReport::List(DocumentListReport {
            navigation: None,
            operation: "list_sources".into(),
            documents,
            continuation,
        }))
    }

    pub fn execute(&self, request: DocumentRequest) -> Result<DocumentReport, DocumentError> {
        if let DocumentRequest::ListSources {
            after_document_sha256,
            limit,
        } = request
        {
            return self.list(after_document_sha256, limit);
        }
        let digest = match &request {
            DocumentRequest::ListSources { .. } => unreachable!("list returned above"),
            DocumentRequest::OutlineSource { document_sha256, .. }
            | DocumentRequest::SearchSource {
                document_sha256, ..
            }
            | DocumentRequest::ReadSource {
                document_sha256, ..
            } => *document_sha256,
        };
        let (reference, text) = self.read_text(digest)?;
        match request {
            DocumentRequest::ListSources { .. } => unreachable!("list returned above"),
            DocumentRequest::OutlineSource { heading_terms, after_section_id, limit, .. } => {
                Ok(DocumentReport::Outline(outline_source(reference, &text,
                    heading_terms, after_section_id, limit)?))
            }
            DocumentRequest::SearchSource {
                proximity, section_ids, limit, ..
            } => {
                if !(1..=64).contains(&limit) {
                    return Err(DocumentError::Invalid("search limit"));
                }
                let (passages, sections) = search_sections(&text, &proximity, &section_ids, limit)?;
                Ok(DocumentReport::Search(DocumentSearchReport {
                    navigation: None,
                    operation: "search_source".into(),
                    document: reference,
                    passages,
                    sections,
                }))
            }
            DocumentRequest::ReadSource {
                byte_start,
                byte_end,
                max_bytes,
                save_for_next_turn,
                ..
            } => {
                let requested_end = byte_end.unwrap_or(reference.document.text_bytes);
                let start = usize::try_from(byte_start)
                    .map_err(|_| DocumentError::Invalid("byte start"))?;
                let requested = usize::try_from(requested_end)
                    .map_err(|_| DocumentError::Invalid("byte end"))?;
                if !(32..=32768).contains(&max_bytes)
                    || start > requested
                    || requested > text.len()
                    || !text.is_char_boundary(start)
                    || !text.is_char_boundary(requested)
                {
                    return Err(DocumentError::Invalid("read range"));
                }
                let mut end = start.saturating_add(max_bytes as usize).min(requested);
                while !text.is_char_boundary(end) {
                    end -= 1;
                }
                let continuation = (end < requested).then_some(DocumentRequest::ReadSource {
                    document_sha256: digest,
                    byte_start: end as u64,
                    byte_end: Some(requested_end),
                    max_bytes,
                    save_for_next_turn,
                });
                Ok(DocumentReport::Read(DocumentReadReport {
                    navigation: None,
                    operation: "read_source".into(),
                    document: reference,
                    byte_start,
                    byte_end: end as u64,
                    requested_byte_end: requested_end,
                    start_line: line_number(&text, start),
                    end_line: line_number(&text, end.saturating_sub(usize::from(end > start))),
                    text: text[start..end].to_owned(),
                    continuation,
                    save_for_next_turn,
                }))
            }
        }
    }
}

fn outline_source(
    reference: PublicDocumentReference,
    text: &str,
    heading_terms: Vec<String>,
    after_section_id: Option<u32>,
    limit: u16,
) -> Result<DocumentOutlineReport, DocumentError> {
    if !(1..=64).contains(&limit) {
        return Err(DocumentError::Invalid("outline limit"));
    }
    let all = document_sections(text);
    let order = crate::outline::heading_order(text, &all, &heading_terms)
        .map_err(DocumentError::Search)?;
    let start = match after_section_id {
        Some(id) => order.iter().position(|&i| all[i].id == id)
            .ok_or(DocumentError::Invalid("outline cursor"))? + 1,
        None => 0,
    };
    let total_sections = all.len();
    let matching_sections = (!heading_terms.is_empty()).then_some(order.len());
    let end = start.saturating_add(usize::from(limit)).min(order.len());
    let sections: Vec<_> = order[start..end].iter().map(|&i| all[i].clone()).collect();
    let continuation = sections.last().filter(|_| end < order.len())
        .map(|s| DocumentRequest::OutlineSource {
            document_sha256: reference.document_sha256, heading_terms:heading_terms.clone(),
            after_section_id: Some(s.id), limit,
        });
    Ok(DocumentOutlineReport {
        navigation: None,
        operation: "outline_source".into(), document: reference,
        heading_parser: Some("markdown_syntax".into()),
        total_sections, heading_terms, matching_sections, sections, continuation,
    })
}

fn search_sections(
    text: &str, proximity: &ProximitySearch, ids: &[u32], limit: u16,
) -> Result<(Vec<TextPassage>, Vec<DocumentSection>), DocumentError> {
    if ids.is_empty() {
        return search_text(text, proximity, usize::from(limit))
            .map(|passages| (passages, Vec::new()))
            .map_err(DocumentError::Search);
    }
    if ids.len() > 8 || ids.iter().collect::<std::collections::BTreeSet<_>>().len() != ids.len() {
        return Err(DocumentError::Invalid("section IDs"));
    }
    let all = document_sections(text);
    let mut selected = ids.iter().map(|id| all.iter().find(|s| s.id == *id).cloned()
        .ok_or(DocumentError::Invalid("section ID"))).collect::<Result<Vec<_>, _>>()?;
    selected.sort_by_key(|s| s.byte_start);
    // Parent and child requests overlap. Search their union once so neither
    // duplicate matches nor artificial boundaries are introduced.
    let mut ranges: Vec<std::ops::Range<usize>> = Vec::new();
    for section in &selected {
        if let Some(previous) = ranges.last_mut()
            && section.byte_start <= previous.end {
            previous.end = previous.end.max(section.byte_end);
        } else { ranges.push(section.byte_start..section.byte_end); }
    }
    let mut passages = Vec::new();
    for range in ranges {
        let line_offset = line_number(text, range.start) - 1;
        for mut passage in search_text(&text[range.clone()], proximity, usize::from(limit))
            .map_err(DocumentError::Search)? {
            passage.byte_start += range.start;
            passage.byte_end += range.start;
            passage.preview_byte_start += range.start;
            passage.preview_byte_end += range.start;
            passage.start_line += line_offset;
            passage.end_line += line_offset;
            passages.push(passage);
        }
    }
    passages.sort_by(|a,b| b.matched_terms.len().cmp(&a.matched_terms.len())
        .then_with(|| a.match_distance.cmp(&b.match_distance))
        .then_with(|| a.byte_start.cmp(&b.byte_start)));
    passages.truncate(usize::from(limit));
    Ok((passages, selected))
}

fn line_number(text: &str, end: usize) -> u64 {
    text.as_bytes()[..end].split(|byte| *byte == b'\n').count() as u64
}

fn validate_document(document: &PublicDocument) -> Result<(), DocumentError> {
    if document.version != 1 || document.source_id.trim().is_empty() || document.text_bytes == 0 {
        return Err(DocumentError::Invalid("document metadata"));
    }
    UrlPolicy::default()
        .parse(&document.url)
        .map_err(|_| DocumentError::Invalid("public source URL"))?;
    Ok(())
}

#[derive(Debug, Error)]
pub enum DocumentError {
    #[error("public source reference failed: {0}")]
    Reference(String),
    #[error(
        "document handle {0} was not issued to this conversation; use operation=list_sources to recover document_sha256. snapshot_sha256 and text_sha256 identify different artifacts"
    )]
    NotIssued(Sha256Digest),
    #[error("invalid retained public document: {0}")]
    Invalid(&'static str),
    #[error("invalid source search: {0}")]
    Search(#[from] ProximitySearchError),
    #[error("public document evidence failed: {0}")]
    Evidence(#[from] EvidenceError),
    #[error("public document JSON failed: {0}")]
    Json(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn issue_text(store: &EvidenceStore, text: &str) -> Sha256Digest {
        let body = store.put_bytes(text.as_bytes()).unwrap();
        let document = PublicDocument { http_status:Some(200), version:1,
            source_id:"outline-fixture".into(), url:"https://example.org/report".into(),
            snapshot_sha256:body.sha256, text_sha256:body.sha256, text_bytes:body.bytes,
            retrieved_at_unix_ms:1 };
        let document_sha256 = store.put_bytes(&serde_json::to_vec(&document).unwrap()).unwrap().sha256;
        PublicDocumentLibrary::open(store,"outline-session").unwrap()
            .issue(&PublicDocumentReference {document_sha256,document}).unwrap();
        document_sha256
    }

    #[test]
    fn outline_pages_reopen_with_exact_ids_and_do_not_count_as_read_evidence() {
        let dir=tempdir().unwrap(); let store=EvidenceStore::open(dir.path()).unwrap();
        let text=(0..83).map(|i|format!("# Heading {i}\nprivate body {i}\n")).collect::<String>();
        let digest=issue_text(&store,&text);
        let mut next=Some(DocumentRequest::OutlineSource {document_sha256:digest,heading_terms:vec![],after_section_id:None,limit:7});
        let mut ids=Vec::new();
        while let Some(request)=next.take() {
            let request=serde_json::from_slice(&serde_json::to_vec(&request).unwrap()).unwrap();
            let DocumentReport::Outline(page)=PublicDocumentLibrary::open(&store,"outline-session").unwrap()
                .execute(request).unwrap() else {panic!("outline")};
            assert_eq!(page.total_sections,83); assert!(page.sections.len()<=7);
            assert_eq!(page.heading_parser.as_deref(),Some("markdown_syntax"));
            assert!(page.heading_terms.is_empty()); assert_eq!(page.matching_sections,None);
            assert!(!serde_json::to_string(&page).unwrap().contains("private body"));
            ids.extend(page.sections.iter().map(|s|s.id));
            assert!(crate::research_output_grounding_sources(vec![(Sha256Digest::hash(b"outline"),
                PublicResearchReport::Document(Box::new(DocumentReport::Outline(page.clone()))) )]).is_empty());
            next=page.continuation;
        }
        assert_eq!(ids,(1..=83).collect::<Vec<_>>());
        let request=DocumentRequest::OutlineSource {document_sha256:digest,heading_terms:vec![],after_section_id:None,limit:7};
        assert!(PublicDocumentLibrary::open(&store,"other-session").unwrap().execute(request).is_err());
    }

    #[test]
    fn heading_keyword_pages_follow_rank_order_after_reopen_without_losing_ids() {
        let dir=tempdir().unwrap(); let store=EvidenceStore::open(dir.path()).unwrap();
        let digest=issue_text(&store,"# Alpha\nprivate body\n# Else\nalpha beta only in body\n# Alpha beta\nprivate body\n# Alpha gamma\nprivate body\n");
        let mut next=Some(DocumentRequest::OutlineSource {document_sha256:digest,
            heading_terms:vec!["alpha".into(),"beta".into()],after_section_id:None,limit:1});
        let mut ids=Vec::new();
        while let Some(request)=next.take() {
            let request=serde_json::from_slice(&serde_json::to_vec(&request).unwrap()).unwrap();
            let DocumentReport::Outline(page)=PublicDocumentLibrary::open(&store,"outline-session").unwrap()
                .execute(request).unwrap() else {panic!("outline")};
            assert_eq!(page.total_sections,4); assert_eq!(page.matching_sections,Some(3));
            assert_eq!(page.heading_terms,["alpha","beta"]);
            assert!(!serde_json::to_string(&page).unwrap().contains("private body"));
            ids.extend(page.sections.iter().map(|s|s.id)); next=page.continuation;
        }
        assert_eq!(ids,[3,1,4],"cursor follows ranking even when source IDs decrease");
        let invalid=DocumentRequest::OutlineSource {document_sha256:digest,
            heading_terms:vec!["alpha".into()],after_section_id:Some(2),limit:1};
        assert!(PublicDocumentLibrary::open(&store,"outline-session").unwrap().execute(invalid).is_err());
    }

    #[test]
    fn heading_keywords_cover_unicode_and_full_truncated_titles_without_body_matches() {
        let dir=tempdir().unwrap(); let store=EvidenceStore::open(dir.path()).unwrap();
        let text=format!("# {} Résumé\nbody-only-keyword\n", "界".repeat(120));
        let digest=issue_text(&store,&text);
        let library=PublicDocumentLibrary::open(&store,"outline-session").unwrap();
        let request=|terms|DocumentRequest::OutlineSource {document_sha256:digest,
            heading_terms:terms,after_section_id:None,limit:16};
        let DocumentReport::Outline(found)=library.execute(request(vec!["RÉSUMÉ".into()])).unwrap()
            else {panic!("outline")};
        assert_eq!(found.matching_sections,Some(1)); assert!(found.sections[0].title_truncated);
        assert_eq!(found.sections[0].byte_start,0);
        assert_eq!(&text[found.sections[0].byte_start..found.sections[0].content_byte_start],
            text.lines().next().unwrap().to_owned()+"\n");
        let DocumentReport::Outline(empty)=library.execute(request(vec!["body-only-keyword".into()])).unwrap()
            else {panic!("outline")};
        assert_eq!(empty.total_sections,1); assert_eq!(empty.matching_sections,Some(0));
        assert!(empty.sections.is_empty()); assert!(empty.continuation.is_none());
        for terms in [vec!["".into()],vec!["z".repeat(257)]] {
            assert!(library.execute(request(terms)).is_err());
        }
        let DocumentReport::Outline(deduplicated)=library.execute(request(vec!["RÉSUMÉ".into(),"résumé".into()])).unwrap()
            else {panic!("outline")};
        assert_eq!(deduplicated.matching_sections,Some(1));
        let legacy:DocumentRequest=serde_json::from_value(serde_json::json!({"operation":"outline_source",
            "document_sha256":digest,"limit":16})).unwrap();
        let DocumentReport::Outline(all)=library.execute(legacy).unwrap() else {panic!("outline")};
        assert_eq!(all.sections.len(),1); assert!(all.heading_terms.is_empty());
    }

    #[test]
    fn scoped_proximity_expands_original_ranges_and_keeps_global_fallback() {
        use local_ai_core::text_search::SearchUnit;
        let dir=tempdir().unwrap(); let store=EvidenceStore::open(dir.path()).unwrap();
        let text="preamble 🦀\n\n# Results\nProfit was discussed without numbers.\n\n## Details\nProfit and sales increased 界.\n\n# Notes\nProfit and sales declined (table footnote).\n";
        let digest=issue_text(&store,text);
        let proximity=ProximitySearch {terms:vec!["profit".into(),"sales".into()],unit:SearchUnit::Paragraph,before:0,after:0,preview_bytes:96};
        let request=DocumentRequest::SearchSource {document_sha256:digest,proximity:proximity.clone(),section_ids:vec![1,2],limit:8};
        let DocumentReport::Search(scoped)=PublicDocumentLibrary::open(&store,"outline-session").unwrap().execute(request).unwrap() else {panic!("search")};
        assert_eq!(scoped.passages[0].matched_terms.len(),2);
        assert!(!scoped.passages.iter().any(|p|p.preview.contains("declined")));
        assert_eq!(scoped.passages.iter().filter(|p|p.preview.contains("increased")).count(),1);
        let hit=&scoped.passages[0];
        assert_eq!(&text[hit.preview_byte_start..hit.preview_byte_end],hit.preview);
        assert_eq!(hit.start_line,line_number(text,hit.byte_start));
        let DocumentReport::Read(read)=PublicDocumentLibrary::open(&store,"outline-session").unwrap()
            .execute(DocumentRequest::ReadSource {document_sha256:digest,byte_start:hit.byte_start as u64,
                byte_end:Some(hit.byte_end as u64),max_bytes:32768,save_for_next_turn:None}).unwrap() else {panic!("read")};
        assert_eq!(read.text,&text[hit.byte_start..hit.byte_end]);
        let DocumentReport::Search(global)=PublicDocumentLibrary::open(&store,"outline-session").unwrap()
            .execute(DocumentRequest::SearchSource {document_sha256:digest,proximity:proximity.clone(),section_ids:vec![],limit:8}).unwrap() else {panic!("global")};
        assert!(global.passages.iter().any(|p|p.preview.contains("declined")));
        for ids in [vec![99],vec![1,1]] {
            assert!(PublicDocumentLibrary::open(&store,"outline-session").unwrap()
                .execute(DocumentRequest::SearchSource {document_sha256:digest,proximity:proximity.clone(),section_ids:ids,limit:8}).is_err());
        }
        let mut invalid=proximity;
        invalid.terms=vec!["---".into()];
        let error=PublicDocumentLibrary::open(&store,"outline-session").unwrap()
            .execute(DocumentRequest::SearchSource {document_sha256:digest,proximity:invalid,section_ids:vec![],limit:8})
            .unwrap_err().to_string();
        assert!(error.starts_with("invalid source search:"));
        assert!(error.contains("word-bearing terms"));
        assert!(!error.contains("invalid retained public document"));
    }

    #[test]
    fn source_inventory_pages_after_restart_without_exposing_other_sessions_or_reading_bodies() {
        let root = tempdir().unwrap();
        let store = EvidenceStore::open(root.path()).unwrap();
        let body = store
            .put_bytes(b"source text is not part of an inventory response")
            .unwrap();
        let mut expected = Vec::new();
        for index in 0..91 {
            let document = PublicDocument {
                http_status: None,
                version: 1,
                source_id: format!("source:{index}"),
                url: format!("https://example.org/report/{index}"),
                snapshot_sha256: Sha256Digest::hash(format!("snapshot-{index}").as_bytes()),
                text_sha256: body.sha256,
                text_bytes: body.bytes,
                retrieved_at_unix_ms: index + 1,
            };
            let document_sha256 = store
                .put_bytes(&serde_json::to_vec(&document).unwrap())
                .unwrap()
                .sha256;
            PublicDocumentLibrary::open(
                &store,
                if index == 90 {
                    "other-session"
                } else {
                    "session-a"
                },
            )
            .unwrap()
            .issue(&PublicDocumentReference {
                document_sha256,
                document,
            })
            .unwrap();
            if index < 90 {
                expected.push(document_sha256.to_string())
            }
        }
        expected.sort_unstable();
        let mut request = Some(DocumentRequest::ListSources {
            after_document_sha256: None,
            limit: 7,
        });
        let mut found = Vec::new();
        while let Some(next) = request.take() {
            let next = serde_json::from_slice(&serde_json::to_vec(&next).unwrap()).unwrap();
            let DocumentReport::List(page) = PublicDocumentLibrary::open(&store, "session-a")
                .unwrap()
                .execute(next)
                .unwrap()
            else {
                panic!()
            };
            assert!(page.documents.len() <= 7);
            found.extend(
                page.documents
                    .iter()
                    .map(|document| document.document_sha256.to_string()),
            );
            let encoded = serde_json::to_string(&page).unwrap();
            assert!(!encoded.contains("source text is not part"));
            assert!(
                crate::research_output_grounding_sources(vec![(
                    Sha256Digest::hash(encoded.as_bytes()),
                    PublicResearchReport::Document(Box::new(DocumentReport::List(page.clone())))
                )])
                .is_empty()
            );
            request = page.continuation;
        }
        assert_eq!(found, expected);
        let error = PublicDocumentLibrary::open(&store, "session-a")
            .unwrap()
            .read_text(body.sha256)
            .unwrap_err();
        assert!(matches!(error, DocumentError::NotIssued(_)));
        assert!(error.to_string().contains("operation=list_sources"));
        let DocumentReport::List(other) = PublicDocumentLibrary::open(&store, "other-session")
            .unwrap()
            .execute(DocumentRequest::ListSources {
                after_document_sha256: None,
                limit: 64,
            })
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(other.documents.len(), 1);
    }

    #[test]
    fn read_continuation_survives_restart_without_loss_or_cross_session_access() {
        let dir = tempdir().unwrap();
        let store = EvidenceStore::open(dir.path()).unwrap();
        let text = "profit sale 界🦀\n".repeat(100);
        let text_receipt = store.put_bytes(text.as_bytes()).unwrap();
        let document = PublicDocument {
            http_status: None,
            version: 1,
            source_id: "source:fixture".into(),
            url: "https://example.org/report".into(),
            snapshot_sha256: text_receipt.sha256,
            text_sha256: text_receipt.sha256,
            text_bytes: text_receipt.bytes,
            retrieved_at_unix_ms: 1,
        };
        let record = store
            .put_bytes(&serde_json::to_vec(&document).unwrap())
            .unwrap();
        let reference = PublicDocumentReference {
            document_sha256: record.sha256,
            document,
        };
        PublicDocumentLibrary::open(&store, "session-a")
            .unwrap()
            .issue(&reference)
            .unwrap();
        let initial = DocumentRequest::ReadSource {
            document_sha256: record.sha256,
            byte_start: 0,
            byte_end: None,
            max_bytes: 33,
            save_for_next_turn: Some(true),
        };
        assert!(
            PublicDocumentLibrary::open(&store, "session-b")
                .unwrap()
                .execute(initial.clone())
                .is_err()
        );
        let mut request = Some(initial);
        let mut assembled = String::new();
        while let Some(next) = request.take() {
            // Reopen after each page to simulate a fresh process. The cursor
            // crosses a serialization boundary exactly as a durable tool call.
            let next = serde_json::from_slice(&serde_json::to_vec(&next).unwrap()).unwrap();
            let DocumentReport::Read(page) = PublicDocumentLibrary::open(&store, "session-a")
                .unwrap()
                .execute(next)
                .unwrap()
            else {
                panic!("read")
            };
            assert_eq!(page.byte_start as usize, assembled.len());
            assembled.push_str(&page.text);
            assert_eq!(page.byte_end as usize, assembled.len());
            request = page.continuation;
        }
        assert_eq!(assembled, text);
        let invalid = DocumentRequest::ReadSource {
            document_sha256: record.sha256,
            byte_start: 13,
            byte_end: None,
            max_bytes: 33,
            save_for_next_turn: None,
        };
        assert!(
            PublicDocumentLibrary::open(&store, "session-a")
                .unwrap()
                .execute(invalid)
                .is_err()
        );
    }
}
