//! Short session-scoped references over immutable, fully verified documents.
use super::*;
use serde_json::Value;

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum DocumentToolRequest {
    ReadSource {
        #[schemars(regex(pattern = "^(src-[0-9a-f]{16}|s[1-9A-Z][0-9A-Z]*)$"))]
        source_ref: String,
        #[serde(default)]
        byte_start: u64,
        #[serde(default)]
        byte_end: Option<u64>,
        #[serde(default = "page_bytes")]
        #[schemars(range(min = 32, max = 32768))]
        max_bytes: u32,
        #[serde(default)]
        save_for_next_turn: Option<bool>,
    },
    SearchSource {
        #[schemars(regex(pattern = "^(src-[0-9a-f]{16}|s[1-9A-Z][0-9A-Z]*)$"))]
        source_ref: String,
        #[schemars(length(min = 1, max = 16))]
        terms: Vec<String>,
        #[serde(default = "search_limit")]
        #[schemars(range(min = 1, max = 64))]
        limit: u16,
        #[serde(default)]
        #[schemars(length(max = 8))]
        section_ids: Vec<u32>,
    },
    OutlineSource {
        #[schemars(regex(pattern = "^(src-[0-9a-f]{16}|s[1-9A-Z][0-9A-Z]*)$"))]
        source_ref: String,
        #[serde(default)]
        #[schemars(length(max = 16))]
        heading_terms: Vec<String>,
        #[serde(default)]
        after_section_id: Option<u32>,
        #[serde(default = "search_limit")]
        #[schemars(range(min = 1, max = 64))]
        limit: u16,
    },
    ContinueSource {
        #[schemars(regex(pattern = "^(next-[0-9a-f]{16}|c[1-9A-Z][0-9A-Z]*)$"))]
        cursor: String,
    },
}
const fn page_bytes() -> u32 {
    4096
}
const fn search_limit() -> u16 {
    8
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DocumentNavigation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<SourceNavigation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}
#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceNavigation {
    pub source_ref: String,
    pub url: String,
}

fn resolve(
    store: &EvidenceStore,
    prefix: &str,
    reference: &str,
) -> Result<Sha256Digest, DocumentError> {
    let short = reference
        .strip_prefix(prefix)
        .filter(|s| {
            s.len() == 16
                && s.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
        .ok_or(DocumentError::Invalid(
            "invalid issued reference; copy a returned source_ref or next_cursor",
        ))?;
    let bucket = store.root().join("sha256").join(&short[..2]);
    let mut matches = Vec::new();
    if bucket.exists() {
        for entry in std::fs::read_dir(bucket).map_err(EvidenceError::Io)? {
            let entry = entry.map_err(EvidenceError::Io)?;
            if !entry.file_type().map_err(EvidenceError::Io)?.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(short) && name.len() == 64 && name.parse::<Sha256Digest>().is_ok() {
                matches.push(name);
            }
        }
    }
    if matches.len() != 1 {
        return Err(DocumentError::Invalid(
            "reference is unknown or ambiguous in this session; use list_sources or reopen the source",
        ));
    }
    let digest = matches[0]
        .parse()
        .map_err(|_| DocumentError::Invalid("issued reference"))?;
    store.verify(digest)?;
    Ok(digest)
}

impl PublicDocumentLibrary<'_> {
    /// Presentation is owner-global; document access still requires this
    /// conversation's original verified issuance. Never recycle source labels.
    pub fn source_reference(&self,digest:Sha256Digest)->Result<String,DocumentError> {
        self.read_reference(digest)?;
        match &self.references {
            Some(references)=>references.issue("research-source","s",&digest.to_string())
                .map_err(|e|DocumentError::Reference(e.to_string())),
            None=>Ok(format!("src-{}",&digest.to_string()[..16])),
        }
    }
    fn source_digest(&self,reference:&str)->Result<Sha256Digest,DocumentError> {
        if reference.starts_with("src-") {return resolve(&self.issued,"src-",reference);}
        let digest=self.references.as_ref()
            .ok_or(DocumentError::Invalid("copy a source reference returned in this conversation"))?
            .resolve("research-source",reference).map_err(|e|DocumentError::Reference(e.to_string()))?
            .ok_or(DocumentError::Invalid("unknown source reference"))?
            .parse().map_err(|_|DocumentError::Invalid("source reference identity"))?;
        self.read_reference(digest)?;Ok(digest)
    }
    fn cursor_digest(&self,store:&EvidenceStore,reference:&str)->Result<Sha256Digest,DocumentError> {
        if reference.starts_with("next-") {return resolve(store,"next-",reference);}
        let identity=self.references.as_ref()
            .ok_or(DocumentError::Invalid("copy a continuation returned in this conversation"))?
            .resolve("research-cursor",reference).map_err(|e|DocumentError::Reference(e.to_string()))?
            .ok_or(DocumentError::Invalid("unknown continuation reference"))?;
        let (scope,digest):(String,Sha256Digest)=serde_json::from_str(&identity)?;
        if scope!=self.reference_scope {return Err(DocumentError::Invalid("continuation belongs to another conversation"));}
        store.verify(digest)?;Ok(digest)
    }
    fn cursor_store(&self) -> Result<EvidenceStore, DocumentError> {
        Ok(EvidenceStore::open_with_limit(
            self.issued.root().join("cursors-v1"),
            MAX_RECORD_BYTES,
        )?)
    }
    pub fn execute_tool(
        &self,
        request: DocumentToolRequest,
    ) -> Result<DocumentReport, DocumentError> {
        let native = match request {
            DocumentToolRequest::ReadSource {
                source_ref,
                byte_start,
                byte_end,
                max_bytes,
                save_for_next_turn,
            } => DocumentRequest::ReadSource {
                document_sha256: self.source_digest(&source_ref)?,
                byte_start,
                byte_end,
                max_bytes,
                save_for_next_turn,
            },
            DocumentToolRequest::SearchSource {
                source_ref,
                terms,
                limit,
                section_ids,
            } => DocumentRequest::SearchSource {
                document_sha256: self.source_digest(&source_ref)?,
                proximity: local_ai_core::text_search::ProximitySearch {
                    terms,
                    unit: local_ai_core::text_search::SearchUnit::Paragraph,
                    before: 0,
                    after: 0,
                    preview_bytes: 512,
                },
                section_ids,
                limit,
            },
            DocumentToolRequest::OutlineSource {
                source_ref,
                heading_terms,
                after_section_id,
                limit,
            } => DocumentRequest::OutlineSource {
                document_sha256: self.source_digest(&source_ref)?,
                heading_terms,
                after_section_id,
                limit,
            },
            DocumentToolRequest::ContinueSource { cursor } => {
                let store = self.cursor_store()?;
                let digest = self.cursor_digest(&store,&cursor)?;
                let receipt = store.verify(digest)?;
                serde_json::from_slice(&store.read_verified(
                    digest,
                    receipt.bytes,
                    MAX_RECORD_BYTES,
                )?)?
            }
        };
        self.execute(native)
    }

    /// Decorate only trusted, typed report positions, never arbitrary page text.
    /// Native identities/ranges remain intact for recovery and deferred delivery.
    pub fn decorate_tool_output(&self, output: &mut Value) -> Result<(), DocumentError> {
        if let Some(read) = output.get_mut("read") {
            self.decorate_tool_output(read)?;
        }
        let Some(operation) = output.get("operation").and_then(Value::as_str) else {
            return Ok(());
        };
        if !matches!(
            operation,
            "read_source" | "search_source" | "outline_source" | "list_sources"
        ) {
            return Ok(());
        }
        let mut nav = DocumentNavigation::default();
        if let Some(digest) = output
            .pointer("/document/document_sha256")
            .and_then(Value::as_str)
        {
            let sha = digest
                .parse()
                .map_err(|_| DocumentError::Invalid("report document identity"))?;
            nav.source_ref = Some(self.source_reference(sha)?);
        }
        if let Some(documents) = output.get("documents").and_then(Value::as_array) {
            for item in documents {
                let document: PublicDocumentReference = serde_json::from_value(item.clone())?;
                nav.sources.push(SourceNavigation {
                    source_ref: self.source_reference(document.document_sha256)?,
                    url: document.document.url,
                });
            }
        }
        if let Some(continuation) = output.get("continuation").filter(|v| !v.is_null()) {
            let request: DocumentRequest = serde_json::from_value(continuation.clone())?;
            let store = self.cursor_store()?;
            let receipt = store.put_bytes(&serde_json::to_vec(&request)?)?;
            nav.next_cursor = Some(match &self.references {
                Some(references)=>references.issue("research-cursor","c",
                    &serde_json::to_string(&(&self.reference_scope,receipt.sha256))?)
                    .map_err(|e|DocumentError::Reference(e.to_string()))?,
                None=>format!("next-{}", &receipt.sha256.to_string()[..16]),
            });
        }
        output["navigation"] = serde_json::to_value(nav)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compact_source_cursor_references_preserve_identity_issuance_and_literal_text() {
        let root=tempfile::tempdir().unwrap();
        let store=EvidenceStore::open(root.path().join("evidence")).unwrap();
        let owner=root.path().join("owner");std::fs::create_dir(&owner).unwrap();
        let text="Literal s1 and c1 are page text, not references to rewrite. Café.\n".repeat(10);
        let make=|number:u8| {
            let body=store.put_bytes(text.as_bytes()).unwrap();
            let document=PublicDocument{version:1,http_status:Some(200),source_id:format!("fixture-{number}"),url:format!("https://example.com/{number}"),snapshot_sha256:body.sha256,text_sha256:body.sha256,text_bytes:body.bytes,retrieved_at_unix_ms:1};
            let digest=store.put_bytes(&serde_json::to_vec(&document).unwrap()).unwrap().sha256;
            PublicDocumentReference{document_sha256:digest,document}
        };
        let first=make(1);let other=make(2);
        let library=|session:&str| {
            let mut lib=PublicDocumentLibrary::open(&store,session).unwrap();
            lib.references=Some(local_ai_store::short_references::References::open(&owner).unwrap());lib
        };
        let a=library("A");a.issue(&first).unwrap();
        assert_eq!(a.source_reference(first.document_sha256).unwrap(),"s1");
        let read=|lib:&PublicDocumentLibrary<'_>,source:&str| {
            let result=lib.execute_tool(DocumentToolRequest::ReadSource{source_ref:source.into(),byte_start:0,byte_end:None,max_bytes:32,save_for_next_turn:None}).unwrap();
            let mut value=serde_json::to_value(result).unwrap();lib.decorate_tool_output(&mut value).unwrap();value
        };
        let page=read(&a,"s1");assert_eq!(page["navigation"]["next_cursor"],"c1");
        assert_eq!(page["document"]["document_sha256"],first.document_sha256.to_string());
        let mut again=page.clone();a.decorate_tool_output(&mut again).unwrap();assert_eq!(again,page);
        drop(a);
        let a=library("A");assert_eq!(a.source_reference(first.document_sha256).unwrap(),"s1");
        let DocumentReport::Read(next)=a.execute_tool(DocumentToolRequest::ContinueSource{cursor:"c1".into()}).unwrap() else {panic!()};
        assert_eq!(next.byte_start,page["byte_end"].as_u64().unwrap());
        let legacy=format!("src-{}",&first.document_sha256.to_string()[..16]);
        assert_eq!(read(&a,&legacy)["navigation"],page["navigation"]);
        let cursors=a.cursor_store().unwrap();let digest=a.cursor_digest(&cursors,"c1").unwrap();
        assert!(a.execute_tool(DocumentToolRequest::ContinueSource{cursor:format!("next-{}",&digest.to_string()[..16])}).is_ok());
        let b=library("B");b.issue(&other).unwrap();assert_eq!(b.source_reference(other.document_sha256).unwrap(),"s2");
        assert!(b.source_digest("s1").is_err());
        b.issue(&first).unwrap();assert_eq!(b.source_reference(first.document_sha256).unwrap(),"s1");
        assert_eq!(read(&b,"s1")["navigation"]["next_cursor"],"c2");
        assert!(b.execute_tool(DocumentToolRequest::ContinueSource{cursor:"c1".into()}).is_err());
        assert!(a.source_digest("s999").is_err());
        let DocumentReport::Read(full)=a.execute_tool(DocumentToolRequest::ReadSource{source_ref:"s1".into(),byte_start:0,byte_end:None,max_bytes:32768,save_for_next_turn:None}).unwrap() else {panic!()};
        assert_eq!(full.text,text);
    }
    #[test]
    fn source_alias_and_cursor_survive_restart_and_reject_other_session() {
        let root = tempfile::tempdir().unwrap();
        let store = EvidenceStore::open(root.path()).unwrap();
        let text = "A multibyte café statement.\n".repeat(80);
        let receipt = store.put_bytes(text.as_bytes()).unwrap();
        let doc = PublicDocument {
            version: 1,
            http_status: Some(200),
            source_id: "fixture".into(),
            url: "https://example.com/doc".into(),
            snapshot_sha256: receipt.sha256,
            text_sha256: receipt.sha256,
            text_bytes: text.len() as u64,
            retrieved_at_unix_ms: 1,
        };
        let id = store
            .put_bytes(&serde_json::to_vec(&doc).unwrap())
            .unwrap()
            .sha256;
        let reference = PublicDocumentReference {
            document_sha256: id,
            document: doc,
        };
        let lib = PublicDocumentLibrary::open(&store, "alpha").unwrap();
        lib.issue(&reference).unwrap();
        let source = format!("src-{}", &id.to_string()[..16]);
        let first = lib
            .execute_tool(DocumentToolRequest::ReadSource {
                source_ref: source.clone(),
                byte_start: 0,
                byte_end: None,
                max_bytes: 33,
                save_for_next_turn: Some(true),
            })
            .unwrap();
        let mut value = serde_json::to_value(first).unwrap();
        lib.decorate_tool_output(&mut value).unwrap();
        let parsed: DocumentReadReport = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(parsed.text, text[..parsed.byte_end as usize]);
        assert_eq!(parsed.save_for_next_turn, Some(true));
        assert_eq!(value["navigation"]["source_ref"], source);
        let cursor = value["navigation"]["next_cursor"].as_str().unwrap();
        let reopened = PublicDocumentLibrary::open(&store, "alpha").unwrap();
        let next = reopened
            .execute_tool(DocumentToolRequest::ContinueSource {
                cursor: cursor.into(),
            })
            .unwrap();
        let DocumentReport::Read(next) = next else {
            panic!()
        };
        assert_eq!(next.byte_start, parsed.byte_end);
        let foreign = PublicDocumentLibrary::open(&store, "beta").unwrap();
        assert!(
            foreign
                .execute_tool(DocumentToolRequest::ContinueSource {
                    cursor: cursor.into()
                })
                .is_err()
        );
        assert!(
            foreign
                .execute_tool(DocumentToolRequest::ReadSource {
                    source_ref: source,
                    byte_start: 0,
                    byte_end: None,
                    max_bytes: 100,
                    save_for_next_turn: None
                })
                .is_err()
        );
    }
    #[test]
    fn ambiguous_prefix_is_rejected_without_guessing() {
        let root = tempfile::tempdir().unwrap();
        let store = EvidenceStore::open(root.path()).unwrap();
        let bucket = root.path().join("sha256/aa");
        std::fs::create_dir_all(&bucket).unwrap();
        for suffix in ['1', '2'] {
            std::fs::write(
                bucket.join(format!(
                    "{}{}",
                    "a".repeat(16),
                    suffix.to_string().repeat(48)
                )),
                b"not trusted",
            )
            .unwrap();
        }
        assert!(resolve(&store, "src-", "src-aaaaaaaaaaaaaaaa").is_err());
    }
}
