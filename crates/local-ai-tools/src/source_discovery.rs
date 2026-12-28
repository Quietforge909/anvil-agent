//! Optional CPU dense-source proposals. Rust retains scope, version and span authority.
use crate::vector_connector::{VectorClient, VectorEndpoint, VectorOperation};
use local_ai_core::Sha256Digest;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
#[cfg(all(test, unix))]
use std::io::{Read, Write};

pub const EMBEDDING_SHA256: &str =
    "06507c7b42688469c4e7298b0a1e16deff06caf291cf0a5b278c308249c3e439";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceDescriptor {
    pub reference: String,
    pub sha256: Sha256Digest,
    pub line_count: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceCandidate {
    pub reference: String,
    pub source_sha256: Sha256Digest,
    pub start_line: u64,
    pub end_line: u64,
    pub preview: String,
    pub matched_by: Vec<String>,
    pub fused_score_millionths: i64,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryStatus {
    pub mode: String,
    pub authorized_sources: usize,
    pub indexed_sources: usize,
    pub candidate_count: usize,
    pub elapsed_ms: u64,
    pub detail: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DenseProposal {
    pub reference: String,
    pub source_sha256: Sha256Digest,
    pub start_line: u64,
    pub end_line: u64,
    pub cosine: f64,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EmbeddingStatistics {
    pub input_texts: usize,
    pub cache_hit_texts: usize,
    pub new_texts: usize,
    pub http_requests: usize,
    pub queue_wait_ms: u64,
    pub inference_ms: u64,
    pub embedding_elapsed_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DenseReply {
    version: u16,
    query_sha256: Sha256Digest,
    embedding_sha256: String,
    indexed_sources: usize,
    candidates: Vec<DenseProposal>,
    #[serde(default)]
    embedding: Option<EmbeddingStatistics>,
}

/// Provider proposals can never introduce another source, revision or byte range.
pub fn validate_proposals(sources: &[SourceDescriptor], proposals: Vec<DenseProposal>, limit: usize)
    -> Result<Vec<DenseProposal>, String> {
    if proposals.len() > limit || limit > 64 { return Err("candidate bound".into()); }
    let allowed = sources.iter().map(|s| (s.reference.as_str(), s)).collect::<BTreeMap<_, _>>();
    if allowed.len() != sources.len() { return Err("ambiguous source reference".into()); }
    let mut seen = std::collections::BTreeSet::new();
    for proposal in &proposals {
        let source = allowed.get(proposal.reference.as_str()).ok_or("source outside authorized snapshot")?;
        if source.sha256 != proposal.source_sha256 || proposal.start_line == 0
            || proposal.start_line > proposal.end_line || proposal.end_line > source.line_count.max(1)
            || !proposal.cosine.is_finite() || !(-1.000001..=1.000001).contains(&proposal.cosine)
            || !seen.insert(proposal.reference.as_str()) {
            return Err("stale, malformed or duplicate source proposal".into());
        }
    }
    Ok(proposals)
}

pub fn configured() -> bool {
    std::env::var_os("LOCAL_AI_DENSE_SOURCE_SOCKET").is_some()
}

/// Retained non-secret configuration identity. This reports the selected binding,
/// not environment-derived endpoints or successful vector execution.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "binding", rename_all = "snake_case", deny_unknown_fields)]
pub enum SourceDiscoveryIdentity {
    LegacyEnvironment,
    Disabled,
    Client {
        endpoint: VectorEndpoint,
        embedding_sha256: String,
    },
}

/// Selection belongs to one execution context. Legacy wrappers remain available
/// for old Linux callers; native callers must choose Disabled or a paired client.
#[derive(Clone, Debug)]
pub enum SourceDiscoveryBinding {
    LegacyEnvironment,
    Disabled,
    Client(DenseSourceClient),
}
impl SourceDiscoveryBinding {
    /// Process-private cache namespace; never expose credential-derived identities
    /// in model output. Identical endpoints with different credentials are distinct.
    pub(crate) fn configuration_identity(&self) -> Option<Sha256Digest> {
        match self {
            Self::Client(client) => Some(client.transport.configuration_identity()),
            Self::LegacyEnvironment => std::env::var_os("LOCAL_AI_DENSE_SOURCE_SOCKET")
                .and_then(|path| VectorClient::private_unix(path.into()).ok())
                .map(|client| client.configuration_identity()),
            Self::Disabled => None,
        }
    }
    pub fn identity(&self) -> SourceDiscoveryIdentity {
        match self {
            Self::LegacyEnvironment => SourceDiscoveryIdentity::LegacyEnvironment,
            Self::Disabled => SourceDiscoveryIdentity::Disabled,
            Self::Client(client) => SourceDiscoveryIdentity::Client {
                endpoint: client.transport.endpoint().clone(),
                embedding_sha256: EMBEDDING_SHA256.into(),
            },
        }
    }
    pub fn configured(&self) -> bool {
        match self {
            Self::LegacyEnvironment => configured(),
            Self::Disabled => false,
            Self::Client(_) => true,
        }
    }
    pub fn queue_document(&self, text: &str) -> Result<(), String> {
        match self {
            Self::LegacyEnvironment => queue_document(text),
            Self::Disabled => {
                Err("Source discovery explicitly disabled for this execution context.".into())
            }
            Self::Client(client) => client.queue_document(text),
        }
    }
    pub fn dense_candidates(
        &self,
        query: &str,
        sources: &[SourceDescriptor],
        limit: usize,
    ) -> Option<(Vec<DenseProposal>, DiscoveryStatus)> {
        match self {
            Self::LegacyEnvironment => dense_candidates(query, sources, limit),
            Self::Disabled => None,
            Self::Client(client) => Some(client.dense_candidates(query, sources, limit)),
        }
    }
    pub fn rank_texts(
        &self,
        query: &str,
        texts: &[String],
    ) -> (Vec<usize>, DiscoveryStatus, Option<EmbeddingStatistics>) {
        match self {
            Self::LegacyEnvironment => rank_texts(query, texts),
            Self::Disabled => (
                (0..texts.len()).collect(),
                DiscoveryStatus {
                    mode: "original_order_fallback".into(),
                    authorized_sources: texts.len(),
                    indexed_sources: 0,
                    candidate_count: texts.len(),
                    elapsed_ms: 0,
                    detail: "Source discovery explicitly disabled for this execution context."
                        .into(),
                },
                None,
            ),
            Self::Client(client) => client.rank_texts(query, texts),
        }
    }
    pub fn rank_web(
        &self,
        query: &str,
        hits: &[local_ai_research::WebSearchHit],
    ) -> (Vec<usize>, DiscoveryStatus) {
        match self {
            Self::LegacyEnvironment => rank_web(query, hits),
            Self::Client(client) => client.rank_web(query, hits),
            Self::Disabled => {
                let (order, status, _) = self.rank_texts(
                    query,
                    &hits
                        .iter()
                        .map(|h| format!("{}\n{}", h.candidate.title, h.candidate.snippet))
                        .collect::<Vec<_>>(),
                );
                (order, status)
            }
        }
    }
    pub fn semantic_page(
        &self,
        query: &str,
        source_sha256: Sha256Digest,
        windows: &[PageWindow],
        offset: usize,
        limit: usize,
    ) -> Result<PageReply, String> {
        match self {
            Self::LegacyEnvironment => semantic_page(query, source_sha256, windows, offset, limit),
            Self::Disabled => {
                Err("Source discovery explicitly disabled for this execution context.".into())
            }
            Self::Client(client) => {
                client.semantic_page(query, source_sha256, windows, offset, limit)
            }
        }
    }
}

/// Explicit immutable connector binding. No process environment is consulted.
#[derive(Clone, Debug)]
pub struct DenseSourceClient {
    transport: VectorClient,
}
impl DenseSourceClient {
    pub fn new(transport: VectorClient) -> Self {
        Self { transport }
    }
    pub fn queue_document(&self, text: &str) -> Result<(), String> {
        queue_document_using(text, |body| {
            self.exchange(VectorOperation::SourceIngest, body)
        })
    }
    pub fn dense_candidates(
        &self,
        query: &str,
        sources: &[SourceDescriptor],
        limit: usize,
    ) -> (Vec<DenseProposal>, DiscoveryStatus) {
        dense_candidates_using(query, sources, limit, |body| {
            self.exchange(VectorOperation::SourceQuery, body)
        })
    }
    pub fn rank_texts(
        &self,
        query: &str,
        texts: &[String],
    ) -> (Vec<usize>, DiscoveryStatus, Option<EmbeddingStatistics>) {
        rank_texts_using(query, texts, |body| {
            self.exchange(VectorOperation::SourceRankDiscovery, body)
        })
    }
    pub fn rank_web(
        &self,
        query: &str,
        hits: &[local_ai_research::WebSearchHit],
    ) -> (Vec<usize>, DiscoveryStatus) {
        let (order, status, _) = self.rank_texts(
            query,
            &hits
                .iter()
                .map(|h| format!("{}\n{}", h.candidate.title, h.candidate.snippet))
                .collect::<Vec<_>>(),
        );
        (order, status)
    }
    pub fn semantic_page(
        &self,
        query: &str,
        source_sha256: Sha256Digest,
        windows: &[PageWindow],
        offset: usize,
        limit: usize,
    ) -> Result<PageReply, String> {
        semantic_page_using(query, source_sha256, windows, offset, limit, |body| {
            self.exchange(VectorOperation::SourceSemanticPage, body)
        })
    }
    fn exchange(&self, operation: VectorOperation, body: &[u8]) -> Result<Vec<u8>, String> {
        self.transport
            .exchange(operation, body)
            .map_err(|e| e.to_string())
    }
}
fn legacy_exchange(operation: VectorOperation, body: &[u8]) -> Result<Vec<u8>, String> {
    let socket = std::env::var_os("LOCAL_AI_DENSE_SOURCE_SOCKET")
        .ok_or("dense source adapter is not configured")?;
    VectorClient::private_unix(socket.into())
        .map_err(|e| e.to_string())?
        .exchange(operation, body)
        .map_err(|e| e.to_string())
}
/// Queue verified retained text for background embedding. It never changes the read result.
pub fn queue_document(text: &str) -> Result<(), String> {
    #[cfg(unix)]
    if !configured() {
        return Ok(());
    }
    queue_document_using(text, |body| {
        legacy_exchange(VectorOperation::SourceIngest, body)
    })
}
pub fn queue_document_using(
    text: &str,
    exchange: impl FnOnce(&[u8]) -> Result<Vec<u8>, String>,
) -> Result<(), String> {
    if text.len() > 32 * 1024 * 1024 {
        return Err("source intake exceeds32MiB".into());
    }
    let body = serde_json::to_vec(
        &serde_json::json!({"operation":"ingest","embedding_sha256":EMBEDDING_SHA256,
        "sha256":Sha256Digest::hash(text.as_bytes()),"text":text}),
    )
    .map_err(|e| e.to_string())?;
    let answer = exchange(&body)?;
    if answer.len() > 1024 {
        return Err("source intake response bound".into());
    }
    if serde_json::from_slice::<serde_json::Value>(&answer).map_err(|e| e.to_string())?["queued"]
        != true
    {
        return Err("source intake not queued".into());
    }
    Ok(())
}
#[cfg(all(test, unix))]
fn request(
    socket: &std::path::Path,
    query: &str,
    sources: &[SourceDescriptor],
    limit: usize,
) -> Result<(Vec<DenseProposal>, usize), String> {
    let client = VectorClient::private_unix(socket.into()).map_err(|e| e.to_string())?;
    request_using(query, sources, limit, |body| {
        client
            .exchange(VectorOperation::SourceQuery, body)
            .map_err(|e| e.to_string())
    })
}
pub fn request_using(
    query: &str,
    sources: &[SourceDescriptor],
    limit: usize,
    exchange: impl FnOnce(&[u8]) -> Result<Vec<u8>, String>,
) -> Result<(Vec<DenseProposal>, usize), String> {
    let body = serde_json::to_vec(&serde_json::json!({"version":1,"query":query,
        "embedding_sha256":EMBEDDING_SHA256,"sources":sources,"limit":limit}))
    .map_err(|e| e.to_string())?;
    if body.len() > 4 * 1024 * 1024 {
        return Err("source request exceeds4MiB".into());
    }
    let bytes = exchange(&body)?;
    if bytes.len() > 262144 {
        return Err("dense response exceeds256KiB".into());
    }
    let reply: DenseReply = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    if reply.version != 1
        || reply.embedding_sha256 != EMBEDDING_SHA256
        || reply.query_sha256 != Sha256Digest::hash(query.as_bytes())
        || reply.indexed_sources > sources.len()
    {
        return Err("dense response identity mismatch".into());
    }
    Ok((
        validate_proposals(sources, reply.candidates, limit)?,
        reply.indexed_sources,
    ))
}

/// Optional proposals fail back to the complete existing retrieval; report the fallback.
pub fn dense_candidates(
    query: &str,
    sources: &[SourceDescriptor],
    limit: usize,
) -> Option<(Vec<DenseProposal>, DiscoveryStatus)> {
    let socket = std::env::var_os("LOCAL_AI_DENSE_SOURCE_SOCKET")?;
    let _ = socket;
    Some(dense_candidates_using(query, sources, limit, |body| {
        legacy_exchange(VectorOperation::SourceQuery, body)
    }))
}
pub fn dense_candidates_using(
    query: &str,
    sources: &[SourceDescriptor],
    limit: usize,
    exchange: impl FnOnce(&[u8]) -> Result<Vec<u8>, String>,
) -> (Vec<DenseProposal>, DiscoveryStatus) {
    let started = std::time::Instant::now();
    let result = request_using(query, sources, limit.clamp(1, 64), exchange);
    let (candidates, indexed, mode, detail) = match result {
        Ok((candidates, indexed)) => (
            candidates,
            indexed,
            "hybrid",
            "Similarity ranks candidate sources; it does not verify claims or suppress evidence."
                .to_owned(),
        ),
        Err(error) => (
            Vec::new(),
            0,
            "existing_retrieval_fallback",
            error.chars().take(240).collect(),
        ),
    };
    let status = DiscoveryStatus {
        mode: mode.into(),
        authorized_sources: sources.len(),
        indexed_sources: indexed,
        candidate_count: candidates.len(),
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        detail,
    };
    (candidates, status)
}

/// Fuse file/source candidates with retained exact retrieval. Never remove original results.
pub fn fuse_candidates(existing: &[String], dense: &[DenseProposal], limit: usize)
    -> Vec<(String, i64, Vec<String>)> {
    let mut scores = BTreeMap::<String, (i64, Vec<String>)>::new();
    for (name, references) in [("existing_search", existing.to_vec()),
        ("dense_vector", dense.iter().map(|c| c.reference.clone()).collect())] {
        let mut seen = std::collections::BTreeSet::new();
        for (rank, reference) in references.into_iter().filter(|s| seen.insert(s.clone())).enumerate() {
            let entry = scores.entry(reference).or_default();
            entry.0 += 1_000_000 / (61 + i64::try_from(rank).unwrap_or(i64::MAX));
            entry.1.push(name.into());
        }
    }
    let mut ranked = scores.into_iter().map(|(name,(score,lanes))|(name,score,lanes)).collect::<Vec<_>>();
    ranked.sort_by(|a,b| b.1.cmp(&a.1).then_with(||a.0.cmp(&b.0)));
    ranked.truncate(limit.min(64));
    ranked
}

pub fn preview(text: &str, start: u64, end: u64) -> String {
    text.lines().skip(usize::try_from(start.saturating_sub(1)).unwrap_or(usize::MAX))
        .take(usize::try_from(end.saturating_sub(start).saturating_add(1)).unwrap_or(0))
        .collect::<Vec<_>>().join("\n").chars().take(240).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn source() -> SourceDescriptor {
        SourceDescriptor {
            reference: "docs/a.txt".into(),
            sha256: Sha256Digest::hash(b"a"),
            line_count: 5,
        }
    }
    fn proposal() -> DenseProposal {
        DenseProposal {
            reference: "docs/a.txt".into(),
            source_sha256: source().sha256,
            start_line: 2,
            end_line: 4,
            cosine: 0.8,
        }
    }
    #[test]
    fn dense_proposals_reject_cross_scope_stale_and_invalid_spans() {
        assert!(validate_proposals(&[source()], vec![proposal()], 8).is_ok());
        let mut bad = proposal();
        bad.reference = "other-project/secret".into();
        assert!(validate_proposals(&[source()], vec![bad], 8).is_err());
        let mut bad = proposal();
        bad.source_sha256 = Sha256Digest::hash(b"changed");
        assert!(validate_proposals(&[source()], vec![bad], 8).is_err());
        for (start, end) in [(0, 2), (4, 3), (1, 6)] {
            let mut bad = proposal();
            bad.start_line = start;
            bad.end_line = end;
            assert!(validate_proposals(&[source()], vec![bad], 8).is_err());
        }
        let mut bad = proposal();
        bad.cosine = f64::NAN;
        assert!(validate_proposals(&[source()], vec![bad], 8).is_err());
        assert!(validate_proposals(&[source()], vec![proposal(), proposal()], 8).is_err());
    }
    #[test]
    fn fusion_retains_independent_candidates_and_boosts_agreement() {
        let mut other = proposal();
        other.reference = "b".into();
        let fused = fuse_candidates(&["x".into(), "docs/a.txt".into()], &[other, proposal()], 8);
        assert_eq!(fused.len(), 3);
        assert_eq!(fused[0].0, "docs/a.txt");
        assert_eq!(fused[0].2.len(), 2);
    }
    #[cfg(unix)]
    #[test]
    fn private_broker_response_is_bound_to_query_model_and_sources() {
        use std::os::unix::{fs::PermissionsExt, net::UnixListener};
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("rank.sock");
        let listener = UnixListener::bind(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let worker = std::thread::spawn(move || {
            for (query, model) in [
                ("find source", EMBEDDING_SHA256),
                ("wrong query", EMBEDDING_SHA256),
                ("find source", "wrong-model"),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut bytes = Vec::new();
                stream.read_to_end(&mut bytes).unwrap();
                let input: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(input["sources"][0]["reference"], "docs/a.txt");
                let output = serde_json::json!({"version":1,"query_sha256":Sha256Digest::hash(query.as_bytes()),
                    "embedding_sha256":model,"indexed_sources":1,"candidates":[proposal()]});
                stream
                    .write_all(&serde_json::to_vec(&output).unwrap())
                    .unwrap();
            }
        });
        assert!(request(&path, "find source", &[source()], 8).is_ok());
        assert!(request(&path, "find source", &[source()], 8).is_err());
        assert!(request(&path, "find source", &[source()], 8).is_err());
        worker.join().unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(request(&path, "find source", &[source()], 8).is_err());
    }
}

/// Fifth candidate: rank one retained search pool, without another discovery request.
/// The adapter sees bounded snippets, not source access or output authority.
pub fn rank_web(
    query: &str,
    hits: &[local_ai_research::WebSearchHit],
) -> (Vec<usize>, DiscoveryStatus) {
    let (order, status, _) = rank_texts(
        query,
        &hits
            .iter()
            .map(|h| format!("{}\n{}", h.candidate.title, h.candidate.snippet))
            .collect::<Vec<_>>(),
    );
    (order, status)
}

/// Same pinned cosine ranking for retained source text; callers own scope and spans.
pub fn rank_texts(
    query: &str,
    texts: &[String],
) -> (Vec<usize>, DiscoveryStatus, Option<EmbeddingStatistics>) {
    rank_texts_using(query, texts, |body| {
        legacy_exchange(VectorOperation::SourceRankDiscovery, body)
    })
}
pub fn rank_texts_using(
    query: &str,
    texts: &[String],
    exchange: impl FnOnce(&[u8]) -> Result<Vec<u8>, String>,
) -> (Vec<usize>, DiscoveryStatus, Option<EmbeddingStatistics>) {
    let started = std::time::Instant::now();
    let original = (0..texts.len()).collect::<Vec<_>>();
    let result = (|| -> Result<(Vec<usize>, Option<EmbeddingStatistics>), String> {
        if texts.len() > 50 {
            return Err("search pool exceeds50".into());
        }
        if texts.is_empty() {
            return Ok((Vec::new(), None));
        }
        if texts.iter().any(|t| t.is_empty() || t.len() > 4096) {
            return Err("passage encoding text must be1..4096bytes".into());
        }
        let documents=texts.iter().enumerate().map(|(i,text)| {
                serde_json::json!({"reference":i.to_string(),"sha256":Sha256Digest::hash(text.as_bytes()),
                    "line_count":text.lines().count().max(1),"text":text})
            }).collect::<Vec<_>>();
        let sources = documents
            .iter()
            .map(|d| SourceDescriptor {
                reference: d["reference"].as_str().unwrap().into(),
                sha256: serde_json::from_value(d["sha256"].clone()).unwrap(),
                line_count: d["line_count"].as_u64().unwrap(),
            })
            .collect::<Vec<_>>();
        let body = serde_json::to_vec(
            &serde_json::json!({"version":1,"operation":"rank_discovery", "query":query,
                "embedding_sha256":EMBEDDING_SHA256,"documents":documents,"limit":texts.len()}),
        )
        .map_err(|e| e.to_string())?;
        let bytes = exchange(&body)?;
        if bytes.len() > 262144 {
            return Err("ranking response exceeds256KiB".into());
        }
        let reply: DenseReply = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        if reply.version != 1
            || reply.embedding_sha256 != EMBEDDING_SHA256
            || reply.query_sha256 != Sha256Digest::hash(query.as_bytes())
            || reply.indexed_sources != texts.len()
            || reply.candidates.len() != texts.len()
        {
            return Err("incomplete or mismatched discovery ranking".into());
        }
        if let Some(stats) = &reply.embedding {
            if stats.input_texts != texts.len() + 1
                || stats.cache_hit_texts > stats.input_texts
                || stats.new_texts > stats.input_texts
            {
                return Err("embedding accounting mismatch".into());
            }
        }
        let proposals = validate_proposals(&sources, reply.candidates, texts.len())?;
        let mut ranked = proposals
            .into_iter()
            .map(|p| (p.reference.parse::<usize>().unwrap(), p.cosine))
            .collect::<Vec<_>>();
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        Ok((
            ranked.into_iter().map(|(i, _)| i).collect(),
            reply.embedding,
        ))
    })();
    let (order,embedding,mode,detail)=match result {
        Ok((order,embedding))=>(order,embedding,"vector_only","Pinned local embeddings rank only the supplied text windows. Similarity does not verify factual support.".into()),
        Err(error)=>(original,None,"original_order_fallback",error.chars().take(240).collect()),
    };
    let indexed = if mode == "vector_only" {
        texts.len()
    } else {
        0
    };
    let status = DiscoveryStatus {
        mode: mode.into(),
        authorized_sources: texts.len(),
        indexed_sources: indexed,
        candidate_count: order.len(),
        elapsed_ms: started.elapsed().as_millis() as u64,
        detail,
    };
    (order, status, embedding)
}

/// Existing Rust keyword/proximity method applied to bounded search metadata.
/// Do not remove zero-match candidates here; preserve the complete ordering for inspection.
#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KeywordCandidateScore {
    pub original_rank: usize,
    pub url: String,
    pub matched_terms: usize,
    pub match_distance: Option<usize>,
}
pub fn keyword_web_order(query:&str,hits:&[local_ai_research::WebSearchHit])
    -> Result<Vec<KeywordCandidateScore>,String> {
    use local_ai_core::text_search::{search_text,ProximitySearch,SearchUnit};
    let terms=query.split(|c:char|!c.is_alphanumeric()).filter(|s|!s.is_empty()&&s.len()<=256)
        .take(16).map(str::to_owned).collect::<Vec<_>>();
    let search=ProximitySearch{terms,unit:SearchUnit::Sentence,before:1,after:1,preview_bytes:256};
    search.validate().map_err(|e|e.to_string())?;
    let mut scores=Vec::new();
    for (i,h) in hits.iter().enumerate() {
        let text=format!("{}\n{}\n{}",h.candidate.title,h.candidate.url,h.candidate.snippet);
        let matches=search_text(&text,&search,1).map_err(|e|e.to_string())?;
        scores.push(KeywordCandidateScore{original_rank:i+1,url:h.candidate.url.clone(),
            matched_terms:matches.first().map_or(0,|m|m.matched_terms.len()),
            match_distance:matches.first().map(|m|m.match_distance)});
    }
    scores.sort_by_key(|s|(std::cmp::Reverse(s.matched_terms),s.match_distance.unwrap_or(usize::MAX),s.original_rank));
    Ok(scores)
}

pub const PAGE_CHUNKING: &str = "chars1800-newline1200-overlap160-v1";
#[derive(Clone, Debug)]
pub struct PageWindow {
    pub byte_start: usize,
    pub byte_end: usize,
    pub sha256: Sha256Digest,
}
/// Rust owns exact UTF-8 spans. Hashes bind adapter ordinals back to these windows.
pub fn page_windows(text:&str)->Vec<PageWindow> {
    let mut offsets=text.char_indices().map(|(i,_)|i).collect::<Vec<_>>();offsets.push(text.len());
    let length=offsets.len()-1;let mut start=0;let mut result=Vec::new();
    while start<length {
        let mut end=start.saturating_add(1800).min(length);
        if end<length {
            if let Some(boundary)=(start.saturating_add(1200)..end).rev().find(|i|&text[offsets[*i]..offsets[*i+1]]=="\n") {end=boundary+1;}
        }
        let window=&text[offsets[start]..offsets[end]];
        if !window.trim().is_empty() {result.push(PageWindow{byte_start:offsets[start],byte_end:offsets[end],sha256:Sha256Digest::hash(window.as_bytes())});}
        if end==length {break;}
        start=start.saturating_add(1).max(end.saturating_sub(160));
    }
    result
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PageProposal {
    pub ordinal: usize,
    pub passage_sha256: Sha256Digest,
    pub cosine: f64,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PageReply {
    version: u16,
    query_sha256: Sha256Digest,
    embedding_sha256: String,
    source_sha256: Sha256Digest,
    chunking: String,
    pub offset: usize,
    pub complete: bool,
    pub indexed_passages: usize,
    pub candidates: Vec<PageProposal>,
    pub index_error: Option<String>,
    pub embedding: Option<EmbeddingStatistics>,
}
/// The adapter can propose relevance, never introduce a page or invent a byte range.
pub fn semantic_page(
    query: &str,
    source_sha256: Sha256Digest,
    windows: &[PageWindow],
    offset: usize,
    limit: usize,
) -> Result<PageReply, String> {
    semantic_page_using(query, source_sha256, windows, offset, limit, |body| {
        legacy_exchange(VectorOperation::SourceSemanticPage, body)
    })
}
pub fn semantic_page_using(
    query: &str,
    source_sha256: Sha256Digest,
    windows: &[PageWindow],
    offset: usize,
    limit: usize,
    exchange: impl FnOnce(&[u8]) -> Result<Vec<u8>, String>,
) -> Result<PageReply, String> {
    if !(1..=8).contains(&limit) || offset > windows.len() {
        return Err("passage limit1..8".into());
    }
    let body=serde_json::to_vec(&serde_json::json!({"version":1,"operation":"semantic_page","query":query,
            "source_sha256":source_sha256,"embedding_sha256":EMBEDDING_SHA256,"chunking":PAGE_CHUNKING,"offset":offset,"limit":limit})).map_err(|e|e.to_string())?;
    let bytes = exchange(&body)?;
    if bytes.len() > 262144 {
        return Err("semantic response bound".into());
    }
    let mut reply: PageReply = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    if reply.version != 1
        || reply.query_sha256 != Sha256Digest::hash(query.as_bytes())
        || reply.embedding_sha256 != EMBEDDING_SHA256
        || reply.source_sha256 != source_sha256
        || reply.chunking != PAGE_CHUNKING
        || reply.offset != offset
        || reply.indexed_passages > windows.len()
        || (reply.complete && reply.indexed_passages != windows.len())
        || reply.candidates.len() != limit.min(reply.indexed_passages.saturating_sub(offset))
        || reply
            .embedding
            .as_ref()
            .is_some_and(|e| e.input_texts != 1 || e.new_texts > 1 || e.cache_hit_texts > 1)
        || reply.index_error.as_ref().is_some_and(|e| e.len() > 1024)
    {
        return Err("semantic source identity/coverage mismatch".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    for p in &reply.candidates {
        if windows
            .get(p.ordinal)
            .is_none_or(|w| w.sha256 != p.passage_sha256)
            || !p.cosine.is_finite()
            || !(-1.000001..=1.000001).contains(&p.cosine)
            || !seen.insert(p.ordinal)
        {
            return Err("semantic proposal escaped exact retained source windows".into());
        }
    }
    reply.candidates.sort_by(|a, b| {
        b.cosine
            .total_cmp(&a.cosine)
            .then(a.ordinal.cmp(&b.ordinal))
    });
    Ok(reply)
}
