//! Scoped semantic-finder protocol shared by memory and tool/skill discovery.
use local_ai_core::Sha256Digest;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
#[cfg(unix)]
use std::{
    io::{Read, Write},
    time::Duration,
};

pub const EMBEDDING_SHA256: &str =
    "06507c7b42688469c4e7298b0a1e16deff06caf291cf0a5b278c308249c3e439";
#[derive(Clone, Debug, Serialize)]
pub struct Document {
    pub reference: String,
    pub sha256: Sha256Digest,
    pub text: String,
}
impl Document {
    #[must_use]
    pub fn new(reference: String, text: String) -> Self {
        Self {
            reference,
            sha256: Sha256Digest::hash(text.as_bytes()),
            text,
        }
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RankedDocument {
    pub reference: String,
    pub sha256: Sha256Digest,
    pub cosine: f64,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    version: u16,
    request_sha256: Sha256Digest,
    embedding_sha256: String,
    ready: bool,
    indexed_documents: usize,
    candidates: Vec<RankedDocument>,
}
#[derive(Debug)]
pub struct Ranking {
    pub candidates: Vec<RankedDocument>,
    pub status: Value,
}
fn validate_reply(
    reply: Reply,
    body_sha: Sha256Digest,
    documents: &[Document],
) -> Result<Ranking, String> {
    if reply.version != 1
        || reply.embedding_sha256 != EMBEDDING_SHA256
        || reply.request_sha256 != body_sha
        || reply.indexed_documents > documents.len()
        || reply.candidates.len() > 5
    {
        return Err("catalog ranker response identity/bound mismatch".into());
    }
    let allowed = documents
        .iter()
        .map(|d| (&d.reference, d.sha256))
        .collect::<BTreeMap<_, _>>();
    if allowed.len() != documents.len() {
        return Err("duplicate catalog document reference".into());
    }
    let mut seen = BTreeSet::new();
    for c in &reply.candidates {
        if allowed.get(&c.reference) != Some(&c.sha256)
            || !c.cosine.is_finite()
            || !(-1.000_001..=1.000_001).contains(&c.cosine)
            || !seen.insert(&c.reference)
        {
            return Err("catalog ranker returned a stale or out-of-scope candidate".into());
        }
    }
    if reply.ready
        && (reply.indexed_documents != documents.len()
            || !documents.is_empty() && reply.candidates.is_empty())
    {
        return Err("catalog ranker claimed an incomplete snapshot was ready".into());
    }
    if !reply.ready && !reply.candidates.is_empty() {
        return Err("warming catalog must not claim complete ranking".into());
    }
    Ok(Ranking {
        candidates: reply.candidates,
        status: json!({"mode":if reply.ready {"vector_top5"}else{"index_warming"},
        "embedding_sha256":EMBEDDING_SHA256,"request_sha256":body_sha,
        "authorized_documents":documents.len(),"indexed_documents":reply.indexed_documents,"ready":reply.ready}),
    })
}
/// Validate a scoped request and response around an explicitly selected transport.
/// The connector transports bytes; hashes, bounds, scope and snapshot readiness
/// remain desktop-owned. No model/tool authority comes from a ranker reply.
pub fn rank_using(
    domain: &str,
    query: &str,
    documents: &[Document],
    exchange: impl FnOnce(&[u8]) -> Result<Vec<u8>, String>,
) -> Result<Ranking, String> {
    if !matches!(domain, "tools" | "skills" | "memory")
        || query.trim().is_empty()
        || query.len() > 2048
        || documents.len() > 4096
        || documents
            .iter()
            .any(|d| d.text.len() > 65536 || d.sha256 != Sha256Digest::hash(d.text.as_bytes()))
    {
        return Err("catalog ranker input bound/identity mismatch".into());
    }
    let body = serde_json::to_vec(&json!({"version":1,"domain":domain,"query":query,
        "embedding_sha256":EMBEDDING_SHA256,"documents":documents,"limit":5}))
    .map_err(|e| e.to_string())?;
    if body.len() > 8 * 1024 * 1024 {
        return Err("catalog ranker request exceeds8MiB".into());
    }
    let started = std::time::Instant::now();
    let bytes = exchange(&body)?;
    if bytes.len() > 65536 {
        return Err("catalog ranker response exceeds64KiB".into());
    }
    let reply: Reply = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    let mut ranked = validate_reply(reply, Sha256Digest::hash(&body), documents)?;
    ranked.status["elapsed_ms"] =
        json!(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
    Ok(ranked)
}

/// Rank through the explicitly selected paired connector; never reads global settings.
pub fn rank_with_client(
    client: &local_ai_tools::vector_connector::VectorClient,
    domain: &str,
    query: &str,
    documents: &[Document],
) -> Result<Ranking, String> {
    use local_ai_tools::vector_connector::VectorOperation;
    let operation = if domain == "memory" {
        VectorOperation::MemoryRank
    } else {
        VectorOperation::CatalogRank
    };
    rank_using(domain, query, documents, |body| {
        client.exchange(operation, body).map_err(|e| e.to_string())
    })
}

#[cfg(unix)]
pub fn rank(domain: &str, query: &str, documents: &[Document]) -> Result<Ranking, String> {
    use std::os::unix::{
        fs::{FileTypeExt, PermissionsExt},
        net::UnixStream,
    };
    let path = if domain == "memory" {
        std::env::var_os("LOCAL_AI_MEMORY_DISCOVERY_SOCKET")
            .or_else(|| std::env::var_os("LOCAL_AI_CATALOG_DISCOVERY_SOCKET"))
    } else {
        std::env::var_os("LOCAL_AI_CATALOG_DISCOVERY_SOCKET")
    }
    .ok_or("catalog ranker not configured")?;
    rank_using(domain, query, documents, |body| {
        let metadata = std::fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if !metadata.file_type().is_socket() || metadata.permissions().mode() & 0o077 != 0 {
            return Err("catalog ranker requires a private Unix socket".into());
        }
        let mut stream = UnixStream::connect(path).map_err(|e| e.to_string())?;
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .map_err(|e| e.to_string())?;
        stream
            .set_write_timeout(Some(Duration::from_millis(200)))
            .map_err(|e| e.to_string())?;
        stream.write_all(body).map_err(|e| e.to_string())?;
        stream
            .shutdown(std::net::Shutdown::Write)
            .map_err(|e| e.to_string())?;
        let mut bytes = Vec::new();
        stream
            .take(65537)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        Ok(bytes)
    })
}
#[cfg(not(unix))]
pub fn rank(_: &str, _: &str, _: &[Document]) -> Result<Ranking, String> {
    Err("catalog Unix endpoint unavailable".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn alternate_transport_keeps_the_exact_request_and_response_identity() {
        let docs = [Document::new(
            "K1".into(),
            "Verified fixture finding".into(),
        )];
        let result = rank_using("memory", "fixture query", &docs, |body| {
            let request: Value = serde_json::from_slice(body).unwrap();
            assert_eq!(
                request,
                json!({"version":1,"domain":"memory","query":"fixture query",
            "embedding_sha256":EMBEDDING_SHA256,"documents":docs,"limit":5})
            );
            Ok(serde_json::to_vec(
                &json!({"version":1,"request_sha256":Sha256Digest::hash(body),
            "embedding_sha256":EMBEDDING_SHA256,"ready":true,"indexed_documents":1,
            "candidates":[{"reference":"K1","sha256":docs[0].sha256,"cosine":0.8}]}),
            )
            .unwrap())
        })
        .unwrap();
        assert_eq!(result.candidates[0].reference, "K1");
        assert_eq!(result.status["ready"], true);
        assert_eq!(result.status["authorized_documents"], 1);
    }

    #[test]
    fn invalid_requests_never_reach_transport_and_oversized_responses_are_rejected() {
        let valid = Document::new("K1".into(), "finding".into());
        let unreachable =
            |_: &[u8]| -> Result<Vec<u8>, String> { panic!("invalid request was sent") };
        for (domain, query) in [("outside", "query"), ("memory", " ")] {
            assert!(rank_using(domain, query, std::slice::from_ref(&valid), unreachable).is_err());
        }
        let stale = Document {
            sha256: Sha256Digest::hash(b"other"),
            ..valid.clone()
        };
        assert!(rank_using("memory", "query", &[stale], unreachable).is_err());
        assert!(rank_using("memory", &"x".repeat(2049), &[], unreachable).is_err());
        assert!(rank_using("memory", "query", &[valid], |_| Ok(vec![b' '; 65537])).is_err());
    }

    #[test]
    fn warming_snapshot_cannot_supply_claimed_complete_results() {
        let docs = [Document::new("K1".into(), "finding".into())];
        for (ready, count, candidates, accepted) in [
            (false, 0, json!([]), true),
            (true, 0, json!([]), false),
            (
                false,
                1,
                json!([{"reference":"K1","sha256":docs[0].sha256,"cosine":0.8}]),
                false,
            ),
        ] {
            let result = rank_using("memory", "query", &docs, |body| {
                Ok(serde_json::to_vec(&json!({
            "version":1,"request_sha256":Sha256Digest::hash(body),"embedding_sha256":EMBEDDING_SHA256,
            "ready":ready,"indexed_documents":count,"candidates":candidates})).unwrap())
            });
            assert_eq!(result.is_ok(), accepted);
        }
    }

    #[test]
    fn vector_response_cannot_cross_scope_revision_or_request_identity() {
        let docs = vec![Document::new("a".into(), "text".into())];
        let nonce = Sha256Digest::hash(b"request");
        let make = || Reply {
            version: 1,
            request_sha256: nonce,
            embedding_sha256: EMBEDDING_SHA256.into(),
            ready: true,
            indexed_documents: 1,
            candidates: vec![RankedDocument {
                reference: "a".into(),
                sha256: docs[0].sha256,
                cosine: 0.5,
            }],
        };
        assert!(validate_reply(make(), nonce, &docs).is_ok());
        let mut r = make();
        r.candidates[0].reference = "outside".into();
        assert!(validate_reply(r, nonce, &docs).is_err());
        let mut r = make();
        r.candidates[0].sha256 = Sha256Digest::hash(b"old");
        assert!(validate_reply(r, nonce, &docs).is_err());
        let mut r = make();
        r.request_sha256 = Sha256Digest::hash(b"other query");
        assert!(validate_reply(r, nonce, &docs).is_err());
        let mut r = make();
        r.candidates.push(r.candidates[0].clone());
        assert!(validate_reply(r, nonce, &docs).is_err());
        let mut r = make();
        r.candidates[0].cosine = f64::NAN;
        assert!(validate_reply(r, nonce, &docs).is_err());
        let mut r = make();
        r.indexed_documents = 0;
        assert!(validate_reply(r, nonce, &docs).is_err());
    }
}
#[cfg(test)]
mod connector_tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };
    #[test]
    fn explicit_connector_routes_memory_and_catalog_without_changing_scoped_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = local_ai_tools::vector_connector::VectorClient::loopback_http(
            listener.local_addr().unwrap(),
            "private-ranker-test".into(),
        )
        .unwrap();
        let worker = std::thread::spawn(move || {
            for domain in ["memory", "tools", "skills"] {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                    .unwrap();
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    header.push(byte[0]);
                }
                let header = String::from_utf8(header).unwrap();
                let route = if domain == "memory" {
                    "memory"
                } else {
                    "catalog"
                };
                assert!(header.starts_with(&format!("POST /v1/vector/{route} HTTP/1.1\r\n")));
                let length = header
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|s| s.trim().parse::<usize>().unwrap())
                    })
                    .unwrap();
                let mut body = vec![0; length];
                stream.read_exact(&mut body).unwrap();
                let input: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(input["domain"], domain);
                assert!(input.get("credential").is_none());
                let reply=serde_json::to_vec(&json!({"version":1,"request_sha256":Sha256Digest::hash(&body),"embedding_sha256":EMBEDDING_SHA256,"ready":true,"indexed_documents":1,"candidates":[{"reference":"K1","sha256":input["documents"][0]["sha256"],"cosine":0.8}]})).unwrap();
                write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",reply.len()).unwrap();
                stream.write_all(&reply).unwrap();
            }
        });
        for domain in ["memory", "tools", "skills"] {
            let ranked = rank_with_client(
                &client,
                domain,
                "verified query",
                &[Document::new("K1".into(), "verified scoped finding".into())],
            )
            .unwrap();
            assert_eq!(ranked.status["mode"], "vector_top5");
            assert_eq!(ranked.candidates[0].reference, "K1");
        }
        worker.join().unwrap();
    }
}
