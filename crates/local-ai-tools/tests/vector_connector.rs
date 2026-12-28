use local_ai_core::Sha256Digest;
use local_ai_tools::{
    source_discovery::{self as dense, DenseSourceClient, SourceDescriptor},
    vector_connector::{VectorClient, VectorOperation, VectorTransportError},
};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    thread,
};

fn server(
    count: usize,
    mut reply: impl FnMut(&str, &[u8]) -> (u16, Vec<u8>, Vec<(&'static str, String)>) + Send + 'static,
) -> (VectorClient, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client =
        VectorClient::loopback_http(listener.local_addr().unwrap(), "private-test-token".into())
            .unwrap();
    let worker = thread::spawn(move || {
        for _ in 0..count {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                header.push(byte[0]);
                assert!(header.len() < 16384);
            }
            let header = String::from_utf8(header).unwrap();
            assert!(
                header
                    .to_ascii_lowercase()
                    .contains("authorization: bearer private-test-token\r\n")
            );
            let route = header
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap();
            let length = header
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(|v| v.trim().parse::<usize>().unwrap())
                })
                .unwrap();
            let mut body = vec![0; length];
            stream.read_exact(&mut body).unwrap();
            let (status, response, extra) = reply(route, &body);
            write!(stream,"HTTP/1.1 {status} test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",response.len()).unwrap();
            for (key, value) in extra {
                write!(stream, "{key}: {value}\r\n").unwrap();
            }
            stream.write_all(b"\r\n").unwrap();
            let _ = stream.write_all(&response);
        }
    });
    (client, worker)
}

#[test]
fn typed_transport_preserves_raw_bytes_for_every_operation_and_redacts_secret() {
    let operations = [
        VectorOperation::CatalogRank,
        VectorOperation::MemoryRank,
        VectorOperation::SourceQuery,
        VectorOperation::SourceIngest,
        VectorOperation::SourceRankDiscovery,
        VectorOperation::SourceSemanticPage,
    ];
    let body = " { \"value\" : 13, \"query\": \"\u{03a9}\" }\n".as_bytes();
    let (client, worker) = server(operations.len(), |route, body| {
        assert!(route.starts_with("/v1/vector/"));
        (200, body.to_vec(), vec![])
    });
    assert!(!format!("{client:?}").contains("private-test-token"));
    for operation in operations {
        assert_eq!(client.exchange(operation, body).unwrap(), body);
    }
    worker.join().unwrap();
}

#[test]
fn endpoints_auth_redirects_encoded_and_oversized_replies_are_rejected() {
    for address in ["0.0.0.0:10", "192.0.2.1:80", "127.0.0.1:0"] {
        assert!(
            VectorClient::loopback_http(address.parse::<SocketAddr>().unwrap(), "token".into())
                .is_err()
        );
    }
    for token in ["", "space token", "newline\n"] {
        assert!(VectorClient::loopback_http("127.0.0.1:1".parse().unwrap(), token.into()).is_err());
    }
    for status in [301, 307, 401, 403, 500] {
        let (client, worker) = server(1, move |_, _| {
            (
                status,
                b"{}".to_vec(),
                vec![("Location", "http://192.0.2.1/secret".into())],
            )
        });
        assert!(
            matches!(client.exchange(VectorOperation::CatalogRank,b"{}"),Err(VectorTransportError::HttpStatus(code)) if code==status)
        );
        worker.join().unwrap();
    }
    let (client, worker) = server(1, |_, _| (200, vec![b'x'; 65537], vec![]));
    assert!(matches!(
        client.exchange(VectorOperation::CatalogRank, b"{}"),
        Err(VectorTransportError::ResponseTooLarge)
    ));
    worker.join().unwrap();
    let (client, worker) = server(1, |_, _| {
        (
            200,
            b"{}".to_vec(),
            vec![("Content-Encoding", "gzip".into())],
        )
    });
    assert!(
        client
            .exchange(VectorOperation::CatalogRank, b"{}")
            .is_err()
    );
    worker.join().unwrap();
    let client =
        VectorClient::loopback_http("127.0.0.1:1".parse().unwrap(), "token".into()).unwrap();
    assert!(matches!(
        client.exchange(
            VectorOperation::SourceIngest,
            &vec![0; 33 * 1024 * 1024 + 1]
        ),
        Err(VectorTransportError::RequestTooLarge)
    ));
}

#[test]
fn explicit_dense_client_executes_all_four_operations_with_original_protocol() {
    let (client, worker) = server(4, |route, body| {
        let input: Value = serde_json::from_slice(body).unwrap();
        assert_eq!(input["embedding_sha256"], dense::EMBEDDING_SHA256);
        let reply = match route {
            "/v1/vector/source/ingest" => {
                assert_eq!(
                    input["sha256"],
                    json!(Sha256Digest::hash(
                        input["text"].as_str().unwrap().as_bytes()
                    ))
                );
                json!({"queued":true})
            }
            "/v1/vector/source/query" => {
                json!({"version":1,"query_sha256":Sha256Digest::hash(input["query"].as_str().unwrap().as_bytes()),"embedding_sha256":dense::EMBEDDING_SHA256,"indexed_sources":1,"candidates":[{"reference":input["sources"][0]["reference"],"source_sha256":input["sources"][0]["sha256"],"start_line":1,"end_line":1,"cosine":0.8}]})
            }
            "/v1/vector/source/rank-discovery" => {
                assert_eq!(input["operation"], "rank_discovery");
                json!({"version":1,"query_sha256":Sha256Digest::hash(input["query"].as_str().unwrap().as_bytes()),"embedding_sha256":dense::EMBEDDING_SHA256,"indexed_sources":input["documents"].as_array().unwrap().len(),"candidates":input["documents"].as_array().unwrap().iter().map(|d|json!({"reference":d["reference"],"source_sha256":d["sha256"],"start_line":1,"end_line":1,"cosine":0.8})).collect::<Vec<_>>()})
            }
            "/v1/vector/source/semantic-page" => {
                assert_eq!(input["operation"], "semantic_page");
                json!({"version":1,"query_sha256":Sha256Digest::hash(input["query"].as_str().unwrap().as_bytes()),"embedding_sha256":dense::EMBEDDING_SHA256,"source_sha256":input["source_sha256"],"chunking":dense::PAGE_CHUNKING,"offset":0,"complete":true,"indexed_passages":1,"candidates":[{"ordinal":0,"passage_sha256":Sha256Digest::hash(b"verified page"),"cosine":0.8}],"index_error":null,"embedding":null})
            }
            _ => panic!("unexpected route"),
        };
        (200, serde_json::to_vec(&reply).unwrap(), vec![])
    });
    let client = DenseSourceClient::new(client);
    client.queue_document("verified page").unwrap();
    let source = SourceDescriptor {
        reference: "S1".into(),
        sha256: Sha256Digest::hash(b"verified page"),
        line_count: 1,
    };
    let (proposals, status) = client.dense_candidates("find page", &[source], 8);
    assert_eq!(status.mode, "hybrid");
    assert_eq!(proposals[0].reference, "S1");
    let (order, status, _) = client.rank_texts("find page", &["verified page".into()]);
    assert_eq!(status.mode, "vector_only");
    assert_eq!(order, vec![0]);
    let windows = dense::page_windows("verified page");
    assert!(
        client
            .semantic_page(
                "find page",
                Sha256Digest::hash(b"verified page"),
                &windows,
                0,
                1
            )
            .unwrap()
            .complete
    );
    worker.join().unwrap();
}

#[test]
fn dense_validation_and_fallback_never_claim_vectors_from_bad_or_missing_connector() {
    let source = SourceDescriptor {
        reference: "S1".into(),
        sha256: Sha256Digest::hash(b"known"),
        line_count: 1,
    };
    let (candidates, status) = dense::dense_candidates_using("query", &[source], 8, |_| {
        Err("connector explicitly disabled".into())
    });
    assert!(candidates.is_empty());
    assert_eq!(status.mode, "existing_retrieval_fallback");
    assert_eq!(status.indexed_sources, 0);
    let (order, status, stats) =
        dense::rank_texts_using("query", &["first".into(), "second".into()], |_| {
            Ok(b"{}".to_vec())
        });
    assert_eq!(order, vec![0, 1]);
    assert_eq!(status.mode, "original_order_fallback");
    assert!(stats.is_none());
    let windows = dense::page_windows("known");
    assert!(
        dense::semantic_page_using(
            "query",
            Sha256Digest::hash(b"known"),
            &windows,
            0,
            1,
            |_| Ok(b"{}".to_vec())
        )
        .is_err()
    );
    assert!(dense::queue_document_using("known", |_| Ok(b"{\"queued\":false}".to_vec())).is_err());
}
#[test]
fn explicit_source_reply_validation_keeps_query_scope_spans_and_embedding_identity() {
    let source = SourceDescriptor {
        reference: "S1".into(),
        sha256: Sha256Digest::hash(b"known"),
        line_count: 1,
    };
    let base = json!({"version":1,"query_sha256":Sha256Digest::hash(b"query"),"embedding_sha256":dense::EMBEDDING_SHA256,"indexed_sources":1,"candidates":[{"reference":"S1","source_sha256":source.sha256,"start_line":1,"end_line":1,"cosine":0.8}]});
    for mutation in 0..5 {
        let mut reply = base.clone();
        match mutation {
            0 => reply["query_sha256"] = json!(Sha256Digest::hash(b"stale")),
            1 => reply["embedding_sha256"] = json!("other-model"),
            2 => reply["candidates"][0]["reference"] = json!("other-scope"),
            3 => reply["candidates"][0]["source_sha256"] = json!(Sha256Digest::hash(b"changed")),
            _ => reply["candidates"][0]["end_line"] = json!(2),
        }
        assert!(
            dense::request_using("query", std::slice::from_ref(&source), 8, |_| Ok(
                serde_json::to_vec(&reply).unwrap()
            ))
            .is_err()
        );
    }
    let text = "known";
    let windows = dense::page_windows(text);
    let page = json!({"version":1,"query_sha256":Sha256Digest::hash(b"query"),"embedding_sha256":dense::EMBEDDING_SHA256,"source_sha256":Sha256Digest::hash(text.as_bytes()),"chunking":dense::PAGE_CHUNKING,"offset":0,"complete":true,"indexed_passages":1,"candidates":[{"ordinal":0,"passage_sha256":Sha256Digest::hash(b"changed"),"cosine":0.8}],"index_error":null,"embedding":null});
    assert!(
        dense::semantic_page_using(
            "query",
            Sha256Digest::hash(text.as_bytes()),
            &windows,
            0,
            1,
            |_| Ok(serde_json::to_vec(&page).unwrap())
        )
        .is_err()
    );
}

#[test]
fn independent_source_bindings_keep_connector_and_source_scopes_separate() {
    use dense::SourceDiscoveryBinding;
    let make = |reference: &'static str, text: &'static str| {
        let (client, worker) = server(1, move |route, raw| {
            assert_eq!(route, VectorOperation::SourceQuery.route());
            let input: Value = serde_json::from_slice(raw).unwrap();
            assert_eq!(input["sources"][0]["reference"], reference);
            assert_eq!(
                input["sources"][0]["sha256"],
                json!(Sha256Digest::hash(text.as_bytes()))
            );
            let reply = json!({"version":1,"query_sha256":Sha256Digest::hash(input["query"].as_str().unwrap().as_bytes()),"embedding_sha256":dense::EMBEDDING_SHA256,"indexed_sources":1,"candidates":[{"reference":reference,"source_sha256":Sha256Digest::hash(text.as_bytes()),"start_line":1,"end_line":1,"cosine":0.8}]});
            (200, serde_json::to_vec(&reply).unwrap(), vec![])
        });
        (
            SourceDiscoveryBinding::Client(DenseSourceClient::new(client)),
            worker,
        )
    };
    let (first, first_server) = make("A1", "first scoped source");
    let (second, second_server) = make("B1", "second scoped source");
    let first_worker = thread::spawn(move || {
        first
            .dense_candidates(
                "first query",
                &[SourceDescriptor {
                    reference: "A1".into(),
                    sha256: Sha256Digest::hash(b"first scoped source"),
                    line_count: 1,
                }],
                8,
            )
            .unwrap()
    });
    let second_worker = thread::spawn(move || {
        second
            .dense_candidates(
                "second query",
                &[SourceDescriptor {
                    reference: "B1".into(),
                    sha256: Sha256Digest::hash(b"second scoped source"),
                    line_count: 1,
                }],
                8,
            )
            .unwrap()
    });
    let (first, status) = first_worker.join().unwrap();
    assert_eq!(status.mode, "hybrid");
    assert_eq!(first[0].reference, "A1");
    let (second, status) = second_worker.join().unwrap();
    assert_eq!(status.mode, "hybrid");
    assert_eq!(second[0].reference, "B1");
    first_server.join().unwrap();
    second_server.join().unwrap();
}

#[test]
fn explicit_disabled_binding_never_uses_configured_legacy_transport() {
    use dense::SourceDiscoveryBinding;
    const CHILD: &str = "LOCAL_AI_DISABLED_VECTOR_BINDING_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let temp = tempfile::tempdir().unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("explicit_disabled_binding_never_uses_configured_legacy_transport")
            .env(CHILD, "1")
            .env(
                "LOCAL_AI_DENSE_SOURCE_SOCKET",
                temp.path().join("must-not-be-consulted.sock"),
            )
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    assert!(
        dense::configured(),
        "The child has a legacy endpoint; only the explicit binding may ignore it."
    );
    let binding = SourceDiscoveryBinding::Disabled;
    assert!(!binding.configured());
    assert!(binding.dense_candidates("query", &[], 8).is_none());
    for texts in [vec![], vec!["known".into()]] {
        let (order, status, embedding) = binding.rank_texts("query", &texts);
        assert_eq!(order, (0..texts.len()).collect::<Vec<_>>());
        assert_eq!(status.mode, "original_order_fallback");
        assert_eq!(status.indexed_sources, 0);
        assert!(status.detail.contains("explicitly disabled"));
        assert!(embedding.is_none());
    }
    let (_, status) = binding.rank_web("query", &[]);
    assert_eq!(status.mode, "original_order_fallback");
    assert!(
        binding
            .queue_document("known")
            .unwrap_err()
            .contains("explicitly disabled")
    );
    assert!(
        binding
            .semantic_page(
                "query",
                Sha256Digest::hash(b"known"),
                &dense::page_windows("known"),
                0,
                1
            )
            .unwrap_err()
            .contains("explicitly disabled")
    );
}

#[test]
fn source_binding_identity_retains_endpoint_without_credentials_or_environment_lookup() {
    use dense::{SourceDiscoveryBinding,SourceDiscoveryIdentity};
    assert_eq!(SourceDiscoveryBinding::LegacyEnvironment.identity(),SourceDiscoveryIdentity::LegacyEnvironment);
    assert_eq!(SourceDiscoveryBinding::Disabled.identity(),SourceDiscoveryIdentity::Disabled);
    let transport=VectorClient::loopback_http("127.0.0.1:12345".parse().unwrap(),"identity-secret-never-retained".into()).unwrap();
    let binding=SourceDiscoveryBinding::Client(DenseSourceClient::new(transport));
    let identity=binding.identity();
    let bytes=serde_json::to_vec(&identity).unwrap();
    let text=String::from_utf8(bytes.clone()).unwrap();
    assert!(!text.contains("identity-secret-never-retained"));
    assert_eq!(serde_json::from_slice::<SourceDiscoveryIdentity>(&bytes).unwrap(),identity);
    let value:Value=serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["binding"],"client");assert_eq!(value["endpoint"]["address"],"127.0.0.1:12345");
    assert_eq!(value["embedding_sha256"],dense::EMBEDDING_SHA256);
}
