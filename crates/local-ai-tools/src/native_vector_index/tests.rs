use super::*;
use crate::vector_connector::VectorClient;
struct Fixture {
    _root: tempfile::TempDir,
    provider: ProviderSelection,
    calls: Arc<std::sync::atomic::AtomicUsize>,
    authority: Arc<MockAuthority>,
    transport: Arc<MockHttpTransport>,
    stop: Arc<AtomicBool>,
    server: Option<JoinHandle<()>>,
}
struct MockAuthority {
    expected: CpuEmbeddingLoadReceipt,
    checks: std::sync::atomic::AtomicUsize,
    fail_at: std::sync::atomic::AtomicUsize,
}
impl ProviderGenerationAuthority for MockAuthority {
    fn verify_current(&self, expected: &CpuEmbeddingLoadReceipt) -> Result<()> {
        let check = self.checks.fetch_add(1, Ordering::AcqRel) + 1;
        if &self.expected != expected || check >= self.fail_at.load(Ordering::Acquire) {
            return Err("Component provider generation changed".into());
        }
        Ok(())
    }
}
struct MockHttpTransport {
    forge_request: AtomicBool,
    forge_generation: AtomicBool,
}
impl CpuEmbeddingTransport for MockHttpTransport {
    fn exchange(
        &self,
        expected: &CpuEmbeddingLoadReceipt,
        request: &[u8],
    ) -> Result<EmbeddingTransportReply> {
        let config = ureq::config::Config::builder()
            .proxy(None)
            .max_redirects(0)
            .max_idle_connections(0)
            .timeout_global(Some(Duration::from_secs(3)))
            .build();
        let agent = ureq::Agent::new_with_config(config);
        let mut response = agent
            .post(format!("http://{}/v1/embeddings", expected.endpoint))
            .header("content-type", "application/json")
            .send(request)
            .map_err(err)?;
        let status = response.status().as_u16();
        let mut body = vec![];
        response
            .body_mut()
            .as_reader()
            .take(2 * 1024 * 1024 + 1)
            .read_to_end(&mut body)
            .map_err(err)?;
        let mut generation = expected.clone();
        if self.forge_generation.load(Ordering::Acquire) {
            generation.process_id += 1;
        }
        Ok(EmbeddingTransportReply {
            request_sha256: if self.forge_request.load(Ordering::Acquire) {
                sha(b"foreign request")
            } else {
                sha(request)
            },
            generation,
            status,
            body,
        })
    }
}
impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        local_ai_host::private_fs::restrict(root.path()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let n = calls.clone();
        let server = thread::spawn(move || {
            while !flag.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        s.set_nonblocking(false).unwrap();
                        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                        let mut header = vec![];
                        let mut b = [0];
                        while !header.ends_with(b"\r\n\r\n") {
                            s.read_exact(&mut b).unwrap();
                            header.push(b[0]);
                        }
                        let h = String::from_utf8(header).unwrap();
                        assert!(h.starts_with("POST /v1/embeddings "));
                        let length = h
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap())
                            })
                            .unwrap();
                        let mut bytes = vec![0; length];
                        s.read_exact(&mut bytes).unwrap();
                        let request: Value = serde_json::from_slice(&bytes).unwrap();
                        n.fetch_add(1, Ordering::AcqRel);
                        let data = request["input"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .enumerate()
                            .rev()
                            .map(|(i, t)| {
                                let t = t.as_str().unwrap();
                                let mut vector = vec![0f32; DIM];
                                vector[0] = if t.contains("zero-vector") { 0.0 } else { 1.0 };
                                vector[1] = if t.contains("orchard") { 3.0 } else { 0.0 };
                                vector[2] = if t.contains("engine") { 3.0 } else { 0.0 };
                                json!({"index":i,"embedding":vector})
                            })
                            .collect::<Vec<_>>();
                        let answer = serde_json::to_vec(&json!({"data":data})).unwrap();
                        write!(
                            s,
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            answer.len()
                        )
                        .unwrap();
                        s.write_all(&answer).unwrap();
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2))
                    }
                    Err(_) => break,
                }
            }
        });
        let artifact: Sha256Digest = EMBEDDING_SHA256.parse().unwrap();
        let runtime = sha(b"mock CPU provider runtime only");
        let expected = CpuEmbeddingLoadReceipt {
            version: 1,
            locality: "local_cpu".into(),
            artifact_sha256: artifact,
            runtime_sha256: runtime,
            endpoint,
            dimensions: DIM,
            pooling: "last".into(),
            gpu_layers: 0,
            process_id: u32::from(endpoint.port()),
            process_start_identity: format!("component-mock-no-model-{}", endpoint.port()),
            model_alias: "component-cpu-mock".into(),
        };
        let pin = |name: &str, value: Value| {
            let path = root.path().join(name);
            let bytes = serde_json::to_vec(&value).unwrap();
            std::fs::write(&path, &bytes).unwrap();
            local_ai_host::private_fs::restrict(&path).unwrap();
            EvidencePin {
                path,
                sha256: sha(&bytes),
            }
        };
        let provider = ProviderSelection {
            version: 1,
            artifact_registration: pin("artifact.json", json!({"artifact_sha256":artifact})),
            runtime_registration: pin("runtime.json", json!({"program_sha256":runtime})),
            load_receipt: pin("load.json", json!(expected)),
            expected,
        };
        Self {
            _root: root,
            authority: Arc::new(MockAuthority {
                expected: provider.expected.clone(),
                checks: std::sync::atomic::AtomicUsize::new(0),
                fail_at: std::sync::atomic::AtomicUsize::new(usize::MAX),
            }),
            provider,
            calls,
            transport: Arc::new(MockHttpTransport {
                forge_request: AtomicBool::new(false),
                forge_generation: AtomicBool::new(false),
            }),
            stop,
            server: Some(server),
        }
    }
    fn index(&self, name: &str) -> NativeVectorIndex {
        NativeVectorIndex::open(
            &self._root.path().join(name),
            self.provider.clone(),
            self.authority.clone(),
            self.transport.clone(),
            IndexLimits::default(),
        )
        .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.server.take().unwrap().join();
    }
}
fn call(index: &NativeVectorIndex, op: VectorOperation, value: Value) -> Value {
    serde_json::from_slice(
        &index
            .dispatch(op, &serde_json::to_vec(&value).unwrap())
            .unwrap(),
    )
    .unwrap()
}
fn ingest(index: &NativeVectorIndex, text: &str) {
    assert_eq!(
        call(
            index,
            VectorOperation::SourceIngest,
            json!({"operation":"ingest","embedding_sha256":EMBEDDING_SHA256,"sha256":sha(text.as_bytes()),"text":text})
        )["queued"],
        true
    );
}
fn settle(index: &NativeVectorIndex) {
    for _ in 0..100 {
        if !index.pump_once().unwrap() {
            return;
        }
    }
    panic!("Queue failed to settle");
}
#[test]
fn cold_warm_catalog_memory_and_cache_identity() {
    let f = Fixture::new();
    let index = f.index("catalog");
    let docs = json!([{"reference":"A1","sha256":sha(b"orchard"),"text":"orchard"},{"reference":"B1","sha256":sha(b"engine"),"text":"engine"}]);
    let req = json!({"version":1,"domain":"tools","query":"orchard","embedding_sha256":EMBEDDING_SHA256,"documents":docs,"limit":5});
    let cold = call(&index, VectorOperation::CatalogRank, req.clone());
    assert_eq!(cold["ready"], false);
    assert_eq!(cold["candidates"], json!([]));
    settle(&index);
    let warm = call(&index, VectorOperation::CatalogRank, req.clone());
    assert_eq!(warm["ready"], true);
    assert_eq!(warm["candidates"][0]["reference"], "A1");
    let n = f.calls.load(Ordering::Acquire);
    call(&index, VectorOperation::CatalogRank, req.clone());
    assert_eq!(n, f.calls.load(Ordering::Acquire));
    let mut memory = req.clone();
    memory["domain"] = json!("memory");
    assert_eq!(
        call(&index, VectorOperation::MemoryRank, memory)["ready"],
        true
    );
    let mut invalid = req;
    invalid["embedding_sha256"] = json!(sha(b"wrong"));
    assert!(
        index
            .dispatch(
                VectorOperation::CatalogRank,
                &serde_json::to_vec(&invalid).unwrap()
            )
            .is_err()
    );
    let mut changed = f.provider.clone();
    changed.expected.gpu_layers = 1;
    assert!(changed.verify().is_err());
    assert!(
        NativeVectorIndex::open(
            &f._root.path().join("catalog"),
            f.provider.clone(),
            f.authority.clone(),
            f.transport.clone(),
            IndexLimits::default()
        )
        .is_err()
    );
    drop(index);
    let reopened = f.index("catalog");
    assert_eq!(
        call(
            &reopened,
            VectorOperation::CatalogRank,
            json!({"version":1,"domain":"skills","query":"orchard","embedding_sha256":EMBEDDING_SHA256,"documents":[{"reference":"only","sha256":sha(b"engine"),"text":"engine"}],"limit":5})
        )["candidates"][0]["reference"],
        "only"
    );
}
#[test]
fn source_restart_edit_snapshot_and_unicode_page() {
    let f = Fixture::new();
    let index = f.index("source");
    let text = format!("{}\nlate orchard 🐉", "engine\n".repeat(400));
    ingest(&index, &text);
    assert!(index.pump_once().unwrap());
    drop(index);
    let index = f.index("source");
    settle(&index);
    let source = json!({"reference":"src.txt","sha256":sha(text.as_bytes()),"line_count":text.lines().count()});
    let req = json!({"version":1,"query":"orchard","embedding_sha256":EMBEDDING_SHA256,"sources":[source],"limit":5});
    let result = call(&index, VectorOperation::SourceQuery, req);
    assert_eq!(result["indexed_sources"], 1);
    assert_eq!(result["candidates"][0]["reference"], "src.txt");
    let edited = call(
        &index,
        VectorOperation::SourceQuery,
        json!({"version":1,"query":"orchard","embedding_sha256":EMBEDDING_SHA256,"sources":[{"reference":"src.txt","sha256":sha(b"new text"),"line_count":1}],"limit":5}),
    );
    assert_eq!(edited["indexed_sources"], 0);
    assert_eq!(edited["candidates"], json!([]));
    let page = call(
        &index,
        VectorOperation::SourceSemanticPage,
        json!({"version":1,"operation":"semantic_page","query":"orchard","embedding_sha256":EMBEDDING_SHA256,"source_sha256":sha(text.as_bytes()),"chunking":PAGE_CHUNKING,"offset":0,"limit":8}),
    );
    assert_eq!(page["complete"], true);
    let windows = page_windows(&text);
    assert_eq!(page["indexed_passages"], windows.len());
    for c in page["candidates"].as_array().unwrap() {
        let n = c["ordinal"].as_u64().unwrap() as usize;
        assert_eq!(c["passage_sha256"], json!(windows[n].sha256));
    }
    let discovery = call(
        &index,
        VectorOperation::SourceRankDiscovery,
        json!({"version":1,"operation":"rank_discovery","query":"orchard","embedding_sha256":EMBEDDING_SHA256,"documents":[{"reference":"0","sha256":sha(b"engine"),"text":"engine","line_count":1},{"reference":"1","sha256":sha(b"orchard"),"text":"orchard","line_count":1}],"limit":2}),
    );
    assert!(
        discovery["candidates"][1]["cosine"].as_f64()
            > discovery["candidates"][0]["cosine"].as_f64()
    );
}
#[test]
fn durable_queue_backpressure_digest_and_provider_receipt() {
    let f = Fixture::new();
    let index = NativeVectorIndex::open(
        &f._root.path().join("small"),
        f.provider.clone(),
        f.authority.clone(),
        f.transport.clone(),
        IndexLimits {
            pending_bytes: 5,
            catalog_jobs: 1,
            source_jobs: 1,
        },
    )
    .unwrap();
    ingest(&index, "abc");
    assert_eq!(
        call(
            &index,
            VectorOperation::SourceIngest,
            json!({"operation":"ingest","embedding_sha256":EMBEDDING_SHA256,"sha256":sha(b"def"),"text":"def"})
        )["queued"],
        false
    );
    ingest(&index, "abc");
    settle(&index);
    assert!(index.dispatch(VectorOperation::SourceIngest,&serde_json::to_vec(&json!({"operation":"ingest","embedding_sha256":EMBEDDING_SHA256,"sha256":sha(b"wrong"),"text":"abc"})).unwrap()).is_err());
    let mut bad = f.provider.clone();
    bad.load_receipt.sha256 = sha(b"wrong");
    assert!(bad.verify().is_err());
}
#[test]
fn authenticated_loopback_existing_clients_all_routes() {
    let f = Fixture::new();
    let service = NativeVectorService::start(ServiceConfig {
        root: f._root.path().join("service"),
        address: "127.0.0.1:0".parse().unwrap(),
        credential: Zeroizing::new("test-private-component-token".into()),
        provider: f.provider.clone(),
        authority: f.authority.clone(),
        transport: f.transport.clone(),
        limits: IndexLimits::default(),
    })
    .unwrap();
    let client =
        VectorClient::loopback_http(service.address(), "test-private-component-token".into())
            .unwrap();
    let bad = VectorClient::loopback_http(service.address(), "wrong".into()).unwrap();
    let request=serde_json::to_vec(&json!({"version":1,"domain":"tools","query":"orchard","embedding_sha256":EMBEDDING_SHA256,"documents":[],"limit":5})).unwrap();
    assert!(
        bad.exchange(VectorOperation::CatalogRank, &request)
            .is_err()
    );
    assert_eq!(
        serde_json::from_slice::<Value>(
            &client
                .exchange(VectorOperation::CatalogRank, &request)
                .unwrap()
        )
        .unwrap()["ready"],
        true
    );
    let memory=serde_json::to_vec(&json!({"version":1,"domain":"memory","query":"orchard","embedding_sha256":EMBEDDING_SHA256,"documents":[],"limit":5})).unwrap();
    assert!(
        client
            .exchange(VectorOperation::MemoryRank, &memory)
            .is_ok()
    );
    let dense = crate::source_discovery::DenseSourceClient::new(client.clone());
    dense.queue_document("orchard").unwrap();
    for _ in 0..100 {
        let (_, status) = dense.dense_candidates(
            "orchard",
            &[crate::source_discovery::SourceDescriptor {
                reference: "safe".into(),
                sha256: sha(b"orchard"),
                line_count: 1,
            }],
            5,
        );
        if status.indexed_sources == 1 {
            let (_, discovery, stats) =
                dense.rank_texts("orchard", &["orchard".to_string(), "engine".to_string()]);
            assert_eq!(discovery.indexed_sources, 2);
            assert!(stats.is_some());
            let page = dense
                .semantic_page("orchard", sha(b"orchard"), &page_windows("orchard"), 0, 8)
                .unwrap();
            assert!(page.complete);
            assert_eq!(page.indexed_passages, 1);
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("Real typed source transport did not warm");
}

#[test]
fn malformed_provider_retains_failure_without_blocking_other_intake() {
    let f = Fixture::new();
    let index = f.index("failures");
    ingest(&index, "zero-vector");
    ingest(&index, "orchard");
    assert!(index.pump_once().is_err());
    assert_eq!(index.status().unwrap()["failed_documents"], 1);
    settle(&index);
    assert_eq!(index.status().unwrap()["queued_documents"], 1);
    let result = call(
        &index,
        VectorOperation::SourceQuery,
        json!({"version":1,"query":"orchard","embedding_sha256":EMBEDDING_SHA256,"sources":[{"reference":"good","sha256":sha(b"orchard"),"line_count":1}],"limit":5}),
    );
    assert_eq!(result["indexed_sources"], 1);
    drop(index);
    let reopened = f.index("failures");
    assert_eq!(reopened.status().unwrap()["failed_documents"], 1);
}

#[test]
fn legitimate_provider_restart_preserves_warm_cache_and_rejects_changed_namespace_without_writes() {
    let f = Fixture::new();
    let index = f.index("restart-provider");
    let request = json!({"version":1,"domain":"tools","query":"orchard","embedding_sha256":EMBEDDING_SHA256,"documents":[{"reference":"A1","sha256":sha(b"orchard"),"text":"orchard"}],"limit":5});
    call(&index, VectorOperation::CatalogRank, request.clone());
    settle(&index);
    assert_eq!(
        call(&index, VectorOperation::CatalogRank, request.clone())["ready"],
        true
    );
    drop(index);
    let next = Fixture::new();
    assert_ne!(
        f.provider.expected.process_id,
        next.provider.expected.process_id
    );
    assert_ne!(
        f.provider.expected.process_start_identity,
        next.provider.expected.process_start_identity
    );
    assert_ne!(
        f.provider.verify().unwrap(),
        next.provider.verify().unwrap()
    );
    assert_eq!(
        f.provider.cache_identity().unwrap(),
        next.provider.cache_identity().unwrap()
    );
    let reopened = NativeVectorIndex::open(
        &f._root.path().join("restart-provider"),
        next.provider.clone(),
        next.authority.clone(),
        next.transport.clone(),
        IndexLimits::default(),
    )
    .unwrap();
    assert_eq!(
        call(&reopened, VectorOperation::CatalogRank, request)["ready"],
        true
    );
    assert_eq!(
        next.calls.load(Ordering::Acquire),
        0,
        "Both document and query vectors survive new endpoint, receipt path and generation selection"
    );
    drop(reopened);
    let dbpath = f._root.path().join("restart-provider/vectors.sqlite");
    let before = std::fs::read(&dbpath).unwrap();
    let mut changed = next.provider.clone();
    changed.expected.runtime_sha256 = sha(b"different qualified CPU runtime");
    let pin = |name: &str, value: Value| {
        let path = next._root.path().join(name);
        let bytes = serde_json::to_vec(&value).unwrap();
        local_ai_host::private_fs::create_file(&path, false)
            .unwrap()
            .write_all(&bytes)
            .unwrap();
        EvidencePin {
            path,
            sha256: sha(&bytes),
        }
    };
    changed.runtime_registration = pin(
        "new-runtime.json",
        json!({"program_sha256":changed.expected.runtime_sha256}),
    );
    changed.load_receipt = pin("new-load.json", json!(changed.expected));
    assert!(changed.verify().is_ok());
    assert!(
        NativeVectorIndex::open(
            &f._root.path().join("restart-provider"),
            changed,
            next.authority.clone(),
            next.transport.clone(),
            IndexLimits::default()
        )
        .is_err()
    );
    assert_eq!(
        before,
        std::fs::read(dbpath).unwrap(),
        "Rejected namespace must not restamp metadata/schema"
    );
}

#[test]
fn exact_generation_authority_fences_before_and_after_inference_but_not_cache_hits() {
    let f = Fixture::new();
    let index = f.index("generation-fence");
    f.authority.fail_at.store(1, Ordering::Release);
    assert!(index.embed(&["orchard".into()], true).is_err());
    assert_eq!(f.calls.load(Ordering::Acquire), 0);
    f.authority.checks.store(0, Ordering::Release);
    f.authority.fail_at.store(2, Ordering::Release);
    assert!(index.embed(&["orchard".into()], true).is_err());
    assert_eq!(f.calls.load(Ordering::Acquire), 1);
    assert!(
        index.cached("orchard").unwrap().is_none(),
        "Changed generation after HTTP must not populate cache"
    );
    f.authority.checks.store(0, Ordering::Release);
    f.authority.fail_at.store(usize::MAX, Ordering::Release);
    index.embed(&["orchard".into()], true).unwrap();
    let n = f.calls.load(Ordering::Acquire);
    f.authority.fail_at.store(1, Ordering::Release);
    index.embed(&["orchard".into()], true).unwrap();
    assert_eq!(
        n,
        f.calls.load(Ordering::Acquire),
        "Cache-only reads remain available without inference"
    );
}

#[test]
fn transport_response_must_bind_exact_request_and_generation_before_cache_admission() {
    let f = Fixture::new();
    let index = f.index("transport-binding");
    f.transport.forge_request.store(true, Ordering::Release);
    assert!(index.embed(&["orchard".into()], true).is_err());
    assert!(index.cached("orchard").unwrap().is_none());
    f.transport.forge_request.store(false, Ordering::Release);
    f.transport.forge_generation.store(true, Ordering::Release);
    assert!(index.embed(&["orchard".into()], true).is_err());
    assert!(index.cached("orchard").unwrap().is_none());
    f.transport.forge_generation.store(false, Ordering::Release);
    index.embed(&["orchard".into()], true).unwrap();
    assert!(index.cached("orchard").unwrap().is_some());
}
