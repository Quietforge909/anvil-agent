use local_ai_research::{
    BoundedHttpReader, ContentKind, FetchLimits, SystemResolver, UreqTransport, UrlPolicy,
};

#[test]
#[ignore = "explicit public-network qualification probe"]
fn pinned_public_https_reader_fetches_an_exact_rfc_source() {
    let limits = FetchLimits {
        max_response_bytes: 2 * 1024 * 1024,
        ..FetchLimits::default()
    };
    let reader = BoundedHttpReader::new(
        UrlPolicy {
            allow_http: false,
            allowed_domains: vec!["rfc-editor.org".into()],
            ..UrlPolicy::default()
        },
        limits,
        SystemResolver,
        UreqTransport,
    )
    .expect("bounded reader");
    let response = reader
        .fetch("https://www.rfc-editor.org/rfc/rfc9110.txt")
        .expect("public RFC source");
    assert_eq!(response.content_kind, ContentKind::PlainText);
    assert!(
        response
            .body
            .windows(14)
            .any(|window| window == b"HTTP Semantics")
    );
    assert!(response.body.windows(8).any(|window| window == b"RFC 9110"));
}

#[test]
#[ignore = "explicit public-network retrieval matrix; requires new output directory"]
fn public_reader_retains_primary_pages_and_reports_missing_pages() {
    use local_ai_research::{extract_source, retain_snapshot};
    use local_ai_store::EvidenceStore;
    use serde_json::json;
    use std::{
        path::PathBuf,
        time::{Instant, SystemTime, UNIX_EPOCH},
    };

    let root = PathBuf::from(
        std::env::var_os("LOCAL_AI_RETRIEVAL_MATRIX_OUTPUT").expect("new output path"),
    );
    assert!(root.is_absolute() && !root.exists());
    std::fs::create_dir(&root).unwrap();
    let evidence = EvidenceStore::open_with_limit(root.join("evidence"), 4 * 1024 * 1024).unwrap();
    let reader = BoundedHttpReader::new(
        UrlPolicy {
            allow_http: false,
            ..UrlPolicy::default()
        },
        FetchLimits {
            max_response_bytes: 2 * 1024 * 1024,
            ..FetchLimits::default()
        },
        SystemResolver,
        UreqTransport,
    )
    .unwrap();
    let cases = [
        (
            "rfc",
            "https://www.rfc-editor.org/rfc/rfc9110.txt",
            "HTTP Semantics",
            false,
        ),
        (
            "playwright",
            "https://playwright.dev/docs/api/class-page",
            "domcontentloaded",
            false,
        ),
        (
            "rdw",
            "https://ir.rdw.com/news-events/press-releases/detail/240/redwire-corporation-reports-second-quarter-2026-financial",
            "117.1",
            false,
        ),
        (
            "hrmy",
            "https://ir.harmonybiosciences.com/news-releases/news-release-details/harmony-biosciences-announces-record-q2-2026-revenue-and-shares",
            "261",
            false,
        ),
        (
            "missing",
            "https://www.rfc-editor.org/rfc/rfc999999.txt",
            "",
            true,
        ),
    ];
    let mut results = Vec::new();
    for (name, url, expected, expected_missing) in cases {
        let started = Instant::now();
        let result = match reader.fetch(url) {
            Ok(fetched) => {
                let timestamp = u64::try_from(
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_millis(),
                )
                .unwrap();
                let snapshot =
                    retain_snapshot(&evidence, fetched, timestamp, None, None, None).unwrap();
                match extract_source(&evidence, snapshot) {
                    Ok(source) => {
                        let bytes = evidence
                            .read_verified(
                                source.extracted_text_sha256,
                                source.extracted_text_bytes,
                                4 * 1024 * 1024,
                            )
                            .unwrap();
                        let text = String::from_utf8(bytes).unwrap();
                        json!({"name":name,"url":url,"fetched":true,"final_url":source.snapshot.final_url,
                            "source_sha256":source.snapshot.snapshot_sha256,"text_sha256":source.extracted_text_sha256,
                            "text_bytes":source.extracted_text_bytes,"expected_phrase_present":text.contains(expected),
                            "expected_missing":expected_missing,"seconds":started.elapsed().as_secs_f64()})
                    }
                    Err(error) => {
                        json!({"name":name,"url":url,"fetched":true,"extraction_error":error.to_string(),"seconds":started.elapsed().as_secs_f64()})
                    }
                }
            }
            Err(error) => json!({"name":name,"url":url,"fetched":false,"error":error.to_string(),
                "expected_missing":expected_missing,"seconds":started.elapsed().as_secs_f64()}),
        };
        results.push(result);
        std::fs::write(
            root.join("results.json"),
            serde_json::to_vec_pretty(&results).unwrap(),
        )
        .unwrap();
    }
    assert!(
        results[0]["expected_phrase_present"]
            .as_bool()
            .unwrap_or(false)
    );
    assert_eq!(
        results[4]["fetched"], false,
        "missing page must not become evidence"
    );
}

#[test]
#[ignore = "owner-configured SEC identity; retains access diagnostics without a website-availability verdict"]
fn declared_sec_client_records_live_access_status() {
    let path = std::env::var_os("LOCAL_AI_RESEARCH_CLIENT_SETTINGS").map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(std::env::var_os("HOME").expect("owner home")).join(".config/local-ai-platform/public-research-client.json"));
    let settings: serde_json::Value = serde_json::from_slice(&std::fs::read(path).expect("owner settings")).expect("settings JSON");
    let email = settings["sec_contact_email"].as_str().expect("configured SEC contact");
    let identity = format!("LocalAI-Research/0.1 (contact: {email})");
    let reader = BoundedHttpReader::new(UrlPolicy::default(), FetchLimits::default(), SystemResolver, UreqTransport)
        .unwrap().with_sec_user_agent(Some(identity)).unwrap();
    reader.runtime_receipt().unwrap().verify().unwrap();
    for url in ["https://www.sec.gov/files/company_tickers.json", "https://data.sec.gov/submissions/CIK0001802665.json"] {
        match reader.fetch_for_navigation(url) {
            Ok(response) => println!("SEC_ACCESS_DIAGNOSTIC {}", serde_json::json!({"url":url,"http_status":response.http_status,"bytes":response.body.len(),"identity_configured":true})),
            Err(error) => println!("SEC_ACCESS_DIAGNOSTIC {}", serde_json::json!({"url":url,"transport_error":error.to_string(),"identity_configured":true})),
        }
    }
}
