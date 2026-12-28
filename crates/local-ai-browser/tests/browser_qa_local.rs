use local_ai_browser::{
    BrowserEngineIdentity, BrowserQaAction, BrowserQaError, BrowserQaNetworkPolicy,
    BrowserQaProcessConfig, BrowserQaReceipt, BrowserQaRequest, BrowserQaRole, BrowserQaRunner,
    BrowserQaViewport, browser_qa_python_environment_sha256, playwright_qa_adapter_bundle_sha256,
};
use local_ai_core::Sha256Digest;
use local_ai_store::EvidenceStore;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

const GOOD_PAGE: &str = concat!(
    "<!doctype html><html><head><meta charset='utf-8'>",
    "<meta name='viewport' content='width=device-width,initial-scale=1'>",
    "<title>QA fixture</title><style>",
    "html,body{margin:0;max-width:100%;overflow-x:hidden}",
    "main{box-sizing:border-box;width:100%;padding:24px}",
    "@keyframes orbit-pulse{0%{opacity:.55}50%{opacity:1}100%{opacity:.55}}",
    ".pulse{animation:orbit-pulse 2s linear infinite}",
    "</style></head><body><main>",
    "<h1>Responsive local qualification</h1>",
    "<div class='pulse'>animation active</div>",
    "<button type='button' onclick=\"document.querySelector('#result').textContent='complete'\">",
    "Run checks</button><p id='result'>pending</p>",
    "<script>fetch('https://public.example.invalid/blocked').catch(()=>{});</script>",
    "</main></body></html>"
);

const BAD_PAGE: &str = concat!(
    "<!doctype html><html><head><meta charset='utf-8'>",
    "<meta name='viewport' content='width=device-width,initial-scale=1'>",
    "<title>Known-bad QA fixture</title><style>.too-wide{width:900px}</style>",
    "</head><body><div class='too-wide'>known bad layout</div>",
    "<script>console.error('known fixture console failure')</script>",
    "</body></html>"
);

const REQUIREMENTS: &[u8] = br#"{"version":1,"viewports":["desktop","mobile","mobile_reduced_motion"],"required_text":["Responsive local qualification","complete"],"required_animation":"orbit-pulse","external_request":"blocked","console_errors":0,"page_errors":0,"horizontal_overflow":false}"#;

#[test]
#[ignore = "requires exact hash-pinned Playwright Python environment and Chrome"]
fn exact_browser_qa_profile_retains_good_and_known_bad_evidence() {
    let artifact_root = new_artifact_root("LOCAL_AI_BROWSER_QA_ARTIFACT_ROOT");
    let evidence = EvidenceStore::open(artifact_root.join("evidence")).expect("evidence store");
    let (identity, config, python_environment_sha256) = exact_runtime(&artifact_root);
    let runner =
        BrowserQaRunner::new(identity.clone(), config, &evidence).expect("exact browser QA runner");
    let server = LocalQaServer::start();
    let (good_request, good) = qualify_good(&runner, &evidence, &server.origin, &identity);
    let (bad_request, bad) = qualify_known_bad(&runner, &evidence, &server.origin);
    reject_public_target_from_qa_profile(&runner, &good_request);
    retain_summary(
        &artifact_root,
        &identity,
        python_environment_sha256,
        &good_request,
        &good,
        &bad_request,
        &bad,
    );
    server.stop();
}

fn exact_runtime(
    artifact_root: &Path,
) -> (BrowserEngineIdentity, BrowserQaProcessConfig, Sha256Digest) {
    let python = required_path("LOCAL_AI_BROWSER_QA_PYTHON");
    let python_environment = required_path("LOCAL_AI_BROWSER_QA_PYTHON_ENVIRONMENT");
    let adapter = required_path("LOCAL_AI_BROWSER_QA_ADAPTER");
    let browser = required_path("LOCAL_AI_BROWSER_QA_BROWSER");
    let expected_python_sha256 = required_digest("LOCAL_AI_BROWSER_QA_PYTHON_SHA256");
    let expected_python_environment_sha256 =
        required_digest("LOCAL_AI_BROWSER_QA_PYTHON_ENVIRONMENT_SHA256");
    let expected_adapter_sha256 = required_digest("LOCAL_AI_BROWSER_QA_ADAPTER_SHA256");
    let expected_browser_sha256 = required_digest("LOCAL_AI_BROWSER_QA_BROWSER_SHA256");
    assert_eq!(file_sha256(&python), expected_python_sha256);
    assert_eq!(file_sha256(&adapter), expected_adapter_sha256);
    assert_eq!(file_sha256(&browser), expected_browser_sha256);
    assert_eq!(
        browser_qa_python_environment_sha256(&python_environment)
            .expect("exact Python environment identity"),
        expected_python_environment_sha256
    );

    let runtime_root = artifact_root.join("runtime");
    let screenshot_root = artifact_root.join("screenshot-staging");
    fs::create_dir(&runtime_root).expect("runtime root");
    fs::create_dir(&screenshot_root).expect("screenshot staging root");
    let identity = BrowserEngineIdentity {
        adapter_name: "playwright-python-generated-site-qa".into(),
        adapter_version: std::env::var("LOCAL_AI_BROWSER_QA_ADAPTER_VERSION")
            .unwrap_or_else(|_| "1.62.0".into()),
        adapter_sha256: playwright_qa_adapter_bundle_sha256(
            expected_python_sha256,
            expected_python_environment_sha256,
            expected_adapter_sha256,
        ),
        runtime_name: "google-chrome".into(),
        runtime_version: required_value("LOCAL_AI_BROWSER_QA_BROWSER_VERSION"),
        runtime_sha256: expected_browser_sha256,
    };
    let config = BrowserQaProcessConfig {
        python_executable: python,
        expected_python_sha256,
        python_environment_root: python_environment,
        expected_python_environment_sha256,
        adapter_script: adapter,
        expected_adapter_script_sha256: expected_adapter_sha256,
        browser_executable: browser,
        runtime_state_root: runtime_root,
        screenshot_staging_root: screenshot_root,
        maximum_response_bytes: 4 * 1024 * 1024,
        maximum_screenshot_bytes: 16 * 1024 * 1024,
        maximum_process_timeout_ms: 90_000,
        terminate_grace_ms: 2_000,
    };
    (identity, config, expected_python_environment_sha256)
}

fn qualify_good(
    runner: &BrowserQaRunner<'_>,
    evidence: &EvidenceStore,
    origin: &str,
    identity: &BrowserEngineIdentity,
) -> (BrowserQaRequest, BrowserQaReceipt) {
    let request = BrowserQaRequest {
        version: 1,
        candidate_revision_sha256: Sha256Digest::hash(GOOD_PAGE.as_bytes()),
        requirements_sha256: Sha256Digest::hash(REQUIREMENTS),
        target_url: format!("{origin}/good"),
        viewports: vec![
            BrowserQaViewport::Desktop,
            BrowserQaViewport::Mobile,
            BrowserQaViewport::MobileReducedMotion,
        ],
        actions: vec![BrowserQaAction::Click {
            role: BrowserQaRole::Button,
            name: "Run checks".into(),
        }],
        required_text: vec!["Responsive local qualification".into(), "complete".into()],
        required_animations: vec!["orbit-pulse".into()],
        timeout_ms: 30_000,
    };
    let receipt = runner.run(&request).expect("good QA candidate");
    assert!(receipt.report.passed);
    assert_eq!(
        receipt.report.network_policy,
        BrowserQaNetworkPolicy::LoopbackSameOriginOnly
    );
    assert_eq!(&receipt.report.engine, identity);
    assert_eq!(receipt.report.viewports.len(), 3);
    evidence
        .verify(receipt.report_evidence_sha256)
        .expect("good report evidence");
    for viewport in &receipt.report.viewports {
        assert!(viewport.passed);
        assert_eq!(viewport.actions.len(), 1);
        assert!(viewport.actions[0].success);
        assert!(
            viewport
                .blocked_external_requests
                .iter()
                .any(|value| value == "https://public.example.invalid:443")
        );
        assert!(
            viewport
                .active_animations
                .iter()
                .any(|value| value == "orbit-pulse")
        );
        evidence
            .verify(viewport.screenshot.evidence_sha256)
            .expect("good screenshot evidence");
    }
    (request, receipt)
}

fn qualify_known_bad(
    runner: &BrowserQaRunner<'_>,
    evidence: &EvidenceStore,
    origin: &str,
) -> (BrowserQaRequest, BrowserQaReceipt) {
    let request = BrowserQaRequest {
        version: 1,
        candidate_revision_sha256: Sha256Digest::hash(BAD_PAGE.as_bytes()),
        requirements_sha256: Sha256Digest::hash(b"known-bad negative fixture"),
        target_url: format!("{origin}/bad"),
        viewports: vec![BrowserQaViewport::Desktop, BrowserQaViewport::Mobile],
        actions: Vec::new(),
        required_text: Vec::new(),
        required_animations: Vec::new(),
        timeout_ms: 30_000,
    };
    let receipt = runner
        .run(&request)
        .expect("known-bad QA result remains typed evidence");
    assert!(!receipt.report.passed);
    assert!(
        receipt
            .report
            .viewports
            .iter()
            .all(|viewport| !viewport.passed)
    );
    assert!(
        receipt
            .report
            .viewports
            .iter()
            .all(|viewport| !viewport.console_errors.is_empty())
    );
    assert!(
        receipt
            .report
            .viewports
            .iter()
            .find(|viewport| viewport.viewport == BrowserQaViewport::Mobile)
            .is_some_and(|viewport| viewport.horizontal_overflow)
    );
    evidence
        .verify(receipt.report_evidence_sha256)
        .expect("bad report evidence");
    (request, receipt)
}

fn reject_public_target_from_qa_profile(
    runner: &BrowserQaRunner<'_>,
    good_request: &BrowserQaRequest,
) {
    let mut public_request = good_request.clone();
    public_request.target_url = "https://example.com/".into();
    assert!(matches!(
        runner.run(&public_request),
        Err(BrowserQaError::InvalidTarget)
    ));
}

fn retain_summary(
    artifact_root: &Path,
    identity: &BrowserEngineIdentity,
    python_environment_sha256: Sha256Digest,
    good_request: &BrowserQaRequest,
    good: &BrowserQaReceipt,
    bad_request: &BrowserQaRequest,
    bad: &BrowserQaReceipt,
) {
    let summary = serde_json::json!({
        "version": 1,
        "profile": "generated_site_qa",
        "network_policy": BrowserQaNetworkPolicy::LoopbackSameOriginOnly,
        "public_browser_contract": "separate BrowserNetworkScope::PublicInternet capability remains available",
        "reference_only_runtime": true,
        "runtime_lock_limitation": "OS-specific component runtime; full-platform desktop qualification pending",
        "engine": identity,
        "python_environment_sha256": python_environment_sha256,
        "good": {
            "candidate_revision_sha256": good_request.candidate_revision_sha256,
            "requirements_sha256": good_request.requirements_sha256,
            "report_sha256": good.report_sha256,
            "report_evidence_sha256": good.report_evidence_sha256,
            "screenshots": good.report.viewports.iter().map(|viewport| serde_json::json!({
                "viewport": viewport.viewport,
                "sha256": viewport.screenshot.sha256,
                "evidence_sha256": viewport.screenshot.evidence_sha256,
                "bytes": viewport.screenshot.bytes,
                "width": viewport.screenshot.width,
                "height": viewport.screenshot.height,
            })).collect::<Vec<_>>(),
            "passed": good.report.passed,
        },
        "known_bad": {
            "candidate_revision_sha256": bad_request.candidate_revision_sha256,
            "requirements_sha256": bad_request.requirements_sha256,
            "report_sha256": bad.report_sha256,
            "report_evidence_sha256": bad.report_evidence_sha256,
            "passed": bad.report.passed,
            "console_error_detected": true,
            "mobile_overflow_detected": true,
        },
        "public_target_rejected_by_qa_profile": true,
    });
    let summary_bytes = serde_json::to_vec_pretty(&summary).expect("summary JSON");
    let summary_path = artifact_root.join("summary.json");
    let mut summary_file =
        local_ai_host::private_fs::create_file(&summary_path, false).expect("new summary");
    summary_file
        .write_all(&summary_bytes)
        .expect("write summary");
    summary_file.sync_all().expect("sync summary");
    println!(
        "{}",
        serde_json::to_string(&summary).expect("compact summary")
    );
}

fn required_value(name: &str) -> String {
    let value = std::env::var(name).unwrap_or_else(|_| panic!("{name} is required"));
    assert!(!value.is_empty(), "{name} must not be empty");
    value
}

fn required_path(name: &str) -> PathBuf {
    let raw = PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("{name} is required")));
    assert!(
        local_ai_host::is_canonical_path(&raw).unwrap(),
        "{name} must already be canonical"
    );
    raw
}

fn new_artifact_root(name: &str) -> PathBuf {
    let path =
        PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("{name} is required")));
    assert!(path.is_absolute(), "artifact root must be absolute");
    assert!(!path.exists(), "artifact root must be new");
    fs::create_dir(&path).expect("artifact root");
    assert!(local_ai_host::is_canonical_path(&path).unwrap());
    path
}

fn required_digest(name: &str) -> Sha256Digest {
    required_value(name)
        .parse::<Sha256Digest>()
        .unwrap_or_else(|_| panic!("{name} must be one SHA-256 digest"))
}

fn file_sha256(path: &Path) -> Sha256Digest {
    let mut file = File::open(path).expect("hash input");
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
    loop {
        let count = file.read(&mut buffer).expect("hash read");
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Sha256Digest::from_bytes(hasher.finalize().into())
}

struct LocalQaServer {
    origin: String,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl LocalQaServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("QA fixture listener");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let address = listener.local_addr().expect("fixture address");
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            while !worker_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let mut request = [0_u8; 4_096];
                        let count = stream.read(&mut request).unwrap_or(0);
                        let body = if request[..count].starts_with(b"GET /bad ") {
                            BAD_PAGE
                        } else {
                            GOOD_PAGE
                        };
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(response.as_bytes());
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            origin: format!("http://{address}"),
            stop,
            thread: Some(worker),
        }
    }

    fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.thread.take() {
            worker.join().expect("QA fixture server join");
        }
    }
}

impl Drop for LocalQaServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.thread.take() {
            let _ = worker.join();
        }
    }
}
