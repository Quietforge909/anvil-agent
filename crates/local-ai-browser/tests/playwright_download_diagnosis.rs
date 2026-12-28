#![cfg(windows)]
//! Component diagnosis only: exact accepted native browser artifacts, no model
//! turn, admission, production mutation, or repair of the adapter under test.
use local_ai_browser::{
    BrowserButton, BrowserCommand, BrowserEngineIdentity, BrowserManagerProfile,
    BrowserNetworkScope, BrowserSessionManager, BrowserSessionRequest, BrowserStateMode,
    BrowserWaitUntil, PlaywrightProcessConfig, PlaywrightProcessEngine,
    playwright_adapter_bundle_sha256,
};
use local_ai_core::{BrowserSessionId, Sha256Digest};
use local_ai_store::EvidenceStore;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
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

const CSV: &[u8] = b"station,samples,mean\nS1,3,14.5\n";
const PAGE: &str = r#"<!doctype html><title>Download diagnosis</title>
<a href="/download" download="station-summary.csv">HTTP export</a>
<button id="blob">Blob export</button><p id="status">Ready</p>
<script>document.getElementById('blob').addEventListener('click',function(){
var blob=new Blob(['station,samples,mean\nS1,3,14.5\n'],{type:'text/csv;charset=utf-8'});
var url=URL.createObjectURL(blob);var a=document.createElement('a');
a.href=url;a.download='station-summary.csv';document.body.appendChild(a);a.click();
document.body.removeChild(a);setTimeout(function(){URL.revokeObjectURL(url)},1000);
document.getElementById('status').textContent='Client click completed';});</script>"#;

struct Server {
    origin: String,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<Vec<String>>>,
}
impl Server {
    fn start(log: PathBuf) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("http://{}/", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let done = stop.clone();
        let log = Arc::new(std::sync::Mutex::new(
            std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(log)
                .unwrap(),
        ));
        let thread = thread::spawn(move || {
            let mut workers = vec![];
            while !done.load(Ordering::Acquire) {
                let (mut stream, peer) = match listener.accept() {
                    Ok(v) => v,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) => panic!("{e}"),
                };
                assert!(workers.len() < 256, "bounded owned fixture connections");
                let log = log.clone();
                workers.push(thread::spawn(move|| {
                    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                    let mut request=vec![];let mut buffer=[0;2048];let mut read_error=None;
                    while request.len()<8192 && !request.windows(4).any(|s|s==b"\r\n\r\n") {
                        match stream.read(&mut buffer){Ok(0)=>break,Ok(n)=>request.extend_from_slice(&buffer[..n]),Err(e)=>{read_error=Some(e.to_string());break;}}
                    }
                    let line=String::from_utf8_lossy(&request).lines().next().unwrap_or("").to_owned();
                    let download=line.starts_with("GET /download ");
                    let (headers,body)=if download {("Content-Type: text/csv; charset=utf-8\r\nContent-Disposition: attachment; filename=\"station-summary.csv\"\r\n",CSV)}else{("Content-Type: text/html; charset=utf-8\r\n",PAGE.as_bytes())};
                    let response=if line.is_empty(){None}else{Some(format!("HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",body.len()))};
                    let sent=if let Some(response)=response{stream.write_all(response.as_bytes()).and_then(|_|stream.write_all(body)).and_then(|_|stream.flush()).map(|_|body.len()).map_err(|e|e.to_string())}else{Ok(0)};
                    let row=json!({"peer":peer.to_string(),"request":line,"header_complete":request.windows(4).any(|s|s==b"\r\n\r\n"),"read_error":read_error,"response":sent,"observed_ms":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()});
                    let mut file=log.lock().unwrap();writeln!(file,"{}",serde_json::to_string(&row).unwrap()).unwrap();file.flush().unwrap();line
                }));
            }
            workers.into_iter().map(|w| w.join().unwrap()).collect()
        });
        Self {
            origin,
            stop,
            thread: Some(thread),
        }
    }
    fn finish(mut self) -> Vec<String> {
        self.stop.store(true, Ordering::Release);
        self.thread.take().unwrap().join().unwrap()
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
fn write(path: &Path, value: &Value) {
    std::fs::write(path, serde_json::to_vec_pretty(value).unwrap()).unwrap();
}
fn sha(path: &Path) -> Sha256Digest {
    Sha256Digest::hash(&std::fs::read(path).unwrap())
}
fn integer(value: &Value, key: &str) -> u64 {
    value[key].as_u64().unwrap()
}

#[test]
#[ignore = "explicit accepted native artifact manifest, private diagnostic output; no models"]
fn accepted_native_http_and_blob_download_matrix_retains_actual_errors_and_cleanup() {
    let manifest = PathBuf::from(std::env::var_os("LOCAL_AI_BROWSER_DIAG_MANIFEST").unwrap());
    let expected: Sha256Digest = std::env::var("LOCAL_AI_BROWSER_DIAG_MANIFEST_SHA256")
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(sha(&manifest), expected);
    let source: Value = serde_json::from_slice(&std::fs::read(&manifest).unwrap()).unwrap();
    let output = PathBuf::from(std::env::var_os("LOCAL_AI_BROWSER_DIAG_OUTPUT").unwrap())
        .canonicalize()
        .unwrap();
    assert!(
        output.read_dir().unwrap().next().is_none(),
        "fresh private fixture only"
    );
    let wire = &source["tools"]["browser_process"];
    let accepted = &source["tools"]["browser"];
    let identity: BrowserEngineIdentity =
        serde_json::from_value(accepted["engine"].clone()).unwrap();
    let python = PathBuf::from(wire["python_executable"].as_str().unwrap());
    let adapter = PathBuf::from(wire["adapter_script"].as_str().unwrap());
    let browser = PathBuf::from(wire["browser_executable"].as_str().unwrap());
    assert_eq!(
        sha(&python).to_string(),
        wire["expected_python_sha256"].as_str().unwrap()
    );
    assert_eq!(
        sha(&adapter).to_string(),
        wire["expected_adapter_script_sha256"].as_str().unwrap()
    );
    assert_eq!(sha(&browser), identity.runtime_sha256);
    assert_eq!(
        playwright_adapter_bundle_sha256(sha(&python), sha(&adapter)),
        identity.adapter_sha256
    );
    write(
        &output.join("pins.json"),
        &json!({"scope":"Complete N5-base candidate component check, not whole-platform admission",
        "manifest":manifest,"manifest_sha256":expected,"engine":identity,"python":python,
        "python_sha256":sha(&python),"adapter":adapter,"adapter_sha256":sha(&adapter),
        "browser":browser,"browser_sha256":sha(&browser),"fixture_html_sha256":Sha256Digest::hash(PAGE.as_bytes()),
        "changes":"N5-base candidate Windows child TEMP/TMP presentation under test; disposable roots and loopback session; accepted Python/adapter/Chromium bytes and limits unchanged"}),
    );
    std::fs::write(output.join("fixture.html"), PAGE).unwrap();
    let server = Server::start(output.join("http-server.jsonl"));
    let mut cases = vec![];
    let depths =
        if std::env::var("LOCAL_AI_BROWSER_DIAG_INCLUDE_UNSUPPORTED_LONG").as_deref() == Ok("1") {
            vec!["short", "production_shaped", "long"]
        } else {
            vec!["short", "production_shaped"]
        };
    for depth in depths {
        for kind in ["http", "blob"] {
            for expect_download in [false, true] {
                let label = format!("{depth}-{kind}-{expect_download}");
                let case = output.join(&label);
                std::fs::create_dir(&case).unwrap();
                let case = case.canonicalize().unwrap();
                let mut runtime = case.join("runtime");
                let mut downloads = case.join("downloads");
                if depth != "short" {
                    // Exact current native chat geometry, recorded externally from
                    // the trusted profile. Runtime/TEMP roots stay identical in
                    // shape between arms; vary only download staging depth.
                    let units: usize = if depth == "long" {
                        284
                    } else {
                        std::env::var("LOCAL_AI_BROWSER_DIAG_STAGE_UNITS")
                            .unwrap()
                            .parse()
                            .unwrap()
                    };
                    let runtime_units: usize = if depth == "long" {
                        280
                    } else {
                        std::env::var("LOCAL_AI_BROWSER_DIAG_RUNTIME_UNITS")
                            .unwrap()
                            .parse()
                            .unwrap()
                    };
                    let extra = runtime_units
                        .checked_sub(runtime.as_os_str().len() + 1)
                        .expect("runtime geometry fixture parent shorter than accepted root");
                    runtime = case.join("r".repeat(extra)).join("runtime");
                    assert_eq!(runtime.as_os_str().len(), runtime_units);
                    let remaining = units
                        .checked_sub(downloads.as_os_str().len() + 1)
                        .expect("diagnostic root shorter than accepted stage root");
                    downloads = case.join("p".repeat(remaining)).join("downloads");
                    assert_eq!(downloads.as_os_str().len(), units);
                }
                std::fs::create_dir_all(&runtime).unwrap();
                std::fs::create_dir_all(&downloads).unwrap();
                let evidence = EvidenceStore::open(case.join("evidence")).unwrap();
                let config = PlaywrightProcessConfig {
                    control_environment: BTreeMap::new(),
                    python_executable: python.clone(),
                    expected_python_sha256: sha(&python),
                    adapter_script: adapter.clone(),
                    expected_adapter_script_sha256: sha(&adapter),
                    browser_executable: browser.clone(),
                    runtime_state_root: runtime.clone(),
                    download_staging_root: downloads.clone(),
                    maximum_line_bytes: integer(wire, "maximum_line_bytes") as usize,
                    maximum_screenshot_bytes: integer(wire, "maximum_screenshot_bytes") as usize,
                    startup_timeout_ms: integer(wire, "startup_timeout_ms"),
                    scope_control_timeout_ms: integer(wire, "scope_control_timeout_ms"),
                };
                let engine = PlaywrightProcessEngine::spawn(identity.clone(), config)
                    .expect("exact native owned adapter handshake");
                let adapter_pid = engine.process_id();
                let profile = BrowserManagerProfile {
                    version: integer(accepted, "version") as u32,
                    engine: identity.clone(),
                    download_staging_root: downloads.clone(),
                    authorized_network_scope: serde_json::from_value(
                        accepted["authorized_network_scope"].clone(),
                    )
                    .unwrap(),
                    maximum_sessions: integer(accepted, "maximum_sessions") as usize,
                    maximum_actions_per_session: integer(accepted, "maximum_actions_per_session"),
                    maximum_timeout_ms: integer(accepted, "maximum_timeout_ms"),
                    maximum_snapshot_bytes: integer(accepted, "maximum_snapshot_bytes") as usize,
                    maximum_model_snapshot_bytes: integer(accepted, "maximum_model_snapshot_bytes")
                        as usize,
                    maximum_screenshot_bytes: integer(accepted, "maximum_screenshot_bytes")
                        as usize,
                    maximum_download_bytes: integer(accepted, "maximum_download_bytes"),
                    maximum_state_bytes: integer(accepted, "maximum_state_bytes") as usize,
                };
                let mut manager = BrowserSessionManager::new(engine, &evidence, profile).unwrap();
                let id = BrowserSessionId::new();
                let started = manager
                    .start(
                        &BrowserSessionRequest {
                            browser_session_id: id,
                            network_scope: BrowserNetworkScope::ExactOrigins {
                                origins: vec![server.origin.clone()],
                            },
                            state_mode: BrowserStateMode::Disposable,
                            headless: true,
                            viewport_width: 1280,
                            viewport_height: 720,
                        },
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_millis() as i64,
                    )
                    .unwrap();
                write(
                    &case.join("start.json"),
                    &serde_json::to_value(&started).unwrap(),
                );
                let navigated = manager
                    .execute(
                        id,
                        &BrowserCommand::Navigate {
                            url: server.origin.clone(),
                            wait_until: BrowserWaitUntil::Load,
                        },
                    )
                    .unwrap();
                write(
                    &case.join("navigation.json"),
                    &serde_json::to_value(&navigated).unwrap(),
                );
                let target = if kind == "http" {
                    "HTTP export"
                } else {
                    "Blob export"
                };
                let line = navigated
                    .snapshot
                    .semantic_snapshot
                    .text
                    .lines()
                    .find(|line| line.contains(target) && line.contains("[ref="))
                    .unwrap();
                let reference = line
                    .split("[ref=")
                    .nth(1)
                    .unwrap()
                    .split(']')
                    .next()
                    .unwrap();
                let command = BrowserCommand::Click {
                    expected_snapshot_sha256: navigated.snapshot.snapshot_sha256,
                    element_ref: reference.into(),
                    button: BrowserButton::Left,
                    click_count: 1,
                    expect_download,
                };
                write(
                    &case.join("click-command.json"),
                    &serde_json::to_value(&command).unwrap(),
                );
                let result = manager.execute(id, &command);
                let mut row = json!({"case":label,"adapter_pid":adapter_pid,"session_id":id,"download_root":downloads,
                "download_root_utf16_units":downloads.as_os_str().len(),"runtime_root_utf16_units":runtime.as_os_str().len(),"kind":kind,"expect_download":expect_download});
                match result {
                    Ok(receipt) => {
                        row["status"] = json!("manager_succeeded");
                        let mut downloaded = vec![];
                        for d in &receipt.downloads {
                            let bytes =
                                std::fs::read(evidence.object_path(d.evidence_sha256)).unwrap();
                            assert_eq!(Sha256Digest::hash(&bytes), d.sha256);
                            downloaded.push(json!({"receipt":d,"actual_bytes":bytes,"matches_expected_csv":bytes==CSV}));
                        }
                        row["downloads"] = json!(downloaded);
                        write(
                            &case.join("click-result.json"),
                            &serde_json::to_value(&receipt).unwrap(),
                        );
                    }
                    Err(error) => {
                        row["status"] = json!("manager_failed");
                        row["error"] = json!(error.to_string());
                        row["debug_error"] = json!(format!("{error:#?}"));
                    }
                }
                // Observation reads current state only; never retries the click.
                let observed = manager.execute(id, &BrowserCommand::Observe);
                row["post_click_observe"] = match observed {
                    Ok(receipt) => serde_json::to_value(receipt).unwrap(),
                    Err(error) => {
                        json!({"error":error.to_string(),"debug_error":format!("{error:#?}")})
                    }
                };
                row["close"] = match manager.close(
                    id,
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_millis() as i64,
                ) {
                    Ok(receipt) => serde_json::to_value(receipt).unwrap(),
                    Err(error) => json!({"error":error.to_string()}),
                };
                drop(manager); // production engine Drop kills its exact Windows job.
                row["owned_scope_dropped"] = json!(true);
                write(&case.join("case.json"), &row);
                cases.push(row);
            }
        }
    }
    let requests = server.finish();
    let qualified = cases.iter().all(|row| {
        row["status"] == "manager_succeeded"
            && row["post_click_observe"]["snapshot"]["title"] == "Download diagnosis"
            && row["close"].get("error").is_none()
            && (row["expect_download"] == false
                || row["downloads"].as_array().is_some_and(|items| {
                    items.len() == 1 && items.iter().all(|d| d["matches_expected_csv"] == true)
                }))
    });
    write(
        &output.join("result.json"),
        &json!({"scope":"Expected-download bytes guaranteed only for expect_download:true; false is ordinary nonblocking click with best-effort retention",
        "cases":cases,"http_requests":requests,"expected_csv_sha256":Sha256Digest::hash(CSV),
        "runtime_production_mutations":false,"models_or_live_chats_used":false,"qualified_expected_download_and_click_contract":qualified}),
    );
    assert!(
        qualified,
        "Individual receipt failure retained in result.json; no blanket pass"
    );
}

#[test]
#[ignore = "one explicitly authorized TEMP path representation diagnostic, never admission"]
fn same_folder_extended_vs_dos_temp_records_native_download_protocol() {
    let manifest = PathBuf::from(std::env::var_os("LOCAL_AI_BROWSER_DIAG_MANIFEST").unwrap());
    let expected: Sha256Digest = std::env::var("LOCAL_AI_BROWSER_DIAG_MANIFEST_SHA256")
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(sha(&manifest), expected);
    let source: Value = serde_json::from_slice(&std::fs::read(&manifest).unwrap()).unwrap();
    let output = PathBuf::from(std::env::var_os("LOCAL_AI_BROWSER_PATH_DIAG_OUTPUT").unwrap())
        .canonicalize()
        .unwrap();
    let variants: Value =
        serde_json::from_slice(&std::fs::read(output.join("variants.json")).unwrap()).unwrap();
    let wire = &source["tools"]["browser_process"];
    let accepted = &source["tools"]["browser"];
    let baseline: BrowserEngineIdentity =
        serde_json::from_value(accepted["engine"].clone()).unwrap();
    let python = PathBuf::from(wire["python_executable"].as_str().unwrap());
    let original = PathBuf::from(wire["adapter_script"].as_str().unwrap());
    let browser = PathBuf::from(wire["browser_executable"].as_str().unwrap());
    assert_eq!(
        sha(&python).to_string(),
        wire["expected_python_sha256"].as_str().unwrap()
    );
    assert_eq!(
        sha(&original).to_string(),
        wire["expected_adapter_script_sha256"].as_str().unwrap()
    );
    assert_eq!(sha(&browser), baseline.runtime_sha256);
    let runtime = output.join("runtime").canonicalize().unwrap();
    let downloads = output.join("downloads").canonicalize().unwrap();
    let server = Server::start(output.join("http-server.jsonl"));
    let mut cases = vec![];
    for arm in ["extended", "dos"] {
        let variant = variants
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["arm"] == arm)
            .unwrap();
        let wrapper = PathBuf::from(variant["wrapper"].as_str().unwrap());
        assert_eq!(
            sha(&wrapper).to_string(),
            variant["sha256"].as_str().unwrap()
        );
        let mut identity = baseline.clone();
        identity.adapter_sha256 = playwright_adapter_bundle_sha256(sha(&python), sha(&wrapper));
        let config = PlaywrightProcessConfig {
            control_environment: BTreeMap::new(),
            python_executable: python.clone(),
            expected_python_sha256: sha(&python),
            adapter_script: wrapper.clone(),
            expected_adapter_script_sha256: sha(&wrapper),
            browser_executable: browser.clone(),
            runtime_state_root: runtime.clone(),
            download_staging_root: downloads.clone(),
            maximum_line_bytes: integer(wire, "maximum_line_bytes") as usize,
            maximum_screenshot_bytes: integer(wire, "maximum_screenshot_bytes") as usize,
            startup_timeout_ms: integer(wire, "startup_timeout_ms"),
            scope_control_timeout_ms: integer(wire, "scope_control_timeout_ms"),
        };
        let engine = PlaywrightProcessEngine::spawn(identity.clone(), config)
            .expect("fixture wrapper launches exact verified adapter");
        let adapter_pid = engine.process_id();
        let profile = BrowserManagerProfile {
            version: integer(accepted, "version") as u32,
            engine: identity.clone(),
            download_staging_root: downloads.clone(),
            authorized_network_scope: serde_json::from_value(
                accepted["authorized_network_scope"].clone(),
            )
            .unwrap(),
            maximum_sessions: integer(accepted, "maximum_sessions") as usize,
            maximum_actions_per_session: integer(accepted, "maximum_actions_per_session"),
            maximum_timeout_ms: integer(accepted, "maximum_timeout_ms"),
            maximum_snapshot_bytes: integer(accepted, "maximum_snapshot_bytes") as usize,
            maximum_model_snapshot_bytes: integer(accepted, "maximum_model_snapshot_bytes")
                as usize,
            maximum_screenshot_bytes: integer(accepted, "maximum_screenshot_bytes") as usize,
            maximum_download_bytes: integer(accepted, "maximum_download_bytes"),
            maximum_state_bytes: integer(accepted, "maximum_state_bytes") as usize,
        };
        let evidence = EvidenceStore::open(output.join("evidence").join(arm)).unwrap();
        let mut manager = BrowserSessionManager::new(engine, &evidence, profile).unwrap();
        for kind in ["http", "blob"] {
            let id = BrowserSessionId::new();
            let now = || {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis() as i64
            };
            manager
                .start(
                    &BrowserSessionRequest {
                        browser_session_id: id,
                        network_scope: BrowserNetworkScope::ExactOrigins {
                            origins: vec![server.origin.clone()],
                        },
                        state_mode: BrowserStateMode::Disposable,
                        headless: true,
                        viewport_width: 1280,
                        viewport_height: 720,
                    },
                    now(),
                )
                .unwrap();
            let nav = manager
                .execute(
                    id,
                    &BrowserCommand::Navigate {
                        url: server.origin.clone(),
                        wait_until: BrowserWaitUntil::Load,
                    },
                )
                .unwrap();
            let target = if kind == "http" {
                "HTTP export"
            } else {
                "Blob export"
            };
            let line = nav
                .snapshot
                .semantic_snapshot
                .text
                .lines()
                .find(|l| l.contains(target) && l.contains("[ref="))
                .unwrap();
            let reference = line
                .split("[ref=")
                .nth(1)
                .unwrap()
                .split(']')
                .next()
                .unwrap();
            let command = BrowserCommand::Click {
                expected_snapshot_sha256: nav.snapshot.snapshot_sha256,
                element_ref: reference.into(),
                button: BrowserButton::Left,
                click_count: 1,
                expect_download: true,
            };
            let mut row = json!({"arm":arm,"kind":kind,"adapter_pid":adapter_pid,"session_id":id,
                "variant":variant,"variant_engine":identity,"baseline_engine":baseline,
                "same_runtime_folder":runtime,"same_download_folder":downloads,
                "command":command,"navigation":nav});
            match manager.execute(id, &command) {
                Ok(receipt) => {
                    let mut values = vec![];
                    for d in &receipt.downloads {
                        let bytes = std::fs::read(evidence.object_path(d.evidence_sha256)).unwrap();
                        assert_eq!(Sha256Digest::hash(&bytes), d.sha256);
                        values.push(
                            json!({"receipt":d,"actual_bytes":bytes,"matches_expected":bytes==CSV}),
                        );
                    }
                    row["status"] = json!("manager_succeeded");
                    row["downloads"] = json!(values);
                    row["receipt"] = serde_json::to_value(receipt).unwrap();
                }
                Err(e) => {
                    row["status"] = json!("manager_failed");
                    row["error"] = json!(e.to_string());
                    row["debug_error"] = json!(format!("{e:#?}"));
                }
            }
            row["post_click_observe"] = match manager.execute(id, &BrowserCommand::Observe) {
                Ok(v) => serde_json::to_value(v).unwrap(),
                Err(e) => json!({"error":e.to_string()}),
            };
            row["close"] = match manager.close(id, now()) {
                Ok(v) => serde_json::to_value(v).unwrap(),
                Err(e) => json!({"error":e.to_string()}),
            };
            write(&output.join(format!("{arm}-{kind}.json")), &row);
            cases.push(row);
        }
        drop(manager);
    }
    let requests = server.finish();
    write(
        &output.join("result.json"),
        &json!({"scope":"One fixture-only path representation comparison; no production repair/admission",
        "cases":cases,"http_requests":requests,"manifest_sha256":expected,
        "underlying_adapter_sha256":sha(&original),"python_sha256":sha(&python),"chromium_sha256":sha(&browser),
        "only_intended_behavior_delta":"TEMP/TMP extended prefix versus ordinary DOS spelling for exact same Windows folder; DEBUG+capture identical in both",
        "expected_csv_sha256":Sha256Digest::hash(CSV),"fixture_html_sha256":Sha256Digest::hash(PAGE.as_bytes())}),
    );
}
