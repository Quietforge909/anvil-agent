//! Local filesystem + typed loopback component proof, not a real embedding run.
use super::*;
use local_ai_tools::{
    source_discovery::{DenseSourceClient, EMBEDDING_SHA256, SourceDiscoveryBinding},
    vector_connector::VectorClient,
};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::TcpListener,
    sync::{Arc, Mutex},
    thread,
};

fn server(
    count: usize,
    mut respond: impl FnMut(&str, &str, Value) -> Value + Send + 'static,
) -> (std::net::SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let thread = thread::spawn(move || {
        for _ in 0..count {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                header.push(byte[0]);
                assert!(header.len() < 16384);
            }
            let header = String::from_utf8(header).unwrap();
            let route = header
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap();
            let token = header
                .lines()
                .find_map(|line| {
                    line.strip_prefix("Authorization: Bearer ")
                        .or_else(|| line.strip_prefix("authorization: Bearer "))
                })
                .unwrap();
            let length = header
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(|text| text.trim().parse::<usize>().unwrap())
                })
                .unwrap();
            let mut body = vec![0; length];
            stream.read_exact(&mut body).unwrap();
            let response = serde_json::to_vec(&respond(
                route,
                token,
                serde_json::from_slice(&body).unwrap(),
            ))
            .unwrap();
            write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",response.len()).unwrap();
            stream.write_all(&response).unwrap();
        }
    });
    (address, thread)
}
fn binding(address: std::net::SocketAddr, token: &str) -> SourceDiscoveryBinding {
    SourceDiscoveryBinding::Client(DenseSourceClient::new(
        VectorClient::loopback_http(address, token.into()).unwrap(),
    ))
}
fn query(body: &Value, indexed: usize, candidates: Value) -> Value {
    json!({"version":1,"query_sha256":Sha256Digest::hash(body["query"].as_str().unwrap().as_bytes()),"embedding_sha256":EMBEDDING_SHA256,"indexed_sources":indexed,"candidates":candidates})
}
fn proposal(source: &Value) -> Value {
    json!({"reference":source["reference"],"source_sha256":source["sha256"],"start_line":1,"end_line":1,"cosine":0.9})
}
fn search(
    project: &ProjectCatalog,
    evidence: &EvidenceStore,
    binding: SourceDiscoveryBinding,
) -> local_ai_controller::ActionObservation {
    let revision = project
        .current_snapshot()
        .unwrap()
        .unwrap()
        .workspace_revision;
    let tools = tool_catalog();
    let input =
        json!({"query":"airborne navigation","expected_workspace_revision":revision,"limit":8});
    let action_id = ActionId::new();
    let grant = read_grant();
    let attempt = pin(
        &tools,
        PROJECT_SEARCH_TOOL,
        action_id,
        &input,
        grant.clone(),
    );
    ProjectToolExecutor::new(project, evidence, &tools, attempt, OBSERVED_AT)
        .with_source_discovery(binding)
        .execute(&action(action_id, PROJECT_SEARCH_TOOL, input, grant))
        .unwrap()
}
fn project(workspace: &std::path::Path, state: &std::path::Path) -> ProjectCatalog {
    let mut project = ProjectCatalog::open(
        state.join("project.sqlite3"),
        ProjectId::new(),
        workspace,
        ProjectIndexLimits::default(),
        OBSERVED_AT,
    )
    .unwrap();
    project.refresh(OBSERVED_AT).unwrap();
    project
}

#[test]
fn unseen_native_project_intake_is_incremental_and_dense_uses_only_current_hash() {
    let workspace = tempdir().unwrap();
    let state = tempdir().unwrap();
    let path = workspace.path().join("pilot.rs");
    fs::write(&path, "fn quadrotor() {}\n").unwrap();
    let mut project = project(workspace.path(), state.path());
    let evidence = EvidenceStore::open(state.path().join("evidence")).unwrap();
    let ingested = Arc::new(Mutex::new(Vec::new()));
    let records = Arc::clone(&ingested);
    let mut first_source = None;
    let mut queries = 0;
    let (address, worker) = server(6, move |route, _, body| {
        assert!(!body.to_string().contains("project.sqlite3"));
        assert!(body.get("path").is_none());
        if route.ends_with("/ingest") {
            let text = body["text"].as_str().unwrap();
            assert_eq!(body["sha256"], json!(Sha256Digest::hash(text.as_bytes())));
            records.lock().unwrap().push(body["sha256"].clone());
            return json!({"queued":true});
        }
        queries += 1;
        let source = body["sources"][0].clone();
        if first_source.is_none() {
            first_source = Some(source.clone());
        }
        // A stale backend proposal after a real edit must not become a result.
        query(
            &body,
            1,
            json!([proposal(if queries == 3 {
                first_source.as_ref().unwrap()
            } else {
                &source
            })]),
        )
    });
    let selected = binding(address, "first");
    let first = search(&project, &evidence, selected.clone());
    assert_eq!(first.status, ActionStatus::Passed);
    assert_eq!(
        first.output["source_candidates"][0]["reference"],
        "pilot.rs"
    );
    assert_eq!(ingested.lock().unwrap().len(), 1);
    let second = search(&project, &evidence, selected.clone());
    assert_eq!(second.status, ActionStatus::Passed);
    assert_eq!(
        ingested.lock().unwrap().len(),
        1,
        "new executor must reuse queue receipt"
    );
    fs::write(path, "fn quadrotor_updated() {}\n").unwrap();
    project.refresh(OBSERVED_AT).unwrap();
    let changed = search(&project, &evidence, selected.clone());
    assert_eq!(
        changed.output["source_discovery"]["mode"],
        "existing_retrieval_fallback"
    );
    assert_eq!(ingested.lock().unwrap().len(), 2);
    let final_output = search(&project, &evidence, selected);
    assert!(
        final_output.output["source_candidates"]
            .as_array()
            .unwrap()
            .iter()
            .all(|candidate| candidate["source_sha256"] == ingested.lock().unwrap()[1])
    );
    worker.join().unwrap();
}

#[test]
fn credentials_have_separate_intake_namespaces_and_backend_coverage_loss_retries() {
    let workspace = tempdir().unwrap();
    let state = tempdir().unwrap();
    fs::write(workspace.path().join("pilot.rs"), "fn quadrotor() {}\n").unwrap();
    let project = project(workspace.path(), state.path());
    let evidence = EvidenceStore::open(state.path().join("evidence")).unwrap();
    let ingests = Arc::new(Mutex::new(BTreeMap::<String, usize>::new()));
    let records = Arc::clone(&ingests);
    let mut queries = 0;
    let (address, worker) = server(7, move |route, token, body| {
        if route.ends_with("/ingest") {
            *records.lock().unwrap().entry(token.into()).or_default() += 1;
            return json!({"queued":true});
        }
        queries += 1;
        if queries == 3 {
            query(&body, 0, json!([]))
        } else {
            query(&body, 1, json!([proposal(&body["sources"][0])]))
        }
    });
    search(&project, &evidence, binding(address, "first"));
    search(&project, &evidence, binding(address, "rotated"));
    let cold = search(&project, &evidence, binding(address, "rotated"));
    assert_eq!(cold.output["source_discovery"]["indexed_sources"], 0);
    search(&project, &evidence, binding(address, "rotated"));
    worker.join().unwrap();
    let ingests = ingests.lock().unwrap();
    assert_eq!(ingests["first"], 1);
    assert_eq!(ingests["rotated"], 2);
}

#[test]
fn revision_change_during_intake_is_rejected_before_dense_query() {
    let workspace = tempdir().unwrap();
    let state = tempdir().unwrap();
    let path = workspace.path().join("pilot.rs");
    fs::write(&path, "fn original() {}\n").unwrap();
    let project = project(workspace.path(), state.path());
    let evidence = EvidenceStore::open(state.path().join("evidence")).unwrap();
    let (address, worker) = server(1, move |route, _, _| {
        assert!(route.ends_with("/ingest"));
        fs::write(&path, "fn changed_during_intake() {}\n").unwrap();
        json!({"queued":true})
    });
    let result = search(&project, &evidence, binding(address, "first"));
    assert_ne!(result.status, ActionStatus::Passed);
    worker.join().unwrap();
}

#[test]
fn large_project_intake_is_bounded_and_reports_queue_without_claiming_readiness() {
    let workspace = tempdir().unwrap();
    let state = tempdir().unwrap();
    for index in 0..6 {
        fs::write(
            workspace.path().join(format!("pilot{index}.rs")),
            format!("fn quadrotor{index}() {{}}\n"),
        )
        .unwrap();
    }
    let project = project(workspace.path(), state.path());
    let evidence = EvidenceStore::open(state.path().join("evidence")).unwrap();
    let ingests = Arc::new(Mutex::new(0));
    let records = Arc::clone(&ingests);
    let (address, worker) = server(8, move |route, _, body| {
        if route.ends_with("/ingest") {
            *records.lock().unwrap() += 1;
            json!({"queued":true})
        } else {
            query(&body, 0, json!([]))
        }
    });
    let first = search(&project, &evidence, binding(address, "first"));
    assert_eq!(*ingests.lock().unwrap(), 4);
    assert_eq!(first.output["source_discovery"]["indexed_sources"], 0);
    assert!(
        first.output["source_discovery"]["detail"]
            .as_str()
            .unwrap()
            .contains("4 queued, 2 snapshot entries pending")
    );
    search(&project, &evidence, binding(address, "first"));
    assert_eq!(*ingests.lock().unwrap(), 6);
    worker.join().unwrap();
}

#[test]
fn foreign_scope_dense_reply_cannot_introduce_an_unissued_project_path() {
    let workspace = tempdir().unwrap();
    let state = tempdir().unwrap();
    fs::write(workspace.path().join("pilot.rs"), "fn quadrotor() {}\n").unwrap();
    let project = project(workspace.path(), state.path());
    let evidence = EvidenceStore::open(state.path().join("evidence")).unwrap();
    let (address, worker) = server(2, move |route, _, body| {
        if route.ends_with("/ingest") {
            json!({"queued":true})
        } else {
            let mut candidate = proposal(&body["sources"][0]);
            candidate["reference"] = json!("../foreign/private.rs");
            query(&body, 1, json!([candidate]))
        }
    });
    let result = search(&project, &evidence, binding(address, "first"));
    assert_eq!(result.status, ActionStatus::Passed);
    assert_eq!(
        result.output["source_discovery"]["mode"],
        "existing_retrieval_fallback"
    );
    assert!(
        result.output["source_candidates"]
            .as_array()
            .unwrap()
            .iter()
            .all(|candidate| candidate["reference"] != "../foreign/private.rs")
    );
    worker.join().unwrap();
}

#[test]
fn separate_native_projects_do_not_share_intake_progress() {
    let first_root = tempdir().unwrap();
    let first_state = tempdir().unwrap();
    let second_root = tempdir().unwrap();
    let second_state = tempdir().unwrap();
    for root in [first_root.path(), second_root.path()] {
        fs::write(root.join("pilot.rs"), "fn shared_bytes() {}\n").unwrap();
    }
    let first = project(first_root.path(), first_state.path());
    let second = project(second_root.path(), second_state.path());
    let first_evidence = EvidenceStore::open(first_state.path().join("evidence")).unwrap();
    let second_evidence = EvidenceStore::open(second_state.path().join("evidence")).unwrap();
    let ingests = Arc::new(Mutex::new(0));
    let records = Arc::clone(&ingests);
    let (address, worker) = server(4, move |route, _, body| {
        if route.ends_with("/ingest") {
            *records.lock().unwrap() += 1;
            json!({"queued":true})
        } else {
            query(&body, 1, json!([proposal(&body["sources"][0])]))
        }
    });
    assert_eq!(
        search(&first, &first_evidence, binding(address, "same")).status,
        ActionStatus::Passed
    );
    assert_eq!(
        search(&second, &second_evidence, binding(address, "same")).status,
        ActionStatus::Passed
    );
    worker.join().unwrap();
    assert_eq!(*ingests.lock().unwrap(), 2);
}
