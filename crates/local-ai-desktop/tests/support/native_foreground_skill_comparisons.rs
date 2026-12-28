//! The existing complete Windows foreground fixture with the concrete comparison
//! executor. Only inference is explicitly scripted; no model-quality claim.
use super::*;
use local_ai_desktop::{
    cumulative_skills::{
        builder::{self, DraftStore},
        workflow::{SkillDraft, WorkflowStage, WorkflowStep, WorkflowTemplate},
    },
    native_inference_recipe::*,
};
use std::collections::BTreeSet;

const SKILL: &str = "native-evaluation-probe";
fn copy_library(source: &Path, target: &Path) {
    private(target);
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        assert!(
            !kind.is_symlink(),
            "The retained fixture catalog must use explicit files"
        );
        let destination = target.join(entry.file_name());
        if kind.is_dir() {
            copy_library(&entry.path(), &destination)
        } else {
            assert!(kind.is_file());
            // A fixture copy gets its own writable private bytes. Preserve the
            // accepted library itself, including its read-only attributes.
            let mut input = fs::File::open(entry.path()).unwrap();
            let mut output = private_fs::create_file(&destination, false).unwrap();
            std::io::copy(&mut input, &mut output).unwrap();
            output.sync_all().unwrap();
        }
    }
}
fn comparison_skill() -> SkillDraft {
    SkillDraft {
        name: SKILL.into(),
        version: "1".into(),
        purpose: "Verify the requested result from current evidence".into(),
        workflow: WorkflowTemplate {
            use_when: "Verify a requested result".into(),
            expected_result: "A concise verified result".into(),
            stages: vec![WorkflowStage {
                name: "Verify".into(),
                steps: vec![WorkflowStep {
                    name: "Inspect".into(),
                    instructions:
                        "Check the current evidence and give the requested verification result."
                            .into(),
                    checklist: vec!["Result checked".into()],
                    tools: vec![],
                    resources: vec![],
                }],
            }],
        },
    }
}
fn strings<'a>(value: &'a Value, out: &mut Vec<&'a str>) {
    match value {
        Value::String(text) => out.push(text),
        Value::Array(values) => {
            for value in values {
                strings(value, out)
            }
        }
        Value::Object(values) => {
            for value in values.values() {
                strings(value, out)
            }
        }
        _ => (),
    }
}
fn response(socket: &mut TcpStream, delta: Value, reason: &str) {
    socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
    let event = json!({"id":"synthetic-native-skill-comparison","model":"fixture-model","system_fingerprint":"fixture-runtime","choices":[{"index":0,"delta":delta,"finish_reason":reason}],"usage":{"prompt_tokens":120,"completion_tokens":12,"total_tokens":132}});
    for bytes in [
        format!("data: {event}\n\n").into_bytes(),
        b"data: [DONE]\n\n".to_vec(),
    ] {
        write!(socket, "{:x}\r\n", bytes.len()).unwrap();
        socket.write_all(&bytes).unwrap();
        socket.write_all(b"\r\n").unwrap();
    }
    socket.write_all(b"0\r\n\r\n").unwrap();
}
struct Loopback {
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}
impl Drop for Loopback {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }
}
pub(super) fn recipe(f: &Fixture, case: &Path, address: std::net::SocketAddr) -> NativeSupportingEvidence {
    let profile = profile(case);
    let readiness = case.join("comparison-synthetic-readiness.json");
    let runtime = case.join("comparison-synthetic-runtime.json");
    save(
        &readiness,
        &json!({"scope":"synthetic loopback readiness; no real model/GPU"}),
    );
    save(
        &runtime,
        &json!({"scope":"synthetic inference transport only; complete installed Windows tool runtime"}),
    );
    let pin = |path: &Path| NativeSupportingEvidence {
        path: path.into(),
        sha256: Sha256Digest::hash(&fs::read(path).unwrap()),
    };
    let python = PathBuf::from(std::env::var_os("LOCAL_AI_TEST_PROJECTION_PYTHON").unwrap())
        .canonicalize()
        .unwrap();
    let document = NativeInferenceRecipe {
        version: 1,
        selected_profile: f.selected.clone(),
        behavior_profile: f.behavior.clone(),
        schema_mode: SchemaMode::Requested,
        connector_address: address,
        attachment: LlamaCppAttachedBinding {
            version: 1,
            identity: profile.identity.clone(),
            context_size: profile.context_size,
            system_fingerprint: profile.expected_system_fingerprint.clone(),
            runtime_generation: "synthetic-comparison-full-foreground".into(),
            readiness_evidence_sha256: pin(&readiness).sha256,
            runtime_evidence_sha256: pin(&runtime).sha256,
            inference_host_process_id: None,
        },
        readiness_source: pin(&readiness),
        runtime_source: pin(&runtime),
        profile,
        adapter: NativeInferenceSwitches {
            stable_platform_prefix: true,
            historical_tool_recovery: true,
            owner_tool_recovery: true,
            exact_token_cache_enabled: true,
            image_input_enabled: false,
            diagnostic_prompt_cache: Some(true),
            stream_maximum_bytes: 16 * 1024 * 1024,
            projection: NativeProjectionRecipe {
                python_sha256: Sha256Digest::hash(&fs::read(&python).unwrap()),
                python_executable: python,
                timeout_ms: 10000,
                maximum_input_bytes: 16 * 1024 * 1024,
                maximum_output_bytes: 16 * 1024 * 1024,
            },
            protocol: LlamaCppTurnProtocol::LlamaCppOpenAiV1,
            llama_cpp_slot: Some(0),
        },
        generation: NativeGenerationTemplate {
            checklist_enabled: Some(false),
            reserved_output_tokens: 4096,
            reasoning_effort: ReasoningEffort::High,
            reasoning_profile: CumulativeAgentReasoningProfile::Auto,
            max_reasoning_tokens: None,
            planning_max_reasoning_tokens: None,
            action_max_reasoning_tokens: None,
            sampling: SamplingParameters::greedy(),
            maximum_queue_wait_ms: 30000,
            maximum_runtime_ms: 30000,
            step: CumulativeLocalAgentStepPolicy {
                expected_completion_text: "DONE".into(),
                remaining_attempts: u64::MAX,
                nested_research_queue_wait_ms: 30000,
                nested_research_maximum_runtime_ms: 30000,
                required_tool_call: None,
                checklist_max_reasoning: false,
                checklist_reasoning_effort: None,
                completion_trigger: CumulativeAgentCompletionTrigger::ExplicitTextOnly,
                action_meta_protocol:
                    local_ai_desktop::cumulative_action_meta::CumulativeActionMetaProtocol::Combined,
            },
        },
    };
    let path = case.join("comparison-synthetic-recipe.json");
    save(&path, &document);
    pin(&path)
}

#[test]
#[ignore = "actual complete installed Windows runtime; scripted loopback inference and real native comparison executor"]
fn native_http_skill_comparison_runs_eight_isolated_arms_and_resumes_source() {
    let (fixture, case) = prepare_fixture();
    let original_library =
        PathBuf::from(std::env::var_os("LOCAL_AI_NATIVE_SKILL_LIBRARY").unwrap())
            .canonicalize()
            .unwrap();
    let library = case.join("comparison-complete-skill-library");
    copy_library(&original_library, &library);
    builder::write_catalog(&library, &comparison_skill()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let traffic = Arc::new(Mutex::new(vec![]));
    let calls = Arc::new(Mutex::new(BTreeMap::<(usize, String), usize>::new()));
    let mut server = Loopback {
        stop: stop.clone(),
        thread: Some({
            let traffic = traffic.clone();
            let calls = calls.clone();
            thread::spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut socket, _)) => {
                            socket
                                .set_read_timeout(Some(Duration::from_secs(15)))
                                .unwrap();
                            let (head, raw) = request_bytes(&mut socket);
                            let path = head.lines().next().unwrap();
                            let body = if raw.is_empty() {
                                Value::Null
                            } else {
                                serde_json::from_slice::<Value>(&raw).unwrap()
                            };
                            if path.contains("/input_tokens ") {
                                reply(&mut socket, json!({"input_tokens":120}));
                            } else if path.starts_with("POST /v1/chat/completions ") {
                                assert!(!body["tools"].as_array().unwrap().is_empty());
                                let mut text = vec![];
                                strings(&body["messages"], &mut text);
                                let marker =
                                    format!("Load the skill \"{SKILL}\" at exact version \"");
                                let selection = text.iter().find_map(|text| {
                                    text.split_once(&marker)
                                        .map(|(_, tail)| tail.split('"').next().unwrap().to_owned())
                                });
                                if let Some(version) = selection {
                                    let case = (0..4)
                                        .find(|index| {
                                            text.iter()
                                                .any(|t| t.contains(&format!("PROBE_CASE_{index}")))
                                        })
                                        .unwrap();
                                    assert!(
                                        !body.to_string().contains("PAIR_OK_"),
                                        "Held-out expected answers must not enter any model prompt"
                                    );
                                    let turn = {
                                        let mut calls = calls.lock().unwrap();
                                        let count =
                                            calls.entry((case, version.clone())).or_default();
                                        *count += 1;
                                        *count
                                    };
                                    traffic.lock().unwrap().push(json!({"case":case,"version":version,"turn":turn,"request_sha256":Sha256Digest::hash(&raw)}));
                                    if turn == 1 {
                                        let args = json!({"operation":"load","name":SKILL,"version":version});
                                        response(
                                            &mut socket,
                                            json!({"tool_calls":[{"index":0,"id":format!("probe-{case}"),"type":"function","function":{"name":"skill","arguments":args.to_string()}}]}),
                                            "tool_calls",
                                        );
                                    } else {
                                        assert_eq!(
                                            turn, 2,
                                            "No repeated synthetic model turn after settled comparison work"
                                        );
                                        response(
                                            &mut socket,
                                            json!({"content":format!("PAIR_OK_{case}")}),
                                            "stop",
                                        );
                                    }
                                } else {
                                    traffic.lock().unwrap().push(json!({"source_turn":true,"request_sha256":Sha256Digest::hash(&raw)}));
                                    response(
                                        &mut socket,
                                        json!({"content":"Source ready."}),
                                        "stop",
                                    );
                                }
                            } else if path.starts_with("DELETE /v1/stream?") {
                                socket
                                    .write_all(
                                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
                                    )
                                    .unwrap();
                            } else if path.starts_with("GET /slots?") {
                                reply(&mut socket, json!([]));
                            } else {
                                panic!("Unexpected fixture route {path}")
                            }
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10))
                        }
                        Err(error) => panic!("{error}"),
                    }
                }
            })
        }),
    };
    let recipe = recipe(&fixture, &case, address);
    let mut service =
        HttpWorkerService::start_selected(&fixture, &case, &recipe, Some(&library), true);
    let submitted=service.call("POST","/api/messages",&json!({"chat_id":fixture.chat.id,"id":fixture.first.request_id,"text":fixture.first.text,"create_goal":false,"agent_id":"D1"}));
    assert_eq!(submitted.0, 200, "{submitted:?}");
    // This opens the complete installed Windows runtime for each independent
    // arm. It is a bounded component test, not a model stress-run time limit.
    let deadline = std::time::Instant::now() + Duration::from_secs(1800);
    let idle = loop {
        let (status, body) = service.call(
            "GET",
            &format!("/api/chat/{}", fixture.chat.id),
            &Value::Null,
        );
        if status == 409
            && body["native_worker"]["phase"] == "preparing"
            && body["active"] == true
            && body["native_worker"]["error"].is_null()
        {
            assert!(
                std::time::Instant::now() < deadline,
                "Source bootstrap did not finish: {body}"
            );
            thread::sleep(Duration::from_millis(100));
            continue;
        }
        assert_eq!(status, 200, "{body}");
        if body["native_worker"]["phase"] == "waiting_owner" {
            break body;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "Source worker did not settle: {body}"
        );
        thread::sleep(Duration::from_millis(100));
    };
    let task = idle["native_worker"]["task_id"].clone();
    let fork = service.call(
        "POST",
        "/api/skill-drafts/fork",
        &json!({"chat_id":fixture.chat.id,"name":SKILL,"version":"1"}),
    );
    assert_eq!(fork.0, 200, "{fork:?}");
    let revision: Sha256Digest = serde_json::from_value(fork.1["revision"].clone()).unwrap();
    let root = fixture
        .app
        .join("tool-runtime/chats")
        .join(fixture.chat.conversation_id.to_string());
    DraftStore::new(&root.join("skill-drafts"))
        .request_review(SKILL, revision)
        .unwrap();
    let cases=(0..4).map(|index|json!({"prompt":format!("For PROBE_CASE_{index}, provide the verification result."),"expected":format!("PAIR_OK_{index}")})).collect::<Vec<_>>();
    let queued = service.call(
        "POST",
        "/api/skill-drafts/compare",
        &json!({"chat_id":fixture.chat.id,"name":SKILL,"revision":revision,"cases":cases}),
    );
    assert_eq!(queued.0, 202, "{queued:?}");
    save(&case.join("comparison-queued.json"), &queued.1);
    let completed = loop {
        let (status, body) = service.call(
            "GET",
            &format!("/api/chat/{}/skill-drafts?name={SKILL}", fixture.chat.id),
            &Value::Null,
        );
        assert_eq!(status, 200, "{body}");
        let value = &body["comparison"];
        if value["phase"] == "complete" {
            break value.clone();
        }
        if value["phase"] == "needs_attention" {
            save(&case.join("comparison-needs-attention.json"), &body);
            panic!("Concrete comparison needs attention: {value}")
        }
        assert!(
            std::time::Instant::now() < deadline,
            "Concrete comparison did not settle: {value}"
        );
        thread::sleep(Duration::from_millis(150));
    };
    save(&case.join("comparison-completed.json"), &completed);
    save(
        &case.join("comparison-traffic.json"),
        &*traffic.lock().unwrap(),
    );
    assert_eq!(
        completed["result"]["source_resume"]["resumed"], true,
        "{completed}"
    );
    for case in completed["cases"].as_array().unwrap() {
        for arm in ["reference", "candidate"] {
            let observation = &case[arm]["observation"];
            assert!(
                !observation["selected_package_sha256"].is_null(),
                "The actual selected skill package must be independently observed: {case}"
            );
            assert_eq!(observation["tool_argument_errors"], 0, "{case}");
            assert_eq!(observation["answer"], case["expected"], "{case}");
        }
    }
    let actual = calls.lock().unwrap();
    assert_eq!(actual.len(), 8);
    assert!(actual.values().all(|count| *count == 2));
    assert_eq!(
        actual
            .keys()
            .map(|(_, version)| version)
            .collect::<BTreeSet<_>>()
            .len(),
        2
    );
    drop(actual);
    let resumed = loop {
        let (status, body) = service.call(
            "GET",
            &format!("/api/chat/{}", fixture.chat.id),
            &Value::Null,
        );
        assert_eq!(status, 200, "{body}");
        if body["native_worker"]["phase"] == "waiting_owner" {
            break body;
        }
        assert!(body["native_worker"]["error"].is_null(), "{body}");
        assert!(
            std::time::Instant::now() < deadline,
            "Source resume did not settle: {body}"
        );
        thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(resumed["native_worker"]["task_id"], task);
    assert_eq!(resumed["native_worker"]["phase"], "waiting_owner");
    assert_eq!(
        traffic
            .lock()
            .unwrap()
            .iter()
            .filter(|v| v["source_turn"] == true)
            .count(),
        1
    );
    assert_eq!(
        fs::read(fixture.source.join("owner.txt")).unwrap(),
        b"owner bytes remain\n"
    );
    assert!(!fixture.source.join("TASK.md").exists());
    service.exit_join();
    server.stop.store(true, Ordering::Release);
    if let Some(thread) = server.thread.take() {
        thread.join().unwrap();
    }
    println!("retained_native_skill_comparison={}", case.display());
}
