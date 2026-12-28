//! Real native Core/foreground lease plus the complete retained runtime base.
//! Direct component request IDs below are synthetic; this does not substitute
//! for a normal model/tool settlement or practical-model qualification.
use super::*;
#[path = "native_mcp_stream_stimulus.rs"]
mod stream_stimulus;
#[path = "native_full_office_helper.rs"]
mod full_host;
use local_ai_research::PdfTextExtractor;
use local_ai_tools::process::{
    measure_runtime_tree, native_windows::WindowsProcessManager, NativeMcpStdioClient,
    PinnedRuntimeTree, RuntimeTreeLimits, WindowsMcpProcessRunner, WindowsProcessRequest,
    WindowsShell,
};
use local_ai_tools::WindowsPdfTextExtractor;

fn artifact(name: &str, variable: &str) -> Value {
    let path = PathBuf::from(
        std::env::var_os(variable)
            .unwrap_or_else(|| panic!("Explicit immutable current artifact required: {variable}")),
    )
    .canonicalize()
    .unwrap();
    json!({"name":name,"sha256":Sha256Digest::hash(&fs::read(&path).unwrap()),"path":path})
}
pub(super) fn prepare_scoped_fixture() -> (Arc<Fixture>, PathBuf) {
    let evidence = PathBuf::from(std::env::var_os("LOCAL_AI_NATIVE_VALIDATION_ROOT").unwrap());
    let source_case = evidence.join(format!("scoped-helper-source-{}", uuid::Uuid::new_v4()));
    private(&source_case);
    let input = PathBuf::from(
        std::env::var_os("LOCAL_AI_NATIVE_RUNTIME_MANIFEST")
            .expect("explicit complete original manifest"),
    );
    let input_bytes = fs::read(&input).unwrap();
    let mut source_manifest: Value = serde_json::from_slice(&input_bytes).unwrap();
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .canonicalize()
        .unwrap();
    let mut cs_refresh = vec![];
    for pin in source_manifest["supporting_evidence"]
        .as_array_mut()
        .unwrap()
    {
        let path = PathBuf::from(pin["path"].as_str().unwrap());
        if path.extension().is_none_or(|extension| extension != "cs") {
            continue;
        }
        let actual = Sha256Digest::hash(&fs::read(&path).unwrap());
        if pin["sha256"] != json!(actual) {
            assert!(path.canonicalize().unwrap().starts_with(&repo),"Only current in-repository CS source pins may advance in this child component manifest");
            cs_refresh.push(
                json!({"path":path,"original_sha256":pin["sha256"],"current_source_sha256":actual}),
            );
            pin["sha256"] = json!(actual);
        }
    }
    let child_input = source_case.join("complete-source-manifest.json");
    save(&child_input, &source_manifest);
    save(
        &source_case.join("cs-source-refresh-provenance.json"),
        &json!({"original_manifest":input,"original_manifest_sha256":Sha256Digest::hash(&input_bytes),"child_manifest_sha256":Sha256Digest::hash(&fs::read(&child_input).unwrap()),"changed_current_source_pins":cs_refresh,"scope":"explicit current in-repository CS source pins only; original main manifest and binary/runtime payload pins retained until explicit scoped fixture adaptation"}),
    );
    let (fixture, case) = prepare_fixture_from_manifest(&child_input);
    let original = fs::read(&fixture.manifest_path).unwrap();
    let mut manifest: Value = serde_json::from_slice(&original).unwrap();
    manifest["supported_owner_access"] = json!(["full", "limited"]);
    let worker = artifact("native-worker", "LOCAL_AI_NATIVE_WINDOWS_WORKER");
    let supervisor = artifact("process-supervisor", "LOCAL_AI_NATIVE_SCOPED_SUPERVISOR");
    let grant = artifact("project-access", "LOCAL_AI_NATIVE_PROJECT_ACCESS_ADAPTER");
    let proxy = artifact("scoped-program", "LOCAL_AI_NATIVE_SCOPED_PROGRAM");
    for field in ["process_immediate", "process_durable"] {
        manifest["tools"][field]["worker"] = worker.clone();
        manifest["tools"][field]["supervisor"] = supervisor.clone();
        manifest["tools"][field]["project_access"] = json!({"adapter":grant,"scoped_program":proxy,"state_root":case.join("bound-by-native-runtime")});
    }
    // These are the existing accepted LibreOffice and Poppler payloads, with
    // an explicit narrow adapter source tree. Never infer a repository grant.
    let python = PathBuf::from(
        manifest["tools"]["mcp_process"]["programs"]["libreoffice"]["path"]
            .as_str()
            .unwrap(),
    );
    let lo = python
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .canonicalize()
        .unwrap();
    let adapter = PathBuf::from(
        manifest["tools"]["mcp_documents"]["process"]["arguments"][0]
            .as_str()
            .unwrap(),
    )
    .canonicalize()
    .unwrap();
    let adapter_pin = manifest["supporting_evidence"]
        .as_array()
        .unwrap()
        .iter()
        .find(|pin| {
            PathBuf::from(pin["path"].as_str().unwrap())
                .canonicalize()
                .is_ok_and(|path| path == adapter)
        })
        .expect("Actual document adapter source must already be retained");
    assert_eq!(
        adapter_pin["sha256"],
        json!(Sha256Digest::hash(&fs::read(&adapter).unwrap()))
    );
    let poppler: PinnedRuntimeTree =
        serde_json::from_value(manifest["research"]["pdf"]["runtime_tree"].clone()).unwrap();
    let trees = vec![
        measure_runtime_tree(&lo, RuntimeTreeLimits::default()).unwrap(),
        measure_runtime_tree(
            &adapter.parent().unwrap().canonicalize().unwrap(),
            RuntimeTreeLimits::default(),
        )
        .unwrap(),
        poppler,
    ];
    manifest["tools"]["mcp_process"]["runtime_trees"] = json!(trees);
    manifest["tools"]["mcp_process"]["fixed_environment"]["PYTHONDONTWRITEBYTECODE"] = json!("1");
    // A short ordinary process field must not become persistent MCP lifetime.
    manifest["tools"]["mcp_documents"]["process"]["timeout_ms"] = json!(10);
    save(&fixture.manifest_path, &manifest);
    save(
        &case.join("scoped-helper-explicit-adaptation.json"),
        &json!({"scope":"complete current native runtime; explicit Limited-mode resource and CPU component transport adaptation, not original full-only model qualification","original_manifest_sha256":Sha256Digest::hash(&original),"current_manifest_sha256":Sha256Digest::hash(&fs::read(&fixture.manifest_path).unwrap()),"worker":worker,"supervisor":supervisor,"grant":grant,"proxy":proxy,"mcp_runtime_trees":trees,"declared_mcp_process_timeout_ms":10,"owned_mcp_lifetime":"until explicit close","direct_component_attempt_ids":"synthetic; task and foreground lease are actual Core"}),
    );
    (fixture, case)
}
fn tiny_pdf() -> Vec<u8> {
    let stream = "BT /F1 12 Tf 72 720 Td (NATIVE_SCOPED_PDF_REAL_TOKEN) Tj ET\n";
    let objects=["<< /Type /Catalog /Pages 2 0 R >>".to_owned(),"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".into(),"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>".into(),"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".into(),format!("<< /Length {} >>\nstream\n{}endstream",stream.len(),stream)];
    let mut bytes = b"%PDF-1.4\n".to_vec();
    let mut offsets = vec![];
    for (index, object) in objects.iter().enumerate() {
        offsets.push(bytes.len());
        bytes.extend(format!("{} 0 obj\n{}\nendobj\n", index + 1, object).as_bytes());
    }
    let xref = bytes.len();
    bytes.extend(b"xref\n0 6\n0000000000 65535 f \n");
    for offset in offsets {
        bytes.extend(format!("{offset:010} 00000 n \n").as_bytes());
    }
    bytes.extend(
        format!("trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n").as_bytes(),
    );
    bytes
}
fn build<'a>(fixture: &Fixture, chat: &'a NativeChatSession) -> NativeRuntimeProfiles {
    build_for_access(fixture, chat, OwnerAccessMode::Limited)
}
fn build_for_access(fixture: &Fixture, chat: &NativeChatSession, access: OwnerAccessMode) -> NativeRuntimeProfiles {
    NativeRuntimeManifest::load(&fixture.manifest_path, chat.platform.evidence())
        .unwrap()
        .build(
            NativeRuntimeProfileRequest {
                context: &chat.context,
                owner_access: access,
                model_session_id: SessionId::from_uuid(fixture.chat.conversation_id.as_uuid()),
                selected_profile: &fixture.selected,
                behavior_profile: &fixture.behavior,
                assembled_at_ms: now(),
                project_observed_at: ISO,
            },
            chat.platform.evidence(),
        )
        .unwrap()
}
fn independent_docx_check(profiles: &NativeRuntimeProfiles, source: &Path) -> Value {
    let manager = WindowsProcessManager::new(profiles.tools.process_immediate.clone()).unwrap();
    let attempt = ActionAttemptId::new();
    let command="Add-Type -AssemblyName System.IO.Compression.FileSystem;$z=[IO.Compression.ZipFile]::OpenRead('limited-native.docx');try{$e=$z.GetEntry('word/document.xml');if(-not $e){throw 'DOCX content missing'};$r=[IO.StreamReader]::new($e.Open());try{$v=$r.ReadToEnd();if(-not $v.Contains('INDEPENDENT_NATIVE_DOCX_MARKER')){throw 'DOCX marker missing'};'INDEPENDENT_DOCX_OK'}finally{$r.Dispose()}}finally{$z.Dispose()}";
    manager
        .start(
            attempt,
            1,
            WindowsProcessRequest {
                shell: WindowsShell::Powershell,
                command: command.into(),
                working_directory: ".".into(),
                timeout_ms: 30000,
            },
        )
        .unwrap();
    let start = std::time::Instant::now();
    let output = loop {
        if let Some(output) = manager.observe(attempt).unwrap().output {
            break output;
        }
        assert!(
            start.elapsed() < Duration::from_secs(45),
            "Owned independent verifier did not settle"
        );
        thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(output["exit_code"], 0, "{output}");
    assert!(output["stdout"]["head_text"]
        .as_str()
        .unwrap()
        .contains("INDEPENDENT_DOCX_OK"));
    assert!(source.join("limited-native.docx").is_file());
    output
}
#[test]
#[ignore = "Historical AppContainer PDF/Office compatibility diagnostic; not the production normal-host default, no GPU/model admission"]
fn limited_pdf_and_mcp_use_real_scoped_programs_keep_lifetime_and_restart_authority() {
    let (fixture, case) = prepare_scoped_fixture();
    let chat = fixture.open_access(true, OwnerAccessMode::Limited);
    let profiles = build(&fixture, &chat);
    private(&profiles.research.pdf.scratch_root);
    let launcher = profiles
        .scoped_helper_launcher(&chat.platform, &chat.context)
        .unwrap();
    let service = launcher
        .runtime_service()
        .expect("Actual foreground resource episode")
        .clone();
    let scope = chat.context.session();
    let request = local_ai_tools::scoped_attempt::ScopedAttemptIdentity {
        version: 1,
        action_attempt_id: ActionAttemptId::new(),
        action_id: ActionId::new(),
        task_id: scope.task_id,
        workbench_id: scope.workbench_id,
        tool: "research.pdf.synthetic-component-request".into(),
        arguments_sha256: Sha256Digest::hash(b"explicit synthetic direct PDF component request"),
    };
    let pdf = WindowsPdfTextExtractor::new(profiles.research.pdf.clone(), chat.platform.evidence())
        .unwrap()
        .with_scoped_launcher(launcher.clone());
    let text = {
        let _identity = local_ai_tools::scoped_attempt::enter(request.clone()).unwrap();
        pdf.extract_text(&tiny_pdf()).unwrap()
    };
    assert!(text.text.contains("NATIVE_SCOPED_PDF_REAL_TOKEN"));
    let pdf_receipt = pdf.last_execution_receipt_sha256().unwrap().unwrap();
    chat.platform.evidence().verify(pdf_receipt).unwrap();
    let scratch = chat.context.paths().root().join("mcp-scratch");
    private(&scratch);
    let process = profiles.tools.mcp_process.clone();
    let runner = WindowsMcpProcessRunner::new(process.clone())
        .unwrap()
        .with_scoped_launcher(
            launcher.clone(),
            service,
            process.runtime_trees.clone(),
            scratch,
            Arc::new(chat.platform.evidence().clone()),
        );
    let protocol = profiles.tools.mcp_documents.clone();
    assert_eq!(protocol.process.timeout_ms, 10);
    let client = NativeMcpStdioClient::start(&runner, protocol.clone()).unwrap();
    let first_pid = client.process_id();
    let first_configuration = client.configuration_sha256();
    thread::sleep(Duration::from_millis(350));
    let create = client
        .tools()
        .iter()
        .find(|tool| tool.source_name == "document.create")
        .unwrap()
        .catalog_name
        .clone();
    let created=client.call(&create,&json!({"spec_version":1,"output_path":"limited-native.docx","expected_sha256":null,"format":"docx","document_title":"Scoped native component","theme":{"title":"#FFAA55","heading":"#AABBCC","body":"#111111","font_family":"Liberation Sans"},"sections":[{"heading":"Actual Limited helper","paragraphs":["INDEPENDENT_NATIVE_DOCX_MARKER"],"bullets":[]}]})).unwrap();
    assert!(!created.is_error, "{created:?}");
    let bytes = fs::read(fixture.source.join("limited-native.docx")).unwrap();
    assert!(bytes.starts_with(b"PK"));
    let reopened = client.native_process_runner().unwrap();
    client.shutdown().unwrap();
    let restarted = NativeMcpStdioClient::start(&reopened, protocol).unwrap();
    assert_eq!(restarted.configuration_sha256(), first_configuration);
    assert!(restarted.process_id() > 0);
    assert!(restarted
        .tools()
        .iter()
        .any(|tool| tool.source_name == "document.create"));
    let second_pid = restarted.process_id();
    restarted.shutdown().unwrap();
    let independent = independent_docx_check(&profiles, &fixture.source);
    assert_eq!(
        fs::read(fixture.source.join("owner.txt")).unwrap(),
        b"owner bytes remain\n"
    );
    for tree in &profiles.tools.mcp_process.runtime_trees {
        local_ai_tools::process::verify_runtime_tree(tree).unwrap();
    }
    save(
        &case.join("native-scoped-helper-result.json"),
        &json!({"passed":true,"scope":"actual native PDF and MCP/LibreOffice helpers using complete runtime snapshot and actual Core/foreground lease; direct PDF component identity synthetic; not a model/GPU or full foreground tool-settlement admission","pdf_request":request,"pdf_text":text.text,"pdf_execution_receipt_sha256":pdf_receipt,"mcp_create":created,"mcp_output_sha256":Sha256Digest::hash(&bytes),"first_program_pid":first_pid,"restarted_program_pid":second_pid,"declared_process_timeout_ms":10,"alive_after_start_ms":350,"independent_docx":independent,"owner_file_preserved":true}),
    );
    stream_stimulus::run();
}
