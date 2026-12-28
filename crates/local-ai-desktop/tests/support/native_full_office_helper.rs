//! Explicit owner-authorized Full-host Office diagnosis. The complete native
//! fixture remains connected; this is direct helper evidence, not a model run.
use super::*;
use local_ai_tools::process::WindowsAccessMode;

#[test]
#[ignore = "Owner-authorized real Full-host Office create/render/readback; no AppContainer, GPU or model task"]
fn full_host_office_creates_docx_and_renders_verified_pdf() {
    run_office(OwnerAccessMode::Full);
}

#[test]
#[ignore = "Saved Limited state compatibility: normal-host execution with actual native assembly/create/render/readback, no GPU/model task"]
fn production_saved_limited_state_uses_normal_host_documents() {
    run_office(OwnerAccessMode::Limited);
}

fn run_office(access: OwnerAccessMode) {
    let (fixture, case) = prepare_scoped_fixture();
    // Restore the accepted ordinary protocol field; the Limited test's tiny
    // timeout is a separate lifetime stimulus, not this Full-host comparison.
    let input = PathBuf::from(std::env::var_os("LOCAL_AI_NATIVE_RUNTIME_MANIFEST").unwrap());
    let accepted: Value = serde_json::from_slice(&fs::read(&input).unwrap()).unwrap();
    let mut manifest: Value = serde_json::from_slice(&fs::read(&fixture.manifest_path).unwrap()).unwrap();
    manifest["tools"]["mcp_documents"]["process"]["timeout_ms"] = accepted["tools"]["mcp_documents"]["process"]["timeout_ms"].clone();
    save(&fixture.manifest_path, &manifest);
    save(&case.join("full-office-access-adaptation.json"), &json!({"scope":"Complete native runtime fixture; actual selected chat access with built-in normal-host Office default; existing UNO adapter unchanged","owner_access":access,"scoped_document_launcher":false,"manifest_sha256":Sha256Digest::hash(&fs::read(&fixture.manifest_path).unwrap()),"accepted_manifest":input}));
    let mut chat = fixture.open_access(true, access);
    let profiles = build_for_access(&fixture, &chat, access);
    assert_eq!(profiles.tools.mcp_process.mode, WindowsAccessMode::Full);
    let chat_mode=WindowsAccessMode::Full;
    assert_eq!(profiles.owner_access,access);
    assert_eq!(profiles.tools.process_immediate.mode,chat_mode);
    assert_eq!(profiles.tools.process_durable.mode,chat_mode);
    assert_eq!(profiles.tools.terminal_durable.mode,chat_mode);
    assert_eq!(profiles.tools.workspace_git.mode,chat_mode);
    assert_eq!(profiles.research.pdf.mode,chat_mode);
    save(&case.join("document-helper-mode.json"),&json!({"owner_access":access,"saved_owner_access":access,"execution_mode":chat_mode,"chat_process_mode":chat_mode,"document_helper_mode":profiles.tools.mcp_process.mode,"route":"normal_host","scoped_document_launcher":false}));
    let (pid,created,rendered,docx,pdf,png)=if access==OwnerAccessMode::Limited {
        let root=chat.context.paths().root();
        let drafts=root.join("skill-drafts");private(&drafts);
        let published=fixture.app.join("published-skills");private(&published);
        let aliases=fixture.app.join("owner-memory");private(&aliases);
        let library=PathBuf::from(std::env::var_os("LOCAL_AI_NATIVE_SKILL_LIBRARY").expect("exact accepted skill library required for whole-runtime test")).canonicalize().unwrap();
        let skills=SkillRuntimeResources::select(&library,Some(&drafts),Some(&published),true,true).unwrap().with_alias_root(&aliases).unwrap();
        let context=chat.context.clone().with_skill_resources(SkillRuntimeBinding::Selected(Arc::new(skills))).with_session_policy(NativeSessionPolicy::accepted()).with_thinking_policy(NativeThinkingPolicy::inherited());
        let memory=local_ai_desktop::persistent_memory::Store::open_with_short_references(&aliases,true).unwrap();
        let rank=|_:&str,_:&str,_:&[local_ai_desktop::semantic_finder::Document]|->Result<local_ai_desktop::semantic_finder::Ranking,String>{Err("No embedding/model invoked by direct helper component".into())};
        let retained=NativeRuntimeManifest::load(&fixture.manifest_path,chat.platform.evidence()).unwrap();
        local_ai_desktop::native_runtime_runner::with_native_runtime(&mut chat.platform,&retained,NativeRuntimeProfileRequest {context:&context,owner_access:access,model_session_id:SessionId::from_uuid(fixture.chat.conversation_id.as_uuid()),selected_profile:&fixture.selected,behavior_profile:&fixture.behavior,assembled_at_ms:now(),project_observed_at:ISO},PersistentMemoryBinding::Selected {store:&memory,project:"Native document mixed-mode qualification",rank:&rank},SourceDiscoveryBinding::Disabled,CumulativeCredentialVaultOpening::Create(VaultMasterKey::from_bytes([0x72;32])),|runtime,_control| {
            let (runner,protocol)=runtime.mcp_documents_restart_runner().unwrap();
            assert_eq!(runner.profile().mode,WindowsAccessMode::Full);
            assert_eq!(runner.profile().workspace_root,fixture.source);
            save(&case.join("production-document-assembly.json"),&json!({"entry":"with_native_runtime -> platform_windows_runtime::assemble","runtime_profile_evidence_sha256":runtime.runtime_profile_evidence_sha256(),"assembled_mcp_pid":runtime.mcp_documents_process_id(),"actual_document_mode":runner.profile().mode,"project_root":runner.profile().workspace_root,"call_route":"existing retained normalized restart runner; no reconstructed profile or scoped grant"}));
            Ok(exercise_office(&fixture,&case,runner,protocol))
        }).unwrap()
    } else {
        exercise_office(&fixture,&case,WindowsMcpProcessRunner::new(profiles.tools.mcp_process.clone()).unwrap(),profiles.tools.mcp_documents.clone())
    };
    private(&profiles.research.pdf.scratch_root);
    let mut extractor = WindowsPdfTextExtractor::new(profiles.research.pdf.clone(), chat.platform.evidence()).unwrap();
    if profiles.research.pdf.mode==WindowsAccessMode::Limited {
        extractor=extractor.with_scoped_launcher(profiles.scoped_helper_launcher(&chat.platform,&chat.context).unwrap());
    }
    let scope=chat.context.session();
    let identity=local_ai_tools::scoped_attempt::ScopedAttemptIdentity {version:1,action_attempt_id:ActionAttemptId::new(),action_id:ActionId::new(),task_id:scope.task_id,workbench_id:scope.workbench_id,tool:"research.pdf.synthetic-full-office-readback".into(),arguments_sha256:Sha256Digest::hash(&pdf)};
    let _request=local_ai_tools::scoped_attempt::enter(identity).unwrap();
    let extracted = extractor.extract_text(&pdf).unwrap();
    assert!(extracted.text.contains("FULL_NATIVE_DOCX_MARKER"), "{extracted:?}");
    let independent = independent_full_docx(&profiles);
    let command_scope = normal_host_command_probe(&profiles,&case);
    assert_eq!(fs::read(fixture.source.join("owner.txt")).unwrap(), b"owner bytes remain\n");
    for tree in &profiles.tools.mcp_process.runtime_trees {
        local_ai_tools::process::verify_runtime_tree(tree).unwrap();
    }
    save(&case.join("full-office-result.json"), &json!({"passed":true,"scope":"Actual existing native Full-host Office MCP/UNO create+render with complete native runtime fixture; direct helper calls, no model/GPU/fleet qualification","owner_access":access,"saved_owner_access":access,"execution_mode":chat_mode,"chat_process_mode":chat_mode,"document_helper_mode":profiles.tools.mcp_process.mode,"document_route":"normal_host","mcp_pid":pid,"create":created,"render":rendered,"docx_sha256":Sha256Digest::hash(&docx),"pdf_sha256":Sha256Digest::hash(&pdf),"png_sha256":Sha256Digest::hash(&png),"pdf_text":extracted.text,"independent_docx":independent,"normal_host_command_scope":command_scope,"independent_docx_verifier_mode":"full","independent_docx_verifier_role":"owner-side read-only test; not model process.run","owner_file_preserved":true}));
}

fn normal_host_command_probe(profiles:&NativeRuntimeProfiles,case:&Path)->Value {
    assert_eq!(profiles.tools.process_immediate.mode,WindowsAccessMode::Full);
    let manager=WindowsProcessManager::new(profiles.tools.process_immediate.clone()).unwrap();
    let attempt=ActionAttemptId::new();
    manager.start(attempt,1,WindowsProcessRequest {shell:WindowsShell::Powershell,command:"[IO.File]::WriteAllText('..\\normal-host-outside-project.txt','NORMAL_HOST_OUTSIDE_OK');[IO.File]::ReadAllText('..\\normal-host-outside-project.txt')".into(),working_directory:".".into(),timeout_ms:30000}).unwrap();
    let began=std::time::Instant::now();
    loop {
        if let Some(output)=manager.observe(attempt).unwrap().output {
            assert_eq!(output["exit_code"],0,"{output}");
            assert_eq!(fs::read(case.join("normal-host-outside-project.txt")).unwrap(),b"NORMAL_HOST_OUTSIDE_OK");
            save(&case.join("normal-host-command-scope.json"),&json!({"scope":"actual normal-host process from selected disposable project; reads/writes its owned test sibling outside project, no owner data touched","execution_mode":manager.profile().mode,"process":output}));
            return output;
        }
        assert!(began.elapsed()<Duration::from_secs(45),"Normal-host scope probe did not settle");
        thread::sleep(Duration::from_millis(20));
    }
}


fn exercise_office(fixture:&Fixture,case:&Path,runner:WindowsMcpProcessRunner,protocol:local_ai_tools::process::McpStdioProfile)->(u32,local_ai_tools::process::McpCallReceipt,local_ai_tools::process::McpCallReceipt,Vec<u8>,Vec<u8>,Vec<u8>) {
    save(&case.join("full-office-status.json"), &json!({"phase":"starting existing Full MCP","project":fixture.source,"manifest":fixture.manifest_path}));
    // No with_scoped_launcher: this is the existing normal Full-host route.
    let client = NativeMcpStdioClient::start(&runner, protocol).unwrap();
    let pid = client.process_id();
    let create = client.tools().iter().find(|tool| tool.source_name == "document.create").unwrap().catalog_name.clone();
    let render = client.tools().iter().find(|tool| tool.source_name == "artifact.render").unwrap().catalog_name.clone();
    let created = client.call(&create, &json!({"spec_version":1,"output_path":"full-native.docx","expected_sha256":null,"format":"docx","document_title":"Full host Office diagnostic","theme":{"title":"#FFAA55","heading":"#AABBCC","body":"#111111","font_family":"Liberation Sans"},"sections":[{"heading":"Actual Full-host helper","paragraphs":["FULL_NATIVE_DOCX_MARKER"],"bullets":[]}]})).unwrap();
    save(&case.join("full-office-create.json"), &created);
    if created.is_error {
        let closed = client.shutdown();
        save(&case.join("full-office-status.json"), &json!({"phase":"create returned error","pid":pid,"shutdown":format!("{closed:?}"),"project":fixture.source}));
        panic!("Actual Full-host create failed: {created:?}");
    }
    let docx = fs::read(fixture.source.join("full-native.docx")).unwrap();
    assert!(docx.starts_with(b"PK"));
    let rendered = client.call(&render, &json!({"spec_version":1,"input_path":"full-native.docx","format":"docx","expected_sha256":Sha256Digest::hash(&docx),"output_directory":"full-render","expected_page_count":1})).unwrap();
    save(&case.join("full-office-render.json"), &rendered);
    let closed = client.shutdown();
    save(&case.join("full-office-status.json"), &json!({"phase":"MCP closed after render","pid":pid,"shutdown":format!("{closed:?}"),"project":fixture.source}));
    closed.unwrap();
    assert!(!rendered.is_error, "Actual Full-host render failed: {rendered:?}");
    let pdf = fs::read(fixture.source.join("full-render/rendered.pdf")).unwrap();
    assert!(pdf.starts_with(b"%PDF-"));
    let png = fs::read(fixture.source.join("full-render/page-001.png")).unwrap();
    assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
    (pid,created,rendered,docx,pdf,png)
}

fn independent_full_docx(profiles: &NativeRuntimeProfiles) -> Value {
    // Explicit owner-side, read-only test verifier. This local copy is never
    // installed into the chat/tool profiles and is not model process.run.
    let mut verifier=profiles.tools.process_immediate.clone();
    verifier.mode=WindowsAccessMode::Full;
    let manager = WindowsProcessManager::new(verifier).unwrap();
    let attempt = ActionAttemptId::new();
    manager.start(attempt, 1, WindowsProcessRequest {shell:WindowsShell::Powershell,command:"Add-Type -AssemblyName System.IO.Compression.FileSystem;$z=[IO.Compression.ZipFile]::OpenRead('full-native.docx');try{$e=$z.GetEntry('word/document.xml');if(-not $e){throw 'DOCX XML missing'};$r=[IO.StreamReader]::new($e.Open());try{if(-not $r.ReadToEnd().Contains('FULL_NATIVE_DOCX_MARKER')){throw 'DOCX marker missing'};'FULL_DOCX_INDEPENDENT_OK'}finally{$r.Dispose()}}finally{$z.Dispose()}".into(),working_directory:".".into(),timeout_ms:30000}).unwrap();
    let began = std::time::Instant::now();
    loop {
        if let Some(output) = manager.observe(attempt).unwrap().output {
            assert_eq!(output["exit_code"], 0, "{output}");
            assert!(output["stdout"]["head_text"].as_str().unwrap().contains("FULL_DOCX_INDEPENDENT_OK"));
            return output;
        }
        assert!(began.elapsed() < Duration::from_secs(45), "Independent Full DOCX readback did not settle");
        thread::sleep(Duration::from_millis(20));
    }
}
