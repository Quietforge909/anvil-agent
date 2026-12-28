//! Focused synthetic codec stimulus; the separate real Office call stays intact.
use super::*;
use std::os::windows::process::CommandExt;
pub(super) fn run() {
    let (fixture, case) = prepare_scoped_fixture();
    let runtime = case.join("synthetic-mcp-runtime");
    private(&runtime);
    let source = runtime.join("tiny.cs");
    fs::write(&source,r#"using System;using System.IO;using System.Runtime.InteropServices;using System.Collections.Generic;using System.Web.Script.Serialization;
class TinyMcp {[DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool RemoveDirectoryW(string p);static void Main(){Console.InputEncoding=new System.Text.UTF8Encoding(false);Console.OutputEncoding=new System.Text.UTF8Encoding(false);var j=new JavaScriptSerializer();var chunk=new string('d',1024);for(int i=0;i<2048;i++)Console.Error.Write(chunk);Console.Error.Flush();string line;while((line=Console.ReadLine())!=null){var r=j.Deserialize<Dictionary<string,object>>(line);if(!r.ContainsKey("id"))continue;var method=(string)r["method"];object result;if(method=="initialize"){var p=(Dictionary<string,object>)r["params"];result=new{protocolVersion=p["protocolVersion"],capabilities=new{tools=new{}},serverInfo=new{name="synthetic-stream-parity",version="1"}};}else if(method=="tools/list"){result=new{tools=new[]{new{name="echo",description="Synthetic stream budget stimulus only",inputSchema=new{type="object",properties=new{delete_scratch=new{type="boolean"}},additionalProperties=false}}}};}else if(method=="tools/call"){var parameters=(Dictionary<string,object>)r["params"];var args=(Dictionary<string,object>)parameters["arguments"];bool remove=args.ContainsKey("delete_scratch")&&(bool)args["delete_scratch"];string text="ALIVE:"+new string('x',2048);if(remove){string scratch=Environment.GetEnvironmentVariable("LOCAL_AI_SCOPED_TEMP");if(!RemoveDirectoryW(scratch))throw new IOException("Exact scratch deletion failed: "+Marshal.GetLastWin32Error());text="DELETED:"+scratch;}result=new{content=new[]{new{type="text",text=text}},isError=false};}else result=new{};Console.WriteLine(j.Serialize(new{jsonrpc="2.0",id=r["id"],result=result}));Console.Out.Flush();}}}"#).unwrap();
    let executable = local_ai_host::shell_path(&runtime)
        .unwrap()
        .join("tiny.exe");
    let compiler = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
        .join("Microsoft.NET/Framework64/v4.0.30319/csc.exe");
    let compiled = std::process::Command::new(compiler)
        .args(["/nologo", "/target:exe", "/r:System.Web.Extensions.dll"])
        .arg(format!("/out:{}", executable.display()))
        .arg(local_ai_host::shell_path(&source).unwrap())
        .creation_flags(0x08000000)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stdout)
    );
    let executable = executable.canonicalize().unwrap();
    let before = fs::read(&fixture.manifest_path).unwrap();
    save(
        &case.join("full-office-manifest-before-synthetic-stimulus.json"),
        &serde_json::from_slice::<Value>(&before).unwrap(),
    );
    let mut manifest: Value = serde_json::from_slice(&before).unwrap();
    manifest["tools"]["mcp_process"]["programs"]["tiny_stream_fixture"] = json!({"name":"tiny-stream-fixture","path":executable,"sha256":Sha256Digest::hash(&fs::read(&executable).unwrap())});
    manifest["tools"]["mcp_process"]["runtime_trees"]
        .as_array_mut()
        .unwrap()
        .push(json!(
            measure_runtime_tree(
                &runtime.canonicalize().unwrap(),
                RuntimeTreeLimits::default()
            )
            .unwrap()
        ));
    let system = local_ai_host::windows_text::system_directory().unwrap();
    manifest["tools"]["mcp_process"]["fixed_environment"]["PATH"] =
        json!(local_ai_host::shell_path(&system).unwrap());
    manifest["tools"]["mcp_process"]["fixed_environment"]["COMSPEC"] =
        json!(local_ai_host::shell_path(&system.join("cmd.exe")).unwrap());
    manifest["tools"]["mcp_documents"]["process"]["program"] = json!("tiny_stream_fixture");
    manifest["tools"]["mcp_documents"]["process"]["arguments"] = json!([]);
    manifest["tools"]["mcp_documents"]["maximum_result_bytes"] = json!(4096);
    save(&fixture.manifest_path, &manifest);
    save(
        &case.join("synthetic-stream-stimulus-profile.json"),
        &json!({"scope":"focused persistent MCP codec/diagnostic budget component only; this synthetic server does not replace or qualify the separately exercised full Office platform","previous_complete_manifest_sha256":Sha256Digest::hash(&before),"stimulus_manifest_sha256":Sha256Digest::hash(&fs::read(&fixture.manifest_path).unwrap()),"source_sha256":Sha256Digest::hash(&fs::read(&source).unwrap()),"stderr_bytes":2*1024*1024,"stderr_retention_budget":1024*1024,"per_frame_bytes":4096,"total_output_lifetime_cap":0}),
    );
    let chat = fixture.open_access(true, OwnerAccessMode::Limited);
    let profiles = build(&fixture, &chat);
    let launcher = profiles
        .scoped_helper_launcher(&chat.platform, &chat.context)
        .unwrap();
    let service = launcher.runtime_service().unwrap().clone();
    let scratch = chat.context.paths().root().join("mcp-scratch");
    private(&scratch);
    let process = profiles.tools.mcp_process.clone();
    let runner = WindowsMcpProcessRunner::new(process.clone())
        .unwrap()
        .with_scoped_launcher(
            launcher,
            service,
            process.runtime_trees.clone(),
            scratch.clone(),
            Arc::new(chat.platform.evidence().clone()),
        );
    let client =
        NativeMcpStdioClient::start(&runner, profiles.tools.mcp_documents.clone()).unwrap();
    let echo = client
        .tools()
        .iter()
        .find(|tool| tool.source_name == "echo")
        .unwrap()
        .catalog_name
        .clone();
    let mut bytes = 0;
    for _ in 0..20 {
        let result = client.call(&echo, &json!({})).unwrap();
        assert!(!result.is_error);
        let text = result.content[0]["text"].as_str().unwrap();
        assert!(text.starts_with("ALIVE:"));
        bytes += text.len();
    }
    assert!(bytes > 4096);
    let pid = client.process_id();
    let programs = profiles
        .tools
        .process_immediate
        .state_root
        .join("scoped-programs");
    let retained = fs::read_dir(&programs)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            fs::read(path.join("proxy-ready.json"))
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                .is_some_and(|ready| ready["program_pid"] == pid)
        })
        .expect("Actual owned program readiness receipt");
    let intent: Value =
        serde_json::from_slice(&fs::read(retained.join("intent.json")).unwrap()).unwrap();
    let exact_scratch = PathBuf::from(
        intent["invocation"]["request"]["directories"]
            .as_array()
            .unwrap()
            .iter()
            .find(|scope| scope["binding"]["resource_name"] == "mcp-scratch")
            .unwrap()["root"]
            .as_str()
            .unwrap(),
    );
    assert_eq!(
        exact_scratch.parent(),
        Some(scratch.canonicalize().unwrap().as_path())
    );
    assert!(exact_scratch.is_dir());
    let deleted = client.call(&echo, &json!({"delete_scratch":true})).unwrap();
    assert!(!deleted.is_error, "{deleted:?}");
    assert!(
        deleted.content[0]["text"]
            .as_str()
            .unwrap()
            .starts_with("DELETED:")
    );
    // The real custodian holds this object's delete-share identity until close.
    // Path existence can remain true while Windows marks it DeletePending.
    client.shutdown().unwrap();
    assert!(
        !exact_scratch.exists(),
        "Deleted scratch retained after exact shutdown"
    );
    let cleanup: Value =
        serde_json::from_slice(&fs::read(retained.join("cleanup.json")).unwrap()).unwrap();
    assert_eq!(cleanup["program_pid"], pid);
    assert_eq!(cleanup["exact_job_active_processes"], 0);
    assert_eq!(cleanup["grants_revoked"], true);
    assert_eq!(cleanup["container_released"], true);
    save(
        &case.join("synthetic-stream-stimulus-result.json"),
        &json!({"passed":true,"scope":"actual AppContainer/raw-stdio persistent MCP component using synthetic tiny server, actual Core lease and opaque production launcher; no Office/model admission claim","program_pid":pid,"valid_call_count":20,"valid_content_bytes":bytes,"stderr_emitted_bytes":2*1024*1024,"diagnostic_retention_budget":1024*1024,"explicit_shutdown_settled":true,"exact_scratch_deleted":exact_scratch,"cleanup":cleanup}),
    );
}
