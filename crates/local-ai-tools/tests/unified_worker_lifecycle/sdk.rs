//! Shared fixture for exact configured worker artifacts, including external bundles.
use super::*;
use local_ai_tools::{LinuxProcessRunner, ProcessRunRequest};

fn private_loopback_profile(profile: &mut ProcessSandboxProfile) {
    use std::os::unix::fs::MetadataExt as _;
    profile.seccomp_profile = SeccompProfile::ApplicationPrivateLoopbackV1 {
        outer_namespace_inode: fs::metadata("/proc/self/ns/net").unwrap().ino(),
    };
}

#[test]
#[ignore = "requires sandbox and user-systemd; checks SDK private TCP IPC, host separation and egress denial across every worker"]
fn private_loopback_ipc_keeps_host_and_egress_outside_all_worker_paths() {
    let root = tempfile::tempdir().unwrap();
    for name in ["workspace", "job-state", "terminal-state", "evidence"] {
        private_directory(&root.path().join(name));
    }
    let host_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let host_port = host_listener.local_addr().unwrap().port();
    let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
    let helper = PathBuf::from(std::env::var_os("LOCAL_AI_TEST_SANDBOX_HELPER").unwrap());
    let mut profile = process_profile(&root.path().join("workspace"), &helper);
    private_loopback_profile(&mut profile);
    profile.programs.insert("python3".into(), executable("python3", Path::new("/usr/bin/python3")));
    let script = r"import socket,sys,errno,ctypes
libc=ctypes.CDLL(None,use_errno=True);head=ctypes.c_void_p()
assert libc.getifaddrs(ctypes.byref(head))==0,ctypes.get_errno()
libc.freeifaddrs(head)
for flags in [0,socket.SOCK_CLOEXEC,socket.SOCK_NONBLOCK,socket.SOCK_CLOEXEC|socket.SOCK_NONBLOCK]:
 s=socket.socket(socket.AF_NETLINK,socket.SOCK_RAW|flags,0);s.close()
for protocol in [2,9]:
 try:socket.socket(socket.AF_NETLINK,socket.SOCK_RAW,protocol)
 except PermissionError as error:assert error.errno==errno.EPERM
 else:raise AssertionError('unexpected Netlink protocol')
server=socket.socket();server.bind(('127.0.0.1',0));server.listen(1)
client=socket.socket();client.connect(server.getsockname())
peer,_=server.accept();client.sendall(b'ping');assert peer.recv(4)==b'ping'
peer.sendall(b'pong');assert client.recv(4)==b'pong'
client.close();peer.close();server.close()
for address,expected in [(('127.0.0.1',int(sys.argv[1])),errno.ECONNREFUSED),(('192.0.2.1',9),errno.ENETUNREACH)]:
 s=socket.socket();s.settimeout(1);assert s.connect_ex(address)==expected;s.close()
for domain,kind in [(socket.AF_INET,socket.SOCK_DGRAM),(socket.AF_INET6,socket.SOCK_STREAM)]:
 try:socket.socket(domain,kind)
 except PermissionError as error:assert error.errno==errno.EPERM
 else:raise AssertionError('unexpected socket capability')
print('SDK_PRIVATE_LOOPBACK_OK')
";
    let request = ProcessRunRequest { program: "python3".into(),
        arguments: vec!["-c".into(), script.into(), host_port.to_string()],
        working_directory: Some(".".into()), environment: BTreeMap::new(), timeout_ms: 30_000 };
    let mut invalid = profile.clone();
    invalid.seccomp_profile = SeccompProfile::ApplicationPrivateLoopbackV1 { outer_namespace_inode: 0 };
    assert!(LinuxProcessRunner::new(invalid, &evidence).is_err());
    exercise_worker_paths(root.path(), profile, &evidence, request, "SDK_PRIVATE_LOOPBACK_OK");
    drop(host_listener);
}

#[test]
#[ignore = "requires configured installed Vivado, sandbox and user-systemd; verifies real XSim testbench execution rather than a zero exit alone"]
fn installed_xsim_executes_hdl_in_all_worker_paths() {
    let export = PathBuf::from(std::env::var_os("LOCAL_AI_SDK_PROBE_EXPORT_ROOT").unwrap());
    fs::create_dir_all(&export).unwrap();
    let root = tempfile::Builder::new().prefix("xsim-sdk-").tempdir_in(export).unwrap();
    for name in ["workspace", "job-state", "terminal-state", "evidence"] {
        private_directory(&root.path().join(name));
    }
    fs::write(root.path().join("workspace/smoke.sv"),
        "module smoke; initial begin $display(\"SDK_XSIM_EXECUTED\"); $finish; end endmodule\n").unwrap();
    let helper = PathBuf::from(std::env::var_os("LOCAL_AI_TEST_SANDBOX_HELPER").unwrap());
    let runtime = PathBuf::from(std::env::var_os("LOCAL_AI_CUMULATIVE_VIVADO_RUNTIME_ROOT").unwrap());
    let launcher = PathBuf::from(std::env::var_os("LOCAL_AI_CUMULATIVE_VIVADO_EXECUTABLE").unwrap());
    let bin = launcher.parent().unwrap();
    let mut profile = process_profile(&root.path().join("workspace"), &helper);
    private_loopback_profile(&mut profile);
    profile.read_only_roots.extend([runtime.canonicalize().unwrap(), PathBuf::from("/etc/alternatives")]);
    let script = "set -e\n\"$1/xvlog\" -sv smoke.sv\n\"$1/xelab\" smoke -mt off\n\"$1/xsim\" smoke -R\n";
    let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
    exercise_worker_paths(root.path(), profile, &evidence, ProcessRunRequest {
        program: "bash".into(), arguments: vec!["-c".into(), script.into(), "sdk-probe".into(), bin.to_string_lossy().into_owned()],
        working_directory: Some(".".into()), environment: BTreeMap::new(), timeout_ms: 40_000,
    }, "SDK_XSIM_EXECUTED");
    let _ = root.keep();
}

fn configured_worker(key: &str, fallback: &str) -> PathBuf {
    std::env::var_os(key).map_or_else(|| PathBuf::from(fallback), PathBuf::from)
}

#[test]
#[ignore = "requires local sandbox and user-systemd; verifies configured SDK launchers across synchronous, job and PTY paths"]
fn registered_script_keeps_its_name_and_sibling_resources_in_all_worker_paths() {
    let root = tempfile::tempdir().unwrap();
    for name in ["workspace", "job-state", "terminal-state", "evidence"] {
        private_directory(&root.path().join(name));
    }
    // Registered SDK executables are outside the sandbox's writable /tmp.
    let sdk_parent = Path::new(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(sdk_parent).unwrap();
    let sdk = tempfile::Builder::new()
        .prefix("sdk-location-")
        .tempdir_in(sdk_parent)
        .unwrap();
    private_directory(&sdk.path().join("bin"));
    let launcher = sdk.path().join("bin/sdk-launch");
    fs::write(&launcher, "#!/bin/sh\nset -eu\n. \"${0%/*}/runtime.conf\"\nprintf 'SDK_LOCATION=%s VALUE=%s\\n' \"${0##*/}\" \"$SDK_VALUE\"\n").unwrap();
    fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(
        sdk.path().join("bin/runtime.conf"),
        "SDK_VALUE=sibling-resource-found\n",
    )
    .unwrap();
    let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
    let helper = PathBuf::from(std::env::var_os("LOCAL_AI_TEST_SANDBOX_HELPER").unwrap());
    let mut process_profile = process_profile(&root.path().join("workspace"), &helper);
    process_profile
        .programs
        .insert("sdk-launch".into(), executable("sdk-launch", &launcher));
    process_profile
        .read_only_roots
        .push(sdk.path().canonicalize().unwrap());
    let request = ProcessRunRequest {
        program: "sdk-launch".into(),
        arguments: Vec::new(),
        working_directory: Some(".".into()),
        environment: BTreeMap::new(),
        timeout_ms: 30_000,
    };
    let expected = "SDK_LOCATION=sdk-launch VALUE=sibling-resource-found";
    exercise_worker_paths(root.path(), process_profile, &evidence, request, expected);
}

fn exercise_worker_paths(
    root: &Path,
    process_profile: ProcessSandboxProfile,
    evidence: &EvidenceStore,
    request: ProcessRunRequest,
    expected: &str,
) {
    let output = LinuxProcessRunner::new(process_profile.clone(), &evidence)
        .unwrap()
        .run(&request, &mut || false)
        .unwrap();
    assert_eq!(
        output.exit_code,
        Some(0),
        "sync: {}",
        output.stderr.head_text
    );
    assert!(output.stdout.head_text.contains(expected));
    println!("SDK_LOCATION_SYNC=passed");

    let process_worker = configured_worker(
        "LOCAL_AI_TEST_PROCESS_SUPERVISOR",
        env!("CARGO_BIN_EXE_local-ai-process-supervisor"),
    );
    let job_profile = DurableProcessSupervisorProfile {
        version: 1,
        systemd_run: executable("systemd-run", Path::new("/usr/bin/systemd-run")),
        systemctl: executable("systemctl", Path::new("/usr/bin/systemctl")),
        supervisor: executable("process-supervisor", &process_worker),
        state_root: root.join("job-state"),
        evidence_root: root.join("evidence"),
        process_profile: process_profile.clone(),
        control_environment: control_environment(),
        control_timeout_ms: 5000,
        stop_timeout_ms: 1000,
        supervisor_startup_timeout_ms: 5000,
        maximum_outer_runtime_ms: 60_000,
    };
    let manager = LinuxDurableProcessManager::new(job_profile).unwrap();
    let catalog = catalogue(durable_process_job_tool_registrations(&identity(), &manager).unwrap());
    let mut cleanup = UnitCleanup(Vec::new());
    let mut output = job(
        &manager,
        &evidence,
        &catalog,
        &mut cleanup,
        json!({"action":"start","name":"sdk-job","process":request,"wait_ms":1000}),
    );
    let job_deadline = std::time::Instant::now() + Duration::from_millis(request.timeout_ms + 5000);
    while std::time::Instant::now() < job_deadline {
        if output["results"][0]["receipt"]["result"].is_object() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
        output = job(
            &manager,
            &evidence,
            &catalog,
            &mut cleanup,
            json!({"action":"use","target":"sdk-job"}),
        );
    }
    let result = &output["results"][0]["receipt"]["result"]["outcome"]["value"];
    assert_eq!(
        result["exit_code"],
        0,
        "job with {}: {output}",
        process_worker.display()
    );
    assert!(
        result["stdout"]["head_text"]
            .as_str()
            .unwrap()
            .contains(expected)
    );
    println!("SDK_LOCATION_JOB=passed");

    let terminal_worker = configured_worker(
        "LOCAL_AI_TEST_TERMINAL_SUPERVISOR",
        env!("CARGO_BIN_EXE_local-ai-terminal-supervisor"),
    );
    let terminal_profile = DurableTerminalSupervisorProfile {
        version: 1,
        systemd_run: executable("systemd-run", Path::new("/usr/bin/systemd-run")),
        systemctl: executable("systemctl", Path::new("/usr/bin/systemctl")),
        supervisor: executable("terminal-supervisor", &terminal_worker),
        state_root: root.join("terminal-state"),
        evidence_root: root.join("evidence"),
        process_profile,
        control_environment: control_environment(),
        control_timeout_ms: 5000,
        stop_timeout_ms: 1000,
        maximum_outer_runtime_ms: 60_000,
        maximum_input_bytes: 65_536,
    };
    let manager = LinuxDurableTerminalManager::new(terminal_profile).unwrap();
    let catalog = catalogue(durable_terminal_tool_registrations(&identity(), &manager).unwrap());
    let mut output = term(
        &manager,
        &evidence,
        &catalog,
        &mut cleanup,
        json!({"action":"start","name":"sdk-terminal","process":request,"wait_ms":1000}),
    );
    let terminal_deadline =
        std::time::Instant::now() + Duration::from_millis(request.timeout_ms + 5000);
    while std::time::Instant::now() < terminal_deadline {
        if output["results"][0]["receipt"]["result"].is_object() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
        output = term(
            &manager,
            &evidence,
            &catalog,
            &mut cleanup,
            json!({"action":"use","target":"sdk-terminal"}),
        );
    }
    let result = &output["results"][0]["receipt"]["result"]["outcome"]["value"];
    assert_eq!(
        result["exit_code"],
        0,
        "PTY with {}: {output}",
        terminal_worker.display()
    );
    assert!(output.to_string().contains(expected));
    println!("SDK_LOCATION_PTY=passed");
}

#[test]
#[ignore = "requires configured installed Vivado, sandbox and user-systemd; queries the installed target through all configured workers"]
fn installed_vivado_resolves_part_in_all_worker_paths() {
    let export = std::env::var_os("LOCAL_AI_SDK_PROBE_EXPORT_ROOT").map(PathBuf::from);
    let root = if let Some(parent) = &export {
        fs::create_dir_all(parent).unwrap();
        tempfile::Builder::new()
            .prefix("vivado-sdk-")
            .tempdir_in(parent)
            .unwrap()
    } else {
        tempfile::tempdir().unwrap()
    };
    for name in ["workspace", "job-state", "terminal-state", "evidence"] {
        private_directory(&root.path().join(name));
    }
    let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
    let helper = PathBuf::from(std::env::var_os("LOCAL_AI_TEST_SANDBOX_HELPER").unwrap());
    let launcher =
        PathBuf::from(std::env::var_os("LOCAL_AI_CUMULATIVE_VIVADO_EXECUTABLE").unwrap());
    let runtime =
        PathBuf::from(std::env::var_os("LOCAL_AI_CUMULATIVE_VIVADO_RUNTIME_ROOT").unwrap());
    let mut profile = process_profile(&root.path().join("workspace"), &helper);
    profile.programs.insert(
        "installed-sdk".into(),
        executable("installed-sdk", &launcher),
    );
    profile
        .read_only_roots
        .push(runtime.canonicalize().unwrap());
    fs::write(root.path().join("workspace/part-probe.tcl"),
        "set p [get_parts -quiet xc7a100tfgg484-2]\nif {[llength $p] != 1} {error {target part unavailable}}\nputs \"SDK_VIVADO_TARGET=$p\"\nexit\n").unwrap();
    let request = ProcessRunRequest {
        program: "installed-sdk".into(),
        arguments: [
            "-mode",
            "batch",
            "-nolog",
            "-nojournal",
            "-source",
            "part-probe.tcl",
        ]
        .map(str::to_owned)
        .to_vec(),
        working_directory: Some(".".into()),
        environment: BTreeMap::new(),
        timeout_ms: 40_000,
    };
    exercise_worker_paths(
        root.path(),
        profile,
        &evidence,
        request,
        "SDK_VIVADO_TARGET=xc7a100tfgg484-2",
    );
    if export.is_some() {
        println!("SDK_EVIDENCE_ROOT={}", root.keep().display());
    }
}
