#![cfg(target_os = "linux")]
#[path = "unified_worker_lifecycle/sdk.rs"]
mod sdk_location;
use local_ai_controller::{ActionProposal, ActionReconciler, ActionStatus, ToolExecutor};
use local_ai_core::{
    ActionAttemptId, ActionId, CapabilityGrant, CapabilityName, CorrelationId, GrantBudget,
    IdempotencyKey, ResourceId, ResourceScope, RetrySafety, SessionId, Sha256Digest,
    ToolSchemaLimits, ToolSchemaValidator,
};
use local_ai_isolation::{LandlockAbi, SeccompProfile};
use local_ai_store::EvidenceStore;
use local_ai_tools::{
    DurableProcessJobToolExecutor, DurableProcessSupervisorProfile,
    DurableTerminalSupervisorProfile, DurableTerminalToolExecutor, LinuxDurableProcessManager,
    LinuxDurableTerminalManager, PinnedExecutable, PinnedToolAttempt, ProcessSandboxProfile,
    ProcessToolIdentity, QualificationState, ToolCatalog, ToolHealth, ToolHealthState, ToolName,
    ToolRegistration, ToolVersion, durable_process_job_tool_registrations,
    durable_terminal_tool_registrations, unified,
};
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt as _;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
fn executable(name: &str, path: &Path) -> PinnedExecutable {
    let path = path.canonicalize().expect("canonical executable");
    PinnedExecutable {
        name: name.into(),
        sha256: Sha256Digest::hash(&fs::read(&path).expect("read executable")),
        path,
    }
}

fn private_directory(path: &Path) {
    fs::create_dir(path).expect("create private directory");
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .expect("private directory permissions");
}

fn process_profile(workspace: &Path, helper: &Path) -> ProcessSandboxProfile {
    let mut root_symlinks = BTreeMap::new();
    for path in ["/bin", "/sbin", "/lib", "/lib64"] {
        let destination = PathBuf::from(path);
        if let Ok(target) = fs::read_link(&destination) {
            root_symlinks.insert(destination, target);
        }
    }
    ProcessSandboxProfile {
        version: 1,
        bubblewrap: executable("bubblewrap", Path::new("/usr/bin/bwrap")),
        sandbox_helper: executable("local-ai-sandbox", helper),
        programs: BTreeMap::from([(
            "bash".into(),
            executable("bash", Path::new("/usr/bin/bash")),
        )]),
        pinned_runtime_trees: Vec::new(),
        workspace_root: workspace.canonicalize().expect("workspace"),
        read_only_roots: vec![
            PathBuf::from("/usr"),
            PathBuf::from("/etc/ld.so.cache"),
            PathBuf::from("/proc"),
            PathBuf::from("/dev/null"),
            PathBuf::from("/dev/urandom"),
        ],
        additional_writable_roots: Vec::new(),
        root_symlinks,
        fixed_environment: BTreeMap::from([
            ("HOME".into(), "/tmp/home".into()),
            ("LC_ALL".into(), "C".into()),
            ("PATH".into(), "/usr/bin".into()),
            ("TMPDIR".into(), "/tmp".into()),
        ]),
        landlock_abi: LandlockAbi::V4,
        seccomp_profile: SeccompProfile::InferenceOfflineV1,
        maximum_timeout_ms: 40_000,
        terminate_grace_ms: 200,
        maximum_stdout_bytes: 64 * 1024,
        maximum_stderr_bytes: 64 * 1024,
    }
}

fn control_environment() -> BTreeMap<String, String> {
    let mut values = BTreeMap::from([(
        "XDG_RUNTIME_DIR".into(),
        std::env::var("XDG_RUNTIME_DIR").expect("XDG_RUNTIME_DIR"),
    )]);
    if let Ok(value) = std::env::var("DBUS_SESSION_BUS_ADDRESS") {
        values.insert("DBUS_SESSION_BUS_ADDRESS".into(), value);
    }
    values
}

fn now_ms() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("time fits")
}

struct UnitCleanup(Vec<String>);

impl Drop for UnitCleanup {
    fn drop(&mut self) {
        for unit in &self.0 {
            let _ = Command::new("/usr/bin/systemctl")
                .args(["--user", "stop", unit])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = Command::new("/usr/bin/systemctl")
                .args(["--user", "reset-failed", unit])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

fn identity() -> ProcessToolIdentity {
    ProcessToolIdentity {
        version: ToolVersion::parse("1").unwrap(),
        adapter_revision: "unified-worker-test".into(),
        adapter_sha256: Sha256Digest::hash(b"adapter"),
        qualification: QualificationState::Qualified,
        qualification_evidence_sha256: Some(Sha256Digest::hash(b"qualification")),
        health: ToolHealth {
            state: ToolHealthState::Available,
            checked_at_ms: now_ms(),
            detail: "scoped local lifecycle test".into(),
        },
    }
}
fn parts(
    catalog: &ToolCatalog,
    kind: &str,
    input: Value,
    configuration: Sha256Digest,
    isolation: Sha256Digest,
) -> (ActionProposal, PinnedToolAttempt) {
    let action_id = ActionId::new();
    let grant = CapabilityGrant {
        name: CapabilityName::parse(kind).unwrap(),
        scope: ResourceScope::Exact(ResourceId::parse("workspace:unified-workers").unwrap()),
        budget: GrantBudget {
            max_calls: None,
            max_bytes: None,
            expires_at_ms: None,
        },
    };
    let pin = catalog
        .pin_attempt(
            catalog.revision(),
            &ToolName::parse(kind).unwrap(),
            action_id,
            &input,
            vec![grant.clone()],
            configuration,
            isolation,
        )
        .unwrap();
    (
        ActionProposal {
            action_id,
            session_id: SessionId::new(),
            correlation_id: CorrelationId::new(),
            idempotency_key: IdempotencyKey::new(),
            retry_safety: RetrySafety::RequiresReconciliation,
            action_kind: kind.into(),
            required_grant: grant,
            input,
        },
        pin,
    )
}
fn process(script: &str) -> Value {
    json!({"program":"bash","arguments":["-c",script],"working_directory":".","environment":{},"timeout_ms":30000})
}
fn term(
    manager: &LinuxDurableTerminalManager,
    evidence: &EvidenceStore,
    catalog: &ToolCatalog,
    cleanup: &mut UnitCleanup,
    input: Value,
) -> Value {
    let (p, pin) = parts(
        catalog,
        unified::TERMINAL,
        input,
        manager.configuration_sha256(),
        manager.isolation_profile_sha256(),
    );
    if p.input["action"] == "start" {
        cleanup
            .0
            .push(format!("local-ai-terminal-{}.service", p.action_id));
    }
    let at = now_ms();
    let attempt_id = ActionAttemptId::new();
    let mut executor = DurableTerminalToolExecutor::new(
        manager,
        evidence,
        catalog,
        pin.clone(),
        attempt_id,
        at,
        at,
    );
    let out = executor.execute(&p).unwrap();
    assert_eq!(out.status, ActionStatus::Passed, "{}", out.output);
    if out.output["results"][0]["status"] != "not_running" {
        let mut replay = DurableTerminalToolExecutor::new(
            manager,
            evidence,
            catalog,
            pin,
            attempt_id,
            at,
            now_ms(),
        );
        let recovered = replay.reconcile(&p).unwrap();
        assert_eq!(
            recovered.status,
            ActionStatus::Passed,
            "{}",
            recovered.output
        );
    }
    out.output
}
fn job(
    manager: &LinuxDurableProcessManager,
    evidence: &EvidenceStore,
    catalog: &ToolCatalog,
    cleanup: &mut UnitCleanup,
    input: Value,
) -> Value {
    let (p, pin) = parts(
        catalog,
        unified::JOB,
        input,
        manager.configuration_sha256(),
        manager.isolation_profile_sha256(),
    );
    if p.input["action"] == "start" {
        cleanup
            .0
            .push(format!("local-ai-job-{}.service", p.action_id));
    }
    let at = now_ms();
    let attempt_id = ActionAttemptId::new();
    let mut executor = DurableProcessJobToolExecutor::new(
        manager,
        evidence,
        catalog,
        pin.clone(),
        attempt_id,
        at,
        at,
    );
    let out = executor.execute(&p).unwrap();
    assert_eq!(out.status, ActionStatus::Passed, "{}", out.output);
    let mut replay = DurableProcessJobToolExecutor::new(
        manager,
        evidence,
        catalog,
        pin,
        attempt_id,
        at,
        now_ms(),
    );
    let recovered = replay.reconcile(&p).unwrap();
    assert_eq!(
        recovered.status,
        ActionStatus::Passed,
        "{}",
        recovered.output
    );
    out.output
}
fn catalogue(registrations: Vec<ToolRegistration>) -> ToolCatalog {
    let mut c = ToolCatalog::new(ToolSchemaLimits::default());
    for t in registrations {
        c.register(t).unwrap();
    }
    c
}

// Exercise recovery of a call admitted by an older, permissive schema. The
// current schema must reject it, but queued calls must also fail without
// reserving a name or claiming that a supervisor operation started.
fn stale_timeout_catalog(
    mut registrations: Vec<ToolRegistration>,
    name: &str,
    manager_limit: u64,
) -> ToolCatalog {
    let registration = registrations.iter_mut().find(|r| r.descriptor.name.as_str() == name).unwrap();
    let validator = ToolSchemaValidator::compile(&registration.input_schema, ToolSchemaLimits::default()).unwrap();
    let minimal = json!({"action":"start","process":{"command":"true","working_directory":"."}});
    assert_eq!(validator.validate(&minimal).is_ok(), name == unified::JOB);
    for timeout in [0, manager_limit + 1] {
        let mut input = json!({"action":"start","name":"retryable","process":process("true")});
        input["process"]["timeout_ms"] = json!(timeout);
        assert!(validator.validate(&input).is_err());
    }
    for timeout in [1, manager_limit] {
        let mut input = json!({"action":"start","name":"retryable","process":process("true")});
        input["process"]["timeout_ms"] = json!(timeout);
        validator.validate(&input).unwrap();
    }
    let timeout = registration.input_schema.pointer_mut("/$defs/ProcessRunRequest/properties/timeout_ms").unwrap().as_object_mut().unwrap();
    timeout.insert("minimum".into(), json!(0));
    timeout.remove("maximum");
    catalogue(registrations)
}

#[test]
#[ignore = "requires local user-systemd and sandbox; no model inference or pod contact"]
fn unified_terminals_keep_three_workers_names_input_resize_restart_and_batch_cancel() {
    let mut root = tempfile::tempdir().unwrap();
    if std::env::var_os("LOCAL_AI_TEST_KEEP_WORKERS").is_some() {
        root.disable_cleanup(true);
        eprintln!("retained worker fixture: {}",root.path().display());
    }
    for n in ["workspace", "state", "evidence"] {
        private_directory(&root.path().join(n));
    }
    let workspace = root.path().join("workspace");
    let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
    let helper = PathBuf::from(std::env::var_os("LOCAL_AI_TEST_SANDBOX_HELPER").unwrap());
    let profile = DurableTerminalSupervisorProfile {
        version: 1,
        systemd_run: executable("systemd-run", Path::new("/usr/bin/systemd-run")),
        systemctl: executable("systemctl", Path::new("/usr/bin/systemctl")),
        supervisor: executable(
            "terminal-supervisor",
            &std::env::var_os("LOCAL_AI_TEST_TERMINAL_SUPERVISOR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_local-ai-terminal-supervisor"))),
        ),
        state_root: root.path().join("state"),
        evidence_root: root.path().join("evidence"),
        process_profile: process_profile(&workspace, &helper),
        control_environment: control_environment(),
        control_timeout_ms: std::env::var("LOCAL_AI_TEST_WORKER_STARTUP_MS").ok().map(|v|v.parse().unwrap()).unwrap_or(5000),
        stop_timeout_ms: 1000,
        maximum_outer_runtime_ms: 60000,
        maximum_input_bytes: 65536,
    };
    let manager = LinuxDurableTerminalManager::new(profile.clone()).unwrap();
    let stale = stale_timeout_catalog(durable_terminal_tool_registrations(&identity(), &manager).unwrap(), unified::TERMINAL, 40_000);
    for timeout in [0, 40_001] {
        let mut input = json!({"action":"start","name":"interactive","process":process("true")});
        input["process"]["timeout_ms"] = json!(timeout);
        let (proposal, pin) = parts(&stale, unified::TERMINAL, input, manager.configuration_sha256(), manager.isolation_profile_sha256());
        let at = now_ms();
        let mut executor = DurableTerminalToolExecutor::new(&manager, &evidence, &stale, pin, ActionAttemptId::new(), at, at);
        let result = executor.execute(&proposal).unwrap();
        assert_eq!(result.status, ActionStatus::Failed);
        assert_eq!(result.output["operation_started"], false);
        assert!(unified::names(&manager.profile().state_root, manager.configuration_sha256()).unwrap().is_empty());
    }
    drop(manager);
    let manager = LinuxDurableTerminalManager::new(profile.clone()).unwrap();
    let catalog = catalogue(durable_terminal_tool_registrations(&identity(), &manager).unwrap());
    let mut cleanup = UnitCleanup(vec![]);
    for (name, script) in [
        (
            "interactive",
            r#"printf 'READY\n'; IFS= read -r x; printf 'GOT:%s\n' "$x"; IFS= read -r blank; printf 'BLANKLEN:%s\n' "${#blank}""#,
        ),
        ("build", "printf 'BUILD\n'; sleep 25"),
        ("tests", "printf 'TESTS\n'; sleep 25"),
    ] {
        let result = term(
            &manager,
            &evidence,
            &catalog,
            &mut cleanup,
            json!({"action":"start","name":name,"process":if name == "build" || std::env::var_os("LOCAL_AI_TEST_WORKER_ARGV").is_some() { process(script) } else { json!({"command":script,"working_directory":".","environment":{},"timeout_ms":30000}) },"wait_ms":1000}),
        );
        let receipt = &result["results"][0]["receipt"];
        cleanup
            .0
            .push(receipt["unit_name"].as_str().unwrap().into());
        assert_eq!(receipt["state"], "running");
    }
    assert_eq!(
        term(
            &manager,
            &evidence,
            &catalog,
            &mut cleanup,
            json!({"action":"use"})
        )["workers"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    drop(manager);
    let manager = LinuxDurableTerminalManager::new(profile).unwrap();
    let size = term(
        &manager,
        &evidence,
        &catalog,
        &mut cleanup,
        json!({"action":"use","target":"build","rows":30,"columns":100}),
    );
    assert_eq!(size["results"][0]["receipt"]["projection"]["rows"], 30);
    let write = term(
        &manager,
        &evidence,
        &catalog,
        &mut cleanup,
        json!({"action":"use","target":"interactive","input":"hello","submit":true}),
    );
    assert!(write["results"][0]["receipt"].is_object());
    let enter = term(
        &manager, &evidence, &catalog, &mut cleanup,
        json!({"action":"use","target":"interactive","input":"","submit":true}),
    );
    assert!(enter["results"][0]["receipt"].is_object());
    let mut final_value = Value::Null;
    for _ in 0..100 {
        final_value = term(
            &manager,
            &evidence,
            &catalog,
            &mut cleanup,
            json!({"action":"use","target":"interactive"}),
        );
        if final_value["results"][0]["receipt"]["result"].is_object() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(final_value.to_string().contains("GOT:hello"));
    assert!(final_value.to_string().contains("BLANKLEN:0"));
    assert_eq!(final_value["results"][0]["receipt"]["projection"]["input_bytes"], 7);
    assert_eq!(
        final_value["results"][0]["receipt"]["result"]["outcome"]["value"]["exit_code"],
        0
    );
    let closed_input = term(
        &manager,
        &evidence,
        &catalog,
        &mut cleanup,
        json!({"action":"use","target":"interactive","input":"do not run","submit":true}),
    );
    assert_eq!(closed_input["results"][0]["status"], "not_running");
    assert_eq!(closed_input["workers"].as_array().unwrap().len(), 3);
    assert_eq!(
        closed_input["workers"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|w| w["state"] == "running")
            .count(),
        2
    );
    let cancel = term(
        &manager,
        &evidence,
        &catalog,
        &mut cleanup,
        json!({"action":"cancel","cancel":["build","missing","tests","interactive"]}),
    );
    let results = cancel["results"].as_array().unwrap();
    assert_eq!(results.len(), 4);
    assert_eq!(results[1]["status"], "not_found");
    assert_eq!(results[3]["status"], "already_exited");
    for index in [0, 2] {
        assert!(matches!(
            results[index]["receipt"]["state"].as_str(),
            Some("cancelled" | "completed")
        ));
    }
    let exited = term(
        &manager,
        &evidence,
        &catalog,
        &mut cleanup,
        json!({"action":"use","target":"interactive","input":"cannot run","submit":true}),
    );
    assert_eq!(exited["results"][0]["status"], "not_running");
    assert!(!workspace.join("cannot run").exists());
}

#[test]
#[ignore = "requires local user-systemd and sandbox; no model inference or pod contact"]
fn unified_jobs_keep_exit_separate_streams_restart_and_independent_cancel_results() {
    let mut root = tempfile::tempdir().unwrap();
    if std::env::var_os("LOCAL_AI_TEST_KEEP_WORKERS").is_some() {
        root.disable_cleanup(true);
        eprintln!("retained worker fixture: {}",root.path().display());
    }
    for n in ["workspace", "state", "evidence"] {
        private_directory(&root.path().join(n));
    }
    let workspace = root.path().join("workspace");
    let evidence = EvidenceStore::open(root.path().join("evidence")).unwrap();
    let helper = PathBuf::from(std::env::var_os("LOCAL_AI_TEST_SANDBOX_HELPER").unwrap());
    let profile = DurableProcessSupervisorProfile {
        version: 1,
        systemd_run: executable("systemd-run", Path::new("/usr/bin/systemd-run")),
        systemctl: executable("systemctl", Path::new("/usr/bin/systemctl")),
        supervisor: executable(
            "process-supervisor",
            &std::env::var_os("LOCAL_AI_TEST_PROCESS_SUPERVISOR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_local-ai-process-supervisor"))),
        ),
        state_root: root.path().join("state"),
        evidence_root: root.path().join("evidence"),
        process_profile: process_profile(&workspace, &helper),
        control_environment: control_environment(),
        control_timeout_ms: std::env::var("LOCAL_AI_TEST_WORKER_STARTUP_MS").ok().map(|v|v.parse().unwrap()).unwrap_or(5000),
        stop_timeout_ms: 1000,
        supervisor_startup_timeout_ms: 5000,
        maximum_outer_runtime_ms: 60000,
    };
    let manager = LinuxDurableProcessManager::new(profile.clone()).unwrap();
    let stale = stale_timeout_catalog(durable_process_job_tool_registrations(&identity(), &manager).unwrap(), unified::JOB, 40_000);
    for timeout in [0, 40_001] {
        let mut input = json!({"action":"start","name":"fast","process":process("true")});
        input["process"]["timeout_ms"] = json!(timeout);
        let (proposal, pin) = parts(&stale, unified::JOB, input, manager.configuration_sha256(), manager.isolation_profile_sha256());
        let at = now_ms();
        let mut executor = DurableProcessJobToolExecutor::new(&manager, &evidence, &stale, pin, ActionAttemptId::new(), at, at);
        let result = executor.execute(&proposal).unwrap();
        assert_eq!(result.status, ActionStatus::Failed);
        assert_eq!(result.output["operation_started"], false);
        assert!(unified::names(&manager.profile().state_root, manager.configuration_sha256()).unwrap().is_empty());
    }
    drop(manager);
    let manager = LinuxDurableProcessManager::new(profile.clone()).unwrap();
    let catalog = catalogue(durable_process_job_tool_registrations(&identity(), &manager).unwrap());
    let mut cleanup = UnitCleanup(vec![]);
    for (name, script) in [
        ("fast", "printf 'STDOUT'; printf 'STDERR' >&2; exit 7"),
        ("build", "sleep 25"),
        ("tests", "sleep 25"),
    ] {
        let mut child = if name == "build" || std::env::var_os("LOCAL_AI_TEST_WORKER_ARGV").is_some() {
            process(script)
        } else {
            json!({"command":script,"working_directory":".","timeout_ms":30000})
        };
        if name == "fast" { child.as_object_mut().unwrap().remove("timeout_ms"); }
        let expected_timeout = child.get("timeout_ms").cloned().unwrap_or(json!(40_000));
        let result = job(
            &manager, &evidence, &catalog, &mut cleanup,
            json!({"action":"start","name":name,"process":child,"wait_ms":1000}),
        );
        assert_eq!(result["results"][0]["timeout_defaulted"], name == "fast");
        assert_eq!(result["results"][0]["timeout_ms"], expected_timeout);
        cleanup.0.push(
            result["results"][0]["receipt"]["unit_name"]
                .as_str()
                .unwrap()
                .into(),
        );
    }
    drop(manager);
    let manager = LinuxDurableProcessManager::new(profile).unwrap();
    let mut done = Value::Null;
    for _ in 0..100 {
        done = job(
            &manager,
            &evidence,
            &catalog,
            &mut cleanup,
            json!({"action":"use","target":"fast"}),
        );
        if done["results"][0]["receipt"]["result"].is_object() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let output = &done["results"][0]["receipt"]["result"]["outcome"]["value"];
    assert_eq!(output["exit_code"], 7);
    assert!(
        output["stdout"]["head_text"]
            .as_str()
            .unwrap()
            .contains("STDOUT")
    );
    assert!(
        output["stderr"]["head_text"]
            .as_str()
            .unwrap()
            .contains("STDERR")
    );
    let result = job(
        &manager,
        &evidence,
        &catalog,
        &mut cleanup,
        json!({"action":"cancel","cancel":["build","missing","tests","fast"]}),
    );
    assert_eq!(result["results"].as_array().unwrap().len(), 4);
    assert_eq!(result["results"][1]["status"], "not_found");
    assert_eq!(result["results"][3]["status"], "already_exited");
    for index in [0, 2] {
        assert!(matches!(
            result["results"][index]["receipt"]["state"].as_str(),
            Some("cancelled" | "finished")
        ));
    }
    let retained = job(
        &manager,
        &evidence,
        &catalog,
        &mut cleanup,
        json!({"action":"use","target":"fast"}),
    );
    assert_eq!(
        retained["results"][0]["receipt"]["result"],
        done["results"][0]["receipt"]["result"]
    );
}
