#![cfg(target_os = "linux")]

use local_ai_cli::platform::{CumulativePlatform, CumulativePlatformHealth};
use local_ai_core::{
    ControllerConfig, EventId, OperationConfig, PlatformConfig, Sha256Digest, StateConfig,
};
use local_ai_isolation::{
    CGROUP_SCOPE_POLICY_VERSION, CgroupScopePolicy, EffectiveCgroupReceipt,
    enable_memory_oom_group, systemd_scope_command_with_runtime_max, verify_process_cgroup,
};
use local_ai_memory::{
    LogicalIntegrityReport, PressureCounters, PressureDispatchDecision, PressureObservationDraft,
    PressurePolicy, PressureState, WorkerLane,
};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead as _, BufReader, Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const T0: i64 = 1_788_918_400_000;
const SCHEDULE_IDENTITY: u64 = 0x00c6_00f4_0175_0001;
const IO_FAULT_CHILD: &str = "LOCAL_AI_IO_FAULT_CHILD";
const IO_FAULT_MODE: &str = "LOCAL_AI_IO_FAULT_MODE";
const IO_FAULT_STATE_ROOT: &str = "LOCAL_AI_IO_FAULT_STATE_ROOT";
const IO_FAULT_DRAFT: &str = "LOCAL_AI_IO_FAULT_DRAFT";
const IO_FAULT_ARM_FILE: &str = "LOCAL_AI_IO_FAULT_ARM_FILE";
const IO_FAULT_TARGET: &str = "LOCAL_AI_IO_FAULT_TARGET";
const OOM_CHILD: &str = "LOCAL_AI_OWNED_OOM_CHILD";
const QUALIFICATION_ROOT: &str = "LOCAL_AI_GATE3_RESOURCE_FAULT_ROOT";
const IO_REPETITIONS: usize = 3;
const MEMORY_MAX_BYTES: u64 = 128 * 1024 * 1024;
const MEMORY_HIGH_BYTES: u64 = MEMORY_MAX_BYTES;
const OOM_ALLOCATION_BYTES: usize = 256 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum IoFaultMode {
    ShortWrite,
    DiskFull,
    Fsync,
    Read,
    Corruption,
}

impl IoFaultMode {
    const ALL: [Self; 5] = [
        Self::ShortWrite,
        Self::DiskFull,
        Self::Fsync,
        Self::Read,
        Self::Corruption,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::ShortWrite => "short_write",
            Self::DiskFull => "disk_full",
            Self::Fsync => "fsync",
            Self::Read => "read",
            Self::Corruption => "corruption",
        }
    }

    const fn is_write(self) -> bool {
        matches!(self, Self::ShortWrite | Self::DiskFull | Self::Fsync)
    }
}

#[derive(Debug, Serialize)]
// Retain each independently checked negative-evidence result in the receipt.
#[allow(clippy::struct_excessive_bools)]
struct IoFaultAttemptReceipt {
    mode: IoFaultMode,
    repetition: usize,
    latency_micros: u128,
    child_status: String,
    expected_fault_markers: Vec<&'static str>,
    baseline_logical_state_sha256: Sha256Digest,
    recovered_logical_state_sha256: Sha256Digest,
    baseline_state_tree_sha256: Sha256Digest,
    recovered_state_tree_sha256: Sha256Digest,
    baseline_evidence_tree_sha256: Sha256Digest,
    recovered_evidence_tree_sha256: Sha256Digest,
    logical_state_unchanged: bool,
    evidence_tree_unchanged: bool,
    raw_state_tree_unchanged: bool,
    rejected_operation_not_committed: bool,
}

#[derive(Debug, Serialize)]
struct IoFaultModeReceipt {
    mode: IoFaultMode,
    attempts: Vec<IoFaultAttemptReceipt>,
    latency_p50_micros: u128,
    latency_p95_micros: u128,
    latency_p99_micros: u128,
}

#[derive(Debug, Serialize)]
struct OwnedOomReceipt {
    policy: CgroupScopePolicy,
    effective_before: EffectiveCgroupReceipt,
    event_counters_after: BTreeMap<String, u64>,
    memory_peak_bytes: u64,
    child_status: String,
    child_stderr: String,
    latency_micros: u128,
    baseline_observation_evidence_sha256: Sha256Digest,
    oom_observation_evidence_sha256: Sha256Digest,
    sticky_observation_evidence_sha256: Sha256Digest,
    cgroup_cleanup_verified: bool,
    controller_process_id: u32,
    controller_cgroup_path: String,
    controller_outside_owned_cgroup_survived: bool,
    hard_stop: PressureState,
    background_dispatch: PressureDispatchDecision,
    foreground_dispatch: PressureDispatchDecision,
    restarted_background_dispatch: PressureDispatchDecision,
    restarted_foreground_dispatch: PressureDispatchDecision,
    sticky_recovery_state: PressureState,
    logical_integrity: LogicalIntegrityReport,
    state_tree_sha256: Sha256Digest,
    evidence_tree_sha256: Sha256Digest,
    recovery_decision: &'static str,
}

#[derive(Debug, Serialize)]
struct QualificationReceipt {
    version: u16,
    schedule_identity: u64,
    deterministic_fault_seed: &'static str,
    exact_schedule: Vec<String>,
    rust_qualifier_sha256: Sha256Digest,
    c_fault_source_sha256: Sha256Digest,
    c_fault_library_sha256: Sha256Digest,
    io_faults: Vec<IoFaultModeReceipt>,
    owned_oom: OwnedOomReceipt,
    gpu_used: bool,
    network_used: bool,
}

struct OwnedChild {
    child: std::process::Child,
    finished: bool,
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[test]
fn durable_io_fault_child() {
    let Some(mode) = std::env::var_os(IO_FAULT_CHILD) else {
        return;
    };
    let mode = mode.into_string().expect("UTF-8 fault mode");
    let state_root = required_absolute_env(IO_FAULT_STATE_ROOT);
    let draft_path = required_absolute_env(IO_FAULT_DRAFT);
    let arm_path = required_absolute_env(IO_FAULT_ARM_FILE);
    let draft: PressureObservationDraft = serde_json::from_slice(
        &fs::read(&draft_path).expect("read pressure draft before arming fault"),
    )
    .expect("parse pressure draft before arming fault");
    let config = config(state_root);

    if mode == "read" || mode == "corruption" {
        create_arm_file(&arm_path);
        let Err(error) = CumulativePlatform::open(&config, T0 + 100) else {
            panic!("injected {mode} fault unexpectedly opened the platform");
        };
        println!("EXPECTED_PLATFORM_OPEN_REJECTION:{mode}:{error}");
        return;
    }

    let mut platform = CumulativePlatform::open(&config, T0 + 100)
        .expect("open complete cumulative platform before write fault");
    create_arm_file(&arm_path);
    let error = platform
        .observe_resource_pressure(&draft)
        .expect_err("faulted durable transaction must fail closed");
    println!("EXPECTED_TRANSACTION_REJECTION:{mode}:{error}");
}

#[test]
fn owned_cgroup_oom_child() {
    if std::env::var_os(OOM_CHILD).is_none() {
        return;
    }
    println!("OWNED_OOM_CHILD_READY");
    std::io::Write::flush(&mut std::io::stdout()).expect("flush OOM readiness");
    let mut release = [0_u8; 1];
    std::io::Read::read_exact(&mut std::io::stdin(), &mut release)
        .expect("wait for controller OOM release");
    let mut allocation = vec![0_u8; OOM_ALLOCATION_BYTES];
    for byte in allocation.iter_mut().step_by(4_096) {
        *byte = 1;
    }
    std::hint::black_box(&allocation);
    eprintln!("OWNED_OOM_ALLOCATION_SURVIVED");
    std::process::exit(77);
}

#[test]
#[ignore = "explicit CPU-only full-platform owned-cgroup OOM and durable-I/O fault gate"]
#[allow(clippy::too_many_lines)]
fn full_platform_owned_oom_and_durable_io_faults_fail_closed() {
    let (_temporary, root) = qualification_root();
    let shim_source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/io_fault_shim.c")
        .canonicalize()
        .expect("canonical I/O fault source");
    let shim_library = root.join("io_fault_shim.so");
    compile_fault_shim(&shim_source, &shim_library);

    let current_exe = std::env::current_exe()
        .expect("current qualifier executable")
        .canonicalize()
        .expect("canonical qualifier executable");
    let qualifier_source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/platform_resource_faults.rs")
        .canonicalize()
        .expect("canonical Rust qualifier source");

    let mut io_faults = Vec::new();
    for mode in IoFaultMode::ALL {
        let mut attempts = Vec::new();
        for repetition in 0..IO_REPETITIONS {
            attempts.push(run_io_fault_attempt(
                &root,
                &current_exe,
                &shim_library,
                mode,
                repetition,
            ));
        }
        let latencies: Vec<_> = attempts
            .iter()
            .map(|attempt| attempt.latency_micros)
            .collect();
        io_faults.push(IoFaultModeReceipt {
            mode,
            latency_p50_micros: percentile(&latencies, 50),
            latency_p95_micros: percentile(&latencies, 95),
            latency_p99_micros: percentile(&latencies, 99),
            attempts,
        });
    }

    let owned_oom = run_owned_oom(&root, &current_exe);
    let receipt = QualificationReceipt {
        version: 1,
        schedule_identity: SCHEDULE_IDENTITY,
        deterministic_fault_seed: "gate3-resource-fault-seed-c600f401750001",
        exact_schedule: IoFaultMode::ALL
            .into_iter()
            .flat_map(|mode| {
                (0..IO_REPETITIONS)
                    .map(move |repetition| format!("io:{}:repetition:{repetition}", mode.name()))
            })
            .chain(["owned-cgroup:memory.oom.group=1:128MiB-max:256MiB-touch".into()])
            .collect(),
        rust_qualifier_sha256: hash_file(&qualifier_source),
        c_fault_source_sha256: hash_file(&shim_source),
        c_fault_library_sha256: hash_file(&shim_library),
        io_faults,
        owned_oom,
        gpu_used: false,
        network_used: false,
    };
    let bytes = serde_json::to_vec_pretty(&receipt).expect("serialize qualification receipt");
    write_once(&root.join("qualification.json"), &bytes);
    println!(
        "GATE3_RESOURCE_FAULT_RECEIPT:{}",
        serde_json::to_string(&receipt).expect("serialize compact receipt")
    );
}

#[allow(clippy::too_many_lines)] // Preserve one auditable fault-and-recovery sequence.
fn run_io_fault_attempt(
    root: &Path,
    current_exe: &Path,
    shim_library: &Path,
    mode: IoFaultMode,
    repetition: usize,
) -> IoFaultAttemptReceipt {
    let attempt_root = root
        .join("io")
        .join(mode.name())
        .join(format!("attempt-{repetition}"));
    create_private_dir(&attempt_root);
    let state_root = attempt_root.join("state");
    let config = config(state_root.clone());
    let platform = CumulativePlatform::open(
        &config,
        T0 + 1_000 + i64::try_from(repetition).expect("bounded repetition"),
    )
    .expect("open fresh complete platform for fault attempt");
    let retained = platform
        .evidence()
        .put_bytes(
            serde_json::to_string(&serde_json::json!({
                "version": 1,
                "schedule_identity": SCHEDULE_IDENTITY,
                "mode": mode.name(),
                "repetition": repetition,
                "purpose": "pre-retained resource observation evidence",
            }))
            .expect("serialize retained evidence")
            .as_bytes(),
        )
        .expect("retain pressure evidence before fault");
    let draft = healthy_pressure_draft(
        retained.sha256,
        T0 + 2_000 + i64::try_from(repetition).expect("bounded repetition"),
        PressureCounters::default(),
        Sha256Digest::hash(format!("io-fault-cgroup:{}:{repetition}", mode.name()).as_bytes()),
    );
    let baseline_health = platform
        .verify()
        .expect("verify complete pre-fault platform");
    let baseline_health_json = health_json(&baseline_health);
    let baseline_logical_state_sha256 = baseline_health
        .memory_logical_integrity
        .logical_state_sha256;
    let draft_path = attempt_root.join("draft.json");
    write_once(
        &draft_path,
        &serde_json::to_vec_pretty(&draft).expect("serialize pressure draft"),
    );
    drop(platform);

    let baseline_state_tree_sha256 = hash_tree(&state_root);
    let baseline_evidence_tree_sha256 = hash_tree(&state_root.join("evidence"));
    let arm_path = attempt_root.join("armed");
    let target = if mode.is_write() {
        state_root.join("memory.db-wal")
    } else {
        state_root.join("memory.db")
    };
    let started = Instant::now();
    let output = Command::new(current_exe)
        .args([
            OsStr::new("--exact"),
            OsStr::new("durable_io_fault_child"),
            OsStr::new("--nocapture"),
            OsStr::new("--test-threads=1"),
        ])
        .env_clear()
        .env("LD_PRELOAD", shim_library)
        .env(IO_FAULT_CHILD, mode.name())
        .env(IO_FAULT_MODE, mode.name())
        .env(IO_FAULT_STATE_ROOT, &state_root)
        .env(IO_FAULT_DRAFT, &draft_path)
        .env(IO_FAULT_ARM_FILE, &arm_path)
        .env(IO_FAULT_TARGET, &target)
        .output()
        .expect("run isolated I/O fault child");
    let latency_micros = started.elapsed().as_micros();
    assert!(
        output.status.success(),
        "I/O fault child failed: mode={} repetition={repetition} status={} stdout={} stderr={}",
        mode.name(),
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let expected_fault_markers = expected_fault_markers(mode);
    let stderr = String::from_utf8_lossy(&output.stderr);
    for marker in &expected_fault_markers {
        assert!(
            stderr.contains(marker),
            "fault did not fire: mode={} repetition={repetition} marker={marker} stderr={stderr}",
            mode.name(),
        );
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let expected_rejection = if mode.is_write() {
        "EXPECTED_TRANSACTION_REJECTION:"
    } else {
        "EXPECTED_PLATFORM_OPEN_REJECTION:"
    };
    assert!(
        stdout.contains(expected_rejection),
        "missing fail-closed result for {}: {stdout}",
        mode.name(),
    );

    let recovered = CumulativePlatform::open(&config, T0 + 3_000)
        .expect("reopen complete platform after injected I/O fault");
    let recovered_health = recovered
        .verify()
        .expect("verify complete recovered platform after injected I/O fault");
    let recovered_health_json = health_json(&recovered_health);
    let recovered_logical_state_sha256 = recovered_health
        .memory_logical_integrity
        .logical_state_sha256;
    assert_eq!(
        recovered_health
            .memory_logical_integrity
            .resource_pressure_observations,
        0,
        "faulted observation must not commit",
    );
    assert_eq!(
        baseline_health_json,
        recovered_health_json,
        "logical platform health changed after {} fault",
        mode.name(),
    );
    drop(recovered);
    let recovered_state_tree_sha256 = hash_tree(&state_root);
    let recovered_evidence_tree_sha256 = hash_tree(&state_root.join("evidence"));
    assert_eq!(
        baseline_evidence_tree_sha256,
        recovered_evidence_tree_sha256,
        "pre-retained evidence changed after {} fault",
        mode.name(),
    );

    IoFaultAttemptReceipt {
        mode,
        repetition,
        latency_micros,
        child_status: output.status.to_string(),
        expected_fault_markers,
        baseline_logical_state_sha256,
        recovered_logical_state_sha256,
        baseline_state_tree_sha256,
        recovered_state_tree_sha256,
        baseline_evidence_tree_sha256,
        recovered_evidence_tree_sha256,
        logical_state_unchanged: baseline_health_json == recovered_health_json,
        evidence_tree_unchanged: baseline_evidence_tree_sha256 == recovered_evidence_tree_sha256,
        raw_state_tree_unchanged: baseline_state_tree_sha256 == recovered_state_tree_sha256,
        rejected_operation_not_committed: recovered_health
            .memory_logical_integrity
            .resource_pressure_observations
            == 0,
    }
}

fn expected_fault_markers(mode: IoFaultMode) -> Vec<&'static str> {
    match mode {
        IoFaultMode::ShortWrite => vec![
            "LOCAL_AI_FAULT_FIRED:short_write:partial",
            "LOCAL_AI_FAULT_FIRED:short_write:stop",
        ],
        IoFaultMode::DiskFull => vec!["LOCAL_AI_FAULT_FIRED:disk_full"],
        IoFaultMode::Fsync => vec!["LOCAL_AI_FAULT_FIRED:fsync"],
        IoFaultMode::Read => vec!["LOCAL_AI_FAULT_FIRED:read"],
        IoFaultMode::Corruption => vec!["LOCAL_AI_FAULT_FIRED:corruption"],
    }
}

#[allow(clippy::too_many_lines)]
fn run_owned_oom(root: &Path, current_exe: &Path) -> OwnedOomReceipt {
    let oom_root = root.join("owned-oom");
    create_private_dir(&oom_root);
    let state_root = oom_root.join("state");
    let config = config(state_root.clone());
    let mut platform = CumulativePlatform::open(&config, T0 + 10_000)
        .expect("open complete platform for owned OOM");
    platform.verify().expect("verify complete pre-OOM platform");
    let controller_process_id = std::process::id();
    let controller_cgroup_path = unified_cgroup_path(controller_process_id);

    let policy = CgroupScopePolicy {
        version: CGROUP_SCOPE_POLICY_VERSION,
        unit_name: format!("local-ai-gate3-oom-{}.scope", std::process::id()),
        memory_high_bytes: MEMORY_HIGH_BYTES,
        memory_max_bytes: MEMORY_MAX_BYTES,
        memory_swap_max_bytes: 0,
        tasks_max: 16,
        cpu_weight: None,
    };
    let command = systemd_scope_command_with_runtime_max(
        Path::new("/usr/bin/systemd-run"),
        &policy,
        20,
        current_exe,
        &[
            OsString::from("--exact"),
            OsString::from("owned_cgroup_oom_child"),
            OsString::from("--nocapture"),
            OsString::from("--test-threads=1"),
        ],
    )
    .expect("build owned OOM scope");
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").expect("XDG_RUNTIME_DIR");
    let bus = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").expect("user D-Bus address");
    let child = Command::new(command.program)
        .args(command.arguments)
        .env_clear()
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .env("DBUS_SESSION_BUS_ADDRESS", bus)
        .env(OOM_CHILD, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start owned OOM scope");
    let mut owned = OwnedChild {
        child,
        finished: false,
    };
    let process_id = owned.child.id();
    let mut stdin = owned.child.stdin.take().expect("owned OOM stdin");
    let mut stdout = BufReader::new(owned.child.stdout.take().expect("owned OOM stdout"));
    require_line_marker(&mut stdout, "OWNED_OOM_CHILD_READY");

    let requested = verify_process_cgroup(&policy, process_id)
        .expect("verify effective owned OOM scope before release");
    assert!(!requested.memory_oom_group);
    let effective_before = enable_memory_oom_group(&policy, process_id)
        .expect("enable and verify group OOM semantics before release");
    assert!(effective_before.memory_oom_group);
    assert_ne!(
        controller_cgroup_path,
        effective_before.requested_cgroup_path.to_string_lossy(),
        "controller must remain outside the disposable OOM scope",
    );
    assert_eq!(effective_before.memory_max_bytes, MEMORY_MAX_BYTES);
    assert_eq!(effective_before.memory_swap_max_bytes, 0);
    let cgroup_identity_sha256 = Sha256Digest::hash(
        &serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "policy": policy,
            "path": effective_before.cgroup_path,
            "memory_oom_group": effective_before.memory_oom_group,
        }))
        .expect("serialize cgroup identity"),
    );
    let monitor_identity_sha256 = Sha256Digest::hash(b"gate3-owned-oom-monitor-v1");
    let baseline_evidence = platform
        .evidence()
        .put_bytes(
            &serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "phase": "baseline",
                "effective": effective_before,
            }))
            .expect("serialize OOM baseline evidence"),
        )
        .expect("retain OOM baseline evidence");
    let baseline = platform
        .observe_resource_pressure(&pressure_draft(
            baseline_evidence.sha256,
            T0 + 10_001,
            counters_from_events(&effective_before.memory_events),
            cgroup_identity_sha256,
            monitor_identity_sha256,
        ))
        .expect("retain healthy OOM baseline");
    assert_eq!(baseline.transition.state, PressureState::Healthy);

    let events_file = File::open(effective_before.cgroup_path.join("memory.events"))
        .expect("hold owned memory.events");
    let peak_file = File::open(effective_before.cgroup_path.join("memory.peak"))
        .expect("hold owned memory.peak");
    let initial_events = effective_before.memory_events.clone();
    let monitor = thread::spawn(move || {
        monitor_oom_events(
            events_file,
            peak_file,
            &initial_events,
            Duration::from_secs(20),
        )
    });
    let started = Instant::now();
    stdin.write_all(b"g").expect("release owned OOM child");
    stdin.flush().expect("flush owned OOM release");
    drop(stdin);
    let status = owned.child.wait().expect("wait for owned OOM scope");
    owned.finished = true;
    let latency_micros = started.elapsed().as_micros();
    let (event_counters_after, memory_peak_bytes) = monitor
        .join()
        .expect("join owned OOM monitor")
        .expect("observe exact owned OOM counters");
    let mut remaining_stdout = String::new();
    stdout
        .read_to_string(&mut remaining_stdout)
        .expect("read remaining OOM stdout");
    let mut child_stderr = String::new();
    owned
        .child
        .stderr
        .take()
        .expect("owned OOM stderr")
        .read_to_string(&mut child_stderr)
        .expect("read owned OOM stderr");
    assert!(
        !status.success(),
        "over-limit allocation unexpectedly survived"
    );
    assert!(!remaining_stdout.contains("OWNED_OOM_ALLOCATION_SURVIVED"));
    assert!(!child_stderr.contains("OWNED_OOM_ALLOCATION_SURVIVED"));
    require_counter_advanced(
        &effective_before.memory_events,
        &event_counters_after,
        "max",
    );
    require_counter_advanced(
        &effective_before.memory_events,
        &event_counters_after,
        "oom",
    );
    require_counter_advanced(
        &effective_before.memory_events,
        &event_counters_after,
        "oom_kill",
    );
    require_counter_advanced(
        &effective_before.memory_events,
        &event_counters_after,
        "oom_group_kill",
    );
    assert!(memory_peak_bytes <= MEMORY_MAX_BYTES + 8 * 1024 * 1024);
    let cgroup_cleanup_verified = wait_for_absence(&effective_before.cgroup_path);
    assert!(cgroup_cleanup_verified, "owned OOM cgroup did not clean up");

    let oom_evidence = platform
        .evidence()
        .put_bytes(
            &serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "phase": "oom",
                "effective_before": effective_before,
                "event_counters_after": event_counters_after,
                "memory_peak_bytes": memory_peak_bytes,
                "child_status": status.to_string(),
                "cgroup_cleanup_verified": cgroup_cleanup_verified,
            }))
            .expect("serialize OOM evidence"),
        )
        .expect("retain OOM evidence");
    let hard_stop = platform
        .observe_resource_pressure(&pressure_draft(
            oom_evidence.sha256,
            T0 + 10_002,
            counters_from_events(&event_counters_after),
            cgroup_identity_sha256,
            monitor_identity_sha256,
        ))
        .expect("commit durable OOM hard stop")
        .transition
        .state;
    assert_eq!(hard_stop, PressureState::HardStopped);
    let background_dispatch = platform
        .memory()
        .resource_pressure_dispatch(WorkerLane::Background)
        .expect("background OOM dispatch decision");
    let foreground_dispatch = platform
        .memory()
        .resource_pressure_dispatch(WorkerLane::Foreground)
        .expect("foreground OOM dispatch decision");
    assert!(!background_dispatch.permitted);
    assert!(!foreground_dispatch.permitted);
    drop(platform);

    let mut restarted = CumulativePlatform::open(&config, T0 + 10_003)
        .expect("restart complete platform after owned OOM");
    restarted
        .verify()
        .expect("verify complete platform after owned OOM restart");
    let restarted_background_dispatch = restarted
        .memory()
        .resource_pressure_dispatch(WorkerLane::Background)
        .expect("restarted background OOM decision");
    let restarted_foreground_dispatch = restarted
        .memory()
        .resource_pressure_dispatch(WorkerLane::Foreground)
        .expect("restarted foreground OOM decision");
    assert!(!restarted_background_dispatch.permitted);
    assert!(!restarted_foreground_dispatch.permitted);
    let sticky_evidence = restarted
        .evidence()
        .put_bytes(
            &serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "phase": "healthy-sensors-after-oom",
                "event_counters": event_counters_after,
                "decision": "do-not-automatically-clear-hard-stop",
            }))
            .expect("serialize sticky recovery evidence"),
        )
        .expect("retain sticky recovery evidence");
    let sticky_recovery_state = restarted
        .observe_resource_pressure(&pressure_draft(
            sticky_evidence.sha256,
            T0 + 10_004,
            counters_from_events(&event_counters_after),
            cgroup_identity_sha256,
            monitor_identity_sha256,
        ))
        .expect("retain post-OOM healthy sensor observation")
        .transition
        .state;
    assert_eq!(sticky_recovery_state, PressureState::HardStopped);
    let logical_integrity = restarted
        .verify()
        .expect("verify sticky OOM recovery decision")
        .memory_logical_integrity;
    assert_eq!(logical_integrity.resource_pressure_observations, 3);
    assert_eq!(logical_integrity.resource_pressure_events, 3);
    drop(restarted);
    let controller_outside_owned_cgroup_survived =
        PathBuf::from(format!("/proc/{controller_process_id}")).exists();
    assert!(controller_outside_owned_cgroup_survived);

    OwnedOomReceipt {
        policy,
        effective_before,
        event_counters_after,
        memory_peak_bytes,
        child_status: status.to_string(),
        child_stderr,
        latency_micros,
        baseline_observation_evidence_sha256: baseline_evidence.sha256,
        oom_observation_evidence_sha256: oom_evidence.sha256,
        sticky_observation_evidence_sha256: sticky_evidence.sha256,
        cgroup_cleanup_verified,
        controller_process_id,
        controller_cgroup_path,
        controller_outside_owned_cgroup_survived,
        hard_stop,
        background_dispatch,
        foreground_dispatch,
        restarted_background_dispatch,
        restarted_foreground_dispatch,
        sticky_recovery_state,
        logical_integrity,
        state_tree_sha256: hash_tree(&state_root),
        evidence_tree_sha256: hash_tree(&state_root.join("evidence")),
        recovery_decision: "persist hard stop; reject automatic restart until explicit recovery",
    }
}

fn config(state_root: PathBuf) -> PlatformConfig {
    PlatformConfig {
        format_version: 1,
        operation: OperationConfig {
            offline_by_default: true,
            automatic_cloud_fallback: false,
        },
        state: StateConfig {
            directory: state_root,
        },
        controller: ControllerConfig {
            sqlite_busy_timeout_ms: 5_000,
            max_event_json_bytes: 1024 * 1024,
            max_evidence_bytes: 1024 * 1024 * 1024,
        },
    }
}

fn healthy_pressure_draft(
    evidence_sha256: Sha256Digest,
    observed_at_ms: i64,
    counters: PressureCounters,
    cgroup_identity_sha256: Sha256Digest,
) -> PressureObservationDraft {
    pressure_draft(
        evidence_sha256,
        observed_at_ms,
        counters,
        cgroup_identity_sha256,
        Sha256Digest::hash(b"gate3-io-fault-monitor-v1"),
    )
}

fn pressure_draft(
    evidence_sha256: Sha256Digest,
    observed_at_ms: i64,
    counters: PressureCounters,
    cgroup_identity_sha256: Sha256Digest,
    monitor_identity_sha256: Sha256Digest,
) -> PressureObservationDraft {
    PressureObservationDraft {
        observation_id: EventId::new(),
        event_id: EventId::new(),
        monitor_identity_sha256,
        cgroup_identity_sha256,
        evidence_sha256,
        policy: PressurePolicy {
            degraded_memory_available_bytes: 2,
            pause_memory_available_bytes: 1,
            degraded_some_avg10_ppm: 900_000,
            pause_some_avg10_ppm: 950_000,
            pause_full_avg10_ppm: 950_000,
            consecutive_degraded_to_pause: 3,
            consecutive_healthy_to_resume: 3,
        },
        observed_at_ms,
        memory_available_bytes: 16 * 1024 * 1024 * 1024,
        counters,
        sensors_complete: true,
        evidence_sink_healthy: true,
        runtime_identity_valid: true,
        isolation_valid: true,
        authorization_valid: true,
    }
}

fn counters_from_events(events: &BTreeMap<String, u64>) -> PressureCounters {
    PressureCounters {
        memory_events_low: counter(events, "low"),
        memory_events_high: counter(events, "high"),
        memory_events_max: counter(events, "max"),
        memory_events_oom: counter(events, "oom"),
        memory_events_oom_kill: counter(events, "oom_kill"),
        memory_events_oom_group_kill: counter(events, "oom_group_kill"),
        ..PressureCounters::default()
    }
}

fn monitor_oom_events(
    mut events_file: File,
    mut peak_file: File,
    initial: &BTreeMap<String, u64>,
    timeout: Duration,
) -> Result<(BTreeMap<String, u64>, u64), String> {
    let deadline = Instant::now() + timeout;
    let mut last_events = initial.clone();
    let mut last_peak = 0;
    while Instant::now() < deadline {
        if let Ok(text) = read_rewound(&mut events_file) {
            last_events = parse_events(&text)?;
        }
        if let Ok(text) = read_rewound(&mut peak_file) {
            last_peak = text
                .trim()
                .parse::<u64>()
                .map_err(|error| format!("invalid memory.peak: {error}"))?;
        }
        if ["max", "oom", "oom_kill", "oom_group_kill"]
            .into_iter()
            .all(|name| counter(&last_events, name) > counter(initial, name))
        {
            return Ok((last_events, last_peak));
        }
        thread::sleep(Duration::from_millis(5));
    }
    Err(format!(
        "timed out waiting for group OOM counters: initial={initial:?} last={last_events:?} peak={last_peak}"
    ))
}

fn read_rewound(file: &mut File) -> std::io::Result<String> {
    file.seek(SeekFrom::Start(0))?;
    let mut value = String::new();
    file.read_to_string(&mut value)?;
    Ok(value)
}

fn parse_events(value: &str) -> Result<BTreeMap<String, u64>, String> {
    value
        .lines()
        .map(|line| {
            let (name, value) = line
                .split_once(' ')
                .ok_or_else(|| format!("malformed memory.events line: {line:?}"))?;
            let value = value
                .parse::<u64>()
                .map_err(|error| format!("invalid memory.events counter: {error}"))?;
            Ok((name.to_owned(), value))
        })
        .collect()
}

fn counter(events: &BTreeMap<String, u64>, name: &str) -> u64 {
    events.get(name).copied().unwrap_or(0)
}

fn require_counter_advanced(
    before: &BTreeMap<String, u64>,
    after: &BTreeMap<String, u64>,
    name: &str,
) {
    assert!(
        counter(after, name) > counter(before, name),
        "memory.events {name} did not advance: before={before:?} after={after:?}",
    );
}

fn wait_for_absence(path: &Path) -> bool {
    for _ in 0..100 {
        if !path.exists() {
            return true;
        }
        thread::sleep(Duration::from_millis(50));
    }
    false
}

fn unified_cgroup_path(process_id: u32) -> String {
    let membership = fs::read_to_string(format!("/proc/{process_id}/cgroup"))
        .expect("read controller cgroup membership");
    let paths: Vec<_> = membership
        .lines()
        .filter_map(|line| line.strip_prefix("0::"))
        .collect();
    assert_eq!(paths.len(), 1, "require one unified controller cgroup");
    assert!(paths[0].starts_with('/'));
    paths[0].to_owned()
}

fn require_line_marker(reader: &mut BufReader<impl std::io::Read>, expected: &str) {
    let mut observed = Vec::new();
    for _ in 0..32 {
        let mut line = String::new();
        let read = reader
            .read_line(&mut line)
            .expect("read owned child marker");
        assert_ne!(
            read, 0,
            "owned child exited before {expected}: {observed:?}"
        );
        let trimmed = line.trim_end().to_owned();
        if trimmed.contains(expected) {
            return;
        }
        observed.push(trimmed);
    }
    panic!("owned child did not emit {expected}: {observed:?}");
}

fn compile_fault_shim(source: &Path, output: &Path) {
    let result = Command::new("/usr/bin/gcc")
        .args([
            OsStr::new("-std=c11"),
            OsStr::new("-shared"),
            OsStr::new("-fPIC"),
            OsStr::new("-O2"),
            OsStr::new("-Wall"),
            OsStr::new("-Wextra"),
            OsStr::new("-Werror"),
            OsStr::new("-o"),
            output.as_os_str(),
            source.as_os_str(),
        ])
        .output()
        .expect("run GCC for I/O fault shim");
    assert!(
        result.status.success(),
        "I/O fault shim compilation failed: stdout={} stderr={}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr),
    );
}

fn qualification_root() -> (Option<tempfile::TempDir>, PathBuf) {
    if let Some(value) = std::env::var_os(QUALIFICATION_ROOT) {
        let path = PathBuf::from(value);
        assert!(path.is_absolute(), "qualification root must be absolute");
        assert!(!path.exists(), "qualification root must be fresh");
        create_private_dir(&path);
        return (
            None,
            path.canonicalize().expect("canonical qualification root"),
        );
    }
    let temporary = tempfile::tempdir().expect("temporary qualification parent");
    let path = temporary.path().join("qualification");
    create_private_dir(&path);
    (Some(temporary), path)
}

fn create_private_dir(path: &Path) {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .expect("create private qualification directory");
}

fn required_absolute_env(name: &str) -> PathBuf {
    let value = PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("missing {name}")));
    assert!(value.is_absolute(), "{name} must be absolute");
    value
}

fn create_arm_file(path: &Path) {
    write_once(path, b"armed\n");
}

fn write_once(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .expect("create qualification file once");
    file.write_all(bytes).expect("write qualification file");
    file.sync_all().expect("sync qualification file");
    File::open(path.parent().expect("qualification file parent"))
        .expect("open qualification parent")
        .sync_all()
        .expect("sync qualification parent");
}

fn health_json(health: &CumulativePlatformHealth) -> Vec<u8> {
    serde_json::to_vec(health).expect("serialize cumulative health")
}

fn hash_file(path: &Path) -> Sha256Digest {
    let mut file = File::open(path).expect("open file for digest");
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
    loop {
        let read = file.read(&mut buffer).expect("read file for digest");
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Sha256Digest::from_bytes(hasher.finalize().into())
}

fn hash_tree(root: &Path) -> Sha256Digest {
    let mut files = Vec::new();
    collect_tree_files(root, &mut files);
    files.sort();
    let mut hasher = Sha256::new();
    for path in files {
        let relative = path.strip_prefix(root).expect("tree descendant");
        let path_bytes = relative.as_os_str().as_bytes();
        hasher.update(
            u64::try_from(path_bytes.len())
                .expect("bounded path")
                .to_le_bytes(),
        );
        hasher.update(path_bytes);
        let metadata = fs::metadata(&path).expect("tree file metadata");
        hasher.update(metadata.len().to_le_bytes());
        let mut file = File::open(&path).expect("open tree file");
        let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
        loop {
            let read = file.read(&mut buffer).expect("read tree file");
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
    }
    Sha256Digest::from_bytes(hasher.finalize().into())
}

fn collect_tree_files(root: &Path, files: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(root)
        .expect("read digest tree")
        .map(|entry| entry.expect("read digest entry"))
        .collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path).expect("digest entry metadata");
        assert!(
            !metadata.file_type().is_symlink(),
            "digest tree has symlink"
        );
        if metadata.is_dir() {
            collect_tree_files(&path, files);
        } else {
            assert!(metadata.is_file(), "digest tree has special file");
            files.push(path);
        }
    }
}

fn percentile(samples: &[u128], percentile: usize) -> u128 {
    let mut ordered = samples.to_vec();
    ordered.sort_unstable();
    let rank = (ordered.len() * percentile).div_ceil(100);
    ordered[rank.saturating_sub(1).min(ordered.len() - 1)]
}
