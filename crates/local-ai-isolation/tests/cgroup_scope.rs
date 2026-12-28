#![cfg(target_os = "linux")]

use local_ai_isolation::{
    CGROUP_SCOPE_POLICY_VERSION, CgroupScopePolicy, EffectiveCgroupRequest,
    enable_memory_oom_group, systemd_scope_command, systemd_scope_command_with_runtime_max,
    verify_effective_cgroup, verify_process_cgroup,
};
use std::ffi::OsString;
use std::io::{BufRead as _, BufReader};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const SCRIPT: &str = r#"set -eu
cgroup=$(cut -d: -f3 /proc/self/cgroup)
base="/sys/fs/cgroup$cgroup"
printf 'memory.high=%s\n' "$(cat "$base/memory.high")"
printf 'memory.max=%s\n' "$(cat "$base/memory.max")"
printf 'memory.swap.max=%s\n' "$(cat "$base/memory.swap.max")"
printf 'pids.max=%s\n' "$(cat "$base/pids.max")"
"#;

#[test]
#[ignore = "explicit host systemd user-scope resource enforcement and repeated cleanup"]
fn systemd_user_scope_effective_files_match_the_requested_policy() {
    let runs = std::env::var("LOCAL_AI_CGROUP_STRESS_RUNS")
        .ok()
        .map_or(1, |value| value.parse::<usize>().expect("numeric runs"));
    assert!((1..=1_000).contains(&runs));
    for run in 0..runs {
        let output = run_scope(run);
        assert!(
            output.status.success(),
            "run={run} status={} stdout={} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            output.stdout,
            b"memory.high=50331648\nmemory.max=67108864\nmemory.swap.max=0\npids.max=16\n"
        );
    }
}

#[test]
#[ignore = "explicit live host cgroup receipt verification"]
fn controller_verifies_live_kernel_limits_and_event_counters() {
    let runs = std::env::var("LOCAL_AI_CGROUP_RECEIPT_STRESS_RUNS")
        .ok()
        .map_or(1, |value| value.parse::<usize>().expect("numeric runs"));
    assert!((1..=1_000).contains(&runs));
    for run in 0..runs {
        verify_live_receipt(10_001 + run);
    }
}

#[test]
#[ignore = "explicit live host autonomous systemd scope-deadline enforcement"]
fn systemd_runtime_deadline_terminates_a_scope_without_controller_intervention() {
    let policy = policy(20_001);
    let command = systemd_scope_command_with_runtime_max(
        Path::new("/usr/bin/systemd-run"),
        &policy,
        1,
        Path::new("/usr/bin/sleep"),
        &[OsString::from("30")],
    )
    .expect("build runtime-bounded scope command");
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").expect("XDG_RUNTIME_DIR");
    let bus = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").expect("user D-Bus address");
    let started = Instant::now();
    let output = Command::new(command.program)
        .args(command.arguments)
        .env_clear()
        .env("XDG_RUNTIME_DIR", &runtime_dir)
        .env("DBUS_SESSION_BUS_ADDRESS", &bus)
        .output()
        .expect("run runtime-bounded scope");
    let elapsed = started.elapsed();
    assert!(!output.status.success(), "deadline must terminate sleep");
    assert!(elapsed >= Duration::from_millis(750), "elapsed={elapsed:?}");
    assert!(elapsed <= Duration::from_secs(5), "elapsed={elapsed:?}");

    let state = Command::new("/usr/bin/systemctl")
        .args(["--user", "is-active", &policy.unit_name])
        .env_clear()
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .env("DBUS_SESSION_BUS_ADDRESS", bus)
        .output()
        .expect("inspect bounded scope state");
    assert!(
        !state.status.success(),
        "expired scope must not remain active"
    );
}

fn verify_live_receipt(run: usize) {
    let policy = policy(run);
    let command = systemd_scope_command(
        Path::new("/usr/bin/systemd-run"),
        &policy,
        Path::new("/usr/bin/bash"),
        &[
            OsString::from("-c"),
            OsString::from("printf 'ready\\n'; exec /usr/bin/sleep 5"),
        ],
    )
    .expect("build scope command");
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").expect("XDG_RUNTIME_DIR");
    let bus = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").expect("user D-Bus address");
    let mut child = Command::new(command.program)
        .args(command.arguments)
        .env_clear()
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .env("DBUS_SESSION_BUS_ADDRESS", bus)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start held transient scope");
    let mut ready = String::new();
    BufReader::new(child.stdout.take().expect("scope stdout"))
        .read_line(&mut ready)
        .expect("read readiness marker");
    assert_eq!(ready, "ready\n");

    let receipt = verify_process_cgroup(&policy, child.id()).expect("effective cgroup receipt");
    assert_eq!(receipt.memory_high_bytes, 48 * 1024 * 1024);
    assert_eq!(receipt.memory_max_bytes, 64 * 1024 * 1024);
    assert_eq!(receipt.memory_swap_max_bytes, 0);
    assert!(!receipt.memory_oom_group);
    assert_eq!(receipt.tasks_max, 16);
    assert_eq!(receipt.cpu_weight, None);
    assert!(receipt.memory_current_bytes > 0);
    assert!(receipt.memory_peak_bytes >= receipt.memory_current_bytes);
    assert!(receipt.memory_swap_peak_bytes >= receipt.memory_swap_current_bytes);
    assert!(receipt.tasks_current > 0);
    assert!(receipt.tasks_peak >= receipt.tasks_current);
    assert!(receipt.memory_events.contains_key("oom_kill"));
    assert!(receipt.pids_events.contains_key("max"));

    let receipt =
        enable_memory_oom_group(&policy, child.id()).expect("enable effective group OOM semantics");
    assert!(receipt.memory_oom_group);

    let exact_request = EffectiveCgroupRequest {
        version: CGROUP_SCOPE_POLICY_VERSION,
        cgroup_path: receipt.requested_cgroup_path.clone(),
        memory_high_bytes: policy.memory_high_bytes,
        memory_max_bytes: policy.memory_max_bytes,
        memory_swap_max_bytes: policy.memory_swap_max_bytes,
        tasks_max: policy.tasks_max,
        cpu_weight: policy.cpu_weight,
    };
    let exact = verify_effective_cgroup(&exact_request, child.id())
        .expect("exact-path effective cgroup receipt");
    assert_eq!(exact.requested_cgroup_path, receipt.requested_cgroup_path);
    assert_eq!(
        exact.process_start_time_ticks,
        receipt.process_start_time_ticks
    );
    assert!(exact.memory_oom_group);

    child.kill().expect("terminate disposable held scope");
    assert!(!child.wait().expect("wait for held scope").success());
}

fn run_scope(run: usize) -> Output {
    let policy = policy(run);
    let command = systemd_scope_command(
        Path::new("/usr/bin/systemd-run"),
        &policy,
        Path::new("/usr/bin/bash"),
        &[OsString::from("-c"), OsString::from(SCRIPT)],
    )
    .expect("build scope command");
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").expect("XDG_RUNTIME_DIR");
    let bus = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").expect("user D-Bus address");
    Command::new(command.program)
        .args(command.arguments)
        .env_clear()
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .env("DBUS_SESSION_BUS_ADDRESS", bus)
        .output()
        .expect("run transient scope")
}

fn policy(run: usize) -> CgroupScopePolicy {
    CgroupScopePolicy {
        version: CGROUP_SCOPE_POLICY_VERSION,
        unit_name: format!("local-ai-test-{}-{run}.scope", std::process::id()),
        memory_high_bytes: 48 * 1024 * 1024,
        memory_max_bytes: 64 * 1024 * 1024,
        memory_swap_max_bytes: 0,
        tasks_max: 16,
        cpu_weight: None,
    }
}
