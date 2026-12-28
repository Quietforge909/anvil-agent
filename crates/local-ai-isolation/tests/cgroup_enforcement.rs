#![cfg(target_os = "linux")]

use local_ai_isolation::{CGROUP_SCOPE_POLICY_VERSION, CgroupScopePolicy, systemd_scope_command};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output};

const MEMORY_CHILD: &str = "LOCAL_AI_MEMORY_LIMIT_CHILD";
const PIDS_CHILD: &str = "LOCAL_AI_PIDS_LIMIT_CHILD";

#[test]
fn memory_limit_child() {
    if std::env::var_os(MEMORY_CHILD).is_none() {
        return;
    }
    let mut allocation = vec![0_u8; 256 * 1024 * 1024];
    for byte in allocation.iter_mut().step_by(4_096) {
        *byte = 1;
    }
    std::hint::black_box(&allocation);
    eprintln!("allocation-survived");
    std::process::exit(77);
}

#[test]
fn pids_limit_child() {
    if std::env::var_os(PIDS_CHILD).is_none() {
        return;
    }
    let mut children = Vec::new();
    let mut denied = None;
    for _ in 0..64 {
        match Command::new("/usr/bin/sleep").arg("10").spawn() {
            Ok(child) => children.push(child),
            Err(error) => {
                denied = Some(error);
                break;
            }
        }
    }
    terminate_all(&mut children);
    let error = denied.expect("pids.max should deny a spawn before 64 children");
    println!("pids-denied:{:?}", error.raw_os_error());
}

#[test]
#[ignore = "explicit host cgroup memory.max OOM confinement"]
fn memory_max_terminates_the_over_limit_scope() {
    let output = run_child_scope(
        "memory",
        MEMORY_CHILD,
        64 * 1024 * 1024,
        64 * 1024 * 1024,
        16,
    );
    assert!(
        !output.status.success(),
        "over-limit allocation survived: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !output
            .stderr
            .windows(19)
            .any(|window| window == b"allocation-survived")
    );
}

#[test]
#[ignore = "explicit host cgroup pids.max spawn denial"]
fn pids_max_denies_new_children_without_harming_the_controller() {
    let output = run_child_scope("pids", PIDS_CHILD, 96 * 1024 * 1024, 128 * 1024 * 1024, 16);
    assert!(
        output.status.success(),
        "pids child failed: status={} stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output
            .stdout
            .windows(12)
            .any(|window| window == b"pids-denied:"),
        "spawn denial marker missing: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

fn run_child_scope(
    label: &str,
    marker: &str,
    memory_high: u64,
    memory_max: u64,
    tasks_max: u32,
) -> Output {
    let policy = CgroupScopePolicy {
        version: CGROUP_SCOPE_POLICY_VERSION,
        unit_name: format!("local-ai-{label}-test-{}.scope", std::process::id()),
        memory_high_bytes: memory_high,
        memory_max_bytes: memory_max,
        memory_swap_max_bytes: 0,
        tasks_max,
        cpu_weight: None,
    };
    let current_exe = std::env::current_exe()
        .expect("current test executable")
        .canonicalize()
        .expect("canonical test executable");
    let command = systemd_scope_command(
        Path::new("/usr/bin/systemd-run"),
        &policy,
        &current_exe,
        &[
            OsString::from("--exact"),
            OsString::from(format!("{label}_limit_child")),
            OsString::from("--nocapture"),
        ],
    )
    .expect("build scope command");
    execute_scope(command.program, command.arguments, marker)
}

fn execute_scope(program: PathBuf, arguments: Vec<OsString>, marker: &str) -> Output {
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").expect("XDG_RUNTIME_DIR");
    let bus = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").expect("user D-Bus address");
    Command::new(program)
        .args(arguments)
        .env_clear()
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .env("DBUS_SESSION_BUS_ADDRESS", bus)
        .env(marker, "1")
        .output()
        .expect("run limited scope")
}

fn terminate_all(children: &mut [Child]) {
    for child in children.iter_mut() {
        let _ = child.kill();
    }
    for child in children.iter_mut() {
        child.wait().expect("reap child");
    }
}
