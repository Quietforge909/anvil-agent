#![cfg(target_os = "linux")]

use local_ai_isolation::{
    EFFECTIVE_MOUNT_POLICY_VERSION, EffectiveMountPolicy, EffectiveMountReceipt,
    EnvironmentVariable, KERNEL_NAMESPACE_POLICY_VERSION, KernelNamespacePolicy,
    KernelNamespaceReceipt, LandlockAbi, NetworkNamespaceReceipt, OciBindMount, OciTmpfsMount,
    SandboxPolicy, SeccompProfile, verify_network_namespace, verify_process_execution,
    verify_process_mounts, verify_process_namespaces,
};
use rustix::process::{Pid, Signal, kill_process};
use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

#[test]
#[ignore = "explicit live user/mount/PID/net/IPC/UTS/cgroup namespace and pidfd stress"]
fn live_private_namespace_receipt_is_pidfd_bound_and_complete() {
    let runs = std::env::var("LOCAL_AI_NAMESPACE_STRESS_RUNS")
        .ok()
        .map_or(1, |value| value.parse::<usize>().expect("numeric runs"));
    assert!((1..=1_000).contains(&runs));
    for run in 0..runs {
        verify_once(run);
    }
}

fn verify_once(run: usize) {
    let temporary = tempfile::tempdir().expect("temporary namespace fixture");
    let policy_path = temporary.path().join("policy.json");
    let error_path = temporary.path().join("launcher.stderr");
    let setup_path = temporary.path().join("mount-setup.sh");
    let bind_source = temporary.path().join("bind-source");
    let bind_target = temporary.path().join("bind-target");
    let tmpfs_target = temporary.path().join("tmpfs-target");
    fs::create_dir(&bind_source).expect("create bind source");
    fs::create_dir(&bind_target).expect("create bind target");
    fs::create_dir(&tmpfs_target).expect("create tmpfs target");
    write_mount_setup(&setup_path);
    fs::write(
        &policy_path,
        serde_json::to_vec_pretty(&sandbox_policy()).expect("serialize sandbox policy"),
    )
    .expect("write sandbox policy");
    let launcher = launch_namespaced_helper(
        &policy_path,
        &error_path,
        &setup_path,
        &bind_source,
        &bind_target,
        &tmpfs_target,
    );
    let child_id = wait_for_child(launcher.id());
    let policy = KernelNamespacePolicy {
        version: KERNEL_NAMESPACE_POLICY_VERSION,
        run_as_uid: 0,
        run_as_gid: 0,
        keep_supplementary_groups: true,
        require_container_init: true,
        expected_apparmor_profile: None,
    };
    let mount_policy = EffectiveMountPolicy {
        version: EFFECTIVE_MOUNT_POLICY_VERSION,
        require_read_only_root: false,
        mounts: vec![OciBindMount {
            source: bind_source.clone(),
            destination: bind_target.clone(),
            read_only: true,
            allow_execution: false,
        }],
        tmpfs: vec![OciTmpfsMount {
            destination: tmpfs_target.clone(),
            size_bytes: 16 * 1024 * 1024,
        }],
    };
    let receipt = wait_for_receipt(&policy, child_id);
    let network = receipt
        .as_ref()
        .map_err(ToString::to_string)
        .and_then(|namespace| {
            verify_network_namespace(child_id, namespace.process_start_time_ticks)
                .map_err(|error| error.to_string())
        });
    let mounts = receipt
        .as_ref()
        .map_err(ToString::to_string)
        .and_then(|namespace| {
            verify_process_mounts(&mount_policy, child_id, namespace.process_start_time_ticks)
                .map_err(|error| error.to_string())
        });
    let execution = receipt
        .as_ref()
        .map_err(ToString::to_string)
        .and_then(|namespace| {
            verify_process_execution(
                &sandbox_policy(),
                child_id,
                namespace.process_start_time_ticks,
            )
            .map_err(|error| error.to_string())
        });
    let (rejects_flag_drift, rejects_size_drift, rejects_argument_drift) =
        verify_drift_guards(&receipt, &mount_policy, child_id);
    terminate_child(child_id, launcher);
    let stderr = fs::read(&error_path).expect("read namespace launcher diagnostics");
    let receipt = receipt.unwrap_or_else(|error| {
        panic!(
            "run={run} receipt failed: {error}; launcher stderr={}",
            String::from_utf8_lossy(&stderr)
        )
    });
    let network =
        network.unwrap_or_else(|error| panic!("run={run} network receipt failed: {error}"));
    let mounts = mounts.unwrap_or_else(|error| panic!("run={run} mount receipt failed: {error}"));
    let execution =
        execution.unwrap_or_else(|error| panic!("run={run} execution receipt failed: {error}"));
    assert_receipts(
        &receipt,
        &network,
        &mounts,
        &execution,
        rejects_flag_drift,
        rejects_size_drift,
        rejects_argument_drift,
    );
}

fn verify_drift_guards(
    receipt: &Result<KernelNamespaceReceipt, String>,
    mount_policy: &EffectiveMountPolicy,
    child_id: u32,
) -> (bool, bool, bool) {
    let mut argument_drift = sandbox_policy();
    "31".clone_into(&mut argument_drift.arguments[0]);
    let rejects_argument_drift = receipt.as_ref().is_ok_and(|namespace| {
        verify_process_execution(
            &argument_drift,
            child_id,
            namespace.process_start_time_ticks,
        )
        .is_err()
    });
    let mut flag_drift = mount_policy.clone();
    flag_drift.mounts[0].read_only = false;
    let rejects_flag_drift = receipt.as_ref().is_ok_and(|namespace| {
        verify_process_mounts(&flag_drift, child_id, namespace.process_start_time_ticks).is_err()
    });
    let mut size_drift = mount_policy.clone();
    size_drift.tmpfs[0].size_bytes = 32 * 1024 * 1024;
    let rejects_size_drift = receipt.as_ref().is_ok_and(|namespace| {
        verify_process_mounts(&size_drift, child_id, namespace.process_start_time_ticks).is_err()
    });
    (
        rejects_flag_drift,
        rejects_size_drift,
        rejects_argument_drift,
    )
}

fn assert_receipts(
    receipt: &KernelNamespaceReceipt,
    network: &NetworkNamespaceReceipt,
    mounts: &EffectiveMountReceipt,
    execution: &local_ai_isolation::ProcessExecutionReceipt,
    rejects_flag_drift: bool,
    rejects_size_drift: bool,
    rejects_argument_drift: bool,
) {
    assert_eq!(receipt.namespace_pids.last(), Some(&1));
    assert_eq!(receipt.namespaces.len(), 7);
    assert!(receipt.no_new_privileges);
    assert_eq!(receipt.seccomp_mode, 2);
    assert!(receipt.seccomp_filter_count >= 1);
    assert_eq!(receipt.apparmor_label, "unconfined");
    assert!(!receipt.supplementary_groups.is_empty());
    assert!(
        receipt
            .capability_sets
            .values()
            .all(|value| value.bytes().all(|byte| byte == b'0'))
    );
    assert_eq!(network.interfaces, ["lo"]);
    assert_eq!(network.ipv4_route_entries, 0);
    assert_eq!(network.ipv6_non_loopback_route_entries, 0);
    assert!(
        network
            .internet_socket_entries
            .values()
            .all(|count| *count == 0)
    );
    assert!(mounts.root_private);
    assert_eq!(mounts.bind_mounts.len(), 1);
    assert_eq!(mounts.tmpfs_mounts.len(), 1);
    assert_eq!(execution.executable_path, PathBuf::from("/usr/bin/sleep"));
    assert_eq!(execution.arguments, ["/usr/bin/sleep", "30"]);
    assert_eq!(execution.environment.len(), 1);
    assert_eq!(
        mounts.tmpfs_mounts[0].effective_size_bytes,
        16 * 1024 * 1024
    );
    assert!(rejects_flag_drift);
    assert!(rejects_size_drift);
    assert!(rejects_argument_drift);
}

fn sandbox_policy() -> SandboxPolicy {
    SandboxPolicy {
        version: 1,
        landlock_abi: LandlockAbi::V4,
        seccomp_profile: SeccompProfile::InferenceOfflineV1,
        read_only: vec![PathBuf::from("/")],
        read_write: Vec::new(),
        device_ioctl: Vec::new(),
        device_read_write: Vec::new(),
        program: PathBuf::from("/usr/bin/sleep"),
        arguments: vec!["30".to_owned()],
        environment: vec![EnvironmentVariable {
            name: "LC_ALL".to_owned(),
            value: "C".to_owned(),
        }],
        current_directory: PathBuf::from("/"),
    }
}

fn write_mount_setup(path: &Path) {
    let script = b"#!/bin/sh\nset -eu\n/usr/bin/mount --bind \"$1\" \"$2\"\n/usr/bin/mount -o remount,bind,ro,nodev,nosuid,noexec \"$2\"\n/usr/bin/mount -t tmpfs -o rw,nodev,nosuid,noexec,size=16777216 tmpfs \"$3\"\nshift 3\nexec /usr/bin/setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all --no-new-privs \"$@\"\n";
    fs::write(path, script).expect("write mount setup script");
    let mut permissions = fs::metadata(path)
        .expect("mount setup metadata")
        .permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(path, permissions).expect("mark mount setup executable");
}

#[allow(clippy::too_many_arguments)]
fn launch_namespaced_helper(
    policy_path: &Path,
    error_path: &Path,
    setup_path: &Path,
    bind_source: &Path,
    bind_target: &Path,
    tmpfs_target: &Path,
) -> Child {
    Command::new("/usr/bin/unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--pid",
            "--net",
            "--ipc",
            "--uts",
            "--cgroup",
            "--fork",
            "--kill-child=TERM",
            "--mount-proc",
            "--propagation",
            "private",
        ])
        .arg(setup_path)
        .arg(bind_source)
        .arg(bind_target)
        .arg(tmpfs_target)
        .arg(env!("CARGO_BIN_EXE_local-ai-sandbox"))
        .arg("exec")
        .arg(policy_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(
            File::create(error_path).expect("create namespace launcher diagnostics"),
        ))
        .spawn()
        .expect("launch disposable namespaced helper")
}

fn wait_for_child(parent: u32) -> u32 {
    let children_path = format!("/proc/{parent}/task/{parent}/children");
    for _ in 0..500 {
        if let Ok(contents) = fs::read_to_string(&children_path) {
            let values = contents.split_ascii_whitespace().collect::<Vec<_>>();
            if values.len() == 1 {
                return values[0].parse().expect("numeric namespace child PID");
            }
        }
        thread::sleep(Duration::from_millis(2));
    }
    panic!("namespaced child did not appear")
}

fn wait_for_receipt(
    policy: &KernelNamespacePolicy,
    child_id: u32,
) -> Result<local_ai_isolation::KernelNamespaceReceipt, String> {
    let mut last_error = String::new();
    for _ in 0..500 {
        match verify_process_namespaces(policy, child_id) {
            Ok(receipt) => return Ok(receipt),
            Err(error) => last_error = error.to_string(),
        }
        thread::sleep(Duration::from_millis(2));
    }
    Err(last_error)
}

fn terminate_child(child_id: u32, mut launcher: Child) {
    let target = i32::try_from(child_id)
        .ok()
        .and_then(Pid::from_raw)
        .expect("positive child PID");
    kill_process(target, Signal::KILL).expect("terminate exact PID-namespace init process");
    launcher.kill().expect("terminate exact namespace launcher");
    launcher.wait().expect("wait for namespace launcher");
    for _ in 0..500 {
        if !PathBuf::from(format!("/proc/{child_id}")).exists() {
            return;
        }
        thread::sleep(Duration::from_millis(2));
    }
    panic!("exact namespace child {child_id} survived launcher cleanup")
}
