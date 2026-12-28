#![cfg(target_os = "linux")]

use local_ai_isolation::{
    EnvironmentVariable, LandlockAbi, SandboxPolicy, SeccompProfile, load_policy,
};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn policy(allowed: &Path, denied: &Path) -> SandboxPolicy {
    let script = r#"set -eu
if [ "${SHOULD_NOT_LEAK+x}" = x ]; then
    exit 43
fi
printf 'allowed' > "$1/output"
grep -Eq '^NoNewPrivs:[[:space:]]+1$' /proc/self/status
grep -Eq '^Seccomp:[[:space:]]+2$' /proc/self/status
if /usr/bin/unshare --user --map-root-user /usr/bin/true 2>"$1/unshare.err"; then
    exit 44
fi
grep -Eq 'Operation not permitted' "$1/unshare.err"
if printf 'denied' 2>"$1/write.err" >"$2/output"; then
    exit 41
fi
if (exec 3<>/dev/tcp/1.1.1.1/53) 2>"$1/network.err"; then
    exit 42
fi
grep -Eq 'Permission denied|Operation not permitted' "$1/write.err"
grep -Eq 'Permission denied|Operation not permitted' "$1/network.err"
printf 'sandbox-ok\n'
"#;
    SandboxPolicy {
        version: 1,
        landlock_abi: LandlockAbi::V4,
        seccomp_profile: SeccompProfile::InferenceOfflineV1,
        read_only: vec![PathBuf::from("/")],
        read_write: vec![allowed.to_owned()],
        device_ioctl: Vec::new(),
        device_read_write: Vec::new(),
        program: PathBuf::from("/usr/bin/bash"),
        arguments: vec![
            "-c".to_owned(),
            script.to_owned(),
            "local-ai-landlock-fixture".to_owned(),
            allowed.to_string_lossy().into_owned(),
            denied.to_string_lossy().into_owned(),
        ],
        environment: vec![EnvironmentVariable {
            name: "LC_ALL".to_owned(),
            value: "C".to_owned(),
        }],
        current_directory: PathBuf::from("/"),
    }
}

#[test]
fn helper_exec_enforces_read_only_root_write_exception_and_tcp_denial() {
    let unconfined = Command::new("/usr/bin/unshare")
        .args(["--user", "--map-root-user", "/usr/bin/true"])
        .output()
        .expect("run unconfined user-namespace control");
    assert!(
        unconfined.status.success(),
        "host control cannot create a user namespace: {}",
        String::from_utf8_lossy(&unconfined.stderr)
    );
    let temporary = tempfile::tempdir().expect("temporary root");
    let allowed = temporary.path().join("allowed");
    let denied = temporary.path().join("denied");
    fs::create_dir(&allowed).expect("allowed directory");
    fs::create_dir(&denied).expect("denied directory");
    let policy_path = temporary.path().join("policy.json");
    fs::write(
        &policy_path,
        serde_json::to_vec_pretty(&policy(&allowed, &denied)).expect("serialize policy"),
    )
    .expect("write policy");

    let output = run_helper(&policy_path);
    assert_success(&output, 0);
    assert_eq!(output.stdout, b"sandbox-ok\n");
    assert_eq!(
        fs::read(allowed.join("output")).expect("allowed output"),
        b"allowed"
    );
    assert!(!denied.join("output").exists());
}

#[test]
#[ignore = "explicit 1,000-process Landlock exec and cleanup stress"]
fn thousand_helper_execs_stress() {
    let temporary = tempfile::tempdir().expect("temporary root");
    let allowed = temporary.path().join("allowed");
    let denied = temporary.path().join("denied");
    fs::create_dir(&allowed).expect("allowed directory");
    fs::create_dir(&denied).expect("denied directory");
    let policy_path = temporary.path().join("policy.json");
    fs::write(
        &policy_path,
        serde_json::to_vec_pretty(&policy(&allowed, &denied)).expect("serialize policy"),
    )
    .expect("write policy");

    for run in 0..1_000 {
        let output = run_helper(&policy_path);
        assert_success(&output, run);
    }
    assert_eq!(
        fs::read(allowed.join("output")).expect("allowed output"),
        b"allowed"
    );
    assert!(!denied.join("output").exists());
}

#[test]
fn policy_loader_rejects_symlink_and_oversize() {
    let temporary = tempfile::tempdir().expect("temporary root");
    let regular = temporary.path().join("policy.json");
    fs::write(&regular, b"{}").expect("write regular fixture");
    let link = temporary.path().join("policy-link.json");
    symlink(&regular, &link).expect("create symlink fixture");
    assert!(load_policy(&link).is_err());

    let oversized = temporary.path().join("oversized.json");
    fs::write(&oversized, vec![b' '; 1024 * 1024 + 1]).expect("write oversized fixture");
    assert!(load_policy(&oversized).is_err());
}

#[test]
fn helper_accepts_exact_regular_file_roots_under_hard_enforcement() {
    let temporary = tempfile::tempdir().expect("temporary exact-file policy");
    let policy_path = temporary.path().join("policy.json");
    let program = PathBuf::from("/usr/bin/true");
    let policy = SandboxPolicy {
        version: 1,
        landlock_abi: LandlockAbi::V4,
        seccomp_profile: SeccompProfile::InferenceOfflineV1,
        read_only: vec![
            program.clone(),
            PathBuf::from("/usr"),
            PathBuf::from("/etc/ld.so.cache"),
            temporary.path().to_owned(),
        ],
        read_write: Vec::new(),
        device_ioctl: Vec::new(),
        device_read_write: Vec::new(),
        program,
        arguments: Vec::new(),
        environment: vec![EnvironmentVariable {
            name: "LC_ALL".to_owned(),
            value: "C".to_owned(),
        }],
        current_directory: temporary.path().to_owned(),
    };
    fs::write(
        &policy_path,
        serde_json::to_vec_pretty(&policy).expect("serialize exact-file policy"),
    )
    .expect("write exact-file policy");

    let output = run_helper(&policy_path);
    assert!(
        output.status.success(),
        "status={} stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());
}

#[test]
fn helper_grants_write_access_only_to_declared_character_device() {
    let temporary = tempfile::tempdir().expect("temporary device policy");
    let policy_path = temporary.path().join("policy.json");
    let script = r"set -eu
printf allowed >/dev/null
if printf denied >/dev/zero 2>/dev/null; then
    exit 41
fi
printf 'device-access-ok\n'
";
    let policy = SandboxPolicy {
        version: 1,
        landlock_abi: LandlockAbi::V4,
        seccomp_profile: SeccompProfile::InferenceOfflineV1,
        read_only: vec![PathBuf::from("/")],
        read_write: Vec::new(),
        device_ioctl: Vec::new(),
        device_read_write: vec![PathBuf::from("/dev/null")],
        program: PathBuf::from("/usr/bin/bash"),
        arguments: vec!["-c".to_owned(), script.to_owned()],
        environment: vec![EnvironmentVariable {
            name: "LC_ALL".to_owned(),
            value: "C".to_owned(),
        }],
        current_directory: PathBuf::from("/"),
    };
    fs::write(
        &policy_path,
        serde_json::to_vec_pretty(&policy).expect("serialize device policy"),
    )
    .expect("write device policy");

    let output = run_helper(&policy_path);
    assert!(
        output.status.success(),
        "status={} stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"device-access-ok\n");
}

fn run_helper(policy_path: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_local-ai-sandbox"))
        .arg("exec")
        .arg(policy_path)
        .env("SHOULD_NOT_LEAK", "controller-secret-fixture")
        .output()
        .expect("run helper")
}

fn assert_success(output: &Output, run: usize) {
    assert!(
        output.status.success(),
        "run={run} status={} stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"sandbox-ok\n");
}
