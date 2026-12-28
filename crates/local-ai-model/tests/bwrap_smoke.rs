#![cfg(unix)]

use local_ai_model::{AdapterLimits, ColibriProcess, LaunchSpec};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

#[test]
#[ignore = "host Bubblewrap version must be selected and qualified explicitly"]
fn networkless_minimal_mount_namespace_smoke() {
    let crate_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let arguments = [
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/bin",
        "/bin",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib64",
        "/lib64",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--dir",
        "/home",
        "--ro-bind",
    ]
    .into_iter()
    .map(OsString::from)
    .chain([
        crate_root.into_os_string(),
        OsString::from("/fixture"),
        OsString::from("--setenv"),
        OsString::from("FAKE_MODE"),
        OsString::from("network_check"),
        OsString::from("--setenv"),
        OsString::from("LC_ALL"),
        OsString::from("C"),
        OsString::from("--"),
        OsString::from("/bin/bash"),
        OsString::from("/fixture/tests/fixtures/fake-colibri.sh"),
    ])
    .collect();
    let spec = LaunchSpec {
        program: PathBuf::from("/usr/bin/bwrap"),
        arguments,
        environment: BTreeMap::new(),
        clear_environment: true,
        current_directory: None,
    };
    let limits = AdapterLimits {
        startup_timeout: Duration::from_secs(2),
        request_timeout: Duration::from_secs(2),
        cancel_grace: Duration::from_secs(1),
        shutdown_grace: Duration::from_secs(1),
        ..AdapterLimits::default()
    };
    let mut process = ColibriProcess::spawn(&spec, limits).expect("start sandboxed fixture");
    let output = process
        .generate("offline", b"hello", 8, || false)
        .expect("sandboxed fixture response");
    assert_eq!(output.stats.completion_tokens, 0);
}
