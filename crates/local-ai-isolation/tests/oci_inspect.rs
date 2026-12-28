#![cfg(target_os = "linux")]
#![recursion_limit = "256"]

use local_ai_isolation::{
    EnvironmentVariable, LandlockAbi, OCI_INFERENCE_POLICY_VERSION, OciBindMount, OciCommand,
    OciInferencePolicy, OciInspectError, OciKernelError, OciTmpfsMount, SandboxPolicy,
    SeccompProfile, podman_inference_command, validate_podman_inspect_json,
    verify_oci_kernel_state, verify_podman_inspect,
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use tempfile::TempDir;

struct Fixture {
    _temporary: TempDir,
    policy: OciInferencePolicy,
    command: OciCommand,
    inspect: Value,
}

impl Fixture {
    fn new() -> Self {
        let temporary = tempfile::tempdir().expect("temporary inspect fixture");
        let executable = temporary.path().join("runtime");
        fs::write(&executable, b"fixture executable").expect("write executable");
        let mut permissions = fs::metadata(&executable)
            .expect("executable metadata")
            .permissions();
        permissions.set_mode(0o700);
        fs::set_permissions(&executable, permissions).expect("mark executable");
        let runtime_digest = lower_hex(&Sha256::digest(b"fixture executable"));

        let approved_root = temporary.path().join("artifacts");
        let runtime = approved_root.join("runtime");
        let model = approved_root.join("model");
        let cache = approved_root.join("cache");
        fs::create_dir_all(&runtime).expect("runtime mount");
        fs::create_dir(&model).expect("model mount");
        fs::create_dir(&cache).expect("cache mount");
        let hooks = temporary.path().join("empty-hooks.d");
        fs::create_dir(&hooks).expect("hooks directory");
        let seccomp = temporary.path().join("seccomp.json");
        let seccomp_bytes = br#"{"defaultAction":"SCMP_ACT_ERRNO"}"#;
        fs::write(&seccomp, seccomp_bytes).expect("seccomp fixture");
        let seccomp_digest = lower_hex(&Sha256::digest(seccomp_bytes));
        let image_digest = "a".repeat(64);
        let policy = OciInferencePolicy {
            version: OCI_INFERENCE_POLICY_VERSION,
            container_name: "local-ai-model-inspect-1".to_owned(),
            image_reference: format!("localhost/local-ai/colibri@sha256:{image_digest}"),
            podman_sha256: runtime_digest.clone(),
            crun_sha256: runtime_digest,
            empty_hooks_directory: hooks,
            seccomp_profile_path: seccomp,
            seccomp_profile_sha256: seccomp_digest,
            apparmor_profile: "local-ai-inference-v1".to_owned(),
            mounts: vec![
                OciBindMount {
                    source: runtime,
                    destination: PathBuf::from("/opt/local-ai/runtime"),
                    read_only: true,
                    allow_execution: true,
                },
                OciBindMount {
                    source: model,
                    destination: PathBuf::from("/opt/local-ai/model"),
                    read_only: true,
                    allow_execution: false,
                },
                OciBindMount {
                    source: cache,
                    destination: PathBuf::from("/var/local-ai/cache"),
                    read_only: false,
                    allow_execution: false,
                },
            ],
            tmpfs: vec![OciTmpfsMount {
                destination: PathBuf::from("/tmp"),
                size_bytes: 64 * 1024 * 1024,
            }],
            cdi_devices: vec!["nvidia.com/gpu=0".to_owned()],
            entrypoint: PathBuf::from("/opt/local-ai/runtime/local-ai-sandbox"),
            arguments: vec![
                "--policy".to_owned(),
                "/opt/local-ai/policy.json".to_owned(),
            ],
            environment: vec![EnvironmentVariable {
                name: "CUDA_VISIBLE_DEVICES".to_owned(),
                value: "0".to_owned(),
            }],
            working_directory: PathBuf::from("/var/local-ai/cache"),
            run_as_uid: 1000,
            run_as_gid: 1000,
            keep_supplementary_groups: true,
            memory_high_bytes: 96 * 1024 * 1024,
            memory_max_bytes: 128 * 1024 * 1024,
            memory_swap_max_bytes: 0,
            tasks_max: 64,
            shm_size_bytes: 32 * 1024 * 1024,
        };
        let command = podman_inference_command(
            &executable,
            &executable,
            &policy,
            std::slice::from_ref(&approved_root),
        )
        .expect("valid command fixture");
        let inspect = inspect_value(&policy, &command);
        Self {
            _temporary: temporary,
            policy,
            command,
            inspect,
        }
    }

    fn bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&self.inspect).expect("serialize inspect fixture")
    }
}

#[test]
fn exact_snapshot_produces_a_followup_explicit_receipt() {
    let fixture = Fixture::new();
    let receipt = verify_podman_inspect(
        &fixture.bytes(),
        &fixture.policy,
        &fixture.command,
        "podman version 5.8.2",
        "crun version 1.28",
    )
    .expect("verified inspect request receipt");
    assert_eq!(receipt.container_name, fixture.policy.container_name);
    assert_eq!(receipt.process_id, 4242);
    assert_eq!(receipt.mounts.len(), 3);
    assert!(receipt.requires_kernel_namespace_receipt);
    assert!(receipt.requires_effective_cgroup_receipt);
    assert!(receipt.requires_cdi_device_receipt);
    assert_eq!(receipt.launch_command_sha256.len(), 64);
    assert!(matches!(
        verify_oci_kernel_state(&receipt, &fixture.policy, &sandbox_policy()),
        Err(OciKernelError::KernelNamespace(_))
    ));
    let mut drifted = receipt;
    drifted.memory_max_bytes += 1;
    assert!(matches!(
        verify_oci_kernel_state(&drifted, &fixture.policy, &sandbox_policy()),
        Err(OciKernelError::InspectPolicyMismatch)
    ));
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

#[test]
fn network_capability_mount_and_resource_drift_fail_closed() {
    let mut fixture = Fixture::new();
    fixture.inspect[0]["HostConfig"]["NetworkMode"] = json!("host");
    assert_mismatch(&fixture);

    fixture = Fixture::new();
    fixture.inspect[0]["EffectiveCaps"] = json!(["CAP_SYS_ADMIN"]);
    assert_mismatch(&fixture);

    fixture = Fixture::new();
    fixture.inspect[0]["Mounts"][2]["Options"] = json!(["nodev", "nosuid", "exec"]);
    assert_mismatch(&fixture);

    fixture = Fixture::new();
    fixture.inspect[0]["Mounts"][2]["Options"] =
        json!(["nodev", "dev", "nosuid", "noexec", "rprivate"]);
    assert_mismatch(&fixture);

    fixture = Fixture::new();
    fixture.inspect[0]["HostConfig"]["CgroupConf"]["memory.high"] = json!("unlimited");
    assert_mismatch(&fixture);
}

#[test]
fn image_command_environment_and_device_drift_fail_closed() {
    let mut fixture = Fixture::new();
    fixture.inspect[0]["ImageDigest"] = json!(format!("sha256:{}", "b".repeat(64)));
    assert_mismatch(&fixture);

    fixture = Fixture::new();
    fixture.inspect[0]["Config"]["CreateCommand"][1] = json!("--remote=true");
    assert_mismatch(&fixture);

    fixture = Fixture::new();
    fixture.inspect[0]["Config"]["Env"] = json!(["CUDA_VISIBLE_DEVICES=0", "SECRET=leak"]);
    assert_mismatch(&fixture);

    fixture = Fixture::new();
    fixture.inspect[0]["HostConfig"]["Devices"] = json!([]);
    assert_mismatch(&fixture);
}

#[test]
fn bounded_parser_accepts_additive_fields_but_rejects_bad_roots() {
    let mut fixture = Fixture::new();
    fixture.inspect[0]["FuturePodmanField"] = json!({"safe_to_ignore": true});
    validate_podman_inspect_json(&fixture.bytes()).expect("additive field is forward-compatible");

    assert!(matches!(
        validate_podman_inspect_json(b"[]"),
        Err(OciInspectError::RecordCount { actual: 0 })
    ));
    let record = fixture.inspect[0].clone();
    fixture.inspect = json!([record.clone(), record]);
    assert!(matches!(
        validate_podman_inspect_json(&fixture.bytes()),
        Err(OciInspectError::RecordCount { actual: 2 })
    ));
    assert!(matches!(
        validate_podman_inspect_json(&vec![b' '; 4 * 1024 * 1024 + 1]),
        Err(OciInspectError::TooLarge)
    ));
}

#[test]
fn ten_thousand_drifted_snapshots_never_receive_a_receipt() {
    let mut fixture = Fixture::new();
    for process_id in 0..10_000_i64 {
        fixture.inspect[0]["State"]["Pid"] = json!(-process_id);
        assert_mismatch(&fixture);
    }
}

fn assert_mismatch(fixture: &Fixture) {
    assert!(matches!(
        verify_podman_inspect(
            &fixture.bytes(),
            &fixture.policy,
            &fixture.command,
            "podman version 5.8.2",
            "crun version 1.28",
        ),
        Err(OciInspectError::Mismatch { .. })
    ));
}

#[allow(clippy::too_many_lines)] // Deliberately complete external inspect fixture.
fn inspect_value(policy: &OciInferencePolicy, command: &OciCommand) -> Value {
    let create_command = std::iter::once(command.program.to_string_lossy().into_owned())
        .chain(
            command
                .arguments
                .iter()
                .map(|argument| argument.to_string_lossy().into_owned()),
        )
        .collect::<Vec<_>>();
    let mounts = policy
        .mounts
        .iter()
        .map(|mount| {
            json!({
                "Type": "bind",
                "Source": mount.source,
                "Destination": mount.destination,
                "Options": [
                    "nodev",
                    "nosuid",
                    if mount.allow_execution { "exec" } else { "noexec" },
                    "rprivate"
                ],
                "RW": !mount.read_only,
                "Propagation": "rprivate"
            })
        })
        .collect::<Vec<_>>();
    let runtime = command
        .arguments
        .iter()
        .position(|argument| argument == "--runtime")
        .and_then(|index| command.arguments.get(index + 1))
        .expect("runtime argument")
        .to_string_lossy()
        .into_owned();
    json!([{
        "Id": "c".repeat(64),
        "State": {
            "Running": true,
            "Paused": false,
            "Restarting": false,
            "OOMKilled": false,
            "Dead": false,
            "Pid": 4242,
            "CgroupPath": "/user.slice/local-ai-model-inspect-1.scope"
        },
        "ImageDigest": format!("sha256:{}", "a".repeat(64)),
        "ImageName": policy.image_reference,
        "OCIRuntime": runtime,
        "Name": policy.container_name,
        "AppArmorProfile": policy.apparmor_profile,
        "EffectiveCaps": [],
        "BoundingCaps": [],
        "Mounts": mounts,
        "Config": {
            "User": "1000:1000",
            "Tty": false,
            "OpenStdin": true,
            "Env": ["CUDA_VISIBLE_DEVICES=0"],
            "Cmd": policy.arguments,
            "Image": policy.image_reference,
            "Volumes": {},
            "WorkingDir": policy.working_directory,
            "Entrypoint": [policy.entrypoint],
            "CreateCommand": create_command,
            "SystemdMode": false,
            "Secrets": [],
            "ExposedPorts": {}
        },
        "HostConfig": {
            "CgroupMode": "private",
            "NetworkMode": "none",
            "PortBindings": {},
            "RestartPolicy": {"Name": "no", "MaximumRetryCount": 0},
            "AutoRemove": true,
            "AutoRemoveImage": false,
            "CapAdd": [],
            "Dns": [],
            "DnsOptions": [],
            "DnsSearch": [],
            "ExtraHosts": [],
            "GroupAdd": ["keep-groups"],
            "IpcMode": "private",
            "Cgroups": "default",
            "PidMode": "private",
            "Privileged": false,
            "PublishAllPorts": false,
            "ReadonlyRootfs": true,
            "SecurityOpt": [
                "no-new-privileges",
                format!("apparmor={}", policy.apparmor_profile),
                format!("seccomp={}", policy.seccomp_profile_path.display())
            ],
            "Tmpfs": {"/tmp": "rw,noexec,nosuid,nodev,size=67108864b"},
            "UTSMode": "private",
            "UsernsMode": "private",
            "IDMappings": {
                "UidMap": ["0:1:1000", "1000:0:1"],
                "GidMap": ["0:1:1000", "1000:0:1"]
            },
            "ShmSize": 33_554_432,
            "Memory": 134_217_728,
            "PidsLimit": 64,
            "CgroupConf": {"memory.high": "100663296", "memory.swap.max": "0"},
            "Devices": [{"PathOnHost": "/dev/nvidia0", "PathInContainer": "/dev/nvidia0"}],
            "LogConfig": {"Type": "none"}
        }
    }])
}

fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}
