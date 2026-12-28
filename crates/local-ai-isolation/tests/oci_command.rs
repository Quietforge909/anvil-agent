#![cfg(target_os = "linux")]

use local_ai_isolation::{
    EnvironmentVariable, OCI_INFERENCE_POLICY_VERSION, OciBindMount, OciError, OciInferencePolicy,
    OciTmpfsMount, parse_oci_inference_policy, podman_inference_command,
};
use sha2::{Digest as _, Sha256};
use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStringExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

struct Fixture {
    temporary: TempDir,
    executable: PathBuf,
    approved_root: PathBuf,
    seccomp: PathBuf,
    policy: OciInferencePolicy,
}

impl Fixture {
    fn new() -> Self {
        let temporary = tempfile::tempdir().expect("temporary fixture");
        let executable = temporary.path().join("runtime");
        fs::write(&executable, b"fixture executable").expect("write executable");
        let mut permissions = fs::metadata(&executable)
            .expect("executable metadata")
            .permissions();
        permissions.set_mode(0o700);
        fs::set_permissions(&executable, permissions).expect("mark executable");

        let approved_root = temporary.path().join("artifacts");
        fs::create_dir(&approved_root).expect("create approved root");
        let runtime = approved_root.join("runtime");
        let model = approved_root.join("model");
        let cache = approved_root.join("cache");
        fs::create_dir(&runtime).expect("create runtime mount");
        fs::create_dir(&model).expect("create model mount");
        fs::create_dir(&cache).expect("create cache mount");
        let seccomp = temporary.path().join("seccomp.json");
        let seccomp_bytes = br#"{"defaultAction":"SCMP_ACT_ERRNO"}"#;
        fs::write(&seccomp, seccomp_bytes).expect("write seccomp fixture");
        let digest = lower_hex(&Sha256::digest(seccomp_bytes));
        let runtime_digest = lower_hex(&Sha256::digest(b"fixture executable"));
        let empty_hooks_directory = temporary.path().join("empty-hooks.d");
        fs::create_dir(&empty_hooks_directory).expect("create empty hooks directory");
        let image_digest = "a".repeat(64);
        let policy = OciInferencePolicy {
            version: OCI_INFERENCE_POLICY_VERSION,
            container_name: "local-ai-model-fixture-1".to_owned(),
            image_reference: format!("localhost/local-ai/colibri@sha256:{image_digest}"),
            podman_sha256: runtime_digest.clone(),
            crun_sha256: runtime_digest,
            empty_hooks_directory,
            seccomp_profile_path: seccomp.clone(),
            seccomp_profile_sha256: digest,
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
            tmpfs: vec![
                OciTmpfsMount {
                    destination: PathBuf::from("/run"),
                    size_bytes: 16 * 1024 * 1024,
                },
                OciTmpfsMount {
                    destination: PathBuf::from("/tmp"),
                    size_bytes: 64 * 1024 * 1024,
                },
            ],
            cdi_devices: vec!["nvidia.com/gpu=0".to_owned()],
            entrypoint: PathBuf::from("/opt/local-ai/runtime/local-ai-sandbox"),
            arguments: vec![
                "--policy".to_owned(),
                "/opt/local-ai/runtime/policy.json".to_owned(),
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
        Self {
            temporary,
            executable,
            approved_root,
            seccomp,
            policy,
        }
    }

    fn command(&self) -> Result<local_ai_isolation::OciCommand, OciError> {
        podman_inference_command(
            &self.executable,
            &self.executable,
            &self.policy,
            std::slice::from_ref(&self.approved_root),
        )
    }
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

#[test]
fn command_is_deterministic_explicit_and_argument_safe() {
    let mut fixture = Fixture::new();
    fixture.policy.arguments = vec![
        "--privileged".to_owned(),
        "--network=host".to_owned(),
        "model argument with spaces".to_owned(),
    ];
    let command = fixture.command().expect("valid OCI launch contract");
    assert_eq!(command.program, fixture.executable);
    assert_eq!(
        command.seccomp_profile_sha256,
        fixture.policy.seccomp_profile_sha256
    );
    assert_eq!(command.podman_sha256, fixture.policy.podman_sha256);
    assert_eq!(command.crun_sha256, fixture.policy.crun_sha256);

    for required in [
        "--remote=false",
        "--pull=never",
        "--network=none",
        "--no-hosts",
        "--http-proxy=false",
        "--unsetenv-all",
        "--image-volume=ignore",
        "--read-only",
        "--read-only-tmpfs=false",
        "--cap-drop=all",
        "--security-opt=no-new-privileges",
        "--pid=private",
        "--ipc=private",
        "--uts=private",
        "--cgroupns=private",
        "--preserve-fds=0",
        "--group-add=keep-groups",
        "--device=nvidia.com/gpu=0",
    ] {
        assert!(
            command.arguments.contains(&OsString::from(required)),
            "missing {required}"
        );
    }
    let mount_specs = command
        .arguments
        .iter()
        .filter_map(|argument| argument.to_str())
        .filter(|argument| argument.starts_with("type=bind,"))
        .collect::<Vec<_>>();
    assert_eq!(mount_specs.len(), 3);
    assert!(mount_specs[0].contains(",nodev,nosuid,exec,rprivate"));
    assert!(mount_specs[1].contains(",nodev,nosuid,noexec,rprivate"));
    assert!(mount_specs[2].contains(",nodev,nosuid,noexec,rprivate"));
    let image_index = command
        .arguments
        .iter()
        .position(|argument| argument.to_str() == Some(&fixture.policy.image_reference))
        .expect("immutable image argument");
    assert_eq!(
        &command.arguments[image_index + 1..],
        [
            OsString::from("--privileged"),
            OsString::from("--network=host"),
            OsString::from("model argument with spaces")
        ]
    );
    assert_eq!(
        command,
        fixture.command().expect("repeat deterministic build")
    );
}

#[test]
fn mutable_images_broad_devices_and_digest_changes_fail_closed() {
    let mut fixture = Fixture::new();
    fixture.policy.image_reference = "localhost/local-ai/colibri:latest".to_owned();
    assert!(matches!(
        fixture.command(),
        Err(OciError::MutableImageReference)
    ));

    fixture = Fixture::new();
    fixture.policy.cdi_devices = vec!["nvidia.com/gpu=all".to_owned()];
    assert!(matches!(fixture.command(), Err(OciError::InvalidCdiDevice)));

    fixture = Fixture::new();
    fs::write(&fixture.seccomp, b"changed after policy admission").expect("change seccomp file");
    assert!(matches!(
        fixture.command(),
        Err(OciError::DigestMismatch { .. })
    ));
}

#[test]
fn runtime_hashes_and_legacy_hook_inputs_fail_closed() {
    let mut fixture = Fixture::new();
    fixture.policy.podman_sha256 = "b".repeat(64);
    assert!(matches!(
        fixture.command(),
        Err(OciError::DigestMismatch { kind: "podman", .. })
    ));

    fixture = Fixture::new();
    fs::write(
        fixture
            .policy
            .empty_hooks_directory
            .join("legacy-hook.json"),
        b"{}",
    )
    .expect("write forbidden hook fixture");
    assert!(matches!(
        fixture.command(),
        Err(OciError::InvalidHooksDirectory)
    ));

    fixture = Fixture::new();
    fixture.policy.environment.push(EnvironmentVariable {
        name: "NVIDIA_VISIBLE_DEVICES".to_owned(),
        value: "all".to_owned(),
    });
    assert!(matches!(
        fixture.command(),
        Err(OciError::InvalidEnvironment)
    ));
}

#[test]
fn unapproved_noncanonical_and_overlapping_mounts_fail_closed() {
    let mut fixture = Fixture::new();
    fixture.policy.mounts[0].source = fixture.temporary.path().join("outside");
    fs::create_dir(&fixture.policy.mounts[0].source).expect("outside fixture");
    assert!(matches!(
        fixture.command(),
        Err(OciError::UnapprovedMountSource { .. })
    ));

    fixture = Fixture::new();
    fixture.policy.mounts[1].destination = PathBuf::from("/opt/local-ai/runtime/model");
    assert!(matches!(
        fixture.command(),
        Err(OciError::InvalidMount { .. })
    ));

    fixture = Fixture::new();
    fixture.policy.mounts[2].destination = PathBuf::from("/home/owner/cache");
    assert!(matches!(
        fixture.command(),
        Err(OciError::InvalidMount { .. })
    ));

    fixture = Fixture::new();
    fixture.policy.mounts[2].allow_execution = true;
    assert!(matches!(
        fixture.command(),
        Err(OciError::InvalidMount { .. })
    ));
}

#[test]
fn root_identity_environment_and_command_bounds_fail_closed() {
    let mut fixture = Fixture::new();
    fixture.policy.run_as_uid = 0;
    assert!(matches!(
        fixture.command(),
        Err(OciError::RootContainerUser)
    ));

    fixture = Fixture::new();
    fixture.policy.environment.push(EnvironmentVariable {
        name: "CUDA_VISIBLE_DEVICES".to_owned(),
        value: "duplicate".to_owned(),
    });
    assert!(matches!(
        fixture.command(),
        Err(OciError::InvalidEnvironment)
    ));

    fixture = Fixture::new();
    fixture.policy.arguments = vec!["x".repeat(1024 * 1024 + 1)];
    assert!(matches!(
        fixture.command(),
        Err(OciError::CommandTooLarge { .. })
    ));
}

#[test]
fn ten_thousand_contract_builds_preserve_the_image_boundary() {
    let mut fixture = Fixture::new();
    for index in 0..10_000_u32 {
        fixture.policy.arguments = vec![format!("--iteration={index}"), "--privileged".to_owned()];
        let command = fixture.command().expect("bounded contract build");
        let image_index = command
            .arguments
            .iter()
            .position(|argument| argument.to_str() == Some(&fixture.policy.image_reference))
            .expect("image boundary");
        assert_eq!(command.arguments[image_index + 2], "--privileged");
    }
}

#[test]
fn container_paths_reject_option_and_mount_delimiter_injection() {
    let mut fixture = Fixture::new();
    fixture.policy.mounts[0].destination = PathBuf::from("/opt/local-ai/runtime,ro=false");
    assert!(matches!(
        fixture.command(),
        Err(OciError::InvalidMount { .. })
    ));

    fixture = Fixture::new();
    fixture.policy.entrypoint = PathBuf::from("--privileged");
    assert!(matches!(
        fixture.command(),
        Err(OciError::InvalidContainerPath { .. })
    ));

    fixture = Fixture::new();
    fixture.policy.mounts[0].destination =
        PathBuf::from(OsString::from_vec(b"/opt/local-ai/invalid-\xff".to_vec()));
    assert!(matches!(
        fixture.command(),
        Err(OciError::InvalidMount { .. })
    ));
}

#[test]
fn fixture_paths_are_absolute_and_canonical() {
    let fixture = Fixture::new();
    assert!(fixture.executable.is_absolute());
    assert_eq!(
        fs::canonicalize(&fixture.approved_root).expect("canonical root"),
        fixture.approved_root
    );
    assert!(Path::new(&fixture.policy.entrypoint).is_absolute());
}

#[test]
fn policy_parser_is_bounded_and_rejects_unknown_fields() {
    let fixture = Fixture::new();
    let encoded = serde_json::to_vec(&fixture.policy).expect("serialize fixture policy");
    assert_eq!(
        parse_oci_inference_policy(&encoded).expect("parse valid policy"),
        fixture.policy
    );
    assert!(matches!(
        parse_oci_inference_policy(br#"{"version":1,"unexpected":true}"#),
        Err(OciError::Json(_))
    ));
    assert!(matches!(
        parse_oci_inference_policy(&vec![b' '; 1024 * 1024 + 1]),
        Err(OciError::PolicyTooLarge)
    ));
}
