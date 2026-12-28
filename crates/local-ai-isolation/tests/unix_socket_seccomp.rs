#![cfg(target_os = "linux")]

use local_ai_isolation::{EnvironmentVariable, LandlockAbi, SandboxPolicy, SeccompProfile};
use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, UdpSocket};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const CHILD_ENVIRONMENT: &str = "LOCAL_AI_UNIX_SECCOMP_CHILD";
const SOCKET_ENVIRONMENT: &str = "LOCAL_AI_UNIX_SECCOMP_PATH";
const TEST_NAME: &str = "unix_socket_profile_allows_server_but_denies_ip_and_connect";
const APPLICATION_CHILD_ENVIRONMENT: &str = "LOCAL_AI_APPLICATION_UNIX_SECCOMP_CHILD";
const APPLICATION_SOCKET_ENVIRONMENT: &str = "LOCAL_AI_APPLICATION_UNIX_SECCOMP_PATH";
const APPLICATION_TEST_NAME: &str =
    "application_unix_profile_allows_private_ipc_but_denies_ip_sockets";

#[test]
fn unix_socket_profile_allows_server_but_denies_ip_and_connect() {
    if std::env::var_os(CHILD_ENVIRONMENT).is_some() {
        run_sandboxed_child();
        return;
    }

    let temporary = tempfile::tempdir().expect("temporary socket test root");
    let socket_root = temporary.path().join("socket");
    fs::create_dir(&socket_root).expect("create dedicated socket root");
    let socket_path = socket_root.join("inference.sock");
    let program = std::env::current_exe()
        .expect("resolve integration test executable")
        .canonicalize()
        .expect("canonicalize integration test executable");
    let policy = SandboxPolicy {
        version: 1,
        landlock_abi: LandlockAbi::V4,
        seccomp_profile: SeccompProfile::InferenceUnixSocketV1,
        read_only: vec![
            program.clone(),
            PathBuf::from("/usr"),
            PathBuf::from("/proc"),
            PathBuf::from("/etc/ld.so.cache"),
            PathBuf::from("/dev/null"),
            PathBuf::from("/dev/urandom"),
        ],
        read_write: vec![socket_root],
        device_ioctl: Vec::new(),
        device_read_write: Vec::new(),
        program,
        arguments: vec![
            "--exact".to_owned(),
            TEST_NAME.to_owned(),
            "--nocapture".to_owned(),
        ],
        environment: vec![
            EnvironmentVariable {
                name: CHILD_ENVIRONMENT.to_owned(),
                value: "1".to_owned(),
            },
            EnvironmentVariable {
                name: SOCKET_ENVIRONMENT.to_owned(),
                value: socket_path.to_string_lossy().into_owned(),
            },
            EnvironmentVariable {
                name: "LC_ALL".to_owned(),
                value: "C".to_owned(),
            },
        ],
        current_directory: PathBuf::from("/usr"),
    };
    let policy_path = temporary.path().join("policy.json");
    fs::write(
        &policy_path,
        serde_json::to_vec_pretty(&policy).expect("serialize Unix socket policy"),
    )
    .expect("write Unix socket policy");

    let mut child = Command::new(env!("CARGO_BIN_EXE_local-ai-sandbox"))
        .arg("exec")
        .arg(&policy_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn sandbox helper");
    wait_for_socket(&mut child, &socket_path);

    let mut stream = UnixStream::connect(&socket_path).expect("controller connects to Unix socket");
    stream.write_all(b"ping").expect("write request");
    let mut response = [0_u8; 4];
    stream.read_exact(&mut response).expect("read response");
    assert_eq!(&response, b"pong");
    drop(stream);

    let status = child.wait().expect("wait for sandboxed child");
    assert!(status.success(), "sandboxed child failed with {status}");
}

#[test]
fn application_unix_profile_allows_private_ipc_but_denies_ip_sockets() {
    if std::env::var_os(APPLICATION_CHILD_ENVIRONMENT).is_some() {
        run_application_child();
        return;
    }

    let temporary = tempfile::tempdir().expect("temporary application socket root");
    let socket_root = temporary.path().join("socket");
    fs::create_dir(&socket_root).expect("create application socket root");
    let socket_path = socket_root.join("application.sock");
    let program = std::env::current_exe()
        .expect("resolve integration test executable")
        .canonicalize()
        .expect("canonicalize integration test executable");
    let policy = SandboxPolicy {
        version: 1,
        landlock_abi: LandlockAbi::V4,
        seccomp_profile: SeccompProfile::ApplicationOfflineUnixV1,
        read_only: vec![
            program.clone(),
            PathBuf::from("/usr"),
            PathBuf::from("/proc"),
            PathBuf::from("/etc/ld.so.cache"),
            PathBuf::from("/dev/null"),
            PathBuf::from("/dev/urandom"),
        ],
        read_write: vec![socket_root],
        device_ioctl: Vec::new(),
        device_read_write: Vec::new(),
        program,
        arguments: vec![
            "--exact".to_owned(),
            APPLICATION_TEST_NAME.to_owned(),
            "--nocapture".to_owned(),
        ],
        environment: vec![
            EnvironmentVariable {
                name: APPLICATION_CHILD_ENVIRONMENT.to_owned(),
                value: "1".to_owned(),
            },
            EnvironmentVariable {
                name: APPLICATION_SOCKET_ENVIRONMENT.to_owned(),
                value: socket_path.to_string_lossy().into_owned(),
            },
            EnvironmentVariable {
                name: "LC_ALL".to_owned(),
                value: "C".to_owned(),
            },
        ],
        current_directory: PathBuf::from("/usr"),
    };
    let policy_path = temporary.path().join("application-policy.json");
    fs::write(
        &policy_path,
        serde_json::to_vec_pretty(&policy).expect("serialize application policy"),
    )
    .expect("write application policy");

    let status = Command::new(env!("CARGO_BIN_EXE_local-ai-sandbox"))
        .arg("exec")
        .arg(&policy_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .status()
        .expect("run sandboxed application child");
    assert!(
        status.success(),
        "sandboxed application child failed: {status}"
    );
}

fn run_sandboxed_child() {
    assert_permission_denied(TcpListener::bind(("127.0.0.1", 0)));
    assert_permission_denied(UdpSocket::bind(("127.0.0.1", 0)));
    assert_permission_denied(UnixStream::connect("/tmp/local-ai-connect-must-fail.sock"));

    let socket_path =
        PathBuf::from(std::env::var_os(SOCKET_ENVIRONMENT).expect("sandbox child socket path"));
    let listener = UnixListener::bind(&socket_path).expect("bind allowed Unix listener");
    let (mut stream, _) = listener.accept().expect("accept controller connection");
    let mut request = [0_u8; 4];
    stream
        .read_exact(&mut request)
        .expect("read controller request");
    assert_eq!(&request, b"ping");
    stream
        .write_all(b"pong")
        .expect("write controller response");
}

fn run_application_child() {
    assert_permission_denied(TcpListener::bind(("127.0.0.1", 0)));
    assert_permission_denied(UdpSocket::bind(("127.0.0.1", 0)));

    let socket_path = PathBuf::from(
        std::env::var_os(APPLICATION_SOCKET_ENVIRONMENT).expect("sandbox application socket path"),
    );
    let listener = UnixListener::bind(&socket_path).expect("bind private Unix listener");
    let receiver = thread::spawn(move || {
        let (mut accepted, _) = listener.accept().expect("accept private Unix client");
        let mut request = [0_u8; 4];
        accepted
            .read_exact(&mut request)
            .expect("read private request");
        assert_eq!(&request, b"ping");
        accepted.write_all(b"pong").expect("write private response");
    });
    let mut client = UnixStream::connect(&socket_path).expect("connect private Unix client");
    client.write_all(b"ping").expect("write private request");
    let mut response = [0_u8; 4];
    client
        .read_exact(&mut response)
        .expect("read private response");
    assert_eq!(&response, b"pong");
    receiver.join().expect("join private Unix listener");

    let (mut left, mut right) = UnixStream::pair().expect("create private Unix socket pair");
    left.write_all(b"pair").expect("write Unix socket pair");
    let mut paired = [0_u8; 4];
    right
        .read_exact(&mut paired)
        .expect("read Unix socket pair");
    assert_eq!(&paired, b"pair");
}

fn assert_permission_denied<T>(result: std::io::Result<T>) {
    let error = result.err().expect("operation must be denied");
    assert_eq!(error.raw_os_error(), Some(libc::EPERM));
}

fn wait_for_socket(child: &mut std::process::Child, socket_path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if socket_path.exists() {
            return;
        }
        if let Some(status) = child.try_wait().expect("poll sandboxed child") {
            panic!("sandboxed child exited before binding Unix socket: {status}");
        }
        assert!(Instant::now() < deadline, "Unix socket bind timed out");
        thread::sleep(Duration::from_millis(10));
    }
}
