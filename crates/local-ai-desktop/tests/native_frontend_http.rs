//! The real retained frontend served by the native backend, not a substitute UI.
//! This verifies transport/assets only; complete chat/model admission is separate.
use local_ai_desktop::{frontend_assets::DESKTOP_ASSET_PATHS, service::NativeService};
use std::{
    fs,
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpStream},
    path::{Path, PathBuf},
    thread::{self, JoinHandle},
    time::Duration,
};

struct Running {
    address: SocketAddr,
    token: String,
    worker: Option<JoinHandle<()>>,
}
impl Running {
    fn new(state: &Path, assets: &Path) -> Self {
        let service = NativeService::bind(state, "127.0.0.1:0".parse().unwrap()).unwrap()
            .with_frontend_assets(assets).unwrap();
        let address = service.descriptor().address;
        let token = service.owner_token().to_owned();
        let worker = Some(thread::spawn(move || service.serve().unwrap()));
        Self { address, token, worker }
    }
    fn request(&self, method: &str, route: &str, authenticated: bool, extra: &str) -> (u16, String, Vec<u8>) {
        let mut client = TcpStream::connect_timeout(&self.address, Duration::from_secs(5)).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
        let auth = if authenticated { format!("Authorization: Bearer {}\r\n", self.token) } else { String::new() };
        let body = if method == "POST" { "{}" } else { "" };
        write!(client, "{method} {route} HTTP/1.1\r\nHost: {}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\n{extra}\r\n{body}", self.address, body.len()).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut bytes = Vec::new();
        if let Err(error) = client.read_to_end(&mut bytes) {
            assert!(matches!(error.kind(), std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted));
        }
        let split = bytes.windows(4).position(|p| p == b"\r\n\r\n").unwrap();
        let headers = std::str::from_utf8(&bytes[..split]).unwrap().to_owned();
        let status = headers.split_whitespace().nth(1).unwrap().parse().unwrap();
        let length: usize = headers.lines().find_map(|line| line.strip_prefix("Content-Length: ")).unwrap().parse().unwrap();
        let body = bytes.split_off(split + 4);
        assert_eq!(body.len(), length);
        assert!(!headers.contains("Access-Control-Allow-Origin"));
        (status, headers, body)
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        assert_eq!(self.request("POST", "/api/native/exit", true, "").0, 200);
        self.worker.take().unwrap().join().unwrap();
    }
}
fn actual_assets() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../apps/desktop")
}

#[test]
fn native_http_preserves_every_actual_frontend_asset_and_keeps_api_authority_separate() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("native state");
    let assets = actual_assets();
    let server = Running::new(&root, &assets);
    for path in DESKTOP_ASSET_PATHS {
        let (status, headers, bytes) = server.request("GET", &format!("/{path}"), false, "");
        assert_eq!(status, 200, "{path}");
        assert_eq!(bytes, fs::read(assets.join(path)).unwrap(), "{path}");
        assert!(headers.contains("X-Content-Type-Options: nosniff"));
        assert!(headers.contains("frame-ancestors 'none'"));
    }
    let index = server.request("GET", "/", false, "");
    assert!(index.1.contains("Content-Type: text/html; charset=utf-8"));
    assert_eq!(index.2, fs::read(assets.join("index.html")).unwrap());
    assert!(!String::from_utf8(index.2).unwrap().contains(&server.token));
    assert_eq!(server.request("GET", "/api/native/status", false, "").0, 401);
    assert_eq!(server.request("POST", "/api/native/exit", false, "").0, 401);
    assert_eq!(server.request("GET", "/api/unimplemented", true, "").0, 503);
    assert_eq!(server.request("GET", "/api%2Fnative%2Fstatus", false, "").0, 400);
    assert_eq!(server.request("GET", "/index.html", false, "Origin: https://other.example\r\n").0, 403);
    assert_eq!(server.request("GET", "/index.html", false, "Sec-Fetch-Site: cross-site\r\n").0, 403);
    for (path, expected) in [("/../native-service.key", 400), ("/%2e%2e/native-service.key", 400),
        ("/native-service.key", 404), ("/src/platform.rs", 404), ("/missing.js", 404)] {
        assert_eq!(server.request("GET", path, false, "").0, expected, "{path}");
    }
    let (status, _, bytes) = server.request("GET", "/api/native/status", true, "");
    assert_eq!(status, 200);
    let status: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(status["platform_ready"], false);
    assert_eq!(status["inference_started"], false);
    assert_eq!(status["frontend_asset_count"], DESKTOP_ASSET_PATHS.len());
}

#[test]
fn native_frontend_detects_asset_changes_until_explicit_service_restart() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("native state");
    let copied = temp.path().join("frontend");
    fs::create_dir(&copied).unwrap();
    for path in DESKTOP_ASSET_PATHS {
        let dest = copied.join(path);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::copy(actual_assets().join(path), dest).unwrap();
    }
    {
        let server = Running::new(&root, &copied);
        fs::write(copied.join("index.html"), "<!doctype html><title>Changed frontend</title>").unwrap();
        let (status, _, body) = server.request("GET", "/", false, "");
        assert_eq!(status, 409);
        assert!(!String::from_utf8(body).unwrap().contains("Changed frontend"));
        assert_eq!(server.request("GET", "/desktop.css", false, "").0, 200);
    }
    let server = Running::new(&root, &copied);
    assert_eq!(server.request("GET", "/", false, "").2,
        b"<!doctype html><title>Changed frontend</title>");
}
