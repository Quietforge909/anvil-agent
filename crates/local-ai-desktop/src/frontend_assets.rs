//! Bounded, immutable serving of the existing desktop frontend asset inventory.
//! API authentication, host/origin checks and HTTP response writing belong to
//! the service. This module neither injects credentials nor falls back to APIs.
use local_ai_core::Sha256Digest;
use local_ai_host::filesystem::{FileState, OpenError, Root, file_state};
use std::{
    collections::BTreeMap,
    io::{self, Read},
    path::Path,
};
use thiserror::Error;

/// Bounds permit the complete pixel-art/frontend inventory without unbounded I/O.
pub const MAX_FRONTEND_ASSET_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_FRONTEND_INVENTORY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_URI_BYTES: usize = 8192;
pub const DESKTOP_ASSET_PATHS: &[&str] = &[
    "agents.js",
    "ai-browser.css",
    "ai-browser.js",
    "chat-attachments.js",
    "chat-history.js",
    "chat-media.css",
    "chat-media.js",
    "chat-stream.js",
    "chat-work.js",
    "client-state.js",
    "composer-controls.js",
    "connections-manager.js",
    "connector.js",
    "desktop-polish.css",
    "desktop.css",
    "desktop.js",
    "device-session.js",
    "devices.css",
    "devices.js",
    "hardware-monitor.js",
    "index.html",
    "local-models.css",
    "local-models.js",
    "memory-sync.js",
    "message-format.js",
    "pixel-icons.css",
    "pixel-icons.js",
    "project-storage.js",
    "prompt-queue.css",
    "prompt-queue.js",
    "provider-keys.js",
    "scheduled-tasks.js",
    "settings-theme.css",
    "storage-management.css",
    "storage-management.js",
    "team-office.css",
    "team-office.js",
    "vendor/dompurify-LICENSE.txt",
    "vendor/katex-0.19.1.js",
    "vendor/katex-LICENSE.txt",
    "vendor/marked-18.2.1.js",
    "vendor/marked-LICENSE.txt",
    "vendor/purify-3.4.18.js",
    "vendor/sources.json",
    "workspace-theme.css",
    "workspace-v2.css",
    "workspace-v2.js",
];

#[derive(Debug, Error)]
pub enum FrontendAssetError {
    #[error("Malformed frontend asset path")]
    MalformedPath,
    #[error("Frontend asset was not found")]
    NotFound,
    #[error("Frontend asset exceeds its retained bound")]
    Oversize,
    #[error("Frontend asset identity or bytes changed; reopen the asset inventory")]
    Changed,
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Resolution(#[from] OpenError),
}
#[derive(Clone, Debug)]
pub struct FrontendAsset {
    pub bytes: Vec<u8>,
    pub content_type: &'static str,
    pub sha256: Sha256Digest,
}
struct AssetPin {
    state: FileState,
    sha256: Sha256Digest,
    content_type: &'static str,
}
pub struct FrontendAssets {
    root: Root,
    pins: BTreeMap<String, AssetPin>,
}
impl FrontendAssets {
    /// The caller explicitly chooses the real apps/desktop root. Only this
    /// checked-in public inventory becomes routable, never arbitrary files.
    pub fn open(assets_root: &Path) -> Result<Self, FrontendAssetError> {
        Self::open_paths(assets_root, DESKTOP_ASSET_PATHS)
    }
    fn open_paths(assets_root: &Path, paths: &[&str]) -> Result<Self, FrontendAssetError> {
        let root = Root::open(assets_root)?;
        let mut pins = BTreeMap::new();
        let mut total = 0u64;
        for path in paths {
            if decode_path(&format!("/{path}"))? != *path || pins.contains_key(*path) {
                return Err(FrontendAssetError::MalformedPath);
            }
            let content_type = content_type(path).ok_or(FrontendAssetError::NotFound)?;
            let (bytes, state) = read_asset(&root, path)?;
            total = total
                .checked_add(bytes.len() as u64)
                .ok_or(FrontendAssetError::Oversize)?;
            if total > MAX_FRONTEND_INVENTORY_BYTES {
                return Err(FrontendAssetError::Oversize);
            }
            pins.insert(
                (*path).to_owned(),
                AssetPin {
                    state,
                    sha256: Sha256Digest::hash(&bytes),
                    content_type,
                },
            );
        }
        Ok(Self { root, pins })
    }
    /// Serve a GET request target, including an optional cache-busting query.
    /// Only '/' maps to index.html: unknown paths never become an SPA/API fallback.
    pub fn serve_get(&self, uri_target: &str) -> Result<FrontendAsset, FrontendAssetError> {
        let path = decode_path(uri_target)?;
        let pin = self.pins.get(&path).ok_or(FrontendAssetError::NotFound)?;
        let held = self.root.identity()?;
        let current = Root::open(self.root.path())?.identity()?;
        if (held.device, held.inode) != (current.device, current.inode) {
            return Err(FrontendAssetError::Changed);
        }
        let (bytes, state) = read_asset(&self.root, &path)?;
        let sha256 = Sha256Digest::hash(&bytes);
        if state != pin.state || sha256 != pin.sha256 {
            return Err(FrontendAssetError::Changed);
        }
        Ok(FrontendAsset {
            bytes,
            content_type: pin.content_type,
            sha256,
        })
    }
    pub fn inventory_len(&self) -> usize {
        self.pins.len()
    }
    pub fn root_path(&self) -> &Path {
        self.root.path()
    }
}
fn read_asset(root: &Root, relative: &str) -> Result<(Vec<u8>, FileState), FrontendAssetError> {
    let (mut file, before) = match root.open_read(relative) {
        Ok(v) => v,
        Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
            return Err(FrontendAssetError::NotFound);
        }
        Err(e) => return Err(e.into()),
    };
    if before.size < 0 || before.size as u64 > MAX_FRONTEND_ASSET_BYTES {
        return Err(FrontendAssetError::Oversize);
    }
    let mut bytes = Vec::with_capacity(before.size as usize);
    Read::by_ref(&mut file)
        .take(MAX_FRONTEND_ASSET_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FRONTEND_ASSET_BYTES {
        return Err(FrontendAssetError::Oversize);
    }
    let (_, current) = root.open_read(relative)?;
    if before != file_state(&file)? || before != current || before.size as usize != bytes.len() {
        return Err(FrontendAssetError::Changed);
    }
    Ok((bytes, before))
}
fn decode_path(target: &str) -> Result<String, FrontendAssetError> {
    if target.is_empty()
        || target.len() > MAX_URI_BYTES
        || !target.starts_with('/')
        || target.contains('#')
        || target.chars().any(|c| c.is_control())
    {
        return Err(FrontendAssetError::MalformedPath);
    }
    let raw = target.split_once('?').map_or(target, |(p, _)| p).as_bytes();
    let mut bytes = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%' {
            if i + 2 >= raw.len() {
                return Err(FrontendAssetError::MalformedPath);
            }
            let hi = hex(raw[i + 1]).ok_or(FrontendAssetError::MalformedPath)?;
            let lo = hex(raw[i + 2]).ok_or(FrontendAssetError::MalformedPath)?;
            let decoded = hi * 16 + lo;
            if matches!(decoded, b'/' | b'\\' | b'%') {
                return Err(FrontendAssetError::MalformedPath);
            }
            bytes.push(decoded);
            i += 3;
        } else {
            bytes.push(raw[i]);
            i += 1;
        }
    }
    let path = String::from_utf8(bytes).map_err(|_| FrontendAssetError::MalformedPath)?;
    if path == "/" {
        return Ok("index.html".into());
    }
    let relative = &path[1..];
    if relative.split('/').any(|p| {
        p.is_empty()
            || p == "."
            || p == ".."
            || p.starts_with('.')
            || p.ends_with([' ', '.'])
            || p.chars()
                .any(|c| c.is_control() || "\\:%<>\"|?*".contains(c))
    }) {
        return Err(FrontendAssetError::MalformedPath);
    }
    Ok(relative.to_owned())
}
fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}
fn content_type(path: &str) -> Option<&'static str> {
    match path.rsplit('.').next()? {
        "html" => Some("text/html; charset=utf-8"),
        "js" => Some("text/javascript; charset=utf-8"),
        "css" => Some("text/css; charset=utf-8"),
        "json" => Some("application/json; charset=utf-8"),
        "txt" => Some("text/plain; charset=utf-8"),
        "png" => Some("image/png"),
        "ico" => Some("image/x-icon"),
        "svg" => Some("image/svg+xml"),
        "webp" => Some("image/webp"),
        "woff" => Some("font/woff"),
        "woff2" => Some("font/woff2"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[test]
    fn actual_frontend_inventory_keeps_all_existing_theme_vendor_and_pixel_bytes() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../apps/desktop");
        let assets = FrontendAssets::open(&root).unwrap();
        assert_eq!(assets.inventory_len(), DESKTOP_ASSET_PATHS.len());
        fn inventory(root: &Path, path: &Path, out: &mut Vec<String>) {
            for entry in fs::read_dir(path).unwrap() {
                let entry = entry.unwrap();
                let kind = entry.file_type().unwrap();
                if kind.is_dir() {
                    inventory(root, &entry.path(), out);
                } else if kind.is_file() {
                    out.push(
                        entry
                            .path()
                            .strip_prefix(root)
                            .unwrap()
                            .to_string_lossy()
                            .replace('\\', "/"),
                    );
                }
            }
        }
        let mut actual_paths = Vec::new();
        inventory(&root, &root, &mut actual_paths);
        actual_paths.sort();
        assert_eq!(
            actual_paths,
            DESKTOP_ASSET_PATHS
                .iter()
                .map(|p| (*p).to_owned())
                .collect::<Vec<_>>()
        );
        for path in DESKTOP_ASSET_PATHS {
            let served = assets.serve_get(&format!("/{path}?v=current")).unwrap();
            let actual = fs::read(root.join(path)).unwrap();
            assert_eq!(served.bytes, actual, "{path}");
            assert_eq!(served.sha256, Sha256Digest::hash(&actual));
            assert_eq!(served.content_type, content_type(path).unwrap());
        }
        assert_eq!(
            assets.serve_get("/").unwrap().bytes,
            fs::read(root.join("index.html")).unwrap()
        );
        assert!(matches!(
            assets.serve_get("/api/status"),
            Err(FrontendAssetError::NotFound)
        ));
    }
    #[test]
    fn strict_paths_never_route_parent_source_state_secrets_or_api_fallback() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("index.html"), b"page").unwrap();
        fs::write(temp.path().join("secret.json"), b"must not be served").unwrap();
        let assets = FrontendAssets::open_paths(temp.path(), &["index.html"]).unwrap();
        for path in [
            "",
            "../index.html",
            "//index.html",
            "/../index.html",
            "/%2e%2e/secret.json",
            "/%2fsecret.json",
            "/%5csecret.json",
            "/%252e%252e/secret.json",
            "/%00",
            "/%ff",
            "/x\\y",
            "/C:/secret.json",
            "/x/./a.js",
            "/a%",
            "/a#b",
            "/.git/config",
            "/a. ",
            "/a\r\n",
        ] {
            assert!(
                matches!(
                    assets.serve_get(path),
                    Err(FrontendAssetError::MalformedPath)
                ),
                "{path:?}"
            );
        }
        for path in [
            "/secret.json",
            "/Cargo.toml",
            "/state/native-service.key",
            "/api",
            "/arbitrary.js",
        ] {
            assert!(
                matches!(assets.serve_get(path), Err(FrontendAssetError::NotFound)),
                "{path}"
            );
        }
    }
    #[test]
    fn binary_and_utf8_names_are_exact_and_changed_or_oversize_files_are_not_success() {
        let temp = tempfile::tempdir().unwrap();
        let binary = [0, 255, 128, 0, 13, 10];
        fs::write(temp.path().join("caf\u{e9}.png"), binary).unwrap();
        let assets = FrontendAssets::open_paths(temp.path(), &["caf\u{e9}.png"]).unwrap();
        assert_eq!(assets.serve_get("/caf%C3%A9.png").unwrap().bytes, binary);
        fs::write(temp.path().join("caf\u{e9}.png"), [1, 255, 128, 0, 13, 10]).unwrap();
        assert!(matches!(
            assets.serve_get("/caf%C3%A9.png"),
            Err(FrontendAssetError::Changed)
        ));
        let file = fs::File::create(temp.path().join("large.png")).unwrap();
        file.set_len(MAX_FRONTEND_ASSET_BYTES + 1).unwrap();
        assert!(matches!(
            FrontendAssets::open_paths(temp.path(), &["large.png"]),
            Err(FrontendAssetError::Oversize)
        ));
    }
    #[test]
    fn symlink_assets_are_rejected_without_reading_outside_bytes() {
        let temp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("secret.png");
        fs::write(&target, b"outside").unwrap();
        let link = temp.path().join("public.png");
        #[cfg(target_os = "linux")]
        std::os::unix::fs::symlink(&target, &link).unwrap();
        #[cfg(windows)]
        if let Err(error) = std::os::windows::fs::symlink_file(&target, &link) {
            if error.raw_os_error() == Some(1314) {
                eprintln!("Windows symlink privilege unavailable; link branch unexercised");
                return;
            }
            panic!("Failed to create own symlink fixture: {error}");
        }
        assert!(FrontendAssets::open_paths(temp.path(), &["public.png"]).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"outside");
    }
}
