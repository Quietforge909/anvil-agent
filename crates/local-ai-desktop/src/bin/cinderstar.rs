//! One-click Cinderstar Harness desktop launcher.
use local_ai_desktop::service::NativeService;
use std::env;
use std::ffi::OsString;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

const DEFAULT_PORT: u16 = 47_321;

#[derive(Debug, Eq, PartialEq)]
struct CliOptions {
    listen: Option<SocketAddr>,
    port: u16,
    explicit_port: bool,
    data_dir: Option<PathBuf>,
    assets_root: Option<PathBuf>,
    open_browser: bool,
    show_help: bool,
}

impl Default for CliOptions {
    fn default() -> Self {
        Self {
            listen: None,
            port: DEFAULT_PORT,
            explicit_port: false,
            data_dir: None,
            assets_root: None,
            open_browser: true,
            show_help: false,
        }
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("Cinderstar Harness: {error}");
        std::process::exit(1);
    }
}

fn parse_args<I>(iter: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = OsString>,
{
    let mut opts = CliOptions::default();
    let mut args = iter.into_iter();
    while let Some(arg) = args.next() {
        let flag = arg.to_string_lossy();
        match flag.as_ref() {
            "-h" | "--help" => {
                opts.show_help = true;
                return Ok(opts);
            }
            "--no-open" => opts.open_browser = false,
            "--port" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "Missing value for --port".to_owned())?;
                let port: u16 = raw
                    .to_string_lossy()
                    .parse()
                    .map_err(|_| "Invalid --port number".to_owned())?;
                opts.port = port;
                opts.explicit_port = true;
            }
            "--listen" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "Missing value for --listen".to_owned())?;
                let addr: SocketAddr = raw
                    .to_string_lossy()
                    .parse()
                    .map_err(|_| "Invalid --listen address (expected LOOPBACK:PORT)".to_owned())?;
                if !addr.ip().is_loopback() {
                    return Err("Refusing non-loopback --listen address".to_owned());
                }
                opts.listen = Some(addr);
                opts.explicit_port = true;
            }
            "--data-dir" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "Missing value for --data-dir".to_owned())?;
                opts.data_dir = Some(PathBuf::from(raw));
            }
            "--assets-root" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "Missing value for --assets-root".to_owned())?;
                opts.assets_root = Some(PathBuf::from(raw));
            }
            other => {
                return Err(format!(
                    "Unknown argument: {other}. Run with --help for usage."
                ));
            }
        }
    }
    Ok(opts)
}

fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    if let Some(local_app_data) = env::var_os("LOCALAPPDATA")
        && !local_app_data.is_empty()
    {
        return PathBuf::from(local_app_data).join("Cinderstar");
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = env::var_os("XDG_DATA_HOME")
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg).join("cinderstar");
        }
        if let Some(home) = env::var_os("HOME")
            && !home.is_empty()
        {
            return PathBuf::from(home).join(".local/share/cinderstar");
        }
    }
    env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("cinderstar-data")))
        .unwrap_or_else(|| PathBuf::from("cinderstar-data"))
}

fn resolve_absolute_dir(path: &Path) -> io::Result<PathBuf> {
    let abs = std::path::absolute(path)?;
    if !abs.exists() {
        local_ai_host::private_fs::create_directory(&abs)?;
    }
    abs.canonicalize()
}

fn find_assets_root(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        let abs = std::path::absolute(&path)
            .map_err(|e| format!("Invalid --assets-root {}: {e}", path.display()))?;
        if abs.join("index.html").is_file() {
            return Ok(abs);
        }
        return Err(format!(
            "Frontend assets not found at {} (missing index.html)",
            abs.display()
        ));
    }

    let mut candidates = Vec::new();
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("apps/desktop"));
        candidates.push(dir.join("../apps/desktop"));
        candidates.push(dir.join("../../apps/desktop"));
        candidates.push(dir.join("../../../apps/desktop"));
    }
    if let Ok(cwd) = env::current_dir() {
        candidates.push(cwd.join("apps/desktop"));
    }

    for candidate in candidates {
        if candidate.join("index.html").is_file()
            && let Ok(canon) = candidate.canonicalize()
        {
            return Ok(canon);
        }
    }

    Err(
        "Could not locate apps/desktop/index.html. Pass --assets-root <PATH> or run from the release folder."
            .to_owned(),
    )
}

fn bind_service(state_dir: &Path, opts: &CliOptions) -> io::Result<NativeService> {
    let preferred = opts
        .listen
        .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), opts.port));
    match NativeService::bind(state_dir, preferred) {
        Ok(svc) => Ok(svc),
        Err(err) if !opts.explicit_port && err.kind() == ErrorKind::AddrInUse => {
            let fallback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
            NativeService::bind(state_dir, fallback)
        }
        Err(err) => Err(err),
    }
}

fn open_system_browser(url: &str) {
    #[cfg(windows)]
    let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
    #[cfg(target_os = "linux")]
    let _ = Command::new("xdg-open").arg(url).spawn();
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();
}

fn print_help() {
    println!(
        "Cinderstar Harness v{version}\n\n\
         Usage:\n  cinderstar [OPTIONS]\n\n\
         Options:\n  \
         --port <PORT>          Loopback HTTP port (default: {DEFAULT_PORT}, falls back to ephemeral if busy)\n  \
         --listen <ADDR:PORT>   Explicit loopback bind address (e.g. 127.0.0.1:47321)\n  \
         --data-dir <PATH>      Private state & workspace folder\n  \
         --assets-root <PATH>   Path to apps/desktop frontend directory\n  \
         --no-open              Do not open the web browser automatically\n  \
         -h, --help             Show this help message",
        version = env!("CARGO_PKG_VERSION")
    );
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(windows)]
    local_ai_host::windows_security_handle::use_current_user_default_owner()?;

    let opts = parse_args(env::args_os().skip(1))?;
    if opts.show_help {
        print_help();
        return Ok(());
    }

    let data_dir = resolve_absolute_dir(&opts.data_dir.clone().unwrap_or_else(default_data_dir))?;
    let state_dir = resolve_absolute_dir(&data_dir.join("state"))?;
    let platform_dir = resolve_absolute_dir(&data_dir.join("platform"))?;
    let memory_dir = resolve_absolute_dir(&platform_dir.join("memory-library"))?;
    local_ai_host::private_fs::restrict(&memory_dir)?;
    let _ = local_ai_desktop::persistent_memory::Store::open_with_short_references(
        &memory_dir,
        true,
    )
    .map_err(|e| format!("Failed to initialize memory library: {e}"))?;
    let assets_dir = find_assets_root(opts.assets_root.clone())?;

    let service = bind_service(&state_dir, &opts)?
        .with_owner_registry(&platform_dir, "cinderstar-local")?
        .with_owner_library(local_ai_desktop::service::NativeOwnerLibraryBinding {
            root: memory_dir,
            short_references: true,
            project_scopes: std::collections::BTreeMap::new(),
        })?;
    #[cfg(windows)]
    let service = service.with_native_connector_jobs()?;
    let service = service.with_frontend_assets(&assets_dir)?;

    let url = format!("http://{}/", service.descriptor().address);
    println!("Cinderstar Harness v{}", env!("CARGO_PKG_VERSION"));
    println!("URL:    {url}");
    println!("Data:   {}", data_dir.display());
    println!("Assets: {}", assets_dir.display());
    println!("Press Ctrl+C to stop.");

    if opts.open_browser {
        let open_url = url.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(300));
            open_system_browser(&open_url);
        });
    }

    service.serve()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_defaults_and_flags() {
        let defaults = parse_args(Vec::<OsString>::new()).unwrap();
        assert_eq!(defaults, CliOptions::default());

        let parsed = parse_args([
            OsString::from("--port"),
            OsString::from("0"),
            OsString::from("--no-open"),
            OsString::from("--data-dir"),
            OsString::from("custom-data"),
        ])
        .unwrap();
        assert_eq!(parsed.port, 0);
        assert!(parsed.explicit_port);
        assert!(!parsed.open_browser);
        assert_eq!(parsed.data_dir, Some(PathBuf::from("custom-data")));
    }

    #[test]
    fn rejects_non_loopback_listen_address() {
        let err = parse_args([
            OsString::from("--listen"),
            OsString::from("0.0.0.0:47321"),
        ])
        .unwrap_err();
        assert!(err.contains("loopback"));
    }
}
