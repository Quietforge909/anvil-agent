// Linux helper retained for its native runtime and historical evidence.
#[cfg(target_os = "linux")]
#[path = "platform/local-ai-terminal-supervisor.rs"]
mod linux;
#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::main()
}
#[cfg(windows)]
fn main() {
    let result = (|| -> Result<bool, Box<dyn std::error::Error>> {
        use std::{path::PathBuf, str::FromStr};
        let mut args = std::env::args_os().skip(1);
        let first = args.next();
        if first.as_deref() == Some(std::ffi::OsStr::new("--initialize-console-utf8")) {
            if args.next().is_some() {
                return Err("Unexpected console initializer argument".into());
            }
            local_ai_host::windows_terminal::initialize_current_console_utf8()?;
            return Ok(true);
        }
        if first.as_deref() != Some(std::ffi::OsStr::new("--request")) {
            return Err("Missing --request".into());
        }
        let path = PathBuf::from(args.next().ok_or("Missing request path")?);
        if args.next().as_deref() != Some(std::ffi::OsStr::new("--sha256")) {
            return Err("Missing --sha256".into());
        }
        let sha = local_ai_core::Sha256Digest::from_str(
            args.next()
                .and_then(|s| s.into_string().ok())
                .as_deref()
                .ok_or("Missing digest")?,
        )?;
        if args.next().is_some() {
            return Err("Unexpected terminal supervisor argument".into());
        }
        Ok(local_ai_tools::process::native_windows::run_windows_terminal_supervisor(&path, sha)?)
    })();
    match result {
        Ok(true) => (),
        Ok(false) => std::process::exit(1),
        Err(error) => {
            eprintln!("Native terminal supervisor failed: {error}");
            std::process::exit(2);
        }
    }
}
#[cfg(not(any(target_os = "linux", windows)))]
fn main() {
    eprintln!("local-ai-terminal-supervisor requires a Linux host");
    std::process::exit(2);
}
