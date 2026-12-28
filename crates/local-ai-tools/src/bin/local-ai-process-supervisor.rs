// Linux helper retained for its native runtime and historical evidence.
#[cfg(target_os = "linux")]
#[path = "platform/local-ai-process-supervisor.rs"]
mod linux;
#[cfg(target_os = "linux")]
fn main() { linux::main() }
#[cfg(windows)]
fn main() {
    use std::{path::PathBuf, str::FromStr};
    let mut args=std::env::args_os().skip(1);
    let request_flag=args.next();let path=args.next();let digest_flag=args.next();let digest=args.next();
    let result=(|| -> Result<(),Box<dyn std::error::Error>> {
        let custody=request_flag.as_deref()==Some(std::ffi::OsStr::new("--grant-custodian"));
        if (!custody && request_flag.as_deref()!=Some(std::ffi::OsStr::new("--request")))
            || digest_flag.as_deref()!=Some(std::ffi::OsStr::new("--sha256")) || args.next().is_some() {
            return Err("Expected --request PATH --sha256 DIGEST".into());
        }
        let path=PathBuf::from(path.ok_or("Missing request path")?);
        let sha=local_ai_core::Sha256Digest::from_str(digest.as_deref().and_then(|s|s.to_str()).ok_or("Missing digest")?)?;
        if custody {local_ai_tools::process::native_windows::project_access::run_project_grant_custodian(&path,sha)?;}
        else {local_ai_tools::process::native_windows::run_supervisor(&path,sha)?;}
        Ok(())
    })();
    if let Err(error)=result {eprintln!("Native process supervisor failed: {error}");std::process::exit(1);}
}
#[cfg(not(any(target_os = "linux", windows)))]
fn main() {
    eprintln!("local-ai-process-supervisor requires a Linux host");
    std::process::exit(2);
}
