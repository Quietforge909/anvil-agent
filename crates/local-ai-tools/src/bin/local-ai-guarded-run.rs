// Linux helper retained for its native runtime and historical evidence.
#[cfg(target_os = "linux")]
#[path = "platform/local-ai-guarded-run.rs"]
mod linux;
#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode { linux::main() }
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("local-ai-guarded-run requires a Linux host");
    std::process::exit(2);
}
