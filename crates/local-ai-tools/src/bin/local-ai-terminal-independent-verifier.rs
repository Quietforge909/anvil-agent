// Linux helper retained for its native runtime and historical evidence.
#[cfg(target_os = "linux")]
#[path = "platform/local-ai-terminal-independent-verifier.rs"]
mod linux;
#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> { linux::main() }
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("local-ai-terminal-independent-verifier requires a Linux host");
    std::process::exit(2);
}
