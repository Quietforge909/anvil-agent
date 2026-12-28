//! Sequential qualification orchestration; benchmark scoring belongs to the
//! independent verifier invoked by each admitted adapter.

#[cfg(target_os = "linux")]
#[path = "comparison_runner/mod.rs"]
mod runner;

fn main() {
    #[cfg(target_os = "linux")]
    match runner::main() {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("comparison runner: {error}");
            std::process::exit(2);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("comparison runner requires Linux user systemd");
        std::process::exit(2);
    }
}
