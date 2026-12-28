use local_ai_core::Sha256Digest;
use local_ai_tools::run_durable_terminal_supervisor;
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr as _;

pub(super) fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(error) => {
            eprintln!("local-ai-terminal-supervisor: {error}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<bool, Box<dyn std::error::Error>> {
    let mut arguments = std::env::args().skip(1);
    let request_flag = arguments.next().ok_or("missing --request")?;
    let request_path = arguments.next().ok_or("missing request path")?;
    let digest_flag = arguments.next().ok_or("missing --sha256")?;
    let digest = arguments.next().ok_or("missing request digest")?;
    if request_flag != "--request" || digest_flag != "--sha256" || arguments.next().is_some() {
        return Err("usage: local-ai-terminal-supervisor --request PATH --sha256 SHA256".into());
    }
    Ok(run_durable_terminal_supervisor(
        &PathBuf::from(request_path),
        Sha256Digest::from_str(&digest)?,
    )?)
}
