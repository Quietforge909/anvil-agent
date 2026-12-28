//! Bounded batch bridge for the read-only monitor; uses the same Rust mapping
//! as model history. Never returns source text, stdout or credential material.
use local_ai_controller::ActionStatus;
use serde::Deserialize;
use std::io::{self, Read};
#[derive(Deserialize)]
struct Request {
    tool: String,
    status: ActionStatus,
    output: serde_json::Value,
}
fn main() {
    if let Err(error) = run() {
        eprintln!("outcome projection failed: {error}");
        std::process::exit(1);
    }
}
fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut data = Vec::new();
    io::stdin()
        .take(8 * 1024 * 1024 + 1)
        .read_to_end(&mut data)?;
    if data.len() > 8 * 1024 * 1024 {
        return Err("batch exceeds 8 MiB".into());
    }
    let requests: Vec<Request> = serde_json::from_slice(&data)?;
    if requests.len() > 512 {
        return Err("batch exceeds 512 results".into());
    }
    let output = requests
        .iter()
        .map(|r| local_ai_tools::outcome::classify(&r.tool, r.status, &r.output))
        .collect::<Vec<_>>();
    serde_json::to_writer(io::stdout(), &output)?;
    Ok(())
}
