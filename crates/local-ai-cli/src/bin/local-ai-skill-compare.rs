//! Offline operator entry point. Outputs advice, never mutates a live library.
use clap::Parser;
use local_ai_cli::cumulative_skill_evaluation::{Comparison, compare};
use local_ai_store::EvidenceStore;
use std::{fs::File, io::Read, path::PathBuf};

#[derive(Parser)]
struct Args {
    #[arg(long)]
    evidence_root: PathBuf,
    #[arg(long)]
    comparison: PathBuf,
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let mut bytes = Vec::new();
    File::open(args.comparison)?
        .take(4 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 4 * 1024 * 1024 {
        return Err("Comparison exceeds 4 MiB".into());
    }
    let report: Comparison = serde_json::from_slice(&bytes)?;
    let evidence = EvidenceStore::open(args.evidence_root)?;
    let result = compare(&evidence, &report)?;
    let serialized = serde_json::to_vec_pretty(&result)?;
    let retained = evidence.put_bytes(&serialized)?;
    println!(
        "{}",
        serde_json::json!({"recommendation":result,"evidence_sha256":retained.sha256})
    );
    Ok(())
}
