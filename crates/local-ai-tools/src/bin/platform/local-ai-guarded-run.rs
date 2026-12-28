use local_ai_tools::{
    GuardedCommandOutcome, GuardedCommandRequest, load_host_telemetry_policy, run_guarded_command,
    verify_guarded_command_evidence, verify_guarded_failure_evidence,
};
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

pub(super) fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("local-ai-guarded-run: {error}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let mut arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
    if arguments.first().and_then(|value| value.to_str()) == Some("verify") {
        return verify_completed_command(&arguments);
    }
    if arguments.first().and_then(|value| value.to_str()) == Some("verify-failure") {
        return verify_failed_command(&arguments);
    }
    if arguments.len() < 5 || arguments.get(3).and_then(|value| value.to_str()) != Some("--") {
        return Err(
            "usage: local-ai-guarded-run POLICY EVIDENCE_DIRECTORY CURRENT_DIRECTORY -- PROGRAM [ARG ...]\n       local-ai-guarded-run verify EVIDENCE_DIRECTORY\n       local-ai-guarded-run verify-failure EVIDENCE_DIRECTORY"
                .into(),
        );
    }
    let policy_path = PathBuf::from(arguments.remove(0));
    let evidence_directory = PathBuf::from(arguments.remove(0));
    let current_directory = PathBuf::from(arguments.remove(0));
    arguments.remove(0);
    let program = PathBuf::from(arguments.remove(0));
    let arguments = arguments
        .into_iter()
        .map(os_string_to_utf8)
        .collect::<Result<Vec<_>, _>>()?;
    let (policy, policy_sha256) = load_host_telemetry_policy(&policy_path)?;
    let request = GuardedCommandRequest {
        policy,
        policy_sha256,
        evidence_directory: evidence_directory.clone(),
        current_directory,
        program,
        arguments,
    };
    let receipt = run_guarded_command(&request)?;
    let verified = verify_guarded_command_evidence(&evidence_directory)?;
    if receipt != verified {
        return Err("post-run evidence verification returned a different receipt".into());
    }
    println!(
        "guarded-run outcome={:?} passed={} evidence={}",
        receipt.outcome,
        receipt.passed,
        evidence_directory.display()
    );
    Ok(match receipt.outcome {
        GuardedCommandOutcome::Completed if receipt.passed => ExitCode::SUCCESS,
        GuardedCommandOutcome::SafetyStopped
        | GuardedCommandOutcome::TimedOut
        | GuardedCommandOutcome::Cancelled => ExitCode::from(3),
        GuardedCommandOutcome::Completed
        | GuardedCommandOutcome::CommandFailed
        | GuardedCommandOutcome::EvidenceFailed => ExitCode::from(1),
    })
}

fn verify_completed_command(
    arguments: &[OsString],
) -> Result<ExitCode, Box<dyn std::error::Error>> {
    if arguments.len() != 2 {
        return Err("usage: local-ai-guarded-run verify EVIDENCE_DIRECTORY".into());
    }
    let evidence_directory = PathBuf::from(&arguments[1]);
    let receipt = verify_guarded_command_evidence(&evidence_directory)?;
    println!(
        "guarded-run evidence verified outcome={:?} passed={} evidence={}",
        receipt.outcome,
        receipt.passed,
        evidence_directory.display()
    );
    Ok(ExitCode::SUCCESS)
}

fn verify_failed_command(arguments: &[OsString]) -> Result<ExitCode, Box<dyn std::error::Error>> {
    if arguments.len() != 2 {
        return Err("usage: local-ai-guarded-run verify-failure EVIDENCE_DIRECTORY".into());
    }
    let evidence_directory = PathBuf::from(&arguments[1]);
    let receipt = verify_guarded_failure_evidence(&evidence_directory)?;
    println!(
        "guarded-run failure evidence verified phase={} cleanup_verified={} evidence={}",
        receipt.failed_phase,
        receipt.process_group_cleanup_verified,
        evidence_directory.display()
    );
    Ok(ExitCode::SUCCESS)
}

fn os_string_to_utf8(value: OsString) -> Result<String, Box<dyn std::error::Error>> {
    value
        .into_string()
        .map_err(|_| "command arguments must be valid UTF-8".into())
}
