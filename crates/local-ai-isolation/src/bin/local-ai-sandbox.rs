#[cfg(target_os = "linux")]
use local_ai_isolation::{execute, load_policy};
#[cfg(target_os = "linux")]
use std::env;
#[cfg(target_os = "linux")]
use std::error::Error;
#[cfg(target_os = "linux")]
use std::io::{Read as _, Write as _};
#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt as _;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::process::Command;

#[cfg(target_os = "linux")]
fn main() {
    if let Err(error) = run() {
        eprintln!("local-ai-sandbox: {error}");
        std::process::exit(125);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("local-ai-sandbox: Landlock exec is available only on Linux");
    std::process::exit(125);
}

#[cfg(target_os = "linux")]
fn run() -> Result<(), Box<dyn Error>> {
    let mut arguments = env::args_os();
    let _program = arguments.next();
    let operation = arguments.next().ok_or("missing operation")?;
    if operation == "observe" {
        let policy_path = PathBuf::from(arguments.next().ok_or("missing policy path")?);
        let timeout_ms = arguments
            .next()
            .ok_or("missing timeout in milliseconds")?
            .to_str()
            .ok_or("invalid timeout")?
            .parse::<u64>()?;
        if arguments.next().is_some() {
            return Err("unexpected observation argument".into());
        }
        let receipt = local_ai_isolation::observe_isolated_command(
            &load_policy(&policy_path)?,
            &env::current_exe()?,
            std::time::Duration::from_millis(timeout_ms),
        )?;
        serde_json::to_writer(std::io::stdout().lock(), &receipt)?;
        return Ok(());
    }
    if operation == "pty-launch" {
        let program = PathBuf::from(arguments.next().ok_or("missing PTY program")?);
        let program = program.canonicalize()?;
        let metadata = std::fs::symlink_metadata(&program)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err("PTY program must be an exact regular file".into());
        }
        let terminal = rustix::io::dup(rustix::stdio::stdin())?;
        rustix_openpty::login_tty(terminal)?;
        let error = Command::new(program).args(arguments).env_clear().exec();
        return Err(error.into());
    }
    if operation == "readiness-gate" {
        let program = PathBuf::from(arguments.next().ok_or("missing gated program")?);
        if !program.is_absolute() || program.canonicalize()? != program {
            return Err("gated program must be an exact canonical path".into());
        }
        let metadata = std::fs::symlink_metadata(&program)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err("gated program must be an exact regular file".into());
        }
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(b"LOCAL_AI_SANDBOX_READY\n")?;
        stdout.flush()?;
        drop(stdout);
        let mut release = Vec::new();
        std::io::stdin().lock().take(16).read_to_end(&mut release)?;
        if release != b"GO\n" {
            return Err("invalid readiness release".into());
        }
        let error = Command::new(program).args(arguments).exec();
        return Err(error.into());
    }
    if operation != "exec" {
        return Err(
            "usage: local-ai-sandbox exec <policy.json> | observe <policy.json> <timeout-ms> | readiness-gate <program> [args...] | pty-launch <program> [args...]".into(),
        );
    }
    let policy_path = PathBuf::from(arguments.next().ok_or("missing policy path")?);
    if arguments.next().is_some() {
        return Err("unexpected argument after policy path".into());
    }
    let policy = load_policy(&policy_path)?;
    execute(&policy)?;
    Err("sandboxed exec unexpectedly returned".into())
}
