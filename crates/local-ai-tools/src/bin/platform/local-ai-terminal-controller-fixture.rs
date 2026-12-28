use local_ai_core::{EventId, TerminalSessionId};
use local_ai_tools::{
    DurableTerminalCommandKind, DurableTerminalSupervisorProfile, LinuxDurableTerminalManager,
};
use std::fs;
use std::io::{self, Write as _};
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

pub(super) fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    let [
        profile_path,
        terminal_session_id,
        command_id,
        requested_at_ms,
        input,
    ] = arguments.as_slice()
    else {
        return Err("usage: local-ai-terminal-controller-fixture PROFILE SESSION COMMAND REQUESTED_AT_MS INPUT".into());
    };
    let profile: DurableTerminalSupervisorProfile =
        serde_json::from_slice(&fs::read(PathBuf::from(profile_path))?)?;
    let manager = LinuxDurableTerminalManager::new(profile)?;
    let terminal_session_id: TerminalSessionId =
        serde_json::from_value(serde_json::Value::String(terminal_session_id.clone()))?;
    let command_id: EventId =
        serde_json::from_value(serde_json::Value::String(command_id.clone()))?;
    let command = manager.prepare_command(
        terminal_session_id,
        command_id,
        DurableTerminalCommandKind::Write {
            input: input.clone(),
            submit: true,
        },
        requested_at_ms.parse()?,
    )?;
    println!("{}", serde_json::to_string(&command)?);
    io::stdout().flush()?;
    thread::sleep(Duration::from_secs(30));
    Err("fixture was not interrupted after command publication".into())
}
