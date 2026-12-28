mod store;
mod systemd;
mod types;

use std::error::Error;
use std::fs;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use types::{
    Active, Artifact, Cell, Command, Execution, Finished, Outcome, Plan, Progress, ServiceExit,
    State,
};

pub type Result<T> = std::result::Result<T, Box<dyn Error>>;

pub fn main() -> Result<i32> {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    if arguments.first().is_some_and(|v| v == "__execute") && arguments.len() == 2 {
        return execute(&systemd::decode_path(&arguments[1])?);
    }
    if arguments.first().is_some_and(|v| v == "__settled") && arguments.len() == 2 {
        return settled(&systemd::decode_path(&arguments[1])?);
    }
    if arguments.len() != 2 {
        return Err(
            "usage: local-ai-comparison-runner PLAN.json RUN_DIRECTORY (same command resumes)"
                .into(),
        );
    }
    let plan: Plan = store::read(Path::new(&arguments[0]))?;
    plan.validate()?;
    let root = Path::new(&arguments[1]);
    store::directory(root)?;
    let root = root.canonicalize()?;
    let _lock = store::lock(&root)?;
    let executable = std::env::current_exe()?.canonicalize()?;
    let mut state = store::open(&root, &plan, &executable)?;
    let interrupted = Arc::new(AtomicBool::new(false));
    for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        signal_hook::flag::register(signal, interrupted.clone())?;
    }
    store::summary(&root, &plan, &state)?;
    for (index, cell) in plan.cells.iter().enumerate() {
        if interrupted.load(Ordering::Relaxed) {
            break;
        }
        if matches!(state.rows[index], Progress::Finished(_)) {
            continue;
        }
        run_cell(
            &root,
            &executable,
            &plan,
            &mut state,
            index,
            cell,
            &interrupted,
        )?;
        store::summary(&root, &plan, &state)?;
    }
    let succeeded = store::summary(&root, &plan, &state)?;
    println!("Results: {}", root.join("summary.json").display());
    Ok(if interrupted.load(Ordering::Relaxed) {
        130
    } else {
        i32::from(!succeeded)
    })
}

fn execute(path: &Path) -> Result<i32> {
    let command: Command = store::read(path)?;
    store::verify(&command.program)?;
    let error = std::process::Command::new(&command.program.path)
        .args(&command.arguments)
        .current_dir(&command.working_directory)
        .env_clear()
        .envs(&command.environment)
        .exec();
    Err(error.into())
}

fn settled(root: &Path) -> Result<i32> {
    // systemd invokes this after process-tree teardown, including timeout and
    // parent-runner death. It retains the exit before successful-unit GC.
    let receipt = ServiceExit {
        active: store::read(&root.join("active.json"))?,
        service_result: std::env::var("SERVICE_RESULT")?,
        exit_code: std::env::var("EXIT_CODE").unwrap_or_default(),
        exit_status: std::env::var("EXIT_STATUS").unwrap_or_default(),
        invocation_id: std::env::var("INVOCATION_ID")?,
        settled_at_ms: store::now_ms()?,
    };
    store::write(&root.join("terminal.json"), &receipt)?;
    Ok(0)
}

fn save(root: &Path, state: &State) -> Result<()> {
    store::write(&root.join("state.json"), state)
}

fn prepare(root: &Path, plan: &Plan, cell: &Cell) -> Result<()> {
    for artifact in &plan.required_inputs {
        store::verify(artifact)?;
    }
    if let Execution::Ready { command } = &cell.execution {
        store::verify(&command.program)?;
        if !command.working_directory.is_dir() {
            return Err("working directory unavailable".into());
        }
        store::directory(root)?;
        store::log(&root.join("stdout.log"))?;
        store::log(&root.join("stderr.log"))?;
        let mut dispatch = command.clone();
        dispatch.environment.insert(
            "LOCAL_AI_COMPARISON_CELL_DIR".into(),
            root.to_str().ok_or("cell directory is not UTF-8")?.into(),
        );
        store::write(&root.join("dispatch.json"), &dispatch)?;
    }
    Ok(())
}

fn run_cell(
    root: &Path,
    executable: &Path,
    plan: &Plan,
    state: &mut State,
    index: usize,
    cell: &Cell,
    interrupted: &AtomicBool,
) -> Result<()> {
    let cell_root = root.join("cells").join(&cell.id);
    if matches!(state.rows[index], Progress::Pending) {
        println!(
            "[{}/{}] {}: starting",
            index + 1,
            plan.cells.len(),
            cell.platform
        );
        match &cell.execution {
            Execution::Unavailable { reason } => {
                state.rows[index] = Progress::Finalizing(Finished::simple(
                    Outcome::Unavailable,
                    reason.clone(),
                    None,
                )?);
                save(root, state)?;
            }
            Execution::Ready { .. } => {
                let active = Active {
                    unit: format!("local-ai-comparison-{}-{index}.service", state.run_id),
                    description: format!(
                        "Local AI comparison {} {} {index}",
                        state.plan_sha256, state.run_id
                    ),
                    started_at_ms: store::now_ms()?,
                    invocation_id: None,
                };
                // Persist intent before dispatch. A crash never replays an
                // ambiguous start or overwrites an earlier attempt's files.
                state.rows[index] = Progress::Active(active.clone());
                save(root, state)?;
                if let Err(error) = prepare(&cell_root, plan, cell).and_then(|()| {
                    store::write(&cell_root.join("active.json"), &active)?;
                    systemd::launch(&active, executable, &cell_root, cell.timeout_seconds)
                }) {
                    let mut receipt = Finished::simple(
                        Outcome::InfrastructureError,
                        error.to_string(),
                        Some(active.clone()),
                    )?;
                    // Launch can report an error after creation. Retain any
                    // actual exit before cleanup, then continue the queue.
                    if let Ok(properties) = systemd::inspect(&active) {
                        receipt.unit_properties = properties;
                    }
                    state.rows[index] = Progress::Finalizing(receipt);
                    save(root, state)?;
                }
            }
        }
    }
    if let Progress::Active(active) = state.rows[index].clone() {
        let receipt = wait(root, &cell_root, state, index, active, interrupted)?;
        state.rows[index] = Progress::Finalizing(receipt);
        save(root, state)?;
    }
    if let Progress::Finalizing(mut receipt) = state.rows[index].clone() {
        if let Some(active) = &receipt.active {
            receipt.cleanup_error = systemd::cleanup(active).err().map(|e| e.to_string());
        }
        for name in ["stdout.log", "stderr.log", "terminal.json"] {
            let path = cell_root.join(name);
            if path.exists() {
                fs::File::open(&path)?.sync_all()?;
                receipt.logs.push(Artifact {
                    sha256: store::hash(&path)?,
                    path,
                });
            }
        }
        println!(
            "[{}/{}] {}: {:?} (exit {:?})",
            index + 1,
            plan.cells.len(),
            cell.platform,
            receipt.outcome,
            receipt.exit_code
        );
        state.rows[index] = Progress::Finished(receipt);
        save(root, state)?;
    }
    Ok(())
}

fn wait(
    root: &Path,
    cell_root: &Path,
    state: &mut State,
    index: usize,
    mut active: Active,
    interrupted: &AtomicBool,
) -> Result<Finished> {
    loop {
        if interrupted.load(Ordering::Relaxed) {
            return Finished::simple(
                Outcome::Interrupted,
                "owner interrupted queue; remaining cells are pending".into(),
                Some(active),
            );
        }
        match systemd::inspect(&active) {
            Ok(properties) => {
                if active.invocation_id.is_none() {
                    active.invocation_id = properties
                        .get("InvocationID")
                        .filter(|id| !id.is_empty())
                        .cloned();
                    state.rows[index] = Progress::Active(active.clone());
                    save(root, state)?;
                }
                match systemd::terminal(&active, cell_root, properties) {
                    Ok(Some(receipt)) => return Ok(receipt),
                    Ok(None) => {}
                    Err(error) => {
                        return Finished::simple(
                            Outcome::InfrastructureError,
                            error.to_string(),
                            Some(active),
                        );
                    }
                }
            }
            Err(error) => {
                return Finished::simple(
                    Outcome::InfrastructureError,
                    error.to_string(),
                    Some(active),
                );
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}
