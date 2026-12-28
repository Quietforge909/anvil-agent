use local_ai_core::Sha256Digest;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use super::Result;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub path: PathBuf,
    pub sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Command {
    pub program: Artifact,
    pub arguments: Vec<String>,
    pub working_directory: PathBuf,
    pub environment: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum Execution {
    Ready { command: Command },
    Unavailable { reason: String },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Cell {
    pub id: String,
    pub platform: String,
    pub timeout_seconds: u64,
    pub execution: Execution,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub schema: String,
    pub name: String,
    /// Frozen model, task, adapter and verifier manifests, not model payloads.
    pub required_inputs: Vec<Artifact>,
    /// The planner freezes the order, including randomized repeated attempts.
    /// Execution never reorders, drops, retries or repairs failed attempts.
    pub cells: Vec<Cell>,
}

impl Plan {
    pub fn validate(&self) -> Result<()> {
        if self.schema != "local-ai.comparison-execution-plan.v1"
            || self.name.is_empty()
            || self.cells.is_empty()
            || self.cells.len() > 10_000
        {
            return Err("invalid comparison plan header or cell count".into());
        }
        let mut ids = BTreeSet::new();
        for cell in &self.cells {
            if cell.id.is_empty()
                || cell.id.len() > 80
                || !cell
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
                || !ids.insert(&cell.id)
                || cell.platform.is_empty()
                || !(1..=259_200).contains(&cell.timeout_seconds)
            {
                return Err("invalid or duplicate comparison cell identity / timeout".into());
            }
            match &cell.execution {
                Execution::Unavailable { reason } if reason.trim().is_empty() => {
                    return Err("unavailable cell needs a reason".into());
                }
                Execution::Ready { command } => {
                    if !command.program.path.is_absolute()
                        || !command.working_directory.is_absolute()
                        || command.arguments.iter().any(|s| s.contains('\0'))
                        || command.environment.iter().any(|(key, value)| {
                            key.is_empty() || key.contains(['=', '\0']) || value.contains('\0')
                        })
                    {
                        return Err("invalid command path, argument or environment".into());
                    }
                }
                Execution::Unavailable { .. } => {}
            }
        }
        if self.required_inputs.iter().any(|a| !a.path.is_absolute()) {
            return Err("required input paths must be absolute".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Active {
    pub unit: String,
    pub description: String,
    pub started_at_ms: u64,
    pub invocation_id: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceExit {
    pub active: Active,
    pub service_result: String,
    pub exit_code: String,
    pub exit_status: String,
    pub invocation_id: String,
    pub settled_at_ms: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Completed,
    Failed,
    TimedOut,
    Unavailable,
    Interrupted,
    InfrastructureError,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Finished {
    pub active: Option<Active>,
    pub outcome: Outcome,
    pub detail: String,
    pub exit_code: Option<i32>,
    pub exit_signal: Option<i32>,
    #[serde(rename = "finished_at_ms")]
    pub ended_at_ms: u64,
    pub unit_properties: BTreeMap<String, String>,
    pub cleanup_error: Option<String>,
    pub logs: Vec<Artifact>,
}

impl Finished {
    pub fn simple(outcome: Outcome, detail: String, active: Option<Active>) -> Result<Self> {
        Ok(Self {
            active,
            outcome,
            detail,
            exit_code: None,
            exit_signal: None,
            ended_at_ms: super::store::now_ms()?,
            unit_properties: BTreeMap::new(),
            cleanup_error: None,
            logs: Vec::new(),
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(
    tag = "state",
    content = "receipt",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Progress {
    Pending,
    Active(Active),
    /// The exit observation is durable before its service is stopped/unloaded.
    Finalizing(Finished),
    Finished(Finished),
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub schema: String,
    pub plan_sha256: Sha256Digest,
    pub runner_sha256: Sha256Digest,
    pub run_id: String,
    pub rows: Vec<Progress>,
}
