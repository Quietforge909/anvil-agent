//! Existing process/terminal names shared by OS implementations.
pub const RUN: &str = "process.run";
pub const JOB: &str = "process.job";
pub const TERMINAL: &str = "terminal.session";

#[must_use]
pub fn is_tool(name: &str) -> bool {
    matches!(name, TERMINAL | JOB)
}

/// Request-shape classification is independent of the selected execution OS.
#[must_use]
pub fn starts(name: &str, input: &serde_json::Value) -> bool {
    is_tool(name) && (input["action"] == "start" || name == JOB && input["action"] == "run" && input["wait"] == "background")
}
