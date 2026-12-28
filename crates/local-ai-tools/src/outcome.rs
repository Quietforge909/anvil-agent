//! Presentation-only operation outcomes. Canonical observations and evidence
//! remain unchanged: completion of an RPC is not completion of its work.
use std::fmt::Write as _;

use local_ai_controller::{ActionObservation, ActionStatus};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ToolOutcome {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<Value>,
}
fn state(status: &str) -> ToolOutcome {
    ToolOutcome {
        status: status.into(),
        code: None,
    }
}
fn code(status: &str, value: Value) -> ToolOutcome {
    ToolOutcome {
        status: status.into(),
        code: Some(value),
    }
}
fn at<'a>(v: &'a Value, paths: &[&str]) -> Option<&'a Value> {
    paths
        .iter()
        .find_map(|p| v.pointer(p).filter(|v| !v.is_null()))
}
fn array_result(v: &Value, paths: &[&str]) -> Option<ToolOutcome> {
    at(v, paths).and_then(Value::as_array).map(|rows| {
        state(if rows.is_empty() {
            "no_results"
        } else {
            "results_found"
        })
    })
}
fn worker(v: &Value) -> ToolOutcome {
    if let Some(rows) = v["results"].as_array() {
        let outcomes = rows
            .iter()
            .map(|r| {
                if matches!(r["status"].as_str(), Some("cancel_requested"))
                    && !matches!(
                        r.pointer("/receipt/state").and_then(Value::as_str),
                        Some(
                            "cancelled"
                                | "completed"
                                | "finished"
                                | "failed"
                                | "timed_out"
                                | "quarantined"
                        )
                    )
                {
                    return state("cancellation_requested");
                }
                if let Some(receipt) = r.get("receipt") {
                    return worker(receipt);
                }
                state(r["status"].as_str().unwrap_or("unknown"))
            })
            .collect::<Vec<_>>();
        if let Some(first) = outcomes.first() {
            return if outcomes.iter().all(|o| o == first) {
                first.clone()
            } else {
                state("mixed_results")
            };
        }
        return array_result(v, &["/workers"]).unwrap_or_else(|| state("no_results"));
    }
    if let Some(s) = v["state"].as_str() {
        if matches!(
            s,
            "cancellation_requested"
                | "prepared"
                | "running"
                | "failed"
                | "cancelled"
                | "timed_out"
                | "quarantined"
        ) {
            return state(if s == "prepared" { "queued" } else { s });
        }
        if matches!(s, "completed" | "finished") {
            if let Some(x) = at(
                v,
                &[
                    "/result/outcome/value/exit_code",
                    "/result/exit_code",
                    "/exit_code",
                ],
            )
            .and_then(Value::as_i64)
            {
                return code(if x == 0 { "exited" } else { "exit_nonzero" }, json!(x));
            }
            return state(s);
        }
    }
    state("unknown")
}

/// Classify only typed contract fields, never arbitrary page/source/stdout text.
#[must_use]
pub fn classify(tool: &str, status: ActionStatus, output: &Value) -> ToolOutcome {
    if status == ActionStatus::Denied {
        return state("denied");
    }
    if matches!(
        tool,
        "research.select"
            | "artifact.download"
            | "browser.navigate"
            | "browser.action"
            | "browser.click"
            | "browser.session.start"
    ) {
        if let Some(http) = at(
            output,
            &[
                "/http_status",
                "/read/document/document/http_status",
                "/document/document/http_status",
                "/snapshot/access/http_status",
                "/initial_snapshot/access/http_status",
            ],
        )
        .and_then(Value::as_u64)
        {
            if http >= 400 {
                return code("http_error", json!(http));
            }
        }
        if let Some(access) = at(
            output,
            &["/snapshot/access/state", "/initial_snapshot/access/state"],
        )
        .and_then(Value::as_str)
        {
            if !matches!(access, "http_success" | "redirect" | "unknown") {
                return state(access);
            }
        }
    }
    if tool == "process.run" {
        if let Some(s) = output["termination"].as_str() {
            if s != "completed" {
                return state(s);
            }
        }
        if let Some(signal) = output.get("exit_signal").filter(|v| !v.is_null()) {
            return code("signalled", signal.clone());
        }
        if let Some(exit) = output.get("exit_code").filter(|v| !v.is_null()) {
            return code(
                if exit != 0 {
                    "exit_nonzero"
                } else if status == ActionStatus::Passed {
                    "exited"
                } else {
                    "failed"
                },
                exit.clone(),
            );
        }
    }
    if tool == "file.write" {
        let errors = output["errors"].as_array().is_some_and(|a| !a.is_empty());
        if errors {
            return state(if output["workspace_mutated"] == true {
                "partial_failure"
            } else {
                "failed"
            });
        }
        if status == ActionStatus::Passed && output["complete"] == false {
            return state("staged");
        }
        if let Some(writes) = output["writes"].as_array() {
            if writes.iter().any(|v| v["status"] == "staged") {
                return state(if status == ActionStatus::Passed {
                    "staged"
                } else {
                    "partial_failure"
                });
            }
            if status == ActionStatus::Passed
                && !writes.is_empty()
                && writes.iter().all(|v| v["status"] == "skipped")
            {
                return state("unchanged");
            }
            if !writes.is_empty()
                && writes
                    .iter()
                    .all(|v| matches!(v["status"].as_str(), Some("committed" | "skipped")))
            {
                return state(if status == ActionStatus::Passed {
                    "passed"
                } else {
                    "failed"
                });
            }
            return state("unknown");
        }
    }
    if status == ActionStatus::Failed {
        return output
            .get("error_code")
            .filter(|v| v.is_string())
            .map_or_else(|| state("failed"), |v| code("failed", v.clone()));
    }
    if tool.starts_with("process.job") || tool.starts_with("terminal.session") {
        return worker(output);
    }
    if tool == "research.select" {
        if let Some(s) = output["state"].as_str() {
            if matches!(s, "indexing" | "indexing_failed") {
                return state(s);
            }
        }
        if let Some(s) = at(
            output,
            &[
                "/evidence_coverage/final_decision",
                "/answer/outcome",
                "/outcome",
            ],
        )
        .and_then(Value::as_str)
        {
            return state(s);
        }
        if output["coverage_complete"] == false {
            return state("partial");
        }
        if output["diagnostics"]
            .as_array()
            .is_some_and(|v| !v.is_empty())
        {
            return state(
                if output["candidates"]
                    .as_array()
                    .is_some_and(|v| v.is_empty())
                {
                    "search_unavailable"
                } else {
                    "partial_results"
                },
            );
        }
        if let Some(x) = array_result(
            output,
            &[
                "/candidates",
                "/passages",
                "/videos",
                "/search/videos",
                "/result/videos",
            ],
        ) {
            return x;
        }
        if output.get("transcript").is_some_and(Value::is_null) {
            return state("captions_unavailable");
        }
        if output["coverage_complete"] == false {
            return state("partial");
        }
        return state("retrieved");
    }
    if tool == "file.read" {
        return state(
            if output["truncated"] == true || output["output_truncated"] == true {
                "partial_read"
            } else {
                "read"
            },
        );
    }
    if tool == "file.list" {
        return array_result(output, &["/entries"]).unwrap_or_else(|| state("listed"));
    }
    if tool.starts_with("project.") {
        if let Some(x) = array_result(
            output,
            &[
                "/matches",
                "/results",
                "/sources",
                "/candidates",
                "/symbols",
            ],
        ) {
            return x;
        }
        return state("observed");
    }
    if tool == "credential.list" {
        return array_result(output, &["/credentials", "/entries"])
            .unwrap_or_else(|| state("listed"));
    }
    if tool == "draft.inspect" {
        return state("observed");
    }
    if matches!(tool, "draft.begin" | "draft.append" | "draft.rebase") {
        return state("staged");
    }
    if tool == "draft.abandon" {
        return state("abandoned");
    }
    if tool == "browser.capture" {
        return state("captured");
    }
    // Mutations and verified attestations keep Passed. No new task correctness
    // or source truth verdict is inferred from these successful effects.
    state("passed")
}

fn append_hex_rows(preview: &mut String, bytes: &[&str], offset: u64) {
    for (row, bytes) in bytes.chunks(16).enumerate() {
        let start = offset + (row * 16) as u64;
        writeln!(preview, "0x{start:04x}  {}", bytes.join(" ")).expect("write to String");
    }
}

fn compact_binary_preview(hex: &str, offset: u64) -> Option<String> {
    const MINIMUM_RUN_BYTES: usize = 8;
    if !hex.len().is_multiple_of(2) || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let bytes: Vec<_> = (0..hex.len()).step_by(2).map(|i| &hex[i..i + 2]).collect();
    offset.checked_add(bytes.len() as u64)?;

    let mut preview = String::new();
    let mut literal_start = 0;
    let mut position = 0;
    for run in bytes.chunk_by(|left, right| left == right) {
        let end = position + run.len();
        if run.len() >= MINIMUM_RUN_BYTES {
            append_hex_rows(
                &mut preview,
                &bytes[literal_start..position],
                offset + literal_start as u64,
            );
            let start = offset + position as u64;
            writeln!(preview, "0x{start:04x}  {} x {}", run[0], run.len()).expect("write to String");
            literal_start = end;
        }
        position = end;
    }
    if literal_start == 0 {
        return None;
    }
    append_hex_rows(&mut preview, &bytes[literal_start..], offset + literal_start as u64);
    preview.pop(); // Remove the final newline before comparing payload sizes.
    (preview.len() < hex.len()).then_some(preview)
}

/// Same compact envelope for native history, held suffixes and recovery. The
/// original observation is retained separately for all internal consumers.
#[must_use]
pub fn model_observation(tool: &str, observation: &ActionObservation) -> Value {
    let mut value = serde_json::to_value(observation).expect("serializable observation");
    let outcome = classify(tool, observation.status, &observation.output);
    value["status"] = json!(outcome.status);
    if tool == "file.read"
        && let Some(output) = value["output"].as_object_mut()
        && output.get("mode").and_then(Value::as_str) == Some("binary")
        && let Some(offset) = output.get("offset_bytes").and_then(Value::as_u64)
        && let Some(hex) = output.get("hex").and_then(Value::as_str)
        && let Some(preview) = compact_binary_preview(hex, offset)
    {
        output.remove("hex");
        output.insert("hex_preview".into(), json!(preview));
    }
    if let Some(c) = outcome.code {
        // A root-level code is already immediately visible. Keep HTTP codes
        // prominent when their canonical field is nested in page metadata.
        if !["exit_code", "exit_signal", "error_code"]
            .iter()
            .any(|key| observation.output.get(*key) == Some(&c))
        {
            value["code"] = c;
        }
    }
    // Remove only known redundant boilerplate; retain specific qualifiers.
    if matches!(
        observation.summary.as_str(),
        "filesystem tool completed"
            | "isolated process completed"
            | "isolated durable process completed"
            | "revision-bound project intelligence completed"
            | "terminal worker operation completed"
            | "Worker request accepted; inspect receipt state and result for the process outcome"
    ) {
        value.as_object_mut().unwrap().remove("summary");
    }
    value
}

#[must_use]
pub fn model_control(tool: &str, result: &Value) -> Value {
    let mut result = result.clone();
    if !matches!(result["status"].as_str(), Some("passed" | "settled")) {
        return result;
    }
    let status = if result["file_projection_pending"] == true {
        "saved_projection_pending"
    } else if tool == "goal.finish" {
        "completion_recorded"
    } else if tool == "goal.status" {
        "observed"
    } else if tool.starts_with("goal.") {
        "updated"
    } else if tool.starts_with("catalog.") {
        "catalog_result"
    } else if tool == "research.notes" {
        "notes_result"
    } else if tool == "skill" {
        "skill_result"
    } else {
        "recorded"
    };
    result["status"] = json!(status);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn outcomes_are_not_rpc_success_and_never_parse_untrusted_text() {
        let p = ActionStatus::Passed;
        for (tool, output, want) in [
            (
                "research.select",
                json!({"read":{"document":{"document":{"http_status":404}}}}),
                "http_error",
            ),
            (
                "browser.navigate",
                json!({"snapshot":{"access":{"http_status":403}}}),
                "http_error",
            ),
            (
                "research.select",
                json!({"state":"indexing_failed","passages":[]}),
                "indexing_failed",
            ),
            ("research.select", json!({"candidates":[]}), "no_results"),
            (
                "research.select",
                json!({"text":"404 error failed","document":{"document":{"http_status":200}}}),
                "retrieved",
            ),
            (
                "research.select",
                json!({"transcript":null}),
                "captions_unavailable",
            ),
            (
                "process.job",
                json!({"results":[{"status":"started","receipt":{"state":"running"}}]}),
                "running",
            ),
            (
                "terminal.session",
                json!({"results":[{"status":"cancel_requested","receipt":{"state":"running"}}]}),
                "cancellation_requested",
            ),
            (
                "file.write",
                json!({"complete":false,"writes":[{"status":"staged"}],"errors":[]}),
                "staged",
            ),
            (
                "file.write",
                json!({"complete":true,"writes":[{"status":"committed"}],"errors":[]}),
                "passed",
            ),
            (
                "process.run",
                json!({"termination":"completed","exit_code":0}),
                "exited",
            ),
            ("project.search", json!({"matches":[]}), "no_results"),
            (
                "file.read",
                json!({"text":"404 failed", "next_start_line":20}),
                "read",
            ),
            (
                "browser.capture",
                json!({"snapshot":{"access":{"http_status":404}}}),
                "captured",
            ),
        ] {
            assert_eq!(classify(tool, p, &output).status, want, "{tool}: {output}");
        }
        assert_eq!(
            classify(
                "process.run",
                ActionStatus::Failed,
                &json!({"termination":"completed","exit_code":1})
            ),
            code("exit_nonzero", json!(1))
        );
        assert_eq!(
            classify(
                "process.run",
                ActionStatus::Failed,
                &json!({"termination":"timed_out"})
            )
            .status,
            "timed_out"
        );
        assert_eq!(
            classify(
                "file.write",
                ActionStatus::Failed,
                &json!({"errors":[{}],"workspace_mutated":true})
            )
            .status,
            "partial_failure"
        );
        assert_eq!(
            classify(
                "research.select",
                p,
                &json!({"coverage_complete":false,"passages":[]})
            )
            .status,
            "partial"
        );
        assert_eq!(
            classify("research.select", p, &json!({"result":{"videos":[]}})).status,
            "no_results"
        );
        assert_eq!(
            classify(
                "file.write",
                ActionStatus::Failed,
                &json!({"complete":true})
            )
            .status,
            "failed"
        );
        assert_eq!(
            classify(
                "process.job",
                p,
                &json!({"results":[{"status":"cancel_requested","receipt":{"state":"cancelled"}}]})
            )
            .status,
            "cancelled"
        );
        assert_eq!(classify("file.write",p,&json!({"complete":true,"writes":[{"status":"committed"}],"open_writes":[{"write_id":"another"}]})).status,"passed");
        assert_eq!(
            classify("file.read", ActionStatus::Denied, &json!({})).status,
            "denied"
        );
    }
    #[test]
    fn projection_preserves_payload_and_original_evidence() {
        let raw = ActionObservation {
            action_id: local_ai_core::ActionId::new(),
            status: ActionStatus::Passed,
            summary: "filesystem tool completed".into(),
            output: json!({"text":"source", "next_start_line":2}),
            evidence_sha256: Some(local_ai_core::Sha256Digest::hash(b"raw")),
        };
        let view = model_observation("file.read", &raw);
        assert_eq!(view["status"], "read");
        assert!(view.get("summary").is_none());
        assert_eq!(view["output"], raw.output);
        assert_eq!(raw.status, ActionStatus::Passed);
        assert_eq!(view["evidence_sha256"], json!(raw.evidence_sha256));
        let command = ActionObservation {
            status: ActionStatus::Failed,
            summary: "isolated durable process completed".into(),
            output: json!({"termination":"completed","exit_code":7}),
            ..raw.clone()
        };
        let compact = model_observation("process.run", &command);
        assert_eq!(compact["status"], "exit_nonzero");
        assert!(compact.get("code").is_none());
        assert!(compact.get("summary").is_none());
        assert_eq!(compact["output"]["exit_code"], 7);

        assert_eq!(
            model_control(
                "goal.finish",
                &json!({"status":"settled","goal":{"state":"completed"}})
            )["status"],
            "completion_recorded"
        );
        assert_eq!(
            model_control(
                "catalog.load",
                &json!({"status":"retry_required","execution_state":"not_executed"})
            )["status"],
            "retry_required"
        );
    }
}
