//! A published model-written report is an explicit submission, not a pass claim.

use local_ai_controller::{ActionObservation, ActionStatus};
use local_ai_core::{FinishReason, Sha256Digest};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeTaskFinishedReport {
    pub path: String,
    pub bytes: u64,
    pub content_sha256: Sha256Digest,
    pub observation_evidence_sha256: Sha256Digest,
}

impl CumulativeTaskFinishedReport {
    pub fn valid(&self) -> bool {
        is_task_finished_report_path(&self.path)
            && self.bytes > 0
            && self.content_sha256 != Sha256Digest::hash(b"")
            && self.observation_evidence_sha256 != Sha256Digest::from_bytes([0; 32])
    }
}

/// Recognize the model's explicit finish request, without judging its work.
/// Owner runs may include a summary before a final standalone marker. Historical
/// controller profiles keep their exact whole-message contract.
pub fn text_requests_completion(
    text: &str,
    expected: &str,
    finish_reason: &FinishReason,
    owner_monitored: bool,
) -> bool {
    text.trim() == expected
        || (owner_monitored
            && *finish_reason == FinishReason::Stop
            && text
                .trim()
                .lines()
                .next_back()
                .is_some_and(|line| line.trim() == expected))
}

/// The journal stores the bounded protocol marker. The complete summary stays
/// in the model response and its immutable evidence, rather than this field.
pub fn completion_control_text(
    text: &str,
    expected: &str,
    finish_reason: &FinishReason,
    owner_monitored: bool,
) -> Option<String> {
    text_requests_completion(text, expected, finish_reason, owner_monitored)
        .then(|| expected.to_owned())
}

/// Root-only filenames accept UTC calendar timestamps or Unix milliseconds.
/// Different timestamps keep successive submissions as separate project files.
pub fn is_task_finished_report_path(path: &str) -> bool {
    let Some(stamp) = path
        .strip_prefix("tasks_finished_report_")
        .and_then(|value| value.strip_suffix(".md"))
    else {
        return false;
    };
    if stamp.len() == 13 && stamp.bytes().all(|byte| byte.is_ascii_digit()) {
        return true;
    }
    if stamp.len() != 16
        || stamp.as_bytes()[8] != b'T'
        || stamp.as_bytes()[15] != b'Z'
        || !stamp
            .bytes()
            .enumerate()
            .all(|(index, byte)| matches!(index, 8 | 15) || byte.is_ascii_digit())
    {
        return false;
    }
    let number = |start, end| stamp[start..end].parse::<u32>().unwrap_or(0);
    let year = number(0, 4);
    let month = number(4, 6);
    let day = number(6, 8);
    let days = match month {
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => 0,
    };
    year > 0
        && day > 0
        && day <= days
        && number(9, 11) < 24
        && number(11, 13) < 60
        && number(13, 15) < 60
}

pub fn published_task_finished_report(
    tool: &str,
    observation: &ActionObservation,
) -> Option<CumulativeTaskFinishedReport> {
    let output = &observation.output;
    if tool != "file.write"
        || observation.status != ActionStatus::Passed
        || output["complete"] != true
        || output["workspace_mutated"] != true
        || !output["errors"].as_array().is_some_and(Vec::is_empty)
    {
        return None;
    }
    output["writes"].as_array()?.iter().find_map(|write| {
        if write["status"] != "committed" || write["workspace_mutated"] != true {
            return None;
        }
        let report = CumulativeTaskFinishedReport {
            path: write["path"].as_str()?.into(),
            bytes: write["next_offset"].as_u64()?,
            content_sha256: write["content_sha256"].as_str()?.parse().ok()?,
            observation_evidence_sha256: observation.evidence_sha256?,
        };
        report.valid().then_some(report)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use local_ai_core::ActionId;
    use serde_json::json;

    #[test]
    fn owner_finish_marker_accepts_summaries_without_treating_mentions_or_truncation_as_completion()
    {
        for text in [
            "DONE",
            "Work and checks are described here.\n\nDONE\n",
            "Summary\r\nDONE\r\n",
        ] {
            assert!(text_requests_completion(
                text,
                "DONE",
                &FinishReason::Stop,
                true
            ));
        }
        assert!(text_requests_completion(
            "Summary\nFINISHED",
            "FINISHED",
            &FinishReason::Stop,
            true
        ));
        for text in [
            "Not DONE yet",
            "DONE\nMore work remains",
            "> DONE",
            "Example:\n```\nDONE\n```",
            "",
        ] {
            assert!(!text_requests_completion(
                text,
                "DONE",
                &FinishReason::Stop,
                true
            ));
        }
        assert!(!text_requests_completion(
            "Summary\nDONE",
            "DONE",
            &FinishReason::OutputLimit,
            true
        ));
        assert!(!text_requests_completion(
            "Summary\nDONE",
            "DONE",
            &FinishReason::ToolCalls,
            true
        ));
        assert!(!text_requests_completion(
            "Summary\nDONE",
            "DONE",
            &FinishReason::Stop,
            false
        ));
        assert!(text_requests_completion(
            " DONE\n",
            "DONE",
            &FinishReason::Stop,
            false
        ));
    }

    #[test]
    #[ignore = "requires retained owner completion response and exact digest"]
    fn retained_owner_completion_summary_is_an_explicit_submission_without_a_verdict() {
        let path = std::env::var_os("LOCAL_AI_RETAINED_OWNER_COMPLETION_RESPONSE").unwrap();
        let expected: Sha256Digest = std::env::var("LOCAL_AI_RETAINED_OWNER_COMPLETION_SHA256")
            .unwrap()
            .parse()
            .unwrap();
        let bytes = std::fs::read(path).unwrap();
        assert_eq!(Sha256Digest::hash(&bytes), expected);
        let response: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(response["message"]["role"], "assistant");
        assert!(
            response["message"]
                .get("tool_calls")
                .is_none_or(|calls| calls.as_array().is_some_and(Vec::is_empty))
        );
        let text = response["message"]["content"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|part| part["type"] == "text")
            .map(|part| part["data"].as_str().unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        let finish: FinishReason =
            serde_json::from_value(response["finish_reason"].clone()).unwrap();
        assert_ne!(
            text.trim(),
            "DONE",
            "fixture must exercise the previously ignored summary"
        );
        assert!(text_requests_completion(&text, "DONE", &finish, true));
        assert!(!text_requests_completion(&text, "DONE", &finish, false));
        // Recognition submits the model's work; independent checks still decide
        // correctness. This retained candidate failed historical replay.
    }

    fn observation() -> ActionObservation {
        ActionObservation {
            action_id: ActionId::new(),
            status: ActionStatus::Passed,
            summary: "published report".into(),
            evidence_sha256: Some(Sha256Digest::hash(b"observation")),
            output: json!({"complete":true,"workspace_mutated":true,"errors":[],
                "writes":[{"path":"tasks_finished_report_20261004T030000Z.md",
                    "status":"committed","workspace_mutated":true,"next_offset":30,
                    "content_sha256":Sha256Digest::hash(b"Implemented and checked ledger.")}]}),
        }
    }

    #[test]
    fn finished_report_requires_a_complete_successful_publication() {
        let original = observation();
        assert!(published_task_finished_report("file.write", &original).is_some());
        assert!(published_task_finished_report("file.read", &original).is_none());
        for field in ["complete", "workspace_mutated"] {
            let mut changed = original.clone();
            changed.output[field] = json!(false);
            assert!(published_task_finished_report("file.write", &changed).is_none());
        }
        for status in ["staged", "skipped", "publication_failed"] {
            let mut changed = original.clone();
            changed.output["writes"][0]["status"] = json!(status);
            assert!(published_task_finished_report("file.write", &changed).is_none());
        }
        let mut failed = original.clone();
        failed.status = ActionStatus::Failed;
        assert!(published_task_finished_report("file.write", &failed).is_none());
        let mut replayed = original.clone();
        replayed.output["writes"][0]["workspace_mutated"] = json!(false);
        assert!(published_task_finished_report("file.write", &replayed).is_none());
        let mut partial_batch = original.clone();
        partial_batch.output["errors"] = json!([{"message":"another file failed"}]);
        assert!(published_task_finished_report("file.write", &partial_batch).is_none());
        let mut empty = original;
        empty.output["writes"][0]["next_offset"] = json!(0);
        assert!(published_task_finished_report("file.write", &empty).is_none());
    }

    #[test]
    fn finished_report_paths_are_root_scoped_and_timestamped() {
        for path in [
            "tasks_finished_report_20261004T030000Z.md",
            "tasks_finished_report_1791082800000.md",
            "tasks_finished_report_20240229T235959Z.md",
        ] {
            assert!(is_task_finished_report_path(path), "{path}");
        }
        for path in [
            "reports/tasks_finished_report_20261004T030000Z.md",
            "../tasks_finished_report_20261004T030000Z.md",
            "tasks_finished_report_latest.md",
            "tasks_finished_report_20260229T030000Z.md",
            "tasks_finished_report_20261004T250000Z.md",
            "tasks_finished_report_20261004T030000Z.md.tmp",
            "tasks_finished_report_20261004T030000Z.txt",
        ] {
            assert!(!is_task_finished_report_path(path), "{path}");
        }
    }
}
