//! File-linked implementation findings; status and history belong to the platform.

use local_ai_core::{StageIssueId, ToolDefinition};
use local_ai_memory::{StageIssuePhase, StageIssueSnapshot};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const PROBLEMS_TOOL: &str = "problems";

#[derive(Debug, Deserialize, PartialEq)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProblemRequest {
    List {
        #[serde(default)]
        include_fixed: bool,
        #[serde(default)]
        after: Option<StageIssueId>,
    },
    Report {
        path: String,
        problem: String,
    },
    Resolve {
        problem_id: StageIssueId,
        note: String,
    },
}

pub fn parse(arguments: &Value) -> Result<ProblemRequest, String> {
    if arguments.as_object().is_some_and(serde_json::Map::is_empty) {
        return Ok(ProblemRequest::List {
            include_fixed: false,
            after: None,
        });
    }
    serde_json::from_value(arguments.clone()).map_err(|error| error.to_string())
}

pub fn definition() -> ToolDefinition {
    ToolDefinition {
        name: PROBLEMS_TOOL.into(),
        description: "Track implementation defects. operation=report requires path and problem. operation=list (or {}) shows open defects; include_fixed shows history. After checking a repair, operation=resolve requires problem_id and note. Tool-call failures are recorded separately.".into(),
        input_schema: json!({
            "type":"object", "additionalProperties":false,
            "properties":{
                "operation":{"type":"string","enum":["list","report","resolve"]},
                "path":{"type":"string","minLength":1,"maxLength":4096},
                "problem":{"type":"string","minLength":1,"maxLength":512},
                "problem_id":{"type":"string"},
                "note":{"type":"string","minLength":1,"maxLength":512},
                "include_fixed":{"type":"boolean"}, "after":{"type":"string"}
            },
            "allOf":[
                {"if":{"required":["operation"],"properties":{"operation":{"const":"report"}}},
                 "then":{"required":["path","problem"],"properties":{"problem_id":false,"note":false,"include_fixed":false,"after":false}},
                 "else":{"properties":{"path":false,"problem":false}}},
                {"if":{"required":["operation"],"properties":{"operation":{"const":"resolve"}}},
                 "then":{"required":["problem_id","note"],"properties":{"include_fixed":false,"after":false}},
                 "else":{"properties":{"problem_id":false,"note":false}}},
                {"if":{"not":{"required":["operation"]}},
                 "then":{"maxProperties":0}}
            ]
        }),
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProblemCounts {
    pub open: usize,
    pub fixed: usize,
    pub dismissed: usize,
}

pub fn counts(problems: &[StageIssueSnapshot]) -> ProblemCounts {
    let fixed = problems
        .iter()
        .filter(|problem| problem.head.phase == StageIssuePhase::FullyFixed)
        .count();
    let closed = problems
        .iter()
        .filter(|problem| problem.head.is_terminal())
        .count();
    ProblemCounts {
        open: problems.len() - closed,
        fixed,
        dismissed: closed - fixed,
    }
}

pub fn view(problem: &StageIssueSnapshot) -> Value {
    json!({
        "problem_id":problem.issue.issue_id,
        "path":problem.issue.file_path,
        "problem":problem.issue.summary,
        "status":if problem.head.phase == StageIssuePhase::FullyFixed { "fixed" } else if problem.head.is_terminal() { "dismissed" } else { "open" },
        "resolution_record_ref":if problem.head.is_terminal() { Some(problem.head.last_event_id) } else { None },
        "resolution_basis":"model_report; not independent verification"
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use local_ai_core::{ToolSchemaLimits, ToolSchemaValidator};

    #[test]
    fn problems_contract_is_flat_and_status_is_platform_owned() {
        let definition = definition();
        let validator =
            ToolSchemaValidator::compile(&definition.input_schema, ToolSchemaLimits::default())
                .unwrap();
        for arguments in [
            json!({}),
            json!({"operation":"list"}),
            json!({"operation":"report","path":"src/auth.py","problem":"Reset token lacks expiry"}),
            json!({"operation":"resolve","problem_id":StageIssueId::new(),"note":"Expiry check passed"}),
        ] {
            validator.validate(&arguments).unwrap();
            assert!(parse(&arguments).is_ok());
        }
        for arguments in [
            json!({"operation":"report","path":"auth.py","problem":"Bug","status":"fixed"}),
            json!({"operation":"resolve","path":"auth.py"}),
            json!({"include_fixed":true}),
        ] {
            assert!(validator.validate(&arguments).is_err());
            assert!(parse(&arguments).is_err());
        }
    }
}
