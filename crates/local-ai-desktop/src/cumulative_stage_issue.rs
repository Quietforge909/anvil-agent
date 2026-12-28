//! Compact model-facing control for one controller-bound stage issue.

use local_ai_core::ToolDefinition;
use local_ai_memory::{StageIssueClassification, StageIssueEffect};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const STAGE_ISSUE_TOOL: &str = "stage.issue";
pub const STAGE_ISSUE_UPDATE_TOOL: &str = "stage.issue.update";

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StageIssueRepairStatus {
    #[default]
    Unresolved,
    PartiallyFixed,
    FullyFixed,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum CumulativeStageIssueRequest {
    /// Pull the complete retained record for the exact issue bound by the
    /// controller. No issue ID is model-authored or remembered.
    Get,
    /// Record a task implementation defect after observing its evidence. The
    /// controller supplies all identities and retains the report and work state.
    Record {
        #[schemars(length(min = 1, max = 512))]
        summary: String,
    },
    /// One model assessment; the controller records verification and supported
    /// repair progress without asking the model to manage lifecycle transitions.
    Report {
        valid: bool,
        classification: StageIssueClassification,
        effect: StageIssueEffect,
        #[serde(default)]
        repair_status: StageIssueRepairStatus,
        #[schemars(length(min = 1, max = 512))]
        note: String,
    },
    /// Record the model's evidence-based decision about whether this is a
    /// genuine issue. `valid: false` closes a false signal without repair.
    Verify {
        valid: bool,
        classification: StageIssueClassification,
        effect: StageIssueEffect,
        #[schemars(length(min = 1, max = 512))]
        note: String,
    },
    /// Record useful repair progress after a settled supporting action.
    PartiallyFixed {
        #[schemars(length(min = 1, max = 512))]
        note: String,
    },
    /// Close the issue after a passed supporting action in the current
    /// workspace/plan generation.
    FullyFixed {
        #[schemars(length(min = 1, max = 512))]
        note: String,
    },
}

#[must_use]
pub fn stage_issue_control_definition(name: &str) -> Option<ToolDefinition> {
    match name {
        STAGE_ISSUE_TOOL => Some(ToolDefinition {
            name: STAGE_ISSUE_TOOL.into(),
            description: "Record a task implementation problem with operation record and a short summary, or inspect the active issue with {}. Tool rejections, call corrections and transport errors already have platform records; do not duplicate them here. The controller retains evidence and supplies identities.".into(),
            input_schema: stage_issue_get_input_schema(),
        }),
        STAGE_ISSUE_UPDATE_TOOL => Some(ToolDefinition {
            name: STAGE_ISSUE_UPDATE_TOOL.into(),
            description: "Assess the recorded implementation problem using operation report, valid, classification, effect and note. For a genuine problem, report evidence-backed repair progress. The controller records transitions; project work may continue while the issue is open.".into(),
            input_schema: stage_issue_update_input_schema(),
        }),
        _ => None,
    }
}

/// Decode the model-facing stage issue operation. An empty object has one safe,
/// unambiguous meaning while an exact issue is controller-bound: inspect it.
/// Mutation and dismissal transitions remain explicit and fully validated.
pub fn parse_stage_issue_request(
    tool: &str,
    arguments: &Value,
) -> Result<CumulativeStageIssueRequest, String> {
    let request = if arguments.as_object().is_some_and(serde_json::Map::is_empty) {
        CumulativeStageIssueRequest::Get
    } else {
        serde_json::from_value(arguments.clone()).map_err(|error| error.to_string())?
    };
    match (tool, &request) {
        (STAGE_ISSUE_TOOL, CumulativeStageIssueRequest::Get | CumulativeStageIssueRequest::Record { .. })
        | (
            STAGE_ISSUE_UPDATE_TOOL,
            CumulativeStageIssueRequest::Report { .. }
            | CumulativeStageIssueRequest::Verify { .. }
            | CumulativeStageIssueRequest::PartiallyFixed { .. }
            | CumulativeStageIssueRequest::FullyFixed { .. },
        ) => Ok(request),
        (STAGE_ISSUE_TOOL, _) => {
            Err("stage.issue records or inspects an implementation problem; use stage.issue.update for assessment".into())
        }
        (STAGE_ISSUE_UPDATE_TOOL, CumulativeStageIssueRequest::Get) => Err(
            "stage.issue.update cannot repeat get; classify or update the inspected issue".into(),
        ),
        (STAGE_ISSUE_UPDATE_TOOL, CumulativeStageIssueRequest::Record { .. }) => Err(
            "stage.issue.update cannot create an issue; use stage.issue with operation record".into(),
        ),
        _ => Err("unknown stage issue tool".into()),
    }
}

fn stage_issue_get_input_schema() -> Value {
    // Keep the record/get shape flat, like the already accepted update schema.
    // {} remains a read-only inspection, never an implicit creation.
    serde_json::json!({
        "$schema":"https://json-schema.org/draft/2020-12/schema",
        "title":"CumulativeImplementationIssueRequest",
        "type":"object", "additionalProperties":false,
        "properties":{
            "operation":{"type":"string", "enum":["get", "record"]},
            "summary":{"type":"string", "minLength":1, "maxLength":512,
                "description":"For record: the observed task implementation defect, with enough detail to distinguish it from other problems."}
        },
        "allOf":[{
            "if":{"required":["operation"], "properties":{"operation":{"const":"record"}}},
            "then":{"required":["summary"]},
            "else":{"properties":{"summary":false}}
        }]
    })
}

fn stage_issue_update_input_schema() -> Value {
    // Keep the update contract flat. Qwen correctly reasoned about the former
    // tagged `oneOf` schema but repeatedly serialized an empty argument object
    // at the provider boundary. Conditional constraints keep that flat
    // projection consistent with the strict operation-specific decoder.
    serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "CumulativeStageIssueUpdateRequest",
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "operation": {
                "type": "string",
                "enum": ["report", "verify", "partially_fixed", "fully_fixed"],
                "description": "Prefer report with valid, classification, effect, and note. Legacy verify assesses an issue; legacy repair operations require an already verified genuine issue."
            },
            "valid": {
                "type": "boolean",
                "description": "For report or verify: true for a genuine issue, false for an expected rejection or false signal."
            },
            "classification": {
                "type": "string",
                "enum": [
                    "unknown",
                    "wiring",
                    "schema",
                    "transport",
                    "runtime",
                    "model_behavior",
                    "owner_input"
                ],
                "description": "For report or verify: evidence-based cause. A genuine issue cannot remain unknown."
            },
            "effect": {
                "type": "string",
                "enum": ["unknown", "none", "partial", "committed"],
                "description": "For report or verify: best-known external or workspace effect of the failed operation."
            },
            "repair_status": {
                "type": "string",
                "enum": ["unresolved", "partially_fixed", "fully_fixed"],
                "description": "For report: omit or use unresolved when valid is false. Partially_fixed or fully_fixed requires a genuine issue and a passed supporting work action."
            },
            "note": {
                "type": "string",
                "minLength": 1,
                "maxLength": 512
            }
        },
        "required": ["operation", "note"],
        "allOf": [
            {
                "if": {"properties": {"operation": {"enum": ["report", "verify"]}}},
                "then": {"required": ["valid", "classification", "effect"]},
                "else": {"properties": {"valid": false, "classification": false, "effect": false}}
            },
            {
                "if": {"properties": {"operation": {"enum": ["verify", "partially_fixed", "fully_fixed"]}}},
                "then": {"properties": {"repair_status": false}}
            }
        ]
    })
}

#[must_use]
pub fn is_stage_issue_tool(name: &str) -> bool {
    matches!(name, STAGE_ISSUE_TOOL | STAGE_ISSUE_UPDATE_TOOL)
}

#[cfg(test)]
mod tests {
    use super::*;
    use local_ai_core::{ToolSchemaLimits, ToolSchemaValidator};

    #[test]
    fn visible_update_schema_matches_strict_operation_fields() {
        let definition = stage_issue_control_definition(STAGE_ISSUE_UPDATE_TOOL).unwrap();
        let validator =
            ToolSchemaValidator::compile(&definition.input_schema, ToolSchemaLimits::default())
                .unwrap();
        // Native Ledger turn 24 used assessment fields on a legacy repair
        // operation. Turn 25 recovered with the canonical report contract.
        let rejected = serde_json::json!({
            "operation": "fully_fixed", "classification": "schema",
            "effect": "none", "note": "Retried the rejected file replacement."
        });
        let corrected = serde_json::json!({
            "operation": "report", "valid": false, "classification": "wiring",
            "effect": "none", "note": "Expected rejection; replacement retry passed."
        });
        let assessment = serde_json::json!({
            "operation": "verify", "valid": true, "classification": "schema",
            "effect": "none", "note": "Inspected exact evidence."
        });
        let mut report_with_repair = corrected.clone();
        report_with_repair["valid"] = serde_json::json!(true);
        report_with_repair["repair_status"] = serde_json::json!("fully_fixed");
        let mut verify_with_repair = assessment.clone();
        verify_with_repair["repair_status"] = serde_json::json!("fully_fixed");
        let mut missing_effect = corrected.clone();
        missing_effect.as_object_mut().unwrap().remove("effect");
        let mut missing_valid = corrected.clone();
        missing_valid.as_object_mut().unwrap().remove("valid");
        let mut missing_classification = corrected.clone();
        missing_classification
            .as_object_mut()
            .unwrap()
            .remove("classification");
        for (arguments, accepted) in [
            (rejected, false),
            (corrected, true),
            (assessment, true),
            (report_with_repair, true),
            (verify_with_repair, false),
            (missing_effect, false),
            (missing_valid, false),
            (missing_classification, false),
            (
                serde_json::json!({"operation":"fully_fixed", "note":"Passed supporting action."}),
                true,
            ),
            (
                serde_json::json!({"operation":"partially_fixed", "note":"Passed supporting action."}),
                true,
            ),
            (
                serde_json::json!({"operation":"fully_fixed", "valid":true, "note":"Unexpected assessment."}),
                false,
            ),
            (
                serde_json::json!({"operation":"partially_fixed", "repair_status":"fully_fixed", "note":"Unexpected report field."}),
                false,
            ),
            (
                serde_json::json!({"operation":"get", "note":"Inspection is separate."}),
                false,
            ),
            (serde_json::json!({"note":"Operation required."}), false),
        ] {
            assert_eq!(
                parse_stage_issue_request(STAGE_ISSUE_UPDATE_TOOL, &arguments).is_ok(),
                accepted,
                "strict controller contract: {arguments}"
            );
            assert_eq!(
                validator.validate(&arguments).is_ok(),
                accepted,
                "visible schema contract: {arguments}"
            );
        }
    }

    #[test]
    fn implementation_reporting_keeps_controller_owned_identity_and_inspection() {
        let definition = stage_issue_control_definition(STAGE_ISSUE_TOOL).unwrap();
        let validator =
            ToolSchemaValidator::compile(&definition.input_schema, ToolSchemaLimits::default())
                .unwrap();
        let report = serde_json::json!({"operation":"record", "summary":"Historical replay includes a lease that was not acquired yet."});
        for value in [serde_json::json!({}), report.clone()] {
            validator.validate(&value).unwrap();
            assert!(parse_stage_issue_request(STAGE_ISSUE_TOOL, &value).is_ok());
        }
        let mut forged = report.clone();
        forged["issue_id"] = serde_json::json!("model-authored-id");
        assert!(validator.validate(&forged).is_err());
        assert!(parse_stage_issue_request(STAGE_ISSUE_TOOL, &forged).is_err());
        assert!(parse_stage_issue_request(STAGE_ISSUE_UPDATE_TOOL, &report).is_err());
        assert!(
            validator
                .validate(&serde_json::json!({"operation":"record", "summary":""}))
                .is_err()
        );
    }

    #[test]
    fn single_assessment_keeps_false_signals_and_repairs_explicit() {
        let report = serde_json::json!({"operation":"report", "valid":false, "classification":"model_behavior", "effect":"none", "note":"Malformed input correctly rejected; wrapper expected this exit."});
        assert!(matches!(
            parse_stage_issue_request(STAGE_ISSUE_UPDATE_TOOL, &report).unwrap(),
            CumulativeStageIssueRequest::Report {
                valid: false,
                repair_status: StageIssueRepairStatus::Unresolved,
                ..
            }
        ));
        assert!(parse_stage_issue_request(STAGE_ISSUE_TOOL, &report).is_err());
        let mut repaired = report;
        repaired["valid"] = serde_json::json!(true);
        repaired["repair_status"] = serde_json::json!("fully_fixed");
        assert!(matches!(
            parse_stage_issue_request(STAGE_ISSUE_UPDATE_TOOL, &repaired).unwrap(),
            CumulativeStageIssueRequest::Report {
                repair_status: StageIssueRepairStatus::FullyFixed,
                ..
            }
        ));
    }

    #[test]
    fn empty_arguments_mean_read_only_get() {
        assert_eq!(
            parse_stage_issue_request(STAGE_ISSUE_TOOL, &serde_json::json!({})).unwrap(),
            CumulativeStageIssueRequest::Get
        );
        assert_eq!(
            parse_stage_issue_request(STAGE_ISSUE_TOOL, &serde_json::json!({"operation": "get"}))
                .unwrap(),
            CumulativeStageIssueRequest::Get
        );
    }

    #[test]
    fn empty_get_compatibility_does_not_relax_transitions() {
        let invalid = serde_json::json!({
            "valid": true,
            "classification": "wiring",
            "effect": "none",
            "note": "operation remains required for a state transition"
        });
        assert!(parse_stage_issue_request(STAGE_ISSUE_TOOL, &invalid).is_err());

        let inspect = stage_issue_control_definition(STAGE_ISSUE_TOOL).unwrap();
        assert_eq!(
            inspect.input_schema["properties"]["operation"]["enum"],
            serde_json::json!(["get", "record"])
        );
        assert!(inspect.input_schema.get("required").is_none());
        assert!(inspect.input_schema.get("oneOf").is_none());
    }

    #[test]
    fn inspection_and_update_are_distinct_state_tools() {
        let update = stage_issue_control_definition(STAGE_ISSUE_UPDATE_TOOL).unwrap();
        assert!(update.input_schema.get("oneOf").is_none());
        assert_eq!(update.input_schema["type"], "object");
        assert_eq!(
            update.input_schema["properties"]["operation"]["enum"],
            serde_json::json!(["report", "verify", "partially_fixed", "fully_fixed"])
        );
        assert_eq!(
            update.input_schema["required"],
            serde_json::json!(["operation", "note"])
        );

        let verify = serde_json::json!({
            "operation": "verify",
            "valid": true,
            "classification": "wiring",
            "effect": "none",
            "note": "evidence checked"
        });
        assert!(parse_stage_issue_request(STAGE_ISSUE_TOOL, &verify).is_err());
        assert!(parse_stage_issue_request(STAGE_ISSUE_UPDATE_TOOL, &verify).is_ok());
        assert!(
            parse_stage_issue_request(STAGE_ISSUE_UPDATE_TOOL, &serde_json::json!({})).is_err()
        );
    }
}
