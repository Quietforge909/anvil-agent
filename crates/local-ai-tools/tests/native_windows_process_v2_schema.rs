//! Preserve the exact process contract through the model thinking controls.
use local_ai_core::{ToolDefinition, tool_interface};
use serde_json::{Value, json};

#[test]
fn process_v2_contract_round_trips_thinking_controls() {
    let modern: Value = serde_json::from_str(include_str!(
        "../src/process/native_windows/process_v2.schema.json"
    )).unwrap();
    let tool = ToolDefinition {
        name: "process.job".into(),
        description: "Run commands and manage jobs".into(),
        input_schema: json!({"anyOf": [
            {"type": "object", "properties": {"action": {"enum": ["start", "use", "cancel"]}}},
            modern
        ]}),
    };
    let grouped = tool_interface::project(&[tool]).unwrap();
    let decorated = tool_interface::with_thinking_metadata(&grouped).unwrap();
    let restored = tool_interface::without_thinking_metadata_definitions(&decorated).unwrap();
    assert_eq!(restored, grouped);
}

#[test]
fn native_run_defaults_and_project_subdirectories_match_the_advertised_schema() {
    let schema: Value=serde_json::from_str(include_str!("../src/process/native_windows/process_v2.schema.json")).unwrap();
    let validator=local_ai_core::ToolSchemaValidator::compile(&schema,local_ai_core::ToolSchemaLimits::default()).unwrap();
    for args in [json!({"action":"run","shell":"powershell","command":"Get-Location"}),
        json!({"action":"run","shell":"powershell","command":"Get-Location","working_directory":"Assets/Audio"}),
        json!({"action":"run","shell":"cmd","command":"echo ok","working_directory":"Assets/Audio","wait":"background"})] {
        validator.validate(&args).unwrap();
    }
}
