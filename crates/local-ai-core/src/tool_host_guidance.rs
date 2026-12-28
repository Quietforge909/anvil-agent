//! Execution-host presentation only. Never selects a model or rewrites arguments.
use crate::{ToolDefinition, tool_numbered};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutionHost { Windows, Linux }
impl ExecutionHost {
    /// Called in the executor process, independently of its inference connector.
    pub const fn current() -> Self {
        if cfg!(windows) { Self::Windows } else { Self::Linux }
    }
}

pub fn present(tool: &ToolDefinition, host: ExecutionHost) -> ToolDefinition {
    let mut out=tool.clone();
    // Keep accepted process contracts; their concrete registrations select the OS.
    if tool.name.starts_with("process.") || tool.name.starts_with("terminal.") {return out;}
    if matches!(tool.name.as_str(),"artifact.download"|"artifact.import") {
        out.description=out.description
            .replace("outside the offline shell", "through the configured download transport")
            .replace("the offline shell does not fetch them", "import does not unpack them");
    }
    fn has_draft_read(schema:&serde_json::Value)->bool {
        schema["properties"].get("write_id").is_some()
            || ["oneOf","anyOf","allOf"].iter().any(|key|schema[*key].as_array().is_some_and(|branches|branches.iter().any(has_draft_read)))
    }
    if tool.name=="file.read" && has_draft_read(&tool.input_schema) && !out.description.contains("path OR staged content") {
        out.description.push_str(" Read published content with path OR staged content with write_id, never both. Paths belong to the execution project, independently of model location.");
    }
    if tool.name=="research.notes" && !tool_numbered::is_numbered(tool) {
        if let Some(at)=out.description.find("Evidence notebook for factual claims") {
            out.description=out.description[at..].to_owned();
        }
    }
    if tool.name=="catalog.explore" {
        let host_text=match host {
            ExecutionHost::Windows=>" Execution host: Windows; use its registered PowerShell/CMD schemas. Inference location does not select tool syntax.",
            ExecutionHost::Linux=>" Execution host: Linux; use its registered Linux process schemas. Inference location does not select tool syntax.",
        };
        if !out.description.contains(host_text.trim()) {out.description.push_str(host_text);}
    }
    if tool.name=="research.select" && !out.description.contains("Direct search example:") {
        out.description.push_str(" Direct search example: operation=search_web, query=your question. Open example: operation=open_web, url=the exact URL. search_web requires query; empty calls do not discover help.");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn host_selection_preserves_contracts_and_process_guidance() {
        for host in [ExecutionHost::Windows,ExecutionHost::Linux] {
            let tool=ToolDefinition{name:"catalog.explore".into(),description:"Read usage.".into(),input_schema:json!({"type":"object"})};
            let displayed=present(&tool,host);
            assert_eq!(displayed.input_schema,tool.input_schema);
            assert!(displayed.description.contains(match host {ExecutionHost::Windows=>"Execution host: Windows",ExecutionHost::Linux=>"Execution host: Linux"}));
            assert_eq!(present(&displayed,host),displayed);
            for name in ["process.run","process.job","terminal.session.start"] {
                let process=ToolDefinition{name:name.into(),..tool.clone()};
                assert_eq!(present(&process,host),process);
            }
        }
    }
    #[test]
    fn named_notes_do_not_advertise_numbered_examples() {
        let tool=ToolDefinition{name:"research.notes".into(),description:"Numbered mode only: 11. Evidence notebook for factual claims. operation=summary.".into(),input_schema:json!({"type":"object"})};
        assert_eq!(present(&tool,ExecutionHost::Windows).description,"Evidence notebook for factual claims. operation=summary.");
    }
    #[test]
    fn mixed_read_targets_report_the_actual_contract_error() {
        let tool=ToolDefinition{name:"file".into(),description:String::new(),input_schema:json!({"oneOf":[
            {"type":"object","properties":{"action":{"const":"read"},"path":{"type":"string"}},"required":["action","path"],"additionalProperties":false},
            {"type":"object","properties":{"action":{"const":"read"},"write_id":{"type":"string"}},"required":["action","write_id"],"additionalProperties":false}]})};
        let call=crate::ToolCallProposal{call_id:crate::MessageId::new(),name:"file".into(),arguments:json!({"action":"read","path":"a.txt","write_id":"w1"})};
        let error=crate::tool_owned_state::validate(&tool,&call).unwrap_err();
        assert!(error.contains("never both"));
        assert!(!error.contains("line selector"));
    }
}
