//! Optional compute metadata for successive calls within one research session.
use local_ai_core::tool_interface::ToolThinkingPolicy;
pub(crate) use local_ai_core::tool_interface::project_thinking_response as project;
use local_ai_core::{ReasoningEffort, ToolDefinition};

pub(crate) const INSTRUCTION: &str = "Auto thinking for research: default high. Optional thinking=medium|high|max selects the NEXT call once, using owner-configured thinking shares (default 20%|30%|50%) of generation; xhigh aliases max. Omission returns to high. Use less when sufficient. This metadata is removed before tool decoding, needs no extra inference and grants no authority.";

pub(crate) fn disabled(value: &bool) -> bool {
    !value
}

pub(crate) fn policy(owner_effort: ReasoningEffort, output_tokens: u32) -> ToolThinkingPolicy {
    ToolThinkingPolicy {
        owner_effort,
        owner_ceiling: ToolThinkingPolicy::generation_ceiling(output_tokens),
    }
}

pub(crate) fn tool(definition: ToolDefinition) -> Result<ToolDefinition, String> {
    let mut tools = local_ai_core::tool_interface::with_thinking_metadata(&[definition])?;
    Ok(tools.remove(0))
}
