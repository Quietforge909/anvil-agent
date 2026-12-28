//! Compact native memory controls; source and project bindings are platform-owned.
use local_ai_core::ToolDefinition;
use serde_json::{Value, json};
pub const RULES: &str = "project.instruction";
pub const PERSONAL: &str = "memory.personal";
pub const KNOWLEDGE: &str = "memory.knowledge";
pub const TOOLS: [&str; 3] = [RULES, PERSONAL, KNOWLEDGE];
pub const GUIDANCE: &str = "Read applicable project rules before working in a new area. Record useful new or corrected owner-stated facts with memory.personal, sourced reusable findings with memory.knowledge, and lasting project instructions with project.instruction. Past-work references, questions, quotes and hypotheses request recall, not saving. Update an existing ID rather than duplicating it. Newer rule revisions supersede older versions.";
#[must_use]
pub fn enabled() -> bool {
    if let Some(enabled) = crate::persistent_memory_binding::enabled() { return enabled; }
    std::env::var("LOCAL_AI_PROJECT_MEMORY").as_deref() == Ok("1")
        && std::env::var_os("LOCAL_AI_PROJECT_MEMORY_ROOT").is_some()
}
#[must_use]
pub fn is_tool(name: &str) -> bool {
    enabled() && (TOOLS.contains(&name) || name == "project.instructions")
}
#[must_use]
pub fn definition(name: &str) -> Option<ToolDefinition> {
    if !enabled() {
        return None;
    }
    contract(name)
}
/// Declared contracts for inventory/compatibility checks. This does not enable
/// tools, bind an owner/project, or authorize any memory operation.
#[must_use]
pub fn declared_definitions() -> Vec<ToolDefinition> {
    TOOLS.iter().filter_map(|name| contract(name)).collect()
}

fn contract(name: &str) -> Option<ToolDefinition> {
    if !TOOLS.contains(&name) {
        return None;
    }
    let rules = name == RULES;
    let mut properties = json!({
        "action":{"enum":["read","write"],"description":"read retrieves; write records. When omitted, text selects write and otherwise read."},
        "query":{"type":"string","maxLength":2048,"description":"Read: keywords or meaning; omit for a bounded list."},
        "id":{"type":"string","minLength":1,"maxLength":64,"description":"Exact saved ID. Required for expand, replace or retire; read it first."},
        "text":{"type":"string","minLength":1,"maxLength":6000,"description":"Write: concise new text. expand adds this text; replace supplies the new full rule/fact."},
        "mode":{"enum":["add","expand","replace","retire"],"default":"add","description":"Write defaults to add. retire removes from active recall while retaining history."},
        "token_budget":{"type":"integer","minimum":1,"maximum":16384,"default":2048}
    });
    if rules {
        properties["target"] = json!({"enum":["core","project"],"default":"project","description":"Write target: core renders AGENTS.md, always available; project renders PROJECT.md, retrieved when relevant."});
        properties["target_path"] = json!({"type":"string","minLength":1,"maxLength":4096,"description":"Read: project-relative path, or . for root. Resolves original repository instructions and precedence."});
    } else if name == KNOWLEDGE {
        properties["sources"] = json!({"type":"array","maxItems":8,"items":{"type":"string","minLength":1,"maxLength":1000},"description":"Required for add/expand/replace: 1–8 supporting file paths or research source refs/URLs already read in this chat with file.read or research.select. Omit for read/retire. Source linkage is not proof; preserve uncertainty."});
    }
    if local_ai_store::short_references::enabled("memory") {
        properties["id"]["description"]=json!("Copy the returned stable short ID: P personal, K knowledge, C core rule, R project rule. Legacy full IDs also work. Read before expand/replace/retire.");
        if rules {properties["target"]["description"]=json!("New rule: core for always-visible AGENTS.md, project for retrieved PROJECT.md (default). Existing ID: omit to infer its category; an explicit conflicting target is rejected.");}
    }
    let description = if rules {
        "Read project rules by path, ID or keyword/vector query. Write adds, expands, replaces or retires a rule. Core revisions stay in the stable prefix; updates supersede them in the tail until compaction."
    } else if name == PERSONAL {
        "Read or record lasting owner-stated facts/preferences shared across this owner's models and chats. Recollections and inferred traits are not save requests."
    } else {
        "Read or record reusable source-linked project knowledge. Repetition alone is not verification; scope and source provenance remain attached."
    };
    Some(ToolDefinition {
        name: name.into(),
        description: description.into(),
        input_schema: json!({"type":"object","properties":properties,"additionalProperties":false}),
    })
}
#[must_use]
#[allow(clippy::needless_pass_by_value)] // Existing public view API.
pub fn public_entry(entry: &crate::persistent_memory::Entry, id: String) -> Value {
    json!({"id":id,"revision":entry.revision,"kind":entry.kind,"text":entry.text,"sources":entry.sources})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn contracts_reject_wrong_types_and_cross_category_fields() {
        for name in TOOLS {
            let definition = contract(name).unwrap();
            let validator = local_ai_core::ToolSchemaValidator::compile(
                &definition.input_schema,
                local_ai_core::ToolSchemaLimits::default(),
            )
            .unwrap();
            assert!(
                validator
                    .validate(&json!({"action":"read","id":"R-example","token_budget":128}))
                    .is_ok()
            );
            for bad in [
                json!({"action":13}),
                json!({"action":"read","token_budget":"128"}),
                json!({"action":"write","mode":"erase"}),
                json!({"operation":"read"}),
            ] {
                assert!(validator.validate(&bad).is_err(), "{name}: {bad}");
            }
            if name != RULES {
                assert!(
                    validator
                        .validate(&json!({"target":"core","text":"A fact"}))
                        .is_err()
                );
            }
        }
    }
    #[test]
    #[ignore = "Explicit CPU-only contract export for retained tokenizer measurement"]
    fn export_shared_memory_contracts() {
        let path = std::env::var_os("LOCAL_AI_MEMORY_CONTRACT_EXPORT").expect("export path");
        let tools = TOOLS
            .iter()
            .filter_map(|name| contract(name))
            .collect::<Vec<_>>();
        std::fs::write(
            path,
            serde_json::to_vec_pretty(&json!({"tools":tools,"common_guidance":GUIDANCE})).unwrap(),
        )
        .unwrap();
    }
}
