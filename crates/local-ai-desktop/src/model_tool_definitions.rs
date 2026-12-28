//! Exact platform control schemas and selected model definitions.
use crate::cumulative_catalog::CumulativeToolCatalog;
use crate::cumulative_checklist::{self, CHECKLIST_TOOL};
use crate::cumulative_goal_control::is_goal_control;
use crate::cumulative_problems::{self, PROBLEMS_TOOL};
use crate::cumulative_stage_issue::stage_issue_control_definition;
use crate::cumulative_tactical_plan::{
    PLAN_READ_TOOL, PLAN_SET_TOOL, PLAN_UPDATE_TOOL, STRATEGY_ADVANCE_TOOL, STRATEGY_SET_TOOL,
    tactical_plan_control_definition,
};
use crate::cumulative_tool_surface::work_selection_control_definition;
use local_ai_core::ToolDefinition;
#[cfg(test)]
use local_ai_tools::CATALOG_SEARCH_TOOL;
use local_ai_tools::{CatalogError, ToolName};
#[cfg(test)]
pub(crate) fn bind_fixed_helper_search_definition(definition: &mut ToolDefinition, count: usize) {
    definition.input_schema["properties"]
        .as_object_mut()
        .expect("search properties")
        .remove("max_results");
    if let Some(required) = definition.input_schema["required"].as_array_mut() {
        required.retain(|field| field.as_str() != Some("max_results"));
    }
    definition.description = format!(
        "If the exact tool name is known, use catalog.search(query=NAME,required_capabilities=[],max_results=1) to bypass helper selection. Otherwise describe the immediate operation. The CPU helper recommends {count} distinct tools from the ranked shortlist, or all candidates if fewer exist. The platform owns this count. Ranking is the fallback if the helper fails or is unavailable. Search executes nothing. catalog.search provides manual discovery. Requested schemas release after a completed operation. Paged file reads, failed calls and unfinished file writes stay available."
    );
}

pub fn catalog_control_definition(name: &str) -> Option<ToolDefinition> {
    if let Some(definition) = crate::persistent_memory_tools::definition(name) {
        return Some(definition);
    }
    if name == crate::communication::TOOL && crate::communication::enabled() {
        return Some(crate::communication::definition());
    }
    if name == crate::cumulative_tool_surface::permanent::EXPLORE_TOOL
        && crate::cumulative_tool_surface::permanent::enabled()
    {
        return Some(crate::cumulative_tool_surface::permanent::definition());
    }
    if name == local_ai_tools::CATALOG_LOAD_TOOL {
        if let Some(capacity) = crate::cumulative_tool_surface::slots::configured_capacity() {
            return Some(crate::cumulative_tool_surface::slots::definition(capacity));
        }
    }
    if name == crate::cumulative_research_notes::TOOL && crate::cumulative_research_notes::enabled()
    {
        return Some(crate::cumulative_research_notes::definition());
    }
    if name == crate::cumulative_skills::TOOL && crate::cumulative_skills::enabled() {
        return Some(crate::cumulative_skills::definition());
    }
    if is_goal_control(name) {
        return crate::cumulative_goal_control::goal_control_definitions()
            .into_iter()
            .find(|d| d.name == name);
    }
    if name == CHECKLIST_TOOL {
        return Some(cumulative_checklist::definition());
    }
    if name == PROBLEMS_TOOL {
        return Some(cumulative_problems::definition());
    }
    #[cfg(test)]
    if name == crate::cumulative_tool_surface::CATALOG_AUTO_SEARCH_TOOL {
        let mut definition = local_ai_tools::catalog_control_definitions(true)
            .into_iter()
            .find(|definition| definition.name == CATALOG_SEARCH_TOOL)
            .expect("search definition");
        definition.name = name.into();
        definition.description = "Use when unsure which tool fits: the CPU helper chooses up to max_results from ranked candidates, with ranking fallback. Known name: use catalog.search(query=NAME,required_capabilities=[],max_results=1) to bypass helper selection. No project action executes.".into();
        if let Some(count) = crate::cumulative_tool_surface::fixed_helper_recommendations() {
            bind_fixed_helper_search_definition(&mut definition, count);
        }
        if crate::cumulative_tool_surface::auto_execute_load_enabled() {
            definition.description="Use only when unsure which tool fits: the CPU helper recommends names from ranked candidates. Call a known available tool directly; its definition loads automatically and that same call is validated and executed. Search itself executes no project action.".into();
        } else if crate::cumulative_tool_surface::direct_load_enabled() {
            definition.description = definition
                .description
                .replace(
                    "catalog.search(query=NAME,required_capabilities=[],max_results=1)",
                    "catalog.load(name=NAME)",
                )
                .replace(
                    "catalog.search provides manual discovery.",
                    "catalog.load handles exact known names.",
                );
        }
        return Some(definition);
    }
    if let Some(definition) = stage_issue_control_definition(name) {
        return Some(definition);
    }
    if let Some(mut definition) = tactical_plan_control_definition(name) {
        // The comparison changes schema visibility, not optional owner planning.
        // In the single-operation arm the checklist/strategy controls are still
        // discoverable, so their absence from this request must not restore the
        // historical mandatory-stage wording. The launcher freezes this mode.
        if matches!(
            local_ai_core::tool_presentation::var("LOCAL_AI_TOOL_SCHEMA_MODE").as_deref(),
            Ok("single" | "requested")
        ) {
            apply_single_operation_plan_description(&mut definition);
        }
        return Some(definition);
    }
    if let Some(definition) = work_selection_control_definition(name) {
        return Some(definition);
    }
    if !matches!(
        name,
        local_ai_tools::CATALOG_SEARCH_TOOL
            | local_ai_tools::CATALOG_LOAD_TOOL
            | local_ai_tools::CATALOG_REQUEST_TOOL
    ) {
        return None;
    }
    local_ai_tools::catalog_control_definitions(true)
        .into_iter()
        .find(|definition| definition.name == name)
}

fn apply_single_operation_plan_description(definition: &mut ToolDefinition) {
    let checklist_enabled = local_ai_core::tool_presentation::var("LOCAL_AI_GATE4_CHECKLIST_ENABLED").as_deref() != Ok("0");
    let description = match (definition.name.as_str(), checklist_enabled) {
        (PLAN_SET_TOOL, true) => {
            "Create or revise optional execution steps with advisory capability areas in tool_route. Checklist records task outcomes separately. Work does not require a plan or strategy stage."
        }
        (PLAN_UPDATE_TOOL, true) => {
            "Update an optional execution step by its stable step_id when its objective is satisfied or changed. This records model-declared progress; it does not verify work or finish the task. Checklist submits completion."
        }
        (PLAN_READ_TOOL, true) => {
            "Read the optional execution plan and progress notes. Task outcome items are available through checklist."
        }
        (STRATEGY_SET_TOOL, _) => {
            "Create or revise recommended strategic stages. Planning is optional; work actions can proceed without stages or steps."
        }
        (STRATEGY_ADVANCE_TOOL, _) => {
            "Record progress between optional strategic stages using their stable IDs. This is an advisory journal; it does not gate work or completion."
        }
        (PLAN_SET_TOOL, false) => {
            "Create or revise recommended execution steps with advisory capability areas in tool_route. Work does not require a plan or strategy stage."
        }
        (PLAN_UPDATE_TOOL, false) => {
            "Update an optional execution step by its stable step_id when its objective is satisfied or changed. Progress is model-declared; it does not verify work or gate task completion."
        }
        (PLAN_READ_TOOL, false) => {
            "Read optional strategic stages, execution steps and progress notes when useful."
        }
        _ => return,
    };
    definition.description = description.into();
}

pub fn selected_model_tool(
    catalog: &CumulativeToolCatalog,
    name: &ToolName,
) -> Result<ToolDefinition, CatalogError> {
    if let Some(mut definition) = catalog_control_definition(name.as_str()) {
        if name.as_str() == "goal.update" && crate::cumulative_planning_lock::enabled() {
            definition.description =
                "Refine the objective or criteria within the owner task.".into();
        }
        return Ok(definition);
    }
    Ok(catalog
        .catalog()
        .tool_definition(catalog.receipt().catalog_revision, name)?)
}

pub fn selected_model_tools(
    catalog: &CumulativeToolCatalog,
    selected: &[ToolName],
) -> Result<Vec<ToolDefinition>, CatalogError> {
    let mut selected = selected.to_vec();
    selected.sort();
    let checklist_enabled = selected.iter().any(|name| name.as_str() == CHECKLIST_TOOL);
    selected.iter().map(|name| {
        let mut definition = selected_model_tool(catalog,name)?;
        if checklist_enabled {
            match name.as_str() {
                PLAN_SET_TOOL => definition.description = "Create or revise optional execution steps with advisory capability areas in tool_route. Checklist records task outcomes separately. Work does not require a plan or strategy stage.".into(),
                PLAN_UPDATE_TOOL => definition.description = "Update an optional execution step by its stable step_id when its objective is satisfied or changed. This records model-declared progress; it does not verify work or finish the task. Checklist submits completion.".into(),
                PLAN_READ_TOOL => definition.description = "Read the optional execution plan and progress notes. Task outcome items are available through checklist.".into(),
                _ => (),
            }
        } else if selected.iter().any(|name| name.as_str() == STRATEGY_SET_TOOL)
            && selected.iter().any(|name| name.as_str() == STRATEGY_ADVANCE_TOOL)
        {
            match name.as_str() {
                STRATEGY_SET_TOOL => definition.description = "Create or revise recommended strategic stages. Planning is optional; work actions can proceed without stages or steps.".into(),
                STRATEGY_ADVANCE_TOOL => definition.description = "Record progress between optional strategic stages using their stable IDs. This is an advisory journal; it does not gate work or completion.".into(),
                PLAN_SET_TOOL => definition.description = "Create or revise recommended execution steps with advisory capability areas in tool_route. Work does not require a plan or strategy stage.".into(),
                PLAN_UPDATE_TOOL => definition.description = "Update an optional execution step by its stable step_id when its objective is satisfied or changed. Progress is model-declared; it does not verify work or gate task completion.".into(),
                PLAN_READ_TOOL => definition.description = "Read optional strategic stages, execution steps and progress notes when useful.".into(),
                _ => (),
            }
        }
        Ok(definition)
    }).collect()
}
