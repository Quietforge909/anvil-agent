//! Current model-facing labels over retained controller state. No capability
//! selection, authority, memory store, or completion gate is added here.
use super::*;
use serde_json::json;

const SKILL_SELECTION_GUIDANCE: &str = "For substantial or unfamiliar work, look for relevant skills before choosing an approach, and reassess at new phases, repeated failures or specialized needs. Prefer proven, maintained skills that fit the task and available tools. Use multiple skills when useful; load each only when needed. Inspect externally sourced instructions and scripts before trusting them. If no suitable skill exists, continue with targeted research and existing tools.";

/// Split model presentation only: original continuations and skill packages
/// remain retained. Live selection, handles, progress and loaded schemas stay
/// in the fresh-state item. Unknown fields and legacy text are preserved.
pub(super) fn allocate_stable_guidance(items: &mut Vec<ContextItem>) -> Result<(), CumulativePlatformError> {
    allocate_stable_guidance_mode(items, local_ai_core::tool_presentation::var("LOCAL_AI_STABLE_COMPUTE_GUIDANCE").as_deref()==Ok("1"))?;
    if local_ai_core::tool_wording_draft::enabled() {
        for item in items.iter_mut().filter(|item| item.stable_id == "platform-fixed-tool-guidance") {
            let Ok(Value::String(text)) = serde_json::from_str::<Value>(&item.content) else { continue; };
            let revised = local_ai_core::tool_wording_draft::render(&text, true);
            if revised != text {
                let mut replacement = ContextItem::new(item.stable_id.clone(), item.class,
                    serde_json::to_string(revised.as_ref())?, item.source_ids.clone())
                    .with_priority(item.priority).with_representation(item.representation);
                if let Some(key) = &item.semantic_key { replacement = replacement.with_semantic_key(key.clone()); }
                *item = replacement;
            }
        }
    }
    Ok(())
}

fn allocate_stable_guidance_mode(items: &mut Vec<ContextItem>, _stable_compute: bool) -> Result<(), CumulativePlatformError> {
    let mut fixed = Vec::new();
    for item in items.iter_mut() {
        let Ok(mut value) = serde_json::from_str::<Value>(&item.content) else { continue; };
        let mut changed = false;
        if item.stable_id == "background-continuation" {
            if let Some(capsule) = value.get_mut("work_capsule").and_then(Value::as_object_mut) {
                // De-duplicate only byte-identical guidance; never discard a
                // distinct rule just because its field has a familiar name.
                if let Some(guidance) = capsule.get("tool_routing").filter(|v|v.is_string()).cloned() {
                    fixed.push(guidance_item("platform-fixed-tool-guidance", guidance.clone())?);
                    for name in ["tool_routing","loaded_actions_scope","common_tool_loading","on_unloaded_tool_call"] {
                        if capsule.get(name) == Some(&guidance) { capsule.remove(name); }
                    }
                    capsule.insert("tool_guidance_ref".into(), json!({"context_item":"platform-fixed-tool-guidance"}));
                    if let Some(overview) = capsule.get_mut("catalog_overview").and_then(Value::as_object_mut)
                        && overview.get("common_tool_loading") == Some(&guidance) {
                        overview.remove("common_tool_loading");
                        overview.insert("tool_guidance_ref".into(),json!({"context_item":"platform-fixed-tool-guidance"}));
                    }
                    changed = true;
                }
                if let Some(overview) = capsule.remove("catalog_overview") {
                    fixed.push(guidance_item("platform-fixed-catalog-guidance", overview)?);
                    capsule.insert("catalog_overview_ref".into(),json!({"context_item":"platform-fixed-catalog-guidance"}));
                    changed = true;
                }
            }
        } else if item.stable_id == "platform:skills" && value.is_object() {
            let mut guidance = serde_json::Map::new();
            for name in ["available", "instruction"] {
                if let Some(part) = value.as_object_mut().unwrap().remove(name) { guidance.insert(name.into(),part); }
            }
            if !guidance.is_empty() {
                fixed.push(guidance_item("platform-fixed-skill-guidance", Value::Object(guidance))?);
                value["guidance_ref"] = json!({"context_item":"platform-fixed-skill-guidance"});
                changed = true;
            }
        }
        if changed {
            let mut replacement = ContextItem::new(item.stable_id.clone(),item.class,
                serde_json::to_string(&value)?,item.source_ids.clone())
                .with_priority(item.priority).with_representation(item.representation);
            if let Some(key) = &item.semantic_key { replacement = replacement.with_semantic_key(key.clone()); }
            *item = replacement;
        }
    }
    items.extend(fixed);
    Ok(())
}

fn guidance_item(id: &str, content: Value) -> Result<ContextItem,CumulativePlatformError> {
    Ok(ContextItem::new(id,ContextItemClass::ActiveExecutionState,
        serde_json::to_string(&content)?,vec![format!("platform-guidance:{id}")]).with_priority(1000))
}

pub(super) fn attach_rolling_footer(
    items: &mut Vec<ContextItem>,
) -> Result<(), CumulativePlatformError> {
    crate::cumulative_rolling_context::attach_footer(items)?;
    // The footer inserts fresh elapsed time into the retained summary.
    // Split it only after the footer is attached.
    if local_ai_core::tool_presentation::var("LOCAL_AI_STABLE_STATE_FRAMES").as_deref() == Ok("1") {
        split_rolling_clock(items)?;
    }
    Ok(())
}

fn split_rolling_clock(items: &mut Vec<ContextItem>) -> Result<(),CumulativePlatformError> {
    let mut clocks=Vec::new();
    for item in items.iter_mut().filter(|i|i.stable_id=="rolling-context-memory") {
        let Ok(mut value)=serde_json::from_str::<Value>(&item.content) else {continue};
        let Some(platform)=value.get_mut("platform").and_then(Value::as_object_mut) else {continue};
        let Some(elapsed)=platform.remove("elapsed_wall_seconds") else {continue};
        let id="platform-rolling-clock-state";
        platform.insert("elapsed_wall_seconds_ref".into(),json!({"context_item":id}));
        clocks.push(ContextItem::new(id,ContextItemClass::ActiveExecutionState,
            json!({"parent_item":item.stable_id,"elapsed_wall_seconds":elapsed,
                   "original_integrity_sha256":item.integrity_sha256}).to_string(),item.source_ids.clone())
            .with_priority(item.priority));
        let mut replacement=ContextItem::new(item.stable_id.clone(),item.class,value.to_string(),item.source_ids.clone())
            .with_priority(item.priority).with_representation(item.representation);
        if let Some(key)=&item.semantic_key {replacement=replacement.with_semantic_key(key.clone());}
        *item=replacement;
    }
    items.extend(clocks);
    Ok(())
}

pub(super) fn catalog_overview(catalog: &CumulativeToolCatalog) -> Value {
    if local_ai_core::tool_presentation::var("LOCAL_AI_COMPLETE_TOOL_OVERVIEW").as_deref()==Ok("1") {return audited_tool_overview(catalog);}
    let registered=catalog.receipt().family_tools.values().flatten().map(|name|name.as_str()).collect::<std::collections::BTreeSet<_>>();
    let common=["file.read","file.patch","file.write","project.search","project.context","project.map","project.explore","project.navigate","project.instructions","process.run","terminal.session","process.job","research.select","research.notes","browser.session.start","browser.action","browser.capture","artifact.download","artifact.import"];
    let names=common.into_iter().filter(|name|registered.contains(name) || crate::platform::catalog_control_definition(name).is_some()).collect::<Vec<_>>();
    let direct=crate::cumulative_tool_surface::direct_load_enabled();
    let mut view=serde_json::json!({
        "common_tool_names":names,
        "common_tool_loading":if direct {"Names are registered capabilities, not loaded schemas. Call loaded tools directly. Otherwise catalog.load(name=NAME) loads an exact known tool without ranking or CPU-helper selection. skill.search finds procedures, not project files or execution tools. Resource prerequisites still apply."} else {"Names are registered capabilities, not loaded schemas. If the needed schema is already loaded, call it directly. Otherwise request a known exact name with catalog.search(query=NAME,required_capabilities=[],max_results=1); this bypasses CPU-helper selection and supplies the schema next turn. For an unfamiliar operation, use catalog.search. skill.search finds procedures, not project files or execution tools. Session/job tools require their returned handles."},
        "skill_selection":SKILL_SELECTION_GUIDANCE,
        "registered_tool_count":catalog.receipt().tool_count,
        "capability_families":catalog.receipt().family_tools.keys().collect::<Vec<_>>(),
        "scope":if direct {"Registered tools are not necessarily loaded. Load exact names with catalog.load. Entry tools create required resources."} else {"Registered capabilities, not a list of loaded schemas. Discover another operation with catalog.search. Some operations require an existing resource; their entry tools create it."},
        "network_scope":"Network restrictions belong to each tool/runtime. A project-command network error does not establish browser, research or artifact-download availability. Use current tool state and discovery to check those capabilities."
    });
    if crate::cumulative_tool_surface::permanent::enabled() {
        view["common_tool_loading"]=json!(crate::cumulative_tool_surface::permanent::GUIDANCE);
        view["scope"]=json!("Tool names and short descriptions identify capabilities. catalog.explore adds detailed usage guidance; resource prerequisites still apply.");
    }
    view
}

fn audited_tool_overview(catalog: &CumulativeToolCatalog) -> Value {
    let permanent = crate::cumulative_tool_surface::permanent::enabled();
    let registered=catalog.receipt().family_tools.values().flatten().map(|n|n.as_str()).collect::<std::collections::BTreeSet<_>>();
    let entries: Vec<Value> = serde_json::from_str(include_str!("cumulative_tool_overview.json")).expect("audited overview JSON");
    let mut entries=entries.into_iter().filter(|e|e["name"].as_str().is_some_and(|n|
        (!crate::cumulative_planning_lock::enabled() || !crate::cumulative_planning_lock::is_planning(n))
        && (registered.contains(n) || crate::platform::catalog_control_definition(n).is_some()))).collect::<Vec<_>>();
    if crate::persistent_memory_tools::enabled(){
        for entry in &mut entries {if entry["name"]=="project.instructions" {entry["name"]=json!("project.instruction");entry["purpose"]=json!("Read applicable rules by path, ID or query; write adds, expands, replaces or retires a project rule.");}}
        entries.push(json!({"name":"memory.personal","purpose":"Read or record lasting owner-stated personal facts and preferences."}));
        entries.push(json!({"name":"memory.knowledge","purpose":"Read or record reusable source-linked project findings."}));
    }
    if permanent {
        for entry in &mut entries {
            if entry["name"]=="catalog.load" {
                entry["name"]=json!("catalog.explore");
                entry["purpose"]=json!("Get detailed usage guidance for named tools. Adds guidance without replacing it or executing a project action.");
            }
        }
    }
    if local_ai_core::tool_presentation::var("LOCAL_AI_TOOL_GUIDE_FORMAT").as_deref() == Ok("compact") {
        for entry in &mut entries {
            if entry["name"]=="file.read" {entry["purpose"]=json!("Read path; line=\"100\" selects one line, line=\"100;150\" selects an inclusive range. Omit line for the default first page. Directory path lists entries; mode=function selects functions without line. mode=binary returns format, size, SHA-256 and bounded hex using offset_bytes and max_bytes.");}
            if entry["name"]=="file.patch" {entry["purpose"]=json!("Atomic file patch: old_text/new_text, edits, or ranges. ranges entries require line=\"100\" or \"100;150\"; edits may omit line for whole-file matching.");}
        }
    }
    let mut view=serde_json::json!({"tools":entries,"skill_selection":SKILL_SELECTION_GUIDANCE,
        "registered_tool_count":catalog.receipt().tool_count,"capability_families":catalog.receipt().family_tools.keys().collect::<Vec<_>>(),
        "scope":"Canonical interface summaries, not loaded schemas. Combined tools cover their legacy operations; resource prerequisites still apply.",
        "common_tool_loading":"Choose a tool from these names and purposes. Call an already-loaded tool directly. Otherwise catalog.load(name=NAME) supplies its full current description and argument schema next turn. The execution tool stays loaded until a different execution tool is loaded. Core controls keep their normal availability.",
        "network_scope":"Network access depends on the tool. Offline commands do not imply browser, research or artifact download are unavailable."});
    if let Some(capacity)=crate::cumulative_tool_surface::slots::configured_capacity(){view["common_tool_loading"]=serde_json::json!(format!("Call loaded tools directly. catalog.load(name=NAME) or catalog.load(names=[...]) loads up to{capacity} execution tools. Fill free slots; when full use replace:[old_name] for each new execution tool. Other slots retain their schemas. Core controls are separate. Auto-search remains hidden for this experiment."));}
    if local_ai_core::tool_presentation::var("LOCAL_AI_TOOL_SLOT_REPLACEMENT").as_deref()==Ok("lru") {
        view["common_tool_loading"]=serde_json::json!("Call loaded tools directly. catalog.load(name=NAME) or names=[...] fills free execution slots; when full it automatically replaces the least recently used tool. Explicit replace is optional. Requested batch tools are protected. Eviction removes schemas, never resource state or results. Core controls are separate; auto-search retains its configured availability.");
    }
    if crate::cumulative_tool_surface::auto_load_miss_enabled() {
        view["common_tool_loading"]=serde_json::json!("Call loaded tools directly. A call to a known, currently available unloaded execution tool automatically loads its definition only; no action runs. The result identifies replaced old/new tool names and the current loaded tools. Retry directly with its full schema supplied next request. catalog.load still supports advance loading. LRU preserves other tools and all resource state; unknown tools and missing prerequisites are not auto-loaded.");
    }
    if permanent {
        view["common_tool_loading"]=json!(crate::cumulative_tool_surface::permanent::GUIDANCE);
    } else {
        view["common_tool_names"] = json!(entries.iter().map(|entry| &entry["name"]).collect::<Vec<_>>());
    }
    view
}

pub(super) fn model_view(capsule: &Value) -> Value {
    let mut view = capsule.clone();
    if view["oversight"]["mode"] != "owner_monitored" { return view; }
    view["schema"] = serde_json::json!("local-ai.model-work-capsule.v8");
    let object = view.as_object_mut().expect("work capsule object");
    if let Some(actions) = object.remove("allowed_actions") {
        object.insert("loaded_actions".into(), actions);
    }
    if let Some(status) = object.remove("handoff") {
        object.insert("execution_status".into(), status);
    }
    object.insert("loaded_actions_scope".into(), serde_json::json!(
        "Only the schemas loaded for this turn. Absence here does not mean a capability is unavailable. For a known name in catalog_overview.common_tool_names, request its schema with catalog.search(query=NAME,required_capabilities=[],max_results=1). Otherwise use discovery. Waiting-for-resource feedback identifies an unmet prerequisite."
    ));
    if crate::cumulative_tool_surface::direct_load_enabled() {
        if let Some(text)=view["done_when"].as_str() {
            view["done_when"]=serde_json::json!(text.replace("Load it through catalog.search if needed.","Call the available goal control directly; no catalog.load or execution-tool slot is needed."));
        }
        view["loaded_actions_scope"]=serde_json::json!("Only schemas loaded this turn. Call them directly, or catalog.load(name=NAME) for a known tool. Missing prerequisite feedback does not retire a capability.");
    }
    if local_ai_core::tool_presentation::var("LOCAL_AI_COMPLETE_TOOL_OVERVIEW").as_deref()==Ok("1") {
        view["tool_routing"]=serde_json::json!("Choose from catalog_overview.tools. Call loaded tools directly; catalog.load(name=NAME) loads or replaces the execution tool. Auto-search is hidden for this experiment.");
        view["loaded_actions_scope"]=serde_json::json!("Only these schemas are currently loaded. Use their exact arguments; repeated calls need no reload. Other overview entries can be loaded by exact name when prerequisites exist.");
    }
    if view.get("loaded_tool_slots").is_some() {
        view["tool_routing"]=serde_json::json!("Call any loaded tool directly. catalog.load accepts name or names; follow loaded_tool_slots.replacement for automatic eviction or specify replace:[old_name]. Other loaded tools remain available. Check loaded_tool_slots.loaded for current tool names. Core controls are separate.");
    }
    if let Some(text)=view["done_when"].as_str() {
        view["done_when"]=serde_json::json!(text.replace("Load it through catalog.search if needed.","Call the available goal control directly; no catalog.load or execution-tool slot is needed."));
    }
    if let Some(rule)=view["loaded_tool_slots"]["retention"].as_str().map(str::to_owned) {
        view["loaded_actions_scope"]=serde_json::json!(format!("Call currently loaded schemas directly. {rule} Check loaded_tool_slots; catalog.load loads exact names."));
    }
    if crate::cumulative_tool_surface::auto_execute_load_enabled() {
        let guidance="Call a known registered available execution tool directly with its arguments, even if its schema is not loaded. The platform loads it, replaces the least recently used definition when full, and validates/executes this same call normally. Invalid arguments execute nothing and return guidance; retry with the newly loaded schema. loaded_tool_slots lists current names; last_automatic_load records old/new replacements, not action success. Core controls remain separate.";
        view["loaded_actions_scope"]=serde_json::json!(guidance);
        view["common_tool_loading"]=serde_json::json!(guidance);
        view["on_unloaded_tool_call"]=serde_json::json!(guidance);
    }
    if crate::cumulative_tool_surface::permanent::enabled() {
        view["tool_routing"] = serde_json::json!(crate::cumulative_tool_surface::permanent::GUIDANCE);
        view["loaded_actions_scope"] = serde_json::json!(crate::cumulative_tool_surface::permanent::GUIDANCE);
        view["common_tool_loading"] = serde_json::json!(crate::cumulative_tool_surface::permanent::GUIDANCE);
        view["on_unloaded_tool_call"] = serde_json::json!(crate::cumulative_tool_surface::permanent::GUIDANCE);
        if let Some(overview) = view.get_mut("catalog_overview").and_then(Value::as_object_mut) {
            overview.insert("common_tool_loading".into(), serde_json::json!(crate::cumulative_tool_surface::permanent::GUIDANCE));
            overview.insert("scope".into(), serde_json::json!("Names and purposes for the complete catalog. Permanent tool contracts are supplied directly; extra guidance can be loaded until compaction. Resource prerequisites remain current."));
        }
        view.as_object_mut().expect("model view object").remove("loaded_tool_slots");
    }
    if let Some(preview) = legacy_project_preview() {
        view["project_preview"] = preview;
    }
    if !crate::cumulative_planning_lock::enabled() {
        view["plan_read_control"]=serde_json::json!("plan.read is already loaded. Call plan.read({}) directly to read the optional plan; no catalog.load or execution slot is needed. Reading does not update progress or finish the task.");
    } else { crate::cumulative_planning_lock::hide_planning_fields(&mut view); }
    view["goal_controls"]=serde_json::json!("State-applicable goal controls are already loaded. Call them directly without catalog.load or replace; execution slots stay unchanged. goal.finish completes the goal (there is no goal.complete tool); goal.pause pauses indefinitely; goal.resume_after schedules a timed wait; goal.resume resumes; goal.status reads state; goal.update revises objective/criteria; goal.cancel cancels; goal.create is available when no current goal exists. Use each tool's actual argument schema.");
    view
}

fn legacy_project_preview() -> Option<Value> {
    if crate::native_session_policy::current().is_some() { return None; }
    std::env::var("LOCAL_AI_PROJECT_PREVIEW_URL").ok().map(|url| project_preview_hint(&url))
}

fn project_preview_hint(url: &str) -> Value {
    serde_json::json!({"url":url,"socket_env":"SOCKET_PATH",
        "usage":"Serve HTTP on the project-relative Unix socket in SOCKET_PATH, using process.job or terminal.session to keep it alive; browse this URL. Command TCP localhost is isolated from the browser."})
}

#[cfg(test)]
#[path = "native_ambient_scope_tests.rs"]
mod ambient_scope_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rolling_footer_separates_live_timer_from_retained_summary() {
        let presentation = std::sync::Arc::new(
            local_ai_core::tool_presentation::ToolPresentationSettings::from_behavior_manifest(
                br#"{"id":"stable-history-test","environment":{"LOCAL_AI_STABLE_STATE_FRAMES":"1"}}"#,
                local_ai_core::tool_presentation::SchemaMode::Current,
            ).unwrap(),
        );
        let _scope = presentation.enter();
        let summary = ContextItem::new(
            "rolling-context-memory",
            ContextItemClass::ActiveExecutionState,
            json!({"topic":"task","body":"same retained text"}).to_string(),
            vec!["summary:revision-1".into()],
        );
        let project = |elapsed| {
            let footer = crate::cumulative_rolling_context::platform_status_item(
                &json!({"elapsed_wall_seconds":elapsed,"problems":0}),
            );
            let mut items = vec![summary.clone(), footer];
            attach_rolling_footer(&mut items).unwrap();
            assert_eq!(items.len(), 2);
            let stable: Value = serde_json::from_str(&items[0].content).unwrap();
            assert_eq!(stable["platform"]["problems"], 0);
            assert!(stable["platform"].get("elapsed_wall_seconds").is_none());
            assert_eq!(stable["platform"]["elapsed_wall_seconds_ref"]["context_item"], items[1].stable_id);
            let clock: Value = serde_json::from_str(&items[1].content).unwrap();
            assert_eq!(clock["elapsed_wall_seconds"], elapsed);
            items.remove(0)
        };
        assert_eq!(project(1), project(99));
    }

    #[test]
    fn rolling_clock_split_keeps_summary_stable_and_reconstructs_current_values() {
        let mut summaries=Vec::new();
        for elapsed in [1,99] {
            let original=json!({"body":"Same saved summary","unknown":[true,17],
                "platform":{"elapsed_wall_seconds":elapsed,"other":"retained"}});
            let mut items=vec![ContextItem::new("rolling-context-memory",ContextItemClass::WorkingMemory,
                original.to_string(),vec!["summary:revision-1".into()])];
            let digest=items[0].integrity_sha256;
            split_rolling_clock(&mut items).unwrap();
            let mut restored:Value=serde_json::from_str(&items[0].content).unwrap();
            let time:Value=serde_json::from_str(&items[1].content).unwrap();
            assert_eq!(time["elapsed_wall_seconds"],elapsed);
            assert_eq!(time["original_integrity_sha256"],json!(digest));
            restored["platform"].as_object_mut().unwrap().remove("elapsed_wall_seconds_ref");
            restored["platform"]["elapsed_wall_seconds"]=time["elapsed_wall_seconds"].clone();
            assert_eq!(restored,original);
            summaries.push(items[0].clone());
            let once=items.clone();split_rolling_clock(&mut items).unwrap();assert_eq!(items,once);
        }
        assert_eq!(summaries[0],summaries[1]);
    }

    #[test]
    fn fixed_guidance_preserves_catalog_and_live_state_without_repeated_rules() {
        let make = |revision| {
            let capsule = json!({"work_capsule":{"catalog_overview":{"tools":[{"name":"file.read","purpose":"Read exact bytes"}],"common_tool_loading":"same exact rule"},
                "tool_routing":"same exact rule","common_tool_loading":"same exact rule","loaded_actions_scope":"same exact rule",
                "loaded_actions":[format!("action-{revision}")],"unknown_live_field":revision}});
            let skills = json!({"available":{"catalog":"fixed"},"instruction":"Preserve owner priority",
                "active_skills":{"revision":revision},"loaded_sections":[revision]});
            vec![ContextItem::new("background-continuation",ContextItemClass::Continuation,capsule.to_string(),vec![format!("turn:{revision}")]),
                ContextItem::new("platform:skills",ContextItemClass::ActiveExecutionState,skills.to_string(),vec![format!("skills:state:{revision}")])]
        };
        let mut fixed_versions = Vec::new();
        for revision in [1,2] {
            let mut items=make(revision);
            allocate_stable_guidance(&mut items).unwrap();
            let capsule:Value=serde_json::from_str(&items[0].content).unwrap();
            assert_eq!(capsule["work_capsule"]["unknown_live_field"],revision);
            assert_eq!(capsule["work_capsule"]["loaded_actions"][0],format!("action-{revision}"));
            let skills:Value=serde_json::from_str(&items[1].content).unwrap();
            assert_eq!(skills["active_skills"]["revision"],revision);
            assert_eq!(skills["loaded_sections"],json!([revision]));
            let catalog:Value=serde_json::from_str(&items.iter().find(|i|i.stable_id=="platform-fixed-catalog-guidance").unwrap().content).unwrap();
            assert_eq!(catalog["tools"],json!([{"name":"file.read","purpose":"Read exact bytes"}]));
            assert_eq!(items.iter().filter(|i|i.content.contains("same exact rule")).count(),1);
            fixed_versions.push(items.iter().filter(|i|i.stable_id.starts_with("platform-fixed-")).cloned().collect::<Vec<_>>());
            let once=items.clone();allocate_stable_guidance(&mut items).unwrap();assert_eq!(items,once);
        }
        assert_eq!(fixed_versions[0],fixed_versions[1],"live selections must not alter fixed guidance");
    }

    #[test]
    fn overview_does_not_prime_retired_skill_or_process_selectors() {
        let entries: Vec<Value> = serde_json::from_str(include_str!("cumulative_tool_overview.json")).unwrap();
        let purpose = |name: &str| entries.iter().find(|entry| entry["name"] == name)
            .unwrap()["purpose"].as_str().unwrap();
        assert!(purpose("skill").starts_with("Search,"));
        let process = purpose("process.job");
        for retired in ["action=start", "action=use", "wait_ms:", "cancel:["] {
            assert!(!process.contains(retired), "overview advertised retired process selector: {retired}");
        }
        assert!(process.contains("loaded schema"));
    }

    #[test]
    fn audited_overview_uses_combined_interfaces_and_exact_load_guidance() {
        let catalog=crate::runtime_catalog::full_catalog_stress_fixture();
        let v=audited_tool_overview(&catalog);
        assert!(v["skill_selection"].as_str().unwrap().contains("load each only when needed"));
        let names=v["common_tool_names"].as_array().unwrap();
        assert!(names.contains(&serde_json::json!("file.read")));
        for hidden in ["plan.set","file.list","file.edit","file.replace","draft.begin","process.job.start","terminal.session.start","workspace.candidate.create","catalog.auto_search"] {
            assert!(!names.contains(&serde_json::json!(hidden)));
        }
        assert!(v["tools"].as_array().unwrap().iter().all(|e|!e["purpose"].as_str().unwrap().is_empty()));
        assert!(v["common_tool_loading"].as_str().unwrap().contains("catalog.load"));
    }

    #[test]
    fn current_labels_preserve_actions_focus_and_completion_without_mutating_history() {
        let old = serde_json::json!({"oversight":{"mode":"owner_monitored"},
            "allowed_actions":["catalog.search","file.read"],
            "handoff":{"focus":"Verify tenant isolation"},"done_when":"Use goal.finish"});
        let current = model_view(&old);
        assert_eq!(current["loaded_actions"], old["allowed_actions"]);
        assert_eq!(current["execution_status"]["focus"], "Verify tenant isolation");
        assert_eq!(current["done_when"], old["done_when"]);
        assert!(current.get("handoff").is_none());
        assert!(!current.to_string().contains("handoff"));
        assert!(current.get("allowed_actions").is_none());
        assert!(old.get("handoff").is_some());
        let historical = serde_json::json!({"allowed_actions":["file.read"],"handoff":{}});
        assert_eq!(model_view(&historical), historical);
    }

    #[test]
    fn overview_comes_from_the_full_catalog_including_unloaded_browser_capabilities() {
        let catalog = crate::runtime_catalog::full_catalog_stress_fixture();
        let overview = catalog_overview(&catalog);
        assert!(overview["skill_selection"].as_str().unwrap().contains("continue with targeted research and existing tools"));
        assert_eq!(overview["registered_tool_count"], catalog.receipt().tool_count);
        let names=overview["common_tool_names"].as_array().unwrap();
        assert!(names.contains(&serde_json::json!("file.read")));
        for name in names {assert!(catalog.receipt().family_tools.values().flatten().any(|n|Some(n.as_str())==name.as_str()));}
        let capsule=serde_json::json!({"oversight":{"mode":"owner_monitored"},"catalog_overview":overview});
        assert_eq!(model_view(&capsule)["catalog_overview"],capsule["catalog_overview"]);
        assert!(overview["capability_families"].as_array().unwrap().contains(&serde_json::json!("browser_sessions")));
        assert_eq!(overview["capability_families"].as_array().unwrap().len(), catalog.receipt().family_tools.len());
    }

    #[test]
    fn focus_name_and_legacy_alias_update_the_same_existing_register() {
        use crate::cumulative_action_meta::CumulativeActionMeta;
        let current: CumulativeActionMeta = serde_json::from_value(serde_json::json!({
            "focus":{"op":"replace","text":"Verify browser workflow"}})).unwrap();
        let legacy: CumulativeActionMeta = serde_json::from_value(serde_json::json!({
            "active_note":{"op":"replace","text":"Verify browser workflow"}})).unwrap();
        assert_eq!(current, legacy);
        assert!(serde_json::from_value::<CumulativeActionMeta>(serde_json::json!({
            "focus":{"op":"keep"},"active_note":{"op":"clear"}})).is_err());
    }

    #[test]
    #[ignore = "explicit retained R168 schema-rejection replay; no tool executes"]
    fn retained_schema_rejections_explain_the_actual_invalid_fields() {
        let path = std::env::var_os("LOCAL_AI_INSTRUCTION_REJECTION_CASES").unwrap();
        let cases: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(cases["cases"].as_array().unwrap().len(), 3);
        for case in cases["cases"].as_array().unwrap() {
            let request: ModelRequest = serde_json::from_slice(&std::fs::read(case["request"].as_str().unwrap()).unwrap()).unwrap();
            let response: local_ai_core::ModelResponse = serde_json::from_slice(&std::fs::read(case["response"].as_str().unwrap()).unwrap()).unwrap();
            let call = &response.message.tool_calls[0];
            let unchanged = call.arguments.clone();
            let definition = request.tools.iter().find(|tool| tool.name == call.name).unwrap();
            let error = local_ai_core::tool_numbered::decode(definition, call).unwrap_err();
            for expected in case["expected"].as_array().unwrap() {
                assert!(error.contains(expected.as_str().unwrap()), "{error}");
            }
            assert_eq!(call.arguments, unchanged);
        }
    }
    #[test]
    #[ignore = "requires the owner-locked permanent profile"]
    fn owner_locked_planning_overview_and_compaction_keep_working_memory() {
        assert!(crate::cumulative_planning_lock::enabled());
        let catalog=crate::runtime_catalog::full_catalog_stress_fixture();
        let overview=audited_tool_overview(&catalog);
        let tools = overview["tools"].as_array().unwrap();
        let names = tools.iter().map(|entry| entry["name"].as_str().unwrap()).collect::<Vec<_>>();
        for name in &names {
            assert!(!crate::cumulative_planning_lock::is_planning(name));
        }
        assert!(tools.iter().all(|entry| !entry["purpose"].as_str().unwrap().is_empty()));
        assert!(names.contains(&"catalog.explore"));
        assert!(!names.contains(&"catalog.load"));
        assert!(overview.get("common_tool_names").is_none());
        assert!(overview["common_tool_loading"].as_str().unwrap().contains("catalog.explore"));
        let instruction=crate::cumulative_rolling_context::instruction();
        assert!(instruction.contains("owner-locked"));
        assert!(instruction.contains("next useful action"));
    }

}
