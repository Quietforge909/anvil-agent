//! Schemas follow pending requests; results and sessions have independent lives.
pub use crate::tool_surface_state::SuccessUnloadPolicy;
pub use crate::tool_surface_state::RequestedToolSchemas;
use super::{
    CATALOG_LOAD_TOOL, CodingQualificationEnvironment, CumulativeModelToolSurface,
    CumulativeToolSurfaceError, MessageId, ToolCallProposal, ToolName,
    is_controller_tool, json,
};


pub(super) trait SuccessUnloadPolicyBehavior {
    fn releases(self,raw:&str)->bool;
    fn guidance(self)->&'static str;
}
impl SuccessUnloadPolicyBehavior for SuccessUnloadPolicy {
    fn releases(self,raw:&str)->bool {
        !is_controller_tool(raw) && (self==Self::All || matches!(raw,"project.map"|"project.instructions"|"project.navigate"|"credential.list"|"browser.capture"|"browser.session.close"|"credential.revoke"|"credential.handle.revoke"))
    }
    fn guidance(self)->&'static str {match self {
        Self::Selective=>"After success, slot-loaded simple project readers/map, credential metadata/revocation and browser capture/close release their slot. Tools listed directly remain callable without loading; otherwise reload before reuse. Other tools retain their lifecycle; failed and unfinished operations keep recovery.",
        Self::All=>"After a successful completed execution operation, its slot unloads. Reload before reuse. Failed calls, unfinished writes, paged reads and live session/job recovery remain available. Core controls remain directly available.",
    }}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use crate::cumulative_catalog::full_catalog_stress_fixture;
    use crate::cumulative_tool_surface::{
        CumulativeModelToolSurfaceState, CumulativeToolProposalDisposition,
        CumulativeToolSurfaceScope, PlanToolFocus,
    };
    use local_ai_core::{OwnerId, PlanId, PlanNodeId, Sha256Digest, TaskId};

    fn fixture() -> (
        super::super::CumulativeToolCatalog,
        CumulativeModelToolSurface,
        PlanToolFocus,
    ) {
        let catalog = full_catalog_stress_fixture();
        let scope = CumulativeToolSurfaceScope {
            owner_id: OwnerId::new(),
            task_id: TaskId::new(),
            plan_id: PlanId::new(),
            plan_revision: 1,
            plan_integrity_sha256: Sha256Digest::hash(b"requested"),
            node_id: PlanNodeId::new(),
        };
        let focus = PlanToolFocus {
            preferred_tools: vec!["file.read".into()],
            allow_additional_tool_requests: true,
            reason: "full accepted platform".into(),
        };
        let mut surface = CumulativeModelToolSurface::open(&catalog, scope, &focus).unwrap();
        surface.bind_owner_monitoring(true);
        surface.requested_tool_schemas = Some(RequestedToolSchemas::default());
        (catalog, surface, focus)
    }

    #[test]
    fn displayed_family_help_resolves_only_existing_actions_without_changing_contracts() {
        let (_, mut surface, _) = fixture();
        surface.requested_tool_schemas.as_mut().unwrap().permanent_guidance = true;
        let before = surface.single_selected_tools();
        let definitions = before.iter().filter_map(|name| surface.single_definition(name))
            .map(|definition| (definition.name.clone(), definition)).collect::<BTreeMap<_,_>>();
        let call = ToolCallProposal {call_id:MessageId::new(),name:"catalog.explore".into(),arguments:json!({"name":"file"})};
        let CumulativeToolProposalDisposition::ControllerResult { result } = surface.propose(&call).unwrap() else {panic!("help executed a tool")};
        assert_eq!(result["status"], "passed", "{result}");
        assert_eq!(result["execution_state"], "not_executed");
        let resolved = result["guidance_tools"].as_array().unwrap();
        for name in ["file.read", "file.write", "file.patch"] { assert!(resolved.contains(&json!(name))); }
        assert!(!resolved.contains(&json!("file.list")), "hidden aliases remain hidden");
        assert_eq!(before.iter().collect::<BTreeSet<_>>(),surface.single_selected_tools().iter().collect::<BTreeSet<_>>());
        for (name,definition) in definitions {assert_eq!(surface.single_definition(&ToolName::parse(name).unwrap()).unwrap(),definition);}
        let before = surface.state().requested_tool_schemas;
        let CumulativeToolProposalDisposition::ControllerResult {result} = surface.propose(&ToolCallProposal {
            call_id:MessageId::new(),name:"catalog.explore".into(),arguments:json!({"names":["file","unknown.family"]})
        }).unwrap() else {panic!("invalid help executed a tool")};
        assert_eq!(result["status"],"failed");
        assert_eq!(before,surface.state().requested_tool_schemas,"batch help is atomic");
    }

    #[test]
    fn every_advertised_family_has_consistent_discovery_without_contract_expansion() {
        let (_, mut surface, _) = fixture();
        surface.requested_tool_schemas.as_mut().unwrap().permanent_guidance = true;
        // The old automatic recommendation control exists only for historical
        // test fixtures; it is not part of the production permanent surface.
        surface.automatic_recommendation_limit = 0;
        let names = surface.single_selected_tools();
        let definitions = names.iter().filter_map(|name| surface.single_definition(name)).collect::<Vec<_>>();
        let projected = local_ai_core::tool_interface::project(&definitions).unwrap();
        let before = names.into_iter().collect::<BTreeSet<_>>();
        let mut checked = 0;
        for definition in projected {
            // Discovery itself has its full schema already supplied. Asking it
            // to discover itself is deliberately unsupported.
            if definition.name == "catalog.explore" { continue; }
            let members = before.iter().filter(|name| name.as_str() == definition.name
                || local_ai_core::tool_interface::route(name.as_str())
                    .is_some_and(|(family, _)| family == definition.name)).cloned().collect::<Vec<_>>();
            assert!(!members.is_empty());
            for member in &members {
                assert!(before.contains(member), "{} added {}", definition.name, member.as_str());
                assert!(surface.guidance_definition(member).is_some());
            }
            let CumulativeToolProposalDisposition::ControllerResult {result} = surface.propose(&ToolCallProposal {
                call_id:MessageId::new(), name:"catalog.explore".into(), arguments:json!({"name":definition.name})
            }).unwrap() else {panic!("discovery executed an action")};
            assert_eq!(result["status"], "passed", "{result}");
            assert_eq!(result["execution_state"], "not_executed");
            assert_eq!(before, surface.single_selected_tools().into_iter().collect::<BTreeSet<_>>());
            checked += 1;
        }
        assert!(checked >= 10, "audit unexpectedly lost the full tool inventory");
        eprintln!("advertised discovery audit: {checked} public definitions, {} native contracts", before.len());
    }

    #[test]
    fn displayed_family_help_keeps_locked_tools_hidden_and_execution_prerequisites() {
        let (_, mut surface, _) = fixture();
        surface.requested_tool_schemas.as_mut().unwrap().permanent_guidance = true;
        let mut unavailable = resource_fixture(false);
        unavailable.planning_tools_locked = true;
        surface.bind_resource_availability(unavailable);
        let before = surface.state().requested_tool_schemas;
        let CumulativeToolProposalDisposition::ControllerResult {result} = surface.propose(&ToolCallProposal {
            call_id:MessageId::new(),name:"catalog.explore".into(),arguments:json!({"name":"plan"})
        }).unwrap() else {panic!("locked family executed a tool")};
        assert_eq!(result["status"],"failed");
        assert_eq!(before,surface.state().requested_tool_schemas);
        let CumulativeToolProposalDisposition::ControllerResult {result} = surface.propose(&ToolCallProposal {
            call_id:MessageId::new(),name:"catalog.explore".into(),arguments:json!({"name":"browser"})
        }).unwrap() else {panic!("help executed a browser action")};
        assert_eq!(result["status"],"passed","{result}");
        assert!(surface.single_definition(&ToolName::parse("browser.action").unwrap()).is_none());
        assert!(matches!(surface.propose(&ToolCallProposal {call_id:MessageId::new(),name:"browser.action".into(),
            arguments:json!({"browser_session_id":"b1","command":{"kind":"observe"}})}).unwrap(),
            CumulativeToolProposalDisposition::ControllerResult {result} if result["status"]=="failed"));
    }

    #[test]
    fn permanent_direct_calls_need_no_exploration_before_or_after_compaction() {
        let (catalog, mut surface, focus) = fixture();
        surface.requested_tool_schemas.as_mut().unwrap().permanent_guidance = true;
        surface.bind_guidance_compaction(None);
        let initial = surface.selected_tools();
        for epoch in [None, Some(90), Some(120)] {
            surface.bind_guidance_compaction(epoch);
            assert!(surface.extra_guidance_tools().is_empty());
            assert_eq!(surface.selected_tools(), initial);
            for raw in ["project.search", "project.context", "terminal.session"] {
                assert!(surface.selected_tools().iter().any(|name| name.as_str() == raw));
                let call = ToolCallProposal { call_id:MessageId::new(), name:raw.into(),
                    arguments:json!({"fixture_arguments":"admission_only"}) };
                let before = surface.state().requested_tool_schemas;
                assert!(matches!(surface.propose(&call).unwrap(),
                    CumulativeToolProposalDisposition::ActionProposal { proposal }
                        if proposal.name.as_str() == raw && proposal.arguments == call.arguments));
                assert_eq!(surface.state().requested_tool_schemas, before,
                    "direct admission must not implicitly explore or change guides");
            }
            surface = CumulativeModelToolSurface::restore_for_fresh_turn(
                &catalog, surface.scope.clone(), &focus, &surface.state()).unwrap();
        }
        surface.bind_resource_availability(resource_fixture(false));
        for raw in ["browser.action", "file.list", "unknown.operation"] {
            let call=ToolCallProposal { call_id:MessageId::new(),name:raw.into(),arguments:json!({}) };
            assert!(matches!(surface.propose(&call).unwrap(),
                CumulativeToolProposalDisposition::ControllerResult { result }
                    if result["status"] == "failed" && result["error_code"] != "tool_schema_not_loaded"));
        }
    }

    #[test]
    fn permanent_help_survives_calls_restart_and_resets_only_at_compaction() {
        fn load(surface: &mut CumulativeModelToolSurface, name: &str) {
            let result = surface.propose(&ToolCallProposal {
                call_id: MessageId::new(), name: super::super::permanent::EXPLORE_TOOL.into(), arguments: json!({"name":name})
            }).unwrap();
            let CumulativeToolProposalDisposition::ControllerResult { result } = result else { panic!("help executed action"); };
            assert_eq!(result["status"], "passed", "{result}");
            assert_eq!(result["explored"], json!([name]));
            assert!(result.get("loaded").is_none());
            assert_eq!(result["execution_state"], "not_executed");
        }
        let (catalog, mut surface, focus) = fixture();
        let p = surface.requested_tool_schemas.as_mut().unwrap();
        p.permanent_guidance = true;
        p.direct_name_loading = true;
        p.direct_goal_controls = true;
        p.direct_plan_read = true;
        surface.bind_guidance_compaction(None);
        assert!(surface.selected_tools().iter().any(|n|n.as_str()==super::super::permanent::EXPLORE_TOOL));
        assert!(!surface.selected_tools().iter().any(|n|n.as_str()=="catalog.load"));
        for name in ["file.read", "file.write", "process.run", "research.select", "artifact.import"] {
            assert!(surface.requested_contains(name), "{name}");
        }
        load(&mut surface, "project.search");
        load(&mut surface, "project.context");
        surface.finish_requested_tool("project.search");
        assert!(surface.requested_contains("project.search"));
        assert!(surface.requested_contains("project.context"));
        let mut restored = CumulativeModelToolSurface::restore_for_fresh_turn(
            &catalog, surface.scope.clone(), &focus, &surface.state()).unwrap();
        restored.bind_guidance_compaction(None);
        assert!(restored.requested_contains("project.search"));
        restored.bind_guidance_compaction(Some(100));
        assert!(!restored.requested_contains("project.search"));
        assert!(restored.requested_contains("file.write"));
        load(&mut restored, "project.search");
        restored.bind_guidance_compaction(Some(100));
        assert!(restored.requested_contains("project.search"));
        restored.bind_guidance_compaction(Some(101));
        assert!(!restored.requested_contains("project.search"));
        assert!(restored.loaded_slot_status().is_none());
        // Guidance is public as catalog.explore; legacy load is not advertised.
        let definition=restored.single_definition(&ToolName::parse("catalog.explore").unwrap()).unwrap();
        assert_eq!(definition.name,"catalog.explore");
        assert!(definition.input_schema["properties"].get("replace").is_none());
        assert!(restored.single_definition(&ToolName::parse("catalog.load").unwrap()).is_none());
        let before = restored.state();
        let rejected = restored.propose(&ToolCallProposal {call_id: MessageId::new(),
            name: "catalog.explore".into(), arguments: json!({"names":["project.search","missing.operation"]})}).unwrap();
        let CumulativeToolProposalDisposition::ControllerResult { result } = rejected else {panic!("help executed action")};
        assert_eq!(result["status"], "failed");
        assert_eq!(before.requested_tool_schemas, restored.state().requested_tool_schemas);
        let batch = restored.propose(&ToolCallProposal {call_id: MessageId::new(),
            name: "catalog.explore".into(), arguments: json!({"names":["project.search","project.context"]})}).unwrap();
        let CumulativeToolProposalDisposition::ControllerResult { result } = batch else {panic!("help executed action")};
        assert_eq!(result["status"], "passed");
        assert!(restored.requested_contains("project.search"));
        assert!(restored.requested_contains("project.context"));
        let common = |s: &CumulativeModelToolSurface| s.single_selected_tools().into_iter()
            .filter(|n| super::super::permanent::PERMANENT.contains(&n.as_str())).collect::<Vec<_>>();
        let initial_order = common(&restored);
        load(&mut restored, "file.read");
        assert_eq!(initial_order, common(&restored));

        // Closing the last browser must not delete or hide learned guidance.
        // Only execution availability changes before the next compaction epoch.
        restored.bind_resource_availability(resource_fixture(true));
        load(&mut restored, "browser.action");
        assert!(restored.selected_tools().iter().any(|n|n.as_str()=="browser.action"));
        let before_close=restored.selected_tools();
        restored.bind_resource_availability(resource_fixture(false));
        assert_eq!(restored.selected_tools(),before_close);
        assert!(restored.single_definition(&ToolName::parse("browser.action").unwrap()).is_none());
        let call=ToolCallProposal {call_id:MessageId::new(),name:"browser.action".into(),arguments:json!({"browser_session_id":"b1","command":{"kind":"observe"}})};
        assert!(matches!(restored.propose(&call).unwrap(),CumulativeToolProposalDisposition::ControllerResult{result} if result["status"]=="failed"));
        assert!(restored.state().requested_tool_schemas.as_ref().unwrap().active.iter().any(|n|n.as_str()=="browser.action"));
        let mut reopened = CumulativeModelToolSurface::restore_for_fresh_turn(
            &catalog, restored.scope.clone(), &focus, &restored.state()).unwrap();
        reopened.bind_resource_availability(resource_fixture(true));
        assert!(reopened.selected_tools().iter().any(|n|n.as_str()=="browser.action"));
        reopened.bind_guidance_compaction(Some(102));
        assert!(!reopened.requested_contains("browser.action"));

    }

    #[test]
    fn loaded_guidance_promised_next_request_survives_same_boundary_compaction() {
        let (catalog,mut s,focus)=fixture();
        let p=s.requested_tool_schemas.as_mut().unwrap();
        p.permanent_guidance=true;p.direct_name_loading=true;
        let names=["project.search","project.context","terminal.session"];
        for name in names {
            let call=ToolCallProposal{call_id:MessageId::new(),name:super::super::permanent::EXPLORE_TOOL.into(),arguments:json!({"name":name})};
            assert!(matches!(s.propose(&call).unwrap(),CumulativeToolProposalDisposition::ControllerResult{result} if result["status"]=="passed"));
        }
        let promised=[ToolName::parse("project.search").unwrap(),ToolName::parse("project.context").unwrap(),ToolName::parse("unknown.not-loaded").unwrap()];
        s.bind_guidance_compaction_preserving(Some(90),&promised);
        assert!(s.requested_contains("project.search"));assert!(s.requested_contains("project.context"));
        assert!(!s.requested_contains("terminal.session"));assert!(!s.requested_contains("unknown.not-loaded"));
        let mut restored=CumulativeModelToolSurface::restore_for_fresh_turn(&catalog,s.scope.clone(),&focus,&s.state()).unwrap();
        restored.bind_guidance_compaction(Some(90));
        assert!(restored.requested_contains("project.search"));
        restored.bind_guidance_compaction(Some(120));
        assert!(!restored.requested_contains("project.search"));
        assert!(restored.requested_contains("file.read"));
    }

    #[test]
    fn research_operation_help_is_additive_durable_and_compaction_scoped() {
        let (catalog,mut surface,focus)=fixture();
        surface.requested_tool_schemas.as_mut().unwrap().permanent_guidance=true;
        let common=surface.selected_tools();
        assert!(common.iter().any(|n|n.as_str()=="research.select"));
        assert!(!common.iter().any(|n|n.as_str()=="research.notes"));
        let explore=|s:&mut CumulativeModelToolSurface,arguments|s.propose(&ToolCallProposal {call_id:MessageId::new(),name:"catalog.explore".into(),arguments}).unwrap();
        let before=surface.state();
        assert!(matches!(explore(&mut surface,json!({"name":"research.select","operations":["unknown"]})),CumulativeToolProposalDisposition::ControllerResult{result} if result["status"]=="failed"));
        assert_eq!(surface.state(),before);
        for op in ["search_youtube","open_youtube"] {
            assert!(matches!(explore(&mut surface,json!({"name":"research.select","operations":[op]})),CumulativeToolProposalDisposition::ControllerResult{result} if result["status"]=="passed"));
        }
        assert_eq!(surface.research_guidance_operations(),vec!["search_youtube","open_youtube"]);
        let mut restored=CumulativeModelToolSurface::restore_for_fresh_turn(&catalog,surface.scope.clone(),&focus,&surface.state()).unwrap();
        assert_eq!(restored.research_guidance_operations(),surface.research_guidance_operations());
        let promised=[ToolName::parse("research.select").unwrap()];
        restored.bind_guidance_compaction_preserving(Some(90),&promised);
        assert_eq!(restored.research_guidance_operations().len(),2);
        restored.bind_guidance_compaction(Some(91));
        assert!(restored.research_guidance_operations().is_empty());
        assert!(restored.selected_tools().iter().any(|n|n.as_str()=="research.select"));
        for tool in common {assert!(restored.selected_tools().contains(&tool),"lost {tool}");}
    }

    #[test]
    fn permanent_goal_guidance_tracks_lifecycle_without_losing_execution_tools() {
        let (catalog, mut surface, focus) = fixture();
        let pending = surface.requested_tool_schemas.as_mut().unwrap();
        pending.permanent_guidance = true;
        pending.direct_goal_controls = true;
        // A retained guide from before goal creation must not defeat fresh state.
        pending.active.push(ToolName::parse("goal.create").unwrap());
        for state in [None, Some(crate::cumulative_goal_control::GoalState::Working),
                      Some(crate::cumulative_goal_control::GoalState::Paused),
                      Some(crate::cumulative_goal_control::GoalState::Completed)] {
            surface.bind_goal_availability(state);
            let names = surface.single_selected_tools();
            for raw in crate::cumulative_goal_control::GOAL_TOOLS {
                let expected = crate::cumulative_goal_control::GoalToolAvailability { state }.allows(raw);
                assert_eq!(names.iter().any(|n| n.as_str() == raw), expected, "{raw} {state:?}");
            }
            for raw in ["file.read", "file.write", "process.run", "research.select"] {
                assert!(names.iter().any(|n| n.as_str() == raw), "lost {raw}");
            }
            let saved = surface.state();
            surface = CumulativeModelToolSurface::restore_for_fresh_turn(
                &catalog, surface.scope.clone(), &focus, &saved,
            ).unwrap();
            assert_eq!(surface.single_selected_tools(), names);
        }
    }

    #[test]
    fn permanent_inventory_retains_guides_after_success_and_resource_changes() {
        let (catalog,mut surface,focus)=fixture();
        let p=surface.requested_tool_schemas.as_mut().unwrap();
        p.permanent_guidance=true;p.direct_name_loading=true;p.direct_goal_controls=true;p.direct_plan_read=true;
        surface.bind_resource_availability(resource_fixture(true));
        let inventory=catalog.catalog().registrations().into_iter().map(|r|r.descriptor.name.clone()).collect::<Vec<_>>();
        let mut audited=Vec::new();
        for name in inventory {
            let visible=surface.guidance_definition(&name).is_some();
            if visible && !name.as_str().starts_with("catalog.") {
                let call=ToolCallProposal{call_id:MessageId::new(),name:super::super::permanent::EXPLORE_TOOL.into(),arguments:json!({"name":name})};
                assert!(matches!(surface.propose(&call).unwrap(),CumulativeToolProposalDisposition::ControllerResult{result} if result["status"]=="passed"),"{name}");
            }
            audited.push(json!({"name":name,"guide_allowed":visible}));
        }
        let before=surface.selected_tools();
        let guides=|s:&CumulativeModelToolSurface|s.selected_tools().iter().map(|n|s.guidance_definition(n).unwrap()).collect::<Vec<_>>();
        let definitions=guides(&surface);
        for name in &before {surface.finish_requested_tool(name.as_str());}
        assert_eq!(guides(&surface),definitions);
        surface.bind_resource_availability(resource_fixture(false));
        assert_eq!(guides(&surface),definitions);
        let reopened=CumulativeModelToolSurface::restore_for_fresh_turn(&catalog,surface.scope.clone(),&focus,&surface.state()).unwrap();
        assert_eq!(guides(&reopened),definitions);
        if let Some(path)=std::env::var_os("LOCAL_AI_GUIDANCE_INVENTORY_EXPORT") {
            std::fs::write(path,serde_json::to_vec_pretty(&json!({"inventory":audited,"all_allowed_guides_retained_after_success":true,"all_allowed_guides_retained_after_resource_changes_and_restore":true,"legacy_hidden_entries_not_reintroduced":true,"guidance_count":before.len(),"definitions":definitions})).unwrap()).unwrap();
        }
    }

    #[test]
    fn absent_browser_reports_prerequisite_for_load_and_direct_call_without_slot_mutation() {
        let (_, mut s, _) = three_slot_fixture();
        let p = s.requested_tool_schemas.as_mut().unwrap();
        p.direct_name_loading = true; p.automatic_lru = true;
        p.auto_load_on_miss = true; p.auto_execute_on_load = true;
        let mut resources = local_ai_core::tool_owned_state::ToolResourceAvailability::default();
        resources.unavailable_tools.insert("browser.action".into(), "Start a managed browser session first.".into());
        s.bind_resource_availability(resources);
        let before = s.state();
        for call in [
            ToolCallProposal {call_id:MessageId::new(), name:CATALOG_LOAD_TOOL.into(), arguments:json!({"name":"browser.action"})},
            ToolCallProposal {call_id:MessageId::new(), name:"browser.action".into(), arguments:json!({"browser_session_id":"b2","command":{"kind":"navigate","url":"https://example.com/"}})},
        ] {
            let CumulativeToolProposalDisposition::ControllerResult {result} = s.propose(&call).unwrap() else {panic!("absent browser executed")};
            assert_eq!(result["error_code"], "tool_prerequisite_unavailable");
            assert_eq!(result["execution_state"], "not_executed");
            assert_eq!(result["available"],false);
            assert_eq!(result["session_ids"],json!([]));
            assert!(result["instruction"].as_str().unwrap().contains("browser.session.start({})"));
            assert_eq!(s.state(), before);
        }
    }

    #[test]
    fn browser_load_lists_live_short_handles_and_stale_target_is_not_substituted() {
        let (_,mut s,_) = three_slot_fixture();
        let p = s.requested_tool_schemas.as_mut().unwrap();
        p.direct_name_loading=true;p.automatic_lru=true;p.auto_load_on_miss=true;p.auto_execute_on_load=true;
        let mut resources = local_ai_core::tool_owned_state::ToolResourceAvailability::default();
        let id=MessageId::new().to_string();
        resources.allowed_targets.entry("browser.action".into()).or_default().insert("browser_session_id".into(),vec![id.clone()]);
        resources.short_handles.insert("b3".into(),id.clone());
        s.bind_resource_availability(resources);
        let loaded=slot_load(&mut s,json!({"name":"browser.action"}));
        assert_eq!(loaded["status"],"passed");
        assert_eq!(loaded["resources"]["browser.action"],json!({"available":true,"session_ids":["b3"]}));
        let before=s.state();
        let call=ToolCallProposal {call_id:MessageId::new(),name:"browser.action".into(),arguments:json!({"browser_session_id":"b2","command":{"kind":"observe"}})};
        let CumulativeToolProposalDisposition::ControllerResult{result}=s.propose(&call).unwrap() else{panic!("stale browser executed")};
        assert_eq!(result["error_code"],"browser_session_unavailable");
        assert_eq!(result["available"],true);assert_eq!(result["session_ids"],json!(["b3"]));
        assert_eq!(s.state(),before);
        let mut valid=call;valid.arguments["browser_session_id"]=json!("b3");
        assert!(matches!(s.propose(&valid).unwrap(),CumulativeToolProposalDisposition::ActionProposal{..}));
        valid.arguments["browser_session_id"]=json!(id);
        assert!(matches!(s.propose(&valid).unwrap(),CumulativeToolProposalDisposition::ActionProposal{..}));
    }

    #[test]
    fn optional_schema_inspection_preserves_direct_execution_and_restarts() {
        let (catalog,mut s,focus)=three_slot_fixture();
        let p=s.requested_tool_schemas.as_mut().unwrap();p.direct_name_loading=true;p.automatic_lru=true;p.auto_load_on_miss=true;p.auto_execute_on_load=true;
        assert!(!s.selected_tools().iter().any(|n|n.as_str()==CATALOG_LOAD_TOOL));
        s.requested_tool_schemas.as_mut().unwrap().optional_schema_loading=true;
        assert!(s.selected_tools().iter().any(|n|n.as_str()==CATALOG_LOAD_TOOL));
        let load=slot_load(&mut s,json!({"name":"file.read"}));assert_eq!(load["status"],"passed");assert!(s.requested_contains("file.read"));
        let state=s.state();s=CumulativeModelToolSurface::restore(&catalog,state.scope.clone(),&focus,&state).unwrap();assert!(s.optional_schema_loading());assert_eq!(s.state(),state);
        let call=ToolCallProposal{call_id:MessageId::new(),name:"file.read".into(),arguments:json!({"path":"main.py"})};
        assert!(matches!(s.propose(&call).unwrap(),CumulativeToolProposalDisposition::ActionProposal{..}));
        let unloaded=ToolCallProposal{call_id:MessageId::new(),name:"process.run".into(),arguments:json!({"command":"true","working_directory":".","timeout_ms":1000})};
        assert!(matches!(s.propose(&unloaded).unwrap(),CumulativeToolProposalDisposition::ActionProposal{..}));
        assert!(s.auto_execute_on_load());
    }

    #[test]
    fn retired_automatic_search_cannot_change_the_surface() {
        let (_, mut surface, _) = three_slot_fixture();
        let before = surface.state();
        let call = ToolCallProposal {
            call_id: MessageId::new(),
            name: "catalog.auto_search".into(),
            arguments: json!({"query":"read a project file"}),
        };
        let CumulativeToolProposalDisposition::ControllerResult { result } =
            surface.propose(&call).unwrap()
        else {
            panic!("a retired tool cannot propose an action");
        };
        assert_eq!(result["error_code"], "tool_retired");
        assert_eq!(result["execution_state"], "not_executed");
        assert_eq!(surface.state(), before);
    }

    #[test]
    fn pending_restore_preserves_owner_legacy_tool_admission() {
        use local_ai_tools::QualificationToolRuntime;
        let (catalog, surface, focus) = three_slot_fixture();
        let state = surface.state();
        let restored = CumulativeModelToolSurface::restore(&catalog, state.scope.clone(), &focus, &state).unwrap();
        for raw in ["file.list", "file.edit", "file.read", "file.write", "process.run"] {
            let name=ToolName::parse(raw).unwrap();
            assert_eq!(restored.environment.runtime().model_tool_admitted(&name),surface.environment.runtime().model_tool_admitted(&name),"{raw}");
        }
        assert!(!restored.environment.runtime().model_tool_admitted(&ToolName::parse("file.list").unwrap()));
        assert_eq!(restored.state(),state);
    }

    #[test]
    fn pending_replay_restores_disabled_recommendation_without_changing_snapshot() {
        let (catalog, mut surface, focus) = three_slot_fixture();
        surface.bind_automatic_recommendation_limit(0).unwrap();
        let selected = surface.selected_tools();
        let state = surface.state();
        let mut restored = CumulativeModelToolSurface::restore(&catalog, state.scope.clone(), &focus, &state).unwrap();
        assert_ne!(restored.selected_tools(), selected); // legacy default reintroduces auto-search
        restored.restore_pending_recommendation_visibility(&selected);
        assert_eq!(restored.selected_tools(), selected);
        assert_eq!(restored.historical_tool_names(), surface.historical_tool_names());
        assert_eq!(restored.state(), state);
        let (catalog, surface, focus) = three_slot_fixture();
        let selected = surface.selected_tools();
        let mut restored = CumulativeModelToolSurface::restore(&catalog, surface.state().scope, &focus, &surface.state()).unwrap();
        restored.restore_pending_recommendation_visibility(&selected);
        assert_eq!(restored.selected_tools(), selected);
    }

    #[test]
    fn direct_auto_execution_preserves_exact_calls_lru_and_restart_for_one_and_three_slots() {
        for capacity in [1, 3] {
            let (catalog, mut s, focus) = three_slot_fixture();
            assert!(s.selected_tools().iter().any(|n|n.as_str()==CATALOG_LOAD_TOOL));
            let p = s.requested_tool_schemas.as_mut().unwrap();
            p.slot_capacity = Some(capacity);
            p.slots = vec![None; capacity];
            p.automatic_lru = true;
            p.auto_load_on_miss = true;
            p.auto_execute_on_load = true;
            assert!(!s.selected_tools().iter().any(|n| n.as_str()==CATALOG_LOAD_TOOL));
            assert!(!s.single_selected_tools().iter().any(|n| n.as_str()==CATALOG_LOAD_TOOL));
            let mut transitions = 0;
            for raw in ["file.read", "file.write", "process.run", "file.read", "file.patch", "file.write"] {
                let was_loaded = s.requested_contains(raw);
                let call = ToolCallProposal { call_id: MessageId::new(), name: raw.into(),
                    arguments: json!({"diagnostic_payload":"must reach normal validation unchanged"}) };
                let CumulativeToolProposalDisposition::ActionProposal { proposal } = s.propose(&call).unwrap()
                    else { panic!("Direct call introduced a retry: {raw}") };
                assert_eq!(proposal.call_id, call.call_id);
                assert_eq!(proposal.arguments, call.arguments);
                assert_eq!(proposal.name.as_str(), raw);
                if !was_loaded {
                    transitions += 1;
                    let status = s.loaded_slot_status().unwrap();
                    assert_eq!(status["last_automatic_load"]["call_id"], json!(call.call_id));
                    assert_eq!(status["last_automatic_load"]["tool"], raw);
                    assert!(status["loaded"].as_array().unwrap().len() <= capacity);
                }
                s.record_settled_tool_outcome(raw, true).unwrap();
                let state = s.state();
                let scope = state.scope.clone();
                s = CumulativeModelToolSurface::restore(&catalog, scope, &focus, &state).unwrap();
                assert!(s.auto_execute_on_load());
                assert!(!s.selected_tools().iter().any(|n| n.as_str()==CATALOG_LOAD_TOOL));
                let status=s.loaded_slot_status().unwrap();
                assert!(status["loaded"].as_array().unwrap().iter().any(|n|n==raw));
                assert!(!status["replacement"].as_str().unwrap().contains("catalog.load"));
                assert_eq!(catalog.receipt().tool_count, 50);
            }
            assert!(transitions >= 4);
        }
    }

    #[test]
    fn direct_auto_execution_cannot_select_unavailable_tools_or_forge_success() {
        let (_, mut s, _) = three_slot_fixture();
        let p = s.requested_tool_schemas.as_mut().unwrap();
        p.automatic_lru = true; p.auto_load_on_miss = true; p.auto_execute_on_load = true;
        s.bind_resource_availability(resource_fixture(false));
        for raw in ["unknown.tool", "browser.click", "plan.set", "file.list"] {
            let before = s.state();
            let call = ToolCallProposal { call_id: MessageId::new(), name: raw.into(), arguments: json!({}) };
            assert!(matches!(s.propose(&call).unwrap(), CumulativeToolProposalDisposition::ControllerResult { .. }), "{raw} bypassed unavailable-resource handling");
            assert_eq!(s.state(), before);
        }
        // A malformed execution payload loads guidance but is not coerced,
        // executed or represented as a successful action by the surface.
        let call = ToolCallProposal { call_id: MessageId::new(), name: "file.read".into(), arguments: json!({"bogus":true}) };
        let CumulativeToolProposalDisposition::ActionProposal { proposal } = s.propose(&call).unwrap()
            else { panic!("payload was hidden behind another loading turn") };
        let definition = s.single_definition(&proposal.name).unwrap();
        let validator = local_ai_core::ToolSchemaValidator::compile(&definition.input_schema,
            local_ai_core::ToolSchemaLimits::default()).unwrap();
        assert!(validator.validate(&proposal.arguments).is_err());
        assert!(s.loaded_slot_status().unwrap()["last_automatic_load"]["meaning"].as_str().unwrap().contains("consult the action result"));
    }

    #[test]
    fn auto_load_miss_is_load_only_reports_lru_and_survives_restart() {
        let (catalog,mut surface,focus)=three_slot_fixture();
        {let p=surface.requested_tool_schemas.as_mut().unwrap();p.automatic_lru=true;p.auto_load_on_miss=true;}
        slot_load(&mut surface,json!({"names":["file.write","process.run","file.patch"]}));
        surface.record_settled_tool_outcome("file.write",true).unwrap();
        let call=ToolCallProposal{call_id:MessageId::new(),name:"file.read".into(),arguments:json!({"path":"missing.py","start_line":"88","end_line":"175"})};
        let CumulativeToolProposalDisposition::ControllerResult{result}=surface.propose(&call).unwrap() else {panic!("unloaded call executed")};
        assert_eq!(result["status"],"retry_required");assert_eq!(result["execution_state"],"not_executed");
        assert_eq!(result["requested_tool"],"file.read");assert_eq!(result["replaced"],json!([{"old":"process.run","new":"file.read"}]));
        assert_eq!(result["loaded_tool_slots"]["loaded"],json!(["file.write","file.read","file.patch"]));
        assert!(result["instruction"].as_str().unwrap().contains("do not call catalog.load again"));
        let restored=CumulativeModelToolSurface::restore(&catalog,surface.scope.clone(),&focus,&surface.state()).unwrap();
        assert_eq!(restored.state(),surface.state());assert!(restored.requested_contains("file.read"));
        assert!(restored.requested_tool_schemas.as_ref().unwrap().auto_load_on_miss);
        // Loading must not normalize the old string-valued line arguments.
        assert!(call.arguments["start_line"].is_string());
        let mut restored=restored;
        let retry=ToolCallProposal{call_id:MessageId::new(),name:"file.read".into(),arguments:json!({"path":"missing.py","start_line":88,"end_line":175})};
        assert!(!matches!(restored.propose(&retry).unwrap(),CumulativeToolProposalDisposition::ControllerResult{ref result} if result["reason"]=="tool_loaded_for_retry"));
    }

    #[test]
    fn auto_load_miss_does_not_load_unknown_retired_controls_or_missing_resources() {
        let (_,mut surface,_)=three_slot_fixture();
        {let p=surface.requested_tool_schemas.as_mut().unwrap();p.automatic_lru=true;p.auto_load_on_miss=true;}
        surface.bind_resource_availability(resource_fixture(false));
        for name in ["unknown.fake","file.list","browser.action","plan.advance"] {
            let before=surface.state();
            let call=ToolCallProposal{call_id:MessageId::new(),name:name.into(),arguments:json!({})};
            let CumulativeToolProposalDisposition::ControllerResult{result}=surface.propose(&call).unwrap() else {panic!("unavailable tool executed")};
            assert_eq!(result["error_code"],if name=="browser.action" {"tool_prerequisite_unavailable"} else {"tool_schema_not_loaded"},"{name}: {result}");
            assert_eq!(surface.state(),before,"{name} changed selection");
        }
        surface.requested_tool_schemas.as_mut().unwrap().auto_load_on_miss=false;
        let before=surface.state();
        let call=ToolCallProposal{call_id:MessageId::new(),name:"file.read".into(),arguments:json!({})};
        let CumulativeToolProposalDisposition::ControllerResult{result}=surface.propose(&call).unwrap() else {panic!("historical miss executed")};
        assert_eq!(result["error_code"],"tool_schema_not_loaded");assert_eq!(surface.state(),before);
    }

    #[test]
    fn names_only_load_schema_and_feedback_keep_legacy_selectors_executable() {
        let (_,mut s,_)=three_slot_fixture();s.requested_tool_schemas.as_mut().unwrap().automatic_lru=true;
        let d=s.single_definition(&ToolName::parse("catalog.load").unwrap()).unwrap();
        let validator=local_ai_core::ToolSchemaValidator::compile(&d.input_schema,local_ai_core::ToolSchemaLimits::default()).unwrap();
        assert!(validator.validate(&json!({"name":"file.read","replace":["file.write"]})).is_ok());
        assert!(validator.validate(&json!({"name":"file.read","replace":[2]})).is_err());
        slot_load(&mut s,json!({"names":["file.read","file.write","process.run"]}));
        let status=s.loaded_slot_status().unwrap();assert!(status.get("slots").is_none());
        assert_eq!(status["loaded"],json!(["file.read","file.write","process.run"]));
        let r=slot_load(&mut s,json!({"name":"project.search"}));assert_eq!(r["replaced"],json!([{"old":"file.read","new":"project.search"}]));assert!(r["evicted"][0].get("slot").is_none());
        // Retained numeric payloads continue to execute through the backend.
        assert_eq!(slot_load(&mut s,json!({"name":"file.read","replace":[1]}))["status"],"passed");
    }

    #[test]
    fn lru_replacement_respects_actual_use_batches_restart_and_atomic_failure() {
        let (catalog,mut s,focus)=three_slot_fixture();
        s.requested_tool_schemas.as_mut().unwrap().automatic_lru=true;
        assert_eq!(slot_load(&mut s,json!({"names":["file.read","file.write","process.run"]}))["status"],"passed");
        s.record_settled_tool_outcome("file.read",true).unwrap();
        // Merely reloading a name must not turn an unused tool into a hot one.
        let before=s.requested_tool_schemas.clone();slot_load(&mut s,json!({"name":"file.write"}));assert_eq!(s.requested_tool_schemas,before);
        let state=s.state();s=CumulativeModelToolSurface::restore(&catalog,s.scope.clone(),&focus,&state).unwrap();
        let result=slot_load(&mut s,json!({"name":"project.search"}));assert_eq!(result["status"],"passed");
        assert_eq!(result["evicted"][0]["tool"],"file.write");assert!(s.requested_contains("file.read"));
        let unchanged=s.state();assert_eq!(slot_load(&mut s,json!({"names":["file.write","unknown.fake"]}))["status"],"failed");assert_eq!(s.state(),unchanged);
        // All requested tools, including one already resident, survive a batch.
        assert_eq!(slot_load(&mut s,json!({"names":["file.read","file.write","file.patch"]}))["status"],"passed");
        for name in ["file.read","file.write","file.patch"] {assert!(s.requested_contains(name));}
        // Explicit guarded replacement remains available and stale IDs stay atomic.
        let state=s.state();assert_eq!(slot_load(&mut s,json!({"name":"process.run","replace":[{"slot":1,"name":"unknown.fake"}]}))["status"],"failed");assert_eq!(s.state(),state);
        let slot=s.requested_tool_schemas.as_ref().unwrap().slots.iter().position(|v|v.as_ref().is_some_and(|n|n.as_str()=="file.patch")).unwrap();
        assert_eq!(slot_load(&mut s,json!({"name":"process.run","replace":[{"slot":slot+1,"name":"file.patch"}]}))["status"],"passed");
        let state=s.state();let restored=CumulativeModelToolSurface::restore(&catalog,s.scope.clone(),&focus,&state).unwrap();assert_eq!(restored.state(),state);
    }

    #[test]
    fn lru_and_original_keep_the_same_selective_unloading_and_resource_metadata() {
        for lru in [false,true] {
            let (_,mut s,_)=three_slot_fixture();let p=s.requested_tool_schemas.as_mut().unwrap();p.automatic_lru=lru;p.success_unload_policy=Some(SuccessUnloadPolicy::Selective);
            assert_eq!(slot_load(&mut s,json!({"names":["file.read","project.map","artifact.download"]}))["status"],"passed");
            s.record_settled_tool_outcome("project.map",false).unwrap();assert!(s.requested_contains("project.map"));
            s.record_settled_tool_outcome("project.map",true).unwrap();assert!(!s.requested_contains("project.map"));
            assert!(s.requested_contains("file.read"));
            s.finish_requested_tool("artifact.download");assert!(!s.requested_contains("artifact.download"));
            assert_eq!(slot_load(&mut s,json!({"names":["file.write","process.run"]}))["status"],"passed");
            s.draft_append_ready=Some(true);s.record_settled_tool_outcome("file.write",true).unwrap();assert!(s.requested_contains("file.write"));
            let resources=s.resource_availability.clone();let draft=s.draft_append_ready;
            let args=if lru {json!({"name":"project.search"})} else {json!({"name":"project.search","replace":["file.read"]})};
            assert_eq!(slot_load(&mut s,args)["status"],"passed");assert_eq!(s.resource_availability,resources);assert_eq!(s.draft_append_ready,draft);
        }
    }

    #[test]
    fn lru_original_comparison_on_matched_full_catalog_traces() {
        use std::time::Instant;
        let start=Instant::now();let mut totals=Vec::new();
        for lru in [false,true] {
            let (catalog,mut s,focus)=three_slot_fixture();s.requested_tool_schemas.as_mut().unwrap().automatic_lru=lru;
            let names=["file.read","file.write","process.run","project.search","file.patch"];
            let mut oracle:Vec<String>=Vec::new();let mut seed=0x12345678u64;let mut misses=0;let mut initial_failures=0;let mut corrected_loads=0;let mut uses=0;
            for i in 0..500 {
                seed=seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                let name=names[((seed>>32)as usize)%names.len()];
                if !s.requested_contains(name) {
                    misses+=1;
                    let result=slot_load(&mut s,json!({"name":name}));
                    if result["status"]!="passed" {
                        initial_failures+=1;assert!(!lru);
                        let old=oracle.first().unwrap().clone();assert_eq!(slot_load(&mut s,json!({"name":name,"replace":[old]}))["status"],"passed");corrected_loads+=1;
                    }
                    if oracle.len()==3 {oracle.remove(0);}
                    oracle.push(name.into());
                }
                // Real settled-tool hook; alternating success/failure tests recency of retries.
                s.record_settled_tool_outcome(name,i%7!=0).unwrap();uses+=1;
                oracle.retain(|n|n!=name);oracle.push(name.into());
                let actual=s.requested_tool_schemas.as_ref().unwrap().slots.iter().flatten().map(|n|n.as_str().to_owned()).collect::<std::collections::BTreeSet<_>>();
                assert_eq!(actual,oracle.iter().cloned().collect());
                if i%17==0 {let state=s.state();s=CumulativeModelToolSurface::restore(&catalog,s.scope.clone(),&focus,&state).unwrap();assert_eq!(s.state(),state);}
            }
            totals.push(json!({"automatic_lru":lru,"tool_uses":uses,"misses":misses,"initial_load_failures":initial_failures,"correction_loads":corrected_loads,"load_requests":misses+corrected_loads}));
        }
        println!("LRU_COMPARISON={}",json!({"scope":"CPU protocol replay through complete catalog and real slot/settlement/restart code; no model inference or project operations","trace_steps_per_arm":500,"elapsed_ms":start.elapsed().as_millis(),"arms":totals}));
        assert_eq!(totals[0]["misses"],totals[1]["misses"]);assert_eq!(totals[1]["initial_load_failures"],0);assert!(totals[0]["initial_load_failures"].as_u64().unwrap()>0);
    }

    #[test]
    fn browser_recovery_uses_lru_when_all_execution_slots_are_occupied() {
        for capacity in [1, 3] {
            let (catalog, mut surface, focus) = three_slot_fixture();
            let pending = surface.requested_tool_schemas.as_mut().unwrap();
            pending.slot_capacity = Some(capacity);
            pending.slots = vec![None; capacity];
            pending.automatic_lru = true;
            let names = if capacity == 1 {json!(["file.read"])} else {json!(["process.run", "file.patch", "file.read"])};
            assert_eq!(slot_load(&mut surface, json!({"names":names}))["status"], "passed");
            let pending = surface.requested_tool_schemas.as_mut().unwrap();
            pending.auto_load_on_miss = true;
            pending.auto_execute_on_load = true;
            surface.record_settled_tool_outcome("file.read", true).unwrap();
            let mut resources = resource_fixture(true);
            resources.recovery_tools = vec!["browser.action".into(), "browser.session.close".into()];
            surface.bind_resource_availability(resources.clone());
            surface.load_resource_recovery_tools().unwrap();
            let status = surface.loaded_slot_status().unwrap();
            assert!(status["loaded"].as_array().unwrap().len() <= capacity);
            assert!(surface.requested_contains("browser.session.close"));
            assert_eq!(status["last_automatic_load"]["reason"], "platform_schema_recovery");
            assert!(!status["last_automatic_load"]["replaced"].as_array().unwrap().is_empty());
            if capacity == 3 {
                assert!(surface.requested_contains("browser.action"));
                let before = surface.state();
                surface.load_resource_recovery_tools().unwrap();
                assert_eq!(surface.state(), before);
            }
            let state = surface.state();
            let mut restored = CumulativeModelToolSurface::restore(&catalog, surface.scope.clone(), &focus, &state).unwrap();
            restored.bind_resource_availability(resources);
            restored.load_resource_recovery_tools().unwrap();
            assert!(restored.requested_contains("browser.session.close"));
        }
    }

    fn three_slot_fixture()->(super::super::CumulativeToolCatalog,CumulativeModelToolSurface,PlanToolFocus){
        let (catalog,mut surface,focus)=fixture();let p=surface.requested_tool_schemas.as_mut().unwrap();p.direct_name_loading=true;p.retain_until_replaced=true;p.slot_capacity=Some(3);p.slots=vec![None;3];(catalog,surface,focus)
    }
    fn slot_load(surface:&mut CumulativeModelToolSurface,args:serde_json::Value)->serde_json::Value{
        let result=surface.propose(&ToolCallProposal {call_id:MessageId::new(),name:CATALOG_LOAD_TOOL.into(),arguments:args}).unwrap();
        let CumulativeToolProposalDisposition::ControllerResult{result}=result else{panic!("load executed work")};result
    }
    #[test]
    fn success_unload_comparison_preserves_retry_staging_controls_and_restart() {
        for policy in [None,Some(SuccessUnloadPolicy::Selective),Some(SuccessUnloadPolicy::All)] {
            let (catalog,mut surface,focus)=three_slot_fixture();
            surface.requested_tool_schemas.as_mut().unwrap().success_unload_policy=policy;
            assert_eq!(slot_load(&mut surface,json!({"names":["project.map","file.read","file.write"]}))["status"],"passed");
            surface.record_settled_tool_outcome("project.map",false).unwrap();
            assert!(surface.requested_contains("project.map"));
            surface.record_settled_tool_outcome("project.map",true).unwrap();
            assert_eq!(surface.requested_contains("project.map"),policy.is_none());
            surface.record_settled_tool_outcome("file.read",true).unwrap();
            assert_eq!(surface.requested_contains("file.read"),policy!=Some(SuccessUnloadPolicy::All));
            surface.draft_append_ready=Some(true);
            surface.record_settled_tool_outcome("file.write",true).unwrap();
            assert!(surface.requested_contains("file.write"));
            let state=surface.state();
            let restored=CumulativeModelToolSurface::restore(&catalog,surface.scope.clone(),&focus,&state).unwrap();
            assert_eq!(restored.state(),state);
            assert_eq!(restored.loaded_slot_status(),surface.loaded_slot_status());
        }
    }

    #[test]
    fn direct_plan_read_retains_slots_schema_and_restart_without_changing_old_surfaces() {
        for single in [false,true] { for numbered in [false,true] {
            let (catalog,mut surface,focus)=three_slot_fixture();
            surface.upgrade_model_interface();
            if numbered {surface.state_version=super::super::NUMBERED_ARGUMENT_STATE_VERSION;}
            assert!(!surface.single_selected_tools().iter().any(|n|n.as_str()=="plan.read"));
            if single {
                surface.requested_tool_schemas=None;
                surface.single_tool_slot=Some(super::super::SingleToolSlot{direct_goal_controls:true,direct_plan_read:true,selected:Some(ToolName::parse("file.read").unwrap())});
            } else {
                surface.requested_tool_schemas.as_mut().unwrap().direct_plan_read=true;
                assert_eq!(slot_load(&mut surface,json!({"names":["file.read","file.write","process.run"]}))["status"],"passed");
                assert!(surface.requested_contains("plan.read"));
            }
            let slots=surface.loaded_slot_status();
            for ready in [false,true] {
                surface.synchronize_tactical_plan(ready,ready,false,false);
                let selected=surface.single_selected_tools();
                assert_eq!(selected.iter().filter(|n|n.as_str()=="plan.read").count(),1);
                assert!(selected.iter().any(|n|n.as_str()=="file.read"));
                let definition=surface.single_definition(&ToolName::parse("plan.read").unwrap()).unwrap();
                local_ai_core::ToolSchemaValidator::compile(&definition.input_schema,local_ai_core::ToolSchemaLimits::default()).unwrap().validate(&json!({})).unwrap();
                assert_eq!(surface.loaded_slot_status(),slots);
                let retained=surface.state();
                surface=CumulativeModelToolSurface::restore(&catalog,surface.scope.clone(),&focus,&retained).unwrap();
                assert_eq!(surface.single_selected_tools(),selected);
                assert_eq!(surface.loaded_slot_status(),slots);
            }
        }}
    }

    #[test]
    fn direct_goal_controls_single_mode_and_historical_state() {
        let (catalog,mut surface,focus)=fixture();
        surface.upgrade_model_interface();
        surface.bind_goal_availability(Some(crate::cumulative_goal_control::GoalState::Working));
        assert!(!surface.single_selected_tools().iter().any(|n|n.as_str()=="goal.finish"));
        let old=surface.state();
        let restored=CumulativeModelToolSurface::restore(&catalog,surface.scope.clone(),&focus,&old).unwrap();
        assert_eq!(restored.single_selected_tools(),surface.single_selected_tools());
        surface.requested_tool_schemas=None;
        surface.single_tool_slot=Some(super::super::SingleToolSlot {direct_goal_controls:true,direct_plan_read:false,selected:Some(ToolName::parse("file.read").unwrap())});
        let selected=surface.single_selected_tools();
        for raw in ["goal.finish","goal.pause","goal.resume_after","goal.status","file.read"] {assert!(selected.iter().any(|n|n.as_str()==raw));}
        let state=surface.state();
        let restored=CumulativeModelToolSurface::restore(&catalog,surface.scope.clone(),&focus,&state).unwrap();
        assert_eq!(restored.single_selected_tools(),selected);
    }

    #[test]
    fn direct_goal_controls_follow_state_without_consuming_slots_and_restore() {
        for numbered in [false, true] {
            let (catalog, mut surface, focus) = three_slot_fixture();
            surface.upgrade_model_interface();
            if numbered { surface.state_version=super::super::NUMBERED_ARGUMENT_STATE_VERSION; }
            surface.requested_tool_schemas.as_mut().unwrap().direct_goal_controls=true;
            assert_eq!(slot_load(&mut surface,json!({"names":["file.read","file.write","process.run"]}))["status"],"passed");
            let slots=surface.loaded_slot_status();
            for state in [None,Some(crate::cumulative_goal_control::GoalState::Working),Some(crate::cumulative_goal_control::GoalState::Paused),Some(crate::cumulative_goal_control::GoalState::Completed)] {
                surface.bind_goal_availability(state);
                let selected=surface.single_selected_tools();
                for raw in crate::cumulative_goal_control::GOAL_TOOLS {
                    let name=ToolName::parse(raw).unwrap();
                    let applicable=surface.single_definition(&name).is_some();
                    assert_eq!(selected.iter().filter(|n|**n==name).count(),usize::from(applicable),"{raw} {state:?}");
                }
                if state==Some(crate::cumulative_goal_control::GoalState::Working) {
                    assert!(surface.requested_contains("goal.finish"));
                    assert!(surface.requested_contains("goal.pause"));
                    let rejected=slot_load(&mut surface,json!({"name":"goal.finish","replace":["file.read"]}));
                    assert!(rejected["message"].as_str().unwrap().contains("occupy no execution slot"));
                }
                assert_eq!(surface.loaded_slot_status(),slots);
                let retained=surface.state();
                surface=CumulativeModelToolSurface::restore(&catalog,surface.scope.clone(),&focus,&retained).unwrap();
                assert_eq!(surface.loaded_slot_status(),slots);
                assert_eq!(surface.single_selected_tools(),selected);
            }
        }
    }

    #[test]
    fn three_slots_batch_replace_idempotence_and_restart(){
        let (catalog,mut surface,focus)=three_slot_fixture();let result=slot_load(&mut surface,json!({"names":["file.read","file.write","process.run"]}));assert_eq!(result["status"],"passed");
        let before=surface.state();assert_eq!(slot_load(&mut surface,json!({"name":"catalog.load"}))["status"],"passed");assert_eq!(surface.state().requested_tool_schemas,before.requested_tool_schemas);assert_eq!(slot_load(&mut surface,json!({"name":"file.read"}))["status"],"passed");assert_eq!(surface.state().requested_tool_schemas,before.requested_tool_schemas);
        assert_eq!(slot_load(&mut surface,json!({"name":"project.search"}))["status"],"failed");assert_eq!(surface.state().requested_tool_schemas,before.requested_tool_schemas);
        assert_eq!(slot_load(&mut surface,json!({"name":"project.search","replace":["file.write"]}))["status"],"passed");
        let slots=surface.requested_tool_schemas.as_ref().unwrap().slots.clone();assert_eq!(slots.iter().flatten().map(ToolName::as_str).collect::<Vec<_>>(),["file.read","project.search","process.run"]);
        let state=surface.state();let serialized=serde_json::to_vec(&state).unwrap();let state=serde_json::from_slice(&serialized).unwrap();let mut restored=CumulativeModelToolSurface::restore(&catalog,surface.scope.clone(),&focus,&state).unwrap();
        assert_eq!(restored.loaded_slot_status(),surface.loaded_slot_status());
        assert_eq!(slot_load(&mut restored,json!({"name":"file.write","replace":[{"slot":2,"name":"file.write"}]}))["status"],"failed");
        assert_eq!(slot_load(&mut restored,json!({"name":"file.write","replace":[{"slot":2,"name":"project.search"}]}))["status"],"passed");
        restored.finish_requested_tool("file.read");assert!(restored.selected_tools().iter().any(|n|n.as_str()=="file.read"));
    }
    #[test]
    fn three_slots_invalid_batch_is_atomic_and_one_shot_only_unloads_itself(){
        let (_,mut surface,_)=three_slot_fixture();assert_eq!(slot_load(&mut surface,json!({"names":["file.read","missing.tool"]}))["status"],"failed");assert!(surface.requested_tool_schemas.as_ref().unwrap().active.is_empty());
        assert_eq!(slot_load(&mut surface,json!({"names":["file.read","file.read"]}))["status"],"failed");
        assert_eq!(slot_load(&mut surface,json!({"names":["file.read","file.write","process.run"]}))["status"],"passed");
        let before=surface.state();assert_eq!(slot_load(&mut surface,json!({"names":["project.search","project.map"],"replace":[1,1]}))["status"],"failed");assert_eq!(surface.state().requested_tool_schemas,before.requested_tool_schemas);
        assert_eq!(slot_load(&mut surface,json!({"name":"artifact.download","replace":[2]}))["status"],"passed");
        surface.finish_requested_tool("artifact.download");let p=surface.requested_tool_schemas.as_ref().unwrap();assert!(p.slots[1].is_none());assert_eq!(p.slots[0].as_ref().unwrap().as_str(),"file.read");assert_eq!(p.slots[2].as_ref().unwrap().as_str(),"process.run");
    }
    #[test]
    fn three_slot_schema_supports_both_styles_and_stale_id_protection(){
        let def=super::super::slots::definition(3);
        if let Some(path)=std::env::var_os("LOCAL_AI_SLOT_SCHEMA_EXPORT") {
            let (catalog,_,_)=fixture();let source=catalog.catalog().tool_definition(catalog.receipt().catalog_revision,&ToolName::parse("file.write").unwrap()).unwrap();
            let tools=local_ai_core::tool_interface::with_thinking_metadata(&[source,def.clone()]).unwrap();
            let state=local_ai_core::tool_owned_state::OwnedToolState{workspace_revision:Sha256Digest::hash(b"slot-schema-export"),new_handle:local_ai_core::DraftId::new().to_string(),open_handles:vec![],open_write_ids:Some(vec![]),resources:None};
            let tools=local_ai_core::tool_owned_state::project(&tools,&state).unwrap();
            let numbered=local_ai_core::tool_numbered::project(&tools).unwrap();
            std::fs::write(path,serde_json::to_vec(&json!({"readable":tools,"numbered":numbered})).unwrap()).unwrap();
        }
        for tool in [def.clone(),local_ai_core::tool_numbered::project(&[def]).unwrap().remove(0)] {
            local_ai_core::ToolSchemaValidator::compile(&local_ai_core::tool_numbered::wire_schema(&tool.input_schema),local_ai_core::ToolSchemaLimits::default()).unwrap();
        }
        let (catalog,mut surface,focus)=three_slot_fixture();slot_load(&mut surface,json!({"names":["file.read","file.write"]}));let mut state=surface.state();state.requested_tool_schemas.as_mut().unwrap().slots[2]=Some(ToolName::parse("file.read").unwrap());assert!(CumulativeModelToolSurface::restore(&catalog,surface.scope.clone(),&focus,&state).is_err());
    }

    #[test]
    fn requested_eager_controls_do_not_duplicate_the_selected_schema_list() {
        let (_catalog, mut surface, _) = fixture();
        surface.requested_tool_schemas.as_mut().unwrap().active = vec![
            ToolName::parse(super::super::CATALOG_SEARCH_TOOL).unwrap(),
            ToolName::parse(super::super::CATALOG_AUTO_SEARCH_TOOL).unwrap(),
            ToolName::parse("file.read").unwrap(),
        ];
        let selected = surface.single_selected_tools();
        let unique = selected.iter().collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            selected.len(), unique.len(),
            "eager and requested controls must share one native schema"
        );
        assert!(selected.iter().any(|n| n.as_str() == "file.read"));
        assert_eq!(
            selected[0].as_str(), super::super::CATALOG_SEARCH_TOOL,
            "preserve original schema ordering"
        );
    }

    fn request(surface: &mut CumulativeModelToolSurface, name: &str) -> serde_json::Value {
        let outcome = surface
            .propose(&ToolCallProposal {
                call_id: MessageId::new(),
                name: "catalog.search".into(),
                arguments: json!({"query":name,"required_capabilities":[],"max_results":1}),
            })
            .unwrap();
        let CumulativeToolProposalDisposition::ControllerResult { result } = outcome else {
            panic!("discovery executed an action");
        };
        assert_eq!(result["status"], "passed");
        result
    }

    #[test]
    fn artifact_one_shot_preserves_retry_reload_restart_and_other_retention() {
        for artifact in ["artifact.download", "artifact.import"] {
            let (catalog, mut surface, focus) = fixture();
            surface.upgrade_model_interface();
            let pending = surface.requested_tool_schemas.as_mut().unwrap();
            pending.retain_until_replaced = true;
            pending.direct_name_loading = true;
            surface.bind_automatic_recommendation_limit(0).unwrap();
            surface.bind_resource_availability(resource_fixture(true));
            let core_controls = surface.single_selected_tools().into_iter()
                .filter(|n| matches!(n.as_str(), "catalog.load" | "skill" | "research.notes"))
                .collect::<Vec<_>>();
            assert!(core_controls.iter().any(|n| n.as_str()=="catalog.load"));
            let load = |surface: &mut CumulativeModelToolSurface, name: &str| {
                let outcome = surface.propose(&ToolCallProposal {
                    call_id: MessageId::new(), name: CATALOG_LOAD_TOOL.into(),
                    arguments: json!({"name":name}),
                }).unwrap();
                let CumulativeToolProposalDisposition::ControllerResult { result } = outcome else {
                    panic!("loading executed a project action");
                };
                assert_eq!(result["status"], "passed");
                result
            };
            let loaded = load(&mut surface, artifact);
            assert_eq!(loaded["schema_lifetime"], "until_operation_finishes");
            assert!(loaded["instruction"].as_str().unwrap().contains("successful call"));
            surface.record_settled_tool_outcome(artifact, false).unwrap();
            assert!(surface.requested_contains(artifact), "failed {artifact} keeps retry schema");
            let failed_state = surface.state();
            surface = CumulativeModelToolSurface::restore(&catalog, surface.scope.clone(), &focus, &failed_state).unwrap();
            surface.bind_automatic_recommendation_limit(0).unwrap();
            assert!(surface.requested_contains(artifact), "failure retry survives restart");
            surface.record_settled_tool_outcome(artifact, true).unwrap();
            assert!(!surface.requested_contains(artifact));
            assert!(!surface.single_selected_tools().iter().any(|n|n.as_str()==artifact));
            let state = surface.state();
            surface = CumulativeModelToolSurface::restore(&catalog, surface.scope.clone(), &focus, &state).unwrap();
            surface.bind_automatic_recommendation_limit(0).unwrap();
            assert!(!surface.requested_contains(artifact), "expiry survives restart");
            for control in core_controls {
                assert!(surface.single_selected_tools().contains(&control));
            }
            for name in ["file.read", "process.run"] {
                assert_eq!(load(&mut surface, name)["schema_lifetime"], "until_replaced");
                surface.record_settled_tool_outcome(name, true).unwrap();
                assert!(surface.requested_contains(name));
            }
            assert_eq!(load(&mut surface, artifact)["schema_lifetime"], "until_operation_finishes");
            assert!(surface.requested_contains(artifact), "{artifact} remains loadable, not retired");
            surface.record_settled_tool_outcome(artifact, true).unwrap();
            assert!(!surface.requested_contains(artifact));
            eprintln!("ARTIFACT ONE-SHOT: {artifact} success expiry, failure retry, explicit reload, restart, core controls and other tool retention verified");
        }
    }

    #[test]
    fn retained_selection_repeats_restarts_and_replaces_without_losing_core_controls() {
        let (catalog, mut surface, focus)=fixture();
        surface.requested_tool_schemas.as_mut().unwrap().retain_until_replaced=true;
        surface.requested_tool_schemas.as_mut().unwrap().direct_name_loading=true;
        surface.bind_automatic_recommendation_limit(0).unwrap();
        let read=ToolName::parse("file.read").unwrap();
        surface.focus_requested_tool(&read).unwrap();
        for passed in [true,true,false] {
            surface.record_settled_tool_outcome("file.read",passed).unwrap();
            assert!(surface.requested_contains("file.read"));
        }
        surface=CumulativeModelToolSurface::restore(&catalog,surface.scope.clone(),&focus,&surface.state()).unwrap();
        assert!(surface.requested_contains("file.read"));
        // Runtime configuration is rebound after restoring historical state.
        surface.bind_automatic_recommendation_limit(0).unwrap();
        surface.focus_requested_tool(&ToolName::parse("process.run").unwrap()).unwrap();
        assert!(!surface.requested_contains("file.read"));
        assert!(surface.requested_contains("process.run"));
        let old=surface.state();
        assert!(surface.focus_requested_tool(&ToolName::parse("missing.tool").unwrap()).is_err());
        assert_eq!(surface.state(),old);
        let selected=surface.single_selected_tools();
        assert!(selected.iter().any(|n|n.as_str()=="catalog.load"));
        assert!(!selected.iter().any(|n|n.as_str()=="catalog.auto_search"));
        surface.focus_requested_tool(&ToolName::parse("file.patch").unwrap()).unwrap();
        surface.record_settled_tool_outcome("file.patch",true).unwrap();
        assert!(surface.requested_contains("file.patch"));
        assert!(!surface.requested_contains("file.read"));
        surface.focus_requested_tool(&ToolName::parse("file.write").unwrap()).unwrap();
        surface.bind_draft_append_ready(true).unwrap();
        surface.focus_requested_tool(&read).unwrap();
        surface.bind_draft_append_ready(true).unwrap();
        assert!(surface.requested_contains("file.read"));
        assert!(!surface.requested_contains("file.write"));
    }

    #[test]
    fn known_name_load_bypasses_helper_after_release_and_restart() {
        struct UnexpectedHelper;
        impl super::super::CumulativeSemanticToolSelector for UnexpectedHelper {
            fn select_tool(&mut self,_:u64,_:&str,_:&[super::super::CumulativeSemanticToolCandidate],_:i64)
                ->Result<Option<super::super::CumulativeSemanticToolSelection>,String> {panic!("manual exact-name request must not invoke helper")}
            fn select_tools(&mut self,_:u64,_:&str,_:&[super::super::CumulativeSemanticToolCandidate],_:usize,_:i64)
                ->Result<Option<super::super::CumulativeSemanticToolSelection>,String> {panic!("manual exact-name request must not invoke helper")}
        }
        let (catalog,mut surface,focus)=fixture();let mut helper=UnexpectedHelper;
        for _ in 0..2 {
            let call=ToolCallProposal {call_id:MessageId::new(),name:"catalog.search".into(),
                arguments:json!({"query":"process.run","required_capabilities":[],"max_results":1})};
            let CumulativeToolProposalDisposition::ControllerResult {result}=surface.propose_with_semantic_selector(&call,Some(&mut helper),100).unwrap() else {panic!("loading must execute no project action")};
            assert_eq!(result["activated_tools"],json!(["process.run"]));
            assert_eq!(result["semantic_router"]["mode"],"exact_name");
            assert!(surface.requested_contains("process.run"));
            surface.record_settled_tool_outcome("process.run",true).unwrap();
            assert!(!surface.requested_contains("process.run"));
            surface=CumulativeModelToolSurface::restore(&catalog,surface.scope.clone(),&focus,&surface.state()).unwrap();
        }
    }

    #[test]
    fn direct_load_interface_keeps_helper_discovery_and_exact_load_across_restart() {
        struct Helper {calls:usize}
        impl super::super::CumulativeSemanticToolSelector for Helper {
            fn select_tool(&mut self,_:u64,_:&str,_:&[super::super::CumulativeSemanticToolCandidate],_:i64)
                ->Result<Option<super::super::CumulativeSemanticToolSelection>,String> {panic!("requested mode uses select_tools")}
            fn select_tools(&mut self,_:u64,_:&str,c:&[super::super::CumulativeSemanticToolCandidate],_:usize,_:i64)
                ->Result<Option<super::super::CumulativeSemanticToolSelection>,String> {
                self.calls+=1;let tool=c.iter().find(|x|x.name.as_str()=="file.read").unwrap().name.clone();
                Ok(Some(super::super::CumulativeSemanticToolSelection {tool,additional_tools:vec![],evidence_sha256:Sha256Digest::hash(b"direct-load-helper-test")}))
            }
        }
        let (catalog,mut surface,focus)=fixture();let legacy=surface.state();
        surface.requested_tool_schemas.as_mut().unwrap().direct_name_loading=true;
        let mut helper=Helper {calls:0};
        for _ in 0..2 {
            assert!(surface.selected_tools().iter().any(|n|n.as_str()=="catalog.load"));
            assert!(!surface.selected_tools().iter().any(|n|n.as_str()=="catalog.search"));
            let out=surface.propose_with_semantic_selector(&ToolCallProposal {call_id:MessageId::new(),name:"catalog.load".into(),arguments:json!({"name":"process.run"})},Some(&mut helper),100).unwrap();
            let CumulativeToolProposalDisposition::ControllerResult {result}=out else {panic!("load executed action")};
            assert_eq!(result["loaded"],"process.run");assert!(surface.requested_contains("process.run"));assert_eq!(helper.calls,0);
            surface.record_settled_tool_outcome("process.run",true).unwrap();
            surface=CumulativeModelToolSurface::restore(&catalog,surface.scope.clone(),&focus,&surface.state()).unwrap();
        }
        let before=surface.state();
        let out=surface.propose(&ToolCallProposal {call_id:MessageId::new(),name:"catalog.load".into(),arguments:json!({"name":"not.a.registered.tool"})}).unwrap();
        let CumulativeToolProposalDisposition::ControllerResult {result}=out else {panic!()};assert_eq!(result["status"],"failed");assert_eq!(surface.state(),before);
        let out=surface.propose_with_semantic_selector(&ToolCallProposal {call_id:MessageId::new(),name:"catalog.auto_search".into(),arguments:json!({"query":"read source file contents","required_capabilities":[],"max_results":1})},Some(&mut helper),100).unwrap();
        let CumulativeToolProposalDisposition::ControllerResult {result}=out else {panic!()};assert_eq!(result["status"],"passed");assert_eq!(helper.calls,1);
        assert_eq!(result["recommended_tools"],json!(["file.read"]));
        assert_eq!(result["activated_tools"],json!([]));
        assert!(!surface.selected_tools().iter().any(|n|n.as_str()=="file.read"));
        assert_eq!(surface.state().requested_tool_schemas,before.requested_tool_schemas);
        let chosen=surface.propose(&ToolCallProposal {call_id:MessageId::new(),name:"catalog.load".into(),arguments:json!({"name":"file.read"})}).unwrap();
        assert!(matches!(chosen,CumulativeToolProposalDisposition::ControllerResult {..}));
        assert!(surface.selected_tools().iter().any(|n|n.as_str()=="file.read"));
        let old=CumulativeModelToolSurface::restore(&catalog,surface.scope.clone(),&focus,&legacy).unwrap();
        assert!(!old.direct_name_loading());assert!(old.selected_tools().iter().any(|n|n.as_str()=="catalog.search"));
    }

    #[test]
    fn unified_worker_schema_survives_live_session_restart_and_retires_after_exit() {
        for name in [local_ai_tools::process::names::TERMINAL,local_ai_tools::process::names::JOB] {
            let (catalog,mut surface,focus)=fixture();
            surface.bind_resource_availability(Default::default());
            request(&mut surface,name);
            surface.synchronize_worker_operation(name,&json!({"workers":[{"id":"live-id","state":"running"}]}));
            surface.record_settled_tool_outcome(name,true).unwrap();
            assert!(surface.requested_contains(name));
            let state=surface.state();
            let mut restored=CumulativeModelToolSurface::restore(&catalog,surface.scope.clone(),&focus,&state).unwrap();
            assert!(restored.requested_contains(name));
            let mut ended=local_ai_core::tool_owned_state::ToolResourceAvailability::default();
            ended.allowed_targets.insert(name.into(),std::collections::BTreeMap::from([("cancel".into(),vec![])]));
            restored.bind_resource_availability(ended);
            assert!(!restored.requested_contains(name));
            assert!(restored.single_definition(&ToolName::parse(name).unwrap()).is_some());
        }
    }

    #[test]
    fn retained_worker_schema_survives_exit_restart_and_core_control_calls() {
        for name in [local_ai_tools::process::names::TERMINAL,local_ai_tools::process::names::JOB] {
            let (catalog,mut surface,focus)=fixture();
            surface.requested_tool_schemas.as_mut().unwrap().retain_until_replaced=true;
            surface.bind_resource_availability(Default::default());
            request(&mut surface,name);
            surface.synchronize_worker_operation(name,&json!({"workers":[{"id":"live-id","state":"running"}]}));
            surface.record_settled_tool_outcome(name,true).unwrap();
            let mut ended=local_ai_core::tool_owned_state::ToolResourceAvailability::default();
            ended.allowed_targets.insert(name.into(),std::collections::BTreeMap::from([("cancel".into(),vec![])]));
            surface.bind_resource_availability(ended.clone());
            // This is the production transition that used to remove the schema.
            surface.finish_requested_tool("research.notes");
            surface.finish_requested_tool("skill");
            assert!(surface.single_selected_tools().iter().any(|n|n.as_str()==name));
            surface=CumulativeModelToolSurface::restore(&catalog,surface.scope.clone(),&focus,&surface.state()).unwrap();
            surface.bind_resource_availability(ended.clone());
            assert!(surface.single_selected_tools().iter().any(|n|n.as_str()==name));
            surface.focus_requested_tool(&ToolName::parse("file.read").unwrap()).unwrap();
            assert!(!surface.requested_contains(name));
            surface.focus_requested_tool(&ToolName::parse(name).unwrap()).unwrap();
            ended.unavailable_tools.insert(name.into(),"runtime unavailable".into());
            surface.bind_resource_availability(ended);
            assert!(!surface.requested_contains(name));
            assert!(surface.single_definition(&ToolName::parse(name).unwrap()).is_none());
        }
    }

    #[test]
    fn plan_update_discovery_follows_execution_plan_and_survives_restart() {
        for requested in [false, true] {
            for numbered in [false, true] {
                let (catalog, mut surface, focus) = fixture();
                if !requested {
                    surface.requested_tool_schemas = None;
                }
                if numbered {
                    surface.state_version = super::super::NUMBERED_ARGUMENT_STATE_VERSION;
                }
                surface.bind_checklist_enabled(false);
                surface.synchronize_tactical_plan(false, false, false, false);
                let update = ToolName::parse("plan.update").unwrap();
                let read = ToolName::parse("file.read").unwrap();
                assert!(!surface.available_tools().contains(&update));
                assert!(surface.single_definition(&update).is_none());
                assert!(surface.single_definition(&read).is_some());
                assert!(surface.single_definition(&ToolName::parse("plan.set").unwrap()).is_some());
                assert!(!surface.single_discovery_index().unwrap().registrations().iter()
                    .any(|registration| registration.descriptor.name == update));
                let state = surface.state();
                let mut restored = CumulativeModelToolSurface::restore(
                    &catalog, surface.scope.clone(), &focus, &state,
                ).unwrap();
                assert_eq!(restored.state(), state);
                assert!(!restored.available_tools().contains(&update));
                // Optional execution plans do not require strategic stages.
                restored.synchronize_tactical_plan(false, true, false, true);
                assert!(restored.available_tools().contains(&update));
                assert!(restored.single_discovery_index().unwrap().registrations().iter()
                    .any(|registration| registration.descriptor.name == update));
                if requested {
                    restored.focus_requested_tool(&update).unwrap();
                    assert!(restored.selected_tools().contains(&update));
                }
                let state = restored.state();
                let mut restored = CumulativeModelToolSurface::restore(
                    &catalog, restored.scope.clone(), &focus, &state,
                ).unwrap();
                assert_eq!(restored.state(), state);
                assert!(restored.available_tools().contains(&update));
                // A fresh authoritative observation also removes stale loaded controls.
                restored.synchronize_tactical_plan(false, false, false, false);
                assert!(!restored.selected_tools().contains(&update));
                assert!(restored.single_definition(&read).is_some());
            }
        }
    }

    #[test]
    #[ignore = "owner audit: measures discovery and loading only; never executes tools"]
    fn owner_tool_prerequisite_inventory_audit() {
        let definitions: Vec<local_ai_core::ToolDefinition> = serde_json::from_slice(
            &std::fs::read(std::env::var_os("LOCAL_AI_PREREQUISITE_AUDIT_INPUT").unwrap()).unwrap(),
        ).unwrap();
        assert_eq!(definitions.len(), 73);
        let mut observations = Vec::new();
        for requested in [false, true] {
            for numbered in [false, true] {
                for dependencies_ready in [false, true] {
                    let (catalog, mut surface, focus) = fixture();
                    let baseline = catalog.receipt().integrity_sha256;
                    surface.upgrade_model_interface();
                    surface.environment.runtime_mut().unified_writer = true;
                    if !requested { surface.requested_tool_schemas = None; }
                    if numbered {
                        surface.state_version = super::super::NUMBERED_ARGUMENT_STATE_VERSION;
                    }
                    surface.bind_checklist_enabled(false);
                    surface.synchronize_tactical_plan(dependencies_ready, dependencies_ready, false, dependencies_ready);
                    surface.bind_draft_append_ready(dependencies_ready).unwrap();
                    let handles = if dependencies_ready {
                        vec!["terminal:018f0000-0000-7000-8000-000000000001".into(),
                             "job:018f0000-0000-7000-8000-000000000002".into()]
                    } else { Vec::new() };
                    surface.bind_open_external_handles(&handles);
                    surface.bind_goal_availability(dependencies_ready.then_some(crate::cumulative_goal_control::GoalState::Working));
                    surface.bind_resource_availability(resource_fixture(dependencies_ready));
                    let state = surface.state();
                    let index = surface.single_discovery_index().unwrap();
                    let indexed: std::collections::BTreeSet<_> = index.registrations().iter()
                        .map(|registration| registration.descriptor.name.as_str().to_owned()).collect();
                    for definition in &definitions {
                        let name = ToolName::parse(&definition.name).unwrap();
                        let callable = surface.single_definition(&name).is_some();
                        let mut restored = CumulativeModelToolSurface::restore(
                            &catalog, surface.scope.clone(), &focus, &state,
                        ).unwrap();
                        restored.bind_open_external_handles(&handles);
                        restored.bind_draft_append_ready(dependencies_ready).unwrap();
                        restored.synchronize_tactical_plan(dependencies_ready, dependencies_ready, false, dependencies_ready);
                        let restored_callable = restored.single_definition(&name).is_some();
                        let loaded = if requested { restored.focus_requested_tool(&name).is_ok()
                            && restored.selected_tools().contains(&name) } else { callable };
                        observations.push(json!({"name":definition.name,"requested":requested,
                            "numbered":numbered,"dependencies_ready":dependencies_ready,
                            "discoverable":indexed.contains(&definition.name),"definition_available":callable,
                            "automatic_recommendation_ready":surface.automatic_recommendation_ready(&name),
                            "after_fresh_restart_observation":restored_callable,"can_load":loaded}));
                    }
                    assert_eq!(catalog.receipt().integrity_sha256, baseline);
                    assert_eq!(catalog.receipt().tool_count, 50);
                }
            }
        }
        let output = std::env::var_os("LOCAL_AI_PREREQUISITE_AUDIT_OUTPUT").unwrap();
        std::fs::write(output, serde_json::to_vec_pretty(&observations).unwrap()).unwrap();
        eprintln!("PREREQUISITE AUDIT: {} tool/state observations; no tool execution", observations.len());
    }

    #[test]
    fn simple_direct_tools_are_eager_slotless_and_prerequisite_aware() {
        let (catalog,mut surface,focus)=three_slot_fixture();
        surface.requested_tool_schemas.as_mut().unwrap().direct_goal_controls=true;
        surface.bind_resource_availability(resource_fixture(true));
        let before=surface.loaded_slot_status();
        for raw in ["project.map","project.instructions","project.navigate","credential.list","browser.capture","browser.session.close","credential.revoke","credential.handle.revoke"] {
            assert!(surface.requested_contains(raw),"{raw}");
            assert!(surface.single_selected_tools().iter().any(|n|n.as_str()==raw),"{raw}");
            let call=ToolCallProposal{call_id:MessageId::new(),name:raw.into(),arguments:json!({})};
            assert!(matches!(surface.propose(&call).unwrap(),CumulativeToolProposalDisposition::ActionProposal{..}),"{raw}");
            assert_eq!(surface.loaded_slot_status(),before);
        }
        assert_eq!(slot_load(&mut surface,json!({"name":"project.map"}))["status"],"passed");
        assert_eq!(surface.loaded_slot_status(),before);
        let state=surface.state();
        let mut restored=CumulativeModelToolSurface::restore(&catalog,surface.scope.clone(),&focus,&state).unwrap();
        assert!(restored.requested_contains("browser.session.close"));
        restored.bind_resource_availability(resource_fixture(false));
        let call=ToolCallProposal{call_id:MessageId::new(),name:"browser.session.close".into(),arguments:json!({"browser_session_id":"018f0000-0000-7000-8000-000000000003"})};
        let CumulativeToolProposalDisposition::ControllerResult{result}=restored.propose(&call).unwrap() else {panic!("missing session must not execute")};
        assert_eq!(result["error_code"],"tool_prerequisite_unavailable");
        assert!(!restored.single_selected_tools().iter().any(|n|n.as_str()=="browser.session.close"));
        assert_eq!(restored.loaded_slot_status(),before);
    }

    fn resource_fixture(ready: bool) -> local_ai_core::tool_owned_state::ToolResourceAvailability {
        let mut state = local_ai_core::tool_owned_state::ToolResourceAvailability::default();
        for (name,field,id) in [
            ("terminal.session.observe","terminal_session_id","018f0000-0000-7000-8000-000000000001"),
            ("terminal.session.write","terminal_session_id","018f0000-0000-7000-8000-000000000001"),
            ("terminal.session.resize","terminal_session_id","018f0000-0000-7000-8000-000000000001"),
            ("terminal.session.cancel","terminal_session_id","018f0000-0000-7000-8000-000000000001"),
            ("process.job.status","job_id","018f0000-0000-7000-8000-000000000002"),
            ("process.job.cancel","job_id","018f0000-0000-7000-8000-000000000002"),
            ("browser.action","browser_session_id","018f0000-0000-7000-8000-000000000003"),
            ("browser.capture","browser_session_id","018f0000-0000-7000-8000-000000000003"),
            ("browser.click","browser_session_id","018f0000-0000-7000-8000-000000000003"),
            ("browser.navigate","browser_session_id","018f0000-0000-7000-8000-000000000003"),
            ("browser.session.close","browser_session_id","018f0000-0000-7000-8000-000000000003"),
        ] { state.targets(name,field,if ready {vec![id.into()]} else {vec![]},"resource absent"); }
        for name in ["credential.handle.issue","credential.handle.revoke","credential.revoke","artifact.import"] {
            if !ready { state.unavailable_tools.insert(name.into(),"resource absent".into()); }
        }
        state
    }

    #[test]
    fn successful_browser_fill_keeps_action_when_close_is_recommended() {
        for numbered in [false, true] {
            let (catalog, mut surface, focus) = fixture();
            if numbered { surface.state_version = super::super::NUMBERED_ARGUMENT_STATE_VERSION; }
            surface.bind_resource_availability(resource_fixture(true));
            request(&mut surface, "browser.action");
            surface.record_settled_tool_outcome("browser.action", true).unwrap();
            surface.focus_requested_recommendation(&ToolName::parse("browser.session.close").unwrap()).unwrap();
            let retained = surface.state();
            let restored = CumulativeModelToolSurface::restore(&catalog, surface.scope.clone(), &focus, &retained).unwrap();
            assert_eq!(restored.state(), retained);
            for raw in ["browser.action", "browser.session.close"] {
                assert!(restored.requested_contains(raw), "{raw}");
                assert_eq!(restored.single_selected_tools().iter().filter(|name| name.as_str() == raw).count(), 1);
            }
            assert_eq!(catalog.receipt().tool_count, 50);
        }
    }

    #[test]
    fn browser_start_exposes_actions_after_fresh_session_observation() {
        let (_, mut surface, _) = fixture();
        surface.bind_resource_availability(resource_fixture(false));
        assert!(!surface.requested_contains("browser.action"));
        request(&mut surface, "browser.session.start");
        surface.record_settled_tool_outcome("browser.session.start", true).unwrap();
        assert!(surface.state().requested_tool_schemas.unwrap().browser_session);
        surface.bind_resource_availability(resource_fixture(true));
        assert!(surface.single_selected_tools().iter().any(|name| name.as_str() == "browser.action"));
    }

    #[test]
    fn browser_session_survives_other_work_without_holding_a_discovery_slot() {
        let (_, mut surface, _) = fixture();
        surface.bind_resource_availability(resource_fixture(true));
        request(&mut surface, "browser.action");
        surface.record_settled_tool_outcome("browser.action", true).unwrap();
        let pending = surface.state().requested_tool_schemas.unwrap();
        assert!(!pending.active.iter().any(|name| name.as_str() == "browser.action"));
        request(&mut surface, "process.run");
        surface.record_settled_tool_outcome("process.run", true).unwrap();
        assert!(surface.requested_contains("browser.action"));
        assert!(surface.single_selected_tools().iter().any(|name| name.as_str() == "browser.action"));
        assert!(surface.state().requested_tool_schemas.unwrap().active.is_empty());
    }

    #[test]
    fn browser_continuation_retires_only_when_fresh_state_has_no_usable_session() {
        let (_, mut surface, _) = fixture();
        surface.bind_resource_availability(resource_fixture(true));
        request(&mut surface, "browser.action");
        surface.record_settled_tool_outcome("browser.action", true).unwrap();
        surface.record_settled_tool_outcome("browser.session.close", true).unwrap();
        // Another session may still be open. Closing one is not proof that all
        // sessions ended; only the next authoritative resource view settles it.
        surface.bind_resource_availability(resource_fixture(true));
        assert!(surface.requested_contains("browser.action"));
        surface.bind_resource_availability(resource_fixture(false));
        assert!(!surface.requested_contains("browser.action"));
        assert!(!surface.state().requested_tool_schemas.unwrap().browser_session);
        assert!(!surface.single_selected_tools().iter().any(|name| name.as_str() == "browser.action"));
        assert!(surface.single_definition(&ToolName::parse("browser.session.start").unwrap()).is_some());
    }

    #[test]
    fn browser_failure_keeps_retry_without_manufacturing_a_successful_session() {
        let (_, mut surface, _) = fixture();
        surface.bind_resource_availability(resource_fixture(true));
        request(&mut surface, "browser.action");
        surface.record_settled_tool_outcome("browser.action", false).unwrap();
        assert!(surface.requested_contains("browser.action"));
        assert!(!surface.state().requested_tool_schemas.unwrap().browser_session);
    }

    #[test]
    fn historical_browser_request_does_not_gain_a_continuation_before_a_fresh_success() {
        let (catalog, mut surface, focus) = fixture();
        surface.bind_resource_availability(resource_fixture(true));
        request(&mut surface, "browser.action");
        let old = surface.state();
        assert!(serde_json::to_value(&old).unwrap()["requested_tool_schemas"].get("browser_session").is_none());
        let restored = CumulativeModelToolSurface::restore(&catalog, surface.scope.clone(), &focus, &old).unwrap();
        assert_eq!(restored.state(), old);
        assert_eq!(restored.single_selected_tools(), surface.single_selected_tools());
    }

    #[test]
    fn live_prerequisites_match_search_loading_and_restart_without_expiring_other_tools() {
        for requested in [false,true] { for numbered in [false,true] {
            let (catalog,mut surface,focus)=fixture();
            surface.upgrade_model_interface();
            if !requested {surface.requested_tool_schemas=None;}
            if numbered {surface.state_version=super::super::NUMBERED_ARGUMENT_STATE_VERSION;}
            surface.bind_goal_availability(None);
            surface.bind_resource_availability(resource_fixture(false));
            for ready in [false,true,false] {
                surface.bind_goal_availability(ready.then_some(crate::cumulative_goal_control::GoalState::Working));
                surface.bind_resource_availability(resource_fixture(ready));
                for (name,available) in [
                    ("goal.create",!ready),("goal.status",true),("goal.finish",ready),
                    ("terminal.session.start",true),("terminal.session.observe",ready),("terminal.session.write",ready),
                    ("process.job.start",true),("process.job.status",ready),
                    ("browser.session.start",true),("browser.navigate",ready),
                    ("credential.generate",true),("credential.handle.issue",ready),("artifact.import",ready),
                    ("file.read",true),("file.patch",true),
                ] {
                    let name=ToolName::parse(name).unwrap();
                    assert_eq!(surface.single_definition(&name).is_some(),available,"{name}");
                    assert_eq!(surface.single_discovery_index().unwrap().registrations().iter().any(|r|r.descriptor.name==name),available,"index {name}");
                    if requested {assert_eq!(surface.focus_requested_tool(&name).is_ok(),available,"load {name}");}
                    else if !name.as_str().starts_with("goal.") {
                        let result=request(&mut surface,name.as_str());
                        let published=result["activated_tools"].as_array().into_iter().flatten()
                            .chain(result["deferred_tools"].as_array().into_iter().flatten())
                            .chain(result["already_active_tools"].as_array().into_iter().flatten())
                            .any(|value| value.as_str()==Some(name.as_str()) || value["name"].as_str()==Some(name.as_str()));
                        assert_eq!(published,available,"manual result {name}: {result}");
                    }

                }
                let state=surface.state();
                surface=CumulativeModelToolSurface::restore(&catalog,surface.scope.clone(),&focus,&state).unwrap();
                assert_eq!(surface.state(),state);
                assert_eq!(surface.single_definition(&ToolName::parse("goal.finish").unwrap()).is_some(),ready);
                assert_eq!(surface.known_worker_handles().is_empty(),!ready);
            }
            assert!(surface.first_worker_result_delivery("finished-result".into()));
            let sha=Sha256Digest::hash(b"finished receipt");
            surface.remember_finished_worker_receipt("terminal:retained".into(),sha);
            let state=surface.state();
            surface=CumulativeModelToolSurface::restore(&catalog,surface.scope.clone(),&focus,&state).unwrap();
            assert!(!surface.first_worker_result_delivery("finished-result".into()));
            assert_eq!(surface.finished_worker_receipts()["terminal:retained"],sha);
        }}
    }

    #[test]
    fn browser_recovery_loads_observe_and_close_and_restores_mutation_targets_after_observation() {
        for numbered in [false, true] {
            let (catalog, mut surface, focus) = fixture();
            surface.upgrade_model_interface();
            if numbered { surface.state_version = super::super::NUMBERED_ARGUMENT_STATE_VERSION; }
            surface.bind_resource_availability(resource_fixture(true));
            request(&mut surface, "browser.click");
            surface.record_settled_tool_outcome("browser.click", false).unwrap();
            let mut recovering = resource_fixture(true);
            for name in ["browser.click", "browser.navigate", "browser.capture"] {
                recovering.targets(name, "browser_session_id", vec![], "Observe before mutating this browser");
            }
            recovering.recovery_tools = vec!["browser.action".into(), "browser.session.close".into()];
            surface.bind_resource_availability(recovering.clone());
            surface.load_resource_recovery_tools().unwrap();
            for name in ["browser.action", "browser.session.close"] {
                assert!(surface.requested_contains(name));
                assert!(surface.available_tools().contains(&ToolName::parse(name).unwrap()));
            }
            assert!(!surface.available_tools().contains(&ToolName::parse("browser.click").unwrap()));
            let frozen = surface.state();
            let mut restored = CumulativeModelToolSurface::restore(&catalog, surface.scope.clone(), &focus, &frozen).unwrap();
            restored.bind_resource_availability(recovering);
            restored.load_resource_recovery_tools().unwrap();
            assert!(restored.requested_contains("browser.action"));
            restored.bind_resource_availability(resource_fixture(true));
            restored.record_settled_tool_outcome("browser.action", true).unwrap();
            request(&mut restored, "browser.click");
            assert!(restored.available_tools().contains(&ToolName::parse("browser.click").unwrap()));
        }
    }

    #[test]
    fn historical_plan_availability_is_not_rewritten_before_fresh_observation() {
        let (catalog, surface, focus) = fixture();
        let old = surface.state();
        assert!(serde_json::to_value(&old).unwrap().get("execution_plan_ready").is_none());
        let restored = CumulativeModelToolSurface::restore(
            &catalog, surface.scope.clone(), &focus, &old,
        ).unwrap();
        assert_eq!(restored.state(), old);
        assert!(restored.single_definition(&ToolName::parse("plan.update").unwrap()).is_some());
    }

    #[test]
    fn requested_schemas_have_no_fixed_slot_queue_and_expire_individually() {
        let (_, mut surface, _) = fixture();
        for name in ["file.read", "file.patch", "process.run", "browser.navigate"] {
            let result = request(&mut surface, name);
            assert_eq!(result["active_tool_limit"], serde_json::Value::Null);
            assert_eq!(result["schema_lifetime"], "until_operation_finishes");
            assert!(surface.requested_contains(name));
        }
        assert_eq!(
            surface
                .requested_tool_schemas
                .as_ref()
                .unwrap()
                .active
                .len(),
            4
        );
        surface
            .record_settled_tool_outcome("file.read", true)
            .unwrap();
        assert!(surface.requested_contains("file.read"));
        assert!(surface.requested_contains("file.patch"));
        surface
            .record_settled_tool_outcome("file.patch", false)
            .unwrap();
        assert!(surface.requested_contains("file.patch"));
        assert!(surface.requested_contains("process.run"));
    }

    #[test]
    fn inactive_known_tool_gets_recoverable_feedback_before_rediscovery() {
        let (_,mut surface,_)=fixture();request(&mut surface,"process.run");
        surface.record_settled_tool_outcome("process.run",true).unwrap();
        assert!(!surface.requested_contains("process.run"));
        let before=surface.state();
        let result=surface.propose(&ToolCallProposal {call_id:MessageId::new(),
            name:"process.run".into(),arguments:json!({})}).unwrap();
        let CumulativeToolProposalDisposition::ControllerResult {result}=result else {
            panic!("inactive tool became an executable action");
        };
        assert_eq!(result["error_code"],"tool_schema_not_loaded");
        assert_eq!(result["recoverable"],true);
        assert_eq!(surface.state().requested_tool_schemas,before.requested_tool_schemas);
        request(&mut surface,"process.run");assert!(surface.requested_contains("process.run"));
    }

    #[test]
    fn readable_native_operations_keep_pending_schemas_and_presentation_after_restart() {
        let (catalog,mut surface,focus)=fixture();
        surface.state_version=super::super::READABLE_ARGUMENT_STATE_VERSION;
        surface.upgrade_model_interface();
        surface.bind_schema_mode_from_environment().unwrap();
        assert!(surface.uses_readable_arguments());
        assert!(!surface.uses_numbered_arguments());
        assert!(!surface.uses_tool_interface_v2());
        request(&mut surface,"file.write");
        request(&mut surface,"file.read");
        surface.record_settled_tool_outcome("file.read",true).unwrap();
        assert!(surface.requested_contains("file.write"));
        assert!(!surface.requested_contains("file.read"));
        let retained=surface.state();
        let mut restored=CumulativeModelToolSurface::restore(
            &catalog,surface.scope.clone(),&focus,&retained).unwrap();
        restored.upgrade_model_interface();
        restored.bind_schema_mode_from_environment().unwrap();
        assert!(restored.uses_readable_arguments());
        assert!(!restored.uses_tool_interface_v2());
        assert_eq!(restored.selected_tools(),surface.selected_tools());
        assert_eq!(restored.state().requested_tool_schemas,retained.requested_tool_schemas);
        let inactive=restored.propose(&ToolCallProposal {
            call_id:MessageId::new(),name:"file.read".into(),arguments:json!({"path":"TASK.md"})
        }).unwrap();
        let CumulativeToolProposalDisposition::ControllerResult {result}=inactive else {
            panic!("expired schema executed without discovery");
        };
        assert_eq!(result["error_code"],"tool_schema_not_loaded");
        assert_eq!(result["recoverable"],true);
    }

    #[test]
    fn unfinished_writer_survives_other_calls_restart_and_failed_finish() {
        for numbered in [false, true] {
            let (catalog, mut surface, focus) = fixture();
            if numbered {
                surface.state_version = super::super::NUMBERED_ARGUMENT_STATE_VERSION;
            }
            request(&mut surface, "file.write");
            surface.synchronize_write_operation("file.write", &json!({
                "complete":false,"open_writes":[{"write_id":"retained-draft"}]
            })).unwrap();
            surface.record_settled_tool_outcome("file.write", true).unwrap();
            assert!(surface.selected_tools().iter().any(|name| name.as_str() == "file.write"));
            request(&mut surface, "file.read");
            surface.record_settled_tool_outcome("file.read", true).unwrap();
            assert!(surface.requested_contains("file.write"));
            let state = surface.state();
            let mut restored = CumulativeModelToolSurface::restore(
                &catalog, surface.scope.clone(), &focus, &state,
            ).unwrap();
            assert_eq!(restored.state(), state);
            restored.bind_draft_append_ready(true).unwrap();
            restored.record_settled_tool_outcome("file.write", false).unwrap();
            assert!(restored.requested_contains("file.write"));
            // Finishing one file must not release a writer needed by another.
            restored.synchronize_write_operation("file.write", &json!({
                "complete":false,"open_writes":[{"write_id":"other-draft"}]
            })).unwrap();
            restored.record_settled_tool_outcome("file.write", true).unwrap();
            assert!(restored.requested_contains("file.write"));
            // Publication and discard both release the last open operation.
            restored.synchronize_write_operation("file.write", &json!({
                "complete":true,"open_writes":[]
            })).unwrap();
            restored.record_settled_tool_outcome("file.write", true).unwrap();
            assert!(!restored.requested_contains("file.write"));
        }
    }

    #[test]
    fn fresh_draft_observation_restores_a_missing_writer_without_a_timer() {
        let (_, mut surface, _) = fixture();
        assert!(!surface.requested_contains("file.write"));
        surface.bind_draft_append_ready(true).unwrap();
        assert!(surface.requested_contains("file.write"));
        surface.bind_draft_append_ready(false).unwrap();
        surface.finish_requested_tool("file.write");
        assert!(!surface.requested_contains("file.write"));
    }

    #[test]
    fn changing_callable_tools_removes_stale_advice_but_keeps_retained_receipts() {
        let (_, mut surface, _) = fixture();
        request(&mut surface, "file.read");
        let receipt = super::super::AutomaticToolDiscovery {
            intent_sha256:Sha256Digest::hash(b"read"),
            catalog_revision:surface.environment.runtime().catalog.revision(),
            result:json!({"activated_tools":["file.read"]}),
        };
        surface.automatic_discovery = Some(receipt.clone());
        surface.record_settled_tool_outcome("file.read", true).unwrap();
        assert!(surface.automatic_discovery().is_none());
        assert_eq!(receipt.result["activated_tools"], json!(["file.read"]));
        surface.automatic_discovery = Some(receipt);
        request(&mut surface, "file.write");
        assert!(surface.automatic_discovery().is_none());
        surface.automatic_discovery = Some(super::super::AutomaticToolDiscovery {
            intent_sha256:Sha256Digest::hash(b"old restored recommendation"),
            catalog_revision:surface.environment.runtime().catalog.revision(),
            result:json!({"activated_tools":["file.patch"]}),
        });
        surface.bind_draft_append_ready(false).unwrap();
        assert!(surface.automatic_discovery().is_none());
    }

    #[test]
    fn requested_auto_search_honors_two_results_and_retains_pending_tools_on_restart() {
        struct PairSelector {
            observed_limit: usize,
        }
        impl super::super::CumulativeSemanticToolSelector for PairSelector {
            fn select_tool(
                &mut self,
                _: u64,
                _: &str,
                _: &[super::super::CumulativeSemanticToolCandidate],
                _: i64,
            ) -> Result<Option<super::super::CumulativeSemanticToolSelection>, String> {
                panic!("explicit request must use the requested multi-tool bound");
            }
            fn select_tools(
                &mut self,
                _: u64,
                _: &str,
                candidates: &[super::super::CumulativeSemanticToolCandidate],
                limit: usize,
                _: i64,
            ) -> Result<Option<super::super::CumulativeSemanticToolSelection>, String> {
                self.observed_limit = limit;
                for name in ["file.read", "file.patch"] {
                    assert!(
                        candidates
                            .iter()
                            .any(|candidate| candidate.name.as_str() == name)
                    );
                }
                Ok(Some(super::super::CumulativeSemanticToolSelection {
                    tool: ToolName::parse("file.read").unwrap(),
                    additional_tools: vec![ToolName::parse("file.patch").unwrap()],
                    evidence_sha256: Sha256Digest::hash(b"two-tool-selection"),
                }))
            }
        }
        let (catalog, mut surface, focus) = fixture();
        request(&mut surface, "process.run");
        let mut selector = PairSelector { observed_limit: 0 };
        let disposition = surface.propose_with_semantic_selector(&ToolCallProposal {
            call_id: MessageId::new(), name: "catalog.auto_search".into(),
            arguments: json!({"query":"read and patch file lines", "required_capabilities":[], "max_results":2}),
        }, Some(&mut selector), 100).unwrap();
        let CumulativeToolProposalDisposition::ControllerResult { result } = disposition else {
            panic!("search executed project action")
        };
        assert_eq!(selector.observed_limit, 2);
        assert_eq!(
            result["activated_tools"],
            json!(["file.read", "file.patch"])
        );
        assert_eq!(result["effective_max_results"], 2);
        assert_eq!(result["semantic_router"]["recommendation_limit"], 2);
        assert!(surface.requested_contains("process.run"));
        let state = surface.state();
        let mut restored =
            CumulativeModelToolSurface::restore(&catalog, surface.scope.clone(), &focus, &state)
                .unwrap();
        restored
            .record_settled_tool_outcome("file.read", true)
            .unwrap();
        assert!(restored.requested_contains("file.read"));
        assert!(restored.requested_contains("file.patch"));
        assert!(restored.requested_contains("process.run"));
    }

    #[test]
    fn requested_configured_initial_count_reaches_helper_and_explicit_requests_override_it() {
        struct RankedSelector { observed_limit: usize, short: bool }
        impl super::super::CumulativeSemanticToolSelector for RankedSelector {
            fn select_tool(&mut self, _:u64, _:&str,
                _:&[super::super::CumulativeSemanticToolCandidate], _:i64)
                -> Result<Option<super::super::CumulativeSemanticToolSelection>,String> {
                panic!("requested discovery must pass its count to select_tools")
            }
            fn select_tools(&mut self, _:u64, _:&str,
                candidates:&[super::super::CumulativeSemanticToolCandidate], limit:usize, _:i64)
                -> Result<Option<super::super::CumulativeSemanticToolSelection>,String> {
                self.observed_limit=limit;
                let mut tools=candidates.iter().take(if self.short { 1 } else { limit })
                    .map(|c|c.name.clone()).collect::<Vec<_>>();
                Ok(Some(super::super::CumulativeSemanticToolSelection {
                    tool:tools.remove(0), additional_tools:tools,
                    evidence_sha256:Sha256Digest::hash(b"overlapping-helper-ranking-picks"),
                }))
            }
        }
        for (limit, initial, short) in [(5,true,false),(1,false,false),(2,false,false),
            (3,false,false),(4,false,false),(8,false,false),(32,false,false),(5,false,true)] {
            let (catalog,mut surface,focus)=fixture();
            surface.bind_automatic_recommendation_limit(5).unwrap();
            let mut selector=RankedSelector {observed_limit:0,short};
            let query="file content read write patch";
            let result=if initial {
                surface.prepare_automatic_discovery(query,&mut selector,100).unwrap();
                surface.automatic_discovery().unwrap().result.clone()
            } else {
                let disposition=surface.propose_with_semantic_selector(&ToolCallProposal {
                    call_id:MessageId::new(), name:"catalog.auto_search".into(),
                    arguments:json!({"query":query,"required_capabilities":[],"max_results":limit}),
                },Some(&mut selector),100).unwrap();
                let CumulativeToolProposalDisposition::ControllerResult {result}=disposition else {
                    panic!("search must not execute a project action")
                }; result
            };
            let helper_limit=limit;
            assert_eq!(selector.observed_limit,helper_limit);
            let chosen=result["activated_tools"].as_array().unwrap();
            let available=result["semantic_router"]["candidate_count"].as_u64().unwrap() as usize;
            assert_eq!(chosen.len(),if short {1} else {limit.min(available)});
            assert_eq!(chosen.iter().map(ToString::to_string).collect::<std::collections::BTreeSet<_>>().len(),chosen.len());
            if limit==5 {assert_eq!(chosen.len(),if short {1} else {5});}
            assert_eq!(result["semantic_router"]["mode"],"small_model");
            assert_eq!(result["effective_max_results"],limit);
            let restored=CumulativeModelToolSurface::restore(&catalog,surface.scope.clone(),&focus,&surface.state()).unwrap();
            for name in chosen {assert!(restored.requested_contains(name.as_str().unwrap()));}
            let exact=request(&mut surface,"file.read");
            assert_eq!(exact["activated_tools"],json!(["file.read"]));
        }
    }

    #[test]
    #[ignore = "requires isolated R128 one-recommendation environment"]
    fn fixed_one_helper_discovery_and_restart_keep_manual_tools_available() {
        assert_eq!(super::super::fixed_helper_recommendations(), Some(1));
        struct OneSelector { calls: usize }
        impl super::super::CumulativeSemanticToolSelector for OneSelector {
            fn select_tool(&mut self, _: u64, _: &str, _: &[super::super::CumulativeSemanticToolCandidate], _: i64)
                -> Result<Option<super::super::CumulativeSemanticToolSelection>, String> { panic!("expected bounded selection") }
            fn select_tools(&mut self, _: u64, _: &str, candidates: &[super::super::CumulativeSemanticToolCandidate], limit: usize, _: i64)
                -> Result<Option<super::super::CumulativeSemanticToolSelection>, String> {
                assert_eq!(limit, 1);
                self.calls += 1;
                Ok(Some(super::super::CumulativeSemanticToolSelection {
                    tool: candidates[0].name.clone(), additional_tools: vec![],
                    evidence_sha256: Sha256Digest::hash(b"one helper result"),
                }))
            }
        }
        let (catalog, mut surface, focus) = fixture();
        if local_ai_core::tool_presentation::var("LOCAL_AI_TOOL_SCHEMA_MODE").as_deref() == Ok("current") {
            surface.requested_tool_schemas = None;
        }
        surface.bind_schema_mode_from_environment().unwrap();
        surface.bind_automatic_recommendation_limit(1).unwrap();
        let definition = crate::model_tool_definitions::catalog_control_definition("catalog.auto_search").unwrap();
        assert!(definition.input_schema["properties"].get("max_results").is_none());
        let mut helper = OneSelector { calls: 0 };
        surface.prepare_automatic_discovery("read current file content", &mut helper, 100).unwrap();
        assert_eq!(helper.calls, 1);
        let mut restored = CumulativeModelToolSurface::restore(&catalog, surface.scope.clone(), &focus, &surface.state()).unwrap();
        let proposal = ToolCallProposal { call_id: MessageId::new(), name: "catalog.auto_search".into(), arguments: json!({"query":"file.read"}) };
        let CumulativeToolProposalDisposition::ControllerResult { result } = restored.propose_with_semantic_selector(&proposal, Some(&mut helper), 101).unwrap() else { panic!("discovery executed a project action") };
        assert_eq!(helper.calls, 2);
        if restored.requested_tool_schemas.is_some() {
            assert_eq!(result["effective_max_results"], 1);
            assert_eq!(result["activated_tools"].as_array().unwrap().len(), 1);
        } else {
            assert_eq!(result["semantic_router"]["recommendation_limit"], 1);
        }
        let CumulativeToolProposalDisposition::ControllerResult { result } = restored.propose_with_semantic_selector(&ToolCallProposal {
            call_id: MessageId::new(), name: "catalog.auto_search".into(), arguments: json!({"query":"file tools", "max_results":5}),
        }, Some(&mut helper), 102).unwrap() else { panic!("discovery executed a project action") };
        assert_eq!(result["status"], "failed");
        assert_eq!(helper.calls, 2);
        // Count one limits automatic recommendations, not the full catalog or manual discovery.
        assert_eq!(catalog.receipt().tool_count, 50);
        let manual = request(&mut restored, "process.job");
        assert_eq!(manual["status"], "passed");
    }

    #[test]
    #[ignore = "requires isolated platform-owned five-result environment"]
    fn fixed_five_auto_discovery_uses_helper_without_accepting_model_count_and_restarts() {
        assert_eq!(super::super::fixed_helper_recommendations(),Some(5));
        struct FiveSelector {calls:usize}
        impl super::super::CumulativeSemanticToolSelector for FiveSelector {
            fn select_tool(&mut self,_:u64,_:&str,_:&[super::super::CumulativeSemanticToolCandidate],_:i64)
                ->Result<Option<super::super::CumulativeSemanticToolSelection>,String> {panic!("fixed five must use multi-select")}
            fn select_tools(&mut self,_:u64,_:&str,candidates:&[super::super::CumulativeSemanticToolCandidate],limit:usize,_:i64)
                ->Result<Option<super::super::CumulativeSemanticToolSelection>,String> {
                assert_eq!(limit,5);self.calls+=1;
                let mut names=candidates.iter().take(limit).map(|c|c.name.clone()).collect::<Vec<_>>();
                Ok(Some(super::super::CumulativeSemanticToolSelection {tool:names.remove(0),additional_tools:names,evidence_sha256:Sha256Digest::hash(b"fixed five helper") }))
            }
        }
        let (catalog,mut surface,focus)=fixture();
        surface.bind_automatic_recommendation_limit(5).unwrap();
        let mut helper=FiveSelector {calls:0};
        surface.prepare_automatic_discovery("read and patch file contents",&mut helper,100).unwrap();
        let first=surface.automatic_discovery().unwrap().result.clone();
        assert_eq!(first["activated_tools"].as_array().unwrap().len(),5);
        assert_eq!(first["recommendation_count_source"],"platform_fixed");
        for count in [1,3,5,32] {
            let rejected=surface.propose_with_semantic_selector(&ToolCallProposal {call_id:MessageId::new(),name:"catalog.auto_search".into(),arguments:json!({"query":"file tools","max_results":count})},Some(&mut helper),101).unwrap();
            let CumulativeToolProposalDisposition::ControllerResult {result}=rejected else {panic!("rejected count executed")};
            assert_eq!(result["status"],"failed");
        }
        assert_eq!(helper.calls,1);
        let mut restored=CumulativeModelToolSurface::restore(&catalog,surface.scope.clone(),&focus,&surface.state()).unwrap();
        for name in first["activated_tools"].as_array().unwrap() {assert!(restored.requested_contains(name.as_str().unwrap()));}
        let disposition=restored.propose_with_semantic_selector(&ToolCallProposal {call_id:MessageId::new(),name:"catalog.auto_search".into(),arguments:json!({"query":"file.read","required_capabilities":[]})},Some(&mut helper),102).unwrap();
        let CumulativeToolProposalDisposition::ControllerResult {result}=disposition else {panic!("search executed")};
        assert_eq!(result["effective_max_results"],5);assert_eq!(helper.calls,2);
        assert_eq!(result["activated_tools"].as_array().unwrap().len(),5.min(result["semantic_router"]["candidate_count"].as_u64().unwrap() as usize));
    }

    #[test]
    #[ignore = "requires isolated original-interface fixed-five environment"]
    fn original_interface_uses_fixed_five_helper_and_rejects_model_count() {
        assert_eq!(local_ai_core::tool_presentation::var("LOCAL_AI_TOOL_SCHEMA_MODE").as_deref(), Ok("current"));
        assert_eq!(super::super::fixed_helper_recommendations(), Some(5));
        struct FiveSelector { calls: usize }
        impl super::super::CumulativeSemanticToolSelector for FiveSelector {
            fn select_tool(&mut self, _: u64, _: &str, _: &[super::super::CumulativeSemanticToolCandidate], _: i64)
                -> Result<Option<super::super::CumulativeSemanticToolSelection>, String> { panic!("expected multi-select") }
            fn select_tools(&mut self, _: u64, _: &str, candidates: &[super::super::CumulativeSemanticToolCandidate], limit: usize, _: i64)
                -> Result<Option<super::super::CumulativeSemanticToolSelection>, String> {
                self.calls += 1; assert_eq!(limit, 5);
                let mut names = candidates.iter().take(limit).map(|c| c.name.clone()).collect::<Vec<_>>();
                Ok(Some(super::super::CumulativeSemanticToolSelection { tool: names.remove(0), additional_tools: names, evidence_sha256: Sha256Digest::hash(b"native five") }))
            }
        }
        let (catalog, mut surface, focus) = fixture();
        surface.requested_tool_schemas = None;
        surface.bind_schema_mode_from_environment().unwrap();
        surface.bind_automatic_recommendation_limit(5).unwrap();
        let mut helper = FiveSelector { calls: 0 };
        surface.prepare_automatic_discovery("read write patch file content", &mut helper, 100).unwrap();
        assert_eq!(helper.calls, 1);
        let mut restored = CumulativeModelToolSurface::restore(&catalog, surface.scope.clone(), &focus, &surface.state()).unwrap();
        let disposition = restored.propose_with_semantic_selector(&ToolCallProposal { call_id: MessageId::new(), name: "catalog.auto_search".into(), arguments: json!({"query":"file content", "max_results":1}) }, Some(&mut helper), 101).unwrap();
        let CumulativeToolProposalDisposition::ControllerResult { result } = disposition else {panic!("search executed")};
        assert_eq!(result["status"], "failed"); assert_eq!(helper.calls, 1);
    }

    #[test]
    fn requested_manual_and_helper_fallback_honor_request_count_without_duplicate_tools() {
        struct InvalidSelector;
        impl super::super::CumulativeSemanticToolSelector for InvalidSelector {
            fn select_tool(
                &mut self,
                _: u64,
                _: &str,
                _: &[super::super::CumulativeSemanticToolCandidate],
                _: i64,
            ) -> Result<Option<super::super::CumulativeSemanticToolSelection>, String> {
                Ok(Some(super::super::CumulativeSemanticToolSelection {
                    tool: ToolName::parse("file.read").unwrap(),
                    additional_tools: vec![ToolName::parse("file.read").unwrap()],
                    evidence_sha256: Sha256Digest::hash(b"duplicate"),
                }))
            }
        }
        for automatic in [false, true] {
            let (_, mut surface, _) = fixture();
            let mut selector = InvalidSelector;
            let disposition = surface.propose_with_semantic_selector(&ToolCallProposal {
                call_id: MessageId::new(), name: if automatic {"catalog.auto_search"} else {"catalog.search"}.into(),
                arguments: json!({"query":"file content read write patch", "required_capabilities":[], "max_results":4}),
            }, Some(&mut selector), 100).unwrap();
            let CumulativeToolProposalDisposition::ControllerResult { result } = disposition else {
                panic!("search executed action")
            };
            let selected = result["activated_tools"].as_array().unwrap();
            assert_eq!(selected.len(), 4);
            assert_eq!(
                selected
                    .iter()
                    .map(|value| value.as_str().unwrap())
                    .collect::<std::collections::BTreeSet<_>>()
                    .len(),
                4
            );
            if automatic {
                assert!(result["semantic_router"]["helper_failure"].is_string());
            }
        }
        let (_, mut surface, _) = fixture();
        for count in [0, 33] {
            let disposition = surface.propose(&ToolCallProposal {
                call_id: MessageId::new(), name: "catalog.search".into(),
                arguments: json!({"query":"file", "required_capabilities":[], "max_results":count}),
            }).unwrap();
            let CumulativeToolProposalDisposition::ControllerResult { result } = disposition else {
                panic!("search executed action")
            };
            assert_eq!(result["error_code"], "invalid_discovery_arguments");
            assert!(
                surface
                    .requested_tool_schemas
                    .as_ref()
                    .unwrap()
                    .active
                    .is_empty()
            );
        }
    }

    #[test]
    fn requested_read_required_recovery_loads_read_without_executing_or_locking_search() {
        let (_, mut surface, _) = fixture();
        request(&mut surface, "file.patch");
        surface
            .record_settled_tool_outcome("file.patch", false)
            .unwrap();
        surface.focus_recoverable_tool("file.read").unwrap();
        assert!(surface.requested_contains("file.patch"));
        assert!(surface.requested_contains("file.read"));
        assert!(
            surface
                .selected_tools()
                .iter()
                .any(|name| name.as_str() == "catalog.search")
        );
        let before = surface.state();
        let outcome = surface
            .propose(&ToolCallProposal {
                call_id: MessageId::new(),
                name: "file.read".into(),
                arguments: json!({"path":"core.py","start_line":1,"end_line":40}),
            })
            .unwrap();
        assert!(matches!(
            outcome,
            CumulativeToolProposalDisposition::ActionProposal { .. }
        ));
        assert_eq!(
            before.requested_tool_schemas,
            surface.state().requested_tool_schemas
        );
        surface
            .record_settled_tool_outcome("file.read", true)
            .unwrap();
        assert!(surface.requested_contains("file.read"));
        assert!(surface.requested_contains("file.patch"));
        surface.record_settled_tool_outcome("file.patch", true).unwrap();
        assert!(surface.requested_tool_schemas.as_ref().unwrap().active.is_empty());
    }

    #[test]
    fn requested_pending_and_finished_lifetimes_survive_restart_without_replaying_calls() {
        let (catalog, mut surface, focus) = fixture();
        request(&mut surface, "file.read");
        request(&mut surface, "file.patch");
        let state = surface.state();
        let encoded = serde_json::to_vec(&state).unwrap();
        let state: CumulativeModelToolSurfaceState = serde_json::from_slice(&encoded).unwrap();
        let mut restored =
            CumulativeModelToolSurface::restore(&catalog, surface.scope.clone(), &focus, &state)
                .unwrap();
        assert_eq!(surface.selected_tools(), restored.selected_tools());
        restored
            .record_settled_tool_outcome("file.read", true)
            .unwrap();
        let state = restored.state();
        let restored =
            CumulativeModelToolSurface::restore(&catalog, surface.scope.clone(), &focus, &state)
                .unwrap();
        assert!(restored.requested_contains("file.read"));
        assert!(restored.requested_contains("file.patch"));
    }

    #[test]
    fn requested_native_controls_expire_but_keep_history_renderable() {
        let (_, mut surface, _) = fixture();
        request(&mut surface, "goal.status");
        assert!(surface.requested_contains("goal.status"));
        surface.finish_requested_tool("goal.status");
        assert!(!surface.requested_contains("goal.status"));
        assert!(
            surface
                .historical_tool_names()
                .iter()
                .any(|name| name == "goal")
        );
    }

    #[test]
    fn read_patch_continuation_crosses_files_and_restart_without_rediscovery() {
        for version in [super::super::REQUESTED_TOOL_SCHEMA_STATE_VERSION,
            super::super::NUMBERED_ARGUMENT_STATE_VERSION, super::super::READABLE_ARGUMENT_STATE_VERSION] {
            let (catalog, mut surface, focus) = fixture();
            surface.state_version = version;
            let found = request(&mut surface, "file.patch");
            assert!(found["loaded_tools"].as_array().unwrap().contains(&json!("file.read")));
            for (name, input) in [
                ("file.read", json!({"path":"one.py","start_line":1,"end_line":20})),
                ("file.read", json!({"path":"one.py","start_line":21,"end_line":40})),
                ("file.patch", json!({"path":"one.py","edits":[{"old":"before","new":"after"}]})),
                ("file.read", json!({"path":"two.py"})),
                ("file.patch", json!({"path":"two.py","edits":[{"old":"before","new":"after"}]})),
            ] {
                for raw in ["file.read", "file.patch"] {
                    assert!(surface.selected_tools().iter().any(|tool| tool.as_str() == raw));
                }
                assert!(matches!(surface.propose(&ToolCallProposal {
                    call_id:MessageId::new(), name:name.into(), arguments:input,
                }).unwrap(), CumulativeToolProposalDisposition::ActionProposal { .. }));
                surface.record_settled_tool_outcome(name, true).unwrap();
                let state = surface.state();
                let state = serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
                let restored = CumulativeModelToolSurface::restore(&catalog, surface.scope.clone(), &focus, &state).unwrap();
                assert_eq!(restored.selected_tools(), surface.selected_tools());
                surface = restored;
            }
            request(&mut surface, "process.run");
            surface.record_settled_tool_outcome("process.run", true).unwrap();
            assert!(!surface.requested_contains("file.read"));
            assert!(!surface.requested_contains("file.patch"));
        }
    }

    #[test]
    fn edit_companion_does_not_force_reading_or_drop_failed_requests() {
        let (_, mut read_only, _) = fixture();
        request(&mut read_only, "file.read");
        assert!(!read_only.requested_contains("file.patch"));
        read_only.record_settled_tool_outcome("file.read", true).unwrap();
        assert!(!read_only.requested_contains("file.read"));

        let (_, mut edit, _) = fixture();
        request(&mut edit, "file.patch");
        // A known exact target can be patched directly; no read gate is added.
        assert!(matches!(edit.propose(&ToolCallProposal {call_id:MessageId::new(),
            name:"file.patch".into(), arguments:json!({"path":"one.py","edits":[{"old":"x","new":"y"}]}),
        }).unwrap(), CumulativeToolProposalDisposition::ActionProposal { .. }));
        edit.record_settled_tool_outcome("file.patch", false).unwrap();
        request(&mut edit, "process.run");
        edit.record_settled_tool_outcome("process.run", true).unwrap();
        assert!(edit.requested_contains("file.patch"));
        assert!(edit.requested_contains("file.read"));
    }

    #[test]
    fn paged_reader_stays_loaded_across_restore_until_its_final_page() {
        for numbered in [false, true] {
            let (catalog, mut surface, focus) = fixture();
            if numbered { surface.state_version = super::super::NUMBERED_ARGUMENT_STATE_VERSION; }
            let baseline = catalog.receipt().integrity_sha256;
            request(&mut surface, "file.read");
            for (end, next) in [(128, 129), (256, 257), (384, 385)] {
                surface.synchronize_paged_read("file.read", &json!({
                    "truncated":true,"end_line":end,"next_start_line":next,"total_lines":548}));
                surface.record_settled_tool_outcome("file.read", true).unwrap();
                let state = serde_json::from_slice(&serde_json::to_vec(&surface.state()).unwrap()).unwrap();
                surface = CumulativeModelToolSurface::restore(&catalog, surface.scope.clone(), &focus, &state).unwrap();
                assert!(surface.selected_tools().iter().any(|name| name.as_str() == "file.read"));
                assert!(!surface.requested_contains("file.patch"));
                assert_eq!(surface.catalog_integrity_sha256, baseline);
            }
            surface.synchronize_paged_read("file.read", &json!({
                "truncated":false,"end_line":548,"next_start_line":null,"total_lines":548}));
            surface.record_settled_tool_outcome("file.read", true).unwrap();
            assert!(!surface.requested_contains("file.read"));
        }
    }

    #[test]
    fn paged_reader_releases_after_a_different_success_but_preserves_failed_retry() {
        let (_, mut surface, _) = fixture();
        request(&mut surface, "file.read");
        surface.synchronize_paged_read("file.read", &json!({
            "truncated":true,"end_line":128,"next_start_line":129,"total_lines":548}));
        surface.record_settled_tool_outcome("file.read", true).unwrap();
        surface.record_settled_tool_outcome("file.read", false).unwrap();
        assert!(surface.requested_contains("file.read"));
        request(&mut surface, "process.run");
        assert!(surface.requested_contains("file.read"));
        surface.record_settled_tool_outcome("process.run", true).unwrap();
        assert!(!surface.requested_contains("file.read"));
        assert!(!surface.state().requested_tool_schemas.unwrap().paged_file_read);
    }

    #[test]
    fn paged_reader_edit_pair_ends_without_blocking_next_discovery() {
        struct ExecutionSelector { calls: usize }
        impl super::super::CumulativeSemanticToolSelector for ExecutionSelector {
            fn select_tool(&mut self, _:u64, _:&str, _:&[super::super::CumulativeSemanticToolCandidate], _:i64)
                -> Result<Option<super::super::CumulativeSemanticToolSelection>,String> { panic!("requested discovery uses select_tools") }
            fn select_tools(&mut self, _:u64, _:&str, candidates:&[super::super::CumulativeSemanticToolCandidate], _:usize, _:i64)
                -> Result<Option<super::super::CumulativeSemanticToolSelection>,String> {
                self.calls += 1;
                let tool = candidates.iter().find(|c| c.name.as_str()=="process.run").expect("execution must be a qualified discovery candidate").name.clone();
                Ok(Some(super::super::CumulativeSemanticToolSelection { tool, additional_tools:vec![], evidence_sha256:Sha256Digest::hash(b"ended-paged-read-execution-selection") }))
            }
        }
        for numbered in [false,true] {
            let (catalog,mut surface,focus)=fixture();
            if numbered { surface.state_version=super::super::NUMBERED_ARGUMENT_STATE_VERSION; }
            surface.requested_tool_schemas.as_mut().unwrap().direct_name_loading=true;
            surface.bind_automatic_recommendation_limit(1).unwrap();
            let load=|surface:&mut CumulativeModelToolSurface, name:&str| {
                assert!(matches!(surface.propose(&ToolCallProposal {call_id:MessageId::new(),name:CATALOG_LOAD_TOOL.into(),arguments:json!({"name":name})}).unwrap(),CumulativeToolProposalDisposition::ControllerResult{..}));
                // The platform settles controller-only schema loads too.
                surface.finish_requested_tool(CATALOG_LOAD_TOOL);
            };
            load(&mut surface,"file.read");
            surface.synchronize_paged_read("file.read",&json!({"truncated":true,"end_line":128,"next_start_line":129,"total_lines":548}));
            surface.record_settled_tool_outcome("file.read",true).unwrap();
            assert!(surface.requested_contains("file.read"));
            load(&mut surface,"file.patch");
            surface.record_settled_tool_outcome("file.patch",true).unwrap();
            assert!(surface.requested_contains("file.read"),"reader remains available through the active editing pair");
            let state=serde_json::from_slice(&serde_json::to_vec(&surface.state()).unwrap()).unwrap();
            surface=CumulativeModelToolSurface::restore(&catalog,surface.scope.clone(),&focus,&state).unwrap();
            surface.bind_automatic_recommendation_limit(1).unwrap();
            load(&mut surface,"process.run");
            surface.record_settled_tool_outcome("process.run",false).unwrap();
            assert!(surface.requested_contains("process.run"),"failed execution retains its retry schema");
            surface.record_settled_tool_outcome("process.run",true).unwrap();
            assert!(!surface.requested_contains("file.read"),"ended page/edit reader must not remain a deliberate pending request");
            let mut selector=ExecutionSelector{calls:0};
            surface.prepare_automatic_discovery("run cargo tests using process.run to verify the repaired code",&mut selector,100).unwrap();
            assert_eq!(selector.calls,1,"an ended reader must not suppress the next recommendation");
            assert_eq!(surface.automatic_discovery().unwrap().result["recommended_tools"],json!(["process.run"]));
            assert!(!surface.selected_tools().iter().any(|t|t.as_str()=="process.run"));
            load(&mut surface,"process.run");
            assert!(surface.selected_tools().iter().any(|t|t.as_str()=="process.run"));
        }
    }

    #[test]
    fn paged_reader_requires_consistent_typed_continuation_metadata() {
        for output in [json!({}),json!({"truncated":true,"end_line":128,"next_start_line":"129","total_lines":548}),
            json!({"truncated":true,"end_line":128,"next_start_line":128,"total_lines":548}),
            json!({"truncated":true,"end_line":128,"next_start_line":129,"total_lines":128}),
            json!({"truncated":false,"end_line":128,"next_start_line":129,"total_lines":548}),
            json!({"truncated":true,"end_line":u64::MAX,"next_start_line":1,"total_lines":u64::MAX})] {
            let (_, mut surface, _) = fixture();
            request(&mut surface, "file.read");
            surface.synchronize_paged_read("file.read", &output);
            surface.record_settled_tool_outcome("file.read", true).unwrap();
            assert!(!surface.requested_contains("file.read"), "{output}");
        }
    }

    #[test]
    fn historical_pending_patch_keeps_its_exact_surface_without_new_pair_metadata() {
        let (catalog, mut surface, focus) = fixture();
        request(&mut surface, "file.patch");
        let mut old = surface.state();
        old.requested_tool_schemas.as_mut().unwrap().read_patch_session = false;
        let encoded = serde_json::to_value(&old).unwrap();
        assert!(encoded["requested_tool_schemas"].get("read_patch_session").is_none());
        let restored = CumulativeModelToolSurface::restore(&catalog, surface.scope.clone(), &focus, &old).unwrap();
        assert_eq!(restored.state(), old);
        assert!(!restored.requested_contains("file.read"));
        assert!(!restored.selected_tools().iter().any(|name| name.as_str() == "file.read"));
        assert!(restored.requested_contains("file.patch"));
    }

    #[test]
    fn unused_automatic_advice_allows_new_job_observation_after_restart() {
        struct JobSelector { calls: usize }
        impl super::super::CumulativeSemanticToolSelector for JobSelector {
            fn select_tool(
                &mut self, _: u64, _: &str,
                _: &[super::super::CumulativeSemanticToolCandidate], _: i64,
            ) -> Result<Option<super::super::CumulativeSemanticToolSelection>, String> {
                panic!("multi-tool recommendations expected");
            }
            fn select_tools(
                &mut self, _: u64, query: &str,
                candidates: &[super::super::CumulativeSemanticToolCandidate],
                limit: usize, _: i64,
            ) -> Result<Option<super::super::CumulativeSemanticToolSelection>, String> {
                self.calls += 1;
                let required: &[&str] = if query.starts_with("Observe") {
                    &["process.job"]
                } else {
                    &["process.job", "research.select"]
                };
                let mut selected = required.iter().map(|raw| {
                    candidates.iter().find(|candidate| candidate.name.as_str() == *raw)
                        .unwrap_or_else(|| panic!("missing candidate {raw}" )).name.clone()
                }).collect::<Vec<_>>();
                for candidate in candidates {
                    if selected.len() == limit { break; }
                    if !selected.contains(&candidate.name) { selected.push(candidate.name.clone()); }
                }
                Ok(Some(super::super::CumulativeSemanticToolSelection {
                    tool: selected.remove(0), additional_tools: selected,
                    evidence_sha256: Sha256Digest::hash(b"job-observation-refresh"),
                }))
            }
        }
        for numbered in [false, true] {
            let (catalog, mut surface, focus) = fixture();
            if numbered { surface.state_version = super::super::NUMBERED_ARGUMENT_STATE_VERSION; }
            surface.bind_resource_availability(resource_fixture(false));
            surface.bind_automatic_recommendation_limit(5).unwrap();
            let mut helper = JobSelector { calls: 0 };
            surface.prepare_automatic_discovery(
                "Research web sources and start a background process job command",
                &mut helper, 1,
            ).unwrap();
            assert!(surface.requested_contains("research.select"));
            assert!(surface.requested_contains("process.job"));
            surface.record_settled_tool_outcome("process.job", true).unwrap();
            assert!(!surface.requested_contains("process.job"));
            assert!(surface.automatic_discovery().is_none(), "settled advice must not remain current");
            let state = surface.state();
            surface = CumulativeModelToolSurface::restore(
                &catalog, surface.scope.clone(), &focus, &state,
            ).unwrap();
            assert_eq!(surface.state(), state);
            surface.bind_resource_availability(resource_fixture(true));
            surface.bind_automatic_recommendation_limit(5).unwrap();
            surface.prepare_automatic_discovery(
                "Observe completed background process job status and output",
                &mut helper, 2,
            ).unwrap();
            assert_eq!(helper.calls, 2, "unused advice must not block new discovery");
            assert!(surface.requested_contains("research.select"), "pending schemas are not evicted");
            assert!(surface.requested_contains("process.job"));
            let refreshed = surface.state();
            let mut restored = CumulativeModelToolSurface::restore(
                &catalog, surface.scope.clone(), &focus, &refreshed,
            ).unwrap();
            assert_eq!(restored.state(), refreshed);
            assert!(matches!(restored.propose(&ToolCallProposal {
                call_id: MessageId::new(), name: "process.job".into(), arguments: json!({}),
            }).unwrap(), CumulativeToolProposalDisposition::ActionProposal { .. }));
            assert!(restored.requested_contains("research.select"));
        }
    }

    #[test]
    fn automatic_advice_preserves_deliberate_retry_and_unfinished_write_schemas() {
        for (raw, partial_write) in [("file.patch", false), ("file.write", true)] {
            let (catalog, mut surface, focus) = fixture();
            let name = ToolName::parse(raw).unwrap();
            surface.focus_requested_recommendation(&name).unwrap();
            assert!(surface.requested_tool_schemas.as_ref().unwrap().automatic.contains(&name));
            if partial_write {
                surface.bind_draft_append_ready(true).unwrap();
                surface.record_settled_tool_outcome(raw, true).unwrap();
            } else {
                // Manual choice promotes the suggested schema to a deliberate request.
                request(&mut surface, raw);
                surface.record_settled_tool_outcome(raw, false).unwrap();
            }
            assert!(surface.requested_contains(raw));
            assert!(!surface.requested_tool_schemas.as_ref().unwrap().automatic.contains(&name));
            // A later automatic suggestion must not demote that deliberate request.
            surface.focus_requested_recommendation(&name).unwrap();
            let state = surface.state();
            let restored = CumulativeModelToolSurface::restore(
                &catalog, surface.scope.clone(), &focus, &state,
            ).unwrap();
            assert_eq!(restored.state(), state);
            assert!(restored.requested_contains(raw));
            assert!(!restored.requested_tool_schemas.as_ref().unwrap().automatic.contains(&name));
        }
    }

    #[test]
    fn historical_requested_schema_state_is_exact_and_forged_advice_is_rejected() {
        let (catalog, mut surface, focus) = fixture();
        request(&mut surface, "file.read");
        let old = surface.state();
        assert_eq!(serde_json::to_value(&old).unwrap()["requested_tool_schemas"],
            json!({"active":["file.read"]}));
        let restored = CumulativeModelToolSurface::restore(
            &catalog, surface.scope.clone(), &focus, &old,
        ).unwrap();
        assert_eq!(restored.state(), old);
        for automatic in [vec!["file.patch"], vec!["file.read", "file.read"]] {
            let mut forged = old.clone();
            forged.requested_tool_schemas.as_mut().unwrap().automatic = automatic.into_iter()
                .map(|name| ToolName::parse(name).unwrap()).collect();
            assert!(CumulativeModelToolSurface::restore(
                &catalog, surface.scope.clone(), &focus, &forged,
            ).is_err());
        }
    }

    #[test]
    fn requested_pending_schema_is_not_replaced_by_initial_automatic_recommendation() {
        struct UnexpectedSearch;
        impl super::super::CumulativeSemanticToolSelector for UnexpectedSearch {
            fn select_tool(
                &mut self,
                _: u64,
                _: &str,
                _: &[super::super::CumulativeSemanticToolCandidate],
                _: i64,
            ) -> Result<Option<super::super::CumulativeSemanticToolSelection>, String> {
                panic!("automatic discovery replaced a pending request");
            }
        }
        let (_, mut surface, _) = fixture();
        request(&mut surface, "file.patch");
        let before = surface.state();
        surface
            .prepare_automatic_discovery(
                "Run Python commands and inspect project files",
                &mut UnexpectedSearch,
                1,
            )
            .unwrap();
        assert_eq!(surface.state(), before);
    }

    #[test]
    fn requested_field_does_not_change_legacy_checkpoint_serialization() {
        let (catalog, mut surface, focus) = fixture();
        surface.requested_tool_schemas = None;
        surface.state_version = super::super::SINGLE_TOOL_SCHEMA_STATE_VERSION;
        let state = surface.state();
        let value = serde_json::to_value(&state).unwrap();
        assert!(value.get("requested_tool_schemas").is_none());
        let restored =
            CumulativeModelToolSurface::restore(&catalog, surface.scope.clone(), &focus, &state)
                .unwrap();
        assert_eq!(restored.state(), state);
    }

    #[test]
    fn requested_restart_rejects_duplicate_hidden_and_unknown_schemas() {
        let (catalog, mut surface, focus) = fixture();
        request(&mut surface, "file.read");
        for raw in [
            "catalog.search",
            "workspace.candidate.promote",
            "unknown.fake",
            "file.read",
        ] {
            let mut state = surface.state();
            state
                .requested_tool_schemas
                .as_mut()
                .unwrap()
                .active
                .push(ToolName::parse(raw).unwrap());
            assert!(
                CumulativeModelToolSurface::restore(
                    &catalog,
                    surface.scope.clone(),
                    &focus,
                    &state
                )
                .is_err(),
                "{raw}"
            );
        }
    }
}

impl CumulativeModelToolSurface {
    pub fn load_resource_recovery_tools(&mut self) -> Result<(), CumulativeToolSurfaceError> {
        if self.requested_tool_schemas.is_none() { return Ok(()); }
        let tools = self.resource_availability.as_ref().map(|r| r.recovery_tools.clone()).unwrap_or_default();
        for raw in tools {
            let name = ToolName::parse(&raw).map_err(|_| CumulativeToolSurfaceError::InvalidDiscoveryHandoff)?;
            if !self.requested_contains(&raw) && self.resource_applicable(&name) {
                self.focus_requested_tool(&name)?;
            }
        }
        Ok(())
    }

    pub fn synchronize_paged_read(&mut self, raw: &str, output: &serde_json::Value) {
        if raw != "file.read" { return; }
        let Some(pending) = self.requested_tool_schemas.as_mut() else { return; };
        pending.paged_file_read = output["truncated"] == true
            && output["end_line"].as_u64().zip(output["next_start_line"].as_u64())
                .zip(output["total_lines"].as_u64())
                .is_some_and(|((end, next), total)| end > 0 && end.checked_add(1) == Some(next) && next <= total);
        if pending.paged_file_read {
            let name = ToolName::parse(raw).expect("known file-read tool");
            if !pending.active.contains(&name) { pending.active.push(name.clone()); }
            // The model used the reader; this is no longer unused advice.
            pending.automatic.retain(|tool| tool != &name);
        }
    }

    pub(super) fn requested_contains(&self, raw: &str) -> bool {
        if self.direct_simple_tool(raw) {
            return ToolName::parse(raw).ok().is_some_and(|n|self.single_definition(&n).is_some());
        }
        if self.direct_plan_read() && raw==crate::cumulative_tactical_plan::PLAN_READ_TOOL {
            return ToolName::parse(raw).ok().is_some_and(|n|self.single_definition(&n).is_some());
        }
        if self.direct_goal_controls() && crate::cumulative_goal_control::is_goal_control(raw) {
            return ToolName::parse(raw).ok().is_some_and(|n|self.single_definition(&n).is_some());
        }
        self.requested_tool_schemas
            .as_ref()
            .is_some_and(|pending| pending.active.iter().any(|name| name.as_str() == raw)
                || pending.read_patch_session && matches!(raw, "file.read" | "file.patch")
                || pending.browser_session && raw == "browser.action")
    }

    pub fn finish_requested_tool(&mut self, raw: &str) {
        // A returned chunk is not the end of a file operation. Fresh turns
        // also restore this continuation from the authoritative draft store.
        self.automatic_discovery = None;
        if self.permanent_guidance() { return; }
        let release=self.requested_tool_schemas.as_ref().and_then(|p|p.success_unload_policy).is_some_and(|p|p.releases(raw));
        if self.requested_tool_schemas.as_ref().is_some_and(|p|p.retain_until_replaced)
            && !release
            && !matches!(raw, local_ai_tools::ARTIFACT_IMPORT_TOOL | local_ai_tools::ARTIFACT_DOWNLOAD_TOOL)
        {
            return;
        }
        if let Some(pending) = self.requested_tool_schemas.as_mut() {
            if raw.starts_with("browser.") && raw != "browser.session.close" {
                pending.browser_session = true;
            }
            if raw == "file.read" && pending.paged_file_read { return; }
            if raw != "file.read" && pending.paged_file_read {
                pending.paged_file_read = false;
                // The page continuation ended. An editing pair independently
                // keeps its reader callable; retaining this completed request
                // as deliberate would suppress discovery after that pair ends.
                pending.active.retain(|name| name.as_str() != "file.read");
                pending.automatic.retain(|name| name.as_str() != "file.read");
            }
        }
        if raw == "file.write" && self.draft_append_ready == Some(true) {
            return;
        }
        if local_ai_tools::process::names::is_tool(raw) && self.resource_availability.as_ref()
            .and_then(|r|r.allowed_targets.get(raw)).and_then(|f|f.get("cancel")).is_some_and(|ids|!ids.is_empty()) {
            if let Some(pending)=self.requested_tool_schemas.as_mut() {
                let name=ToolName::parse(raw).expect("worker tool");
                if !pending.automatic.contains(&name){pending.automatic.push(name);}
            }
            return;
        }
        if let Some(pending) = &mut self.requested_tool_schemas {
            if raw == "file.read" && pending.read_patch_session {
                // Reading through the offered editing pair is an actual model
                // choice; promote its patch continuation beyond unused advice.
                pending.automatic.retain(|name| name.as_str() != "file.patch");
            }
            // A successful different operation ends the editing continuation.
            // Independently pending requests (including failed patches) remain.
            let pending_patch = pending.active.iter().any(|name| name.as_str() == "file.patch")
                && !pending.automatic.iter().any(|name| name.as_str() == "file.patch");
            if !matches!(raw, "file.read" | "file.patch") && !pending_patch {
                pending.read_patch_session = false;
            }
            for slot in &mut pending.slots {if slot.as_ref().is_some_and(|n|n.as_str()==raw){*slot=None;}}
            pending.active.retain(|name| name.as_str() != raw);
            pending.automatic.retain(|name| name.as_str() != raw);
        }
    }

    pub(super) fn focus_requested_recommendation(
        &mut self,
        name: &ToolName,
    ) -> Result<(), CumulativeToolSurfaceError> {
        let pending = self.requested_tool_schemas.as_ref()
            .ok_or(CumulativeToolSurfaceError::InvalidDiscoveryHandoff)?;
        let deliberate = pending.active.contains(name) && !pending.automatic.contains(name);
        self.focus_requested_tool(name)?;
        // Recommending an already deliberate request does not demote it.
        if !deliberate {
            let pending = self.requested_tool_schemas.as_mut().expect("requested schema mode");
            pending.automatic.push(name.clone());
        }
        Ok(())
    }

    pub(super) fn focus_requested_tool(
        &mut self,
        name: &ToolName,
    ) -> Result<(), CumulativeToolSurfaceError> {
        if self.single_definition(name).is_none() {
            return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff);
        }
        // Internal recovery/recommendation loads obey the same LRU policy as
        // direct model calls. A full cache is ordinary state, not bad identity.
        if !is_controller_tool(name.as_str()) && !self.direct_simple_tool(name.as_str())
            && self.requested_tool_schemas.as_ref().is_some_and(|p| p.automatic_lru
                && p.slot_capacity.is_some() && p.slots.iter().all(Option::is_some)
                && !p.slots.iter().any(|s| s.as_ref() == Some(name)))
        {
            let call = ToolCallProposal {call_id: MessageId::new(), name: CATALOG_LOAD_TOOL.into(), arguments: json!({"name":name})};
            let super::CumulativeToolProposalDisposition::ControllerResult { result } = self.load_slots(&call)? else {
                return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff);
            };
            if result["status"] != "passed" {return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff);}
            self.requested_tool_schemas.as_mut().expect("validated schema mode").last_automatic_load = Some(json!({
                "call_id":call.call_id,"tool":name,"reason":"platform_schema_recovery",
                "replaced":result["replaced"],"loaded":result["loaded_tool_slots"]["loaded"],
                "meaning":"Definition transition only; no project action was executed."
            }));
        }
        let free_slot=if !is_controller_tool(name.as_str()) {
            if let Some(p)=self.requested_tool_schemas.as_ref().filter(|p|p.slot_capacity.is_some()) {
                if p.slots.iter().any(|s|s.as_ref()==Some(name)){None}
                else {Some(p.slots.iter().position(Option::is_none).ok_or(CumulativeToolSurfaceError::InvalidDiscoveryHandoff)?)}
            } else {None}
        } else {None};
        if !is_controller_tool(name.as_str()) {
            // Runtime cache eviction is independent of request lifetimes.
            // Reloading a catalog entry never executes the requested operation.
            let loaded = self.environment.execute(
                &ToolCallProposal {
                    call_id: MessageId::new(),
                    name: CATALOG_LOAD_TOOL.into(),
                    arguments: json!({"name":name}),
                },
                &mut || false,
            )?;
            if loaded["status"] != "passed" {
                return Err(CumulativeToolSurfaceError::InvalidDiscoveryHandoff);
            }
        }
        let pending = self
            .requested_tool_schemas
            .as_mut()
            .ok_or(CumulativeToolSurfaceError::InvalidDiscoveryHandoff)?;
        if pending.retain_until_replaced && pending.slot_capacity.is_none() && !is_controller_tool(name.as_str()) {
            pending.active.retain(|n| is_controller_tool(n.as_str()));
            pending.automatic.clear();
            pending.read_patch_session = false;
            pending.paged_file_read = false;
            pending.browser_session = false;
        }
        if let Some(slot)=free_slot {pending.slots[slot]=Some(name.clone());}
        if !pending.active.contains(name) {
            pending.active.push(name.clone());
        }
        if name.as_str() == "file.patch" && !pending.retain_until_replaced {
            pending.read_patch_session = true;
        }
        // An actual call, manual choice or authoritative continuation owns its
        // schema until it succeeds; failed calls and partial writes retain it.
        pending.automatic.retain(|automatic| automatic != name);
        // Prior recommendations are historical once the callable set changes.
        // Automatic discovery installs its new receipt after loading schemas.
        self.automatic_discovery = None;
        self.post_discovery_tool = None;
        self.post_discovery_allows_load = false;
        self.clear_routed_route();
        Ok(())
    }
}
