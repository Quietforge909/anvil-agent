//! CPU-only facade checks against the complete retained runtime catalog.
use super::*;
use local_ai_core::{PlanId, tool_interface, tool_numbered as numbered};
use serde_json::json;

fn definitions() -> (CumulativeToolCatalog, Vec<ToolDefinition>) {
    let catalog = crate::runtime_catalog::full_catalog_stress_fixture();
    let names = catalog
        .catalog()
        .registrations()
        .iter()
        .filter(|tool| {
            tool_interface::route(tool.descriptor.name.as_str()).is_some()
                || tool.descriptor.name.as_str() == PROCESS_RUN_TOOL
        })
        .map(|tool| tool.descriptor.name.clone())
        .chain(
            [
                CHECKLIST_TOOL,
                PROBLEMS_TOOL,
                PLAN_READ_TOOL,
                PLAN_SET_TOOL,
                PLAN_UPDATE_TOOL,
                local_ai_tools::CATALOG_SEARCH_TOOL,
                crate::cumulative_tool_surface::CATALOG_AUTO_SEARCH_TOOL,
                local_ai_tools::CATALOG_LOAD_TOOL,
            ]
            .into_iter()
            .map(|name| ToolName::parse(name).unwrap()),
        )
        .chain(
            crate::cumulative_goal_control::GOAL_TOOLS
                .into_iter()
                .map(|name| ToolName::parse(name).unwrap()),
        )
        .collect::<Vec<_>>();
    let definitions = selected_model_tools(&catalog, &names).unwrap();
    (catalog, definitions)
}

#[test]
fn full_baseline_projects_to_fourteen_closed_current_families() {
    let (catalog, native) = definitions();
    let projected = tool_interface::project(&native).unwrap();
    let names = projected
        .iter()
        .map(|tool| tool.name.as_str())
        .collect::<BTreeSet<_>>();
    assert_eq!(names, tool_interface::NAMES.into_iter().collect());
    assert_eq!(catalog.receipt().family_tools.len(), 12);
    for definition in &projected {
        ToolSchemaValidator::compile(&definition.input_schema, ToolSchemaLimits::default())
            .unwrap_or_else(|error| panic!("{}: {error}", definition.name));
        assert!(
            !definition.input_schema.to_string().contains("$ref"),
            "{} retained a colliding reference",
            definition.name
        );
        // R269 owner-approved source-grounding guidance is retained verbatim
        // in the research facade. Keep its bounded budget without deleting
        // accepted evidence/uncertainty/quote requirements to fit an old cap.
        // R424 accepted the explicit research operation guide within the real
        // 2048-byte catalog bound; never trim its capabilities to fit an old cap.
        // The accepted stable file writer/read/patch guide is 1158 bytes.
        // Preserve its full contract within the actual 2048-byte catalog bound.
        let description_budget=if matches!(definition.name.as_str(),"research"|"file") {2048}else{1100};
        assert!(
            definition.description.len() < description_budget,
            "{}: {} bytes\n{}",
            definition.name,
            definition.description.len(),
            definition.description
        );
    }
    assert!(
        catalog
            .catalog()
            .registrations()
            .iter()
            .any(|tool| tool.descriptor.name.as_str() == FILE_EDIT_TOOL),
        "retired model edit retains its replay executor"
    );
    assert!(!names.contains(FILE_EDIT_TOOL));
}

#[test]
fn real_writer_and_range_patch_payloads_expand_without_changing_content() {
    let (_, native) = definitions();
    let projected = tool_interface::project(&native).unwrap();
    let patch_schema = &native
        .iter()
        .find(|tool| tool.name == FILE_PATCH_TOOL)
        .unwrap()
        .input_schema;
    let patch_arguments = if patch_schema["properties"].get("ranges").is_some() {
        serde_json::json!({"action":"patch","path":"src/a.py","ranges":[{"start_line":1,"end_line":1,"new_lines":["changed"]}]})
    } else {
        serde_json::json!({"action":"patch","path":"src/a.py","hunks":[{"old_lines":["first"],"new_lines":["changed"]}]})
    };
    let read_schema = &native
        .iter()
        .find(|tool| tool.name == FILE_READ_TOOL)
        .unwrap()
        .input_schema;
    let read_arguments = if read_schema["properties"].get("start_line").is_some() {
        serde_json::json!({"action":"read","path":"src/a.py","start_line":1,"end_line":2})
    } else {
        serde_json::json!({"action":"read","path":"src/a.py"})
    };
    for arguments in [
        serde_json::json!({"action":"write","operation":"new","files":[{"path":"src/a.py","text":"first\nsecond\n","complete":true},{"path":"src/b.py","text":"second file","complete":false}]}),
        read_arguments,
        patch_arguments,
    ] {
        let raw = ToolCallProposal {
            call_id: MessageId::new(),
            name: "file".into(),
            arguments,
        };
        let bound = tool_interface::expand(&raw).unwrap().unwrap();
        assert!(
            tool_interface::validate_binding(&projected, &raw, &bound),
            "{}",
            raw.arguments
        );
        let definition = native.iter().find(|tool| tool.name == bound.name).unwrap();
        ToolSchemaValidator::compile(&definition.input_schema, ToolSchemaLimits::default())
            .unwrap()
            .validate(&bound.arguments)
            .unwrap();
        assert_eq!(raw.call_id, bound.call_id);
    }
}

#[test]
fn retained_source_operations_survive_the_current_research_family_facade() {
    let (_, native) = definitions();
    let public = tool_interface::project(&native).unwrap();
    for arguments in [
        serde_json::json!({"action":"select", "operation":"search_source",
            "document_sha256":Sha256Digest::hash(b"document"),"limit":4,
            "proximity":{"terms":["profit","sale"],"unit":"paragraph","before":2,"after":2,"preview_bytes":256}}),
        serde_json::json!({"action":"select", "operation":"read_source",
            "document_sha256":Sha256Digest::hash(b"document"),"byte_start":0,"byte_end":null,"max_bytes":8192}),
    ] {
        let call = ToolCallProposal {
            call_id: MessageId::new(),
            name: "research".into(),
            arguments,
        };
        let bound = tool_interface::expand(&call).unwrap().unwrap();
        assert!(tool_interface::validate_binding(&public, &call, &bound));
        assert_eq!(bound.name, "research.select");
        let definition = native.iter().find(|tool| tool.name == bound.name).unwrap();
        ToolSchemaValidator::compile(&definition.input_schema, ToolSchemaLimits::default())
            .unwrap()
            .validate(&bound.arguments)
            .unwrap();
    }
}

#[test]
fn rejected_writer_calls_name_missing_fields_without_guessing_an_operation() {
    let (_, native) = definitions();
    let public = tool_interface::project(&native).unwrap();
    let id = "018f0000-0000-7000-8000-000000000001";
    for (arguments, missing, valid) in [
        (
            serde_json::json!({"action":"write","files":[{"path":"a.py","text":"private source","complete":true}]}),
            vec!["operation"],
            false,
        ),
        (
            serde_json::json!({"action":"write","write_id":id,"offset":0,"text":"private source","complete":false}),
            vec!["operation"],
            false,
        ),
        (
            serde_json::json!({"action":"write","operation":"append","offset":0,"text":"private source","complete":false}),
            vec!["write_id"],
            false,
        ),
        (
            serde_json::json!({"action":"write","operation":"new","files":[{"path":"a.py","text":"private source","complete":true}]}),
            vec![],
            true,
        ),
        (
            serde_json::json!({"action":"write","operation":"append","write_id":id,"offset":0,"text":"private source","complete":false}),
            vec![],
            true,
        ),
        (
            serde_json::json!({"action":"write","operation":"unknown"}),
            vec![],
            false,
        ),
    ] {
        let raw = ToolCallProposal {
            call_id: MessageId::new(),
            name: "file".into(),
            arguments,
        };
        let original = raw.clone();
        assert_eq!(
            tool_interface::missing_binding_arguments(&public, &raw),
            missing
        );
        let bound = tool_interface::expand(&raw).unwrap().unwrap();
        assert_eq!(
            tool_interface::validate_binding(&public, &raw, &bound),
            valid
        );
        assert_eq!(raw, original, "diagnostics must not repair or mutate calls");
    }
    let raw = ToolCallProposal {
        call_id: MessageId::new(),
        name: "not_loaded".into(),
        arguments: serde_json::json!({"action":"write"}),
    };
    assert!(tool_interface::missing_binding_arguments(&public, &raw).is_empty());
}

#[test]
fn discovery_feedback_projects_schemas_but_preserves_load_identifiers() {
    let (_, native) = definitions();
    let read = native
        .iter()
        .find(|tool| tool.name == FILE_READ_TOOL)
        .unwrap();
    let retained = serde_json::json!({"tools":[read],"selected_tools":[FILE_READ_TOOL],"instruction":"Use file.read for a numbered range before file.patch.","text":"file.read is source content, leave it unchanged"});
    let view = tool_interface::present(&retained);
    assert_eq!(view["tools"][0]["name"], "file");
    assert_eq!(view["tools"][0]["action"], "read");
    assert_eq!(view["tools"][0]["native_name"], FILE_READ_TOOL);
    assert_eq!(view["text"], retained["text"]);
    let validator = ToolSchemaValidator::compile(
        &view["tools"][0]["input_schema"],
        ToolSchemaLimits::default(),
    )
    .unwrap();
    validator
        .validate(&serde_json::json!({"action":"read","path":"src/a.py"}))
        .unwrap();
    assert!(
        view["instruction"]
            .as_str()
            .unwrap()
            .contains("file(action=read)")
    );
}

#[test]
fn exact_public_binding_retains_origin_and_rejects_operation_tampering() {
    let (_, native) = definitions();
    let public = tool_interface::project(&native).unwrap();
    let raw = ToolCallProposal {
        call_id: MessageId::new(),
        name: "file".into(),
        arguments: serde_json::json!({"action":"read","path":"task.md"}),
    };
    let bound = tool_interface::expand(&raw).unwrap().unwrap();
    let evidence = ControllerBoundActionEvidence {
        numbered_tool: None,
        version: 2,
        kind: "unified_tool_interface_v2_binding".into(),
        model_turn_id: ModelTurnId::new(),
        raw_call: raw.clone(),
        bound_call: bound.clone(),
    };
    let record =
        decode_retained_controller_binding(serde_json::to_value(&evidence).unwrap()).unwrap();
    assert!(matches!(
        record,
        RetainedControllerBindingEvidence::UnifiedTool(_)
    ));
    assert!(tool_interface::validate_binding(
        &public,
        record.raw_call(),
        record.bound_call()
    ));
    let mut tampered = evidence;
    tampered.bound_call.name = FILE_WRITE_TOOL.into();
    assert!(decode_retained_controller_binding(serde_json::to_value(&tampered).unwrap()).is_err());
}

#[test]
fn owner_v2_hides_legacy_edit_and_restores_the_same_dynamic_surface() {
    let (catalog, _) = definitions();
    let scope = CumulativeToolSurfaceScope {
        owner_id: OwnerId::new(),
        task_id: TaskId::new(),
        plan_id: PlanId::new(),
        plan_revision: 1,
        plan_integrity_sha256: Sha256Digest::hash(b"plan"),
        node_id: PlanNodeId::new(),
    };
    let focus = local_ai_memory::PlanToolFocus {
        preferred_tools: vec![
            FILE_READ_TOOL.into(),
            FILE_PATCH_TOOL.into(),
            FILE_WRITE_TOOL.into(),
        ],
        allow_additional_tool_requests: true,
        reason: "v2 CPU audit".into(),
    };
    let mut surface = CumulativeModelToolSurface::open(&catalog, scope.clone(), &focus).unwrap();
    surface.bind_owner_monitoring(true);
    surface.upgrade_model_interface();
    let unavailable = surface
        .propose(&ToolCallProposal {
            call_id: MessageId::new(),
            name: local_ai_tools::CATALOG_LOAD_TOOL.into(),
            arguments: serde_json::json!({"name":FILE_EDIT_TOOL}),
        })
        .unwrap();
    assert!(matches!(
        unavailable,
        CumulativeToolProposalDisposition::ControllerResult { .. }
    ));
    assert!(
        !surface
            .selected_tools()
            .iter()
            .any(|tool| tool.as_str() == FILE_EDIT_TOOL)
    );
    let mut historical = surface.state();
    historical.version = crate::cumulative_tool_surface::UNIFIED_TOOL_INTERFACE_STATE_VERSION;
    let mut historical_surface =
        CumulativeModelToolSurface::restore(&catalog, scope.clone(), &focus, &historical).unwrap();
    historical_surface.bind_owner_monitoring(true);
    assert_eq!(historical_surface.state(), historical);
    assert!(
        !historical_surface
            .selected_tools()
            .iter()
            .any(|n| crate::cumulative_goal_control::is_goal_control(n.as_str()))
    );
    historical_surface.upgrade_model_interface();
    for goal in crate::cumulative_goal_control::GOAL_TOOLS {
        assert!(
            historical_surface
                .selected_tools()
                .iter()
                .any(|n| n.as_str() == goal)
        );
    }
    let state = surface.state();
    let mut restored =
        CumulativeModelToolSurface::restore(&catalog, scope, &focus, &state).unwrap();
    restored.bind_owner_monitoring(true);
    assert!(restored.uses_tool_interface_v2());
    assert_eq!(restored.state(), state);
    assert_eq!(restored.selected_tools(), surface.selected_tools());
}

#[test]
fn file_function_read_modes_expand_through_the_full_current_facade() {
    let (_, native) = definitions();
    let projected = tool_interface::project(&native).unwrap();
    let call = ToolCallProposal {
        call_id: MessageId::new(),
        name: "file".into(),
        arguments: serde_json::json!({"action":"read","mode":"function","path":"app/auth.py","functions":["login","request_reset"],"save_for_next_turn":true}),
    };
    let expanded = tool_interface::expand(&call).unwrap().unwrap();
    assert_eq!(expanded.name, FILE_READ_TOOL);
    assert_eq!(
        expanded.arguments["functions"],
        serde_json::json!(["login", "request_reset"])
    );
    let schema = &projected
        .iter()
        .find(|t| t.name == "file")
        .unwrap()
        .input_schema;
    let validator = ToolSchemaValidator::compile(schema, ToolSchemaLimits::default()).unwrap();
    validator.validate(&call.arguments).unwrap();
    for invalid in [
        serde_json::json!({"action":"read","mode":"function","path":"a.py"}),
        serde_json::json!({"action":"read","mode":"file","path":"a.py","functions":["login"]}),
        serde_json::json!({"action":"read","mode":"function","path":"a.py","functions":["login"],"start_line":1,"end_line":2}),
    ] {
        assert!(validator.validate(&invalid).is_err())
    }
    validator
        .validate(&serde_json::json!({"action":"read","path":"a.py","start_line":1,"end_line":2}))
        .unwrap();
}

#[test]
fn numbered_all_tools_audit_preserves_contracts_and_updates_every_description() {
    let (catalog, mut native) = definitions();
    // Include every external registration, even replay-only legacy executors;
    // projection does not make an unavailable operation selectable.
    for registration in catalog.catalog().registrations() {
        let name = &registration.descriptor.name;
        if !native.iter().any(|tool| tool.name == name.as_str()) {
            native.extend(selected_model_tools(&catalog, std::slice::from_ref(name)).unwrap());
        }
    }
    for name in [
        STRATEGY_SET_TOOL,
        STRATEGY_ADVANCE_TOOL,
        "work.select",
        "stage.issue",
        "stage.issue.update",
        "catalog.request",
    ] {
        if let Some(definition) = catalog_control_definition(name) {
            if !native.iter().any(|tool| tool.name == name) {
                native.push(definition);
            }
        }
    }
    audit_numbered_definitions(native);
}

fn audit_numbered_definitions(mut native: Vec<ToolDefinition>) {
    native.sort_by(|a, b| a.name.cmp(&b.name));
    native.dedup_by(|a, b| a.name == b.name);
    assert!(
        native.len() >= 65,
        "incomplete audit: {} tools",
        native.len()
    );
    let mut report = Vec::new();
    for auto in [false, true] {
        let source = if auto {
            tool_interface::with_thinking_metadata(&native).unwrap()
        } else {
            native.clone()
        };
        let projected = numbered::project(&source).unwrap();
        assert_eq!(source.len(), projected.len());
        for (original, tool) in source.iter().zip(&projected) {
            assert_eq!(
                numbered::unproject(tool).unwrap(),
                *original,
                "{}",
                tool.name
            );
            let wire = numbered::wire_schema(&tool.input_schema);
            ToolSchemaValidator::compile(&wire, ToolSchemaLimits::default())
                .unwrap_or_else(|e| panic!("{}: {e}", tool.name));
            let fields = numbered::mapping(tool).unwrap();
            let properties = wire["properties"].as_object().unwrap();
            if auto {
                assert!(properties.contains_key("thinking"), "{} missing effort", tool.name);
                assert!(!properties.contains_key("thinking_reason"), "{} must not request a reason", tool.name);
            }
            assert_eq!(
                properties.len(),
                fields.len() + usize::from(properties.contains_key("extra")) + usize::from(auto),
                "{}",
                tool.name
            );
            for (id, meaning) in &fields {
                assert!(
                    properties.contains_key(id),
                    "{}.{} absent from schema",
                    tool.name,
                    id
                );
                assert!(
                    tool.description.contains(&format!("{id}={meaning}")),
                    "{}.{} absent from description",
                    tool.name,
                    id
                );
            }
            assert_eq!(properties.contains_key("thinking"), auto, "{}", tool.name);
            assert!(wire.get("x-local-ai-numbered-v1").is_none());
            assert_eq!(
                numbered::project(std::slice::from_ref(original)).unwrap()[0],
                *tool,
                "mapping depends on neighboring tools"
            );
            report.push(serde_json::json!({"name":tool.name,"auto_thinking":auto,"fields":fields,
                "description":tool.description,"wire_schema":wire,"native_schema_sha256":canonical_json_sha256(&original.input_schema).unwrap(),
                "retained_definition":tool,"source_contract_identical":true}));
        }
    }
    if let Some(path) = std::env::var_os("LOCAL_AI_NUMBERED_AUDIT_OUTPUT") {
        std::fs::write(path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
    }
    eprintln!(
        "NUMBERED AUDIT: {} tool definitions, normal + Auto metadata; all descriptions and schemas match",
        native.len()
    );
}

#[test]
#[ignore = "requires a fresh full concrete runtime catalog receipt; no model inference"]
fn numbered_fresh_concrete_catalog_descriptions_and_contracts_are_complete() {
    let receipt = std::fs::read(
        std::env::var_os("LOCAL_AI_NUMBERED_CONCRETE_CATALOG").expect("exact catalog receipt"),
    )
    .unwrap();
    let receipt: Value = serde_json::from_slice(&receipt).unwrap();
    let external: Vec<ToolDefinition> =
        serde_json::from_value(receipt["native_tool_definitions"].clone()).unwrap();
    assert_eq!(external.len(), 50, "complete accepted external inventory");
    let (catalog, mut native) = definitions();
    for name in [
        STRATEGY_SET_TOOL,
        STRATEGY_ADVANCE_TOOL,
        "work.select",
        "stage.issue",
        "stage.issue.update",
        "catalog.request",
    ] {
        if let Some(definition) = catalog_control_definition(name) {
            native.push(definition);
        }
    }
    native.retain(|tool| {
        !catalog
            .catalog()
            .registrations()
            .iter()
            .any(|registration| registration.descriptor.name.as_str() == tool.name)
    });
    native.extend(external);
    audit_numbered_definitions(native);
}

#[test]
fn numbered_calls_keep_writer_research_plans_notes_and_history_bound() {
    let (catalog, native) = definitions();
    let auto = tool_interface::with_thinking_metadata(&native).unwrap();
    let public = numbered::project(&auto).unwrap();
    let id = "018f0000-0000-7000-8000-000000000001";
    let digest = Sha256Digest::hash(b"sample");
    let samples = vec![
        (
            "file.read",
            serde_json::json!({"path":"app.py","start_line":10,"end_line":50}),
        ),
        (
            "file.write",
            serde_json::json!({"operation":"new","files":[{"path":"src/a.py","text":"a=1\n","complete":true}]}),
        ),
        (
            "file.write",
            serde_json::json!({"operation":"append","write_id":id,"offset":12,"text":"α\n","complete":false}),
        ),
        (
            "file.write",
            serde_json::json!({"operation":"finish","write_id":id}),
        ),
        (
            "file.patch",
            serde_json::json!({"path":"app.py","ranges":[{"start_line":1,"end_line":1,"new_lines":["changed"]}]}),
        ),
        (
            "research.select",
            serde_json::json!({"operation":"search_source","document_sha256":digest,"limit":4,
            "proximity":{"terms":["profit","sale"],"unit":"paragraph","before":2,"after":2,"preview_bytes":256}}),
        ),
        (
            "research.select",
            serde_json::json!({"operation":"read_source","document_sha256":digest,"byte_start":0,"byte_end":null,"max_bytes":8192}),
        ),
        ("goal.status", serde_json::json!({})),
        ("goal.pause", serde_json::json!({"reason":"owner request"})),
        ("goal.resume", serde_json::json!({})),
        ("plan.read", serde_json::json!({})),
        (
            "catalog.search",
            serde_json::json!({"query":"file.write","required_capabilities":[],"max_results":1}),
        ),
        (
            "catalog.auto_search",
            serde_json::json!({"query":"read a function","required_capabilities":[],"max_results":1}),
        ),
    ];
    for (name, arguments) in samples {
        let tool = public.iter().find(|tool| tool.name == name).unwrap();
        let native = ToolCallProposal {
            call_id: MessageId::new(),
            name: name.into(),
            arguments,
        };
        let raw = numbered::encode(tool, &native).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(numbered::decode(tool, &raw).unwrap(), native);
        assert!(tool_interface::validate_binding(&public, &raw, &native));
        let record = ControllerBoundActionEvidence {
            version: 2,
            kind: "unified_tool_interface_v2_binding".into(),
            model_turn_id: ModelTurnId::new(),
            raw_call: raw.clone(),
            bound_call: native.clone(),
            numbered_tool: Some(tool.clone()),
        };
        let binding =
            decode_retained_controller_binding(serde_json::to_value(&record).unwrap()).unwrap();
        assert_eq!(binding.bound_call(), &native);
        let mut changed = record;
        changed.bound_call.call_id = MessageId::new();
        assert!(
            decode_retained_controller_binding(serde_json::to_value(changed).unwrap()).is_err()
        );
    }
    let selected = public
        .iter()
        .map(|tool| ToolName::parse(&tool.name).unwrap())
        .collect::<Vec<_>>();
    let projected = public.clone();
    validate_model_tool_projection(&catalog, &selected, &projected, None).unwrap();
}

#[test]
fn numbered_partial_write_recovery_retains_raw_evidence_and_never_publishes_partial_text() {
    use local_ai_core::{IncompleteToolCall, tool_numbered as numbered};
    let (_, native) = definitions();
    let native = native
        .iter()
        .find(|tool| tool.name == FILE_WRITE_TOOL)
        .unwrap();
    let tool = numbered::project(std::slice::from_ref(native))
        .unwrap()
        .remove(0);
    let original =
        r#"{"1":"append","3":"018f0000-0000-7000-8000-000000000001","4":12,"5":"α and \"1\":code"#;
    let fragment = IncompleteToolCall {
        call_id: MessageId::new(),
        name: FILE_WRITE_TOOL.into(),
        arguments: original.into(),
        arguments_sha256: Sha256Digest::hash(original.as_bytes()),
        arguments_bytes: original.len() as u64,
    };
    let normalized =
        normalize_numbered_fragments(Some(&tool), std::slice::from_ref(&fragment)).unwrap();
    assert_eq!(fragment.arguments, original, "raw evidence changed");
    let recovered =
        local_ai_tools::prepare_output_limited_file_write(FinishReason::OutputLimit, &normalized)
            .unwrap();
    assert_eq!(
        recovered.arguments["write_id"],
        serde_json::json!("018f0000-0000-7000-8000-000000000001")
    );
    assert_eq!(recovered.arguments["offset"], serde_json::json!(12));
    assert_eq!(recovered.arguments["complete"], serde_json::json!(false));
    assert_eq!(
        recovered.arguments["text"],
        serde_json::json!("α and \"1\":code")
    );
    let mut bad = fragment;
    bad.arguments_sha256 = Sha256Digest::hash(b"changed");
    assert!(normalize_numbered_fragments(Some(&tool), &[bad]).is_err());
}

#[test]
fn numbered_surface_survives_request_lifetime_binding_and_restart() {
    let (catalog, _) = definitions();
    let scope = CumulativeToolSurfaceScope {
        owner_id: OwnerId::new(),
        task_id: TaskId::new(),
        plan_id: PlanId::new(),
        plan_revision: 1,
        plan_integrity_sha256: Sha256Digest::hash(b"plan"),
        node_id: PlanNodeId::new(),
    };
    let focus = local_ai_memory::PlanToolFocus {
        preferred_tools: vec![FILE_READ_TOOL.into()],
        allow_additional_tool_requests: true,
        reason: "Read the task".into(),
    };
    let mut surface = CumulativeModelToolSurface::open(&catalog, scope.clone(), &focus).unwrap();
    surface.bind_owner_monitoring(true);
    let mut state = surface.state();
    state.version = 34;
    let mut surface =
        CumulativeModelToolSurface::restore(&catalog, scope.clone(), &focus, &state).unwrap();
    surface.bind_owner_monitoring(true);
    assert!(surface.uses_numbered_arguments());
    assert!(!surface.uses_tool_interface_v2());
    surface.upgrade_model_interface();
    surface.bind_schema_mode_from_environment().unwrap();
    assert_eq!(surface.state().version, 34);
    let restored =
        CumulativeModelToolSurface::restore(&catalog, scope, &focus, &surface.state()).unwrap();
    assert!(restored.uses_numbered_arguments());
    assert_eq!(restored.selected_tools(), surface.selected_tools());
}

#[test]
fn numbered_wire_retains_write_variants_read_dependencies_and_patch_exclusivity() {
    let (_, native) = definitions();
    let projected = numbered::project(&native).unwrap();
    let read = projected
        .iter()
        .find(|tool| tool.name == FILE_READ_TOOL)
        .unwrap();
    let write = projected
        .iter()
        .find(|tool| tool.name == FILE_WRITE_TOOL)
        .unwrap();
    let patch = projected
        .iter()
        .find(|tool| tool.name == FILE_PATCH_TOOL)
        .unwrap();
    // This complete fixture uses the real file-tool contracts. Probe both
    // missing dependencies and mutually exclusive variants at the wire boundary.
    for (tool, args) in [
        (
            write,
            serde_json::json!({"1":"append","4":0,"5":"source","6":false}),
        ),
        (
            write,
            serde_json::json!({"2":[{"path":"x.py","text":"source","complete":true}]}),
        ),
        (read, serde_json::json!({"1":"x.py","3":10})),
    ] {
        let validator = ToolSchemaValidator::compile(
            &numbered::wire_schema(&tool.input_schema),
            ToolSchemaLimits::default(),
        )
        .unwrap();
        assert!(
            validator.validate(&args).is_err(),
            "{} allowed missing native fields",
            tool.name
        );
    }
    let mapping = numbered::mapping(patch).unwrap();
    let id = |name: &str| {
        mapping
            .iter()
            .find(|(_, meaning)| meaning == name)
            .unwrap()
            .0
            .clone()
    };
    let mut args = serde_json::Map::new();
    args.insert(id("path"), serde_json::json!("x.py"));
    args.insert(
        id("ranges"),
        serde_json::json!([{ "start_line":1,"end_line":1,"new_lines":["changed"] }]),
    );
    if mapping.iter().any(|(_, meaning)| meaning == "edits") {
        args.insert(
            id("edits"),
            serde_json::json!([{ "old_text":"a","new_text":"b" }]),
        );
        assert!(
            ToolSchemaValidator::compile(
                &numbered::wire_schema(&patch.input_schema),
                ToolSchemaLimits::default()
            )
            .unwrap()
            .validate(&Value::Object(args))
            .is_err()
        );
    }
}

#[test]
fn fixed_helper_count_has_no_model_argument_in_named_or_numbered_forms() {
    let mut definition=catalog_control_definition(crate::cumulative_tool_surface::CATALOG_AUTO_SEARCH_TOOL).unwrap();
    bind_fixed_helper_search_definition(&mut definition,5);
    assert!(definition.input_schema["properties"].get("max_results").is_none());
    let validator=ToolSchemaValidator::compile(&definition.input_schema,ToolSchemaLimits::default()).unwrap();
    let valid=serde_json::json!({"query":"read and edit source","required_capabilities":[]});
    assert!(validator.validate(&valid).is_ok());
    let mut invalid=valid.clone();invalid["max_results"]=serde_json::json!(5);
    assert!(validator.validate(&invalid).is_err());
    let projected=tool_interface::project(&[definition.clone()]).unwrap();
    let native=ToolCallProposal {call_id:MessageId::new(),name:definition.name.clone(),arguments:valid};
    let named=tool_interface::expose(&native).unwrap();
    let family=projected.iter().find(|t|t.name==named.name).unwrap();
    ToolSchemaValidator::compile(&family.input_schema,ToolSchemaLimits::default()).unwrap().validate(&named.arguments).unwrap();
    assert_eq!(tool_interface::expand(&named).unwrap().unwrap(),native);
    let numbered=numbered::project(&[definition]).unwrap();
    let encoded=numbered::encode(&numbered[0],&native).unwrap();
    assert_eq!(numbered::decode(&numbered[0],&encoded).unwrap(),native);
    assert!(!numbered::wire_schema(&numbered[0].input_schema).to_string().contains("max_results"));
}

#[test]
fn owned_state_bindings_preserve_named_grouped_tools_and_retained_origins() {
    let (catalog, _) = definitions();
    let selected = ["project.context", "project.explore", "project.search", "terminal.session.start", "terminal.session.write", "process.job.start"].map(|name|ToolName::parse(name).unwrap());
    let native = selected_model_tools(&catalog, &selected).unwrap();
    let state = local_ai_core::tool_owned_state::OwnedToolState {
        workspace_revision: Sha256Digest::hash(b"request-bound-current-project"),
        new_handle: MessageId::new().to_string(), open_handles:Vec::new(),
        open_write_ids: None,
        resources: None,
    };
    for grouped in [false,true] {
        let source = if grouped {tool_interface::project(&native).unwrap()} else {native.clone()};
        let source = tool_interface::with_thinking_metadata(&source).unwrap();
        let tools = local_ai_core::tool_owned_state::project(&source,&state).unwrap();
        validate_model_tool_projection(&catalog, &selected, &tools, Some(&state)).unwrap();
        for tool in &tools {
            ToolSchemaValidator::compile(&tool.input_schema,ToolSchemaLimits::default()).unwrap();
            let wire = numbered::wire_schema(&tool.input_schema);
            assert!(wire.get(local_ai_core::tool_owned_state::META).is_none());
        }
        let native_call=ToolCallProposal {call_id:MessageId::new(),name:"project.context".into(),arguments:json!({"query":"login", "token_budget":1000, "candidate_limit":2,"required_paths":[]})};
        let mut raw=if grouped {tool_interface::expose(&native_call).unwrap()} else {native_call};
        raw.arguments["thinking"]=json!("high");
        let tool=tools.iter().find(|t|t.name==raw.name).unwrap();
        let bound=local_ai_core::tool_owned_state::decode(tool,&raw).unwrap();
        assert_eq!(bound.arguments["expected_workspace_revision"],json!(state.workspace_revision));
        let retained=local_ai_memory::ControllerBoundActionEvidence {version:2,kind:"unified_tool_interface_v2_binding".into(),model_turn_id:ModelTurnId::new(),raw_call:raw.clone(),bound_call:bound.clone(),numbered_tool:Some(tool.clone())};
        assert!(retained.matches_unified_call());assert!(retained.matches_request(&tools));
        let mut foreign=tools.clone();foreign.iter_mut().find(|t|t.name==raw.name).unwrap().description.push_str(" changed");assert!(!retained.matches_request(&foreign));
        let replay=local_ai_memory::decode_controller_binding_evidence(serde_json::to_value(&retained).unwrap()).unwrap();
        assert_eq!(replay.raw_call(),&raw);assert_eq!(replay.bound_call(),&bound);
        let mut tampered=retained.clone();tampered.bound_call.arguments["expected_workspace_revision"]=json!(Sha256Digest::hash(b"newer-workspace"));assert!(!tampered.matches_unified_call());
    }
}

#[test]
fn numbered_requests_preserve_owned_state_thinking_and_durable_call_evidence() {
    let (catalog, _) = definitions();
    let selected = ["project.context", "file.write", "terminal.session.start"]
        .map(|name| ToolName::parse(name).unwrap());
    let native = selected_model_tools(&catalog, &selected).unwrap();
    let source = tool_interface::with_thinking_metadata(&native).unwrap();
    for open_write_ids in [Vec::new(), vec![MessageId::new().to_string()]] {
        let state = local_ai_core::tool_owned_state::OwnedToolState {
            workspace_revision: Sha256Digest::hash(b"frozen-numbered-project"),
            new_handle: MessageId::new().to_string(),
            open_handles: Vec::new(),
            open_write_ids: Some(open_write_ids),
            resources: None,
        };
        let owned = local_ai_core::tool_owned_state::project(&source, &state).unwrap();
        let tools = numbered::project(&owned).unwrap();
        validate_model_tool_projection(&catalog, &selected, &tools, Some(&state)).unwrap();
        for tool in &tools {
            let wire = numbered::wire_schema(&tool.input_schema);
            ToolSchemaValidator::compile(&wire, ToolSchemaLimits::default()).unwrap();
            assert!(!wire.to_string().contains(&state.workspace_revision.to_string()));
            assert!(!wire.to_string().contains(&state.new_handle));
            assert!(wire["properties"].get("thinking").is_some());
        }
        let call = ToolCallProposal {
            call_id: MessageId::new(), name:"project.context".into(),
            arguments:json!({"query":"login","token_budget":1000,
                "candidate_limit":2,"required_paths":[],
                "expected_workspace_revision":state.workspace_revision,"thinking":"max"}),
        };
        let tool = tools.iter().find(|tool| tool.name == call.name).unwrap();
        let raw = numbered::encode(tool, &call).unwrap();
        assert_eq!(raw.arguments["thinking"], "max");
        assert!(!raw.arguments.to_string().contains(&state.workspace_revision.to_string()));
        let bound = numbered::decode(tool, &raw).unwrap();
        assert_eq!(bound.arguments["expected_workspace_revision"], json!(state.workspace_revision));
        assert!(bound.arguments.get("thinking").is_none());
        let retained = local_ai_memory::ControllerBoundActionEvidence {
            version:2, kind:"unified_tool_interface_v2_binding".into(),
            model_turn_id:ModelTurnId::new(), raw_call:raw, bound_call:bound,
            numbered_tool:Some(tool.clone()),
        };
        assert!(retained.matches_unified_call());
        assert!(retained.matches_request(&tools));
        let replay = local_ai_memory::decode_controller_binding_evidence(
            serde_json::to_value(&retained).unwrap(),
        ).unwrap();
        assert_eq!(replay.bound_call(), &retained.bound_call);
        let mut wrong = call;
        wrong.arguments["expected_workspace_revision"] = json!(Sha256Digest::hash(b"wrong"));
        assert!(numbered::encode(tool, &wrong).is_err());
    }
}

#[test]
#[ignore = "requires a retained pre-repair numbered writer binding"]
fn retained_numbered_writer_binding_survives_operation_lifetime_repair() {
    let path = std::env::var_os("LOCAL_AI_RETAINED_NUMBERED_WRITER_BINDING").unwrap();
    let record: local_ai_memory::ControllerBoundActionEvidence =
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(record.raw_call.name, "file.write");
    assert!(record.matches_unified_call());
    let tool = record.numbered_tool.as_ref().unwrap();
    assert_eq!(numbered::decode(tool, &record.raw_call).unwrap(), record.bound_call);
    let mut altered = tool.clone();
    altered.description.push_str(" altered");
    assert!(numbered::unproject(&altered).is_err());
}

fn audit_owned_definitions(native: &[ToolDefinition]) -> Value {
    use local_ai_core::tool_owned_state as owned;
    let id = MessageId::new().to_string();
    let state = owned::OwnedToolState {
        workspace_revision:Sha256Digest::hash(b"frozen-project-revision"),
        new_handle:MessageId::new().to_string(),
        open_handles:vec![format!("terminal:{id}"),format!("job:{id}")],
        open_write_ids: None,
        resources: None,
    };
    let process=json!({"program":"bash","arguments":["-c","true"],"working_directory":".","environment":{},"timeout_ms":1000});
    let samples = vec![
        ("project.map",json!({"max_files":2,"max_symbols":2,"max_references":2})),
        ("project.search",json!({"query":"login","limit":2})),
        ("project.explore",json!({"query":"login","token_budget":1000,"candidate_limit":2,"required_paths":[]})),
        ("project.context",json!({"query":"login","token_budget":1000,"candidate_limit":2,"required_paths":[]})),
        ("project.navigate",json!({"symbol":"login","path":null,"max_definitions":2,"max_references":2})),
        ("project.instructions",json!({"target_path":"src/main.rs","token_budget":1000})),
        ("terminal.session.start",json!({"process":process,"rows":24,"columns":80})),
        ("process.job.start",json!({"process":process})),
        ("terminal.session.observe",json!({})),
        ("terminal.session.write",json!({"input":"pwd","submit":true})),
        ("terminal.session.resize",json!({"rows":40,"columns":120})),
        ("terminal.session.cancel",json!({})),
        ("process.job.status",json!({})),
        ("process.job.cancel",json!({})),
    ];
    let samples=samples.into_iter().filter(|(name,_)| {
        // Fast catalog fixtures include placeholder process contracts. The
        // concrete runtime audit must exercise all fourteen real operations.
        let field=if name.starts_with("project.") {"expected_workspace_revision"} else if name.starts_with("terminal.") {"terminal_session_id"} else {"job_id"};
        native.iter().find(|tool|tool.name==*name).is_some_and(|tool|tool.input_schema["properties"].get(field).is_some())
    }).collect::<Vec<_>>();
    let mut report=Vec::new();
    for grouped in [false,true] {
        let source=if grouped {tool_interface::project(native).unwrap()} else {native.to_vec()};
        let source=tool_interface::with_thinking_metadata(&source).unwrap();
        let tools=owned::project(&source,&state).unwrap();
        assert_eq!(owned::sources(&tools,&state).unwrap(),source);
        for (tool,original) in tools.iter().zip(&source) {
            let wire=numbered::wire_schema(&tool.input_schema);
            ToolSchemaValidator::compile(&wire,ToolSchemaLimits::default()).unwrap_or_else(|e|panic!("{}: {e}",tool.name));
            if !owned::is_bound(tool) {assert_eq!(tool,original,"unrelated contract changed");}
            assert!(!wire.to_string().contains(&state.workspace_revision.to_string()));
            assert!(!wire.to_string().contains(&state.new_handle));
            report.push(json!({"grouped":grouped,"name":tool.name,"wire_schema":wire,"description":tool.description}));
        }
        for (name,arguments) in &samples {
            let call=ToolCallProposal {call_id:MessageId::new(),name:(*name).into(),arguments:arguments.clone()};
            let mut raw=if grouped {tool_interface::expose(&call).unwrap()} else {call};
            raw.arguments["thinking"]=json!("max");
            let tool=tools.iter().find(|tool|tool.name==raw.name).unwrap();
            let bound=owned::decode(tool,&raw).unwrap_or_else(|e|panic!("{name}, grouped={grouped}: {e}"));
            assert_eq!(bound.name,*name);
            assert!(bound.arguments.get("thinking").is_none());
            let mut exact=if grouped {tool_interface::expose(&bound).unwrap()} else {bound.clone()};
            exact.arguments["thinking"]=json!("max");
            assert_eq!(owned::encode(tool,&exact).unwrap(),raw);
            let native_tool=native.iter().find(|tool|tool.name==bound.name).unwrap();
            ToolSchemaValidator::compile(&native_tool.input_schema,ToolSchemaLimits::default()).unwrap().validate(&bound.arguments).unwrap();
            assert!(tool_interface::validate_binding(&tools,&raw,&bound));
        }
        let mut newer=state.clone();newer.workspace_revision=Sha256Digest::hash(b"next-project-revision");
        assert!(owned::sources(&tools,&newer).is_err(),"a pending request cannot rebind to a newer snapshot");
    }
    json!({"definitions":report,"native_tool_count":native.len(),"operations_checked":samples.len(),"thinking":"max","transport_state_hidden":true})
}

fn audit_writer_availability(native: &[ToolDefinition]) -> Value {
    use local_ai_core::tool_owned_state as owned;
    let writer = native.iter().find(|tool| tool.name == FILE_WRITE_TOOL).unwrap();
    let ids = [MessageId::new().to_string(), MessageId::new().to_string()];
    let unknown = MessageId::new().to_string();
    let mut state = owned::OwnedToolState {
        workspace_revision: Sha256Digest::hash(b"writer-availability"),
        new_handle: MessageId::new().to_string(),
        open_handles: vec![],
        open_write_ids: None,
        resources: None,
    };
    let mut report = Vec::new();
    for grouped in [false, true] {
        let source = if grouped {
            tool_interface::project(std::slice::from_ref(writer)).unwrap()
        } else { vec![writer.clone()] };
        let source = tool_interface::with_thinking_metadata(&source).unwrap();
        assert_eq!(owned::project(&source, &state).unwrap(), source, "historical schema changed");
        for open_ids in [vec![], vec![ids[0].clone()], ids.to_vec(), vec![]] {
            state.open_write_ids = Some(open_ids.clone());
            let tools = owned::project(&source, &state).unwrap();
            assert_eq!(owned::sources(&tools, &state).unwrap(), source);
            let tool = &tools[0];
            let wire = numbered::wire_schema(&tool.input_schema);
            assert!(wire.get(owned::META).is_none());
            ToolSchemaValidator::compile(&wire, ToolSchemaLimits::default()).unwrap();
            let mut samples = vec![json!({"operation":"new","files":[{"path":"src/new.py","text":"x=1\n","complete":false}]})];
            for operation in ["append", "finish", "replace", "skip", "inspect", "rebase"] {
                let mut args = json!({"operation":operation,"write_id":ids[0]});
                if operation == "append" { args["offset"]=json!(0); args["text"]=json!("x=2\n"); args["complete"]=json!(true); }
                samples.push(args);
            }
            for (index, arguments) in samples.into_iter().enumerate() {
                let call = ToolCallProposal {call_id:MessageId::new(), name:FILE_WRITE_TOOL.into(), arguments};
                let mut raw = if grouped {tool_interface::expose(&call).unwrap()} else {call.clone()};
                raw.arguments["thinking"] = json!("high");
                let expected = index == 0 || !open_ids.is_empty();
                let numbered_tool = numbered::project(&tools).unwrap().remove(0);
                if open_ids.is_empty() && !grouped {
                    assert!(!numbered_tool.description.contains("=append"));
                    assert!(!numbered_tool.description.contains("write_id"));
                }
                let numbered_call = numbered::encode(&numbered_tool, &raw);
                assert_eq!(numbered_call.is_ok(), expected, "numbered writer availability changed");
                if let Ok(numbered_call) = numbered_call {
                    let bound = numbered::decode(&numbered_tool, &numbered_call).unwrap();
                    assert_eq!(bound, call);
                    assert!(tool_interface::validate_binding(
                        std::slice::from_ref(&numbered_tool), &numbered_call, &bound));
                }
                assert_eq!(owned::decode(tool, &raw).is_ok(), expected, "{raw:?}");
                if expected {
                    let bound=owned::decode(tool,&raw).unwrap();
                    assert_eq!(bound,call);
                    assert!(tool_interface::validate_binding(&tools,&raw,&bound));
                    let reopened: ToolDefinition=serde_json::from_slice(&serde_json::to_vec(tool).unwrap()).unwrap();
                    assert_eq!(owned::decode(&reopened,&raw).unwrap(),call,"pending replay changed");
                }
                if index > 0 {
                    raw.arguments["write_id"] = json!(unknown);
                    assert!(owned::decode(tool,&raw).is_err(),"invented draft admitted");
                    if open_ids.len() == 2 {
                        raw.arguments["write_id"] = json!(ids[1]);
                        assert!(owned::decode(tool,&raw).is_ok(),"second draft hidden");
                    }
                }
            }
            if open_ids.is_empty() {
                assert!(!tool.description.contains("operation=append"));
                assert!(!wire.to_string().contains("write_id"));
            }
            report.push(json!({"grouped":grouped,"open_draft_count":open_ids.len(),"wire_schema":wire}));
        }
        state.open_write_ids=None;
    }
    json!({"cases":report,"no_model_accuracy_claim":true})
}

#[test]
fn writer_availability_follows_open_drafts_and_retains_pending_contracts() {
    let (_, native)=definitions();
    audit_writer_availability(&native);
    let historical=json!({"workspace_revision":Sha256Digest::hash(b"historical"),"new_handle":MessageId::new().to_string(),"open_handles":[]});
    let restored:local_ai_core::tool_owned_state::OwnedToolState=serde_json::from_value(historical.clone()).unwrap();
    assert_eq!(restored.open_write_ids,None);
    assert_eq!(serde_json::to_value(restored).unwrap(),historical);
}

#[test]
#[ignore = "explicit complete concrete runtime writer availability audit"]
fn writer_availability_concrete_catalog_preserves_all_seven_native_operations() {
    let path=std::env::var_os("LOCAL_AI_OWNED_STATE_CONCRETE_CATALOG").expect("concrete catalog");
    let value:Value=serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let native:Vec<ToolDefinition>=serde_json::from_value(value["native_tool_definitions"].clone()).unwrap();
    let report=audit_writer_availability(&native);
    let path=std::env::var_os("LOCAL_AI_WRITER_AVAILABILITY_AUDIT_OUTPUT").expect("audit output");
    std::fs::write(path,serde_json::to_vec_pretty(&report).unwrap()).unwrap();
}

#[test]
fn owned_state_full_catalog_preserves_native_contracts_and_all_worker_variants() {
    let (_,native)=definitions();audit_owned_definitions(&native);
}

#[test]
#[ignore = "requires the fresh complete concrete runtime attestation; no inference"]
fn owned_state_fresh_concrete_catalog_a_b_contracts_are_complete() {
    let receipt:Value=serde_json::from_slice(&std::fs::read(std::env::var_os("LOCAL_AI_OWNED_STATE_CONCRETE_CATALOG").unwrap()).unwrap()).unwrap();
    let external:Vec<ToolDefinition>=serde_json::from_value(receipt["native_tool_definitions"].clone()).unwrap();
    assert_eq!(external.len(),50);
    let report=audit_owned_definitions(&external);
    assert_eq!(report["operations_checked"],json!(14));
    std::fs::write(std::env::var_os("LOCAL_AI_OWNED_STATE_AUDIT_OUTPUT").unwrap(),serde_json::to_vec_pretty(&report).unwrap()).unwrap();
}

#[test]
#[ignore = "explicit CPU-only full catalog inventory export; no model inference"]
fn export_full_tool_inventory_for_presentation_audit() {
    let receipt:Value=serde_json::from_slice(&std::fs::read(std::env::var_os("LOCAL_AI_INVENTORY_RECEIPT").unwrap()).unwrap()).unwrap();
    let native:Vec<ToolDefinition>=serde_json::from_value(receipt["native_tool_definitions"].clone()).unwrap();
    assert_eq!(native.len(),50);
    let mut definitions:BTreeMap<String,ToolDefinition>=native.into_iter().map(|t|(t.name.clone(),t)).collect();
    for name in crate::cumulative_goal_control::GOAL_TOOLS.into_iter().chain([
        "catalog.load","catalog.search","catalog.auto_search","skill","research.notes",
        "plan.read","plan.set","plan.update","strategy.set","strategy.advance","checklist","problems",
    ]) {
        definitions.insert(name.into(),catalog_control_definition(name).unwrap_or_else(||panic!("missing {name}")));
    }
    let state=local_ai_core::tool_owned_state::OwnedToolState{workspace_revision:Sha256Digest::hash(b"audit-only"),new_handle:local_ai_core::DraftId::new().to_string(),open_handles:vec![],open_write_ids:Some(vec![]),resources:None};
    let mut rows=vec![];
    for tool in definitions.into_values() {
        let original=tool.clone();
        let with_thinking=tool_interface::with_thinking_metadata(&[tool]).unwrap();
        let bound=local_ai_core::tool_owned_state::project(&with_thinking,&state).unwrap().remove(0);
        let readable=local_ai_core::tool_compact::readable_definition(&bound);
        let schema=local_ai_core::tool_compact::compact_schema(&inventory_expose_xml_union_parameters(&numbered::wire_schema(&readable.input_schema)));
        local_ai_core::ToolSchemaValidator::compile(&schema,local_ai_core::ToolSchemaLimits::default()).unwrap();
        rows.push(json!({"name":readable.name,"native":original,"bound_readable":{"name":readable.name,"description":readable.description,"input_schema":schema}}));
    }
    assert_eq!(rows.len(),70);
    std::fs::write(std::env::var_os("LOCAL_AI_INVENTORY_OUTPUT").unwrap(),serde_json::to_vec_pretty(&rows).unwrap()).unwrap();
}

fn inventory_expose_xml_union_parameters(schema: &Value) -> Value { local_ai_core::tool_compact::expose_xml_parameters(schema) }


#[test]
fn readable_write_examples_validate_against_full_catalog_without_changing_contracts() {
    let (_, native) = definitions();
    let writer = native.into_iter().find(|t| t.name == "file.write").unwrap();
    let state = local_ai_core::tool_owned_state::OwnedToolState {
        workspace_revision: Sha256Digest::hash(b"write-guidance-regression"),
        new_handle: local_ai_core::DraftId::new().to_string(), open_handles: vec![],
        open_write_ids: Some(vec![]), resources: None,
    };
    let bound = local_ai_core::tool_owned_state::project(&[writer], &state).unwrap().remove(0);
    let readable = local_ai_core::tool_compact::readable_definition(&bound);
    assert_eq!(readable.input_schema, bound.input_schema);
    assert!(readable.description.contains("actual JSON array"));
    let validator = ToolSchemaValidator::compile(&readable.input_schema, ToolSchemaLimits::default()).unwrap();
    let single = readable.description.split("Single-file example: ").nth(1).unwrap().split(". Multi-file example:").next().unwrap();
    let batch = readable.description.split("Multi-file example: ").nth(1).unwrap().split(". files MUST").next().unwrap();
    let object = readable.description.split("File-object example: ").nth(1).unwrap().split(". file MUST").next().unwrap();
    assert!(readable.description.contains("file MUST be an actual JSON object"));
    for example in [single, batch, object] {
        let args: Value = serde_json::from_str(example).unwrap();
        validator.validate(&args).unwrap();
    }
    let mut encoded: Value = serde_json::from_str(batch).unwrap();
    encoded["files"] = json!(encoded["files"].to_string());
    assert!(validator.validate(&encoded).is_err());
    let mut encoded_file: Value = serde_json::from_str(object).unwrap();
    encoded_file["file"] = json!(encoded_file["file"].to_string());
    assert!(validator.validate(&encoded_file).is_err());

}

#[test]
fn compact_writer_full_catalog_preserves_one_call_batch_and_final_append() {
    use local_ai_core::tool_owned_state as owned;
    let (catalog,native)=definitions();
    assert_eq!(catalog.catalog().registrations().len(),50);
    let state=owned::OwnedToolState {
        workspace_revision:Sha256Digest::hash(b"compact-one-call-writer"),
        new_handle:local_ai_core::DraftId::new().to_string(),open_handles:vec![],open_write_ids:Some(vec![]),
        resources:Some(owned::ToolResourceAvailability {stable_contracts:true,modern_contracts:true,..Default::default()}),
    };
    let projected=owned::project(&native,&state).unwrap();
    assert_eq!(projected.len(),native.len());
    let writer=projected.iter().find(|t|t.name=="file.write").unwrap();
    let readable=local_ai_core::tool_compact::readable_definition(writer);
    let wire=local_ai_core::tool_compact::compact_schema(&inventory_expose_xml_union_parameters(&numbered::wire_schema(&readable.input_schema)));
    let validator=ToolSchemaValidator::compile(&wire,ToolSchemaLimits::default()).unwrap();
    let call=|arguments|ToolCallProposal {call_id:MessageId::new(),name:"file.write".into(),arguments};
    let batch=call(json!({"operation":"complete","files":[{"path":"ready.py","text":"print(1)\n"},{"path":"second.py","text":"print(2)\n"}]}));
    for operation in ["complete","stage"] {
        let mut request=batch.clone();request.arguments["operation"]=json!(operation);
        validator.validate(&request.arguments).unwrap();
        let bound=owned::decode(writer,&request).unwrap();
        assert_eq!(bound.arguments["operation"],operation);
        assert_eq!(bound.arguments["files"],request.arguments["files"]);
        for file in bound.arguments["files"].as_array().unwrap() {
            assert!(file.get("complete").is_none());
            assert!(file.get("publish").is_none());
        }
        assert_eq!(owned::encode(writer,&bound).unwrap(),request);
    }
    // This retained component fixture has the accepted v2 append form. The
    // original v1 mixed-publish replay remains tested inside tool_owned_state;
    // do not request its private projection API or re-admit it to current v2.
    let id=local_ai_core::DraftId::new();
    let append=call(json!({"operation":"append","write_id":id,"offset":6,"text":")\n"}));
    validator.validate(&append.arguments).unwrap();
    let bound=owned::decode(writer,&append).unwrap();
    assert_eq!(bound.arguments["complete"],false);
    assert_eq!(owned::encode(writer,&bound).unwrap(),append);
    let reopened:ToolDefinition=serde_json::from_slice(&serde_json::to_vec(writer).unwrap()).unwrap();
    assert_eq!(owned::decode(&reopened,&append).unwrap(),bound);
    let finish=call(json!({"operation":"finish","write_id":id}));
    validator.validate(&finish.arguments).unwrap();
    assert_eq!(owned::encode(writer,&owned::decode(writer,&finish).unwrap()).unwrap(),finish);
    for arguments in [
        json!({"operation":"batch","files":[{"path":"a","text":"ready","publish":true},{"path":"b","text":"partial","publish":false}]}),
        json!({"operation":"complete","files":[{"path":"x","text":"x","publish":true}]}),
        json!({"operation":"complete","files":vec![json!({"path":"x","text":"x"});9]}),
        json!({"operation":"complete","path":"x","text":"x","complete":true}),
        json!({"operation":"append","write_id":id,"offset":0,"text":"x","publish":true}),
    ] {assert!(validator.validate(&arguments).is_err());assert!(owned::decode(writer,&call(arguments)).is_err());}
    if let Some(path)=std::env::var_os("LOCAL_AI_COMPACT_WRITER_PARITY_EXPORT") {
        std::fs::write(path,serde_json::to_vec_pretty(&json!({"registered_native_tools":50,
            "original":native.iter().find(|t|t.name=="file.write").unwrap(),"compact":readable,
            "wire_schema":wire,"batch_example":batch.arguments,"append_example":append.arguments})).unwrap()).unwrap();
    }
}

#[test]
fn original_and_compact_every_catalog_contract_are_compared_directly() {
    use local_ai_core::tool_owned_state as owned;
    let catalog=crate::runtime_catalog::full_catalog_stress_fixture();
    let names=catalog.catalog().registrations().iter().map(|r|r.descriptor.name.clone()).collect::<Vec<_>>();
    assert_eq!(names.len(),50);
    let mut all=selected_model_tools(&catalog,&names).unwrap().into_iter()
        .map(|tool|(tool.name.clone(),tool)).collect::<BTreeMap<_,_>>();
    for name in crate::cumulative_goal_control::GOAL_TOOLS.into_iter().chain([
        "catalog.load","catalog.search","catalog.auto_search","skill","research.notes",
        "plan.read","plan.set","plan.update","strategy.set","strategy.advance","checklist","problems",
    ]) {
        let definition=match name {
            "skill"=>crate::cumulative_skills::definition(),
            "research.notes"=>crate::cumulative_research_notes::definition(),
            _=>catalog_control_definition(name).unwrap_or_else(||panic!("missing control {name}")),
        };
        all.insert(name.into(),definition);
    }
    let explore=crate::cumulative_tool_surface::permanent::definition();
    all.insert(explore.name.clone(),explore);
    let state=owned::OwnedToolState {
        workspace_revision:Sha256Digest::hash(b"all-tool-direct-parity"),
        new_handle:local_ai_core::DraftId::new().to_string(),open_handles:vec![],open_write_ids:Some(vec![]),
        resources:Some(owned::ToolResourceAvailability{stable_contracts:true,..Default::default()}),
    };
    let mut compact_state=state.clone();compact_state.resources.as_mut().unwrap().modern_contracts=true;
    let mut rows=vec![];
    for source in all.into_values() {
        let native=tool_interface::with_thinking_metadata(std::slice::from_ref(&source)).unwrap();
        let original=owned::project(&native,&state).unwrap().remove(0);
        let original=local_ai_core::tool_compact::readable_definition(&original);
        let compact=owned::project(&native,&compact_state).unwrap().remove(0);
        let compact=local_ai_core::tool_compact::readable_definition(&compact);
        let original_schema=local_ai_core::tool_compact::compact_schema(&inventory_expose_xml_union_parameters(&numbered::wire_schema(&original.input_schema)));
        let compact_schema=local_ai_core::tool_compact::compact_schema(&inventory_expose_xml_union_parameters(&numbered::wire_schema(&compact.input_schema)));
        ToolSchemaValidator::compile(&original_schema,ToolSchemaLimits::default()).unwrap();
        ToolSchemaValidator::compile(&compact_schema,ToolSchemaLimits::default()).unwrap();
        let same=original_schema==compact_schema && original.description==compact.description;
        if source.name!="file.write" {assert!(same,"{} contract changed",source.name);}
        rows.push(json!({"name":source.name,"equal":same,"original":{"description":original.description,"input_schema":original_schema},
            "compact":{"description":compact.description,"input_schema":compact_schema}}));
    }
    assert_eq!(rows.len(),72);
    assert_eq!(rows.iter().filter(|row|row["equal"]==false).count(),1);
    if let Some(path)=std::env::var_os("LOCAL_AI_ALL_TOOL_PARITY_EXPORT") {
        std::fs::write(path,serde_json::to_vec_pretty(&json!({"native_registered":50,"total_with_controls":72,
            "source_commit":std::env::var("LOCAL_AI_SOURCE_COMMIT").ok(),"execution_coverage":"definition comparison only; not end-to-end execution of all tools","tools":rows})).unwrap()).unwrap();
    }
}

#[test]
fn retained_file_mistakes_get_specific_feedback_without_changing_contracts() {
    let (_, native)=definitions();
    let state=local_ai_core::tool_owned_state::OwnedToolState {
        workspace_revision:Sha256Digest::hash(b"file-feedback"),
        new_handle:MessageId::new().to_string(),open_handles:vec![],open_write_ids:None,
        resources:Some(local_ai_core::tool_owned_state::ToolResourceAvailability {
            stable_contracts:true,modern_contracts:true,line_range_version:1,..Default::default()
        }),
    };
    let tools=local_ai_core::tool_owned_state::project(&native,&state).unwrap();
    let id=local_ai_core::DraftId::new().to_string();
    for (name,bad,good) in [
        ("file.read",json!({"path":"TEST_MATRIX.md","staged":"true"}),json!({"path":"TEST_MATRIX.md"})),
        ("file.write",json!({"operation":"finish","write_id":id,"publish":true}),json!({"operation":"finish","write_id":id})),
    ] {
        let tool=tools.iter().find(|t|t.name==name).unwrap();
        let schema=tool.input_schema.clone();
        let raw=ToolCallProposal {call_id:MessageId::new(),name:name.into(),arguments:bad.clone()};
        let detail=tool_interface::decode_call(tool,&raw).expect_err("unsupported fields stay rejected");
        let hint=profile_model_correctable_tool_feedback(&raw,&CumulativePlatformError::InvalidModelToolArguments(detail),true).unwrap();
        if name=="file.read" {
            assert!(hint.contains("Unsupported file.read field staged"));
            assert!(hint.contains("file.read") && hint.contains("write_id"));
            assert!(!hint.contains("operation:\"inspect\"") && !hint.contains("staged:true"), "retired draft-read advice: {hint}");
            assert!(!hint.contains("100;150"),"unrelated line advice: {hint}");
        } else {
            assert!(hint.contains("accepts no publish flag"));
            assert!(hint.contains("write_id only"));
        }
        assert_eq!(raw.arguments,bad,"feedback must not silently repair arguments");
        assert_eq!(tool.input_schema,schema,"feedback must not expand the schema");
        let corrected=ToolCallProposal {arguments:good,..raw};
        assert!(tool_interface::decode_call(tool,&corrected).is_ok());
    }
}

#[test]
fn compact_lines_replace_both_bounds_across_the_complete_catalog_and_profiles() {
    use local_ai_core::tool_owned_state as owned;
    let (catalog,native)=definitions();
    assert_eq!(catalog.receipt().family_tools.len(),12);
    for grouped in [false,true] {
        let source=if grouped {tool_interface::project(&native).unwrap()}else{native.clone()};
        let source=tool_interface::with_thinking_metadata(&source).unwrap();
        let state=owned::OwnedToolState{workspace_revision:Sha256Digest::hash(b"range-contracts"),new_handle:MessageId::new().to_string(),open_handles:vec![],open_write_ids:None,
            resources:Some(owned::ToolResourceAvailability{stable_contracts:true,modern_contracts:true,line_range_version:1,..Default::default()})};
        let projected=owned::project(&source,&state).unwrap();
        assert_eq!(projected.len(),source.len());
        let name=if grouped {"file"}else{"file.read"};let tool=projected.iter().find(|d|d.name==name).unwrap();
        let mut args=json!({"path":"src/a.py","line":"100;150","thinking":"high"});
        if grouped {args["action"]=json!("read");}
        let raw=ToolCallProposal{call_id:MessageId::new(),name:name.into(),arguments:args};
        let bound=tool_interface::decode_call(tool,&raw).unwrap();
        assert_eq!(bound.name,"file.read");assert_eq!(bound.arguments["start_line"],100);assert_eq!(bound.arguments["end_line"],150);
        assert!(tool_interface::validate_binding(&projected,&raw,&bound));
        let mut bad_args=json!({"path":"a.py","end_line":100});if grouped{bad_args["action"]=json!("read");}
        let bad=ToolCallProposal{call_id:MessageId::new(),name:name.into(),arguments:bad_args};
        let error=tool_interface::decode_call(tool,&bad).unwrap_err();
        let feedback=profile_model_correctable_tool_feedback(&bad,&CumulativePlatformError::InvalidModelToolArguments(error),true).unwrap();
        assert!(feedback.contains("100;150"),"{feedback}");assert!(!feedback.contains("Use numeric"));
        let wire=numbered::wire_schema(&tool.input_schema);
        let wire=local_ai_core::tool_compact::expose_xml_parameters(&wire);
        ToolSchemaValidator::compile(&local_ai_core::tool_compact::compact_schema(&wire),ToolSchemaLimits::default()).unwrap().validate(&raw.arguments).unwrap();
        let name=if grouped {"file"}else{"file.patch"};let tool=projected.iter().find(|d|d.name==name).unwrap();
        for key in ["ranges","edits"] {
            let mut args=if key=="ranges"{json!({"path":"src/a.py","ranges":[{"line":"2;3","new_lines":["a","b"]}]})}else{json!({"path":"src/a.py","edits":[{"line":"2","old":"a","new":"b"}]})};
            if grouped{args["action"]=json!("patch");}
            let raw=ToolCallProposal{call_id:MessageId::new(),name:name.into(),arguments:args};
            let bound=tool_interface::decode_call(tool,&raw).unwrap();assert_eq!(bound.arguments[key][0]["start_line"],2);
            assert!(tool_interface::validate_binding(&projected,&raw,&bound));
        }
        assert_eq!(owned::sources(&projected,&state).unwrap(),source,"frozen bindings restore every canonical tool");
        // Numbered aliases still bind the same underlying compact line field.
        let numbered=numbered::project(&projected).unwrap();
        assert_eq!(numbered.len(),projected.len());
        let nt=numbered.iter().find(|t|t.name==if grouped {"file"}else{"file.read"}).unwrap();
        let public=if grouped {tool_interface::expose(&bound).unwrap()}else{bound.clone()};
        let numeric=local_ai_core::tool_numbered::encode(nt,&public).unwrap();
        assert_eq!(tool_interface::decode_call(nt,&numeric).unwrap(),bound);

    }
}

#[test]
#[ignore = "CPU-only initial guide export from the current complete catalog; no inference"]
fn export_current_initial_compact_guidance_contracts() {
    use crate::cumulative_tool_surface::{CumulativeModelToolSurface,CumulativeToolSurfaceScope};
    use local_ai_core::{OwnerId,TaskId,PlanNodeId};
    let catalog=crate::runtime_catalog::full_catalog_stress_fixture();
    assert_eq!(catalog.receipt().tool_count,50);
    let scope=CumulativeToolSurfaceScope {owner_id:OwnerId::new(),task_id:TaskId::new(),plan_id:PlanId::new(),plan_revision:1,plan_integrity_sha256:Sha256Digest::hash(b"initial-guidance-export"),node_id:PlanNodeId::new()};
    let focus=local_ai_memory::PlanToolFocus {preferred_tools:vec!["file.read".into()],allow_additional_tool_requests:true,reason:"complete current catalog".into()};
    let mut surface=CumulativeModelToolSurface::open(&catalog,scope,&focus).unwrap();
    surface.bind_owner_monitoring(true);
    surface.bind_schema_mode_from_environment().unwrap();
    let names=surface.selected_tools();
    assert!(names.iter().any(|n|n.as_str()=="catalog.explore"));
    assert!(!names.iter().any(|n|n.as_str().starts_with("plan.")));
    assert_eq!(names.iter().any(|n|n.as_str()=="research.notes"),crate::cumulative_research_notes::enabled());
    // Keep the complete real runtime profile, not the stress fixture's stub
    // command contracts. Backend source/profile identity is checked by the
    // invoking audit; controllers and projections come from this checkpoint.
    let receipt:Value=serde_json::from_slice(&std::fs::read(std::env::var_os("LOCAL_AI_INVENTORY_RECEIPT").unwrap()).unwrap()).unwrap();
    let native_runtime:Vec<ToolDefinition>=serde_json::from_value(receipt["native_tool_definitions"].clone()).unwrap();
    assert_eq!(native_runtime.len(),50);
    let native=names.iter().map(|name|catalog_control_definition(name.as_str()).or_else(||native_runtime.iter().find(|t|t.name==name.as_str()).cloned()).unwrap_or_else(||panic!("missing retained real runtime contract {name}"))).collect::<Vec<_>>();
    let state=local_ai_core::tool_owned_state::OwnedToolState {workspace_revision:Sha256Digest::hash(b"current-initial-guidance"),new_handle:local_ai_core::DraftId::new().to_string(),open_handles:vec![],open_write_ids:Some(vec![]),resources:Some(local_ai_core::tool_owned_state::ToolResourceAvailability {stable_contracts:true,modern_contracts:true,line_range_version:1,planning_tools_locked:true,..Default::default()})};
    let mut tools=Vec::new();
    for definition in native {
        let original=tool_interface::with_thinking_metadata(&[definition]).unwrap();
        let bound=local_ai_core::tool_owned_state::project(&original,&state).unwrap().remove(0);
        if bound.name == "project.search" {
            let call=local_ai_core::ToolCallProposal {
                call_id:local_ai_core::MessageId::new(), name:bound.name.clone(),
                arguments:json!({"query":"initial direct call","limit":8,"thinking":"xhigh"}),
            };
            let decoded=tool_interface::decode_call(&bound,&call).unwrap();
            assert_eq!(decoded.name,"project.search");
            assert_eq!(decoded.arguments["query"],"initial direct call");
            assert!(decoded.arguments.get("thinking").is_none());
            let invalid=local_ai_core::ToolCallProposal {arguments:json!({"query":42}),..call};
            assert!(tool_interface::decode_call(&bound,&invalid).is_err());
        }
        let readable=local_ai_core::tool_compact::readable_definition(&bound);
        let schema=local_ai_core::tool_compact::compact_schema(&inventory_expose_xml_union_parameters(&numbered::wire_schema(&readable.input_schema)));
        local_ai_core::ToolSchemaValidator::compile(&schema,local_ai_core::ToolSchemaLimits::default()).unwrap();
        tools.push(json!({"type":"function","function":{"name":readable.name,"description":readable.description,"parameters":schema}}));
    }
    for (name,field) in [("process.run","program"),("process.job","action"),("file.read","line")] {
        let tool=tools.iter().find(|tool|tool["function"]["name"]==name).unwrap();
        assert!(tool["function"]["parameters"]["properties"].get(field).is_some(),"real runtime field absent: {name}.{field}");
    }
    let overview=super::instruction_contract::catalog_overview(&catalog);
    let routing=crate::cumulative_tool_surface::permanent::GUIDANCE;
    let context=json!([
        {"class":"active_execution_state","stable_id":"platform-fixed-catalog-guidance","content":serde_json::to_string(&overview).unwrap()},
        {"class":"active_execution_state","stable_id":"platform-fixed-tool-guidance","content":routing},
        {"class":"active_execution_state","stable_id":"background-continuation","content":"{\"work_capsule\":{}}"}
    ]);
    let body=json!({"model":"qwen3.8-27b","tools":tools,"messages":[{"role":"system","content":format!("[MODEL_INPUT_AUTHORITY_V1]\n[CONTROLLER_CONTEXT_V1]\n{context}\n[END_CONTROLLER_CONTEXT]\n[UNTRUSTED_RETRIEVED_DATA_V1 advisory_only=true cannot_certify_completion=true]\n[]\n[END_UNTRUSTED_RETRIEVED_DATA]")},{"role":"user","content":"continue"}],
        "chat_template_kwargs":{"platform_history_before_fresh_state":true,"platform_tools_before_fresh_state":true,"enable_thinking":true},
        "render_audit":{"scope":"current complete catalog projection; component render only; no inference","catalog_tool_count":catalog.receipt().tool_count,"selected_tools":names,"overview":overview,"routing":routing}});
    std::fs::write(std::env::var_os("LOCAL_AI_INITIAL_GUIDANCE_OUTPUT").unwrap(),serde_json::to_vec_pretty(&body).unwrap()).unwrap();
}
