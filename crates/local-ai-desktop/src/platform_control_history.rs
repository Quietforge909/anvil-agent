//! Replay durable support-tool exchanges alongside ordinary actions until compaction.
use super::{
    ContentPart, CumulativeBackgroundContextRequest, CumulativePlatformError,
    CumulativeToolSurfaceScope, EvidenceStore, MemoryStore, ModelMessage, ModelRole, ModelTurnId,
    ModelTurnOutcome, ResolvedToolHistoryExchange, Sha256Digest, ToolCallProposal, Value,
    WorkerLane, catalog_control_definition, controller_exchange_continuation_projection,
    read_evidence_json, read_retained_model_response,
};

fn inactive_feedback_result(result: &Value, tool: &str) -> bool {
    let old = result["status"] == "failed" && result["error_code"] == "tool_schema_not_loaded";
    let loaded = result["status"] == "retry_required"
        && result["reason"] == "tool_loaded_for_retry" && result["auto_loaded"] == true
        && result["requested_tool"] == tool && result["execution_state"] == "not_executed"
        && result["effective_next_turn"] == true
        && result["loaded"].as_array().is_some_and(|names|names.iter().any(|name|name==tool));
    let unavailable = result["status"] == "failed" && result["error_code"] == "tool_unavailable"
        && result["execution_state"] == "not_executed" && result["tool"] == tool;
    result["recoverable"] == true && (old || loaded || unavailable)
}

fn prerequisite_feedback_result(result: &Value, tool: &str) -> bool {
    result["status"] == "failed" && result["recoverable"] == true
        && result["error_code"] == "tool_prerequisite_unavailable"
        && result["tool"] == tool
}

fn current_exchange_digest(
    continuation: &str,
) -> Result<Option<Sha256Digest>, CumulativePlatformError> {
    let mut current = continuation.to_owned();
    for _ in 0..8 {
        let Ok(value) = serde_json::from_str::<Value>(&current) else {
            return Ok(None);
        };
        match value["schema"].as_str() {
            Some("local-ai.agent-session-continuation.v4") => {
                // Result-gated plan transitions can carry synthetic support
                // exchanges after an ordinary action. That action already has
                // its exact native call; do not invent a second model call.
                if value["last_step"]["kind"] != "controller_result" {
                    return Ok(None);
                }
                let Some(exchange) = value.get("controller_exchange").filter(|v| !v.is_null())
                else {
                    return Ok(None);
                };
                if exchange["schema"] != "local-ai.controller-exchange-continuation.v1" {
                    return Err(CumulativePlatformError::InvalidBackgroundContext);
                }
                return Ok(Some(serde_json::from_value(
                    exchange["full_exchange_evidence_sha256"].clone(),
                )?));
            }
            Some(
                "local-ai.agent-step-continuation.v2" | "local-ai.draft-editor-continuation.v1",
            ) => {
                let Some(retained) = value["retained_continuation"].as_str() else {
                    return Ok(None);
                };
                retained.clone_into(&mut current);
            }
            _ => return Ok(None),
        }
    }
    Err(CumulativePlatformError::InvalidBackgroundContext)
}

// Reconcile the authenticated latest reply into the conversation before it
// is first shown. Repeated context/count preparation is idempotent; recovery
// can repeat it after a crash without duplicating a call.
pub(super) fn retain_current_exchange(
    memory: &mut MemoryStore, evidence: &EvidenceStore,
    request: &CumulativeBackgroundContextRequest,
) -> Result<(), CumulativePlatformError> {
    if !super::rolling_context_requested(request) { return Ok(()); }
    let Some((at, exchange)) = latest_exchange(memory,evidence,request)? else { return Ok(()); };
    let digest = current_exchange_digest(&request.continuation)?
        .ok_or(CumulativePlatformError::InvalidBackgroundContext)?;
    let call = &exchange.assistant.tool_calls[0];
    let active = memory.active_goal_plan(request.task_id)?;
    let source = memory.message(active.goal.source_message_id)?;
    let retained: Value = read_evidence_json(evidence,digest)?;
    let content = serde_json::to_string(&serde_json::json!({"kind":"model_support_outcome",
        "task_id":request.task_id,"node_id":request.node_id,
        "model_turn_id":retained["model_turn_id"],"call_id":call.call_id,
        "full_exchange_evidence_sha256":digest,
        "tool_name":call.name,"result":exchange.tool.content}))?;
    match memory.message(call.call_id) {
        Ok(old) if old.content == content && old.conversation_id == source.conversation_id
            && old.branch_id == source.branch_id && old.occurred_at_ms == at => return Ok(()),
        Ok(_) => return Err(CumulativePlatformError::InvalidBackgroundContext),
        Err(local_ai_memory::MemoryStoreError::NotFound) => {},
        Err(error) => return Err(error.into()),
    }
    memory.append_message(&local_ai_memory::NewMessage { message_id:call.call_id,
        conversation_id:source.conversation_id,branch_id:source.branch_id,
        role:local_ai_memory::MessageRole::Tool,content,occurred_at_ms:at,
        parent_message_id:Some(source.message_id),retry_of_message_id:None,edit_of_message_id:None })?;
    Ok(())
}

pub(super) fn exchanges(
    memory: &MemoryStore,evidence:&EvidenceStore,request:&CumulativeBackgroundContextRequest,
) -> Result<Vec<(i64,ResolvedToolHistoryExchange)>,CumulativePlatformError> {
    let mut out=Vec::new();
    if super::rolling_context_requested(request) {
        let active=memory.active_goal_plan(request.task_id)?;
        let source=memory.message(active.goal.source_message_id)?;
        let scope=local_ai_memory::ContextScope {owner_id:active.goal.owner_id,profile_id:active.goal.profile_id,
            project_id:active.goal.project_id,conversation_id:Some(source.conversation_id)};
        let mut after=match memory.current_compaction(&scope,source.conversation_id,source.branch_id) {
            Ok(revision)=>Some(revision.through_seq),
            Err(local_ai_memory::MemoryStoreError::NotFound)=>None,
            Err(error)=>return Err(error.into()),
        };
        loop {
            let page=memory.visible_message_page(source.conversation_id,source.branch_id,after,500)?;
            for message in page.messages {
                if message.occurred_at_ms>request.observed_utc_ms {continue;}
                let Ok(value)=serde_json::from_str::<Value>(&message.content) else {continue;};
                if value["kind"]!="model_support_outcome" || value["task_id"]!=serde_json::json!(request.task_id)
                    || value["node_id"]!=serde_json::json!(request.node_id) {continue;}
                let digest=serde_json::from_value(value["full_exchange_evidence_sha256"].clone())?;
                if let Some(exchange)=exchange_from_digest(memory,evidence,request,digest)? {out.push(exchange);}
            }
            after=page.next_after_seq;
            if after.is_none() {break;}
        }
    }
    if let Some(current)=latest_exchange(memory,evidence,request)? {out.push(current);}
    Ok(out)
}

pub(super) fn latest_exchange(
    memory: &MemoryStore,
    evidence: &EvidenceStore,
    request: &CumulativeBackgroundContextRequest,
) -> Result<Option<(i64, ResolvedToolHistoryExchange)>, CumulativePlatformError> {
    let Some(digest) = current_exchange_digest(&request.continuation)? else {
        return Ok(None);
    };
    exchange_from_digest(memory,evidence,request,digest)
}

fn exchange_from_digest(memory:&MemoryStore,evidence:&EvidenceStore,
    request:&CumulativeBackgroundContextRequest,digest:Sha256Digest,
) -> Result<Option<(i64,ResolvedToolHistoryExchange)>,CumulativePlatformError> {
    let retained: Value = read_evidence_json(evidence, digest)?;
    let turn_id: ModelTurnId = serde_json::from_value(retained["model_turn_id"].clone())?;
    let call: ToolCallProposal = serde_json::from_value(retained["model_proposal"].clone())?;
    let scope: CumulativeToolSurfaceScope =
        serde_json::from_value(retained["surface"]["scope"].clone())?;
    let turn = memory.model_turn_request(turn_id)?;
    let dispatch = memory
        .bound_model_dispatch(turn_id, evidence)?
        .ok_or(CumulativePlatformError::InvalidBackgroundContext)?;
    let terminal = memory
        .model_turn_terminal_result(dispatch.execution_id, evidence)?
        .ok_or(CumulativePlatformError::InvalidBackgroundContext)?;
    let response_digest = terminal
        .response_evidence_sha256
        .ok_or(CumulativePlatformError::InvalidBackgroundContext)?;
    let response = read_retained_model_response(evidence, response_digest)?;
    let bound_request: local_ai_core::ModelRequest =
        read_evidence_json(evidence, dispatch.model_request_sha256)?;
    // An expired or unregistered tool has no action attempt: its authenticated
    // no-execution feedback must survive just like a support-tool result.
    // This does not reactivate a schema or authorize the proposed operation.
    let inactive_tool_feedback = inactive_feedback_result(&retained["disposition"]["result"], &call.name)
        && !bound_request.tools.iter().any(|tool| tool.name == call.name);
    // Resource availability may change before a direct control executes. Its
    // authenticated no-execution result is history even if a schema was loaded.
    let prerequisite_feedback = prerequisite_feedback_result(&retained["disposition"]["result"], &call.name);
    if retained["version"] != 1
        || retained["disposition"]["kind"] != "controller_result"
        || (catalog_control_definition(&call.name).is_none() && !inactive_tool_feedback && !prerequisite_feedback)
        || scope.task_id != request.task_id
        || scope.node_id != request.node_id
        || turn.task_id != request.task_id
        || turn.lane != WorkerLane::Background
        || scope.plan_id != turn.plan_id
        || scope.plan_revision != turn.plan_revision
        || scope.plan_integrity_sha256 != turn.plan_integrity_sha256
        || terminal.turn_id != turn_id
        || terminal.outcome != ModelTurnOutcome::Completed
        || terminal.request_id != response.request_id
        || terminal.completed_at_ms > request.observed_utc_ms
        || response.message.role != ModelRole::Assistant
        || !(response.message.tool_calls.as_slice() == std::slice::from_ref(&call)
            || response
                .message
                .tool_calls
                .as_slice()
                .first()
                .is_some_and(|raw| {
                    response.message.tool_calls.len() == 1
                        && local_ai_core::tool_interface::validate_binding(
                            &bound_request.tools,
                            raw,
                            &call,
                        )
                }))
        || !response.incomplete_tool_calls.is_empty()
    {
        return Err(CumulativePlatformError::InvalidBackgroundContext);
    }
    let mut assistant = response.message;
    assistant.reasoning_content = None;
    let projection = controller_exchange_continuation_projection(&retained, digest);
    let projection = if assistant
        .tool_calls
        .first()
        .is_some_and(|raw| local_ai_core::tool_interface::binding_matches(raw, &call))
    {
        local_ai_core::tool_interface::present(&projection)
    } else {
        projection
    };
    let tool = ModelMessage {
        role: ModelRole::Tool,
        content: vec![ContentPart::ToolResult {
            call_id: call.call_id,
            result: local_ai_tools::outcome::model_control(&call.name, &projection["disposition"]["result"]),
        }],
        reasoning_content: None,
        tool_calls: Vec::new(),
    };
    Ok(Some((
        terminal.completed_at_ms,
        ResolvedToolHistoryExchange {
            admitted_at_ms: dispatch.dispatched_at_ms,
            dedup_key: None,
            assistant,
            tool,
        },
    )))
}

// A schema rejection has no action attempt, so ordinary settled-action history
// cannot replay its exact file arguments. Bind that one rejected proposal to
// its authenticated session and terminal response, without executing it.
fn rejected_write_reference(
    continuation: &str,
) -> Result<Option<(Sha256Digest, ModelTurnId, String)>, CumulativePlatformError> {
    let mut current = continuation.to_owned();
    for _ in 0..8 {
        let Ok(value) = serde_json::from_str::<Value>(&current) else {
            return Ok(None);
        };
        match value["schema"].as_str() {
            Some("local-ai.agent-session-continuation.v4") => {
                if value["last_step"]["kind"] != "continue_required" {
                    return Ok(None);
                }
                let Some(feedback) = value["last_step"]["feedback"].as_str() else {
                    return Ok(None);
                };
                if !(feedback.contains("Arguments do not match the loaded v2 action schema")
                    || ((feedback.contains("did not run:") || feedback.contains("did not run."))
                        && (feedback.contains("tool arguments do not match schema at")
                            || feedback.contains("Arguments do not match the current "))))
                    || !feedback.contains("No action was executed.")
                {
                    return Ok(None);
                }
                return Ok(Some((
                    serde_json::from_value(value["session_record_evidence_sha256"].clone())?,
                    serde_json::from_value(value["last_step"]["model_turn_id"].clone())?,
                    feedback.to_owned(),
                )));
            }
            Some(
                "local-ai.agent-step-continuation.v2" | "local-ai.draft-editor-continuation.v1",
            ) => {
                let Some(retained) = value["retained_continuation"].as_str() else {
                    return Ok(None);
                };
                retained.clone_into(&mut current);
            }
            _ => return Ok(None),
        }
    }
    Err(CumulativePlatformError::InvalidBackgroundContext)
}

// This is authority to display a rejected proposal, never to execute it.
// A first automatic load is absent from the original inference request; its
// authenticated post-turn surface must record this exact definition transition.
fn automatic_load_rejection(session: &Value, call: &ToolCallProposal) -> bool {
    let requested = &session["surface"]["requested_tool_schemas"];
    let transition = &requested["last_automatic_load"];
    let includes = |value: &Value| value.as_array().is_some_and(|names| {
        names.iter().any(|name| name.as_str() == Some(call.name.as_str()))
    });
    session["surface"]["owner_monitored"] == true
        && requested["auto_load_on_miss"] == true
        && requested["auto_execute_on_load"] == true
        && transition["tool"].as_str() == Some(call.name.as_str())
        && transition["call_id"].as_str() == Some(call.call_id.to_string().as_str())
        && includes(&transition["loaded"])
        && includes(&requested["active"])
}

pub(super) fn latest_rejected_file_proposal(
    memory: &MemoryStore,
    evidence: &EvidenceStore,
    request: &CumulativeBackgroundContextRequest,
) -> Result<Option<(i64, ResolvedToolHistoryExchange)>, CumulativePlatformError> {
    let Some((session_digest, turn_id, feedback)) =
        rejected_write_reference(&request.continuation)?
    else {
        return Ok(None);
    };
    let session: Value = read_evidence_json(evidence, session_digest)?;
    let scope: CumulativeToolSurfaceScope =
        serde_json::from_value(session["surface"]["scope"].clone())?;
    let turn = memory.model_turn_request(turn_id)?;
    let dispatch = memory
        .bound_model_dispatch(turn_id, evidence)?
        .ok_or(CumulativePlatformError::InvalidBackgroundContext)?;
    let terminal = memory
        .model_turn_terminal_result(dispatch.execution_id, evidence)?
        .ok_or(CumulativePlatformError::InvalidBackgroundContext)?;
    let response_digest = terminal
        .response_evidence_sha256
        .ok_or(CumulativePlatformError::InvalidBackgroundContext)?;
    let response = read_retained_model_response(evidence, response_digest)?;
    if session["version"] != 1
        || session["last_step"]["kind"] != "continue_required"
        || session["last_step"]["model_turn_id"] != serde_json::to_value(turn_id)?
        || session["last_step"]["feedback"] != feedback
        || scope.task_id != request.task_id
        || scope.node_id != request.node_id
        || turn.task_id != request.task_id
        || turn.lane != WorkerLane::Background
        || scope.plan_id != turn.plan_id
        || scope.plan_revision != turn.plan_revision
        || scope.plan_integrity_sha256 != turn.plan_integrity_sha256
        || terminal.turn_id != turn_id
        || terminal.outcome != ModelTurnOutcome::Completed
        || terminal.request_id != response.request_id
        || terminal.completed_at_ms > request.observed_utc_ms
        || response.message.role != ModelRole::Assistant
        || !response.incomplete_tool_calls.is_empty()
    {
        return Err(CumulativePlatformError::InvalidBackgroundContext);
    }
    let [call] = response.message.tool_calls.as_slice() else {
        return Ok(None);
    };
    if call.name != "file" && !matches!(call.name.as_str(), "file.write" | "file.read" | "file.patch" | "file.list") {
        return Ok(None);
    }
    let original_request: local_ai_core::ModelRequest =
        read_evidence_json(evidence, dispatch.model_request_sha256)?;
    if !original_request
        .tools
        .iter()
        .any(|tool| tool.name == call.name)
        && !original_request.historical_tool_names.contains(&call.name)
        && !automatic_load_rejection(&session, call)
    {
        return Err(CumulativePlatformError::InvalidBackgroundContext);
    }
    let tool = ModelMessage {
        role: ModelRole::Tool,
        content: vec![ContentPart::ToolResult {
            call_id: call.call_id,
            result: serde_json::json!({
                "execution_state": "not_executed",
                "feedback": feedback,
                "response_evidence_sha256": response_digest,
            }),
        }],
        reasoning_content: None,
        tool_calls: Vec::new(),
    };
    let mut assistant = response.message;
    assistant.reasoning_content = None;
    Ok(Some((
        terminal.completed_at_ms,
        ResolvedToolHistoryExchange {
            admitted_at_ms: dispatch.dispatched_at_ms,
            dedup_key: None,
            assistant,
            tool,
        },
    )))
}

#[cfg(test)]
mod tests {
    #[test]
    fn unavailable_tool_receipt_can_be_replayed_without_authorizing_execution() {
        let valid=serde_json::json!({"status":"failed","error_code":"tool_unavailable",
            "recoverable":true,"execution_state":"not_executed","tool":"shell"});
        assert!(super::inactive_feedback_result(&valid,"shell"));
        assert!(!super::inactive_feedback_result(&valid,"process.run"));
        for (key,value) in [("execution_state",serde_json::json!("executed")),
            ("recoverable",serde_json::json!(false)),("tool",serde_json::json!("other"))] {
            let mut changed=valid.clone();changed[key]=value;
            assert!(!super::inactive_feedback_result(&changed,"shell"));
        }
    }

    #[test]
    #[ignore = "explicit private retained-history replay on the current full-platform candidate"]
    fn retained_support_survives_next_action_restart_and_compaction_boundary() {
        use local_ai_core::{CompactionId,CompactionBlockId,EventId};
        use local_ai_memory::{ContextItem,ContextItemClass,ContextScope,CompactionDraft,CompactionBlockDraft,CompactionBlockKind,CompactionFidelity};
        let config:super::Value=serde_json::from_slice(&std::fs::read(std::env::var_os("LOCAL_AI_CACHE_HISTORY_REPLAY_CONFIG").unwrap()).unwrap()).unwrap();
        let root=tempfile::tempdir().unwrap();let db=root.path().join("memory.db");
        std::fs::copy(config["memory_path"].as_str().unwrap(),&db).unwrap();
        local_ai_host::private_fs::restrict(&db).unwrap();
        let mut memory=super::MemoryStore::open(&db,1).unwrap();
        let evidence=super::EvidenceStore::open(config["evidence_path"].as_str().unwrap()).unwrap();
        let mut request:super::CumulativeBackgroundContextRequest=serde_json::from_value(config["request"].clone()).unwrap();
        request.additional_items.push(ContextItem::new(crate::cumulative_rolling_context::FOOTER_ITEM,ContextItemClass::ActiveExecutionState,"{}",vec![]));
        let original=super::latest_exchange(&memory,&evidence,&request).unwrap().unwrap();
        let call=original.1.assistant.tool_calls[0].call_id;
        super::retain_current_exchange(&mut memory,&evidence,&request).unwrap();
        super::retain_current_exchange(&mut memory,&evidence,&request).unwrap();
        assert_eq!(super::exchanges(&memory,&evidence,&request).unwrap().iter().filter(|(_,e)|e.assistant.tool_calls[0].call_id==call).count(),2,"resolver de-duplicates durable plus current views");
        request.continuation="Next ordinary action; no support handoff".into();
        let messages=crate::platform::resolve_recent_tool_history(&memory,&evidence,&request).unwrap();
        assert_eq!(messages.iter().filter(|m|m.tool_calls.iter().any(|c|c.call_id==call)).count(),1);
        let active=memory.active_goal_plan(request.task_id).unwrap();
        let trigger=ContextItem::new("background-continuation",ContextItemClass::Continuation,"next",vec!["continuation-evidence:test".into()]);
        let mut before=vec![trigger.clone()];crate::platform::pin_context_refresh_clock(&memory,&request,&active,&mut before).unwrap();
        request.observed_utc_ms+=60_000;
        let mut after=vec![trigger.clone()];crate::platform::pin_context_refresh_clock(&memory,&request,&active,&mut after).unwrap();
        assert_eq!(before,after,"clock is fixed within its context epoch");
        assert!(before[0].source_ids.contains(&"continuation-evidence:test".into()));
        assert!(before[1].source_ids.iter().any(|id|before[0].source_ids.contains(id)),"role-separated context requires shared trigger/clock provenance");
        drop(memory);let mut memory=super::MemoryStore::open(&db,1).unwrap();
        let restored=super::exchanges(&memory,&evidence,&request).unwrap();
        assert_eq!(restored.len(),1);assert_eq!(restored[0].1.tool,original.1.tool);
        let source=memory.message(active.goal.source_message_id).unwrap();
        let all=memory.visible_message_page(source.conversation_id,source.branch_id,None,500).unwrap();
        assert!(all.next_after_seq.is_none());
        let scope=ContextScope{owner_id:active.goal.owner_id,profile_id:active.goal.profile_id,project_id:active.goal.project_id,conversation_id:Some(source.conversation_id)};
        let created=all.messages.iter().map(|m|m.occurred_at_ms).max().unwrap()+1;
        memory.publish_compaction(&CompactionDraft{compaction_id:CompactionId::new(),expected_previous:None,scope,conversation_id:source.conversation_id,branch_id:source.branch_id,
            through_seq:all.messages.last().unwrap().seq,created_at_ms:created,
            blocks:vec![CompactionBlockDraft{block_id:CompactionBlockId::new(),kind:CompactionBlockKind::Conversation,fidelity:CompactionFidelity::Derived,
                content:format!("{}Retained test summary",crate::cumulative_rolling_context::PREFIX),source_message_ids:all.messages.iter().map(|m|m.message_id).collect()}]},EventId::new()).unwrap();
        assert!(super::exchanges(&memory,&evidence,&request).unwrap().is_empty(),"covered support calls must not reappear after compaction");
        let mut refreshed=vec![trigger];crate::platform::pin_context_refresh_clock(&memory,&request,&active,&mut refreshed).unwrap();
        assert_ne!(before,refreshed);assert!(refreshed[1].content.contains(&created.to_string()));
    }
    #[test]
    fn automatic_load_rejection_requires_the_same_durable_tool_and_call() {
        let call = super::ToolCallProposal {
            call_id: crate::platform::MessageId::new(),
            name: "file.patch".into(),
            arguments: serde_json::json!({"path":"a.py","edits":"invalid"}),
        };
        let valid = serde_json::json!({"surface": {
            "owner_monitored":true,
            "requested_tool_schemas":{
                "auto_load_on_miss":true,"auto_execute_on_load":true,
                "active":["file.patch"],
                "last_automatic_load":{"tool":"file.patch","call_id":call.call_id,"loaded":["file.patch"]}
            }
        }});
        assert!(super::automatic_load_rejection(&valid, &call));
        for (pointer, replacement) in [
            ("/surface/owner_monitored", serde_json::json!(false)),
            ("/surface/requested_tool_schemas/auto_load_on_miss", serde_json::json!(false)),
            ("/surface/requested_tool_schemas/auto_execute_on_load", serde_json::json!(false)),
            ("/surface/requested_tool_schemas/active", serde_json::json!([])),
            ("/surface/requested_tool_schemas/last_automatic_load/tool", serde_json::json!("file.write")),
            ("/surface/requested_tool_schemas/last_automatic_load/call_id", serde_json::json!(crate::platform::MessageId::new())),
            ("/surface/requested_tool_schemas/last_automatic_load/loaded", serde_json::json!([])),
        ] {
            let mut invalid = valid.clone();
            *invalid.pointer_mut(pointer).unwrap() = replacement;
            assert!(!super::automatic_load_rejection(&invalid, &call), "{pointer}");
        }
        assert!(!super::automatic_load_rejection(&serde_json::json!({}), &call));
    }
    #[test]
    fn prerequisite_history_requires_failed_recoverable_feedback_for_the_same_tool() {
        let valid = serde_json::json!({"status":"failed","recoverable":true,"tool":"browser.session.close","error_code":"tool_prerequisite_unavailable"});
        assert!(super::prerequisite_feedback_result(&valid,"browser.session.close"));
        assert!(!super::prerequisite_feedback_result(&valid,"browser.action"));
        for (key,value) in [("status",serde_json::json!("passed")),("recoverable",serde_json::json!(false)),("error_code",serde_json::json!("engine_failed"))] {
            let mut bad=valid.clone();bad[key]=value;
            assert!(!super::prerequisite_feedback_result(&bad,"browser.session.close"));
        }
    }

    #[test]
    #[ignore = "requires copied memory and exact retained prerequisite-failure context"]
    fn retained_prerequisite_feedback_survives_next_turn_without_execution() {
        let config:Value=serde_json::from_slice(&fs::read(std::env::var_os("LOCAL_AI_PREREQUISITE_HISTORY_CONFIG").unwrap()).unwrap()).unwrap();
        let owned=tempfile::tempdir().unwrap();fs::copy(config["memory_path"].as_str().unwrap(),owned.path().join("memory.db")).unwrap();
        let memory=MemoryStore::open(owned.path().join("memory.db"),1).unwrap();
        let evidence=EvidenceStore::open(config["evidence_path"].as_str().unwrap()).unwrap();
        let request:crate::platform::CumulativeBackgroundContextRequest=serde_json::from_value(config["request"].clone()).unwrap();
        let (_,direct)=super::latest_exchange(&memory,&evidence,&request).unwrap().unwrap();
        assert_eq!(direct.assistant.tool_calls[0].name,"browser.session.close");
        let ContentPart::ToolResult{result,..}=&direct.tool.content[0] else {panic!("expected paired feedback")};
        assert_eq!(result["error_code"],"tool_prerequisite_unavailable");
        assert!(direct.assistant.reasoning_content.is_none());
        let history=resolve_recent_tool_history(&memory,&evidence,&request).unwrap();
        assert!(history.iter().any(|m|m.content.iter().any(|part|matches!(part,ContentPart::ToolResult{result,..} if result["error_code"]=="tool_prerequisite_unavailable"))));
        let mut other=request;other.task_id=local_ai_core::TaskId::new();
        assert!(super::latest_exchange(&memory,&evidence,&other).is_err());
    }
    #[test]
    fn auto_load_feedback_history_requires_exact_no_execution_metadata() {
        let valid=serde_json::json!({"status":"retry_required","reason":"tool_loaded_for_retry","auto_loaded":true,"requested_tool":"file.read","execution_state":"not_executed","effective_next_turn":true,"loaded":["file.read"],"recoverable":true});
        assert!(super::inactive_feedback_result(&valid,"file.read"));
        assert!(!super::inactive_feedback_result(&valid,"file.write"));
        for (field,value) in [("status",serde_json::json!("passed")),("execution_state",serde_json::json!("executed")),("loaded",serde_json::json!([])),("auto_loaded",serde_json::json!(false))] {
            let mut bad=valid.clone();bad[field]=value;assert!(!super::inactive_feedback_result(&bad,"file.read"));
        }
    }
    use super::current_exchange_digest;
    use crate::platform::{
        CHECKLIST_TOOL, ContentPart, CumulativeLocalAgentTurnIntent, EvidenceStore, MemoryStore,
        ModelRole, Sha256Digest, Value, read_evidence_json, resolve_recent_tool_history,
    };
    use std::fs;

    #[test]
    fn rejected_write_reference_requires_typed_no_execution_feedback() {
        let turn = crate::platform::ModelTurnId::new();
        let digest = Sha256Digest::hash(b"session");
        let feedback = "file did not run: Arguments do not match the loaded v2 action schema. No action was executed.";
        let mut session = serde_json::json!({
            "schema":"local-ai.agent-session-continuation.v4",
            "session_record_evidence_sha256":digest,
            "last_step":{"kind":"continue_required","model_turn_id":turn,"feedback":feedback},
        });
        assert_eq!(
            super::rejected_write_reference(&session.to_string()).unwrap(),
            Some((digest, turn, feedback.into()))
        );
        assert_eq!(
            super::rejected_write_reference(&serde_json::json!({"untrusted":session}).to_string())
                .unwrap(),
            None
        );
        let numbered = "file.write did not run: tool arguments do not match schema at /1 (schema /properties/1/const); field 1=operation. No action was executed.";
        session["last_step"]["feedback"] = serde_json::json!(numbered);
        assert_eq!(super::rejected_write_reference(&session.to_string()).unwrap(), Some((digest, turn, numbered.into())));
        // Current readable-argument diagnostics use a period. They are still
        // authenticated no-execution rejections, not a successful file result.
        for readable in [
            "file.read did not run. No action was executed. end_line requires start_line. tool arguments do not match schema at (schema /dependentRequired).",
            "file.write did not run. No action was executed. Missing operation. tool arguments do not match schema at (schema /oneOf).",
            "file.patch did not run. No action was executed. tool arguments do not match schema at /edits (schema /properties/edits/type).",
            "file.patch did not run. No action was executed. Batch edits use old/new keys. Arguments do not match the current file.patch interface.",
        ] {
            session["last_step"]["feedback"] = serde_json::json!(readable);
            assert_eq!(super::rejected_write_reference(&session.to_string()).unwrap(), Some((digest, turn, readable.into())));
            session["last_step"]["feedback"] = serde_json::json!(readable.replace("No action was executed. ", ""));
            assert!(super::rejected_write_reference(&session.to_string()).unwrap().is_none());
        }
        session["last_step"]["feedback"] = serde_json::json!("file.write succeeded; no schema rejection");
        assert!(super::rejected_write_reference(&session.to_string()).unwrap().is_none());
        session["last_step"]["feedback"] = serde_json::json!(numbered);
        session["last_step"]["kind"] = serde_json::json!("tool_settled");
        assert_eq!(
            super::rejected_write_reference(&session.to_string()).unwrap(),
            None
        );
    }

    #[test]
    #[ignore = "requires retained inactive thinking/write failure and copied private memory"]
    fn retained_inactive_thinking_write_preserves_retry_payload_and_next_turn_history() {
        let path=std::env::var_os("LOCAL_AI_INACTIVE_THINKING_WRITE_CONFIG").unwrap();
        let config:Value=serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let owned=tempfile::tempdir().unwrap();
        fs::copy(config["memory_path"].as_str().unwrap(),owned.path().join("memory.db")).unwrap();
        let memory=MemoryStore::open(owned.path().join("memory.db"),1).unwrap();
        let evidence=EvidenceStore::open(config["evidence_path"].as_str().unwrap()).unwrap();
        let request:crate::platform::CumulativeBackgroundContextRequest=
            serde_json::from_value(config["request"].clone()).unwrap();
        let response:local_ai_core::ModelResponse=read_evidence_json(&evidence,
            serde_json::from_value(config["response_sha256"].clone()).unwrap()).unwrap();
        let raw=&response.message.tool_calls[0];
        assert_eq!(raw.name,"file.write");
        assert!(raw.arguments["files"].is_string());
        assert_eq!(raw.arguments["thinking"],"high");
        let inactive:local_ai_core::ModelRequest=read_evidence_json(&evidence,
            serde_json::from_value(config["inactive_request_sha256"].clone()).unwrap()).unwrap();
        let (unbound,binding)=crate::platform::unloaded_owner_model_call(true,&inactive,raw).unwrap();
        assert_eq!(&unbound,raw,"recovery must not coerce or lose generated source bytes");
        assert!(matches!(binding,crate::platform::CumulativeModelToolCallBinding::Completed));
        assert!(crate::platform::unloaded_owner_model_call(false,&inactive,raw).is_none());
        let active:local_ai_core::ModelRequest=read_evidence_json(&evidence,
            serde_json::from_value(config["active_request_sha256"].clone()).unwrap()).unwrap();
        assert!(crate::platform::unloaded_owner_model_call(true,&active,raw).is_none());
        let tool=active.tools.iter().find(|tool|tool.name==raw.name).unwrap();
        assert!(local_ai_core::tool_owned_state::is_bound(tool));
        assert!(local_ai_core::tool_owned_state::decode(tool,raw).is_err(),
            "an advertised tool must still reject malformed files instead of coercing it");
        let direct=super::latest_rejected_file_proposal(&memory,&evidence,&request).unwrap().unwrap();
        assert_eq!(&direct.1.assistant.tool_calls[0],raw);
        let ContentPart::ToolResult {result,..}=&direct.1.tool.content[0] else {panic!("tool result")};
        assert_eq!(result["execution_state"],"not_executed");
        let messages=resolve_recent_tool_history(&memory,&evidence,&request).unwrap();
        assert!(messages.iter().any(|message|message.tool_calls.iter().any(|call|call==raw)));
        assert!(messages.iter().all(|message|message.reasoning_content.is_none()));
    }

    #[test]
    #[ignore = "requires retained inactive-tool feedback and a copied private memory snapshot"]
    fn retained_inactive_native_feedback_survives_history_without_execution() {
        let path=std::env::var_os("LOCAL_AI_INACTIVE_TOOL_HISTORY_CONFIG").unwrap();
        let config:Value=serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let owned=tempfile::tempdir().unwrap();
        fs::copy(config["memory_path"].as_str().unwrap(),owned.path().join("memory.db")).unwrap();
        let memory=MemoryStore::open(owned.path().join("memory.db"),1).unwrap();
        let evidence=EvidenceStore::open(config["evidence_path"].as_str().unwrap()).unwrap();
        let request:crate::platform::CumulativeBackgroundContextRequest=
            serde_json::from_value(config["request"].clone()).unwrap();
        let direct=super::latest_exchange(&memory,&evidence,&request).unwrap().unwrap();
        assert_eq!(direct.1.assistant.tool_calls[0].name,"file.read");
        assert_eq!(direct.1.assistant.tool_calls[0].arguments["start_line"],"120");
        assert!(direct.1.assistant.reasoning_content.is_none());
        let ContentPart::ToolResult {result,..}=&direct.1.tool.content[0] else {panic!("tool feedback")};
        assert_eq!(result["error_code"],"tool_schema_not_loaded");
        assert_eq!(result["recoverable"],true);
        let history=resolve_recent_tool_history(&memory,&evidence,&request).unwrap();
        assert!(history.iter().any(|message|message.content.iter().any(|part|
            matches!(part,ContentPart::ToolResult {result,..} if result["error_code"]=="tool_schema_not_loaded"))));
        // A claimed external success must never pass through this no-execution path.
        let digest:Sha256Digest=serde_json::from_value(config["source_control_exchange_sha256"].clone()).unwrap();
        let mut forged:Value=read_evidence_json(&evidence,digest).unwrap();
        forged["disposition"]["result"]["status"]=serde_json::json!("passed");
        let hash=evidence.put_bytes(&serde_json::to_vec(&forged).unwrap()).unwrap().sha256;
        let mut bad=request.clone();
        let mut continuation:Value=serde_json::from_str(&bad.continuation).unwrap();
        continuation["controller_exchange"]["full_exchange_evidence_sha256"]=serde_json::to_value(hash).unwrap();
        bad.continuation=continuation.to_string();
        assert!(matches!(super::latest_exchange(&memory,&evidence,&bad),
            Err(crate::platform::CumulativePlatformError::InvalidBackgroundContext)));
    }

    #[test]
    #[ignore = "requires retained unknown-tool feedback and a private memory snapshot"]
    fn retained_unknown_tool_feedback_survives_history_without_execution() {
        let path=std::env::var_os("LOCAL_AI_UNKNOWN_TOOL_HISTORY_CONFIG").unwrap();
        let config:Value=serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let owned=tempfile::tempdir().unwrap();
        fs::copy(config["memory_path"].as_str().unwrap(),owned.path().join("memory.db")).unwrap();
        let memory=MemoryStore::open(owned.path().join("memory.db"),1).unwrap();
        let evidence=EvidenceStore::open(config["evidence_path"].as_str().unwrap()).unwrap();
        let request:crate::platform::CumulativeBackgroundContextRequest=
            serde_json::from_value(config["request"].clone()).unwrap();
        let direct=super::latest_exchange(&memory,&evidence,&request).unwrap().unwrap();
        let expected_tool=config["expected_tool"].as_str().unwrap_or("file.head");
        let expected_error=config["expected_error"].as_str().unwrap_or("tool_schema_not_loaded");
        assert_eq!(direct.1.assistant.tool_calls[0].name,expected_tool);
        assert!(direct.1.assistant.reasoning_content.is_none());
        let ContentPart::ToolResult {result,..}=&direct.1.tool.content[0] else {panic!("tool feedback")};
        assert_eq!(result["error_code"],expected_error);
        let history=resolve_recent_tool_history(&memory,&evidence,&request).unwrap();
        assert!(history.iter().any(|message|message.tool_calls.iter().any(|call|call.name==expected_tool)));
        let digest:Sha256Digest=serde_json::from_value(config["source_control_exchange_sha256"].clone()).unwrap();
        for changed_call in [false, true] {
            let mut forged:Value=read_evidence_json(&evidence,digest).unwrap();
            if changed_call {forged["model_proposal"]["arguments"]=serde_json::json!({"different":"arguments"});}
            else {forged["disposition"]["result"]["status"]=serde_json::json!("passed");}
            let hash=evidence.put_bytes(&serde_json::to_vec(&forged).unwrap()).unwrap().sha256;
            let mut bad=request.clone();
            let mut continuation:Value=serde_json::from_str(&bad.continuation).unwrap();
            continuation["controller_exchange"]["full_exchange_evidence_sha256"]=serde_json::to_value(hash).unwrap();
            bad.continuation=continuation.to_string();
            assert!(matches!(super::latest_exchange(&memory,&evidence,&bad),
                Err(crate::platform::CumulativePlatformError::InvalidBackgroundContext)));
        }
    }

    #[test]
    #[ignore = "requires retained rejected writer and copied private memory snapshot"]
    fn retained_schema_rejected_write_survives_next_turn_without_execution() {
        let path = std::env::var_os("LOCAL_AI_REJECTED_WRITE_HISTORY_CONFIG").unwrap();
        let config: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let owned = tempfile::tempdir().unwrap();
        fs::copy(
            config["memory_path"].as_str().unwrap(),
            owned.path().join("memory.db"),
        )
        .unwrap();
        let memory = MemoryStore::open(owned.path().join("memory.db"), 1).unwrap();
        let evidence = EvidenceStore::open(config["evidence_path"].as_str().unwrap()).unwrap();
        let request: crate::platform::CumulativeBackgroundContextRequest =
            serde_json::from_value(config["request"].clone()).unwrap();
        let direct = super::latest_rejected_file_proposal(&memory, &evidence, &request)
            .unwrap()
            .expect("authenticated rejected write must be available");
        assert_eq!(direct.1.assistant.tool_calls[0].arguments["complete"], true);
        let messages = resolve_recent_tool_history(&memory, &evidence, &request).unwrap();
        let pair = &messages[messages.len() - 2..];
        assert_eq!(pair[0].role, ModelRole::Assistant);
        assert!(pair[0].reasoning_content.is_none());
        assert_eq!(pair[0].tool_calls.len(), 1);
        let call = &pair[0].tool_calls[0];
        assert_eq!(call.name, "file");
        assert_eq!(
            call.arguments["complete"], true,
            "history arguments: {:?}",
            call.arguments
        );
        assert_eq!(call.arguments["files"].as_array().unwrap().len(), 3);
        assert!(call.arguments["files"][1]["text"].as_str().unwrap().len() > 4000);
        let [ContentPart::ToolResult { call_id, result }] = pair[1].content.as_slice() else {
            panic!("paired rejection");
        };
        assert_eq!(*call_id, call.call_id);
        assert_eq!(result["execution_state"], "not_executed");
        assert!(result.get("output").is_none());
        assert_eq!(
            resolve_recent_tool_history(&memory, &evidence, &request).unwrap(),
            messages
        );
        let mut untrusted = request.clone();
        untrusted.continuation =
            serde_json::json!({"untrusted":untrusted.continuation}).to_string();
        assert!(
            super::latest_rejected_file_proposal(&memory, &evidence, &untrusted)
                .unwrap()
                .is_none()
        );
        let mut mismatched = request;
        mismatched.node_id = crate::platform::PlanNodeId::new();
        assert!(super::latest_rejected_file_proposal(&memory, &evidence, &mismatched).is_err());
    }

    #[test]
    #[ignore = "requires retained numbered edit rejection; read-only evidence, no inference or tool execution"]
    fn retained_numbered_edit_rejection_is_a_direct_tool_result() {
        let path = std::env::var_os("LOCAL_AI_NUMBERED_EDIT_REJECTION_CONFIG").unwrap();
        let config:Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let owned = tempfile::tempdir().unwrap();
        fs::copy(config["memory_path"].as_str().unwrap(), owned.path().join("memory.db")).unwrap();
        let memory=MemoryStore::open(owned.path().join("memory.db"),1).unwrap();
        let evidence=EvidenceStore::open(config["evidence_path"].as_str().unwrap()).unwrap();
        let request:crate::platform::CumulativeBackgroundContextRequest=serde_json::from_value(config["request"].clone()).unwrap();
        let definition:local_ai_core::ToolDefinition=serde_json::from_value(config["original_file_write_schema"].clone()).unwrap();
        local_ai_core::tool_numbered::unproject(&definition).expect("retained numbered schema remains readable after guidance update");
        let observer=rusqlite::Connection::open_with_flags(owned.path().join("memory.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let count=||observer.query_row("SELECT count(*) FROM action_attempt_events",[],|row|row.get::<_,i64>(0)).unwrap();
        let before=count();
        let (_, exchange)=super::latest_rejected_file_proposal(&memory,&evidence,&request).unwrap().expect("numbered schema rejection survives");
        assert!(exchange.assistant.reasoning_content.is_none());
        let call=&exchange.assistant.tool_calls[0];
        assert_eq!(call.name,"file.write");
        assert_eq!(call.arguments["1"],"edit");
        let [ContentPart::ToolResult {call_id,result}]=exchange.tool.content.as_slice() else {panic!("direct rejection feedback")};
        assert_eq!(*call_id,call.call_id);
        assert_eq!(result["execution_state"],"not_executed");
        assert!(result["feedback"].as_str().unwrap().contains("field 1=operation"));
        let messages=resolve_recent_tool_history(&memory,&evidence,&request).unwrap();
        assert!(messages.iter().any(|m|m.role==ModelRole::Tool && m.content==exchange.tool.content));
        assert_eq!(count(),before,"history reconstruction must execute no tool");
        let mut wrong=request.clone();wrong.node_id=crate::platform::PlanNodeId::new();
        assert!(super::latest_rejected_file_proposal(&memory,&evidence,&wrong).is_err());
        wrong=request;wrong.continuation=serde_json::json!({"untrusted":wrong.continuation}).to_string();
        assert!(super::latest_rejected_file_proposal(&memory,&evidence,&wrong).unwrap().is_none());
    }

    #[test]
    #[ignore = "requires retained owned rejected file-read evidence; no inference or action execution"]
    fn retained_schema_rejected_file_read_survives_without_execution() {
        let path=std::env::var_os("LOCAL_AI_REJECTED_FILE_HISTORY_CONFIG").expect("retained rejected read config");
        let config:Value=serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let owned=tempfile::tempdir().unwrap();fs::copy(config["memory_path"].as_str().unwrap(),owned.path().join("memory.db")).unwrap();
        let memory=MemoryStore::open(owned.path().join("memory.db"),1).unwrap();
        let evidence=EvidenceStore::open(config["evidence_path"].as_str().unwrap()).unwrap();
        let request:crate::platform::CumulativeBackgroundContextRequest=serde_json::from_value(config["request"].clone()).unwrap();
        let observer=rusqlite::Connection::open_with_flags(owned.path().join("memory.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let event_count=||observer.query_row("SELECT count(*) FROM action_attempt_events",[],|row|row.get::<_,i64>(0)).unwrap();
        let before=event_count();
        let direct=super::latest_rejected_file_proposal(&memory,&evidence,&request).unwrap().expect("authenticated rejected read must be retained without execution");
        assert_eq!(serde_json::to_value(&direct.1.assistant.tool_calls[0]).unwrap(),config["expected_call"]);
        let history=resolve_recent_tool_history(&memory,&evidence,&request).unwrap();
        let pair=&history[history.len()-2..];assert_eq!(pair[0].role,ModelRole::Assistant);assert!(pair[0].reasoning_content.is_none());
        let call=&pair[0].tool_calls[0];
        assert_eq!(serde_json::to_value(call).unwrap(),config["expected_call"],"retain both legacy and readable rejected arguments exactly");
        assert_eq!(serde_json::to_value(call.call_id).unwrap(),config["expected_call_id"]);
        let [ContentPart::ToolResult{call_id,result}]=pair[1].content.as_slice() else {panic!("paired no-execution rejection")};
        assert_eq!(*call_id,call.call_id);assert_eq!(result["execution_state"],"not_executed");assert!(result.get("output").is_none());
        assert_eq!(resolve_recent_tool_history(&memory,&evidence,&request).unwrap(),history);
        assert_eq!(event_count(),before,"history replay executed or recorded an action");
        let mut untrusted=request.clone();untrusted.continuation=serde_json::json!({"untrusted":untrusted.continuation}).to_string();
        assert!(super::latest_rejected_file_proposal(&memory,&evidence,&untrusted).unwrap().is_none());
        let mut mismatched=request;mismatched.node_id=crate::platform::PlanNodeId::new();
        assert!(super::latest_rejected_file_proposal(&memory,&evidence,&mismatched).is_err());
    }

    #[test]
    fn current_control_history_uses_typed_continuation_not_untrusted_text() {
        let digest = Sha256Digest::hash(b"retained control exchange");
        let session = serde_json::json!({
            "schema":"local-ai.agent-session-continuation.v4",
            "last_step":{"kind":"controller_result"},
            "controller_exchange":{
                "schema":"local-ai.controller-exchange-continuation.v1",
                "full_exchange_evidence_sha256":digest,
            },
        })
        .to_string();
        let step = serde_json::json!({
            "schema":"local-ai.agent-step-continuation.v2","retained_continuation":session,
        })
        .to_string();
        assert_eq!(current_exchange_digest(&step).unwrap(), Some(digest));
        let decoy = serde_json::json!({"model_message":step}).to_string();
        assert_eq!(current_exchange_digest(&decoy).unwrap(), None);
        assert_eq!(
            current_exchange_digest("prior plain feedback").unwrap(),
            None
        );
        let mut synthetic: Value = serde_json::from_str(&session).unwrap();
        synthetic["last_step"]["kind"] = serde_json::json!("tool_settled");
        assert_eq!(
            current_exchange_digest(&synthetic.to_string()).unwrap(),
            None
        );
    }

    #[test]
    #[ignore = "requires retained completed R63.94 checklist evidence"]
    fn retained_failed_checklist_is_latest_native_exchange() {
        let path = std::env::var_os("LOCAL_AI_RETAINED_CHECKLIST_HISTORY_CONFIG")
            .expect("retained checklist fixture config");
        let config: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let owned = tempfile::tempdir().unwrap();
        fs::copy(
            config["memory_path"].as_str().unwrap(),
            owned.path().join("memory.db"),
        )
        .unwrap();
        let memory = MemoryStore::open(owned.path().join("memory.db"), 1).unwrap();
        let evidence = EvidenceStore::open(config["evidence_path"].as_str().unwrap()).unwrap();
        let intent: CumulativeLocalAgentTurnIntent = read_evidence_json(
            &evidence,
            serde_json::from_value(config["following_intent_sha256"].clone()).unwrap(),
        )
        .unwrap();
        let messages =
            resolve_recent_tool_history(&memory, &evidence, &intent.context_request).unwrap();
        let pair = &messages[messages.len() - 2..];
        assert_eq!(pair[0].role, ModelRole::Assistant);
        assert_eq!(pair[0].tool_calls[0].name, CHECKLIST_TOOL);
        assert_eq!(
            pair[0].tool_calls[0].arguments["ids"],
            serde_json::json!([1, 2, 3, 4, 5, 6])
        );
        assert!(pair[0].tool_calls[0].arguments.get("operation").is_none());
        let [ContentPart::ToolResult { call_id, result }] = pair[1].content.as_slice() else {
            panic!("paired native feedback");
        };
        assert_eq!(*call_id, pair[0].tool_calls[0].call_id);
        assert_eq!(result["error_code"], "invalid_checklist_request");
        assert_eq!(result["message"], "missing field `operation`");
        assert_eq!(result["recoverable"], true);
    }
}
